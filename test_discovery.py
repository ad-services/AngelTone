"""Headless regression tests for the release entry point."""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

GUID = "01234567-1234-1234-1234-0123456789ab"
UP = (GUID, "Ethernet", True, 1)


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        logs = tempfile.TemporaryDirectory()
        self.addCleanup(logs.cleanup)
        self.log = Path(logs.name) / "AngelTone" / "capture.log"
        self.enterContext(patch.dict("os.environ", LOCALAPPDATA=logs.name))
        spec = importlib.util.spec_from_file_location("app", Path(__file__).with_name("main.py"))
        app = self.app = importlib.util.module_from_spec(spec)
        modules = {name: MagicMock() for name in (
            "tkinter", "customtkinter", "scapy.all", "scapy.contrib.cdp", "scapy.contrib.lldp"
        )}
        modules["customtkinter"].CTk.return_value.winfo_screenheight.return_value = 900
        with patch.dict(sys.modules, modules):
            spec.loader.exec_module(app)
            self.assertFalse(app.capture_loaded)
            app.load_capture()
        app.ethernet_state = Mock(return_value={UP: 1000000000})
        app.threading = Mock()
        app.adapter_box.get.return_value = "Ethernet"
        app.conf.ifaces.values.return_value = [SimpleNamespace(guid=GUID)]

    def test_startup_only_schedules_monitor_and_interface(self):
        a = self.app
        self.assertEqual([c.args[1] for c in a.root.after.call_args_list],
                         [a.update_interface, a.monitor_ethernet])

    def test_stable_link_and_speed_change_skip_reload(self):
        a = self.app
        a.last_state = frozenset([UP])
        a.adapters = {"Ethernet": "iface"}
        a.ethernet_state.return_value[UP] = 100000000
        a.monitor_ethernet()
        a.threading.Thread.assert_not_called()
        a.discover()
        self.assertTrue(a.busy)
        self.assertIs(a.threading.Thread.call_args.kwargs["target"], a.capture)

    def test_disconnect_and_same_name_replacement_trigger_reload(self):
        a = self.app
        a.last_state = frozenset([UP])
        for key in [(GUID, "Ethernet", False, 2), ("other", "Ethernet", True, 1)]:
            a.ethernet_state.return_value = {key: 0}
            a.monitor_ethernet()
            self.assertTrue(a.refreshing)
            a.refreshing = False
        self.assertEqual(a.threading.Thread.call_count, 2)

    def test_active_capture_blocks_manual_and_automatic_refresh(self):
        a = self.app
        a.busy = True
        a.monitor_ethernet()
        a.refresh_adapters()
        a.ethernet_state.assert_not_called()
        self.assertFalse(a.cancel_event.is_set())

    def test_discover_during_reload_starts_once(self):
        a = self.app
        a.monitor_ethernet()
        a.discover()
        self.assertTrue(a.pending_discovery)
        a.refresh_worker(a.ethernet_state.return_value)
        a.update_interface()
        self.assertTrue(a.busy)
        self.assertFalse(a.pending_discovery)
        self.assertEqual(a.threading.Thread.call_count, 2)
        self.assertEqual(a.threading.Thread.call_args.kwargs["args"][0].guid, GUID)

    def test_refresh_error_reports_queued_request_failure(self):
        a = self.app
        a.refreshing = True
        a.discover()
        a.apply_adapter_refresh({}, {}, "Npcap unavailable", {UP: 0})
        self.assertIn("Npcap unavailable", a.status.configure.call_args.kwargs["text"])
        self.assertFalse(a.pending_discovery)
        self.assertFalse(a.busy)

    def test_cdp_and_lldp(self):
        a = self.app
        for protocol, layers in [
            ("CDP", {a.CDPMsgPortID: SimpleNamespace(iface=b"Gi1"),
                     a.CDPMsgAddr: SimpleNamespace(addr=[SimpleNamespace(addr="192.0.2.1")])}),
            ("LLDP", {a.LLDPDUPortID: SimpleNamespace(id=b"Gi1"),
                      a.LLDPDUManagementAddress: SimpleNamespace(management_address=bytes([192,0,2,1]))})
        ]:
            packet = SimpleNamespace(haslayer=layers.__contains__, getlayer=layers.get)
            result = a.parse_packet(packet)
            self.assertEqual(result["Protocol"], protocol)
            self.assertEqual(result["Port"], "Gi1")
            self.assertEqual(result["Switch IP"], "192.0.2.1")

    def packet(self, port=b"Gi1", vlan=20, ip="192.0.2.9"):
        a = self.app
        layers = {a.CDPMsgPortID: SimpleNamespace(iface=port),
                  a.CDPMsgNativeVLAN: SimpleNamespace(vlan=vlan),
                  a.CDPMsgAddr: SimpleNamespace(addr=[SimpleNamespace(addr=ip)])}
        return SimpleNamespace(haslayer=layers.__contains__, getlayer=layers.get)

    def test_bad_packet(self):
        for p in [None, object(), self.packet(None), self.packet(b"\0\r\n")]:
            self.assertIsNone(self.app.parse_packet(p))

    def test_invalid_address_and_vlan(self):
        data = self.app.parse_packet(self.packet(ip="example.invalid", vlan=4095))
        for key in ("VLAN", "Switch IP", "Switch", "Platform"):
            self.assertEqual(data[key], "N/A")

    def test_untrusted_strings(self):
        data = self.app.parse_packet(self.packet(b"Port\n\x00\xff" + b"a"*5000))
        self.assertLessEqual(len(data["Port"]), 256)
        self.assertTrue(data["Port"].isprintable())

    def test_invalid_lldp(self):
        a = self.app
        layers = {a.LLDPDUPortID: SimpleNamespace(id=b"Port 2"),
                  a.LLDPDUManagementAddress: SimpleNamespace(management_address=b"bad")}
        packet = SimpleNamespace(haslayer=layers.__contains__, getlayer=layers.get)
        self.assertEqual(a.parse_packet(packet)["Switch IP"], "N/A")

    def test_npcap_missing(self):
        a = self.app
        a.conf.use_pcap = False
        a.refresh_worker({UP: 10})
        a.update_interface()
        self.assertIn("Npcap", a.status.configure.call_args.kwargs["text"])
        self.assertFalse(a.busy)
        a.conf.ifaces.reload.assert_not_called()

    def test_multiple_adapters_and_reconnect(self):
        a = self.app
        second = "12345678-1234-1234-1234-123456789012"
        a.conf.ifaces.values.return_value.append(SimpleNamespace(guid=second))
        self.assertEqual(a.get_adapters({(GUID, "Ethernet", False, 2): 0}), ({}, {}))
        found, _ = a.get_adapters({UP: 1000, (second,"Ethernet 2",True,1): 1000})
        self.assertEqual(len(found), 2)

    def test_disconnect_cancels(self):
        a = self.app
        a.busy = True
        a.last_state = frozenset([UP])
        a.ethernet_state.return_value = {}
        a.monitor_ethernet()
        self.assertTrue(a.cancel_event.is_set())
        a.finish(None, "", "")
        self.assertIn("disconnected", a.status.configure.call_args.kwargs["text"])

    def test_timeout_and_repeated_capture_cleanup(self):
        a = self.app
        a.TIMEOUT = 0
        for _ in range(3):
            sniffer = a.AsyncSniffer.return_value
            sniffer.thread.is_alive.side_effect = [True, False]
            with patch.object(a.time, "sleep"):
                a.capture("simulated")
            self.assertFalse(a.AsyncSniffer.call_args.kwargs["store"])
            self.assertNotIn("timeout", a.AsyncSniffer.call_args.kwargs)
            self.assertIn("No CDP", a.messages.get_nowait()[1])
        self.assertEqual(sniffer.stop.call_count, 3)
        self.assertEqual(sniffer.join.call_count, 3)

    def test_stalled_driver_is_bounded(self):
        a = self.app
        a.cancel_event.set()
        a.threading.Event.return_value.is_set.return_value = False
        with patch.object(a.time, "monotonic", side_effect=[0, 0, 0, 3]), patch.object(a.time, "sleep"):
            a.capture("simulated")
        self.assertIn("Capture failed", a.messages.get_nowait()[1])
        self.assertIn("TimeoutError: Driver stalled", self.log.read_text(encoding="utf-8"))
        a.adapters = {"Ethernet": "simulated"}
        a.start_capture()
        self.assertFalse(a.busy)

    def test_cancel(self):
        a = self.app
        a.cancel_discovery()
        a.AsyncSniffer.return_value.thread.is_alive.return_value = False
        a.capture("simulated")
        self.assertIn("cancelled", a.messages.get_nowait()[1])

    def test_clipboard(self):
        a = self.app
        a.results = {"Port": Mock(), "Switch": Mock()}
        a.results["Port"].get.return_value = "Gi1"
        a.results["Switch"].get.return_value = "example-switch"
        a.copy_results()
        a.root.clipboard_append.assert_called_once_with("Port: Gi1\nSwitch: example-switch")

    def test_version(self):
        info = Path(__file__).with_name("version_info.txt").read_text()
        self.assertIn("ProductVersion','" + self.app.VERSION + "'", info)
        self.assertIn("filevers=(" + self.app.VERSION.replace(".", ",") + ",0)", info)
