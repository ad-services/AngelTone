"""Headless regression tests for the release entry point."""
import importlib.util
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

GUID = "01234567-1234-1234-1234-0123456789ab"
UP = (GUID, "Ethernet", True, 1)


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("app", Path(__file__).with_name("main.py"))
        app = self.app = importlib.util.module_from_spec(spec)
        modules = {name: MagicMock() for name in (
            "tkinter", "customtkinter", "scapy.all", "scapy.contrib.cdp", "scapy.contrib.lldp"
        )}
        modules["customtkinter"].CTk.return_value.winfo_screenheight.return_value = 900
        with patch.dict(sys.modules, modules):
            spec.loader.exec_module(app)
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
