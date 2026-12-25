
import tkinter as tk
import customtkinter as ctk
import threading
import time
import queue
import ipaddress
import re
import sys
import os
import traceback
from pathlib import Path

from ethernet_state import ethernet_state, link_speed

capture_loaded = False


def log_failure(stage):
    """Keep only the latest local traceback, without packet data or locals."""
    try:
        folder = Path(os.environ["LOCALAPPDATA"]) / "AngelTone"
        folder.mkdir(parents=True, exist_ok=True)
        with (folder / "capture.log").open("w", encoding="utf-8") as log:
            print(time.strftime("%Y-%m-%d %H:%M:%S"), stage, file=log)
            traceback.print_exc(file=log)
    except (OSError, KeyError):
        pass


def load_capture():
    # Import on the adapter worker. Driver access can require user interaction.
    global capture_loaded, AsyncSniffer, conf
    global CDPMsgDeviceID, CDPMsgPortID, CDPMsgPlatform, CDPMsgNativeVLAN, CDPMsgAddr
    global LLDPDUSystemName, LLDPDUPortID, LLDPDUSystemDescription, LLDPDUManagementAddress
    if capture_loaded:
        return
    from scapy.all import AsyncSniffer, conf, load_contrib

    load_contrib("cdp")
    load_contrib("lldp")

    conf.use_pcap = True

    from scapy.contrib.cdp import (
        CDPMsgDeviceID,
        CDPMsgPortID,
        CDPMsgPlatform,
        CDPMsgNativeVLAN,
        CDPMsgAddr
    )

    from scapy.contrib.lldp import (
        LLDPDUSystemName,
        LLDPDUPortID,
        LLDPDUSystemDescription,
        LLDPDUManagementAddress
    )
    capture_loaded = True


# ==========================================
# CONFIGURATION
# ==========================================

VERSION = "0.5.2"
STATE_CHECK_MS = 1000
TIMEOUT = 90

BG = "#080808"
PANEL = "#151515"
SURFACE = "#1C1C1C"
BORDER = "#303030"
WHITE = "#F5F5F5"
GRAY = "#A0A0A0"
SILVER = "#D4D4D4"
# Keep the existing status handlers on the monochrome palette.
CYAN = GREEN = SILVER
YELLOW = RED = WHITE

CAPTURE_FILTER = (
    "ether dst 01:00:0c:cc:cc:cc "
    "or ether proto 0x88cc"
)

cancel_event = threading.Event()
messages = queue.Queue()

deadline = 0
busy = False

# ==========================================
# WINDOW
# ==========================================

ctk.set_appearance_mode("dark")


root = ctk.CTk()
root.title(f"A v{VERSION}")
# Override CustomTkinter's delayed default window icon.
root.iconbitmap()
window_icon = tk.PhotoImage(width=16, height=16)
for y in range(14):
    left = 6 - y // 2
    window_icon.put(SILVER, to=(left, y + 1, left + 3, y + 2))
    window_icon.put(WHITE, to=(13 - left, y + 1, 16 - left, y + 2))
window_icon.put(SILVER, to=(6, 10, 12, 12))
root.iconphoto(False, window_icon)
root.configure(fg_color=BG)
root.option_add("*highlightColor", SILVER)
root.option_add("*highlightBackground", BORDER)

# CustomTkinter geometry uses logical units, screen height uses pixels.
screen_height = int(root.winfo_screenheight() / root._get_window_scaling())
window_height = max(360, min(540, screen_height - 90))
root.geometry(f"540x{window_height}")
root.minsize(460, 360)

root.grid_columnconfigure(0, weight=1)
root.grid_rowconfigure(0, weight=1)

# ==========================================
# ETHERNET ADAPTERS
# ==========================================

NO_ETHERNET = "No Ethernet connected"
adapters = {}
last_state = None
pending_discovery = False


def get_adapters(state):
    rows = [(key, name, speed) for (key, name, up, media), speed in state.items()
            if up and media != 2]
    if not rows:
        return {}, {}
    load_capture()
    if not conf.use_pcap or not conf.use_npcap:
        raise RuntimeError("Install Npcap from npcap.com and restart AngelTone.")
    conf.ifaces.reload()
    def guid(value):
        match = re.search(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", str(value))
        return match.group().lower() if match else None
    interfaces = {}
    for iface in conf.ifaces.values():
        key = guid(getattr(iface, "guid", None)) or guid(getattr(iface, "network_name", None))
        if key:
            interfaces[key] = iface
    found = {}
    speeds = {}
    for key, name, speed in rows:
        if key in interfaces:
            found[name] = interfaces[key]
            speeds[name] = link_speed(speed)
    if rows and not found:
        raise RuntimeError("Connected Ethernet not found in Npcap")
    return found, speeds


adapter_messages = queue.Queue()
refreshing = False


def refresh_worker(state):
    try:
        found, speeds = get_adapters(state)
        adapter_messages.put((found, speeds, None, state))
    except Exception:
        log_failure("Adapter initialization")
        adapter_messages.put(({}, {}, "Check Npcap installation and permissions, then refresh.", state))


def refresh_adapters(automatic=False, discover_requested=False):
    global refreshing, pending_discovery
    if busy:
        return
    if discover_requested:
        pending_discovery = True
        discover_button.configure(state="disabled")
        status.configure(text="Checking Ethernet adapters...", text_color=CYAN)
    if refreshing:
        return
    try:
        state = ethernet_state()
    except OSError as error:
        pending_discovery = False
        discover_button.configure(state="normal")
        status.configure(text=f"Ethernet check failed: {error}", text_color=RED)
        return

    # Speeds and traffic counters do not trigger a capture interface reload.
    if (automatic or discover_requested) and state.keys() == last_state and (automatic or adapters):
        if discover_requested:
            pending_discovery = False
            discover_button.configure(state="normal")
            start_capture()
        return

    refreshing = True
    refresh_button.configure(state="disabled", text="Checking...")
    if not automatic:
        status.configure(text="Checking Ethernet adapters...", text_color=CYAN)
    threading.Thread(target=refresh_worker, args=(state,), daemon=True).start()


link_lost = False


def monitor_ethernet():
    global link_lost
    if busy and last_state and not cancel_event.is_set():
        try:
            current = ethernet_state()
            selected = adapter_box.get()
            if not any(up and media != 2 and name == selected and
                       (key, name, up, media) in (last_state or ())
                       for key, name, up, media in current):
                link_lost = True
                cancel_event.set()
        except OSError:
            pass  # A transient OS query error does not invalidate a capture.
    elif not busy and not refreshing:
        refresh_adapters(automatic=True)
    root.after(STATE_CHECK_MS, monitor_ethernet)


def apply_adapter_refresh(found, speeds, error, state):
    global adapters, refreshing, last_state, pending_discovery
    start_discovery = pending_discovery
    pending_discovery = False
    last_state = frozenset(state)
    refreshing = False
    refresh_button.configure(state="normal", text="Refresh")
    discover_button.configure(state="normal")
    if error:
        adapters = {}
        adapter_box.configure(values=[NO_ETHERNET])
        adapter_box.set(NO_ETHERNET)
        status.configure(text=f"Adapter refresh failed: {error}", text_color=RED)
        return
    previous = adapter_box.get()
    adapters = found
    names = list(adapters)
    selected = previous if previous in adapters else (names[0] if names else NO_ETHERNET)
    adapter_box.configure(values=names or [NO_ETHERNET])
    adapter_box.set(selected)
    status.configure(text=f"{selected} connected | {speeds[selected]}" if names else NO_ETHERNET,
                     text_color=GREEN if names else YELLOW)
    if start_discovery and names:
        if previous not in adapters and len(names) > 1:
            status.configure(text="Select an Ethernet adapter and press Discover", text_color=YELLOW)
            return
        discover()  # Recheck the link after the background reload.


# ==========================================
# PACKET DECODER
# ==========================================

def decode(value):
    if isinstance(value, bytes):
        value = value[:1024].decode("utf-8", errors="replace")
    if not isinstance(value, (str, int)):
        return "N/A"
    text = "".join(ch if ch.isprintable() else " " for ch in str(value)[:256])
    return " ".join(text.split()) or "N/A"


def valid_ip(value):
    if not isinstance(value, (str, bytes)) or len(value) > 45 or "%" in str(value):
        return "N/A"
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return "N/A"


def extract(packet, layer, field):

    item = packet.getlayer(layer)

    if item is None:
        return "N/A"

    return decode(
        getattr(item, field, None)
    )


def get_cdp_ip(packet):

    layer = packet.getlayer(CDPMsgAddr)

    if layer is not None:

        for address in (getattr(layer, "addr", None) or [])[:16]:

            value = getattr(
                address, "addr", None
            )

            if valid_ip(value) != "N/A":
                return valid_ip(value)

    return "N/A"


def get_lldp_ip(packet):

    layer = packet.getlayer(
        LLDPDUManagementAddress
    )

    if layer is not None:

        value = getattr(
            layer,
            "management_address",
            None
        )

        return valid_ip(value)
    return "N/A"


def parse_packet(packet):
    try:
        result = _parse_fields(packet)
        if not result or result["Port"] == "N/A":
            return None
        vlan = result["VLAN"]
        if not (vlan.isascii() and vlan.isdecimal() and 1 <= int(vlan) <= 4094):
            result["VLAN"] = "N/A"
        return result
    except Exception:
        # Dissector failures are local to this advertisement. Keep listening.
        return None


def _parse_fields(packet):
    if packet.haslayer(CDPMsgPortID):

        return {
            "Switch": extract(
                packet, CDPMsgDeviceID, "val"
            ),
            "Port": extract(
                packet, CDPMsgPortID, "iface"
            ),
            "Switch IP": get_cdp_ip(packet),
            "Platform": extract(
                packet, CDPMsgPlatform, "val"
            ),
            "VLAN": extract(
                packet, CDPMsgNativeVLAN, "vlan"
            ),
            "Protocol": "CDP"
        }

    if packet.haslayer(LLDPDUPortID):

        return {
            "Switch": extract(
                packet,
                LLDPDUSystemName,
                "system_name"
            ),
            "Port": extract(
                packet,
                LLDPDUPortID,
                "id"
            ),
            "Switch IP": get_lldp_ip(packet),
            "Platform": extract(
                packet,
                LLDPDUSystemDescription,
                "description"
            ),
            "VLAN": "N/A",
            "Protocol": "LLDP"
        }

    return None

# ==========================================
# CAPTURE ENGINE
# ==========================================

active_sniffer = None


def capture(adapter):
    global active_sniffer

    found = None
    ready = threading.Event()
    sniffer = None

    def check_packet(packet):

        nonlocal found

        data = parse_packet(packet)

        if data is not None:
            found = data
            return True

        return False

    try:

        sniffer = AsyncSniffer(
            iface=adapter,
            filter=CAPTURE_FILTER,
            stop_filter=check_packet,
            started_callback=ready.set,
            # Scapy 2.8 rejects timeout here. The worker enforces the deadline.
            store=False
        )

        active_sniffer = sniffer
        sniffer.start()

        end_time = time.monotonic() + TIMEOUT
        stop_requested = False

        stop_deadline = None
        while sniffer.thread.is_alive():

            should_stop = (
                cancel_event.is_set()
                or time.monotonic() >= end_time
            )

            if should_stop:
                if stop_deadline is None:
                    stop_deadline = time.monotonic() + 2
                if time.monotonic() >= stop_deadline:
                    raise TimeoutError("Driver stalled")
            if (
                should_stop
                and ready.is_set()
                and sniffer.running
                and not stop_requested
            ):

                stop_requested = True

                try:
                    sniffer.stop(join=False)

                except Exception:

                    if sniffer.running:
                        raise

            time.sleep(0.1)

        sniffer.join()

        if cancel_event.is_set():

            messages.put((
                None,
                "Discovery cancelled",
                GRAY
            ))

        elif found:

            messages.put((
                found,
                "Switch discovered successfully",
                GREEN
            ))

        else:

            messages.put((
                None,
                "No CDP / LLDP received",
                YELLOW
            ))

    except Exception:
        log_failure("Capture")
        messages.put((
            None,
            "Capture failed. Check Ethernet and Npcap permissions, then retry.",
            RED
        ))

# ==========================================
# INTERFACE CONTROLS
# ==========================================

def finish(data, message, color):

    global busy

    busy = False
    if link_lost:
        data, message, color = None, "Ethernet disconnected. Reconnect and refresh.", YELLOW
    elif cancel_event.is_set():
        data, message, color = None, "Discovery cancelled", GRAY

    if data:

        for key, value in data.items():
            results[key].set(value)

        copy_button.configure(state="normal")

        progress.set(1)

        state_label.configure(
            text="Discovered",
            text_color=GREEN
        )

    else:

        progress.set(0)

        state_label.configure(
            text="Ready",
            text_color=GRAY
        )

    status.configure(
        text=message,
        text_color=color
    )

    discover_button.configure(state="normal")
    cancel_button.configure(state="disabled")
    adapter_box.configure(state="normal")
    refresh_button.configure(state="normal")


def update_interface():

    try:
        while True:
            apply_adapter_refresh(*adapter_messages.get_nowait())
    except queue.Empty:
        pass

    try:

        while True:

            data, message, color = (
                messages.get_nowait()
            )

            finish(data, message, color)

    except queue.Empty:
        pass

    if busy and not cancel_event.is_set():

        remaining = max(
            0,
            deadline - time.monotonic()
        )

        seconds = int(remaining + 0.999)

        status.configure(
            text=f"Listening for CDP / LLDP... {seconds}s",
            text_color=CYAN
        )

        progress.set(
            min(1, max(0, 1 - remaining / TIMEOUT))
        )

    root.after(100, update_interface)


def discover():
    refresh_adapters(discover_requested=True)


def start_capture():

    global busy, deadline, link_lost

    if busy or refreshing:
        return

    selected = adapter_box.get()

    if selected not in adapters:

        status.configure(
            text="Select a network adapter" if adapters else "No Ethernet adapter available. Try Refresh.",
            text_color=YELLOW
        )

        return

    if active_sniffer and active_sniffer.thread and active_sniffer.thread.is_alive():
        status.configure(text="Capture driver busy. Wait or restart AngelTone.", text_color=RED)
        return
    link_lost = False
    cancel_event.clear()
    busy = True

    for value in results.values():
        value.set("—")

    progress.set(0)

    discover_button.configure(state="disabled")
    cancel_button.configure(state="normal")
    copy_button.configure(state="disabled")
    adapter_box.configure(state="disabled")
    refresh_button.configure(state="disabled")

    state_label.configure(
        text="Discovering",
        text_color=CYAN
    )

    status.configure(
        text="Listening for CDP / LLDP...",
        text_color=CYAN
    )

    deadline = time.monotonic() + TIMEOUT

    threading.Thread(
        target=capture,
        args=(adapters[selected],),
        daemon=True
    ).start()


def cancel_discovery():

    cancel_event.set()

    cancel_button.configure(state="disabled")

    status.configure(
        text="Cancelling discovery...",
        text_color=YELLOW
    )


def copy_results():

    text = "\n".join(
        f"{key}: {value.get()}"
        for key, value in results.items()
    )

    root.clipboard_clear()
    root.clipboard_append(text)

    status.configure(
        text="Results copied to clipboard",
        text_color=GREEN
    )


def close_app():

    cancel_event.set()
    root.destroy()

# ==========================================
# MAIN CONTENT
# ==========================================

content = ctk.CTkScrollableFrame(
    root, fg_color=BG, corner_radius=0,
    scrollbar_button_color=SURFACE, scrollbar_button_hover_color=BORDER
)
content.grid(row=0, column=0, sticky="nsew", padx=16)


def layout_scrollbar(first, last):
    bar = content._scrollbar
    bar.set(first, last)
    if float(last) - float(first) >= 1:
        bar.grid_remove()
    elif not bar.winfo_manager():
        bar.grid()


content._parent_canvas.configure(yscrollcommand=layout_scrollbar)

# ==========================================
# HEADER
# ==========================================

header = ctk.CTkFrame(content, fg_color="transparent")
header.pack(fill="x", pady=(12, 10))

# Draw the mark in the scaled frame's actual pixel bounds.
mark = ctk.CTkFrame(header, width=32, height=28, fg_color=BG)
mark.pack(side="left", padx=(0, 10))
logo = tk.Canvas(mark, bg=BG, highlightthickness=0, borderwidth=0)
logo.place(relwidth=1, relheight=1)


def draw_logo(event):
    logo.delete("all")
    for color, points in (
        (WHITE, ((0, .96), (.42, .04), (.61, .04), (.20, .96))),
        (SILVER, ((.52, .26), (.62, .04), (1, .96), (.80, .96))),
        (GRAY, ((.36, .83), (.44, .65), (.70, .65), (.78, .83))),
    ):
        coords = [(x * event.width, y * event.height) for x, y in points]
        logo.create_polygon(coords, fill=color, outline="")


logo.bind("<Configure>", draw_logo)
ctk.CTkLabel(
    header, text="Network Port Discovery", font=("Segoe UI", 17, "bold"), text_color=WHITE
).pack(side="left")

# ==========================================
# NETWORK ADAPTER
# ==========================================

adapter_panel = ctk.CTkFrame(
    content,
    fg_color=PANEL,
    border_color=BORDER,
    border_width=1,
    corner_radius=6
)

adapter_panel.pack(
    fill="x",
    pady=(0, 10)
)

ctk.CTkLabel(
    adapter_panel,
    text="Network Adapter",
    font=("Segoe UI", 14, "bold"),
    text_color=WHITE,
    height=22
).pack(
    anchor="w",
    padx=12,
    pady=(10, 5)
)

adapter_row = ctk.CTkFrame(adapter_panel, fg_color="transparent")
adapter_row.pack(fill="x", padx=12, pady=(0, 12))

adapter_border = ctk.CTkFrame(adapter_row, fg_color=BORDER, corner_radius=6)
adapter_box = ctk.CTkOptionMenu(
    adapter_border,
    values=[NO_ETHERNET],
    fg_color=SURFACE,
    button_color=BORDER,
    button_hover_color="#424242",
    dynamic_resizing=False,
    dropdown_fg_color=PANEL,
    dropdown_hover_color=BORDER,
    dropdown_text_color=WHITE,
    dropdown_font=("Segoe UI", 12),
    text_color_disabled=GRAY,
    text_color=WHITE,
    font=("Segoe UI", 12),
    height=30,
    corner_radius=5
)

refresh_button = ctk.CTkButton(
    adapter_row, text="Refresh", command=refresh_adapters,
    width=90, height=32, fg_color=SURFACE, hover_color=BORDER,
    border_color=BORDER, border_width=1, corner_radius=6,
    text_color=WHITE, text_color_disabled=GRAY,
    font=("Segoe UI", 12)
)
refresh_button.pack(side="right", padx=(8, 0))
adapter_border.pack(side="left", fill="x", expand=True)
adapter_box.pack(fill="x", padx=1, pady=1)

# ==========================================
# ACTION BUTTONS
# ==========================================

actions = ctk.CTkFrame(
    content,
    fg_color="transparent"
)

actions.pack(
    fill="x",
    pady=(0, 8)
)

actions.grid_columnconfigure(0, weight=3)
actions.grid_columnconfigure(1, weight=2)

discover_button = ctk.CTkButton(
    actions,
    text="Discover",
    command=discover,
    font=("Segoe UI", 14, "bold"),
    fg_color=SILVER,
    hover_color=WHITE,
    text_color="#000000",
    text_color_disabled="#555555",
    corner_radius=6,
    height=34
)

discover_button.grid(
    row=0,
    column=0,
    sticky="ew",
    padx=(0, 5)
)

cancel_button = ctk.CTkButton(
    actions,
    text="Cancel",
    command=cancel_discovery,
    text_color_disabled=GRAY,
    font=("Segoe UI", 13),
    fg_color=SURFACE,
    hover_color=BORDER,
    border_color=BORDER,
    border_width=1,
    text_color=WHITE,
    corner_radius=6,
    height=34,
    state="disabled"
)

cancel_button.grid(
    row=0,
    column=1,
    sticky="ew",
    padx=(5, 0)
)

# ==========================================
# STATUS AND PROGRESS
# ==========================================

status_row = ctk.CTkFrame(
    content,
    fg_color="transparent"
)

status_row.pack(
    fill="x",
    pady=(0, 3)
)

status = ctk.CTkLabel(
    status_row,
    text="Ready to discover",
    text_color=WHITE,
    font=("Segoe UI", 12),
    anchor="w",
    height=22,
    wraplength=310,
    justify="left"
)

state_label = ctk.CTkLabel(
    status_row,
    text="Ready",
    text_color=GRAY,
    fg_color=SURFACE,
    corner_radius=6,
    height=22,
    width=95,
    font=("Segoe UI", 11, "bold")
)

state_label.pack(side="right")
status.pack(side="left", fill="x", expand=True)

progress = ctk.CTkProgressBar(
    content,
    fg_color=SURFACE,
    progress_color=SILVER,
    height=5,
    corner_radius=4
)

progress.pack(
    fill="x",
    pady=(3, 10)
)

progress.set(0)

# ==========================================
# RESULTS PANEL
# ==========================================

panel = ctk.CTkFrame(
    content,
    fg_color=PANEL,
    border_color=BORDER,
    border_width=1,
    corner_radius=6
)

panel.pack(
    fill="x",
    pady=(0, 5)
)

ctk.CTkLabel(
    panel, text="Results", height=22,
    font=("Segoe UI", 14, "bold"), text_color=WHITE
).pack(anchor="w", padx=12, pady=(10, 4))

results = {}

fields = ["Switch", "Port", "Switch IP", "Platform", "VLAN", "Protocol"]

for index, field in enumerate(fields):
    results[field] = tk.StringVar(value="—")

    row = ctk.CTkFrame(
        panel,
        fg_color="transparent"
    )

    row.pack(
        fill="x",
        padx=12,
        pady=2
    )

    ctk.CTkLabel(
        row, text=field, width=106, anchor="w", height=22,
        font=("Segoe UI", 13), text_color=GRAY
    ).pack(side="left")

    value_label = ctk.CTkLabel(
        row, textvariable=results[field], anchor="e", justify="right", height=22,
        font=("Segoe UI", 13, "bold"),
        text_color=WHITE,
        wraplength=280
    )
    value_label.pack(side="left", fill="x", expand=True)
    row.bind("<Configure>", lambda event, label=value_label: label.configure(
        wraplength=max(100, int(event.width / label._get_widget_scaling()) - 112)
    ))

    if index < len(fields) - 1:

        ctk.CTkFrame(
            panel,
            height=1,
            fg_color=BORDER
        ).pack(
            fill="x",
            padx=12,
            pady=1
        )

ctk.CTkFrame(
    panel,
    height=9,
    fg_color="transparent"
).pack()

# ==========================================
# COPY RESULTS
# ==========================================

copy_button = ctk.CTkButton(
    content,
    text="Copy Results",
    command=copy_results,
    font=("Segoe UI", 13),
    fg_color=SURFACE,
    hover_color=BORDER,
    border_color=BORDER,
    border_width=1,
    text_color=WHITE,
    text_color_disabled=GRAY,
    corner_radius=6,
    height=34,
    state="disabled"
)

copy_button.pack(
    fill="x",
    pady=(4, 10)
)

# ==========================================
# FIXED FOOTER
# ==========================================

footer = ctk.CTkFrame(
    root,
    fg_color=PANEL,
    corner_radius=0
)

footer.grid(
    row=1,
    column=0,
    sticky="ew"
)

ctk.CTkFrame(
    footer,
    height=1,
    fg_color=BORDER
).pack(fill="x")

footer_content = ctk.CTkFrame(
    footer,
    fg_color="transparent"
)
footer_content.pack(fill="x", padx=16, pady=4)

ctk.CTkLabel(
    footer_content,
    text="A&D Services | © 2026",
    font=("Segoe UI", 11),
    text_color=GRAY
).pack(
    side="left",
    padx=(0, 20)
)

ctk.CTkLabel(
    footer_content,
    text=f"v{VERSION}",
    font=("Segoe UI", 11, "bold"),
    text_color=GRAY
).pack(
    side="right"
)

# ==========================================
# START APPLICATION
# ==========================================

root.protocol("WM_DELETE_WINDOW", close_app)

if "--smoke-test" in sys.argv:
    root.withdraw()
    root.update_idletasks()
    root.destroy()
else:
    root.after(100, update_interface)
    root.after(50, monitor_ethernet)
    root.mainloop()
