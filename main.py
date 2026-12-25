
import tkinter as tk
import customtkinter as ctk
import threading
import time
import queue
import ipaddress
import subprocess
import json
import re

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

# ==========================================
# CONFIGURATION
# ==========================================

VERSION = "0.4.4"
AUTO_REFRESH_MS = 5000
TIMEOUT = 90

BG = "#0B1522"
PANEL = "#132233"
SURFACE = "#192C40"
BORDER = "#30475E"
BLUE = "#087DDA"
BLUE_HOVER = "#0969B7"
CYAN = "#38BDF8"
WHITE = "#F1F5F9"
GRAY = "#9CB0C4"
GREEN = "#4ADE80"
YELLOW = "#FBBF24"
RED = "#F87171"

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
ctk.set_default_color_theme("blue")

root = ctk.CTk()
root.title(f"AngelTone v{VERSION}")
root.configure(fg_color=BG)

window_width = 620
window_height = min(
    780, root.winfo_screenheight() - 100
)

root.geometry(
    f"{window_width}x{window_height}"
)

root.minsize(500, 500)

root.grid_columnconfigure(0, weight=1)
root.grid_rowconfigure(0, weight=1)

# ==========================================
# NETWORK ADAPTERS
# ==========================================

NO_ETHERNET = "No Ethernet connected"
adapters = {}


def get_adapters():
    command = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "Get-NetAdapter -Physical | "
        "Where-Object { $_.Status -eq 'Up' -and "
        "([string]$_.MediaType -eq '802.3' -or "
        "[string]$_.NdisPhysicalMedium -eq '802.3') } | "
        "Select-Object Name, InterfaceGuid, LinkSpeed | ConvertTo-Json -Compress"
    )
    output = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, encoding="utf-8-sig",
        errors="replace", timeout=10, check=True,
        creationflags=subprocess.CREATE_NO_WINDOW
    ).stdout.strip()
    rows = json.loads(output) if output else []
    if isinstance(rows, dict):
        rows = [rows]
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
    for row in rows:
        key = guid(row.get("InterfaceGuid"))
        if key in interfaces:
            found[row["Name"]] = interfaces[key]
            speeds[row["Name"]] = row.get("LinkSpeed") or "Unknown speed"
    if rows and not found:
        raise RuntimeError("Connected Ethernet not found in Npcap")
    return found, speeds


adapter_messages = queue.Queue()
refreshing = False
adapter_speeds = {}


def refresh_worker(start_discovery, automatic):
    try:
        found, speeds = get_adapters()
        adapter_messages.put((found, speeds, None, start_discovery, automatic))
    except Exception as error:
        adapter_messages.put(({}, {}, str(error), start_discovery, automatic))


def refresh_adapters(start_discovery=False, automatic=False):
    global refreshing
    if busy or refreshing:
        return
    refreshing = True
    refresh_button.configure(state="disabled", text="Checking...")
    discover_button.configure(state="disabled")
    if not automatic:
        status.configure(text="Checking Ethernet adapters...", text_color=CYAN)
    threading.Thread(target=refresh_worker, args=(start_discovery, automatic), daemon=True).start()


def auto_refresh():
    if not busy and not refreshing:
        refresh_adapters(automatic=True)
    root.after(AUTO_REFRESH_MS, auto_refresh)


def apply_adapter_refresh(found, speeds, error, start_discovery, automatic):
    global adapters, refreshing, adapter_speeds
    refreshing = False
    refresh_button.configure(state="normal", text="Refresh")
    discover_button.configure(state="normal")
    if error:
        if not automatic:
            status.configure(text=f"Adapter refresh failed: {error}", text_color=RED)
        return
    previous = adapter_box.get()
    changed = set(adapters) != set(found) or adapter_speeds != speeds
    adapters = found
    adapter_speeds = speeds
    names = list(adapters)
    selected = previous if previous in adapters else (names[0] if names else NO_ETHERNET)
    if changed or previous != selected or not automatic:
        adapter_box.configure(values=names or [NO_ETHERNET])
        adapter_box.set(selected)
        status.configure(text=f"{selected} connected | {speeds[selected]}" if names else NO_ETHERNET,
                         text_color=GREEN if names else YELLOW)
    if start_discovery and names:
        if previous not in adapters and len(names) > 1:
            status.configure(text="Select an Ethernet adapter and press Discover", text_color=YELLOW)
            return
        start_capture()


# ==========================================
# PACKET DECODER
# ==========================================

def decode(value):

    if value is None:
        return "N/A"

    if isinstance(value, bytes):
        return value.decode(
            "utf-8",
            errors="replace"
        ).strip("\x00")

    return str(value)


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

        for address in getattr(layer, "addr", []):

            value = getattr(
                address, "addr", None
            )

            if value:
                return decode(value)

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

        try:
            return str(
                ipaddress.ip_address(value)
            )

        except (ValueError, TypeError):
            pass

    return "N/A"


def parse_packet(packet):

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

def capture(adapter):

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
            store=False
        )

        sniffer.start()

        end_time = time.monotonic() + TIMEOUT
        stop_requested = False

        while sniffer.thread.is_alive():

            should_stop = (
                cancel_event.is_set()
                or time.monotonic() >= end_time
            )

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

    except Exception as error:

        messages.put((
            None,
            f"Error: {error}",
            RED
        ))

# ==========================================
# INTERFACE CONTROLS
# ==========================================

def finish(data, message, color):

    global busy

    busy = False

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
    refresh_adapters(start_discovery=True)


def start_capture():

    global busy, deadline

    if busy or refreshing:
        return

    selected = adapter_box.get()

    if selected not in adapters:

        status.configure(
            text="Select a network adapter",
            text_color=YELLOW
        )

        return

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
    root,
    fg_color=BG,
    corner_radius=0,
    scrollbar_button_color=BORDER
)

content.grid(
    row=0,
    column=0,
    sticky="nsew",
    padx=16,
    pady=(8, 0)
)

# ==========================================
# HEADER
# ==========================================

header = ctk.CTkFrame(
    content,
    fg_color="transparent"
)

header.pack(
    fill="x",
    padx=8,
    pady=(5, 10)
)

logo = tk.Canvas(
    header,
    width=62,
    height=58,
    bg=BG,
    highlightthickness=0
)

logo.pack(side="left", padx=(0, 10))

logo.create_polygon(
    4, 51,
    26, 7,
    38, 7,
    16, 51,
    fill=BLUE,
    outline=""
)

logo.create_polygon(
    26, 7,
    38, 7,
    59, 51,
    46, 51,
    fill=CYAN,
    outline=""
)

logo.create_polygon(
    19, 36,
    45, 36,
    50, 45,
    15, 45,
    fill=WHITE,
    outline=""
)

brand = ctk.CTkFrame(
    header,
    fg_color="transparent"
)

brand.pack(side="left", fill="x", expand=True)

brand_name = ctk.CTkFrame(
    brand,
    fg_color="transparent"
)

brand_name.pack(anchor="w")

ctk.CTkLabel(
    brand_name,
    text="Angel",
    font=("Segoe UI", 30, "bold"),
    text_color=WHITE
).pack(side="left")

ctk.CTkLabel(
    brand_name,
    text="Tone",
    font=("Segoe UI", 30, "bold"),
    text_color=CYAN
).pack(side="left")

ctk.CTkLabel(
    brand,
    text="NETWORK PORT DISCOVERY",
    font=("Segoe UI", 11, "bold"),
    text_color=GRAY,
    height=20
).pack(anchor="w")

ctk.CTkLabel(
    brand,
    text="Connect. Discover. Identify.",
    font=("Segoe UI", 12),
    text_color=GRAY,
    height=20
).pack(anchor="w")

# ==========================================
# NETWORK ADAPTER
# ==========================================

adapter_panel = ctk.CTkFrame(
    content,
    fg_color=PANEL,
    border_color=BORDER,
    border_width=1,
    corner_radius=10
)

adapter_panel.pack(
    fill="x",
    padx=5,
    pady=(0, 10)
)

ctk.CTkLabel(
    adapter_panel,
    text="Network Adapter",
    font=("Segoe UI", 12, "bold"),
    text_color=WHITE,
    height=22
).pack(
    anchor="w",
    padx=14,
    pady=(6, 2)
)

adapter_row = ctk.CTkFrame(adapter_panel, fg_color="transparent")
adapter_row.pack(fill="x", padx=12, pady=(2, 8))

adapter_box = ctk.CTkOptionMenu(
    adapter_row,
    values=[NO_ETHERNET],
    fg_color=SURFACE,
    button_color=BORDER,
    button_hover_color=BLUE,
    dropdown_fg_color=PANEL,
    dropdown_hover_color=SURFACE,
    text_color=WHITE,
    font=("Segoe UI", 12),
    height=34,
    corner_radius=7
)

adapter_box.pack(side="left", fill="x", expand=True)

refresh_button = ctk.CTkButton(
    adapter_row, text="Refresh", command=refresh_adapters,
    width=85, height=34, fg_color=SURFACE, hover_color=BORDER,
    border_color=BORDER, border_width=1, corner_radius=7,
    font=("Segoe UI", 12, "bold")
)
refresh_button.pack(side="right", padx=(8, 0))

if adapters:

    ethernet = next(
        (
            name for name in adapters
            if "ethernet" in name.lower()
        ),
        next(iter(adapters))
    )

    adapter_box.set(ethernet)

# ==========================================
# ACTION BUTTONS
# ==========================================

actions = ctk.CTkFrame(
    content,
    fg_color="transparent"
)

actions.pack(
    fill="x",
    padx=5,
    pady=(0, 8)
)

actions.grid_columnconfigure(0, weight=3)
actions.grid_columnconfigure(1, weight=2)

discover_button = ctk.CTkButton(
    actions,
    text="Discover",
    command=discover,
    font=("Segoe UI", 15, "bold"),
    fg_color=BLUE,
    hover_color=BLUE_HOVER,
    text_color=WHITE,
    corner_radius=8,
    height=43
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
    font=("Segoe UI", 14, "bold"),
    fg_color=SURFACE,
    hover_color=BORDER,
    border_color=BORDER,
    border_width=1,
    text_color=WHITE,
    corner_radius=8,
    height=43,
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
    padx=8,
    pady=(0, 3)
)

status = ctk.CTkLabel(
    status_row,
    text="Ready to discover",
    text_color=GRAY,
    font=("Segoe UI", 12),
    wraplength=320,
    justify="left"
)

status.pack(
    side="left",
    fill="x",
    expand=True,
    anchor="w"
)

state_label = ctk.CTkLabel(
    status_row,
    text="Ready",
    text_color=GRAY,
    fg_color=SURFACE,
    corner_radius=10,
    width=95,
    font=("Segoe UI", 11, "bold")
)

state_label.pack(side="right")

progress = ctk.CTkProgressBar(
    content,
    fg_color=SURFACE,
    progress_color=CYAN,
    height=7,
    corner_radius=4
)

progress.pack(
    fill="x",
    padx=8,
    pady=(3, 12)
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
    corner_radius=10
)

panel.pack(
    fill="x",
    padx=5,
    pady=(0, 8)
)

panel_header = ctk.CTkFrame(
    panel,
    fg_color="transparent"
)

panel_header.pack(
    fill="x",
    padx=14,
    pady=(8, 4)
)

ctk.CTkFrame(
    panel_header,
    fg_color=CYAN,
    width=4,
    height=20,
    corner_radius=2
).pack(side="left", padx=(0, 9))

ctk.CTkLabel(
    panel_header,
    text="Results",
    font=("Segoe UI", 17, "bold"),
    text_color=WHITE
).pack(side="left")

results = {}

fields = [
    ("SW", "Switch"),
    ("PT", "Port"),
    ("IP", "Switch IP"),
    ("HW", "Platform"),
    ("VL", "VLAN"),
    ("PR", "Protocol")
]

for index, (symbol, field) in enumerate(fields):

    results[field] = tk.StringVar(value="—")

    row = ctk.CTkFrame(
        panel,
        fg_color="transparent"
    )

    row.pack(
        fill="x",
        padx=14,
        pady=2
    )

    ctk.CTkLabel(
        row,
        text=symbol,
        width=32,
        height=23,
        fg_color=SURFACE,
        corner_radius=5,
        text_color=CYAN,
        font=("Segoe UI", 10, "bold")
    ).pack(side="left", padx=(0, 10))

    ctk.CTkLabel(
        row,
        text=field,
        font=("Segoe UI", 12),
        text_color=GRAY,
        height=24
    ).pack(side="left")

    ctk.CTkLabel(
        row,
        textvariable=results[field],
        font=("Segoe UI", 12, "bold"),
        text_color=CYAN if field == "Port" else WHITE,
        wraplength=240,
        justify="right",
        height=24
    ).pack(side="right", padx=3)

    if index < len(fields) - 1:

        ctk.CTkFrame(
            panel,
            height=1,
            fg_color=BORDER
        ).pack(
            fill="x",
            padx=14,
            pady=1
        )

ctk.CTkFrame(
    panel,
    height=7,
    fg_color="transparent"
).pack()

# ==========================================
# FIXED COPY RESULTS
# ==========================================

bottom_actions = ctk.CTkFrame(
    root,
    fg_color=BG,
    corner_radius=0
)

bottom_actions.grid(
    row=1,
    column=0,
    sticky="ew"
)

copy_button = ctk.CTkButton(
    bottom_actions,
    text="Copy Results",
    command=copy_results,
    font=("Segoe UI", 14, "bold"),
    fg_color=SURFACE,
    hover_color=BORDER,
    border_color=BORDER,
    border_width=1,
    text_color=WHITE,
    text_color_disabled=GRAY,
    corner_radius=8,
    height=42,
    state="disabled"
)

copy_button.pack(
    fill="x",
    padx=25,
    pady=(8, 10)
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
    row=2,
    column=0,
    sticky="ew"
)

ctk.CTkFrame(
    footer,
    height=1,
    fg_color=BORDER
).pack(fill="x")

ctk.CTkLabel(
    footer,
    text="Developed by Angel Avila  |  © 2026",
    font=("Segoe UI", 11),
    text_color=GRAY
).pack(
    side="left",
    padx=18,
    pady=10
)

ctk.CTkLabel(
    footer,
    text=f"v{VERSION}",
    font=("Segoe UI", 11, "bold"),
    text_color=CYAN
).pack(
    side="right",
    padx=18
)

# ==========================================
# START APPLICATION
# ==========================================

root.protocol("WM_DELETE_WINDOW", close_app)

root.after(100, update_interface)
root.after(50, refresh_adapters)
root.after(AUTO_REFRESH_MS, auto_refresh)

root.mainloop()
