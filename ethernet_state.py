"""Read Windows Ethernet state without reloading Scapy's capture interfaces."""
import ctypes as ct
from uuid import UUID


# netioapi.h MIB_IF_ROW2. Keep unused fields for alignment and array stride.
class _Row(ct.Structure):
    _fields_ = [
        ("luid", ct.c_uint64), ("index", ct.c_uint32), ("guid", ct.c_byte * 16),
        ("alias", ct.c_wchar * 257), ("description", ct.c_wchar * 257),
        ("address_length", ct.c_uint32), ("addresses", ct.c_byte * 64),
        ("mtu", ct.c_uint32), ("kind", ct.c_uint32), ("tunnel", ct.c_uint32),
        ("medium", ct.c_uint32), ("physical_medium", ct.c_uint32),
        ("access", ct.c_uint32), ("direction", ct.c_uint32),
        ("flags", ct.c_ubyte), ("oper_status", ct.c_uint32),
        ("admin_status", ct.c_uint32), ("media_state", ct.c_uint32),
        ("network_guid", ct.c_byte * 16), ("connection_type", ct.c_uint32),
        ("tx_speed", ct.c_uint64), ("rx_speed", ct.c_uint64),
        ("counters", ct.c_uint64 * 18),
    ]


class _Table(ct.Structure):
    _fields_ = [("count", ct.c_uint32), ("rows", _Row * 1)]


def ethernet_state():
    api = ct.windll.iphlpapi
    table = ct.POINTER(_Table)()
    error = api.GetIfTable2(ct.byref(table))
    if error:
        raise ct.WinError(error)
    try:
        rows = (_Row * table.contents.count).from_address(ct.addressof(table.contents.rows))
        # HardwareInterface, excluding filter interfaces. IF_TYPE_ETHERNET_CSMACD = 6.
        return {
            (str(UUID(bytes_le=bytes(row.guid))), row.alias, row.oper_status == 1, row.media_state):
                row.tx_speed
            for row in rows if (row.flags & 3) == 1 and row.kind == 6
        }
    finally:
        api.FreeMibTable(table)


def link_speed(bits):
    if not bits or bits == 2**64 - 1:
        return "Unknown speed"
    if bits >= 1_000_000_000:
        return f"{bits / 1_000_000_000:g} Gbps"
    return f"{bits / 1_000_000:g} Mbps"
