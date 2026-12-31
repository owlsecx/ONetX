from __future__ import annotations

import os
from typing import Dict, List

from .colours import C, cell, clr
from .config_store import CONFIG

_NET = "/sys/class/net"

def check_interface(iface: str) -> bool:
    return bool(iface) and "/" not in iface and os.path.exists(f"{_NET}/{iface}")

def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:                             # some values cannot be read while an interface is down
        return ""

def interface_state(iface: str) -> str:
    """up, down, or unknown for those without a cable, as lo and tunnels"""
    return _read(f"{_NET}/{iface}/operstate") or "unknown"

def list_interfaces() -> List[str]:
    try:
        return sorted(i for i in os.listdir(_NET) if os.path.isdir(f"{_NET}/{i}/statistics"))
    except OSError:
        return []

def default_interface() -> str:
    """The one of the settings if it exists, else the one of the default route."""
    if check_interface(CONFIG["interface"]):
        return CONFIG["interface"]
    for line in _read("/proc/net/route").splitlines()[1:]:
        parts = line.split()
        if len(parts) > 1 and parts[1] == "00000000" and check_interface(parts[0]):
            return parts[0]
    others = [i for i in list_interfaces() if i != "lo"]
    return others[0] if others else "lo"

def ask_interface() -> str:
    """"" if there is no such interface"""
    ifaces = list_interfaces()
    print(clr("  Interfaces:", C.CYAN))
    for i, iface in enumerate(ifaces, 1):
        state = interface_state(iface)
        print(f"    {clr(str(i), C.YELLOW)}.  {cell(iface, 16)} [{clr(state.upper(), C.RED if state == 'down' else C.GREEN)}]")
    print()
    default = default_interface()
    typed = input(clr(f"  [»] Interface (default={default}): ", C.CYAN)).strip()
    iface = ifaces[int(typed) - 1] if typed.isdigit() and 0 < int(typed) <= len(ifaces) else typed or default
    if not check_interface(iface):
        print(clr(f"\n  [✘] Interface '{iface}' not found.", C.RED))
        return ""
    return iface

def get_interface_stats(iface: str) -> Dict[str, int]:
    keys = ["rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"]
    return {k: int(_read(f"{_NET}/{iface}/statistics/{k}") or 0) for k in keys}
#  OUTPUT DIRECTORY SELECTOR
