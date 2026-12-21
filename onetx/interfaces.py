from __future__ import annotations

import os
import re
import subprocess

def check_interface(iface):
    return os.path.exists(f"/sys/class/net/{iface}")

def list_interfaces():
    ifaces = []
    try:
        out = subprocess.check_output(["ip", "-o", "link", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            m = re.match(r'\d+:\s+(\S+):', line)
            if m:
                name = m.group(1).rstrip("@")
                if name != "lo":
                    ifaces.append(name)
    except Exception:
        pass
    if not ifaces:
        try:
            for entry in os.listdir("/sys/class/net/"):
                if entry != "lo":
                    ifaces.append(entry)
        except Exception:
            pass
    return ifaces

def get_interface_stats(iface):
    stats = {}
    base = f"/sys/class/net/{iface}/statistics/"
    keys = ["rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
            "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"]
    for k in keys:
        try:
            with open(base + k) as f:
                stats[k] = int(f.read().strip())
        except Exception:
            stats[k] = 0
    return stats

# ─────────────────────────────────────────────
#  OUTPUT DIRECTORY SELECTOR
# ─────────────────────────────────────────────
