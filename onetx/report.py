from __future__ import annotations

import platform
import socket
import sys
from datetime import datetime

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .identity import __version__
from .interfaces import get_interface_stats, interface_state, list_interfaces
from .output import ask_export
from .system import connections, run
from .utils import human_size

def forensic_report():
    clear()
    banner()
    print(section_header("FORENSIC REPORT GENERATOR", 75))
    print()
    missing = []

    def collect(what, job):
        """One part that cannot be read must not hide the others."""
        print(clr(f"  [*] Collecting {what}...", C.GRAY))
        try:
            return job()
        except (RuntimeError, OSError, ValueError) as e:
            missing.append(f"{what}: {e}")
            print(clr(f"  [!] {what}: {e}", C.YELLOW))
            return None

    u = platform.uname()
    system = [("Hostname", u.node), ("OS", f"{u.system} {u.release}"), ("Kernel", u.version), ("Machine", u.machine), ("Python", sys.version.split()[0]), ("ONetX", __version__),
              ("Report Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S")), ("Uptime", (collect("uptime", lambda: run(["uptime", "-p"])) or "unknown").strip())]
    rows = []
    for iface in list_interfaces():
        st   = get_interface_stats(iface)
        text = collect(f"addresses of {iface}", lambda: run(["ip", "-o", "addr", "show", iface])) or ""
        rows.append([iface, interface_state(iface), ", ".join(line.split()[3] for line in text.splitlines() if len(line.split()) > 3), human_size(st["rx_bytes"]), human_size(st["tx_bytes"]), st["rx_errors"] + st["tx_errors"]])
    active = collect("active connections", connections) or []
    listen = collect("listening ports", lambda: connections(True)) or []
    head   = ["Proto", "Local", "Remote", "State", "Process"]
    line   = lambda c: [c["proto"], c["local"], c["remote"], c["state"], c["process"]]

    def resolv():
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
            return f.read()

    texts = {"Routing Table": collect("routing table", lambda: run(["ip", "route"]) + run(["ip", "-6", "route"])), "ARP / Neighbour Cache": collect("ARP cache", lambda: run(["ip", "neigh"])),
             "DNS Configuration (/etc/resolv.conf)": collect("DNS configuration", resolv)}
    sections = [{"title": "System Information", "type": "kv", "pairs": system},
                {"title": "Network Interfaces", "type": "table", "headers": ["Interface", "State", "Addresses", "RX", "TX", "Errors"], "rows": rows},
                {"title": "Listening Ports", "type": "table", "headers": head, "rows": [line(c) for c in listen]},
                {"title": "Active Connections", "type": "table", "headers": head, "rows": [line(c) for c in active]}]
    sections += [{"title": k, "type": "pre", "content": v} for k, v in texts.items() if v]
    if missing:
        sections.append({"title": "Not collected", "type": "table", "headers": ["What"], "rows": [[m] for m in missing]})
    print(clr(f"\n  [✔] Report data collected: {len(rows)} interfaces, {len(active)} connections, {len(listen)} listening ports.", C.GREEN))
    audit("Forensic report generated")
    ask_export("Forensic Report", {"generated": datetime.now().isoformat(), "hostname": socket.gethostname(), "onetx_version": __version__, "system": dict(system), "interfaces": rows,
                                   "connections": active, "listening": listen, **{k: v for k, v in texts.items() if v}, "not_collected": missing}, sections)
#  MODULE 11: CONFIGURATION VIEWER/EDITOR
