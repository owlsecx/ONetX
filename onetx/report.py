from __future__ import annotations

import os
import platform
import re
import socket
import subprocess
import sys
from datetime import datetime

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .interfaces import get_interface_stats, list_interfaces
from .output import ask_export
from .utils import human_size

def forensic_report():
    clear()
    banner()
    print(section_header("FORENSIC REPORT GENERATOR", 75))
    print()

    report_data = {
        "generated": datetime.now().isoformat(),
        "hostname": socket.gethostname(),
        "platform": platform.uname()._asdict(),
        "interfaces": list_interfaces(),
        "onet_version": "1.0",
    }

    sections = []
    txt_lines = [
        "ONet Forensic Report",
        f"Generated: {report_data['generated']}",
        f"Hostname: {report_data['hostname']}",
        f"Platform: {platform.system()} {platform.release()}",
        "=" * 60,
    ]

    # System info
    uname = platform.uname()
    sysinfo_pairs = [
        ("Hostname",    uname.node),
        ("OS",          f"{uname.system} {uname.release}"),
        ("Kernel",      uname.version[:60]),
        ("Machine",     uname.machine),
        ("Python",      sys.version.split()[0]),
        ("ONetX",       "v1.0"),
        ("Report Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("Uptime",      subprocess.check_output(["uptime", "-p"], text=True).strip() if os.path.exists("/usr/bin/uptime") else "N/A"),
    ]
    sections.append({"title": "System Information", "type": "kv", "pairs": sysinfo_pairs})
    txt_lines += [f"[System] {k}: {v}" for k, v in sysinfo_pairs]

    # Network interfaces
    iface_rows = []
    for iface in list_interfaces():
        st = get_interface_stats(iface)
        try:
            out = subprocess.check_output(["ip", "addr", "show", iface], text=True, stderr=subprocess.DEVNULL)
            ip_m = re.search(r'inet (\S+)', out)
            ip_addr = ip_m.group(1) if ip_m else "N/A"
        except Exception:
            ip_addr = "N/A"
        iface_rows.append([iface, ip_addr, human_size(st["rx_bytes"]), human_size(st["tx_bytes"]),
                           str(st["rx_errors"] + st["tx_errors"])])
    sections.append({
        "title": "Network Interfaces",
        "type": "table",
        "headers": ["Interface", "IP", "RX", "TX", "Errors"],
        "rows": iface_rows
    })

    # Active connections
    print(clr("  [*] Collecting active connections...", C.GRAY))
    conn_rows = []
    try:
        out = subprocess.check_output(["ss", "-tunap"], text=True, stderr=subprocess.DEVNULL)
        for line in out.strip().split("\n")[1:]:
            parts = re.split(r"\s+", line.strip())
            if len(parts) >= 5:
                conn_rows.append([parts[0], parts[3] if len(parts) > 3 else "-",
                                  parts[4] if len(parts) > 4 else "-",
                                  parts[1] if parts[0].startswith("tcp") else "—"])
    except Exception:
        pass
    if conn_rows:
        sections.append({
            "title": "Active Connections",
            "type": "table",
            "headers": ["Proto", "Local", "Remote", "State"],
            "rows": conn_rows
        })

    # Routing table
    print(clr("  [*] Collecting routing table...", C.GRAY))
    try:
        route_out = subprocess.check_output(["ip", "route"], text=True, stderr=subprocess.DEVNULL)
        sections.append({"title": "Routing Table", "type": "pre", "content": route_out})
        txt_lines.append("\n[Routing Table]\n" + route_out)
    except Exception:
        pass

    # ARP cache
    print(clr("  [*] Collecting ARP cache...", C.GRAY))
    try:
        arp_out = subprocess.check_output(["arp", "-n"], text=True, stderr=subprocess.DEVNULL)
        sections.append({"title": "ARP Cache", "type": "pre", "content": arp_out})
        txt_lines.append("\n[ARP Cache]\n" + arp_out)
    except Exception:
        pass

    # DNS config
    try:
        with open("/etc/resolv.conf") as f:
            dns_content = f.read()
        sections.append({"title": "DNS Configuration (/etc/resolv.conf)", "type": "pre", "content": dns_content})
    except Exception:
        pass

    # Listening ports
    print(clr("  [*] Collecting listening ports...", C.GRAY))
    listen_rows = []
    try:
        out2 = subprocess.check_output(["ss", "-tlnp"], text=True, stderr=subprocess.DEVNULL)
        for line in out2.strip().split("\n")[1:]:
            parts = re.split(r"\s+", line.strip())
            if len(parts) >= 4:
                listen_rows.append([parts[0], parts[3] if len(parts) > 3 else "-",
                                    parts[4] if len(parts) > 4 else "-",
                                    parts[5] if len(parts) > 5 else "—"])
    except Exception:
        pass
    if listen_rows:
        sections.append({
            "title": "Listening Ports",
            "type": "table",
            "headers": ["Proto", "Local Address", "Peer Address", "Process"],
            "rows": listen_rows
        })

    report_data["sections"] = sections
    report_data["connections"] = conn_rows
    report_data["interfaces_detail"] = iface_rows

    print()
    print(clr("  [✔] Report data collected.", C.GREEN))
    print()

    ask_export(
        data_json=report_data,
        lines_txt=txt_lines,
        html_title="Forensic Report",
        html_sections=sections
    )

    audit("Forensic report generated")

# ─────────────────────────────────────────────
#  MODULE 11: CONFIGURATION VIEWER/EDITOR
# ─────────────────────────────────────────────
