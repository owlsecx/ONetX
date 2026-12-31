from __future__ import annotations

from .audit import audit
from .banner import banner
from .colours import C, cell, clear, clr, section_header
from .config_store import CONFIG
from .geo import get_geo_ip
from .output import ask_export
from .system import connections, split_address

def live_connections():
    clear()
    banner()
    print(section_header("LIVE CONNECTIONS — Process and optional Geo-IP", 75))
    print()
    try:
        found = connections()
    except RuntimeError as e:
        print(clr(f"  [✘] {e}", C.RED))
        audit(f"live_connections: {e}", "error")
        return
    geo = CONFIG["resolve_geo"]
    print("  " + "".join(cell(h, w, C.GRAY) for h, w in (("PROTO", 6), ("LOCAL", 28), ("REMOTE", 28), ("STATE", 13), ("GEO" if geo else "", 28 if geo else 0), ("PROCESS", 18))))
    print(clr("  " + "─" * 95, C.DIM))
    for c in found:
        c["geo"] = get_geo_ip(split_address(c["remote"])) if geo and c["state"] == "ESTAB" else ""
        tone = C.GREEN if c["state"] == "ESTAB" else C.YELLOW if c["state"] == "LISTEN" else C.WHITE
        print("  " + cell(c["proto"], 6, C.CYAN if c["proto"].startswith("tcp") else C.MAGENTA) + cell(c["local"] + " ", 28, C.CYAN) + cell(c["remote"] + " ", 28, C.TEAL) +
              cell(c["state"], 13, tone) + (cell(c["geo"], 28, C.GRAY) if geo else "") + cell(c["process"], 1, C.WHITE))
        if CONFIG["log_traffic"]:
            audit(f"Conn: {c['proto']} {c['local']} → {c['remote']} ({c['state']}) geo={c['geo'] or '-'} proc={c['process']}")
    print(clr(f"\n  [✔] {len(found)} connections found.", C.GREEN))
    ask_export("Live Connections", found, [{"title": "Active Connections", "type": "table", "headers": ["Proto", "Local", "Remote", "State", "Geo-IP", "Process"],
                                            "rows": [[c["proto"], c["local"], c["remote"], c["state"], c["geo"], c["process"]] for c in found]}])
#  MODULE 2: RAW PACKET SNIFFER
