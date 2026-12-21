from __future__ import annotations

import re
import subprocess
import threading

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG
from .geo import get_geo_ip
from .output import ask_export
from .utils import spinner_thread

def live_connections():
    clear()
    banner()
    print(section_header("LIVE CONNECTIONS — Geo-IP + Process Mapping", 75))
    print()

    connections = []
    col_w = [6, 26, 26, 13, 28, 18]
    header = (
        clr(f"  {'PROTO':<{col_w[0]}}", C.GRAY) +
        clr(f"{'LOCAL':<{col_w[1]}}", C.GRAY) +
        clr(f"{'REMOTE':<{col_w[2]}}", C.GRAY) +
        clr(f"{'STATE':<{col_w[3]}}", C.GRAY) +
        clr(f"{'GEO':<{col_w[4]}}", C.GRAY) +
        clr(f"{'PROCESS'}", C.GRAY)
    )
    print(header)
    print(clr("  " + "─" * 115, C.DIM))

    try:
        output = subprocess.check_output(
            ["ss", "-tunap"], text=True, stderr=subprocess.DEVNULL
        )
        lines = output.strip().split("\n")[1:]

        stop_ev = threading.Event()
        spin = threading.Thread(target=spinner_thread, args=(stop_ev, "Resolving Geo-IP"))
        spin.start()

        for line in lines:
            if not line.strip():
                continue
            parts = re.split(r"\s+", line.strip())
            if len(parts) < 5:
                continue

            proto  = parts[0]
            state  = parts[1] if parts[0] in ("tcp", "tcp6") else "UNCONN"
            local  = parts[4] if len(parts) > 4 else parts[3]
            remote = parts[5] if len(parts) > 5 else parts[4]

            if proto in ("udp", "udp6"):
                state  = "UNCONN"
                local  = parts[4] if len(parts) > 4 else "-"
                remote = parts[5] if len(parts) > 5 else "*:*"

            proc_raw = next((p for p in parts if "users:" in p), "Unknown")
            proc = re.search(r'"([^"]+)"', proc_raw)
            proc = proc.group(1) if proc else "kernel/system"

            def extract_ip(addr):
                m = re.match(r'\[?([:\da-fA-F\.]+)\]?:\d+', addr)
                return m.group(1) if m else addr.split(":")[0]

            local_ip  = extract_ip(local)
            remote_ip = extract_ip(remote)

            is_est = "ESTAB" in state
            geo = get_geo_ip(remote_ip) if is_est else "—"

            state_clr  = C.GREEN if is_est else (C.YELLOW if "LISTEN" in state else C.WHITE)
            proto_clr  = C.CYAN if "tcp" in proto else C.MAGENTA

            print(
                clr(f"  {proto:<{col_w[0]}}", proto_clr) +
                clr(f"{local:<{col_w[1]}}", C.CYAN) +
                clr(f"{remote:<{col_w[2]}}", C.TEAL) +
                clr(f"{state:<{col_w[3]}}", state_clr) +
                clr(f"{geo:<{col_w[4]}}", C.GREEN if is_est else C.GRAY) +
                clr(f"{proc}", C.WHITE)
            )

            connections.append({
                "proto": proto, "local": local, "remote": remote,
                "state": state, "geo": geo, "process": proc
            })

            if CONFIG.get("log_traffic"):
                audit(f"Conn: {proto} {local} → {remote} ({state}) geo={geo} proc={proc}")

        stop_ev.set()
        spin.join()

        print(clr(f"\n  [✔] {len(connections)} connections found.", C.GREEN))

        html_rows = [[c["proto"], c["local"], c["remote"], c["state"], c["geo"], c["process"]] for c in connections]
        html_sections = [{
            "title": "Active Connections",
            "type": "table",
            "headers": ["Proto", "Local", "Remote", "State", "Geo-IP", "Process"],
            "rows": html_rows
        }]

        ask_export(
            data_json=connections,
            lines_txt=[f"{c['proto']} {c['local']} → {c['remote']} [{c['state']}] {c['geo']} {c['process']}" for c in connections],
            html_title="Live Connections",
            html_sections=html_sections
        )

    except FileNotFoundError:
        print(clr("  [✘] 'ss' command not found. Install iproute2.", C.RED))
    except Exception as e:
        print(clr(f"  [✘] Error: {e}", C.RED))
        audit(f"live_connections error: {e}", "error")

# ─────────────────────────────────────────────
#  MODULE 2: RAW PACKET SNIFFER
# ─────────────────────────────────────────────
