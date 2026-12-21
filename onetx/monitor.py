from __future__ import annotations

import time
from datetime import datetime

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG
from .interfaces import check_interface, get_interface_stats, list_interfaces
from .utils import human_size

def interface_monitor():
    clear()
    banner()
    print(section_header("INTERFACE MONITOR — Live Statistics", 75))
    print()

    ifaces = list_interfaces()
    for i, iface in enumerate(ifaces, 1):
        status = clr("UP", C.GREEN) if check_interface(iface) else clr("DOWN", C.RED)
        print(f"  {clr(str(i), C.YELLOW)}.  {iface:<20} [{status}]")
    print()

    iface_inp = input(clr(f"  [»] Interface to monitor (default={CONFIG['interface']}): ", C.CYAN)).strip()
    if iface_inp.isdigit():
        idx = int(iface_inp) - 1
        iface = ifaces[idx] if 0 <= idx < len(ifaces) else CONFIG["interface"]
    else:
        iface = iface_inp or CONFIG["interface"]

    if not check_interface(iface):
        print(clr(f"\n  [✘] Interface '{iface}' not found.", C.RED))
        return

    interval_str = input(clr("  [»] Refresh interval in seconds (default=2): ", C.CYAN)).strip()
    interval = float(interval_str) if interval_str.replace(".", "", 1).isdigit() else 2.0

    print(clr(f"\n  [*] Monitoring {iface} every {interval}s — Ctrl+C to stop.\n", C.YELLOW))

    prev = get_interface_stats(iface)
    prev_time = time.time()

    try:
        while True:
            time.sleep(interval)
            cur = get_interface_stats(iface)
            cur_time = time.time()
            dt = cur_time - prev_time

            rx_rate = (cur["rx_bytes"] - prev["rx_bytes"]) / dt
            tx_rate = (cur["tx_bytes"] - prev["tx_bytes"]) / dt

            clear()
            banner()
            print(section_header(f"INTERFACE MONITOR — {iface}", 75))
            print()
            print(f"  {clr('Timestamp  :', C.GRAY)} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print()
            print(f"  {clr('RX Bytes   :', C.CYAN)} {human_size(cur['rx_bytes']):<16}  {clr('RX Rate:', C.CYAN)} {clr(human_size(rx_rate)+'/s', C.GREEN)}")
            print(f"  {clr('TX Bytes   :', C.CYAN)} {human_size(cur['tx_bytes']):<16}  {clr('TX Rate:', C.CYAN)} {clr(human_size(tx_rate)+'/s', C.YELLOW)}")
            print()
            print(f"  {clr('RX Packets :', C.CYAN)} {cur['rx_packets']:<16}  {clr('TX Packets:', C.CYAN)} {cur['tx_packets']}")
            print(f"  {clr('RX Errors  :', C.RED if cur['rx_errors'] else C.GRAY)} {cur['rx_errors']:<16}  {clr('TX Errors :', C.RED if cur['tx_errors'] else C.GRAY)} {cur['tx_errors']}")
            print(f"  {clr('RX Dropped :', C.RED if cur['rx_dropped'] else C.GRAY)} {cur['rx_dropped']:<16}  {clr('TX Dropped:', C.RED if cur['tx_dropped'] else C.GRAY)} {cur['tx_dropped']}")

            # Rate bar
            max_rate = 125_000_000  # 1 Gbps in bytes/s
            rx_pct = min(int(rx_rate / max_rate * 40), 40)
            tx_pct = min(int(tx_rate / max_rate * 40), 40)
            print()
            print(f"  {clr('RX', C.CYAN)} [{clr('█' * rx_pct, C.GREEN)}{clr('░' * (40 - rx_pct), C.DIM)}] {clr(human_size(rx_rate)+'/s', C.GREEN)}")
            print(f"  {clr('TX', C.YELLOW)} [{clr('█' * tx_pct, C.YELLOW)}{clr('░' * (40 - tx_pct), C.DIM)}] {clr(human_size(tx_rate)+'/s', C.YELLOW)}")
            print()
            print(clr("  [Ctrl+C to exit monitor]", C.DIM))

            prev = cur
            prev_time = cur_time

    except KeyboardInterrupt:
        print(clr("\n\n  [✔] Monitor stopped.", C.GREEN))
        audit(f"Interface monitor: {iface}")

# ─────────────────────────────────────────────
#  MODULE 10: FORENSIC REPORT GENERATOR
# ─────────────────────────────────────────────
