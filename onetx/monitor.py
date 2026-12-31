from __future__ import annotations

import time
from datetime import datetime

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .interfaces import ask_interface, check_interface, get_interface_stats
from .utils import human_size, number

def interface_monitor():
    clear()
    banner()
    print(section_header("INTERFACE MONITOR — Live Statistics", 75))
    print()

    iface = ask_interface()
    if not iface:
        return
    interval = number(input(clr("  [»] Refresh interval in seconds (default=2): ", C.CYAN)).strip(), 2.0, 0.2, 3600)

    print(clr(f"\n  [*] Monitoring {iface} every {interval}s — Ctrl+C to stop.\n", C.YELLOW))

    prev = get_interface_stats(iface)
    prev_time = time.time()

    try:
        while True:
            time.sleep(interval)
            if not check_interface(iface):
                print(clr(f"\n  [!] Interface {iface} is gone.", C.YELLOW))
                return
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
