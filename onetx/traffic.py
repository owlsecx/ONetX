from __future__ import annotations

import socket
import struct
import time
from collections import Counter

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG
from .interfaces import check_interface, list_interfaces
from .output import ask_export
from .utils import human_size

def traffic_analyzer():
    clear()
    banner()
    print(section_header("TRAFFIC ANALYZER — Real-time Protocol Statistics", 75))
    print()

    ifaces = list_interfaces()
    for i, iface in enumerate(ifaces, 1):
        print(f"  {clr(str(i), C.YELLOW)}.  {iface}")
    print()

    iface_inp = input(clr(f"  [»] Interface (default={CONFIG['interface']}): ", C.CYAN)).strip()
    if iface_inp.isdigit():
        idx = int(iface_inp) - 1
        iface = ifaces[idx] if 0 <= idx < len(ifaces) else CONFIG["interface"]
    elif iface_inp:
        iface = iface_inp
    else:
        iface = CONFIG["interface"]

    if not check_interface(iface):
        print(clr(f"\n  [✘] Interface '{iface}' not found.", C.RED))
        return

    dur_str = input(clr("  [»] Duration in seconds (default=30): ", C.CYAN)).strip()
    duration = int(dur_str) if dur_str.isdigit() else 30

    print(clr(f"\n  [*] Analyzing traffic on {iface} for {duration}s...", C.YELLOW))
    print(clr("  [!] Press Ctrl+C to stop early.", C.RED))
    print()

    proto_counts = Counter()
    proto_bytes  = Counter()
    src_ip_counts = Counter()
    dst_ip_counts = Counter()
    total_pkts = 0
    total_bytes_count = 0
    start = time.time()

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        sock.bind((iface, 0))
        sock.settimeout(0.5)

        def refresh_display():
            elapsed = time.time() - start
            rate = total_bytes_count / elapsed if elapsed > 0 else 0
            print(f"\r  {clr('Pkts:', C.CYAN)} {total_pkts:<8} "
                  f"{clr('Bytes:', C.CYAN)} {human_size(total_bytes_count):<12} "
                  f"{clr('Rate:', C.CYAN)} {human_size(rate)}/s  "
                  f"{clr('Top:', C.CYAN)} {', '.join(f'{k}:{v}' for k,v in proto_counts.most_common(3))}",
                  end="", flush=True)

        end_time = start + duration
        while time.time() < end_time:
            try:
                raw_pkt, _ = sock.recvfrom(65536)
                total_pkts += 1
                pkt_len = len(raw_pkt)
                total_bytes_count += pkt_len

                if len(raw_pkt) >= 14:
                    eth_type = struct.unpack("!H", raw_pkt[12:14])[0]
                    if eth_type == 0x0800 and len(raw_pkt) > 33:
                        ip_proto = raw_pkt[23]
                        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(ip_proto, f"IP({ip_proto})")
                        src_ip = socket.inet_ntoa(raw_pkt[26:30])
                        dst_ip = socket.inet_ntoa(raw_pkt[30:34])
                        src_ip_counts[src_ip] += 1
                        dst_ip_counts[dst_ip] += 1
                    elif eth_type == 0x0806:
                        proto_name = "ARP"
                    elif eth_type == 0x86DD:
                        proto_name = "IPv6"
                    else:
                        proto_name = "Other"
                    proto_counts[proto_name] += 1
                    proto_bytes[proto_name] += pkt_len

                if total_pkts % 10 == 0:
                    refresh_display()

            except socket.timeout:
                refresh_display()
                continue
            except KeyboardInterrupt:
                break

        sock.close()

    except PermissionError:
        print(clr("\n  [✘] Root required for raw socket.", C.RED))
        return
    except Exception as e:
        print(clr(f"\n  [✘] Error: {e}", C.RED))
        return

    elapsed = time.time() - start
    print()
    print()
    print(clr("  ┌─[ TRAFFIC ANALYSIS SUMMARY ]", C.CYAN, C.BOLD))
    print(f"  {clr('│', C.CYAN)}  {clr('Duration   :', C.YELLOW)} {elapsed:.1f}s")
    print(f"  {clr('│', C.CYAN)}  {clr('Total Pkts :', C.YELLOW)} {total_pkts}")
    print(f"  {clr('│', C.CYAN)}  {clr('Total Bytes:', C.YELLOW)} {human_size(total_bytes_count)}")
    print(f"  {clr('│', C.CYAN)}  {clr('Avg Rate   :', C.YELLOW)} {human_size(total_bytes_count/elapsed if elapsed else 0)}/s")
    print(clr("  │", C.CYAN))
    print(clr("  │  Protocol Breakdown:", C.YELLOW))
    for proto, count in proto_counts.most_common():
        pct = count / total_pkts * 100 if total_pkts else 0
        bar = "█" * int(pct / 2)
        print(f"  {clr('│', C.CYAN)}    {clr(proto, C.GREEN):<10} {count:<8} {human_size(proto_bytes[proto]):<12} "
              f"{clr(bar, C.CYAN)} {pct:.1f}%")
    print(clr("  │", C.CYAN))
    print(clr("  │  Top Source IPs:", C.YELLOW))
    for ip, cnt in src_ip_counts.most_common(5):
        print(f"  {clr('│', C.CYAN)}    {clr(ip, C.TEAL):<22} {cnt} packets")
    print(clr("  │", C.CYAN))
    print(clr("  │  Top Destination IPs:", C.YELLOW))
    for ip, cnt in dst_ip_counts.most_common(5):
        print(f"  {clr('│', C.CYAN)}    {clr(ip, C.TEAL):<22} {cnt} packets")
    print(clr("  └" + "─" * 60, C.CYAN))

    audit(f"Traffic analysis: {iface} | duration={elapsed:.1f}s | pkts={total_pkts} | bytes={human_size(total_bytes_count)}")

    summary_data = {
        "interface": iface, "duration_s": round(elapsed, 2),
        "total_packets": total_pkts, "total_bytes": total_bytes_count,
        "protocols": dict(proto_counts), "proto_bytes": dict(proto_bytes),
        "top_src": dict(src_ip_counts.most_common(10)),
        "top_dst": dict(dst_ip_counts.most_common(10)),
    }

    html_sections = [
        {
            "title": "Traffic Summary",
            "type": "kv",
            "pairs": [
                ("Interface", iface), ("Duration", f"{elapsed:.1f}s"),
                ("Total Packets", str(total_pkts)),
                ("Total Bytes", human_size(total_bytes_count)),
                ("Avg Rate", f"{human_size(total_bytes_count/elapsed if elapsed else 0)}/s"),
            ]
        },
        {
            "title": "Protocol Distribution",
            "type": "table",
            "headers": ["Protocol", "Packets", "Bytes", "%"],
            "rows": [[p, c, human_size(proto_bytes[p]), f"{c/total_pkts*100:.1f}%"]
                     for p, c in proto_counts.most_common()]
        },
        {
            "title": "Top Source IPs",
            "type": "table",
            "headers": ["IP", "Packets"],
            "rows": [[ip, cnt] for ip, cnt in src_ip_counts.most_common(10)]
        },
    ]

    ask_export(
        data_json=summary_data,
        html_title="Traffic Analysis",
        html_sections=html_sections
    )

# ─────────────────────────────────────────────
#  MODULE 8: PACKET DECODER
# ─────────────────────────────────────────────
