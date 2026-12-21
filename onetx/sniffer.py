from __future__ import annotations

import hashlib
import os
import socket
import struct
import time
from collections import Counter
from tqdm import tqdm

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG, ensure_output_dir, safe_outdir
from .interfaces import check_interface, list_interfaces
from .utils import human_size

def raw_packet_sniffer():
    clear()
    banner()
    print(section_header("RAW PACKET SNIFFER — PCAP Capture with SHA256", 75))
    print()

    ifaces = list_interfaces()
    print(clr("  Available interfaces:", C.CYAN))
    for i, iface in enumerate(ifaces, 1):
        status = clr("UP", C.GREEN) if check_interface(iface) else clr("DOWN", C.RED)
        print(f"    {clr(str(i), C.YELLOW)}.  {iface:<15} [{status}]")
    print()

    iface_input = input(clr(f"  [»] Interface (default={CONFIG['interface']}): ", C.CYAN)).strip()
    if not iface_input:
        iface = CONFIG["interface"]
    elif iface_input.isdigit():
        idx = int(iface_input) - 1
        iface = ifaces[idx] if 0 <= idx < len(ifaces) else CONFIG["interface"]
    else:
        iface = iface_input

    if not check_interface(iface):
        print(clr(f"\n  [✘] Interface '{iface}' not found or down.", C.RED))
        return

    max_str = input(clr(f"  [»] Max packets (default={CONFIG['max_sniff_packets']}): ", C.CYAN)).strip()
    max_pkts = int(max_str) if max_str.isdigit() else CONFIG["max_sniff_packets"]

    print(clr(f"\n  [*] Output directory: {CONFIG['pcap_dir']}", C.GRAY))
    change = input(clr("  [»] Change output directory for this capture? (y/N): ", C.CYAN)).strip().lower()
    if change == "y":
        new_dir = input(clr("  [»] Enter path: ", C.CYAN)).strip()
        out_dir = safe_outdir(new_dir)
        if not out_dir:
            print(clr("  [✘] Unsafe path — using default.", C.RED))
            out_dir = ensure_output_dir()
    else:
        out_dir = ensure_output_dir()

    pcap_path = os.path.join(out_dir, f"capture_{int(time.time())}.pcap")

    print(clr(f"\n  [*] Sniffing on {iface} — max {max_pkts} packets", C.YELLOW))
    print(clr("  [!] Press Ctrl+C to stop early.", C.RED))
    print()

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        sock.bind((iface, 0))
        sock.settimeout(1.0)

        proto_counter = Counter()
        count = 0
        total_bytes = 0

        with open(pcap_path, "wb") as f:
            # Global PCAP header
            f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

            with tqdm(
                total=max_pkts,
                desc=clr("  Capturing", C.CYAN),
                unit="pkt",
                bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}]",
                ncols=70
            ) as pbar:
                while count < max_pkts:
                    try:
                        raw_pkt, _ = sock.recvfrom(65536)
                        pkt_len = len(raw_pkt)
                        total_bytes += pkt_len

                        now = time.time()
                        ts_sec  = int(now)
                        ts_usec = int((now - ts_sec) * 1_000_000)
                        f.write(struct.pack('<IIII', ts_sec, ts_usec, pkt_len, pkt_len))
                        f.write(raw_pkt)

                        # Detect protocol
                        if len(raw_pkt) > 23:
                            eth_type = struct.unpack("!H", raw_pkt[12:14])[0]
                            if eth_type == 0x0800 and len(raw_pkt) > 23:
                                ip_proto = raw_pkt[23]
                                proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(ip_proto, f"IP({ip_proto})")
                            elif eth_type == 0x0806:
                                proto_name = "ARP"
                            elif eth_type == 0x86DD:
                                proto_name = "IPv6"
                            else:
                                proto_name = f"ETH({eth_type:#06x})"
                            proto_counter[proto_name] += 1

                        count += 1
                        pbar.update(1)

                        if count % 50 == 0:
                            summary = "  ".join(f"{k}:{v}" for k, v in proto_counter.most_common(3))
                            pbar.set_postfix_str(f"{human_size(total_bytes)} | {summary}")

                    except socket.timeout:
                        continue
                    except KeyboardInterrupt:
                        break

        sock.close()

        sha256 = hashlib.sha256(open(pcap_path, "rb").read()).hexdigest()
        file_sz = os.path.getsize(pcap_path)

        print()
        print(clr("  ┌─[ CAPTURE SUMMARY ]", C.GREEN))
        print(f"  {clr('│', C.GREEN)}  {clr('File    :', C.CYAN)}  {pcap_path}")
        print(f"  {clr('│', C.GREEN)}  {clr('Packets :', C.CYAN)}  {count}")
        print(f"  {clr('│', C.GREEN)}  {clr('Size    :', C.CYAN)}  {human_size(file_sz)}")
        print(f"  {clr('│', C.GREEN)}  {clr('SHA256  :', C.CYAN)}  {sha256}")
        print(f"  {clr('│', C.GREEN)}  {clr('Protocols:', C.CYAN)} {', '.join(f'{k}:{v}' for k,v in proto_counter.most_common())}")
        print(clr("  └" + "─" * 60, C.GREEN))

        audit(f"PCAP: {pcap_path} | pkts={count} | size={human_size(file_sz)} | SHA256={sha256}")

        integrity_path = pcap_path + ".sha256"
        with open(integrity_path, "w") as f:
            f.write(f"{sha256}  {os.path.basename(pcap_path)}\n")
        print(clr(f"\n  [✔] Integrity file → {integrity_path}", C.GREEN))

    except PermissionError:
        print(clr("\n  [✘] Raw sockets require root privileges.", C.RED))
    except Exception as e:
        print(clr(f"\n  [✘] Sniffer error: {e}", C.RED))
        audit(f"sniffer error: {e}", "error")

# ─────────────────────────────────────────────
#  MODULE 3: DNS RESOLVER
# ─────────────────────────────────────────────
