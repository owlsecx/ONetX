from __future__ import annotations

import hashlib
import os
import socket
import struct
from collections import Counter

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .output import ask_export
from .utils import human_size

def offline_pcap_analyzer():
    """Analyse an existing PCAP without live capture (sandbox-safe)."""
    clear()
    banner()
    print(section_header("OFFLINE PCAP ANALYZER — Forensic Replay (v1.0)", 75))
    print()
    path = input(clr("  [»] PCAP path: ", C.CYAN)).strip()
    if not path:
        return
    path = os.path.realpath(os.path.expanduser(path))
    if "\x00" in path or not os.path.isfile(path):
        print(clr("  [✘] File not found or unsafe path.", C.RED))
        return
    # Size guard
    sz = os.path.getsize(path)
    if sz > 512 * 1024 * 1024:
        print(clr("  [✘] File exceeds 512 MB safety limit.", C.RED))
        return
    print(clr(f"\n  [*] Reading {path} ({human_size(sz)})", C.YELLOW))

    proto_counter = Counter()
    talkers = Counter()
    ports = Counter()
    count = 0
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
            if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                             b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
                # Try pcapng or still parse as raw-ish
                print(clr("  [!] Unrecognised magic — attempting little-endian PCAP parse.", C.YELLOW))
            # Rewind and skip global header if classic PCAP
            f.seek(0)
            hdr = f.read(24)
            if len(hdr) < 24:
                print(clr("  [✘] Truncated PCAP header.", C.RED)); return
            # Detect endian
            magic_i = struct.unpack("<I", hdr[:4])[0]
            endian = "<" if magic_i in (0xa1b2c3d4, 0xa1b23c4d) else ">"
            while True:
                ph = f.read(16)
                if len(ph) < 16:
                    break
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", ph)
                raw = f.read(incl_len)
                if len(raw) < incl_len:
                    break
                count += 1
                if len(raw) > 23:
                    eth_type = struct.unpack("!H", raw[12:14])[0]
                    if eth_type == 0x0800 and len(raw) >= 34:
                        src = socket.inet_ntoa(raw[26:30])
                        dst = socket.inet_ntoa(raw[30:34])
                        talkers[src] += 1
                        talkers[dst] += 1
                        ip_proto = raw[23]
                        ihl = (raw[14] & 0x0F) * 4
                        if ip_proto == 6:
                            proto_counter["TCP"] += 1
                            if len(raw) >= 14 + ihl + 4:
                                sport, dport = struct.unpack("!HH", raw[14+ihl:14+ihl+4])
                                ports[dport] += 1
                        elif ip_proto == 17:
                            proto_counter["UDP"] += 1
                            if len(raw) >= 14 + ihl + 4:
                                sport, dport = struct.unpack("!HH", raw[14+ihl:14+ihl+4])
                                ports[dport] += 1
                        elif ip_proto == 1:
                            proto_counter["ICMP"] += 1
                        else:
                            proto_counter[f"IP({ip_proto})"] += 1
                    elif eth_type == 0x0806:
                        proto_counter["ARP"] += 1
                    elif eth_type == 0x86DD:
                        proto_counter["IPv6"] += 1
                    else:
                        proto_counter[f"ETH({eth_type:#06x})"] += 1
    except Exception as e:
        print(clr(f"  [✘] Parse error: {e}", C.RED))
        return

    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    print()
    print(clr("  ┌─[ OFFLINE PCAP SUMMARY ]", C.GREEN))
    print(f"  {clr('│', C.GREEN)}  Packets : {count}")
    print(f"  {clr('│', C.GREEN)}  Size    : {human_size(sz)}")
    print(f"  {clr('│', C.GREEN)}  SHA256  : {sha}")
    print(f"  {clr('│', C.GREEN)}  Protos  : {', '.join(f'{k}:{v}' for k,v in proto_counter.most_common())}")
    print(f"  {clr('│', C.GREEN)}  Top IPs : {', '.join(f'{k}({v})' for k,v in talkers.most_common(5))}")
    print(f"  {clr('│', C.GREEN)}  Top ports: {', '.join(f'{k}({v})' for k,v in ports.most_common(8))}")
    print(clr("  └" + "─" * 60, C.GREEN))
    audit(f"Offline PCAP: {path} | pkts={count} | sha256={sha}")

    ask_export(
        data_json={
            "file": path, "packets": count, "size": sz, "sha256": sha,
            "protocols": dict(proto_counter), "top_ips": talkers.most_common(20),
            "top_ports": ports.most_common(20),
        },
        lines_txt=[
            f"File: {path}", f"Packets: {count}", f"SHA256: {sha}",
            f"Protocols: {dict(proto_counter)}",
        ],
        html_title="Offline PCAP Analysis",
        html_sections=[{
            "title": "Protocol Breakdown",
            "type": "table",
            "headers": ["Protocol", "Count"],
            "rows": [[k, v] for k, v in proto_counter.most_common()],
        }],
    )
