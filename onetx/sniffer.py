from __future__ import annotations

import hashlib
import os
import struct
import time
from collections import Counter

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG, ensure_output_dir, free_path, open_private, safe_outdir
from .interfaces import ask_interface
from .packets import decode
from .rawsocket import open_raw, packets
from .utils import Progress, human_size, number

def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def raw_packet_sniffer():
    clear()
    banner()
    print(section_header("RAW PACKET SNIFFER — PCAP Capture with SHA256", 75))
    print()
    iface = ask_interface()
    if not iface:
        return
    limit = number(input(clr(f"  [»] Max packets (default={CONFIG['max_sniff_packets']}): ", C.CYAN)).strip(), CONFIG["max_sniff_packets"], 1, 100_000_000)
    print(clr(f"\n  [*] Output directory: {CONFIG['pcap_dir']}", C.GRAY))
    try:
        out_dir = ensure_output_dir()
        if input(clr("  [»] Change output directory for this capture? (y/N): ", C.CYAN)).strip().lower() == "y":
            wanted  = input(clr("  [»] Enter path: ", C.CYAN)).strip()
            other   = safe_outdir(wanted)
            if not other:
                print(clr(f"  [✘] {wanted} cannot be used.", C.RED))
                return
            out_dir = other
        sock = open_raw(iface)
    except PermissionError:
        print(clr("\n  [✘] Raw sockets require root privileges.", C.RED))
        return
    except OSError as e:
        print(clr(f"\n  [✘] {e}", C.RED))
        return

    path = free_path(out_dir, f"capture_{time.strftime('%Y%m%d_%H%M%S')}", ".pcap")
    print(clr(f"\n  [*] Sniffing on {iface} — max {limit} packets", C.YELLOW))
    print(clr("  [!] Press Ctrl+C to stop early.", C.RED))
    print()
    names: Counter = Counter()
    count = total = 0
    problem = ""
    try:
        with sock, open_private(path, "wb") as f, Progress("Capturing", limit) as bar:
            f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            try:
                for when, raw in packets(sock):
                    if not raw:
                        bar.show(human_size(total))
                        continue
                    f.write(struct.pack("<IIII", int(when), int(when % 1 * 1_000_000), len(raw), len(raw)) + raw)
                    names[decode(raw)["name"]] += 1
                    count += 1
                    total += len(raw)
                    bar.add(f"{human_size(total)}  " + "  ".join(f"{k}:{v}" for k, v in names.most_common(3)))
                    if count >= limit:
                        break
            except KeyboardInterrupt:           # what was captured is kept and sealed
                pass
    except OSError as e:
        problem = str(e)
    if problem:
        print(clr(f"\n  [✘] Capture stopped: {problem}", C.RED))
        audit(f"sniffer error: {problem}", "error")
    try:
        sha, size = file_sha256(path), os.path.getsize(path)
        with open_private(path + ".sha256") as f:
            f.write(f"{sha}  {os.path.basename(path)}\n")
    except OSError as e:
        print(clr(f"\n  [✘] {e}", C.RED))
        return
    print(clr("  ┌─[ CAPTURE SUMMARY ]", C.GREEN))
    for key, value in (("File", path), ("Packets", count), ("Size", human_size(size)), ("SHA256", sha), ("Protocols", ", ".join(f"{k}:{v}" for k, v in names.most_common()) or "none")):
        print(f"  {clr('│', C.GREEN)}  {clr(f'{key:<10}:', C.CYAN)} {value}")
    print(clr("  └" + "─" * 60, C.GREEN))
    print(clr(f"\n  [✔] Integrity file → {path}.sha256", C.GREEN))
    audit(f"PCAP: {path} | pkts={count} | size={human_size(size)} | SHA256={sha}")
#  MODULE 3: DNS RESOLVER
