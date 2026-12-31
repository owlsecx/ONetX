from __future__ import annotations

import time

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .interfaces import ask_interface
from .output import ask_export
from .rawsocket import open_raw, packets
from .summary import Traffic
from .utils import Progress, human_size, number

def traffic_analyzer():
    clear()
    banner()
    print(section_header("TRAFFIC ANALYZER — Real-time Protocol Statistics", 75))
    print()
    iface = ask_interface()
    if not iface:
        return
    duration = number(input(clr("  [»] Duration in seconds (default=30): ", C.CYAN)).strip(), 30, 1, 86400)
    print(clr(f"\n  [*] Analyzing traffic on {iface} for {duration}s...", C.YELLOW))
    print(clr("  [!] Press Ctrl+C to stop early.\n", C.RED))
    seen, start = Traffic(), time.time()
    try:
        with open_raw(iface) as sock, Progress("Traffic") as bar:
            try:
                for _, raw in packets(sock, duration):
                    if raw:
                        seen.add(raw)
                    bar.show(f"{time.time() - start:.0f}s  {seen.packets} packets  {human_size(seen.bytes)}  " + "  ".join(f"{k}:{v}" for k, v in seen.protocols.most_common(3)))
            except KeyboardInterrupt:           # what was counted is shown
                pass
    except PermissionError:
        print(clr("\n  [✘] Root required for raw socket.", C.RED))
        return
    except OSError as e:
        print(clr(f"\n  [✘] Error: {e}", C.RED))
        return
    elapsed = max(time.time() - start, 0.001)
    pairs = [("Interface", iface), ("Duration", f"{elapsed:.1f}s"), ("Packets", seen.packets), ("Bytes", human_size(seen.bytes)), ("Average", f"{human_size(seen.bytes / elapsed)}/s")]
    print(clr("  ┌─[ TRAFFIC ANALYSIS SUMMARY ]", C.CYAN, C.BOLD))
    for k, v in pairs:
        print(f"  {clr(f'{k:<11}:', C.YELLOW)} {v}")
    seen.show()
    audit(f"Traffic analysis: {iface} | duration={elapsed:.1f}s | pkts={seen.packets} | bytes={seen.bytes}")
    ask_export("Traffic Analysis", {"interface": iface, "duration_s": round(elapsed, 2), **seen.data()}, [{"title": "Summary", "type": "kv", "pairs": pairs}] + seen.sections())
#  MODULE 8: PACKET DECODER
