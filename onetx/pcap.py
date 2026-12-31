from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Tuple

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .output import ask_export
from .packets import LINKS, CaptureError, read_capture
from .sniffer import file_sha256
from .summary import Traffic
from .utils import human_size

def analyse_pcap(path: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Traffic]:
    """(data, sections of a report, counts). Raises OSError or CaptureError."""
    seen, notes, times, unknown = Traffic(), [], [0.0, 0.0], {}
    with open(path, "rb") as f:
        for link, when, wire, raw in read_capture(f, notes):
            if link not in LINKS:
                unknown[link] = unknown.get(link, 0) + 1
            seen.add(raw, link, wire)
            if when:
                times = [min(times[0] or when, when), max(times[1], when)]
    notes += [f"{n} packets of the link type {link} are only counted: their layout is not known here" for link, n in unknown.items()]
    show = lambda t: time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t)) if t else "unknown"
    data = {"file": path, "size": os.path.getsize(path), "sha256": file_sha256(path), "first_packet": show(times[0]), "last_packet": show(times[1]), "notes": notes, **seen.data()}
    pairs = [("File", path), ("Size", human_size(data["size"])), ("SHA256", data["sha256"]), ("Packets", seen.packets), ("Bytes on the wire", human_size(seen.bytes)),
             ("First packet", data["first_packet"]), ("Last packet", data["last_packet"])] + [("Note", n) for n in notes]
    return data, [{"title": "Capture", "type": "kv", "pairs": pairs}] + seen.sections(), seen

def show_pcap(path: str):
    """(data, sections) after printing them, None after an error."""
    try:
        data, sections, seen = analyse_pcap(path)
    except (OSError, CaptureError) as e:
        print(clr(f"  [✘] {path}: {getattr(e, 'strerror', None) or e}", C.RED))
        return None
    print(clr("  ┌─[ OFFLINE PCAP SUMMARY ]", C.GREEN))
    for k, v in sections[0]["pairs"]:
        print(f"  {clr(f'{k:<18}:', C.YELLOW if k == 'Note' else C.CYAN)} {v}")
    seen.show()
    audit(f"Offline PCAP: {path} | pkts={seen.packets} | sha256={data['sha256']}")
    return data, sections

def offline_pcap_analyzer():
    """Analyse an existing capture without a live one."""
    clear()
    banner()
    print(section_header("OFFLINE PCAP ANALYZER — pcap and pcapng", 75))
    print()
    path = input(clr("  [»] PCAP path: ", C.CYAN)).strip()
    if not path:
        return
    shown = show_pcap(os.path.realpath(os.path.expanduser(path)))
    if shown:
        ask_export("Offline PCAP Analysis", *shown)
