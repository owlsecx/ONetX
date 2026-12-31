from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from .colours import C, cell, clr
from .packets import decode
from .utils import human_size

class Traffic:
    """Counts what packets are, whoever they come from: a capture or the wire."""

    def __init__(self) -> None:
        self.packets = self.bytes = 0
        self.protocols: Counter = Counter()
        self.protocol_bytes: Counter = Counter()
        self.sources: Counter = Counter()
        self.targets: Counter = Counter()
        self.ports: Counter = Counter()

    def add(self, raw: bytes, link: int = 1, wire: int = 0) -> None:
        p, size = decode(raw, link), wire or len(raw)
        self.packets += 1
        self.bytes   += size
        self.protocols[p["name"]] += 1
        self.protocol_bytes[p["name"]] += size
        if "ip" in p:
            self.sources[p["ip"]["src"]] += 1
            self.targets[p["ip"]["dst"]] += 1
        for kind in ("tcp", "udp"):
            if kind in p:
                # the lower number is the service, the higher one the client's own port
                self.ports[f"{min(p[kind]['sport'], p[kind]['dport'])}/{kind}"] += 1

    def data(self) -> Dict[str, Any]:
        return {"total_packets": self.packets, "total_bytes": self.bytes, "protocols": dict(self.protocols.most_common()), "protocol_bytes": dict(self.protocol_bytes.most_common()),
                "sources": dict(self.sources.most_common()), "destinations": dict(self.targets.most_common()), "services": dict(self.ports.most_common())}

    def sections(self) -> List[Dict[str, Any]]:
        def table(title: str, head: str, counter: Counter) -> Dict[str, Any]:
            return {"title": title, "type": "table", "headers": [head, "Packets"], "rows": [[k, v] for k, v in counter.most_common()]}
        return [{"title": "Protocols", "type": "table", "headers": ["Protocol", "Packets", "Bytes", "%"],
                 "rows": [[k, v, human_size(self.protocol_bytes[k]), f"{v / self.packets * 100:.1f}"] for k, v in self.protocols.most_common()]},
                table("Services", "Port", self.ports), table("Source addresses", "Address", self.sources), table("Destination addresses", "Address", self.targets)]

    def show(self) -> None:
        for name, n in self.protocols.most_common(12):
            share = n / self.packets * 100
            print("    " + cell(name, 14, C.GREEN) + cell(n, 10) + cell(human_size(self.protocol_bytes[name]), 12) + clr("█" * int(share / 4), C.CYAN) + f" {share:.1f}%")
        for title, counter in (("Services", self.ports), ("Sources", self.sources), ("Destinations", self.targets)):
            print(clr(f"  {title}:", C.YELLOW))
            for key, n in counter.most_common(8):
                print("    " + cell(key, 42, C.TEAL) + f"{n} packets")
            if len(counter) > 8:
                print(clr(f"    … {len(counter) - 8} more in an export", C.DIM))
