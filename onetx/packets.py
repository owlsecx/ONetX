from __future__ import annotations

import ipaddress
import struct
from typing import Any, BinaryIO, Dict, Iterator, List, Tuple

PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}

_FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")

ETHERNET = 1

def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)

def _transport(proto: int, data: bytes, out: Dict[str, Any]) -> None:
    if proto == 6 and len(data) >= 20:
        sport, dport, seq, ack = struct.unpack_from("!HHII", data)
        out["tcp"] = {"sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": " ".join(n for i, n in enumerate(_FLAGS) if data[13] & 1 << i)}
    elif proto == 17 and len(data) >= 8:
        sport, dport, length = struct.unpack_from("!HHH", data)
        out["udp"] = {"sport": sport, "dport": dport, "length": length}
    elif proto in (1, 58) and len(data) >= 4:
        out["icmp"] = {"type": data[0], "code": data[1], "checksum": struct.unpack_from("!H", data, 2)[0]}

def _network(kind: int, data: bytes, out: Dict[str, Any]) -> None:
    """kind: the EtherType"""
    if kind == 0x0800 and len(data) >= 20 and data[0] >> 4 == 4:
        size, total, proto = (data[0] & 15) * 4, struct.unpack_from("!H", data, 2)[0], data[9]
        later = struct.unpack_from("!H", data, 6)[0] & 0x1FFF
        out["ip"] = {"version": 4, "src": str(ipaddress.IPv4Address(data[12:16])), "dst": str(ipaddress.IPv4Address(data[16:20])), "proto": proto, "ttl": data[8], "total_len": total}
        out["name"] = PROTOCOLS.get(proto, f"IP({proto})")
        if later:                               # only the first fragment has the ports
            out["ip"]["fragment"] = later * 8
        else:
            _transport(proto, data[size:total or None], out)
    elif kind == 0x86DD and len(data) >= 40 and data[0] >> 4 == 6:
        proto, at, first = data[6], 40, True
        while proto in (0, 43, 44, 60) and at + 8 <= len(data):     # extension headers
            first = first and not (proto == 44 and struct.unpack_from("!H", data, at + 2)[0] & 0xFFF8)
            proto, at = data[at], at + (8 if proto == 44 else (data[at + 1] + 1) * 8)
        out["ip"] = {"version": 6, "src": str(ipaddress.IPv6Address(data[8:24])), "dst": str(ipaddress.IPv6Address(data[24:40])), "proto": proto, "ttl": data[7],
                     "total_len": struct.unpack_from("!H", data, 4)[0] + 40}
        out["name"] = PROTOCOLS.get(proto, f"IP({proto})")
        if first:
            _transport(proto, data[at:], out)
    elif kind == 0x0806 and len(data) >= 28:
        op = struct.unpack_from("!H", data, 6)[0]
        out["arp"] = {"operation": {1: "Request", 2: "Reply"}.get(op, f"Operation {op}"), "sender_mac": _mac(data[8:14]),
                      "sender_ip": str(ipaddress.IPv4Address(data[14:18])), "target_ip": str(ipaddress.IPv4Address(data[24:28]))}
        out["name"] = "ARP"

def decode(raw: bytes, link: int = ETHERNET) -> Dict[str, Any]:
    """Layers of a packet; "name" is always there."""
    out: Dict[str, Any] = {"name": "other", "bytes": len(raw)}
    kind, data = 0, b""
    if link == ETHERNET and len(raw) >= 14:
        kind, data = struct.unpack_from("!H", raw, 12)[0], raw[14:]
        out["ethernet"] = {"dst_mac": _mac(raw[:6]), "src_mac": _mac(raw[6:12]), "type": f"0x{kind:04x}"}
        while kind in (0x8100, 0x88A8) and len(data) >= 4:          # VLAN tags
            tag, kind = struct.unpack_from("!HH", data)
            out["ethernet"].setdefault("vlan", []).append(tag & 0x0FFF)
            data = data[4:]
    elif link in (12, 14, 101, 228, 229) and raw:   # bare IP
        kind, data = (0x0800 if raw[0] >> 4 == 4 else 0x86DD), raw
    elif link == 113 and len(raw) >= 16:            # Linux "any"
        kind, data = struct.unpack_from("!H", raw, 14)[0], raw[16:]
    elif link == 276 and len(raw) >= 20:
        kind, data = struct.unpack_from("!H", raw, 0)[0], raw[20:]
    elif link in (0, 108) and len(raw) >= 4:        # BSD loopback, in the byte order of that computer
        family = min(struct.unpack("<I", raw[:4])[0], struct.unpack(">I", raw[:4])[0])
        kind, data = (0x0800 if family == 2 else 0x86DD), raw[4:]
    _network(kind, data, out)
    if out["name"] == "other" and kind:
        out["name"] = {0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoE", 0x8864: "PPPoE"}.get(kind, f"ETH(0x{kind:04x})" if kind >= 0x600 else "802.3")
    return out

LINKS = {0, ETHERNET, 12, 14, 101, 108, 113, 228, 229, 276}

class CaptureError(Exception):
    """The file is no capture this program can read."""

def read_capture(f: BinaryIO, notes: List[str]) -> Iterator[Tuple[int, float, int, bytes]]:
    """(link type, time, length on the wire, bytes) of every packet of a pcap or
    pcapng file. What is damaged is told in notes."""
    head = f.read(4)
    if head == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(f, notes)
        return
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(head)
    rest  = f.read(20)
    if order is None or len(rest) < 20:
        raise CaptureError("no pcap or pcapng file")
    unit = 1e-9 if head in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
    link = struct.unpack(order + "I", rest[16:20])[0] & 0x0FFFFFFF
    while True:
        head = f.read(16)
        if not head:
            return
        if len(head) == 16:
            sec, part, size, wire = struct.unpack(order + "IIII", head)
            raw = f.read(size) if size <= 262144 * 4 else b""
            if len(raw) == size:
                yield link, sec + part * unit, wire, raw
                continue
        notes.append("the file ends in the middle of a packet or is damaged there: the rest is not counted")
        return

def _pcapng(f: BinaryIO, notes: List[str]) -> Iterator[Tuple[int, float, int, bytes]]:
    order, links, units = "<", [], []
    f.seek(0)
    while True:
        head = f.read(8)
        if not head:
            return
        kind = struct.unpack(order + "I", head[:4])[0] if len(head) == 8 else 0
        if kind == 0x0A0D0D0A:                  # a new section says its byte order itself
            magic = f.read(4)
            order = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">"
            size  = struct.unpack(order + "I", head[4:])[0]
            links, units, body = [], [], magic + f.read(max(size - 12, 0))
        else:
            size = struct.unpack(order + "I", head[4:])[0] if len(head) == 8 else 0
            body = f.read(size - 8) if 12 <= size <= 1 << 26 else b""
        if size < 12 or len(body) != size - 8:
            notes.append("the file ends in the middle of a block or is damaged there: the rest is not counted")
            return
        if kind == 1 and len(body) >= 8:
            links.append(struct.unpack_from(order + "H", body)[0])
            unit, at = 1e-6, 8
            while at + 4 <= len(body) - 4:      # options; 9 is the unit of the times
                code, length = struct.unpack_from(order + "HH", body, at)
                if code == 0:
                    break
                if code == 9 and length:
                    unit = 2.0 ** -(body[at + 4] & 127) if body[at + 4] & 128 else 10.0 ** -body[at + 4]
                at += 4 + (length + 3) // 4 * 4
            units.append(unit)
        elif kind == 6 and len(body) >= 24:
            iface, high, low, size, wire = struct.unpack_from(order + "IIIII", body)
            if iface < len(links):
                yield links[iface], ((high << 32) + low) * units[iface], wire, body[20:20 + size]
        elif kind == 3 and links and len(body) >= 8:
            wire = struct.unpack_from(order + "I", body)[0]
            yield links[0], 0.0, wire, body[4:4 + min(wire, len(body) - 8)]
