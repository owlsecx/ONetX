from __future__ import annotations

import socket
import time
from typing import Iterator, Tuple

def open_raw(iface: str) -> socket.socket:
    """All packets of an interface; PermissionError without root."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((iface, 0))
    s.settimeout(0.5)
    return s

def packets(sock: socket.socket, seconds: float = 0) -> Iterator[Tuple[float, bytes]]:
    """(time, bytes); an empty one twice a second while nothing comes. On the
    loopback interface every packet is seen going and coming: it counts once."""
    end = time.monotonic() + seconds if seconds else None
    while end is None or time.monotonic() < end:
        try:
            raw, address = sock.recvfrom(262144)
        except socket.timeout:
            yield time.time(), b""
            continue
        if address[2] == socket.PACKET_OUTGOING and address[0] == "lo":
            continue
        yield time.time(), raw
