from __future__ import annotations

import ipaddress
import sys
import time
from datetime import datetime

from .colours import C, clr, plain

def timestamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def human_size(size_bytes):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"

def is_private_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False

def validate_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False

def validate_cidr(cidr_str):
    try:
        ipaddress.ip_network(cidr_str, strict=False)
        return True
    except ValueError:
        return False

class Progress:
    """A line that is renewed while something runs; silent where nobody watches."""

    def __init__(self, what: str, total: int = 0) -> None:
        self.what, self.total, self.done, self.shown = what, total, 0, 0.0

    def __enter__(self) -> "Progress":
        self.show()
        return self

    def __exit__(self, *_: object) -> None:
        if sys.stderr.isatty():
            print("\r" + " " * 78 + "\r", end="", file=sys.stderr, flush=True)

    def show(self, extra: str = "") -> None:
        now = time.time()
        if sys.stderr.isatty() and now - self.shown > 0.2:
            self.shown = now
            count = f" {self.done}/{self.total}" if self.total else ""
            print("\r" + clr(f"  {self.what}{count} {extra}"[:77].ljust(77), C.CYAN), end="", file=sys.stderr, flush=True)

    def add(self, extra: str = "") -> None:
        self.done += 1
        self.show(extra)

    def say(self, line: str) -> None:
        """A result while the line stands."""
        if sys.stderr.isatty():
            print("\r" + " " * 78 + "\r", end="", file=sys.stderr, flush=True)
        print(line, flush=True)

def number(text: str, default, low, high):
    """What was typed as a number in its limits; the default for nothing, with
    a word for something that is none."""
    if not text:
        return default
    try:
        value = type(default)(text)
    except ValueError:
        value = None
    if value is None or not low <= value <= high:
        print(clr(f"  [!] '{plain(text)}' is not between {low} and {high}: using {default}", C.YELLOW))
        return default
    return value
#  BANNER
# ─────────────────────────────────────────────
