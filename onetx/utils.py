from __future__ import annotations

import ipaddress
import threading
import time
from datetime import datetime

from .colours import C, clr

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

def spinner_stop_event():
    return threading.Event()

def spinner_thread(stop_event, msg="Working"):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    while not stop_event.is_set():
        print(f"\r  {clr(frames[i % len(frames)], C.CYAN)} {clr(msg, C.WHITE)}...", end="", flush=True)
        time.sleep(0.1)
        i += 1
    print("\r" + " " * (len(msg) + 10) + "\r", end="")

# ─────────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────────
