from __future__ import annotations

import json
import urllib.request

from .config_store import CONFIG
from .forensic import _geo_cache
from .utils import is_private_ip

def get_geo_ip(ip):
    if not CONFIG.get("resolve_geo", True):
        return "Disabled"
    if ip in _geo_cache:
        return _geo_cache[ip]
    if is_private_ip(ip):
        _geo_cache[ip] = "Local/Private"
        return "Local/Private"
    try:
        url = f"https://ip-api.com/json/{ip}?fields=status,country,city,isp,as"
        req = urllib.request.Request(url, headers={"User-Agent": "ONet/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
            if data.get("status") != "success":
                result = "Unknown"
            else:
                city    = data.get("city", "N/A")
                country = data.get("country", "N/A")
                isp     = data.get("isp", "")
                result  = f"{city}, {country}" + (f" [{isp}]" if isp else "")
    except Exception:
        result = "Lookup Failed"
    _geo_cache[ip] = result
    return result

# ─────────────────────────────────────────────
#  INTERFACE HELPERS
# ─────────────────────────────────────────────
