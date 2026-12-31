from __future__ import annotations

import json
import urllib.request

from .config_store import CONFIG
from .identity import __version__
from .utils import is_private_ip

_geo_cache = {}

def get_geo_ip(ip):
    """Where an address is, asked at ip-api.com. Its free service has no
    encryption, so this is off unless the settings turn it on."""
    if not CONFIG["resolve_geo"]:
        return "Disabled"
    if is_private_ip(ip):
        return "Local/Private"
    if ip not in _geo_cache:
        try:
            req = urllib.request.Request(f"http://ip-api.com/json/{ip}?fields=status,message,country,city,isp", headers={"User-Agent": f"ONetX/{__version__}"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read(65536).decode("utf-8", "replace"))
            if data.get("status") == "success":
                _geo_cache[ip] = f"{data.get('city') or '?'}, {data.get('country') or '?'}" + (f" [{data['isp']}]" if data.get("isp") else "")
            else:
                _geo_cache[ip] = f"Unknown ({data.get('message', 'no answer')})"
        except (OSError, ValueError) as e:
            return f"Lookup failed ({e})"       # may work the next time
    return _geo_cache[ip]
#  INTERFACE HELPERS
