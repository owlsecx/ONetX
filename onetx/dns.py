from __future__ import annotations

import socket

from .audit import audit
from .banner import banner
from .colours import C, cell, clear, clr, plain, section_header
from .config_store import CONFIG
from .geo import get_geo_ip
from .output import ask_export
from .system import run
from .utils import validate_ip

def dns_resolver():
    clear()
    banner()
    print(section_header("DNS RESOLVER — Forward & Reverse Lookup", 75))
    print()
    target = input(clr("  [»] Enter hostname or IP to resolve: ", C.CYAN)).strip()
    if not target:
        return
    if target.startswith("-") or not target.isprintable() or " " in target:
        print(clr("  [✘] This is no name and no address.", C.RED))
        return
    results = []
    if validate_ip(target):
        try:
            name, aliases, _ = socket.gethostbyaddr(target)
            results += [("Reverse DNS", name), ("Aliases", ", ".join(aliases) or "None")]
        except OSError as e:
            results.append(("Reverse DNS", f"No PTR record found ({e})"))
        if CONFIG["resolve_geo"]:
            results.append(("Geo-IP", get_geo_ip(target)))
    else:
        try:
            found = socket.getaddrinfo(target, None)
        except (OSError, UnicodeError) as e:
            found = []
            results.append(("Error", str(e)))
        for label, family in (("IPv4", socket.AF_INET), ("IPv6", socket.AF_INET6)):
            addresses = sorted({a[4][0] for a in found if a[0] == family})
            results.append((label, ", ".join(addresses) or "None"))
            if CONFIG["resolve_geo"]:
                results += [(f"Geo ({ip})", get_geo_ip(ip)) for ip in addresses]
        for kind in ("MX", "NS", "TXT", "SOA"):
            try:
                lines = [x for x in run(["dig", "+short", "+time=3", "+tries=1", kind, target], 10).splitlines() if x and not x.startswith(";")]
                results += [(kind, x) for x in lines] or [(kind, "None")]
            except RuntimeError as e:
                results.append((kind, f"not asked: {e}"))
                if "not installed" in str(e):
                    break
    print(clr("\n  ┌─[ DNS RESULTS ]", C.CYAN))
    for k, v in results:
        print(f"  {clr('│', C.CYAN)}  {cell(k, 18, C.YELLOW)}{clr(plain(v), C.WHITE)}")
    print(clr("  └" + "─" * 60, C.CYAN))
    audit(f"DNS resolved: {target}")
    ask_export("DNS Lookup", {"target": target, "results": [{"record": k, "value": v} for k, v in results]}, [{"title": target, "type": "kv", "pairs": results}])
#  MODULE 4: PORT SCANNER
