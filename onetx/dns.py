from __future__ import annotations

import socket
import subprocess
import threading

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .geo import get_geo_ip
from .output import ask_export
from .utils import spinner_thread, validate_ip

def dns_resolver():
    clear()
    banner()
    print(section_header("DNS RESOLVER — Forward & Reverse Lookup", 75))
    print()

    target = input(clr("  [»] Enter hostname or IP to resolve: ", C.CYAN)).strip()
    if not target:
        return

    results = []
    print()

    stop_ev = threading.Event()
    spin = threading.Thread(target=spinner_thread, args=(stop_ev, "Resolving"))
    spin.start()

    is_ip = validate_ip(target)

    try:
        if is_ip:
            # Reverse lookup
            try:
                host = socket.gethostbyaddr(target)
                results.append(("Reverse DNS",  host[0]))
                results.append(("Aliases",      ", ".join(host[1]) if host[1] else "None"))
            except socket.herror:
                results.append(("Reverse DNS", "No PTR record found"))

            geo = get_geo_ip(target)
            results.append(("Geo-IP", geo))

        else:
            # Forward lookup
            try:
                addrs = socket.getaddrinfo(target, None)
                ipv4 = list(set(a[4][0] for a in addrs if a[0] == socket.AF_INET))
                ipv6 = list(set(a[4][0] for a in addrs if a[0] == socket.AF_INET6))
                results.append(("Hostname",  target))
                results.append(("IPv4",      ", ".join(ipv4) if ipv4 else "None"))
                results.append(("IPv6",      ", ".join(ipv6) if ipv6 else "None"))

                for ip in ipv4[:3]:
                    geo = get_geo_ip(ip)
                    results.append((f"Geo ({ip})", geo))

                # Try MX, NS via dig if available
                for rtype in ("MX", "NS", "TXT", "SOA"):
                    try:
                        out = subprocess.check_output(
                            ["dig", "+short", rtype, target],
                            text=True, stderr=subprocess.DEVNULL, timeout=5
                        ).strip()
                        results.append((rtype, out[:120] if out else "Not found"))
                    except Exception:
                        pass

            except socket.gaierror as e:
                results.append(("Error", str(e)))

        stop_ev.set()
        spin.join()

        print(clr("  ┌─[ DNS RESULTS ]", C.CYAN))
        for k, v in results:
            print(f"  {clr('│', C.CYAN)}  {clr(f'{k:<16}', C.YELLOW)}  {clr(v, C.WHITE)}")
        print(clr("  └" + "─" * 60, C.CYAN))

        audit(f"DNS resolved: {target}")

        ask_export(
            data_json={"target": target, "results": dict(results)},
            lines_txt=[f"{k}: {v}" for k, v in results]
        )

    except Exception as e:
        stop_ev.set()
        spin.join()
        print(clr(f"\n  [✘] DNS error: {e}", C.RED))
        audit(f"DNS error: {e}", "error")

# ─────────────────────────────────────────────
#  MODULE 4: PORT SCANNER
# ─────────────────────────────────────────────
