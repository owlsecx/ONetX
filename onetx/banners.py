from __future__ import annotations

import socket
import ssl

from .audit import audit
from .banner import banner
from .colours import C, cell, clear, clr, plain, section_header
from .config_store import CONFIG
from .output import ask_export
from .portscan import COMMON_PORTS, ask_target, port_list
from .utils import Progress, number

BANNER_PROBES = {
    21:  b"",
    22:  b"",
    25:  b"EHLO onet\r\n",
    80:  b"HEAD / HTTP/1.0\r\n\r\n",
    110: b"",
    143: b"",
    443: b"HEAD / HTTP/1.0\r\n\r\n",
    3306:b"",
    5432:b"",
    6379:b"INFO\r\n",
    8080:b"HEAD / HTTP/1.0\r\n\r\n",
    8443:b"HEAD / HTTP/1.0\r\n\r\n",
}

def grab_banner(ip, port, timeout=3.0):
    """(did it answer, what it said)"""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as plain_sock:
            sock = plain_sock
            if port in (443, 465, 636, 993, 995, 8443):     # these speak only after a TLS handshake
                context = ssl.create_default_context()
                context.check_hostname = False              # it is asked who this is, not trusted
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(plain_sock, server_hostname=ip)
            probe = BANNER_PROBES.get(port, b"")
            if probe:
                sock.sendall(probe)
            try:
                data = sock.recv(4096)
            except socket.timeout:
                return True, "(open, says nothing)"
            return True, data.decode("utf-8", errors="replace").strip() or "(no banner)"
    except OSError as e:
        return False, str(e) or type(e).__name__

def banner_grabber():
    clear()
    banner()
    print(section_header("BANNER GRABBER — Service Fingerprinting", 75))
    print()
    chosen = ask_target()
    if not chosen:
        return
    target, target_ip = chosen
    typed = input(clr("  [»] Ports (e.g. 22,80,443 — Enter for common): ", C.CYAN)).strip()
    try:
        ports = port_list(typed) if typed else sorted(BANNER_PROBES)
    except ValueError as e:
        print(clr(f"  [✘] Not a list of ports: {e}", C.RED))
        return
    timeout = number(input(clr(f"  [»] Timeout (default={CONFIG['banner_timeout']}s): ", C.CYAN)).strip(), float(CONFIG["banner_timeout"]), 0.05, 60)
    print(clr(f"\n  [*] Grabbing banners from {target_ip}: {len(ports)} port(s)...\n", C.YELLOW))
    print("  " + cell("PORT", 12, C.GRAY) + cell("SERVICE", 16, C.GRAY) + clr("BANNER", C.GRAY))
    print(clr("  " + "─" * 70, C.DIM))
    results = []
    with Progress("Ports", len(ports)) as bar:
        for port in ports:
            answered, text = grab_banner(target_ip, port, timeout)
            service = COMMON_PORTS.get(port, "Unknown")
            results.append({"port": port, "service": service, "answered": answered, "banner": text})
            line = plain(text.split("\n")[0])
            bar.add()
            bar.say("  " + cell(f"{port}/tcp", 12, C.GREEN if answered else C.DIM) + cell(service, 16, C.CYAN) + clr(line[:120] + ("…" if len(line) > 120 or "\n" in text else ""), C.WHITE if answered else C.DIM))
    audit(f"Banner grab: {target_ip} | ports={ports}")
    ask_export("Banner Grab", {"target": target, "ip": target_ip, "results": results}, [
        {"title": f"{target} ({target_ip})", "type": "table", "headers": ["Port", "Service", "Banner"], "rows": [[x["port"], x["service"], x["banner"]] for x in results if x["answered"]]}])
#  MODULE 7: TRAFFIC ANALYZER
