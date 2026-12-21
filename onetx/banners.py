from __future__ import annotations

import socket
import threading
import time

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG
from .output import ask_export
from .portscan import COMMON_PORTS
from .utils import is_private_ip, spinner_thread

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
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        probe = BANNER_PROBES.get(port, b"")
        if probe:
            sock.send(probe)
        time.sleep(0.3)
        data = sock.recv(1024)
        sock.close()
        banner_text = data.decode("utf-8", errors="replace").strip()
        return banner_text[:200] if banner_text else "(no banner)"
    except Exception as e:
        return f"Error: {e}"

def banner_grabber():
    clear()
    banner()
    print(section_header("BANNER GRABBER — Service Fingerprinting", 75))
    print()

    target = input(clr("  [»] Target IP or hostname [default=127.0.0.1]: ", C.CYAN)).strip()
    if not target:
        target = "127.0.0.1"

    try:
        target_ip = socket.gethostbyname(target)
    except Exception:
        print(clr(f"\n  [✘] Cannot resolve {target}", C.RED))
        return

    if not is_private_ip(target_ip) and target_ip not in ("127.0.0.1", "::1"):
        print(clr("\n  [!] Target is not a private/localhost address.", C.YELLOW))
        print(clr("      Only scan systems you are authorised to test.", C.YELLOW))
        if input(clr("  [»] Type YES to continue: ", C.CYAN)).strip() != "YES":
            print(clr("  [✘] Aborted.", C.RED))
            return

    ports_str = input(clr("  [»] Ports (comma-separated, or Enter for common): ", C.CYAN)).strip()
    if ports_str:
        try:
            ports = [int(p.strip()) for p in ports_str.split(",") if p.strip().isdigit()]
        except Exception:
            ports = list(BANNER_PROBES.keys())
    else:
        ports = list(BANNER_PROBES.keys())

    timeout_str = input(clr(f"  [»] Timeout (default={CONFIG['banner_timeout']}s): ", C.CYAN)).strip()
    timeout = float(timeout_str) if timeout_str.replace(".", "", 1).isdigit() else CONFIG["banner_timeout"]

    print(clr(f"\n  [*] Grabbing banners from {target_ip}:{len(ports)} port(s)...", C.YELLOW))
    print()

    results = []
    col_h = "  " + clr('PORT'.ljust(8), C.GRAY) + clr('SERVICE'.ljust(14), C.GRAY) + clr('BANNER', C.GRAY)
    print(col_h)
    print(clr("  " + "─" * 70, C.DIM))

    for port in sorted(ports):
        service = COMMON_PORTS.get(port, "Unknown")
        stop_ev = threading.Event()
        spin = threading.Thread(target=spinner_thread, args=(stop_ev, f"Grabbing port {port}"))
        spin.start()
        b = grab_banner(target_ip, port, timeout)
        stop_ev.set()
        spin.join()

        is_error = b.startswith("Error:")
        color_fn = C.RED if is_error else C.WHITE
        short_b = b[:80] + ("…" if len(b) > 80 else "")
        print(f"  {clr(str(port)+'/', C.GREEN)+'tcp':<10}  {clr(service, C.CYAN):<14}  {clr(short_b, color_fn)}")
        results.append({"port": port, "service": service, "banner": b})

    audit(f"Banner grab: {target_ip} | ports={ports}")

    html_sections = [{
        "title": f"Banner Grab — {target} ({target_ip})",
        "type": "table",
        "headers": ["Port", "Service", "Banner"],
        "rows": [[r["port"], r["service"], r["banner"][:100]] for r in results if not r["banner"].startswith("Error:")]
    }]

    ask_export(
        data_json={"target": target, "ip": target_ip, "results": results},
        lines_txt=[f"{r['port']}/tcp [{r['service']}] {r['banner']}" for r in results],
        html_title="Banner Grab",
        html_sections=html_sections
    )

# ─────────────────────────────────────────────
#  MODULE 7: TRAFFIC ANALYZER
# ─────────────────────────────────────────────
