from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG
from .output import ask_export
from .utils import is_private_ip

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
    11211: "Memcached", 2181: "ZooKeeper", 9200: "Elasticsearch",
    1433: "MSSQL", 1521: "Oracle", 6667: "IRC", 5060: "SIP",
    161: "SNMP", 162: "SNMP-Trap", 389: "LDAP", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 587: "SMTP-Submission", 465: "SMTPS",
}

def _scan_port(ip, port, timeout):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        if result == 0:
            return port, "OPEN", COMMON_PORTS.get(port, "Unknown")
        return port, "CLOSED", ""
    except Exception:
        return port, "FILTERED", ""

def port_scanner():
    clear()
    banner()
    print(section_header("PORT SCANNER — TCP Service Detection", 75))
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

    print()
    print(clr("  Scan profiles:", C.WHITE))
    print(f"    {clr('[1]', C.GREEN)} Common ports (top 35)")
    print(f"    {clr('[2]', C.GREEN)} Top 100 ports")
    print(f"    {clr('[3]', C.GREEN)} Full range 1–1024")
    print(f"    {clr('[4]', C.GREEN)} Custom range (e.g. 80-9000)")
    print(f"    {clr('[5]', C.GREEN)} Custom list (e.g. 22,80,443,8080)")
    print()

    profile = input(clr("  [»] Select profile [1-5]: ", C.CYAN)).strip()

    if profile == "1":
        ports = list(COMMON_PORTS.keys())
    elif profile == "2":
        ports = list(COMMON_PORTS.keys()) + list(range(1, 100))
        ports = sorted(set(ports))[:100]
    elif profile == "3":
        ports = list(range(1, 1025))
    elif profile == "4":
        rng = input(clr("  [»] Enter range (start-end): ", C.CYAN)).strip()
        try:
            start, end = map(int, rng.split("-"))
            ports = list(range(start, end + 1))
        except Exception:
            print(clr("  [✘] Invalid range format.", C.RED))
            return
    elif profile == "5":
        lst = input(clr("  [»] Enter ports (comma-separated): ", C.CYAN)).strip()
        try:
            ports = [int(p.strip()) for p in lst.split(",") if p.strip().isdigit()]
        except Exception:
            print(clr("  [✘] Invalid port list.", C.RED))
            return
    else:
        print(clr("  [✘] Invalid selection.", C.RED))
        return

    timeout_str = input(clr(f"  [»] Timeout per port in seconds (default={CONFIG['scan_timeout']}): ", C.CYAN)).strip()
    try:
        timeout = float(timeout_str) if timeout_str else CONFIG["scan_timeout"]
    except ValueError:
        timeout = CONFIG["scan_timeout"]

    threads = min(CONFIG.get("max_threads", 100), len(ports))

    print(clr(f"\n  [*] Scanning {target_ip} — {len(ports)} ports — {threads} threads", C.YELLOW))
    print()

    open_ports = []
    scan_results = []

    col_h = "  " + clr('PORT'.ljust(8), C.GRAY) + clr('STATE'.ljust(12), C.GRAY) + clr('SERVICE'.ljust(18), C.GRAY) + clr('BANNER', C.GRAY)
    print(col_h)
    print(clr("  " + "─" * 70, C.DIM))

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(_scan_port, target_ip, p, timeout): p for p in ports}
        with tqdm(total=len(ports), desc=clr("  Progress", C.CYAN), unit="port",
                  bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt}", ncols=60) as pbar:
            for fut in as_completed(futures):
                port, state, service = fut.result()
                pbar.update(1)
                if state == "OPEN":
                    open_ports.append(port)
                    print(f"\r  {clr(str(port)+'/', C.GREEN)}{clr('tcp',-1):<8}  "
                          f"{clr(state, C.GREEN):<12}"
                          f"{clr(service, C.CYAN):<18}")
                scan_results.append({"port": port, "state": state, "service": service})

    print()
    print(clr(f"  [✔] Scan complete — {len(open_ports)}/{len(ports)} ports open.", C.GREEN))

    if open_ports:
        print(clr(f"  [✔] Open: {', '.join(map(str, sorted(open_ports)))}", C.GREEN))

    audit(f"Port scan: {target_ip} | scanned={len(ports)} | open={len(open_ports)} | ports={sorted(open_ports)}")

    open_only = [r for r in scan_results if r["state"] == "OPEN"]
    html_sections = [{
        "title": f"Port Scan — {target} ({target_ip})",
        "type": "table",
        "headers": ["Port", "State", "Service"],
        "rows": [[r["port"], r["state"], r["service"]] for r in open_only]
    }]

    ask_export(
        data_json={"target": target, "ip": target_ip, "results": scan_results},
        lines_txt=[f"{r['port']}/tcp {r['state']} {r['service']}" for r in scan_results if r["state"] == "OPEN"],
        html_title="Port Scan",
        html_sections=html_sections
    )

# ─────────────────────────────────────────────
#  MODULE 5: ARP HOST DISCOVERY
# ─────────────────────────────────────────────
