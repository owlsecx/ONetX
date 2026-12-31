from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from .audit import audit
from .banner import banner
from .colours import C, cell, clear, clr, section_header
from .config_store import CONFIG
from .output import ask_export
from .utils import Progress, is_private_ip, number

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

# the hundred TCP ports most often open
TOP_100 = (7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544,
           548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389,
           3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999,
           10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157)

def ask_target():
    """(name, address) or None. Other people's systems need a clear yes."""
    target = input(clr("  [»] Target IP or hostname [default=127.0.0.1]: ", C.CYAN)).strip() or "127.0.0.1"
    try:
        address = socket.gethostbyname(target)
    except (OSError, UnicodeError):
        print(clr(f"\n  [✘] Cannot resolve {target}", C.RED))
        return None
    if not is_private_ip(address):
        print(clr("\n  [!] Target is not a private/localhost address.", C.YELLOW))
        print(clr("      Only scan systems you are authorised to test.", C.YELLOW))
        if input(clr("  [»] Type YES to continue: ", C.CYAN)).strip() != "YES":
            print(clr("  [✘] Aborted.", C.RED))
            return None
    return target, address

def port_list(text: str):
    """"22,80,8000-8010" → ports; ValueError for anything else"""
    ports = set()
    for part in filter(None, (p.strip() for p in text.split(","))):
        low, _, high = part.partition("-")
        first, last = int(low), int(high or low)
        if not 1 <= first <= last <= 65535:
            raise ValueError(part)
        ports.update(range(first, last + 1))
    if not ports:
        raise ValueError("no port named")
    return sorted(ports)

def _scan_port(ip, port, timeout):
    """Refused means closed; no answer at all means that something filters."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            return port, "OPEN", COMMON_PORTS.get(port, "Unknown")
        except ConnectionRefusedError:
            return port, "CLOSED", ""
        except OSError:
            return port, "FILTERED", ""

def port_scanner():
    clear()
    banner()
    print(section_header("PORT SCANNER — TCP Service Detection", 75))
    print()
    chosen = ask_target()
    if not chosen:
        return
    target, target_ip = chosen
    print()
    print(clr("  Scan profiles:", C.WHITE))
    for key, what in (("1", f"Common services ({len(COMMON_PORTS)} ports)"), ("2", "Top 100 ports"), ("3", "Full range 1–1024"), ("4", "Own ports (e.g. 22,80,8000-9000)")):
        print(f"    {clr(f'[{key}]', C.GREEN)} {what}")
    print()
    profile = input(clr("  [»] Select profile [1-4]: ", C.CYAN)).strip()
    try:
        ports = {"1": sorted(COMMON_PORTS), "2": list(TOP_100), "3": list(range(1, 1025))}.get(profile) or \
            port_list(input(clr("  [»] Ports: ", C.CYAN)) if profile in ("4", "5") else profile or "x")
    except ValueError:
        print(clr("  [✘] Invalid selection or ports.", C.RED))
        return
    timeout = number(input(clr(f"  [»] Timeout per port in seconds (default={CONFIG['scan_timeout']}): ", C.CYAN)).strip(), float(CONFIG["scan_timeout"]), 0.05, 60)
    threads = min(CONFIG["max_threads"], len(ports), 500)
    print(clr(f"\n  [*] Scanning {target_ip} — {len(ports)} ports — {threads} threads\n", C.YELLOW))
    results = []
    pool = ThreadPoolExecutor(max_workers=threads)
    try:
        with Progress("Ports", len(ports)) as bar:
            for done in as_completed([pool.submit(_scan_port, target_ip, p, timeout) for p in ports]):
                port, state, service = done.result()
                results.append({"port": port, "state": state, "service": service})
                bar.add()
                if state == "OPEN":
                    bar.say("  " + cell(f"{port}/tcp", 12, C.GREEN) + cell(state, 10, C.GREEN) + clr(service, C.CYAN))
    except KeyboardInterrupt:
        print(clr(f"\n  [!] Stopped after {len(results)} of {len(ports)} ports.", C.YELLOW))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    results.sort(key=lambda x: x["port"])
    count = {s: sum(x["state"] == s for x in results) for s in ("OPEN", "CLOSED", "FILTERED")}
    is_open = [x for x in results if x["state"] == "OPEN"]
    print(clr(f"\n  [✔] {count['OPEN']} open, {count['CLOSED']} closed, {count['FILTERED']} without an answer.", C.GREEN))
    audit(f"Port scan: {target_ip} | scanned={len(results)} | open={[x['port'] for x in is_open]}")
    ask_export("Port Scan", {"target": target, "ip": target_ip, "asked": len(ports), "counts": count, "results": results}, [
        {"title": f"{target} ({target_ip})", "type": "kv", "pairs": [("Ports asked", len(results))] + [(k.capitalize(), v) for k, v in count.items()]},
        {"title": "Open ports", "type": "table", "headers": ["Port", "State", "Service"], "rows": [[x["port"], x["state"], x["service"]] for x in is_open]}])
#  MODULE 5: ARP HOST DISCOVERY
