from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .interfaces import list_interfaces
from .output import ask_export
from .utils import validate_cidr

def arp_discovery():
    clear()
    banner()
    print(section_header("ARP HOST DISCOVERY — Local Network Scanner", 75))
    print()

    ifaces = list_interfaces()
    print(clr("  Available interfaces:", C.CYAN))
    for i, iface in enumerate(ifaces, 1):
        print(f"    {clr(str(i), C.YELLOW)}.  {iface}")
    print()

    target_net = input(clr("  [»] Target subnet (e.g. 192.168.1.0/24): ", C.CYAN)).strip()
    if not target_net:
        print(clr("  [✘] No subnet specified.", C.RED))
        return

    if not validate_cidr(target_net):
        print(clr("  [✘] Invalid CIDR notation.", C.RED))
        return

    try:
        net = ipaddress.ip_network(target_net, strict=False)
        if net.num_addresses > 2048:
            print(clr("  [!] Large subnet — scan may take time.", C.YELLOW))
    except Exception:
        print(clr("  [✘] Invalid network.", C.RED))
        return

    print(clr(f"\n  [*] Scanning {target_net} via ARP...", C.YELLOW))
    print()

    discovered = []

    try:
        # Use arp-scan if available, else fallback to arping
        hosts = [str(ip) for ip in net.hosts()]
        total = len(hosts)

        def arp_ping(ip):
            try:
                ret = subprocess.run(
                    ["arping", "-c", "1", "-W", "1", ip],
                    capture_output=True, text=True, timeout=3
                )
                if "1 response" in ret.stdout or "bytes from" in ret.stdout:
                    mac = re.search(r'\[([0-9A-Fa-f:]{17})\]', ret.stdout)
                    mac_str = mac.group(1) if mac else "??:??:??:??:??:??"
                    return ip, mac_str, True
                return ip, "", False
            except Exception:
                return ip, "", False

        col_h = "  " + clr('IP ADDRESS'.ljust(18), C.GRAY) + clr('MAC ADDRESS'.ljust(22), C.GRAY) + clr('HOSTNAME', C.GRAY)
        print(col_h)
        print(clr("  " + "─" * 65, C.DIM))

        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(arp_ping, ip): ip for ip in hosts}
            with tqdm(total=total, desc=clr("  Probing", C.CYAN), unit="host",
                      bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt}", ncols=60) as pbar:
                for fut in as_completed(futures):
                    ip, mac, alive = fut.result()
                    pbar.update(1)
                    if alive:
                        try:
                            hostname = socket.gethostbyaddr(ip)[0]
                        except Exception:
                            hostname = "—"
                        discovered.append({"ip": ip, "mac": mac, "hostname": hostname})
                        print(f"\r  {clr(ip, C.GREEN):<25} {clr(mac, C.CYAN):<22} {clr(hostname, C.WHITE)}")

        print()
        print(clr(f"  [✔] Discovery complete — {len(discovered)} host(s) found.", C.GREEN))
        audit(f"ARP scan: {target_net} | found={len(discovered)}")

        if discovered:
            html_sections = [{
                "title": f"ARP Discovery — {target_net}",
                "type": "table",
                "headers": ["IP Address", "MAC Address", "Hostname"],
                "rows": [[h["ip"], h["mac"], h["hostname"]] for h in discovered]
            }]
            ask_export(
                data_json={"subnet": target_net, "hosts": discovered},
                lines_txt=[f"{h['ip']}  {h['mac']}  {h['hostname']}" for h in discovered],
                html_title="ARP Discovery",
                html_sections=html_sections
            )

    except FileNotFoundError:
        print(clr("  [✘] 'arping' not found. Install: apt install arping", C.RED))
    except Exception as e:
        print(clr(f"  [✘] ARP error: {e}", C.RED))
        audit(f"ARP error: {e}", "error")

# ─────────────────────────────────────────────
#  MODULE 6: BANNER GRABBER
# ─────────────────────────────────────────────
