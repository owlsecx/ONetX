from __future__ import annotations

import ipaddress
import json
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from .audit import audit
from .banner import banner
from .colours import C, cell, clear, clr, section_header
from .output import ask_export
from .packets import decode
from .rawsocket import open_raw, packets
from .system import run
from .utils import Progress

def own_networks():
    """(interface, own address, network, MAC) of every IPv4 address here"""
    found = []
    for iface in json.loads(run(["ip", "-j", "addr"])):
        for a in iface.get("addr_info", []):
            if a.get("family") == "inet" and iface.get("link_type") == "ether":
                net = ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)
                found.append((iface["ifname"], ipaddress.ip_address(a["local"]), net, bytes.fromhex(iface["address"].replace(":", ""))))
    return found

def ask_hosts(iface, own, mac, hosts):
    """{address: MAC} of all that answer"""
    found = {}
    head  = b"\xff" * 6 + mac + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1) + mac + own.packed + bytes(6)
    wanted = {str(h) for h in hosts}
    with open_raw(iface) as sock, Progress("Asking", len(hosts)) as bar:
        def listen(seconds):
            for _, raw in packets(sock, seconds):
                arp = decode(raw).get("arp") if raw else None
                if arp and arp["sender_ip"] in wanted:
                    found.setdefault(arp["sender_ip"], arp["sender_mac"])
        sock.settimeout(0.05)
        for round_ in range(2):                 # a first question may get lost
            for i, h in enumerate(h for h in hosts if str(h) not in found):
                sock.send(head + h.packed)
                if not round_:
                    bar.add()
                if i % 64 == 63:
                    listen(0.05)
            listen(1.0)
    return found

def _name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return "—"

def arp_discovery():
    clear()
    banner()
    print(section_header("ARP HOST DISCOVERY — Local Network Scanner", 75))
    print()
    try:
        nets = own_networks()
    except (RuntimeError, ValueError) as e:
        print(clr(f"  [✘] {e}", C.RED))
        return
    if not nets:
        print(clr("  [✘] No Ethernet or Wi-Fi interface with an IPv4 address.", C.RED))
        return
    print(clr("  Networks of this computer:", C.CYAN))
    for iface, own, net, _ in nets:
        print(f"    {cell(iface, 16, C.YELLOW)} {cell(net, 20)} this computer: {own}")
    typed = input(clr(f"\n  [»] Target subnet (default={nets[0][2]}): ", C.CYAN)).strip() or str(nets[0][2])
    try:
        wanted = ipaddress.ip_network(typed, strict=False)
    except ValueError:
        print(clr("  [✘] Invalid CIDR notation.", C.RED))
        return
    # ARP does not cross a router: only networks this computer is part of can answer
    match = next((n for n in nets if wanted.version == 4 and (wanted.subnet_of(n[2]) or n[2].subnet_of(wanted))), None)
    if not match:
        print(clr(f"  [✘] {wanted} is not a network of this computer; ARP reaches only those.", C.RED))
        return
    if wanted.num_addresses > 65536:
        print(clr("  [✘] More than 65,536 addresses: name a part of it.", C.RED))
        return
    iface, own, _, mac = match
    hosts = [h for h in (wanted.hosts() if wanted.prefixlen < 31 else wanted) if h != own]
    print(clr(f"\n  [*] Asking {len(hosts)} addresses of {wanted} on {iface}...\n", C.YELLOW))
    started = time.time()
    try:
        found = ask_hosts(iface, own, mac, hosts)
    except PermissionError:
        print(clr("  [✘] Root required.", C.RED))
        return
    except OSError as e:
        print(clr(f"  [✘] {e}", C.RED))
        audit(f"ARP error: {e}", "error")
        return
    order = sorted(found, key=ipaddress.ip_address)
    with ThreadPoolExecutor(max_workers=16) as pool:
        names = list(pool.map(_name, order))
    result = [{"ip": ip, "mac": found[ip], "hostname": name} for ip, name in zip(order, names)]
    print("  " + cell("IP ADDRESS", 18, C.GRAY) + cell("MAC ADDRESS", 20, C.GRAY) + clr("HOSTNAME", C.GRAY))
    for h in result:
        print("  " + cell(h["ip"], 18, C.GREEN) + cell(h["mac"], 20, C.CYAN) + cell(h["hostname"], 1, C.WHITE))
    print(clr(f"\n  [✔] {len(result)} other host(s) answered in {time.time() - started:.1f} s.", C.GREEN))
    audit(f"ARP scan: {wanted} on {iface} | found={len(result)}")
    ask_export("ARP Discovery", {"subnet": str(wanted), "interface": iface, "asked": len(hosts), "hosts": result}, [
        {"title": f"Hosts in {wanted}", "type": "table", "headers": ["IP Address", "MAC Address", "Hostname"], "rows": [[h["ip"], h["mac"], h["hostname"]] for h in result]}])
#  MODULE 6: BANNER GRABBER
