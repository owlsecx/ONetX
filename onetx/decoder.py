from __future__ import annotations

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, plain, section_header
from .interfaces import ask_interface
from .output import ask_export
from .packets import decode
from .rawsocket import open_raw, packets
from .utils import number

def print_decoded(decoded, raw):
    if "ethernet" in decoded:
        e = decoded["ethernet"]
        print(clr("  ┌─[ ETHERNET ]", C.CYAN))
        print(f"  {clr('│', C.CYAN)}  Src MAC: {clr(e['src_mac'], C.GREEN)}  Dst MAC: {clr(e['dst_mac'], C.YELLOW)}  Type: {clr(e['type'], C.WHITE)}" + (f"  VLAN: {e['vlan']}" if e.get("vlan") else ""))
    if "ip" in decoded:
        i = decoded["ip"]
        proto_name = decoded["name"]
        print(clr(f"  ├─[ IPv{i['version']} ]", C.TEAL))
        print(f"  {clr('│', C.TEAL)}  {clr(i['src'], C.GREEN)} → {clr(i['dst'], C.YELLOW)}  "
              f"Proto: {clr(proto_name, C.CYAN)}  TTL: {i['ttl']}  Len: {i['total_len']}")
    if "tcp" in decoded:
        t = decoded["tcp"]
        print(clr("  ├─[ TCP ]", C.BLUE))
        print(f"  {clr('│', C.BLUE)}  Sport: {clr(str(t['sport']), C.GREEN)}  Dport: {clr(str(t['dport']), C.YELLOW)}  "
              f"Flags: {clr(t['flags'], C.MAGENTA)}  Seq: {t['seq']}  Ack: {t['ack']}")
    if "udp" in decoded:
        u = decoded["udp"]
        print(clr("  ├─[ UDP ]", C.BLUE))
        print(f"  {clr('│', C.BLUE)}  Sport: {clr(str(u['sport']), C.GREEN)}  Dport: {clr(str(u['dport']), C.YELLOW)}  Len: {u['length']}")
    if "icmp" in decoded:
        i2 = decoded["icmp"]
        print(clr("  ├─[ ICMP ]", C.ORANGE))
        print(f"  {clr('│', C.ORANGE)}  Type: {i2['type']}  Code: {i2['code']}  Checksum: {i2['checksum']}")
    if "arp" in decoded:
        a = decoded["arp"]
        print(clr("  ├─[ ARP ]", C.PINK))
        print(f"  {clr('│', C.PINK)}  {a['operation']}  {clr(a['sender_ip'], C.GREEN)} ({a['sender_mac']}) → {clr(a['target_ip'], C.YELLOW)}")
    hex_view = " ".join(f"{b:02x}" for b in raw[:48])
    print(clr("  ├─[ FIRST 48 BYTES OF THE PACKET ]", C.DIM))
    print(f"  {clr('│  ', C.DIM)}{clr(hex_view, C.GRAY)}")
    print(clr("  └" + "─" * 65, C.CYAN))

def packet_decoder():
    clear()
    banner()
    print(section_header("PACKET DECODER — Deep Layer Analysis", 75))
    print()
    iface = ask_interface()
    if not iface:
        return
    count  = number(input(clr("  [»] Number of packets to decode (default=10): ", C.CYAN)).strip(), 10, 1, 100000)
    wanted = input(clr("  [»] Filter protocol (tcp/udp/icmp/arp/all, default=all): ", C.CYAN)).strip().lower() or "all"
    if wanted not in ("tcp", "udp", "icmp", "arp", "all"):
        print(clr(f"  [✘] Unknown protocol '{plain(wanted)}'.", C.RED))
        return
    print(clr(f"\n  [*] Capturing & decoding {count} packets on {iface}...", C.YELLOW))
    print(clr("  [!] Ctrl+C to stop.\n", C.RED))
    decoded = []
    try:
        with open_raw(iface) as sock:
            try:
                for _, raw in packets(sock):
                    if not raw:
                        continue
                    layers = decode(raw)
                    if wanted != "all" and wanted not in layers:
                        continue
                    decoded.append({**layers, "hex": raw[:48].hex(" ")})
                    print(clr(f"  ═══[ Packet #{len(decoded)} — {len(raw)} bytes ]", C.YELLOW))
                    print_decoded(layers, raw)
                    print()
                    if len(decoded) >= count:
                        break
            except KeyboardInterrupt:
                pass
    except PermissionError:
        print(clr("\n  [✘] Root required.", C.RED))
        return
    except OSError as e:
        print(clr(f"\n  [✘] Error: {e}", C.RED))
        return
    print(clr(f"\n  [✔] Decoded {len(decoded)} packet(s).", C.GREEN))
    audit(f"Packet decoder: {iface} | decoded={len(decoded)}")
    if decoded:
        def ports(p):
            layer = p.get("tcp") or p.get("udp") or {}
            return f"{layer['sport']} → {layer['dport']}" if layer else ""
        ask_export("Packet Decoder", {"interface": iface, "packets": decoded}, [{"title": f"Packets on {iface}", "type": "table", "headers": ["#", "Protocol", "Source", "Destination", "Ports", "Flags", "Bytes", "First 48 bytes"], "rows": [
            [i, p["name"], p.get("ip", p.get("arp", {})).get("src", p.get("arp", {}).get("sender_ip", "")), p.get("ip", {}).get("dst", p.get("arp", {}).get("target_ip", "")), ports(p),
             p.get("tcp", {}).get("flags", ""), p["bytes"], p["hex"]] for i, p in enumerate(decoded, 1)]}])
#  MODULE 9: INTERFACE MONITOR
