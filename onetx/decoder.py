from __future__ import annotations

import socket
import struct

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG
from .interfaces import list_interfaces
from .output import ask_export

def decode_packet(raw):
    result = {}
    try:
        dst_mac = ":".join(f"{b:02x}" for b in raw[:6])
        src_mac = ":".join(f"{b:02x}" for b in raw[6:12])
        eth_type = struct.unpack("!H", raw[12:14])[0]
        result["ethernet"] = {
            "dst_mac": dst_mac, "src_mac": src_mac,
            "type": f"0x{eth_type:04x}"
        }

        if eth_type == 0x0800 and len(raw) > 33:
            iph = raw[14:]
            ihl = (iph[0] & 0x0F) * 4
            proto = iph[9]
            src_ip = socket.inet_ntoa(iph[12:16])
            dst_ip = socket.inet_ntoa(iph[16:20])
            ttl  = iph[8]
            total_len = struct.unpack("!H", iph[2:4])[0]
            result["ip"] = {
                "src": src_ip, "dst": dst_ip,
                "proto": proto, "ttl": ttl, "total_len": total_len
            }

            if proto == 6 and len(iph) > ihl + 19:
                tcp = iph[ihl:]
                sport = struct.unpack("!H", tcp[0:2])[0]
                dport = struct.unpack("!H", tcp[2:4])[0]
                seq   = struct.unpack("!I", tcp[4:8])[0]
                ack   = struct.unpack("!I", tcp[8:12])[0]
                flags = tcp[13]
                flag_str = ""
                if flags & 0x01: flag_str += "FIN "
                if flags & 0x02: flag_str += "SYN "
                if flags & 0x04: flag_str += "RST "
                if flags & 0x08: flag_str += "PSH "
                if flags & 0x10: flag_str += "ACK "
                if flags & 0x20: flag_str += "URG "
                result["tcp"] = {
                    "sport": sport, "dport": dport,
                    "seq": seq, "ack": ack, "flags": flag_str.strip()
                }
            elif proto == 17 and len(iph) > ihl + 7:
                udp = iph[ihl:]
                sport = struct.unpack("!H", udp[0:2])[0]
                dport = struct.unpack("!H", udp[2:4])[0]
                length = struct.unpack("!H", udp[4:6])[0]
                result["udp"] = {"sport": sport, "dport": dport, "length": length}
            elif proto == 1 and len(iph) > ihl + 3:
                icmp = iph[ihl:]
                result["icmp"] = {
                    "type": icmp[0], "code": icmp[1],
                    "checksum": struct.unpack("!H", icmp[2:4])[0]
                }
        elif eth_type == 0x0806 and len(raw) > 41:
            arp = raw[14:]
            op = struct.unpack("!H", arp[6:8])[0]
            spa = socket.inet_ntoa(arp[14:18])
            tpa = socket.inet_ntoa(arp[24:28])
            sha = ":".join(f"{b:02x}" for b in arp[8:14])
            result["arp"] = {
                "operation": "Request" if op == 1 else "Reply",
                "sender_ip": spa, "sender_mac": sha, "target_ip": tpa
            }
    except Exception as e:
        result["error"] = str(e)
    return result

def print_decoded(decoded, raw):
    if "ethernet" in decoded:
        e = decoded["ethernet"]
        print(clr("  ┌─[ ETHERNET ]", C.CYAN))
        print(f"  {clr('│', C.CYAN)}  Src MAC: {clr(e['src_mac'], C.GREEN)}  Dst MAC: {clr(e['dst_mac'], C.YELLOW)}  Type: {clr(e['type'], C.WHITE)}")
    if "ip" in decoded:
        i = decoded["ip"]
        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(i["proto"], str(i["proto"]))
        print(clr("  ├─[ IPv4 ]", C.TEAL))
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
    print(clr("  ├─[ PAYLOAD HEX (first 48 bytes) ]", C.DIM))
    print(f"  {clr('│  ', C.DIM)}{clr(hex_view, C.GRAY)}")
    print(clr("  └" + "─" * 65, C.CYAN))

def packet_decoder():
    clear()
    banner()
    print(section_header("PACKET DECODER — Deep Layer Analysis", 75))
    print()

    ifaces = list_interfaces()
    for i, iface in enumerate(ifaces, 1):
        print(f"  {clr(str(i), C.YELLOW)}.  {iface}")
    print()

    iface_inp = input(clr(f"  [»] Interface (default={CONFIG['interface']}): ", C.CYAN)).strip()
    if iface_inp.isdigit():
        idx = int(iface_inp) - 1
        iface = ifaces[idx] if 0 <= idx < len(ifaces) else CONFIG["interface"]
    else:
        iface = iface_inp or CONFIG["interface"]

    count_str = input(clr("  [»] Number of packets to decode (default=10): ", C.CYAN)).strip()
    count = int(count_str) if count_str.isdigit() else 10

    filter_proto = input(clr("  [»] Filter protocol (tcp/udp/icmp/arp/all, default=all): ", C.CYAN)).strip().lower()

    print(clr(f"\n  [*] Capturing & decoding {count} packets on {iface}...", C.YELLOW))
    print(clr("  [!] Ctrl+C to stop.\n", C.RED))

    decoded_list = []

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        sock.bind((iface, 0))
        sock.settimeout(2.0)
        captured = 0

        while captured < count:
            try:
                raw, _ = sock.recvfrom(65536)
                decoded = decode_packet(raw)

                # Apply filter
                if filter_proto not in ("", "all"):
                    if filter_proto not in decoded:
                        continue

                captured += 1
                print(clr(f"  ═══[ Packet #{captured} — {len(raw)} bytes ]", C.YELLOW))
                print_decoded(decoded, raw)
                print()
                decoded_list.append(decoded)

            except socket.timeout:
                continue
            except KeyboardInterrupt:
                break

        sock.close()

    except PermissionError:
        print(clr("\n  [✘] Root required.", C.RED))
        return
    except Exception as e:
        print(clr(f"\n  [✘] Error: {e}", C.RED))

    print(clr(f"\n  [✔] Decoded {len(decoded_list)} packet(s).", C.GREEN))
    audit(f"Packet decoder: {iface} | decoded={len(decoded_list)}")

    if decoded_list:
        ask_export(data_json={"interface": iface, "packets": decoded_list})

# ─────────────────────────────────────────────
#  MODULE 9: INTERFACE MONITOR
# ─────────────────────────────────────────────
