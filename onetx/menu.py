from __future__ import annotations

from .arp import arp_discovery
from .banners import banner_grabber
from .colours import C, clr
from .config_store import CONFIG
from .decoder import packet_decoder
from .dns import dns_resolver
from .live_conn import live_connections
from .monitor import interface_monitor
from .output import select_output_directory
from .pcap import offline_pcap_analyzer
from .portscan import port_scanner
from .report import forensic_report
from .show_config import show_config
from .sniffer import raw_packet_sniffer
from .traffic import traffic_analyzer

MENU = [
    ("1",  "Live Connections",        "Geo-IP + Process Mapping",     live_connections),
    ("2",  "Raw Packet Sniffer",      "PCAP capture + SHA256",        raw_packet_sniffer),
    ("3",  "DNS Resolver",            "Forward & Reverse Lookup",     dns_resolver),
    ("4",  "Port Scanner",            "TCP/UDP service detection",    port_scanner),
    ("5",  "ARP Discovery",           "Local subnet host discovery",  arp_discovery),
    ("6",  "Banner Grabber",          "Service fingerprinting",       banner_grabber),
    ("7",  "Traffic Analyzer",        "Real-time protocol stats",     traffic_analyzer),
    ("8",  "Packet Decoder",          "Deep layer packet analysis",   packet_decoder),
    ("9",  "Interface Monitor",       "Live RX/TX statistics",        interface_monitor),
    ("10", "Forensic Report",         "HTML/JSON/TXT full report",    forensic_report),
    ("11", "Output Directory",        "Set capture/export path",      select_output_directory),
    ("12", "Configuration",           "View & edit settings",         show_config),
    ("13", "Offline PCAP Analyzer",   "Analyse saved PCAP forensically", offline_pcap_analyzer),
]

def draw_menu():
    print(clr("  ┌─[ MODULES ]" + "─" * 51 + "─[ STATUS ]──┐", C.CYAN))
    for i, (num, name, desc, _) in enumerate(MENU):
        num_s = clr(f" [{num:>2}]", C.CYAN)
        name_s = clr(f" {name}", C.WHITE, C.BOLD)
        desc_s = clr(f" — {desc}", C.GRAY)
        out_dir_s = clr(CONFIG["pcap_dir"][:25], C.YELLOW) if num == "11" else ""
        print(f"  {clr('│', C.CYAN)} {num_s}  {name_s}{desc_s}")

    print(clr("  │", C.CYAN))
    print(f"  {clr('│', C.CYAN)}   {clr('[H]', C.MAGENTA)}  {'Help & Documentation':<30} {clr('— All modules & usage guide', C.GRAY)}")
    print(f"  {clr('│', C.CYAN)}   {clr('[0]', C.RED)}  {'Exit':<30} {clr('— Shutdown ONet safely', C.GRAY)}")
    print(clr("  └" + "─" * 64 + "─────────────┘", C.CYAN))
    print()
    print(clr(f"  Output: {CONFIG['pcap_dir']}", C.GRAY) + "  " + clr(f"│  Interface: {CONFIG['interface']}", C.GRAY))
    print()
