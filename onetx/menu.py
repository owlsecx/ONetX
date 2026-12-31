from __future__ import annotations

from .arp import arp_discovery
from .banners import banner_grabber
from .colours import C, cell, clr
from .config_store import CONFIG
from .decoder import packet_decoder
from .dns import dns_resolver
from .interfaces import default_interface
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
    ("1",  "Live Connections",        "Process, optional Geo-IP",     live_connections),
    ("2",  "Raw Packet Sniffer",      "PCAP capture + SHA256",        raw_packet_sniffer),
    ("3",  "DNS Resolver",            "Forward & Reverse Lookup",     dns_resolver),
    ("4",  "Port Scanner",            "TCP: open, closed, filtered",    port_scanner),
    ("5",  "ARP Discovery",           "Local subnet host discovery",  arp_discovery),
    ("6",  "Banner Grabber",          "Service fingerprinting",       banner_grabber),
    ("7",  "Traffic Analyzer",        "Real-time protocol stats",     traffic_analyzer),
    ("8",  "Packet Decoder",          "Deep layer packet analysis",   packet_decoder),
    ("9",  "Interface Monitor",       "Live RX/TX statistics",        interface_monitor),
    ("10", "Forensic Report",         "HTML/JSON/TXT full report",    forensic_report),
    ("11", "Output Directory",        "Set capture/export path",      select_output_directory),
    ("12", "Configuration",           "View & edit settings",         show_config),
    ("13", "Offline PCAP Analyzer",   "Read a saved pcap or pcapng", offline_pcap_analyzer),
]

def draw_menu():
    print(clr("  ┌─[ MODULES ]" + "─" * 55, C.CYAN))
    for num, name, desc, _ in MENU:
        print(f"  {clr('│', C.CYAN)}  {clr(f'[{num:>2}]', C.CYAN)}  {cell(name, 24, C.WHITE, C.BOLD)}{clr('— ' + desc, C.GRAY)}")
    print(clr("  │", C.CYAN))
    print(f"  {clr('│', C.CYAN)}  {clr('[ H]', C.MAGENTA)}  {cell('Help', 24)}{clr('— All modules & usage guide', C.GRAY)}")
    print(f"  {clr('│', C.CYAN)}  {clr('[ 0]', C.RED)}  {cell('Exit', 24)}{clr('— Leave ONetX', C.GRAY)}")
    print(clr("  └" + "─" * 66, C.CYAN))
    print()
    print(clr(f"  Output: {CONFIG['pcap_dir']}  │  Interface: {default_interface()}", C.GRAY))
    print()
