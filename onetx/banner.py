from __future__ import annotations

from .colours import C, box_line, cell, clear, clr, section_header
from .identity import __version__

def banner():
    print()
    print(clr(r"  ██████╗ ███╗   ██╗███████╗████████╗", C.CYAN, C.BOLD))
    print(clr(r" ██╔═══██╗████╗  ██║██╔════╝╚══██╔══╝", C.CYAN, C.BOLD))
    print(clr(r" ██║   ██║██╔██╗ ██║█████╗     ██║   ", C.TEAL, C.BOLD))
    print(clr(r" ██║   ██║██║╚██╗██║██╔══╝     ██║   ", C.TEAL, C.BOLD))
    print(clr(r" ╚██████╔╝██║ ╚████║███████╗   ██║   ", C.BLUE, C.BOLD))
    print(clr(r"  ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   ", C.BLUE, C.BOLD))
    print()
    print(clr("  Advanced Network Forensic & Traffic Analysis", C.MAGENTA, C.BOLD) +
          clr(f"  v{__version__}", C.YELLOW, C.BOLD))
    print(clr("  Deep Sniffing │ Geo-IP Mapping │ Forensic Logging │ PCAP", C.GRAY))
    print()
    print(clr("  Author : ", C.GRAY) + clr("khaled.s.haddad", C.CYAN) +
          clr("  │  Website : ", C.GRAY) + clr("owlsec.org", C.CYAN))
    print(box_line(65, "─"))
    print()

# ─────────────────────────────────────────────
#  HELP SYSTEM
# ─────────────────────────────────────────────
HELP_SECTIONS = {
    "overview": {
        "title": "OVERVIEW",
        "content": [
            ("ONetX", "Advanced Network Forensic & Traffic Analysis Framework"),
            ("Version", f"{__version__}"),
            ("Author", "khaled.s.haddad | owlsec.org"),
            ("Platform", "Debian/Linux (Root Required)"),
            ("Purpose", "Network monitoring, traffic capture, host discovery, port analysis"),
        ]
    },
    "modules": {
        "title": "MODULES & COMMANDS",
        "items": [
            ("[1]  Live Connections",      "Show all active TCP/UDP connections with Geo-IP and process name"),
            ("[2]  Raw Packet Sniffer",    "Capture raw packets to .pcap file with SHA256 integrity hash"),
            ("[3]  DNS Resolver",          "Forward/reverse lookup, MX/NS/TXT/SOA (needs dig)"),
            ("[4]  Port Scanner",          "TCP connect scanner: open, closed, filtered; usual service name"),
            ("[5]  ARP Host Discovery",    "Discover live hosts on local subnet via ARP broadcast"),
            ("[6]  Banner Grabber",        "Grab service banners from open ports (HTTP/FTP/SMTP/SSH...)"),
            ("[7]  Traffic Analyzer",      "Real-time protocol stats: packet counts, byte rates, top IPs"),
            ("[8]  Packet Decoder",        "Decode raw packets: Ethernet/IP/TCP/UDP/ICMP layer breakdown"),
            ("[9]  Interface Monitor",     "Live interface statistics: RX/TX bytes, errors, drops"),
            ("[10] Forensic Report",       "Generate detailed forensic HTML/JSON/TXT report"),
            ("[11] Output Directory",      "Set custom directory for all captures and exports"),
            ("[12] Configuration",         "View and edit runtime configuration settings"),
            ("[13] Offline PCAP Analyzer", "Read a saved pcap or pcapng: protocols, talkers, ports, integrity"),
            ("[H]  Help",                  "Show this help screen"),
            ("[0]  Exit",                  "Exit ONetX"),
        ]
    },
    "pcap": {
        "title": "PCAP CAPTURE DETAILS",
        "content": [
            ("Format",     "Standard libpcap format (compatible with Wireshark, tcpdump, tshark)"),
            ("Linktype",   "Ethernet (1)"),
            ("Integrity",  "SHA256 hash computed on capture completion"),
            ("Naming",     "capture_<TIME>.pcap in the output directory, readable only for you"),
            ("Max Packets","max_sniff_packets in the settings (default: 1000)"),
        ]
    },
    "legal": {
        "title": "LEGAL & ETHICAL NOTICE",
        "content": [
            ("Authorization", "ONLY use on networks you own or have explicit permission to test"),
            ("Privacy",       "Packet capture may expose sensitive data — handle with care"),
            ("Logging",       "All actions are logged to ~/.local/share/onetx/onetx_audit.log"),
            ("Liability",     "Author assumes no liability for misuse of this tool"),
        ]
    },
    "output": {
        "title": "OUTPUT FORMATS",
        "content": [
            ("JSON",    "Structured machine-readable export of connections/scan results"),
            ("TXT",     "Human-readable plaintext forensic report"),
            ("HTML",    "Self-contained page for any browser"),
            ("PCAP",    "Raw packet capture for Wireshark/tshark analysis"),
            ("LOG",     "Audit trail: ~/.local/share/onetx/onetx_audit.log"),
        ]
    },
    "config": {
        "title": "CONFIGURATION (~/.local/share/onetx/onetx_config.yaml)",
        "content": [
            ("interface",          "Network interface for sniffing (e.g. eth0, wlan0)"),
            ("pcap_dir",           "Default output directory for captures"),
            ("resolve_geo",        "Ask ip-api.com (unencrypted) where an address is (true/false)"),
            ("max_sniff_packets",  "Max packets to capture per session (int)"),
            ("log_traffic",        "Log connection details to audit file (true/false)"),
            ("scan_timeout",       "Socket timeout for port scans in seconds (float)"),
            ("max_threads",        "Max parallel threads for scanning (int)"),
            ("banner_timeout",     "Timeout for banner grabbing in seconds (float)"),
        ]
    }
}

def show_help(section=None):
    clear()
    banner()
    print(section_header("ONetX HELP & DOCUMENTATION", 75, C.CYAN))
    print()

    if section and section not in HELP_SECTIONS:
        print(clr(f"  [!] No topic '{section}': showing everything", C.YELLOW))
    if section and section in HELP_SECTIONS:
        sections_to_show = [section]
    else:
        sections_to_show = list(HELP_SECTIONS.keys())

    for sec_key in sections_to_show:
        sec = HELP_SECTIONS[sec_key]
        print(clr(f"  ┌─[ {sec['title']} ]", C.YELLOW, C.BOLD))

        if "content" in sec:
            for key, val in sec["content"]:
                k = cell("    " + key, 24, C.CYAN)
                v = clr(val, C.WHITE)
                print(f"  │  {k} {v}")

        if "items" in sec:
            for cmd, desc in sec["items"]:
                c = clr(f"{cmd:<24}", C.GREEN, C.BOLD)
                d = clr(desc, C.GRAY)
                print(f"  │    {c} {d}")

        print(clr("  └" + "─" * 60, C.YELLOW))
        print()

    print(clr("  ┌─[ HELP NAVIGATION ]", C.MAGENTA, C.BOLD))
    nav_opts = [
        ("h overview",  "Tool overview"),
        ("h modules",   "All modules"),
        ("h pcap",      "PCAP format details"),
        ("h legal",     "Legal notice"),
        ("h output",    "Output formats"),
        ("h config",    "Configuration keys"),
        ("h",           "Show everything"),
    ]
    for cmd, desc in nav_opts:
        print(f"  │    {cell(cmd, 22, C.CYAN)} {clr(desc, C.GRAY)}")
    print(clr("  └" + "─" * 60, C.MAGENTA))
    print()

# ─────────────────────────────────────────────
