from __future__ import annotations

import argparse
import json
import os
import signal
import sys

from .audit import audit, log_path
from .banner import banner, show_help
from .colours import C, box_line, clear, clr, pause, plain
from .config_store import CONFIG, load_config
from .forensic import forensic_warning
from .identity import __version__
from .interrupt import single_interrupt
from .menu import MENU, draw_menu
from .output import report_page
from .packets import CaptureError
from .pcap import analyse_pcap, show_pcap

def main() -> None:
    parser = argparse.ArgumentParser(prog="ONetX", description=f"ONetX {__version__} — Network Forensic & PCAP Analyzer",
                                     epilog="Exit code: 0 done, 1 not readable or not allowed, 2 wrong option.")
    parser.add_argument("--version", action="version", version=f"ONetX {__version__}")
    parser.add_argument("--pcap", metavar="FILE", help="Analyse a saved pcap or pcapng file and exit (no root needed)")
    parser.add_argument("--json", action="store_true", help="With --pcap: print the result as JSON")
    parser.add_argument("--html", metavar="PAGE", help="With --pcap: also write one self-contained page")
    parser.add_argument("--agree", action="store_true", help="Skip interactive AGREE prompt (authorised use)")
    args = parser.parse_args()
    if (args.json or args.html) and not args.pcap:
        parser.error("--json and --html need --pcap")
    single_interrupt()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    CONFIG.clear()
    CONFIG.update(load_config())
    try:
        if args.pcap:
            sys.exit(_offline(os.path.realpath(os.path.expanduser(args.pcap)), args.json, args.html))
        if os.geteuid() != 0:
            print(clr("\n  [✘] ONetX requires ROOT privileges. Run with sudo.", C.RED))
            print(clr("      Or use: ONetX --pcap /path/to/file.pcap\n", C.DIM))
            sys.exit(1)
        if args.agree:
            audit("ONetX launched — AGREE via --agree flag")
        else:
            forensic_warning()
        _console()
    except EOFError:
        print()
    except KeyboardInterrupt:
        print(clr("\n\n  [!] Interrupted.\n", C.YELLOW), file=sys.stderr)
        audit("ONetX interrupted")
        sys.exit(130)

def _offline(path: str, as_json: bool, page: str) -> int:
    if as_json:
        try:
            data, sections, _ = analyse_pcap(path)
        except (OSError, CaptureError) as e:
            print(f"ONetX: {path}: {getattr(e, 'strerror', None) or e}", file=sys.stderr)
            return 1
        print(json.dumps(data, indent=2))
    else:
        shown = show_pcap(path)
        if not shown:
            return 1
        data, sections = shown
    if page:
        try:
            with open(page, "w", encoding="utf-8", errors="replace") as f:
                f.write(report_page("Offline PCAP Analysis", sections))
        except OSError as e:
            print(f"ONetX: page not written: {e}", file=sys.stderr)
            return 1
    return 0

def _console() -> None:
    modules = {item[0]: item[3] for item in MENU}
    while True:
        clear()
        banner()
        draw_menu()
        cmd = input(clr("  [»] ONetX > ", C.CYAN)).strip().lower()
        if cmd in ("0", "exit", "quit", "q"):
            break
        try:
            if cmd in ("h", "help", "?"):
                show_help(input(clr("\n  [»] Help topic (Enter for all): ", C.CYAN)).strip().lower() or None)
            elif cmd.startswith("h "):
                show_help(cmd[2:].strip())
            elif cmd in modules:
                audit(f"Module invoked: {cmd}")
                modules[cmd]()
            else:
                print(clr(f"\n  [✘] Unknown command: '{plain(cmd)}'  — type 'H' for help.", C.RED))
            pause()
        except KeyboardInterrupt:
            print(clr("\n  [!] Module interrupted.", C.YELLOW))
    audit("ONetX session ended")
    print()
    print(box_line(65, "─"))
    print(clr(f"  ONetX {__version__} — Session ended. Log: {log_path()}", C.DIM))
    print(box_line(65, "─"))
    print()
