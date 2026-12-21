from __future__ import annotations

import os
import signal
import sys
import time

from .audit import audit
from .banner import banner, show_help
from .colours import C, box_line, clear, clr, pause
from .config_store import CONFIG, ensure_output_dir, load_config
from .forensic import forensic_warning
from .menu import MENU, draw_menu
from .pcap import offline_pcap_analyzer

def main():
    import argparse as _ap
    parser = _ap.ArgumentParser(prog="ONetX",
                                description="ONetX v1.0 — Network Forensic & PCAP Analyzer")
    parser.add_argument("--version", action="version", version="ONetX v1.0")
    parser.add_argument("--pcap", metavar="FILE",
                        help="Run offline PCAP analysis non-interactively")
    parser.add_argument("--agree", action="store_true",
                        help="Skip interactive AGREE prompt (authorised use)")
    args, _unknown = parser.parse_known_args()

    CONFIG.clear()
    CONFIG.update(load_config())
    ensure_output_dir()

    if args.pcap:
        # Offline path does not need root
        if not os.path.isfile(os.path.expanduser(args.pcap)):
            print(clr(f"  [✘] PCAP not found: {args.pcap}", C.RED)); sys.exit(2)
        # Monkey-patch input for non-interactive offline
        path = os.path.realpath(os.path.expanduser(args.pcap))
        # Direct call by temporarily feeding path
        import builtins
        _orig = builtins.input
        answers = iter([path, "n"])  # path, then skip export
        builtins.input = lambda *a, **k: next(answers, "n")
        try:
            offline_pcap_analyzer()
        finally:
            builtins.input = _orig
        return

    if os.geteuid() != 0:
        print(clr("\n  [✘] ONetX requires ROOT privileges. Run with sudo.", C.RED))
        print(clr("      Or use: ONetX --pcap /path/to/file.pcap\n", C.DIM))
        sys.exit(1)

    if args.agree:
        audit("ONetX launched — AGREE via --agree flag")
    else:
        forensic_warning()

    def handle_signal(sig, frame):
        print(clr("\n\n  [!] Interrupted. Shutting down ONetX...", C.YELLOW))
        audit("ONetX interrupted by signal")
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    module_map = {item[0]: item[3] for item in MENU}

    try:
        while True:
            clear()
            banner()
            draw_menu()

            cmd = input(clr("  [»] ONetX > ", C.CYAN)).strip().lower()

            if cmd in ("0", "exit", "quit", "q"):
                print(clr("\n  [!] Shutting down ONetX...", C.MAGENTA))
                audit("ONetX session ended")
                break

            elif cmd in ("h", "help", "?"):
                print()
                topic = input(clr("  [»] Help topic (Enter for all): ", C.CYAN)).strip().lower()
                show_help(topic if topic else None)
                pause()
                continue

            elif cmd.startswith("h "):
                topic = cmd[2:].strip()
                show_help(topic)
                pause()
                continue

            elif cmd in module_map:
                try:
                    audit(f"Module invoked: {cmd}")
                    module_map[cmd]()
                except PermissionError:
                    print(clr("\n  [✘] Permission denied. Root required.", C.RED))
                except KeyboardInterrupt:
                    print(clr("\n  [!] Module interrupted.", C.YELLOW))
                pause()

            else:
                print(clr(f"\n  [✘] Unknown command: '{cmd}'  — type 'H' for help.", C.RED))
                time.sleep(1.2)

    except Exception as e:
        print(clr(f"\n  [✘] Critical error: {e}", C.RED))
        audit(f"Critical error: {e}", "critical")
    finally:
        print()
        print(box_line(65, "─"))
        print(clr("  ONetX v1.0 — Session ended. All logs saved to onet_audit.log", C.DIM))
        print(box_line(65, "─"))
        print()
