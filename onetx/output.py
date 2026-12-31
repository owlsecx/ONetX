from __future__ import annotations

import json
import os
import socket
import time
from datetime import datetime

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG, DEFAULT_CONFIG, ensure_output_dir, free_path, open_private, safe_outdir, save_config
from .htmlkit import html_page, html_search, html_table
from .identity import __author__, __version__, __website__
from .utils import timestamp

def select_output_directory():
    clear()
    banner()
    print(section_header("OUTPUT DIRECTORY CONFIGURATION", 75))
    print()
    print(clr("  Current output directory:", C.CYAN) + f"  {clr(CONFIG['pcap_dir'], C.YELLOW, C.BOLD)}")
    print()
    print(clr("  Choose an option:", C.WHITE))
    print()
    print(f"    {clr('[1]', C.GREEN)} Use current: {clr(CONFIG['pcap_dir'], C.YELLOW)}")
    print(f"    {clr('[2]', C.GREEN)} Enter custom path")
    print(f"    {clr('[3]', C.GREEN)} Browse common locations")
    print(f"    {clr('[0]', C.RED)} Cancel")
    print()

    suggestions = [
        DEFAULT_CONFIG["pcap_dir"],
        "/var/log/onetx",
        os.path.expanduser("~/onetx_captures"),
        os.path.abspath("captures"),
    ]

    choice = input(clr("  [»] Choice > ", C.CYAN)).strip()

    if choice == "1":
        print(clr(f"\n  [✔] Keeping current: {CONFIG['pcap_dir']}", C.GREEN))
        time.sleep(1)
        return

    elif choice == "2":
        print()
        new_path = input(clr("  [»] Enter full directory path: ", C.CYAN)).strip()
        if not new_path:
            print(clr("  [✘] Empty path. Cancelled.", C.RED))
            time.sleep(1)
            return
        safe = safe_outdir(new_path)
        if not safe:
            print(clr("\n  [✘] Unsafe or invalid output directory.", C.RED))
            time.sleep(1.5)
            return
        CONFIG["pcap_dir"] = safe
        save_config(CONFIG)
        audit(f"Output directory changed to: {safe}")
        print(clr(f"\n  [✔] Output directory set to: {safe}", C.GREEN))
        time.sleep(1.5)

    elif choice == "3":
        print()
        print(clr("  Common locations:", C.CYAN))
        for i, path in enumerate(suggestions, 1):
            status = clr("✔", C.GREEN) if os.path.exists(path) else clr("○", C.GRAY)
            print(f"    {clr(str(i), C.YELLOW)}. {status}  {path}")
        print()
        sel = input(clr("  [»] Select number: ", C.CYAN)).strip()
        try:
            idx = int(sel) - 1
            if 0 <= idx < len(suggestions):
                chosen = suggestions[idx]
                if not safe_outdir(chosen):
                    raise ValueError(f"{chosen} cannot be written")
                CONFIG["pcap_dir"] = chosen
                save_config(CONFIG)
                audit(f"Output directory set to: {chosen}")
                print(clr(f"\n  [✔] Output directory set to: {chosen}", C.GREEN))
            else:
                print(clr("  [✘] Invalid selection.", C.RED))
        except ValueError as e:
            print(clr(f"  [✘] Error: {e}", C.RED))
        time.sleep(1.5)

    else:
        return

# ─────────────────────────────────────────────
#  EXPORT HELPERS
# ─────────────────────────────────────────────
def _write(title: str, ext: str, text: str) -> bool:
    try:
        name = "".join(c if c.isalnum() else "_" for c in title.lower())
        path = free_path(ensure_output_dir(), f"onetx_{name}_{timestamp()}", ext)
        with open_private(path) as f:
            f.write(text)
    except OSError as e:
        print(clr(f"\n  [✘] Not exported: {e}", C.RED))
        return False
    print(clr(f"\n  [✔] {ext[1:].upper()} exported → {path}", C.GREEN))
    audit(f"Exported: {path}")
    return True

def as_text(sections) -> str:
    """The sections of a report as text: everything the page shows."""
    out = []
    for sec in sections:
        out.append(f"[{sec['title']}]")
        if sec["type"] == "table":
            out.append(" | ".join(map(str, sec["headers"])))
            out += [" | ".join(map(str, row)) for row in sec["rows"]]
        elif sec["type"] == "kv":
            out += [f"{k}: {v}" for k, v in sec["pairs"]]
        else:
            out.append(sec["content"])
        out.append("")
    return "\n".join(out)

def report_page(title: str, sections) -> str:
    """Self-contained page; every text is escaped."""
    body = html_search("Filter all tables…")
    for sec in sections:
        body += "<h2>" + "".join(c if c not in "<>&\"" else " " for c in sec["title"]) + "</h2>"
        if sec["type"] == "table":
            body += html_table(sec["headers"], [[str(c) for c in row] for row in sec["rows"]], True) if sec["rows"] else "<p>none</p>"
        elif sec["type"] == "kv":
            body += html_table(["Name", "Value"], [[str(k), str(v)] for k, v in sec["pairs"]])
        else:
            body += html_table(["Line"], [[line] for line in sec["content"].splitlines()])
    return html_page("ONetX", __version__, f"{__author__} · {__website__}", title, [("Host", socket.gethostname()), ("Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))], body)

def ask_export(title: str, data, sections) -> None:
    """data goes to JSON, the sections to TXT and HTML."""
    print()
    print(clr("  ┌─[ EXPORT OPTIONS ]", C.YELLOW))
    for key, what in (("J", "Export as JSON"), ("T", "Export as TXT"), ("H", "Export as HTML page"), ("A", "Export all formats"), ("N", "Skip export")):
        print(f"  {clr('│', C.YELLOW)}  {clr(f'[{key}]', C.CYAN)} {what}")
    print(clr("  └" + "─" * 40, C.YELLOW))
    choice = input(clr("  [»] Choice > ", C.CYAN)).strip().lower()
    if choice in ("j", "a"):
        _write(title, ".json", json.dumps(data, indent=2, ensure_ascii=False, default=str))
    if choice in ("t", "a"):
        _write(title, ".txt", f"ONetX {__version__} — {title}\nGenerated: {datetime.now().isoformat(timespec='seconds')}\n\n" + as_text(sections))
    if choice in ("h", "a"):
        _write(title, ".html", report_page(title, sections))
#  MODULE 1: LIVE CONNECTIONS
