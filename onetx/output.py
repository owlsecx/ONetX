from __future__ import annotations

import json
import os
import re
import socket
import time
from datetime import datetime

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG, ensure_output_dir, safe_outdir, save_config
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
        "/tmp/onet_captures",
        "/var/log/onet",
        os.path.expanduser("~/onet_captures"),
        "/opt/onet/captures",
        "./captures",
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
                os.makedirs(chosen, exist_ok=True)
                CONFIG["pcap_dir"] = chosen
                save_config(CONFIG)
                audit(f"Output directory set to: {chosen}")
                print(clr(f"\n  [✔] Output directory set to: {chosen}", C.GREEN))
            else:
                print(clr("  [✘] Invalid selection.", C.RED))
        except (ValueError, Exception) as e:
            print(clr(f"  [✘] Error: {e}", C.RED))
        time.sleep(1.5)

    else:
        return

# ─────────────────────────────────────────────
#  EXPORT HELPERS
# ─────────────────────────────────────────────
def export_json(data, prefix="export"):
    out_dir = ensure_output_dir()
    path = os.path.join(out_dir, f"{prefix}_{timestamp()}.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=str)
    print(clr(f"\n  [✔] JSON exported → {path}", C.GREEN))
    audit(f"JSON exported: {path}")
    return path

def export_txt(lines, prefix="report"):
    out_dir = ensure_output_dir()
    path = os.path.join(out_dir, f"{prefix}_{timestamp()}.txt")
    with open(path, "w") as f:
        for line in lines:
            ansi_escape = re.compile(r'\x1B[@-_][0-?]*[ -/]*[@-~]')
            f.write(ansi_escape.sub('', line) + "\n")
    print(clr(f"\n  [✔] TXT exported → {path}", C.GREEN))
    audit(f"TXT exported: {path}")
    return path

def export_html(title, sections):
    out_dir = ensure_output_dir()
    path = os.path.join(out_dir, f"{title.lower().replace(' ','_')}_{timestamp()}.html")
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ONet Forensic Report — {title}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Courier New', monospace; background: #0a0e1a; color: #c8d3f5; min-height: 100vh; }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 30px 20px; }}
  header {{ border-bottom: 2px solid #1e2d4d; padding-bottom: 20px; margin-bottom: 30px; }}
  .logo {{ font-size: 1.8em; font-weight: bold; color: #7dcfff; letter-spacing: 4px; }}
  .meta {{ color: #565f89; font-size: 0.85em; margin-top: 6px; }}
  .meta span {{ color: #7aa2f7; }}
  .section {{ background: #111827; border: 1px solid #1e2d4d; border-radius: 6px;
               margin-bottom: 24px; overflow: hidden; }}
  .section-header {{ background: #0d1b2a; padding: 12px 18px; font-size: 0.9em;
                      font-weight: bold; color: #7dcfff; border-bottom: 1px solid #1e2d4d;
                      letter-spacing: 2px; text-transform: uppercase; }}
  .section-body {{ padding: 16px 18px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82em; }}
  th {{ background: #0d1b2a; color: #7dcfff; padding: 8px 12px; text-align: left;
        border-bottom: 1px solid #1e2d4d; font-weight: normal; letter-spacing: 1px; }}
  td {{ padding: 7px 12px; border-bottom: 1px solid #0d1b2a; color: #a9b1d6; }}
  tr:hover td {{ background: #13203a; }}
  .badge-green  {{ color: #9ece6a; }}
  .badge-red    {{ color: #f7768e; }}
  .badge-yellow {{ color: #e0af68; }}
  .badge-blue   {{ color: #7aa2f7; }}
  .badge-gray   {{ color: #565f89; }}
  .kv-row {{ display: flex; padding: 6px 0; border-bottom: 1px solid #0d1b2a; }}
  .kv-key {{ color: #7dcfff; width: 200px; flex-shrink: 0; }}
  .kv-val {{ color: #a9b1d6; }}
  footer {{ text-align: center; color: #565f89; font-size: 0.78em; margin-top: 40px;
             padding-top: 20px; border-top: 1px solid #1e2d4d; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="logo">◈ ONET FORENSIC REPORT</div>
    <div class="meta">
      Generated: <span>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span> &nbsp;|&nbsp;
      Tool: <span>ONetX v1.0</span> &nbsp;|&nbsp;
      Host: <span>{socket.gethostname()}</span> &nbsp;|&nbsp;
      Report: <span>{title}</span>
    </div>
  </header>
"""
    for sec in sections:
        html += f'<div class="section"><div class="section-header">{sec["title"]}</div><div class="section-body">'
        if sec.get("type") == "table" and sec.get("rows"):
            html += '<table><thead><tr>'
            for h in sec.get("headers", []):
                html += f'<th>{h}</th>'
            html += '</tr></thead><tbody>'
            for row in sec["rows"]:
                html += '<tr>'
                for cell in row:
                    cls = ""
                    txt = str(cell)
                    if txt in ("OPEN", "ESTABLISHED", "LISTEN", "SUCCESS"):
                        cls = "badge-green"
                    elif txt in ("CLOSED", "FILTERED", "FAILED", "DOWN"):
                        cls = "badge-red"
                    elif txt.startswith("Local") or txt == "Unknown":
                        cls = "badge-gray"
                    html += f'<td class="{cls}">{txt}</td>'
                html += '</tr>'
            html += '</tbody></table>'
        elif sec.get("type") == "kv" and sec.get("pairs"):
            for k, v in sec["pairs"]:
                html += f'<div class="kv-row"><div class="kv-key">{k}</div><div class="kv-val">{v}</div></div>'
        elif sec.get("type") == "pre":
            html += f'<pre style="color:#a9b1d6;font-size:0.82em;white-space:pre-wrap">{sec.get("content","")}</pre>'
        html += '</div></div>'

    html += f"""
  <footer>ONetX v1.0 — owlsec.org — khaled.s.haddad — Report generated {datetime.now().isoformat()}</footer>
</div>
</body>
</html>"""
    with open(path, "w") as f:
        f.write(html)
    print(clr(f"\n  [✔] HTML report → {path}", C.GREEN))
    audit(f"HTML report exported: {path}")
    return path

def ask_export(data_json=None, lines_txt=None, html_title=None, html_sections=None):
    print()
    print(clr("  ┌─[ EXPORT OPTIONS ]", C.YELLOW))
    print(clr("  │", C.YELLOW))
    if data_json is not None:
        print(f"  {clr('│', C.YELLOW)}  {clr('[J]', C.CYAN)} Export as JSON")
    if lines_txt is not None:
        print(f"  {clr('│', C.YELLOW)}  {clr('[T]', C.CYAN)} Export as TXT")
    if html_title and html_sections:
        print(f"  {clr('│', C.YELLOW)}  {clr('[H]', C.CYAN)} Export as HTML report")
    print(f"  {clr('│', C.YELLOW)}  {clr('[A]', C.CYAN)} Export all formats")
    print(f"  {clr('│', C.YELLOW)}  {clr('[N]', C.CYAN)} Skip export")
    print(clr("  └" + "─" * 40, C.YELLOW))
    choice = input(clr("  [»] Choice > ", C.CYAN)).strip().lower()
    if choice in ("j", "a") and data_json is not None:
        export_json(data_json)
    if choice in ("t", "a") and lines_txt is not None:
        export_txt(lines_txt)
    if choice in ("h", "a") and html_title and html_sections:
        export_html(html_title, html_sections)

# ─────────────────────────────────────────────
#  MODULE 1: LIVE CONNECTIONS
# ─────────────────────────────────────────────
