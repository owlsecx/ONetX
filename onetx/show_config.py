from __future__ import annotations

from .audit import audit
from .banner import banner
from .colours import C, cell, clear, clr, plain, section_header
from .config_store import CONFIG, DEFAULT_CONFIG, _scalar, config_file, fits, safe_outdir, save_config

def show_config():
    clear()
    banner()
    print(section_header("CONFIGURATION", 75))
    print()
    print(clr(f"  Config file: {config_file()}", C.GRAY))
    print()
    print(clr("  ┌─[ CURRENT SETTINGS ]", C.CYAN))
    for key, val in CONFIG.items():
        print(f"  {clr('│', C.CYAN)}  {cell(key + ':', 22, C.YELLOW)} {clr(str(val), C.WHITE)}")
    print(clr("  └" + "─" * 55, C.CYAN))
    print()
    key = input(clr("  [»] Name of a setting to change (Enter = none): ", C.CYAN)).strip()
    if not key:
        return
    if key not in CONFIG:
        print(clr(f"\n  [✘] Unknown setting '{plain(key)}'", C.RED))
        return
    typed = input(clr(f"  [»] New value for '{key}' (current={CONFIG[key]}): ", C.CYAN)).strip()
    if not typed:
        return
    value = typed if isinstance(DEFAULT_CONFIG[key], str) else _scalar(typed)
    if not fits(key, value) or key == "pcap_dir" and not safe_outdir(value):
        print(clr(f"\n  [✘] {key} cannot be '{plain(typed)}'", C.RED))
        return
    CONFIG[key] = value
    if save_config(CONFIG):
        print(clr(f"\n  [✔] Updated {key} = {value}", C.GREEN))
        audit(f"Config updated: {key} = {value}")
#  MAIN MENU
