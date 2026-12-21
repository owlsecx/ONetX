from __future__ import annotations

import time

from .audit import audit
from .banner import banner
from .colours import C, clear, clr, section_header
from .config_store import CONFIG, save_config

def show_config():
    clear()
    banner()
    print(section_header("CONFIGURATION", 75))
    print()
    print(clr(f"  Config file: onet_config.yaml", C.GRAY))
    print(clr(f"  Output dir:  {CONFIG['pcap_dir']}", C.GRAY))
    print()
    print(clr("  ┌─[ CURRENT SETTINGS ]", C.CYAN))
    for key, val in CONFIG.items():
        print(f"  {clr('│', C.CYAN)}  {clr(key+':', C.YELLOW):<35} {clr(str(val), C.WHITE)}")
    print(clr("  └" + "─" * 55, C.CYAN))
    print()
    print(clr("  Edit a setting? Enter key name or Enter to skip:", C.WHITE))
    key_inp = input(clr("  [»] Key: ", C.CYAN)).strip()
    if key_inp and key_inp in CONFIG:
        val_inp = input(clr(f"  [»] New value for '{key_inp}' (current={CONFIG[key_inp]}): ", C.CYAN)).strip()
        if val_inp:
            # Type conversion
            orig = CONFIG[key_inp]
            try:
                if isinstance(orig, bool):
                    CONFIG[key_inp] = val_inp.lower() in ("true", "yes", "1")
                elif isinstance(orig, int):
                    CONFIG[key_inp] = int(val_inp)
                elif isinstance(orig, float):
                    CONFIG[key_inp] = float(val_inp)
                else:
                    CONFIG[key_inp] = val_inp
                save_config(CONFIG)
                print(clr(f"\n  [✔] Updated {key_inp} = {CONFIG[key_inp]}", C.GREEN))
                audit(f"Config updated: {key_inp} = {CONFIG[key_inp]}")
            except ValueError as e:
                print(clr(f"\n  [✘] Invalid value: {e}", C.RED))
        time.sleep(1.5)
    elif key_inp:
        print(clr(f"\n  [✘] Unknown key '{key_inp}'", C.RED))
        time.sleep(1)

# ─────────────────────────────────────────────
#  MAIN MENU
# ─────────────────────────────────────────────

# ─────────────────────────────────────────────
#  MODULE 13: OFFLINE PCAP ANALYZER (v1.0)
# ─────────────────────────────────────────────
