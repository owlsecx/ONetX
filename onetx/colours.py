from __future__ import annotations

import os

class C:
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    CYAN     = "\033[96m"
    WHITE    = "\033[97m"
    BOLD     = "\033[1m"
    RESET    = "\033[0m"
    MAGENTA  = "\033[95m"
    DIM      = "\033[2m"
    BLUE     = "\033[94m"
    ORANGE   = "\033[38;5;208m"
    PINK     = "\033[38;5;213m"
    TEAL     = "\033[38;5;51m"
    GRAY     = "\033[38;5;245m"
    UNDERLINE= "\033[4m"
    BG_RED   = "\033[41m"
    BG_BLUE  = "\033[44m"
    BG_GREEN = "\033[42m"

def clr(text, *styles):
    style_str = "".join(styles)
    return f"{style_str}{text}{C.RESET}"

def box_line(width=75, char="─", color=C.CYAN):
    return clr(char * width, color)

def section_header(title, width=75, color=C.CYAN):
    pad = (width - len(title) - 2) // 2
    line = "═" * pad + f" {title} " + "═" * pad
    if len(line) < width:
        line += "═"
    return clr(line, color)

# ─────────────────────────────────────────────
#  UTILITIES
# ─────────────────────────────────────────────
def clear():
    os.system('cls' if os.name == 'nt' else 'clear')

def pause():
    input(clr("\n  [↩] Press Enter to return to menu...", C.YELLOW))
