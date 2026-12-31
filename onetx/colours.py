from __future__ import annotations

import os
import sys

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

_ON = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

def clr(text, *styles):
    return f"{''.join(styles)}{text}{C.RESET}" if _ON else str(text)

def plain(text) -> str:
    """Text from the network may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "·" for ch in str(text))

def cell(text, width, *styles):
    """Padded first, then coloured: colour codes have a length too."""
    return clr(plain(text).ljust(width), *styles)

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
    if sys.stdout.isatty():
        print("\033[H\033[2J\033[3J", end="", flush=True)

def pause():
    input(clr("\n  [↩] Press Enter to return to menu...", C.YELLOW))
