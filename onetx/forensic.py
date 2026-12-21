from __future__ import annotations

import sys

from .audit import audit
from .colours import C, clear, clr

def forensic_warning():
    clear()
    print()
    print(clr("═" * 75, C.RED))
    print(clr("  *** N E T W O R K   F O R E N S I C   W A R N I N G ***", C.RED, C.BOLD))
    print(clr("═" * 75, C.RED))
    print()
    print(clr("  ⚠  PROMISCUOUS MODE", C.YELLOW, C.BOLD) + clr(" may impact network performance and CPU load.", C.WHITE))
    print(clr("  ⚠  PRIVACY", C.YELLOW, C.BOLD) + clr("       capturing traffic may expose sensitive information.", C.WHITE))
    print(clr("  ⚠  LEGAL", C.YELLOW, C.BOLD) + clr("         ensure you have authorization before capturing traffic.", C.WHITE))
    print(clr("  ⚠  AUDIT", C.YELLOW, C.BOLD) + clr("         all actions are logged to 'onet_audit.log'.", C.WHITE))
    print()
    print(clr("  This tool is intended for:", C.CYAN))
    print(clr("    ✔  Authorized network administrators", C.GREEN))
    print(clr("    ✔  Security researchers with proper authorization", C.GREEN))
    print(clr("    ✔  Forensic investigators on approved systems", C.GREEN))
    print(clr("    ✗  Unauthorized interception of network traffic", C.RED))
    print()
    print(clr("═" * 75, C.RED))
    audit("ONet launched — forensic warning acknowledged")
    try:
        val = input(clr("  Type 'AGREE' to acknowledge and proceed: ", C.WHITE)).strip().upper()
        if val != "AGREE":
            print(clr("\n  [!] Agreement required. Exiting.", C.RED))
            sys.exit(0)
    except (KeyboardInterrupt, EOFError):
        sys.exit(0)

# ─────────────────────────────────────────────
#  GEO-IP
# ─────────────────────────────────────────────
_geo_cache = {}
