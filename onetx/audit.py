from __future__ import annotations

import logging

def audit(msg, level="info"):
    if level == "info":
        logging.info(msg)
    elif level == "warning":
        logging.warning(msg)
    elif level == "error":
        logging.error(msg)
    elif level == "critical":
        logging.critical(msg)

# ─────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────
