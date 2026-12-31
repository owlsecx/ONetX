from __future__ import annotations

import logging
import os

from .colours import C, clr, plain
from .config_store import data_dir

_LOG = logging.getLogger("ONetX")

def log_path() -> str:
    return os.path.join(data_dir(), "onetx_audit.log")

def _ready() -> None:
    """The log is opened with the first entry, not when the program is loaded."""
    if _LOG.handlers:
        return
    _LOG.propagate = False
    _LOG.setLevel(logging.INFO)
    try:
        os.makedirs(data_dir(), mode=0o700, exist_ok=True)
        os.close(os.open(log_path(), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600))
        handler: logging.Handler = logging.FileHandler(log_path(), encoding="utf-8", errors="replace")
    except OSError as e:
        print(clr(f"  [!] No audit log is kept: {e}", C.YELLOW))
        handler = logging.NullHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s", "%Y-%m-%d %H:%M:%S"))
    _LOG.addHandler(handler)

def audit(msg, level="info"):
    _ready()
    _LOG.log({"warning": logging.WARNING, "error": logging.ERROR, "critical": logging.CRITICAL}.get(level, logging.INFO), "%s", plain(msg))
#  CONFIGURATION
