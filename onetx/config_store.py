from __future__ import annotations

import json
import os

from .deps import _HAS_YAML, yaml

DEFAULT_CONFIG = {
    "interface": "eth0",
    "pcap_dir": "/tmp/onetx_captures",
    "resolve_geo": False,  # v1.0: off by default — no external lookups
    "max_sniff_packets": 1000,
    "log_traffic": True,
    "scan_timeout": 1.0,
    "max_threads": 100,
    "banner_timeout": 3.0,
}

def _cfg_paths():
    """Prefer YAML when available; fall back to JSON (v1.0)."""
    if _HAS_YAML:
        return "onetx_config.yaml", "yaml"
    return "onetx_config.json", "json"

def load_config():
    cfg_path, kind = _cfg_paths()
    if not os.path.exists(cfg_path):
        try:
            with open(cfg_path, "w") as f:
                if kind == "yaml":
                    yaml.dump(DEFAULT_CONFIG, f, default_flow_style=False)
                else:
                    json.dump(DEFAULT_CONFIG, f, indent=2)
        except OSError:
            pass
        return dict(DEFAULT_CONFIG)
    try:
        with open(cfg_path, "r") as f:
            if kind == "yaml":
                loaded = yaml.safe_load(f) or {}
            else:
                loaded = json.load(f) or {}
            merged = dict(DEFAULT_CONFIG)
            merged.update(loaded)
            return merged
    except Exception:
        return dict(DEFAULT_CONFIG)

def save_config(cfg):
    cfg_path, kind = _cfg_paths()
    with open(cfg_path, "w") as f:
        if kind == "yaml":
            yaml.dump(cfg, f, default_flow_style=False)
        else:
            json.dump(cfg, f, indent=2)

CONFIG = dict(DEFAULT_CONFIG)  # lazy-filled in main()/ensure

def safe_outdir(user_path: str) -> str | None:
    """Resolve and create an output directory safely (no null bytes / escape)."""
    if not user_path or "\x00" in user_path:
        return None
    try:
        d = os.path.realpath(os.path.expanduser(user_path))
        # Refuse writing into sensitive system roots
        forbidden = ("/etc", "/usr", "/bin", "/sbin", "/boot", "/dev", "/proc", "/sys")
        for root in forbidden:
            if d == root or d.startswith(root + os.sep):
                return None
        os.makedirs(d, exist_ok=True)
        return d
    except OSError:
        return None


def ensure_output_dir(path=None):
    d = path or CONFIG["pcap_dir"]
    safe = safe_outdir(d)
    if not safe:
        # Fallback to /tmp sandbox
        safe = safe_outdir("/tmp/onetx_captures") or "/tmp"
        CONFIG["pcap_dir"] = safe
    return safe

# ─────────────────────────────────────────────
#  FORENSIC WARNING
# ─────────────────────────────────────────────
