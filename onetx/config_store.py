from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

from .colours import C, clr

def data_dir() -> str:
    """Settings, audit log and captures: the same place wherever ONetX is started."""
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "onetx")

DEFAULT_CONFIG: Dict[str, Any] = {
    "interface": "eth0",
    "pcap_dir": os.path.join(data_dir(), "captures"),
    "resolve_geo": False,                       # no external lookups unless wanted
    "max_sniff_packets": 1000,
    "log_traffic": True,
    "scan_timeout": 1.0,
    "max_threads": 100,
    "banner_timeout": 3.0,
}

def config_file() -> str:
    """A file in the current folder, as earlier versions wrote it, goes first."""
    for name in ("onetx_config.yaml", "onetx_config.json"):
        if os.path.isfile(name):
            return os.path.abspath(name)
    return os.path.join(data_dir(), "onetx_config.yaml")

def _scalar(text: str) -> Any:
    text = text.strip().strip("\"'")
    if text.lower() in ("true", "yes", "on", "false", "no", "off"):
        return text.lower() in ("true", "yes", "on")
    for kind in (int, float):
        try:
            return kind(text)
        except ValueError:
            continue
    return text

def fits(key: str, value: Any) -> bool:
    default = DEFAULT_CONFIG[key]
    if isinstance(default, bool):
        return isinstance(value, bool)
    if isinstance(default, (int, float)):
        return isinstance(value, (int, float) if isinstance(default, float) else int) and not isinstance(value, bool) and 0 < value <= 1_000_000
    return isinstance(value, str) and bool(value)

def load_config() -> Dict[str, Any]:
    """Wrong settings are named and replaced by the default."""
    cfg, path = dict(DEFAULT_CONFIG), config_file()
    if not os.path.isfile(path):
        return cfg
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if text.lstrip().startswith("{"):
            loaded = json.loads(text)
        else:
            lines  = [line.split(" #")[0] for line in text.splitlines() if ":" in line and not line.lstrip().startswith("#")]
            loaded = {k.strip(): _scalar(v) for k, _, v in (line.partition(":") for line in lines)}
    except (OSError, ValueError) as e:
        print(clr(f"  [!] {path}: {e} — using defaults", C.YELLOW))
        return cfg
    for key, value in loaded.items():
        if key not in cfg:
            print(clr(f"  [!] {path}: unknown setting {key}", C.YELLOW))
        elif not fits(key, value):
            print(clr(f"  [!] {path}: {key} cannot be {value!r}, using {cfg[key]!r}", C.YELLOW))
        else:
            cfg[key] = value
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    path = config_file()
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            if path.endswith(".json"):
                json.dump(cfg, f, indent=2)
            else:
                f.writelines(f"{k}: {str(v).lower() if isinstance(v, bool) else v}\n" for k, v in cfg.items())
    except OSError as e:
        print(clr(f"  [✘] Settings not saved: {e}", C.RED))
        return False
    return True

CONFIG: Dict[str, Any] = dict(DEFAULT_CONFIG)   # filled by main()

def safe_outdir(user_path: str) -> Optional[str]:
    """Resolve and create an output directory; None if it is refused."""
    if not user_path or "\x00" in user_path:
        return None
    d = os.path.realpath(os.path.expanduser(user_path))
    # Refuse writing into sensitive system roots
    if any(d == root or d.startswith(root + os.sep) for root in ("/etc", "/usr", "/bin", "/sbin", "/lib", "/boot", "/dev", "/proc", "/sys")):
        return None
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)   # captures hold what people wrote
        return d if os.access(d, os.W_OK) else None
    except OSError:
        return None

def ensure_output_dir() -> str:
    """The folder of the settings; another one is named, never taken silently."""
    safe = safe_outdir(CONFIG["pcap_dir"])
    if safe:
        return safe
    other = safe_outdir(DEFAULT_CONFIG["pcap_dir"])
    if not other:
        raise OSError(f"no folder to write to: neither {CONFIG['pcap_dir']} nor {DEFAULT_CONFIG['pcap_dir']}")
    print(clr(f"  [!] {CONFIG['pcap_dir']} cannot be used, writing to {other}", C.YELLOW))
    return other

def open_private(path: str, mode: str = "w"):
    """A new file only the owner can read."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(fd, "wb") if "b" in mode else os.fdopen(fd, "w", encoding="utf-8", errors="replace", newline="")

def free_path(folder: str, name: str, ext: str) -> str:
    path, n = os.path.join(folder, name + ext), 1
    while os.path.lexists(path):
        n += 1
        path = os.path.join(folder, f"{name}_{n}{ext}")
    return path
#  FORENSIC WARNING
