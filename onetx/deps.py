from __future__ import annotations

# Optional dependency: PyYAML (used for YAML config / export when present).
try:
    import yaml  # type: ignore
    _HAS_YAML = True
except ImportError:
    yaml = None  # type: ignore
    _HAS_YAML = False
