from __future__ import annotations

import os
import re
import subprocess
import sys
from typing import Dict, List

def run(cmd: List[str], timeout: int = 20) -> str:
    """Output of a program; OSError or RuntimeError with the reason if it fails."""
    env = {**os.environ, "LC_ALL": "C", "PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"}
    if hasattr(sys, "_MEIPASS"):                # a packaged program changes the library path
        before = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if before:
            env["LD_LIBRARY_PATH"] = before
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=timeout, env=env)
    except FileNotFoundError as e:
        raise RuntimeError(f"the program '{cmd[0]}' is not installed") from e
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"'{cmd[0]}' gave no answer in {timeout} s") from e
    if done.returncode != 0:
        raise RuntimeError(f"{cmd[0]}: {done.stderr.strip() or f'exit code {done.returncode}'}")
    return done.stdout

def split_address(text: str) -> str:
    """Address of "10.0.0.1:22", "[::1]:22" or "127.0.0.53%lo:53"."""
    return text.rpartition(":")[0].strip("[]").split("%")[0]

def connections(listening: bool = False) -> List[Dict[str, str]]:
    """TCP and UDP sockets from ss: Netid State Recv-Q Send-Q Local Peer Process"""
    found = []
    for line in run(["ss", "-H", "-tunlp" if listening else "-tunap"]).splitlines():
        m = re.match(r"(\S+)\s+(\S+)\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s*(.*)$", line.strip())
        if m:
            who = re.search(r'"([^"]+)",pid=(\d+)', m.group(5))
            found.append({"proto": m.group(1), "state": m.group(2), "local": m.group(3), "remote": m.group(4), "process": f"{who.group(1)} ({who.group(2)})" if who else "unknown"})
    return found
