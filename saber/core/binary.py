"""External binary resolution + subprocess runner — shared by all plugins.

Every shell-out plugin resolves its tool exactly the way vulnscan resolves
nuclei:

  1. explicit `binary` argument (constructor, usually from saber.yaml)
  2. `<TOOL>_BINARY` environment variable
  3. `./tools/<path>` bundled next to the saber package
  4. `<name>` on PATH

Keeping this in one place means a new tool plugin never rewrites resolution
logic, and tests inject their own `runner` so no real binary is ever spawned.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Callable

# saber/core/binary.py -> saber/ -> project root.
TOOLS_DIR = Path(__file__).resolve().parents[2] / "tools"

Runner = Callable[[list[str], int], subprocess.CompletedProcess]


def find_binary(name: str, binary: str | None = None,
                bundled: tuple[str, ...] = ()) -> str | None:
    """Locate a usable executable for tool `name`, or None.

    `name` is the plain tool name ("nmap"); it sets the env var (`NMAP_BINARY`)
    and the PATH lookup. `bundled` lists candidate paths relative to `tools/`
    ("nmap.exe", "nmap/nmap.exe") — Windows archives unpack into subfolders, so
    more than one candidate is normal.
    """
    if binary and Path(binary).exists():
        return binary
    env = os.environ.get(f"{name.upper()}_BINARY")
    if env and Path(env).exists():
        return env
    for rel in bundled:
        candidate = TOOLS_DIR / rel
        if candidate.exists():
            return str(candidate)
    return shutil.which(name)


def run_binary(argv: list[str], timeout: int,
               cwd: str | None = None) -> subprocess.CompletedProcess:
    """Default subprocess runner. Tests never call this — they inject a fake.
    `cwd` is used by tools (nikto) that must run from their own directory."""
    return subprocess.run(
        argv, capture_output=True, timeout=timeout, text=True,
        encoding="utf-8", errors="replace", cwd=cwd,
    )
