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
_TOOLS_POLICY = {"verify": None, "lock_path": None}

Runner = Callable[[list[str], int], subprocess.CompletedProcess]


def configure_tools_policy(*, verify: str, lock_path: str | None = None) -> None:
    """Set the active scan's configured bundled-tool verification policy."""
    from .tools_lock import MODES

    if verify not in MODES:
        raise ValueError("guardrails.tools.verify must be off|warn|require")
    _TOOLS_POLICY["verify"] = verify
    _TOOLS_POLICY["lock_path"] = lock_path or None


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
               cwd: str | None = None,
               verify: str | None = None) -> subprocess.CompletedProcess:
    """Default subprocess runner. Tests never call this — they inject a fake.

    `cwd` is used by tools (nikto) that must run from their own directory.
    `verify` selects the bundled-binary checksum policy ("off" | "warn" |
    "require"). When omitted, `SABER_TOOLS_VERIFY` overrides the active scan
    config, then the default "warn" applies. Verification happens here because
    this is the single choke point every shell-out plugin passes through.
    """
    from .tools_lock import enforce

    env_verify = os.environ.get("SABER_TOOLS_VERIFY")
    mode = verify if verify is not None else (
        env_verify if env_verify is not None else _TOOLS_POLICY["verify"] or "warn"
    )
    lock_path = _TOOLS_POLICY["lock_path"]
    enforce(argv[0], TOOLS_DIR, lock_path, mode)
    # For interpreter invocations, argv[0] is the system Python executable.
    # Verify the bundled script itself as well, when it is passed directly.
    if len(argv) > 1 and Path(argv[1]).suffix.lower() == ".py":
        enforce(argv[1], TOOLS_DIR, lock_path, mode)
    return subprocess.run(
        argv, capture_output=True, timeout=timeout, text=True,
        encoding="utf-8", errors="replace", cwd=cwd,
    )
