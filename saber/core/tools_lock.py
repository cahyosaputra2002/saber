"""Checksum pinning for bundled third-party tooling.

`tools/` holds hundreds of megabytes of binaries fetched from the internet —
nmap, sqlmap, mimikatz and friends. Until now nothing verified them: whatever
landed in that directory ran with the engagement's credentials. On a client
network that is a supply-chain hole, and it is cheap to close.

`tools.lock.json` maps bundled executables and Python scripts under `tools/`
(relative paths) to their SHA-256. Python entrypoints are checked even when
smaller than the binary size threshold. Three modes:

  off      no verification at all
  warn     (default) run anyway, print a loud warning on mismatch/unlocked
  require  refuse to run a bundled tool or Python script that does not match
           the lock

Only executables and direct Python script arguments *inside* `tools/` are
policed. System interpreters/binaries (PATH) belong to the OS package manager
and are out of scope for this file.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

LOCK_FILENAME = "tools.lock.json"
MODES = ("off", "warn", "require")


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def lock_key(path: str | Path, tools_dir: str | Path) -> str | None:
    """Path relative to tools/ in POSIX form, or None when outside tools/."""
    try:
        rel = Path(path).resolve().relative_to(Path(tools_dir).resolve())
    except (ValueError, OSError):
        return None
    return rel.as_posix()


def load_lock(lock_path: str | Path | None, tools_dir: str | Path) -> dict[str, str]:
    """Read the lock file; missing file is an empty lock, not an error."""
    path = Path(lock_path) if lock_path else Path(tools_dir).parent / LOCK_FILENAME
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read tool lock {path}: {exc}") from exc
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict):
        raise ValueError(f"tool lock {path} has no 'files' mapping")
    return {str(k): str(v) for k, v in files.items()}


def write_lock(entries: dict[str, str], lock_path: str | Path,
               tools_dir: str | Path) -> Path:
    path = Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {
        "_comment": "sha256 of bundled tools; regenerate with `saber tools lock`",
        "tools_dir": str(Path(tools_dir).name),
        "files": dict(sorted(entries.items())),
    }
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    return path


def scan_tools(tools_dir: str | Path, min_bytes: int = 4096,
               suffixes: tuple[str, ...] = (".exe", ".dll", ".bin", ".py", "")) -> dict[str, str]:
    """Hash executable assets and all Python entrypoint scripts under tools/."""
    root = Path(tools_dir)
    out: dict[str, str] = {}
    if not root.exists():
        return out
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in suffixes:
            continue
        try:
            # Python entrypoints are executable regardless of their size.
            if path.suffix.lower() != ".py" and path.stat().st_size < min_bytes:
                continue
            out[path.relative_to(root).as_posix()] = sha256_file(path)
        except OSError:
            continue
    return out


def verify_binary(path: str, tools_dir: str | Path, lock: dict[str, str],
                  mode: str = "warn") -> tuple[bool, str]:
    """Check one executable against the lock.

    Returns (ok, message). `ok` is False only for a *mismatch* or an unlocked
    file in `require` mode — an unverifiable path outside tools/ is not an
    error, because the OS owns it.
    """
    if mode not in MODES:
        raise ValueError(f"tool verification mode must be off|warn|require; got {mode!r}")
    if mode == "off":
        return True, ""
    key = lock_key(path, tools_dir)
    if key is None:
        return True, ""
    expected = lock.get(key)
    if not expected:
        msg = f"{key}: not in {LOCK_FILENAME} (unverified bundled binary)"
        return (mode != "require"), msg
    try:
        actual = sha256_file(path)
    except OSError as exc:
        return False, f"{key}: cannot hash ({exc})"
    if actual.lower() == expected.lower():
        return True, ""
    msg = (f"{key}: sha256 MISMATCH\n"
           f"    expected {expected}\n    actual   {actual}\n"
           f"    the binary changed since it was locked — re-fetch it or "
           f"regenerate the lock deliberately")
    return False, msg


def enforce(path: str, tools_dir: str | Path, lock_path: str | Path | None,
            mode: str) -> None:
    """Verify-or-die helper for the subprocess choke point."""
    if mode not in MODES:
        raise ValueError(f"tool verification mode must be off|warn|require; got {mode!r}")
    if mode == "off":
        return
    lock = load_lock(lock_path, tools_dir)
    ok, msg = verify_binary(path, tools_dir, lock, mode)
    if not msg:
        return
    if ok:
        print(f"[!] tools: {msg}", file=sys.stderr)
        return
    raise RuntimeError(f"tool verification failed ({os.path.basename(path)}): {msg}")


__all__ = [
    "LOCK_FILENAME", "MODES", "sha256_file", "lock_key", "load_lock",
    "write_lock", "scan_tools", "verify_binary", "enforce",
]
