#!/usr/bin/env python
"""WSL bridge for THC-Hydra (Windows side).

THC-Hydra publishes no Windows binaries — the project supports Windows only as
a Cygwin build, and Cygwin (full toolchain) is too heavy a dependency for this
machine. WSL2 already hosts the exploit stack (msfrpcd), so hydra lives there
and this script makes the Windows plugin talk to it.

The plugin resolves this file like any bundled binary and runs it with the
current interpreter; the script then execs `wsl.exe -e hydra` with the same
arguments. Wordlist / login-list paths given as Windows paths (C:\\...) are
rewritten to the /mnt/<drive>/... form WSL reads them through, so a Windows
wordlist configured in saber.yaml works without a second copy inside WSL.

One-time setup inside WSL (the password prompt belongs to Tuan, not the agent):

    sudo apt install -y hydra

Stdin/stdout/stderr pass straight through, so the plugin captures hydra's
output exactly as a native binary would.
"""

from __future__ import annotations

import re
import subprocess
import sys

# An absolute Windows path: drive letter, colon, then / or \.
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def to_wsl_path(path: str) -> str:
    """Map a Windows absolute path to its WSL mount form.

    C:\\Users\\x\\wl.txt -> /mnt/c/Users/x/wl.txt
    C:/Users/x/wl.txt   -> /mnt/c/Users/x/wl.txt
    anything else (already a WSL/POSIX path, bare words) is returned as-is.
    """
    if not _DRIVE_RE.match(path):
        return path
    drive = path[0].lower()
    rest = path[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def main(argv: list[str]) -> int:
    translated = [to_wsl_path(a) for a in argv]
    proc = subprocess.run(["wsl.exe", "-e", "hydra", *translated])
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
