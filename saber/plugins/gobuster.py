"""Gobuster plugin — directory/file brute-force wrapper.

Runs the external `gobuster` binary against in-scope targets, parses its
quiet-mode output (one found path per line), and records one finding per
discovered path. In dry_run mode gobuster is not invoked at all.

A rejected flag makes gobuster >= 3.8 (urfave/cli v2) print "Incorrect Usage"
plus its whole help page and exit 1; that dump is detected and never misread
as findings, and a non-zero exit surfaces an error instead of a silent
zero-finding "success".

Gobuster will not run without a wordlist, and Saber does not ship one: if the
configured wordlist is missing the run aborts with an actionable error rather
than silently brute-forcing with a placeholder list.

Binary resolution, scope checks, config fallback, and evidence recording follow
the same rules as nmap/vulnscan: `find_binary` resolves the executable,
`ctx.scope.check()` gates every target, and tests inject a fake `runner` so no
real gobuster ever runs.
"""

from __future__ import annotations

import re
import socket
import ssl
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..core.binary import find_binary, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (gobuster_* fields).
# An argument equal to these means "not pinned by the caller" → config wins.
_DEFAULT_THREADS = 10
_DEFAULT_TIMEOUT_SEC = 600
_DEFAULT_MODES = ("dir",)

# tools/ candidates, Windows archives unpack into subfolders.
_BUNDLED = ("gobuster.exe", "gobuster/gobuster.exe")

_KNOWN_MODES = ("dir", "dns", "vhost")

# Path tokens that mark a find sensitive enough to lift above "info" when it
# also answers 200. Matched on word boundaries so "/monkey" (contains "key")
# does not trip the "key" rule.
_SENSITIVE_TOKENS = frozenset(
    {
        "admin",
        "admins",
        "backup",
        "backups",
        "config",
        "configuration",
        "secret",
        "secrets",
        "key",
        "keys",
        "password",
        "passwords",
        "db",
        "database",
        "sql",
        "shell",
        "upload",
        "uploads",
    }
)
# Dotfile-style markers never split into tokens, so match them on the raw path.
_DOTFILE_MARKERS = (".git", ".env")

# urfave/cli (gobuster >= 3.8) prints "Incorrect Usage: ..." plus the whole
# help page and exits 1 when it rejects a flag. Such a dump is never a
# discovery run, so output carrying the marker or the help skeleton yields no
# findings at all — every heading line is a single token the entry regex
# would otherwise record as a discovered path.
_USAGE_MARKERS = ("Incorrect Usage", "flag provided but not defined")
_USAGE_HEADINGS = frozenset(
    {
        "NAME:",
        "USAGE:",
        "COMMANDS:",
        "OPTIONS:",
        "VERSION:",
        "DESCRIPTION:",
        "GLOBAL OPTIONS:",
        "COPYRIGHT:",
        "AUTHOR:",
    }
)

_TOKEN_RE = re.compile(r"[^a-z0-9]+")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# "/admin (Status: 200) [Size: 1234]" — both trailing groups optional, so the
# old redirect-only format ("/backup", no status) still parses as a find.
_ENTRY_RE = re.compile(
    r"^(?P<path>\S*?)"
    r"\s*(?:\(Status:\s*(?P<status>\d+)\))?"
    r"\s*(?:\[Size:\s*(?P<size>[^\]]*)\])?"
    r"\s*$"
)


def _tcp_ok(ip: str, port: int, timeout: float) -> bool:
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _tls_ok(host: str, ip: str, port: int, timeout: float) -> bool:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return bool(tls.version())
    except (OSError, ssl.SSLError):
        return False


def _is_sensitive(path: str) -> bool:
    lowered = path.lower()
    if any(marker in lowered for marker in _DOTFILE_MARKERS):
        return True
    return bool(set(_TOKEN_RE.split(lowered)) & _SENSITIVE_TOKENS)


class GobusterPlugin(SaberPlugin):
    name = "gobuster"
    risk_level = "active"

    def __init__(
        self,
        binary: str | None = None,
        wordlist: str = "",
        threads: int = _DEFAULT_THREADS,
        modes: tuple[str, ...] | list[str] = _DEFAULT_MODES,
        timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
        runner: Any = None,
        scheme_probe: Any = None,
    ) -> None:
        """`runner` injects the subprocess call so tests never spawn gobuster.
        `scheme_probe` injects the http/https probe for the same reason."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.wordlist = wordlist
        self._explicit_wordlist = wordlist != ""
        self.threads = threads
        self._explicit_threads = threads != _DEFAULT_THREADS
        self.modes = list(modes)
        self._explicit_modes = tuple(modes) != _DEFAULT_MODES
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self._runner = runner or run_binary
        self._scheme_probe = scheme_probe or self._probe_scheme

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see exploit.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_binary and cfg.gobuster_binary:
            self._binary = cfg.gobuster_binary
        if not self._explicit_wordlist and cfg.gobuster_wordlist:
            self.wordlist = cfg.gobuster_wordlist
        if not self._explicit_threads:
            self.threads = cfg.gobuster_threads
        if not self._explicit_timeout:
            self.timeout_sec = cfg.gobuster_timeout_sec
        if not self._explicit_modes and cfg.gobuster_modes:
            self.modes = list(cfg.gobuster_modes)

    # ---------- argv ----------

    def _probe_scheme(self, host: str, ips: list[str]) -> str:
        """Pick a scheme by probing the wire: https if 443 accepts a TLS
        handshake, else http if 80 accepts a TCP connect, else fall back to
        https so a closed box still gets one honest attempt. `ips` come from
        the scope gate, so every address is already verified in scope."""
        for ip in ips:
            if _tls_ok(host, ip, 443, 3.0):
                return "https"
        for ip in ips:
            if _tcp_ok(ip, 80, 3.0):
                return "http"
        return "https"

    def _build_argv(self, exe: str, mode: str, url: str) -> list[str]:
        # dns brute-forces a domain, not a URL; the other modes take -u.
        # gobuster 3.8 (urfave/cli v2) renamed dns -d to --domain (--do) —
        # --domain is the one spelling valid across old and new builds.
        if mode == "dns":
            subject = (
                urlsplit(url).hostname
                or url.split("://", 1)[-1].split("/")[0].split(":")[0]
            )
            head = ["--domain", subject]
        else:
            head = ["-u", url]
        # -q quiet, --ne no stderr noise, --np no progress, --nc no color.
        return [
            exe,
            mode,
            *head,
            "-w",
            self.wordlist,
            "-t",
            str(self.threads),
            "-q",
            "--ne",
            "--np",
            "--nc",
        ]

    # ---------- parsing ----------

    @staticmethod
    def _parse_entries(stdout: str, mode: str) -> list[dict[str, Any]]:
        """Turn gobuster quiet output into one dict per discovered entry.

        Strips ANSI color (in case --nc is ignored by an older build), drops
        noise lines, and keeps both the modern "(Status: N) [Size: N]" form
        and the legacy bare-path form. A rejected-flag help dump is detected
        and discarded whole (see _USAGE_MARKERS): its heading lines are
        single tokens the entry regex would otherwise record as paths.
        """
        entries: list[dict[str, Any]] = []
        lines = [_ANSI_RE.sub("", raw).strip() for raw in stdout.splitlines()]
        if any(marker in line for line in lines for marker in _USAGE_MARKERS):
            return []
        if {"NAME:", "USAGE:", "OPTIONS:"} <= set(lines):
            return []
        for line in lines:
            if not line or line in _USAGE_HEADINGS:
                continue
            if line.startswith("Found:"):  # gobuster dns/vhost prefix
                line = line[len("Found:") :].strip()
            if not line:
                continue
            addrs = ""
            if mode == "dns" and " " in line:
                # gobuster >= 3.8 prints "<host> <ip>,<ip>,..." per find: the
                # host is the discovery, the address list rides as evidence.
                # The tail must be a comma-separated v4/v6 address list —
                # otherwise the line is noise and stays space-separated so
                # the entry regex still rejects it.
                host, _, rest = line.partition(" ")
                if rest and set(rest) <= set("0123456789abcdefABCDEF:.,"):
                    line, addrs = host, rest
            match = _ENTRY_RE.match(line)
            if not match:
                continue
            path = match.group("path")
            if not path:
                continue
            # dir mode prints paths; gobuster >= 3.8 drops the leading slash
            # ("admin.txt (Status: 200)"), older builds kept it. Normalize.
            if mode == "dir" and not path.startswith("/"):
                path = "/" + path
            status = int(match.group("status")) if match.group("status") else None
            entry = {"path": path, "status": status, "size": match.group("size")}
            if addrs:
                entry["addresses"] = addrs
            entries.append(entry)
        return entries

    @staticmethod
    def _severity(path: str, status: int | None) -> str:
        """Directory disclosure is info by default; a sensitive path that is
        actually readable (HTTP 200) is worth a low."""
        if status == 200 and _is_sensitive(path):
            return "low"
        return "info"

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        exe = find_binary("gobuster", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(
                actor="gobuster", action="binary.missing", target="*", detail={}
            )
            return {
                "module": self.name,
                "results": [],
                "error": "gobuster binary not found",
            }

        # gobuster refuses to run without a wordlist, and so do we — but with
        # an error that names the config key instead of a mystery exit code.
        if not self.wordlist or not Path(self.wordlist).is_file():
            ctx.evidence.audit(
                actor="gobuster",
                action="wordlist.missing",
                target="*",
                detail={"wordlist": self.wordlist},
            )
            return {
                "module": self.name,
                "results": [],
                "error": "gobuster requires a wordlist (set modules.gobuster.wordlist)",
            }

        unsupported = [m for m in self.modes if m not in _KNOWN_MODES]
        if unsupported:
            ctx.evidence.audit(
                actor="gobuster",
                action="mode.unsupported",
                target="*",
                detail={"modes": unsupported},
            )
            return {
                "module": self.name,
                "results": [],
                "error": f"unsupported gobuster mode(s): {', '.join(unsupported)}",
            }

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(
                    actor="gobuster",
                    action="target.skipped",
                    target=target,
                    detail={"reason": decision.reason},
                )
                continue

            # gobuster wants a URL for dir/vhost. Probe the wire to pick the
            # scheme unless the target already carries one.
            if "://" in target:
                url = target
            else:
                scheme = self._scheme_probe(decision.target, decision.resolved)
                ctx.evidence.audit(
                    actor="gobuster",
                    action="scheme.probe",
                    target=target,
                    detail={"scheme": scheme, "resolved": decision.resolved},
                )
                url = f"{scheme}://{target}"

            for mode in self.modes:
                argv = self._build_argv(exe, mode, url)

                if ctx.dry_run:
                    ctx.evidence.audit(
                        actor="gobuster",
                        action="gobuster.dry_run",
                        target=target,
                        detail={"would_run": argv, "mode": mode},
                    )
                    results.append(
                        {
                            "target": target,
                            "mode": mode,
                            "findings": [],
                            "dry_run": True,
                        }
                    )
                    continue

                ctx.evidence.audit(
                    actor="gobuster",
                    action="gobuster.start",
                    target=target,
                    detail={"argv": argv, "mode": mode},
                )
                try:
                    proc = self._runner(argv, self.timeout_sec)
                except subprocess.TimeoutExpired:
                    ctx.evidence.audit(
                        actor="gobuster",
                        action="gobuster.timeout",
                        target=target,
                        detail={"mode": mode, "timeout": self.timeout_sec},
                    )
                    results.append(
                        {
                            "target": target,
                            "mode": mode,
                            "findings": [],
                            "error": "timeout",
                        }
                    )
                    continue
                except OSError as exc:
                    ctx.evidence.audit(
                        actor="gobuster",
                        action="gobuster.error",
                        target=target,
                        detail={"mode": mode, "error": str(exc)},
                    )
                    results.append(
                        {
                            "target": target,
                            "mode": mode,
                            "findings": [],
                            "error": str(exc),
                        }
                    )
                    continue

                entries = self._parse_entries(proc.stdout or "", mode)
                if proc.returncode != 0:
                    # A partial run still parses (gobuster exits 1 on a bad
                    # wordlist after printing real finds) — but the stderr
                    # hint must reach the audit log either way.
                    stderr_lines = (proc.stderr or "").strip().splitlines()
                    ctx.evidence.audit(
                        actor="gobuster",
                        action="gobuster.nonzero",
                        target=target,
                        detail={
                            "mode": mode,
                            "returncode": proc.returncode,
                            "stderr": stderr_lines[0][:200] if stderr_lines else "",
                        },
                    )
                findings = []
                for entry in entries:
                    status = entry["status"]
                    title = (
                        f"{entry['path']} (HTTP {status})" if status else entry["path"]
                    )
                    severity = self._severity(entry["path"], status)
                    finding = {
                        "title": title,
                        "severity": severity,
                        "path": entry["path"],
                        "status": status,
                        "size": entry["size"],
                        "mode": mode,
                        "url": url,
                    }
                    if entry.get("addresses"):
                        finding["addresses"] = entry["addresses"]
                    findings.append(finding)
                    ctx.evidence.record_finding(
                        Finding(
                            module=self.name,
                            target=target,
                            severity=severity,
                            title=title,
                            evidence=finding,
                        )
                    )
                ctx.evidence.audit(
                    actor="gobuster",
                    action="gobuster.done",
                    target=target,
                    detail={
                        "mode": mode,
                        "findings": len(entries),
                        "returncode": proc.returncode,
                    },
                )
                result = {
                    "target": target,
                    "mode": mode,
                    "findings": findings,
                    "returncode": proc.returncode,
                }
                if proc.returncode != 0 and not entries:
                    result["error"] = (
                        f"gobuster exited {proc.returncode} with no results"
                    )
                results.append(result)
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(GobusterPlugin())
