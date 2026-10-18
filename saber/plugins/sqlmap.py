"""Sqlmap plugin — SQL injection detection and exploitation wrapper.

Runs the external `sqlmap` binary in `--batch` mode against in-scope targets and
parses its stdout. Every injection technique sqlmap confirms on a parameter
becomes a critical finding (data access is demonstrable); the DBMS fingerprint
and any enumeration lines (current database, current user, available databases)
become separate info findings. In dry_run mode sqlmap is never invoked.

sqlmap ships as a Python script, so a resolved `.py` path is executed with the
current interpreter (sys.executable); a standalone build (`.exe`) runs directly.
Session reuse stays enabled (no --flush-session) so repeat runs are cheaper.

Binary resolution, scope checks, and evidence recording follow the same rules as
nmap/vulnscan: `find_binary` resolves the executable, `ctx.scope.check()` gates
every target, and tests inject a fake `runner` so no real sqlmap ever runs.
"""

from __future__ import annotations

import re
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..core.binary import find_binary, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (sqlmap_* fields). An
# argument equal to these means "not pinned by the caller" -> config wins.
_DEFAULT_LEVEL = 1
_DEFAULT_RISK = 1
_DEFAULT_TIMEOUT_SEC = 1200
_DEFAULT_TAMPER = ""
_DEFAULT_DATA = ""

# tools/ candidates, Windows archives unpack into subfolders.
_BUNDLED = ("sqlmap.py", "sqlmap/sqlmap.py")

# sqlmap output is line oriented; every pattern is anchored to a stripped line.
_TYPE_RE = re.compile(r"^Type:\s*(.+)$")
_TITLE_RE = re.compile(r"^Title:\s*(.+)$")
_PAYLOAD_RE = re.compile(r"^Payload:\s*(.+)$")
# "...: MySQL" and "[INFO] the back-end DBMS is MySQL" are both printed in the
# wild depending on version, so accept either spelling.
_DBMS_RE = re.compile(r"back-end DBMS:\s*(.+)|back-end DBMS is\s+(.+)", re.I)
_CURRENT_DB_RE = re.compile(r"current database:\s*['\"]?([^'\"]+)", re.I)
_CURRENT_USER_RE = re.compile(r"current user:\s*['\"]?([^'\"]+)", re.I)
_DBS_HEADER_RE = re.compile(r"^available databases\s*\[(\d+)\]:$", re.I)
_DB_LINE_RE = re.compile(r"^\[\*\]\s*(.+)$")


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


class SqlmapPlugin(SaberPlugin):
    name = "sqlmap"
    risk_level = "exploit"   # sqlmap actively exploits injections (dump, os-shell)

    def __init__(self, binary: str | None = None,
                 level: int = _DEFAULT_LEVEL,
                 risk: int = _DEFAULT_RISK,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 tamper: str = _DEFAULT_TAMPER,
                 data: str = _DEFAULT_DATA,
                 runner: Any = None,
                 scheme_probe: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn sqlmap.
        `scheme_probe` injects the http/https probe for the same reason."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.level = level
        self._explicit_level = level != _DEFAULT_LEVEL
        self.risk = risk
        self._explicit_risk = risk != _DEFAULT_RISK
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self.tamper = tamper
        self._explicit_tamper = tamper != _DEFAULT_TAMPER
        self.data = data
        self._explicit_data = data != _DEFAULT_DATA
        self._runner = runner or run_binary
        self._scheme_probe = scheme_probe or self._probe_scheme

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see exploit.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_binary and cfg.sqlmap_binary:
            self._binary = cfg.sqlmap_binary
        if not self._explicit_level:
            self.level = cfg.sqlmap_level
        if not self._explicit_risk:
            self.risk = cfg.sqlmap_risk
        if not self._explicit_timeout:
            self.timeout_sec = cfg.sqlmap_timeout_sec
        if not self._explicit_tamper:
            self.tamper = cfg.sqlmap_tamper
        if not self._explicit_data:
            self.data = cfg.sqlmap_data

    # ---------- argv ----------

    def _build_argv(self, exe: str, url: str, outdir: str) -> list[str]:
        # sqlmap is a Python script: a .py path needs the current interpreter,
        # a standalone build (.exe) is executed as-is.
        if exe.lower().endswith(".py"):
            argv = [sys.executable or "python", exe]
        else:
            argv = [exe]
        argv += ["-u", url,
                 "--batch",                    # never prompt: automation-safe
                 "--level", str(self.level),
                 "--risk", str(self.risk),
                 "--threads", "1",             # one worker: stay polite
                 "--output-dir", outdir]
        if self.data:
            # POST body, e.g. "log=admin&pwd=x" for a login form. sqlmap
            # switches to POST on its own when --data is present, and from
            # then on tests the body parameters instead of the query string.
            argv += ["--data", self.data]
        if self.tamper:
            argv += ["--tamper", self.tamper]
        return argv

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

    # ---------- parsing ----------

    @staticmethod
    def _parse_stdout(stdout: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Turn sqlmap stdout into (injection_points, info).

        sqlmap frames every confirmed injection in all-dash borders:

            Parameter: id (GET)
                Type: boolean-based blind
                Title: AND 5985=5985 - True
                Payload: id=1 AND 5985=5985

        One `Parameter:` box can hold several `Type:` blocks, and each block is
        its own exploitable technique — so each becomes its own injection point.
        `info` carries the DBMS fingerprint plus any enumeration lines sqlmap
        printed. Unexpected output yields empty collections rather than raising.
        """
        injections: list[dict[str, Any]] = []
        info: dict[str, Any] = {"dbms": "", "current_db": "",
                                "current_user": "", "databases": []}
        param: str | None = None
        pending: dict[str, str] = {}
        in_dbs = False

        def flush() -> None:
            nonlocal pending
            if param is not None and (pending.get("type")
                                      or pending.get("title")
                                      or pending.get("payload")):
                injections.append({
                    "param": param,
                    "type": pending.get("type", ""),
                    "title": pending.get("title", ""),
                    "payload": pending.get("payload", ""),
                })
            pending = {}

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                in_dbs = False
                continue

            if len(line) >= 3 and set(line) == {"-"}:
                # closing border of the current injection box
                if param is not None:
                    flush()
                    param = None
                in_dbs = False
                continue

            if line.startswith("Parameter:"):
                # flush a leftover block from a box whose border we never saw
                flush()
                body = line[len("Parameter:"):].strip()
                param = body.split("(", 1)[0].strip()
                in_dbs = False
                continue

            if param is not None:
                m = _TYPE_RE.match(line)
                if m:
                    if pending.get("type"):
                        flush()   # next technique of the same parameter
                    pending["type"] = m.group(1).strip()
                    continue
                m = _TITLE_RE.match(line)
                if m:
                    pending["title"] = m.group(1).strip()
                    continue
                m = _PAYLOAD_RE.match(line)
                if m:
                    pending["payload"] = m.group(1).strip()
                    continue

            # fingerprint + enumeration lines live outside the injection boxes
            m = _DBMS_RE.search(line)
            if m:
                value = next((g for g in m.groups() if g), "").strip()
                if value and not info["dbms"]:
                    info["dbms"] = value
                continue
            m = _CURRENT_DB_RE.search(line)
            if m:
                if not info["current_db"]:
                    info["current_db"] = m.group(1).strip()
                continue
            m = _CURRENT_USER_RE.search(line)
            if m:
                if not info["current_user"]:
                    info["current_user"] = m.group(1).strip()
                continue
            if _DBS_HEADER_RE.match(line):
                in_dbs = True
                continue
            if in_dbs:
                m = _DB_LINE_RE.match(line)
                if m:
                    info["databases"].append(m.group(1).strip())
                    continue
            in_dbs = False

        if param is not None:
            flush()   # last box if the run was cut short mid-output
        return injections, info

    @staticmethod
    def _info_findings(info: dict[str, Any], url: str) -> list[tuple[dict[str, Any], str]]:
        """Non-exploitative intel sqlmap printed -> separate info findings."""
        extras: list[tuple[dict[str, Any], str]] = []
        if info["dbms"]:
            extras.append((
                {"dbms": info["dbms"], "url": url},
                f"sqlmap: back-end DBMS {info['dbms']}",
            ))
        if info["current_db"]:
            extras.append((
                {"current_db": info["current_db"], "dbms": info["dbms"], "url": url},
                f"sqlmap: current database '{info['current_db']}'",
            ))
        if info["current_user"]:
            extras.append((
                {"current_user": info["current_user"], "dbms": info["dbms"], "url": url},
                f"sqlmap: current user '{info['current_user']}'",
            ))
        if info["databases"]:
            extras.append((
                {"databases": list(info["databases"]), "url": url},
                f"sqlmap: {len(info['databases'])} available databases",
            ))
        return extras

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        exe = find_binary("sqlmap", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(actor=self.name, action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "sqlmap binary not found"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            # sqlmap wants a URL. Keep an explicit scheme; otherwise probe the
            # wire (https on 443 TLS, else http on 80, else https best effort).
            if "://" in target:
                url = target
            else:
                scheme = self._scheme_probe(decision.target, decision.resolved)
                ctx.evidence.audit(actor=self.name, action="scheme.probe",
                                   target=target,
                                   detail={"scheme": scheme,
                                           "resolved": decision.resolved})
                url = f"{scheme}://{target}"

            if ctx.dry_run:
                # no temp dir is created: a dry run leaves nothing behind
                outdir = str(Path(tempfile.gettempdir()) / "saber-sqlmap-dryrun")
                argv = self._build_argv(exe, url, outdir)
                ctx.evidence.audit(actor=self.name, action="sqlmap.dry_run",
                                   target=target, detail={"would_run": argv})
                results.append({"target": target, "findings": [], "info": [],
                                "dry_run": True})
                continue

            outdir = tempfile.mkdtemp(prefix="saber-sqlmap-")
            argv = self._build_argv(exe, url, outdir)

            ctx.evidence.audit(actor=self.name, action="sqlmap.start",
                               target=target, detail={"argv": argv})
            try:
                proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor=self.name, action="sqlmap.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec})
                results.append({"target": target, "findings": [], "info": [],
                                "error": "timeout"})
                continue
            except OSError as exc:
                ctx.evidence.audit(actor=self.name, action="sqlmap.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [], "info": [],
                                "error": str(exc)})
                continue

            injections, info = self._parse_stdout(proc.stdout or "")

            findings: list[dict[str, Any]] = []
            for inj in injections:
                evidence = {
                    "param": inj["param"],
                    "type": inj["type"],
                    "title": inj["title"],
                    "payload": inj["payload"],
                    "dbms": info["dbms"],
                    "url": url,
                }
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="critical",
                    title=f"sql injection: {inj['param']} ({inj['type']})",
                    evidence=evidence,
                ))
                findings.append(evidence)

            extras = self._info_findings(info, url)
            for ev, title in extras:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="info",
                    title=title, evidence=ev,
                ))

            ctx.evidence.audit(actor=self.name, action="sqlmap.done",
                               target=target,
                               detail={"findings": len(findings),
                                       "info": len(extras),
                                       "injectable": bool(findings),
                                       "returncode": proc.returncode})
            results.append({"target": target, "findings": findings,
                            "info": [{"title": t, "evidence": e}
                                     for e, t in extras]})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(SqlmapPlugin())
