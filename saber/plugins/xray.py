"""Xray plugin — chaitin/xray web vulnerability scanner wrapper.

Runs the external `xray` binary (the `webscan` subcommand) against in-scope
URLs, parses its JSONL output, and records findings in the evidence store. In
dry_run mode xray is not invoked at all.

Xray speaks URLs, so a bare host is probed for a scheme first (https on 443 via
a TLS handshake, else http on 80, else https as a best effort) — the same rule
vulnscan uses for nuclei. The probe is injectable so tests never touch the wire.

Binary resolution, scope checks, and evidence recording follow the house style:
`find_binary` resolves the executable, `ctx.scope.check()` gates every target,
and tests inject a fake `runner` so no real xray ever runs.

Xray emits one JSON object per stdout line. Two shapes are seen in the wild and
both are tolerated here:

  * modern (nested): the interesting bits live under `finding`, `detail` and
    `target`, with the plugin name in `plugin`.
  * legacy (flat): `severity`, `url` and `affects` sit at the top level.
"""

from __future__ import annotations

import json
import socket
import ssl
import subprocess
from pathlib import Path
from typing import Any

from ..core.binary import find_binary, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (xray_timeout_sec /
# xray_plugins). An argument equal to these means "not pinned by the caller"
# → config wins.
_DEFAULT_TIMEOUT_SEC = 1200
_DEFAULT_PLUGINS = ""

# tools/ candidates — the Windows archive unpacks into a subfolder.
_BUNDLED = ("xray_windows_amd64.exe", "xray/xray_windows_amd64.exe", "xray.exe")

# xray severity → saber severity. xray has no "critical", but the entry is kept
# so an unexpected level still normalizes sanely; unknown levels → "info".
SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}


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
    tls_ctx = ssl.create_default_context()
    tls_ctx.check_hostname = False
    tls_ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with tls_ctx.wrap_socket(sock, server_hostname=host) as tls:
                return bool(tls.version())
    except (OSError, ssl.SSLError):
        return False


class XrayPlugin(SaberPlugin):
    name = "xray"
    risk_level = "active"

    def __init__(self, binary: str | None = None,
                 plugins: str = _DEFAULT_PLUGINS,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 runner: Any = None,
                 scheme_probe: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn xray.
        `scheme_probe` injects the http/https probe for the same reason.
        `plugins` is the xray plugin list (e.g. "sqldet,phantom"); empty means
        xray's built-in defaults, and the `--plugins` flag is then omitted."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.plugins = plugins
        self._explicit_plugins = plugins != _DEFAULT_PLUGINS
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self._runner = runner or run_binary
        self._scheme_probe = scheme_probe or self._probe_scheme

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see nmap.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_binary and cfg.xray_binary:
            self._binary = cfg.xray_binary
        if not self._explicit_plugins and cfg.xray_plugins:
            self.plugins = cfg.xray_plugins
        if not self._explicit_timeout:
            self.timeout_sec = cfg.xray_timeout_sec

    # ---------- argv ----------

    def _build_argv(self, exe: str, url: str) -> list[str]:
        argv = [exe, "webscan", "--url", url]
        if self.plugins:
            argv += ["--plugins", self.plugins]
        argv += ["--json-output", "-"]
        return argv

    # ---------- scheme ----------

    def _probe_scheme(self, host: str, ips: list[str]) -> str:
        """Pick a scheme by probing the wire: https if 443 accepts a TLS
        handshake, else http if 80 accepts a TCP connect, else fall back to
        https so a closed box still gets one honest attempt. `ips` come from
        the scope gate, so every address is already verified in scope.
        """
        for ip in ips:
            if _tls_ok(host, ip, 443, 3.0):
                return "https"
        for ip in ips:
            if _tcp_ok(ip, 80, 3.0):
                return "http"
        return "https"

    # ---------- parsing ----------

    @staticmethod
    def _parse_jsonl(stdout: str) -> list[dict[str, Any]]:
        """xray prints an ASCII banner before its JSONL, so only lines that
        start with `{` are parsed; malformed lines are skipped, not fatal."""
        findings: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return findings

    @staticmethod
    def _normalize(raw: dict[str, Any]) -> dict[str, Any]:
        """Normalize one xray finding from either the nested or the flat shape.

        Every field is read through chained `.get()` so a partial object degrades
        to defaults instead of raising.
        """
        finding = raw.get("finding") or {}
        detail = raw.get("detail") or {}
        target = raw.get("target") or {}
        plugin = raw.get("plugin") or "unknown"
        name = (finding.get("name") or raw.get("name")
                or detail.get("name") or "unnamed")
        severity = (raw.get("severity") or finding.get("severity")
                    or detail.get("severity") or "info")
        return {
            "plugin": plugin,
            "name": name,
            "severity": SEVERITY_MAP.get(str(severity).lower(), "info"),
            "url": raw.get("url") or target.get("url") or detail.get("addr") or "",
            "method": target.get("http_method") or raw.get("method") or "",
            "payload": detail.get("payload"),
            "description": finding.get("desc") or detail.get("desc") or "",
            "type": finding.get("type") or raw.get("type") or "",
            "affects": raw.get("affects") or "",
            "raw": raw,
        }

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        exe = find_binary("xray", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(actor="xray", action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "xray binary not found"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor="xray", action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            # xray needs a URL with a scheme. Probe the wire to pick one for a
            # bare host; an explicit scheme from the operator is honored as-is.
            if "://" in target:
                url = target
            else:
                scheme = self._scheme_probe(decision.target, decision.resolved)
                ctx.evidence.audit(actor="xray", action="scheme.probe",
                                   target=target,
                                   detail={"scheme": scheme,
                                           "resolved": decision.resolved})
                url = f"{scheme}://{target}"

            argv = self._build_argv(exe, url)

            if ctx.dry_run:
                ctx.evidence.audit(actor="xray", action="xray.dry_run",
                                   target=target, detail={"would_run": argv})
                results.append({"target": target, "findings": [], "dry_run": True})
                continue

            ctx.evidence.audit(actor="xray", action="xray.start",
                               target=target, detail={"argv": argv})
            try:
                try:
                    proc = self._runner(argv, self.timeout_sec,
                                        cwd=str(Path(exe).resolve().parent))
                except TypeError:  # injected runner without cwd support
                    proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor="xray", action="xray.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec})
                results.append({"target": target, "findings": [],
                                "error": "timeout"})
                continue
            except OSError as exc:
                ctx.evidence.audit(actor="xray", action="xray.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [],
                                "error": str(exc)})
                continue

            raw_findings = self._parse_jsonl(proc.stdout or "")
            findings = [self._normalize(r) for r in raw_findings]
            for f in findings:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity=f["severity"],
                    title=f"{f['plugin']}: {f['name']}",
                    evidence=f,
                ))
            ctx.evidence.audit(actor="xray", action="xray.done",
                               target=target,
                               detail={"findings": len(findings),
                                       "returncode": proc.returncode})
            results.append({"target": target, "findings": findings})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(XrayPlugin())
