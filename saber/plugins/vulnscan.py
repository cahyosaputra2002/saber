"""Vuln scan plugin — nuclei wrapper.

Runs the external `nuclei` binary against in-scope targets, parses its JSON
output, and records findings in the evidence store. In dry_run mode, nuclei is
not invoked at all.

The nuclei binary path is resolved in this order:
  1. explicit `binary` argument
  2. `NUCLEI_BINARY` env var
  3. `./tools/nuclei.exe` next to the saber package (bundled download)
  4. `nuclei` on PATH
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any

from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# Map nuclei severity → saber severity (kept coarse on purpose)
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
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return bool(tls.version())
    except (OSError, ssl.SSLError):
        return False


def find_nuclei(binary: str | None = None) -> str | None:
    """Locate a usable nuclei executable, or None."""
    if binary and Path(binary).exists():
        return binary
    env = os.environ.get("NUCLEI_BINARY")
    if env and Path(env).exists():
        return env
    bundled = Path(__file__).resolve().parents[2] / "tools" / "nuclei.exe"
    if bundled.exists():
        return str(bundled)
    on_path = shutil.which("nuclei")
    return on_path


class VulnScanPlugin(SaberPlugin):
    name = "vulnscan"
    risk_level = "active"

    def __init__(self, binary: str | None = None,
                 templates: list[str] | None = None,
                 timeout_sec: int = 900,
                 runner: Any = None,
                 scheme_probe: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn nuclei.
        `scheme_probe` injects the http/https probe for the same reason."""
        self._binary = binary
        self.templates = templates if templates is not None else []
        self.timeout_sec = timeout_sec
        self._runner = runner or self._default_runner
        self._scheme_probe = scheme_probe or self._probe_scheme

    # ---------- subprocess ----------

    def _default_runner(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        return subprocess.run(
            argv, capture_output=True, timeout=timeout, text=True,
            encoding="utf-8", errors="replace",
        )

    def _build_argv(self, target_url: str) -> list[str]:
        exe = find_nuclei(self._binary)
        argv = [exe, "-u", target_url, "-jsonl", "-silent", "-no-color",
                "-timeout", "10"]
        for t in self.templates:
            argv += ["-t", t]
        return argv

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
        info = raw.get("info", {}) or {}
        return {
            "template_id": raw.get("template-id") or raw.get("id"),
            "name": info.get("name", "unnamed"),
            "severity": SEVERITY_MAP.get((info.get("severity") or "info").lower(), "info"),
            "description": info.get("description", "")[:500],
            "reference": (info.get("reference") or [])[:5],
            "matched_at": raw.get("matched-at") or raw.get("host"),
            "type": raw.get("type", "http"),
            "curl": raw.get("curl-command"),
            "raw": raw,
        }

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        exe = find_nuclei(self._binary)
        if exe is None:
            ctx.evidence.audit(actor="vulnscan", action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "nuclei binary not found"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor="vulnscan", action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            # nuclei wants a URL. Probe the wire to pick the scheme: https when
            # 443 speaks TLS, else http when 80 answers, else https as a best
            # effort. A bare host with no TLS was previously forced to https
            # and silently returned zero findings.
            if "://" in target:
                url = target
            else:
                scheme = self._scheme_probe(decision.target, decision.resolved)
                ctx.evidence.audit(actor="vulnscan", action="scheme.probe",
                                   target=target,
                                   detail={"scheme": scheme,
                                           "resolved": decision.resolved})
                url = f"{scheme}://{target}"

            if ctx.dry_run:
                ctx.evidence.audit(actor="vulnscan", action="vulnscan.dry_run",
                                   target=target,
                                   detail={"would_run": self._build_argv(url)})
                results.append({"target": target, "findings": [], "dry_run": True})
                continue

            argv = self._build_argv(url)
            ctx.evidence.audit(actor="vulnscan", action="nuclei.start",
                               target=target, detail={"argv": argv})
            try:
                proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor="vulnscan", action="nuclei.timeout",
                                   target=target, detail={"timeout": self.timeout_sec})
                results.append({"target": target, "findings": [], "error": "timeout"})
                continue
            except OSError as exc:
                ctx.evidence.audit(actor="vulnscan", action="nuclei.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [], "error": str(exc)})
                continue

            raw_findings = self._parse_jsonl(proc.stdout or "")
            findings = [self._normalize(r) for r in raw_findings]
            for f in findings:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity=f["severity"],
                    title=f"{f['name']} [{f['template_id']}]",
                    evidence=f,
                ))
            ctx.evidence.audit(actor="vulnscan", action="nuclei.done",
                               target=target,
                               detail={"findings": len(findings),
                                       "returncode": proc.returncode})
            results.append({"target": target, "findings": findings})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(VulnScanPlugin())
