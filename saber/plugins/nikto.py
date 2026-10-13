"""Nikto plugin — web server vulnerability scanner wrapper.

Runs the external `nikto` scanner against in-scope web targets, parses its
JSON report, and records one finding per reported issue. In dry_run mode
nikto is not invoked at all.

Nikto ships as a Perl script (`nikto.pl`), so a resolved `.pl` path is executed
through the Perl interpreter (`perl <path>`); a native `nikto` executable found
on PATH is run directly.

Binary resolution, scope checks, and evidence recording follow the same rules
as nmap/vulnscan: `find_binary` resolves the tool, `ctx.scope.check()` gates
every target, and tests inject a fake `runner` so no real scan ever runs.

Nikto's JSON report is one host object per scanned host (`host`, `ip`, `port`,
`banner`, `vulnerabilities`): upstream 2.5 prints a bare object, newer builds
print an array. The severity of an item lives in `itemseverity` on some builds
and is otherwise absent; upstream items fall back to "info".
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..core.binary import TOOLS_DIR, find_binary, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (nikto_* fields). An
# argument equal to these means "not pinned by the caller" → config wins,
# exactly like nmap.py / exploit.py.
_DEFAULT_TUNING = "x"
_DEFAULT_TIMEOUT_SEC = 900

# tools/ candidates — the nikto archive unpacks into a program/ subfolder.
_BUNDLED = ("nikto.pl", "program/nikto.pl", "nikto/program/nikto.pl",
            "nikto/nikto.pl")

# Nikto severities map 1:1 onto saber's; anything unrecognised is "info".
SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}

# Severity labels nikto buries inside a free-text `msg` when it emits no
# dedicated severity field: "[high] ...", "(medium) ...", "low: ...".
_MSG_SEVERITY = re.compile(
    r"\[(critical|high|medium|low|info)\]"
    r"|\((critical|high|medium|low|info)\)"
    r"|^\s*(critical|high|medium|low|info)\s*:",
    re.IGNORECASE,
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


def _split_host_port(target: str) -> tuple[str, int | None]:
    """Split a target into (host, port). A port is only returned when it is
    explicitly present; a scheme-less host yields None so the caller probes."""
    s = target.strip()
    if "://" not in s:
        s = "//" + s
    try:
        parts = urlsplit(s)
    except ValueError:
        return target.strip(), None
    netloc = parts.netloc or parts.path  # accept bare "host" or "host:port"
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]  # drop userinfo
    host, _, port_str = netloc.partition(":")
    port = int(port_str) if port_str.isdigit() else None
    return host.strip().strip("."), port


def _ensure_nikto_config(workdir: str) -> None:
    """Nikto refuses to run without a config file next to nikto.pl. Seed one
    from the shipped default on first use."""
    import os
    conf = os.path.join(workdir, "nikto.conf")
    if not os.path.exists(conf):
        default = os.path.join(workdir, "nikto.conf.default")
        if os.path.exists(default):
            shutil.copy(default, conf)


def _severity_of(item: dict[str, Any]) -> str:
    """Nikto puts the severity in `itemseverity` on some builds; upstream
    leaves it out, in which case a label may still be embedded in `msg`.
    Unknown or missing → "info"."""
    for key in ("itemseverity", "severity"):
        raw = item.get(key)
        if isinstance(raw, str):
            sev = raw.strip().lower()
            if sev in SEVERITY_MAP:
                return SEVERITY_MAP[sev]
    msg = item.get("msg")
    if isinstance(msg, str):
        match = _MSG_SEVERITY.search(msg)
        if match:
            label = next(g for g in match.groups() if g)
            return SEVERITY_MAP[label.lower()]
    return "info"


class NiktoPlugin(SaberPlugin):
    name = "nikto"
    risk_level = "active"

    def __init__(self, binary: str | None = None,
                 tuning: str = _DEFAULT_TUNING,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 runner: Any = None,
                 scheme_probe: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn nikto.
        `scheme_probe` injects the http/https probe for the same reason."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.tuning = tuning
        self._explicit_tuning = tuning != _DEFAULT_TUNING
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
        if not self._explicit_binary and cfg.nikto_binary:
            self._binary = cfg.nikto_binary
        if not self._explicit_tuning:
            self.tuning = cfg.nikto_tuning
        if not self._explicit_timeout:
            self.timeout_sec = cfg.nikto_timeout_sec

    # ---------- argv ----------

    @staticmethod
    def _base_argv(resolved: str) -> list[str] | None:
        """A `.pl` nikto runs through perl (which must be installed); a native
        executable runs directly. Returns None when perl is unavailable.
        Git-for-Windows ships a stripped perl without XML::Writer, so a
        vendored copy of the module is added to @INC when present."""
        if resolved.lower().endswith(".pl"):
            perl = shutil.which("perl")
            if not perl:
                return None
            argv = [perl]
            perl_lib = TOOLS_DIR / "perl-lib"
            if (perl_lib / "XML" / "Writer.pm").exists():
                argv += ["-I", str(perl_lib)]
            return argv + [resolved]
        return [resolved]

    def _build_argv(self, base: list[str], host: str, port: int,
                    outpath: str) -> list[str]:
        # Nikto cannot stream JSON to stdout (`-o -` yields an empty report),
        # so the report is written to `outpath` and read back after the run.
        return list(base) + [
            "-h", host,
            "-p", str(port),
            "-Tuning", str(self.tuning),
            "-Format", "json",
            "-o", outpath,
            "-nointeractive",
            "-timeout", "10",
            "-maxtime", str(self.timeout_sec),
        ]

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
    def _try_loads(text: str) -> list[dict[str, Any]] | None:
        """Parse JSON as either one host object or an array of them.
        Returns None for anything that is not a host document."""
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return None
        if isinstance(obj, dict):
            return [obj]
        if isinstance(obj, list):
            return [h for h in obj if isinstance(h, dict)]
        return None

    @staticmethod
    def _parse_json(stdout: str) -> list[dict[str, Any]]:
        """Nikto's JSON report may be preceded or trailed by banner/log lines
        (its `-o -` report still prints progress to stdout on some builds).
        Parse defensively and return [] on anything non-JSON rather than
        crashing the run."""
        text = (stdout or "").strip()
        if not text:
            return []
        # Try progressively wider slices: the whole stream, then trimmed to the
        # outermost braces, then one JSON object per line (JSONL-style output).
        candidates: list[str] = [text]
        start = text.find("{")
        if start != -1:
            end = text.rfind("}")
            if end > start:
                candidates.append(text[start:end + 1])
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("{") and stripped.endswith("}"):
                candidates.append(stripped)
        for candidate in candidates:
            hosts = NiktoPlugin._try_loads(candidate)
            if hosts:
                return hosts
        return []

    @staticmethod
    def _normalize(item: dict[str, Any], host_obj: dict[str, Any]) -> dict[str, Any]:
        msg = item.get("msg") or item.get("message") or ""
        if not isinstance(msg, str):
            msg = str(msg)
        return {
            "id": item.get("id"),
            "severity": _severity_of(item),
            "msg": msg,
            "title": msg[:200],
            "method": item.get("method"),
            "url": item.get("url"),
            "references": item.get("references") or item.get("refs") or [],
            "host": host_obj.get("host"),
            "ip": host_obj.get("ip"),
            "port": host_obj.get("port"),
            "banner": host_obj.get("banner") or host_obj.get("server_banner"),
            "raw": item,
        }

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        resolved = find_binary("nikto", self._binary, bundled=_BUNDLED)
        if resolved is None:
            ctx.evidence.audit(actor=self.name, action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "nikto binary not found"}

        base = self._base_argv(resolved)
        if base is None:
            ctx.evidence.audit(actor=self.name, action="perl.missing",
                               target="*", detail={"script": resolved})
            return {"module": self.name, "results": [],
                    "error": "perl interpreter required to run nikto"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            host, explicit_port = _split_host_port(target)
            if "://" in target:
                scheme = (urlsplit(target).scheme or "http").lower()
                port = explicit_port or (443 if scheme == "https" else 80)
            elif explicit_port:
                scheme = "https" if explicit_port == 443 else "http"
                port = explicit_port
            else:
                # A bare host carries no scheme: probe the wire the same way
                # vulnscan does, so a TLS-only box is not silently forced to
                # plain http and back to zero findings.
                scheme = self._scheme_probe(host, decision.resolved or [])
                port = 443 if scheme == "https" else 80
                ctx.evidence.audit(actor=self.name, action="scheme.probe",
                                   target=target,
                                   detail={"scheme": scheme,
                                           "resolved": decision.resolved})

            with tempfile.NamedTemporaryFile(
                    mode="r", suffix=".json", delete=False) as tf:
                outpath = tf.name
            argv = self._build_argv(base, host, port, outpath)
            workdir = str(Path(resolved).resolve().parent)
            _ensure_nikto_config(workdir)

            if ctx.dry_run:
                ctx.evidence.audit(actor=self.name, action="nikto.dry_run",
                                   target=target, detail={"would_run": argv})
                results.append({"target": target, "findings": [],
                                "dry_run": True})
                Path(outpath).unlink(missing_ok=True)
                continue

            ctx.evidence.audit(actor=self.name, action="nikto.start",
                               target=target, detail={"argv": argv})
            try:
                try:
                    proc = self._runner(argv, self.timeout_sec, cwd=workdir)
                except TypeError:  # injected runner without cwd support
                    proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor=self.name, action="nikto.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec})
                results.append({"target": target, "findings": [],
                                "error": "timeout"})
                Path(outpath).unlink(missing_ok=True)
                continue
            except OSError as exc:
                ctx.evidence.audit(actor=self.name, action="nikto.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [],
                                "error": str(exc)})
                Path(outpath).unlink(missing_ok=True)
                continue

            report = Path(outpath)
            raw = report.read_text(encoding="utf-8", errors="replace") \
                if report.exists() else ""
            report.unlink(missing_ok=True)

            host_objs = self._parse_json(raw or (proc.stdout or ""))
            findings = [
                self._normalize(item, host_obj)
                for host_obj in host_objs
                for item in (host_obj.get("vulnerabilities") or [])
                if isinstance(item, dict)
            ]
            for f in findings:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity=f["severity"],
                    title=f["title"], evidence=f,
                ))
            banner = (host_objs[0] if host_objs else {}).get("banner") \
                or (host_objs[0] if host_objs else {}).get("server_banner")
            ctx.evidence.audit(actor=self.name, action="nikto.done",
                               target=target,
                               detail={"findings": len(findings),
                                       "hosts": len(host_objs),
                                       "returncode": proc.returncode})
            results.append({"target": target, "findings": findings,
                            "banner": banner, "returncode": proc.returncode})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(NiktoPlugin())
