"""Php2shell plugin — CVE-2026-109619 unauthenticated RCE chain for PHP.

Wraps the external php2shell toolkit (github.com/aarsaputra/php2shell, GPL-3.0):
a pure-HTTP exploit chain for the `session.upload_progress` stale-global-state
UAF in mod_php + Apache prefork, with zero target-side requirements (no upload
feature, no session page, no credentials). The toolkit is proof-of-access by
design — the proof command is capped at 14 bytes, limited to identity commands
(id/whoami plus an opt-in allow list), and sh/bash/nc/curl are permanently
blocked inside the tool itself. This module is risk_level "exploit", so the
CLI confirms before it ever runs and dry_run is honored.

The toolkit is a Python package (php2shell.py + lib/), so a resolved .py path
runs with the current interpreter (sys.executable); a standalone build runs
as-is. Its only third-party dependency on the exploit path, curl_cffi (JA3
impersonation), is optional and falls back to plain urllib — so the venv
interpreter works without extra installs, minus TLS-fingerprint stealth.

--yes is passed unconditionally: under Saber the tool runs without a tty, so
its own interactive prompt would always refuse and every chain would exit
"DIBATALKAN" without doing anything. Saber's confirm/dry-run gate is the
authoritative one. --force is NOT passed by default (config `force: false`): a
target that fails the toolkit's preflight is refused with exit 1 and the error
names the missing prerequisites, which is the honest outcome for a chain that
did not fire. Opt in per engagement when you accept the risk.

Each run drives `exploit -u <url> --json <tmpfile>`; the JSON report carries
detection (PHP version, verdict), preflight (score, readiness), and the exploit
result (success, proof, error) in one record. Without the report (tool refused
before writing, or crashed) the plugin falls back to parsing the tool's summary
lines. Unexpected output yields empty results rather than raising.

Binary resolution, scope checks, and evidence recording follow nmap/sqlmap:
`find_binary` resolves the script, `ctx.scope.check()` gates every target, and
tests inject a fake `runner` so no real php2shell ever runs.
"""

from __future__ import annotations

import json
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

# The only CVE the toolkit's chain implements; its parser rejects the other
# one (CVE-2026-109618, OOM corruption) as a usage error, so this is fixed.
_CVE = "CVE-2026-109619"

# Constructor defaults mirrored by GuardrailConfig (php2shell_* fields). An
# argument equal to these means "not pinned by the caller" -> config wins.
_DEFAULT_CMD = "id"
_DEFAULT_TIMEOUT_SEC = 600

# tools/ candidates, Windows archives unpack into subfolders.
_BUNDLED = ("php2shell/php2shell.py",)

# php2shell prints a summary block at the end of `exploit`; these anchor the
# stdout fallback when no JSON report exists (tool refused before writing it).
_PROOF_RE = re.compile(r"^proof\s*:\s*(.+)$")
_ERROR_RE = re.compile(r"^error\s*:\s*(.+)$")
_MISSING_RE = re.compile(r"^kurang\s*:\s*(.+)$")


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


def _read_report(path: str) -> dict[str, Any] | None:
    """Read the toolkit's --json report, or None when it was never written.

    `exploit` writes the report after the chain runs (mode, result, everything),
    but returns early — before writing — when preflight refuses the target or
    the proof command is rejected, so absence is a normal outcome.
    """
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    records = (payload or {}).get("results") or []
    return records[0] if records else None


def _last_line(text: str, pattern: re.Pattern[str]) -> str:
    """Last stripped line matching `pattern` (the tool's summary block), ''."""
    hit = ""
    for raw in (text or "").splitlines():
        m = pattern.match(raw.strip())
        if m:
            hit = m.group(1).strip()
    return "" if hit == "-" else hit


class Php2shellPlugin(SaberPlugin):
    name = "php2shell"
    risk_level = "exploit"   # fires an RCE chain at the target

    def __init__(self, binary: str | None = None,
                 cmd: str = _DEFAULT_CMD,
                 allow_cmd: list[str] | None = None,
                 force: bool | None = None,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 offsets_file: str = "",
                 profile: str = "",
                 proxy: str = "",
                 runner: Any = None,
                 scheme_probe: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn the tool.
        `scheme_probe` injects the http/https probe for the same reason.
        `force` is None (unset -> config wins), not False, so an explicit
        False keeps meaning "do not force" against a config that says true."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.cmd = cmd
        self._explicit_cmd = cmd != _DEFAULT_CMD
        self.allow_cmd = list(allow_cmd) if allow_cmd else []
        self._explicit_allow_cmd = bool(allow_cmd)
        self._force = bool(force) if force is not None else False
        self._explicit_force = force is not None
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self.offsets_file = offsets_file
        self._explicit_offsets_file = offsets_file != ""
        self.profile = profile
        self._explicit_profile = profile != ""
        self.proxy = proxy
        self._explicit_proxy = proxy != ""
        self._runner = runner or run_binary
        self._scheme_probe = scheme_probe or self._probe_scheme

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see sqlmap.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_binary and cfg.php2shell_binary:
            self._binary = cfg.php2shell_binary
        if not self._explicit_cmd and cfg.php2shell_cmd:
            self.cmd = cfg.php2shell_cmd
        if not self._explicit_allow_cmd and cfg.php2shell_allow_cmd:
            self.allow_cmd = list(cfg.php2shell_allow_cmd)
        if not self._explicit_force:
            self._force = bool(cfg.php2shell_force)
        if not self._explicit_timeout:
            self.timeout_sec = cfg.php2shell_timeout_sec
        if not self._explicit_offsets_file and cfg.php2shell_offsets_file:
            self.offsets_file = cfg.php2shell_offsets_file
        if not self._explicit_profile and cfg.php2shell_profile:
            self.profile = cfg.php2shell_profile
        if not self._explicit_proxy and cfg.php2shell_proxy:
            self.proxy = cfg.php2shell_proxy

    # ---------- argv ----------

    def _build_argv(self, exe: str, url: str, json_path: str) -> list[str]:
        # php2shell is a Python package: a .py path needs the current
        # interpreter (its lib/ sits next to the entrypoint), a standalone
        # build (.exe) is executed as-is.
        if exe.lower().endswith(".py"):
            argv = [sys.executable or "python", exe]
        else:
            argv = [exe]
        argv += ["exploit",                       # one URL, chain mode
                 "-u", url,
                 "--yes",                         # no tty under Saber; see module docstring
                 "--cmd", self.cmd,               # proof command (validated by the tool)
                 "--exploit-timeout", str(self.timeout_sec),
                 "--json", json_path]             # machine-readable report
        for extra in self.allow_cmd:
            argv += ["--allow-cmd", extra]
        if self._force:
            argv += ["--force"]                   # preflight override, opt-in
        if self.offsets_file:
            argv += ["--offsets-file", self.offsets_file]
        if self.profile:
            argv += ["--exploit-profile", self.profile]
        if self.proxy:
            argv += ["--proxy", self.proxy]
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

    def _outcome(self, record: dict[str, Any] | None,
                 proc: subprocess.CompletedProcess) -> dict[str, Any]:
        """Merge the JSON report (preferred) and the stdout summary into one
        outcome dict: success/proof/error/verdict/php_version/score/ready."""
        out: dict[str, Any] = {"success": False, "proof": "", "error": "",
                               "verdict": "", "php_version": "", "branch": "",
                               "fix_floor": "", "ready": None, "score": None,
                               "blockers": [], "duration": None}
        stdout = proc.stdout or ""
        det = (record or {}).get("detect") or {}
        pre = (record or {}).get("preflight") or {}
        expl = (record or {}).get("exploit") or {}
        out["verdict"] = det.get("verdict", "")
        out["php_version"] = det.get("php_version") or ""
        out["branch"] = det.get("branch") or ""
        out["fix_floor"] = det.get("fix_floor") or ""
        out["ready"] = pre.get("ready")
        out["score"] = pre.get("score")
        out["blockers"] = list(pre.get("blockers") or [])
        if expl:
            out["success"] = bool(expl.get("success"))
            out["proof"] = expl.get("proof") or ""
            out["error"] = expl.get("error") or ""
            if expl.get("duration") is not None:
                out["duration"] = expl.get("duration")
        # The tool exits 1 for both "refused by preflight" and "chain fired but
        # failed" — either it wrote the report (expl set) or it bailed early.
        if not out["success"] and not out["error"]:
            refused = "DITOLAK" in stdout or "DIBATALKAN" in stdout
            if refused:
                missing = _last_line(stdout, _MISSING_RE)
                out["error"] = ("target not ready for the chain"
                                + (f": {missing}" if missing else ""))
                if not out["blockers"] and missing:
                    out["blockers"] = [b.strip() for b in missing.split(",") if b.strip()]
            else:
                out["proof"] = out["proof"] or _last_line(stdout, _PROOF_RE)
                out["error"] = _last_line(stdout, _ERROR_RE)
        if not out["success"] and not out["error"] and proc.returncode != 0:
            out["error"] = f"php2shell exited {proc.returncode} without a report"
        return out

    def _info_evidence(self, oc: dict[str, Any], url: str) -> dict[str, Any]:
        return {"cve": _CVE, "php_version": oc["php_version"],
                "branch": oc["branch"], "verdict": oc["verdict"],
                "fix_floor": oc["fix_floor"], "ready": oc["ready"],
                "score": oc["score"], "url": url}

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        exe = find_binary("php2shell", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(actor=self.name, action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "php2shell toolkit not found"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            # php2shell requires a full URL. Keep an explicit scheme; otherwise
            # probe the wire (https on 443 TLS, else http on 80, else https
            # best effort), exactly like the sqlmap plugin.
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
                json_path = str(Path(tempfile.gettempdir())
                                / "saber-php2shell-dryrun.json")
                argv = self._build_argv(exe, url, json_path)
                ctx.evidence.audit(actor=self.name, action="php2shell.dry_run",
                                   target=target, detail={"would_run": argv})
                results.append({"target": target, "findings": [], "info": [],
                                "dry_run": True})
                continue

            outdir = tempfile.mkdtemp(prefix="saber-php2shell-")
            json_path = str(Path(outdir) / "report.json")
            argv = self._build_argv(exe, url, json_path)

            ctx.evidence.audit(actor=self.name, action="php2shell.start",
                               target=target, detail={"argv": argv})
            try:
                proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor=self.name, action="php2shell.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec})
                results.append({"target": target, "findings": [], "info": [],
                                "error": "timeout"})
                continue
            except OSError as exc:
                ctx.evidence.audit(actor=self.name, action="php2shell.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [], "info": [],
                                "error": str(exc)})
                continue

            record = _read_report(json_path)
            oc = self._outcome(record, proc)

            findings: list[dict[str, Any]] = []
            info: list[dict[str, Any]] = []

            if oc["success"]:
                evidence = {"cve": _CVE, "url": url, "cmd": self.cmd,
                            "proof": oc["proof"],
                            "php_version": oc["php_version"],
                            "verdict": oc["verdict"], "ready": oc["ready"],
                            "score": oc["score"], "duration": oc["duration"]}
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="critical",
                    title=f"RCE proof-of-access: php2shell {self.cmd} "
                          f"({_CVE})",
                    evidence=evidence,
                ))
                findings.append(evidence)
            elif oc["error"] and "not ready" in oc["error"]:
                ctx.evidence.audit(actor=self.name, action="php2shell.refused",
                                   target=target,
                                   detail={"blockers": oc["blockers"],
                                           "score": oc["score"],
                                           "verdict": oc["verdict"]})

            # Detection intel (even on a failed chain) is a separate info
            # finding: the PHP version + verdict decides follow-up work.
            if oc["php_version"]:
                ev = self._info_evidence(oc, url)
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="info",
                    title=f"php2shell: PHP {oc['php_version']} "
                          f"({oc['verdict']})",
                    evidence=ev,
                ))
                info.append({"title": f"php2shell: PHP {oc['php_version']} "
                                      f"({oc['verdict']})", "evidence": ev})

            ctx.evidence.audit(actor=self.name, action="php2shell.done",
                               target=target,
                               detail={"success": oc["success"],
                                       "findings": len(findings),
                                       "info": len(info),
                                       "verdict": oc["verdict"],
                                       "ready": oc["ready"],
                                       "score": oc["score"],
                                       "returncode": proc.returncode})
            entry: dict[str, Any] = {"target": target, "findings": findings,
                                     "info": info}
            if not oc["success"] and oc["error"]:
                entry["error"] = oc["error"]
            results.append(entry)
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(Php2shellPlugin())
