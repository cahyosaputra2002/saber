"""Php2shell-defend plugin — passive defensive audit for the 2026 php2shell CVEs.

The twin module `php2shell` proves compromise on a target you own or hold
written scope for (proof-of-access, command-capped). This one runs the OPPOSITE
direction: it tells a defender whether a target is exposed to
CVE-2026-109618 / CVE-2026-109619 without sending anything an IDS would flag as
an attack — plain GETs of the page the target already serves:

- PHP version via `X-Powered-By`/`Server` headers (disclosed by default builds;
  the disclosure itself is a hardening gap worth reporting)
- SAPI inference: Apache + mod_php (the CVE-2026-109619 UAF chain), nginx +
  PHP header (php-fpm, the stale-state/FPM path), or unknown
- Verdict against the fixed versions from the 21 Oct 2026 advisory:
  8.5.12 / 8.4.27 / 8.3.36 / 8.2.35. Branches 8.1 and older are EOL and will
  never get a patch — reported as a finding of its own, because isolation
  becomes the only mitigation left.

risk_level is "passive": nothing is POSTed, no payload is sent, and dry_run is
honored (the module records intent and fetches nothing). Detection rules
(Suricata/Sigma/ModSecurity) and the upstream scanner that the verdict points
at are staged under `tools/php2shell-detect` — see `docs/php2shell-defend/`.
A version this module CANNOT read is NOT reported as "safe": it stays an info
finding with an internal-verification checklist, because a silent server is
not a patched server.

All fetches go through the injectable HttpProvider, so tests never touch the
network, and every target passes the hard scope gate before anything is
requested.
"""

from __future__ import annotations

import re
from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin

_CVES = ("CVE-2026-109618", "CVE-2026-109619")

# Fixed versions from the PHP security advisory (21 Oct 2026).
_FIXED = {
    "8.5": ((8, 5, 12), "8.5.12"),
    "8.4": ((8, 4, 27), "8.4.27"),
    "8.3": ((8, 3, 36), "8.3.36"),
    "8.2": ((8, 2, 35), "8.2.35"),
}
# 8.0/8.1 and 7.x/5.x are end-of-life: no patch will ever be issued.
_EOL_MAX = (8, 1, 999)

_PHP_VER = re.compile(r"PHP/(\d+)\.(\d+)\.(\d+)", re.I)
_MODPHP = re.compile(r"mod_?php", re.I)
_APACHE = re.compile(r"apache", re.I)
_NGINX = re.compile(r"nginx", re.I)

_DETECT_DIR = "tools/php2shell-detect"
_RULES = (
    f"{_DETECT_DIR}/php2shell.rules — Suricata IDS",
    f"{_DETECT_DIR}/php2shell.lua — Suricata Lua detector",
    f"{_DETECT_DIR}/modsecurity.conf — ModSecurity / WAF",
    f"{_DETECT_DIR}/php2shell.sigma.yaml — Sigma / SIEM rule",
    f"{_DETECT_DIR}/scanner-check.py — upstream scanner (self-host)",
)
_HARDEN = (
    "Hide version: expose_headers tidak menulis X-Powered-By/Server PHP",
    "Upgrade ke cabang yang masih ditambal (8.2+), atau isolasi kalau EOL",
    "Pasang detection rules di IDS/WAF (tools/php2shell-detect)",
    "session.upload_progress nonaktif menutup vektor 109619 pada mod_php",
)


def _header(headers: dict[str, str], name: str) -> str:
    for key in (name, name.lower(), name.title()):
        if headers.get(key):
            return str(headers[key])
    return ""


def _parse_php_version(headers: dict[str, str]) -> tuple[int, int, int] | None:
    for name in ("X-Powered-By", "Server"):
        m = _PHP_VER.search(_header(headers, name))
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


class Php2shellDefendPlugin(SaberPlugin):
    name = "php2shell-defend"
    risk_level = "passive"   # read-only GET of a page the target already serves

    _UNSET: Any = object()

    def __init__(self, timeout_sec: Any = _UNSET,
                 http: HttpProvider | None = None) -> None:
        """`http` injectable so tests run without a network. timeout_sec falls
        back to GuardrailConfig unless set here."""
        self._explicit = not (timeout_sec is self._UNSET)
        self.timeout_sec = 15 if timeout_sec is self._UNSET else int(timeout_sec)
        self.http: HttpProvider = http if http is not None else RealHttp()

    # ---------- helpers ----------

    def _record(self, ctx: ModuleContext, target: str, severity: str,
                title: str, evidence: dict[str, Any]) -> dict[str, Any]:
        ctx.evidence.record_finding(Finding(
            module=self.name, target=target, severity=severity,
            title=title, evidence=evidence,
        ))
        return evidence

    def _sapi(self, server: str, powered: str, version) -> str:
        if _MODPHP.search(server) or _MODPHP.search(powered):
            return "mod_php"
        if _NGINX.search(server) and version is not None:
            return "php-fpm"
        if _APACHE.search(server) and version is not None:
            return "apache (sapi not disclosed)"
        return "unknown"

    # ---------- run ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.timeout_sec = ctx.config.php2shell_defend_timeout_sec

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            bases = ([target.rstrip("/")] if "://" in target
                     else [f"https://{target.rstrip('/')}",
                           f"http://{target.rstrip('/')}"])

            if ctx.dry_run:
                ctx.evidence.audit(actor=self.name,
                                   action="php2shell-defend.would_run",
                                   target=target, detail={"urls": bases})
                results.append({"target": target, "findings": [], "checks": {},
                                "recommendations": [], "dry_run": True})
                continue

            ctx.evidence.audit(actor=self.name, action="php2shell-defend.start",
                               target=target, detail={"urls": bases})
            fetched = None
            for base in bases:
                r = self.http.get(base, timeout=self.timeout_sec)
                ctx.evidence.audit(actor=self.name,
                                   action="php2shell-defend.probe",
                                   target=target,
                                   detail={"url": base, "status": r.status})
                if r.status != 0:
                    fetched = (base, r)
                    break
            if fetched is None:
                ev = self._record(ctx, target, "info",
                                  "php2shell-defend: target tidak menjawab "
                                  "— status tidak terverifikasi",
                                  {"surface": "php.reachability", "urls": bases,
                                   "cves": list(_CVES),
                                   "note": "target tidak merespon GET; "
                                           "verifikasi internal tetap wajib"})
                results.append({"target": target, "findings": [ev],
                                "checks": {"status": "unreachable"},
                                "recommendations": ["Verifikasi versi PHP "
                                                    "dari dalam (php -v)"]})
                continue

            base, r = fetched
            headers = dict(r.headers or {})
            server = _header(headers, "Server") or _header(headers, "server")
            powered = _header(headers, "X-Powered-By")
            version = _parse_php_version(headers)

            checks: dict[str, Any] = {"php_version": "",
                                      "sapi": self._sapi(server, powered, version),
                                      "status": "not-disclosed"}

            if version is None:
                ev = self._record(ctx, target, "info",
                                  "php2shell-defend: versi PHP tidak diungkap "
                                  "— status TIDAK bisa dinyatakan aman",
                                  {"surface": "php.version", "url": base,
                                   "server": server, "powered_by": powered,
                                   "cves": list(_CVES),
                                   "status": "not-disclosed",
                                   "note": "versi tersembunyi ≠ tertambal; "
                                           "cek internal wajib"})
                results.append({"target": target, "findings": [ev], "checks": checks,
                                "recommendations": list(_HARDEN)})
                continue

            checks["php_version"] = ".".join(map(str, version))
            branch = f"{version[0]}.{version[1]}"
            status: str
            fixed_in: str = ""
            severity: str
            title: str
            if branch in _FIXED:
                fixed_t, fixed_s = _FIXED[branch]
                fixed_in = fixed_s
                if version < fixed_t:
                    status = "vulnerable"
                else:
                    status = "fixed"
            elif version <= _EOL_MAX:
                status = "eol"
            else:
                status = "unknown-branch"

            checks["status"] = status
            sapi = checks["sapi"]
            if status == "fixed":
                severity, title = "info", (
                    f"php2shell-defend: PHP {checks['php_version']} sudah "
                    f"tertambal (fix {fixed_in}) — verify positif")
                recs: list[str] = ["Pertahankan cadangan rules (opsional)",
                                   "Tutup X-Powered-By tetap disarankan"]
            elif status == "eol":
                severity, title = "high", (
                    f"php2shell-defend: PHP {checks['php_version']} EOL — "
                    f"TIDAK akan pernah ditambal, isolasi/upgrade wajib")
                recs = ["Upgrade ke cabang 8.2+ SEGERA (EOL = tanpa patch)",
                        "Isolasi dari internet bila upgrade belum memungkinkan",
                        "Rules + mitigasi: docs/php2shell-defend"]
            elif status == "unknown-branch":
                severity, title = "info", (
                    f"php2shell-defend: PHP {checks['php_version']} lebih baru "
                    f"daripada tabel advisory modul — verifikasi manual")
                recs = ["Cek php.net advisories terbaru untuk cabang ini"]
            elif sapi.startswith("mod_php"):
                severity, title = "critical", (
                    f"php2shell-defend: PHP {checks['php_version']} (mod_php) "
                    f"RENTAN — rantai RCE 109619 siap (fix {fixed_in})")
                recs = [f"Update ke {fixed_in} SEKARANG (mod_php+prefork = "
                        f"chain paling siap dieksekusi)",
                        "Nonaktifkan session.upload_progress sementara",
                        "Pasang rules: " + "; ".join(_RULES[:3])]
            else:
                severity, title = "high", (
                    f"php2shell-defend: PHP {checks['php_version']} "
                    f"({sapi}) RENTAN (fix {fixed_in})")
                recs = [f"Update ke {fixed_in}",
                        "Pasang rules: " + "; ".join(_RULES[:3])]

            ev = self._record(
                ctx, target, severity, title,
                {"surface": "php.version", "url": base, "server": server,
                 "powered_by": powered, "php_version": checks["php_version"],
                 "branch": branch, "sapi": sapi, "status": status,
                 "fixed_in": fixed_in or None, "cves": list(_CVES),
                 "detection_rules": list(_RULES),
                 "advisory": "docs/php2shell-defend"})
            ctx.evidence.audit(actor=self.name,
                               action="php2shell-defend.done", target=target,
                               detail={"status": status, "severity": severity,
                                       "php_version": checks["php_version"],
                                       "sapi": sapi})
            results.append({"target": target, "findings": [ev], "checks": checks,
                            "recommendations": recs})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(Php2shellDefendPlugin())
