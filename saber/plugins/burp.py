"""Burp plugin — Burp Suite Professional REST API integration.

Drives an already-running Burp Pro instance through its REST API (default
http://127.0.0.1:1337): one scan per in-scope URL, polled to completion, and
every reported issue recorded as a Saber finding.

Burp must be running with the REST API enabled (User options -> Misc -> REST
API). When it is not reachable the plugin fails fast with an actionable error
instead of hanging on a poll loop, mirroring the exploit plugin's daemon check.

All traffic goes through the injectable HttpProvider, so tests never touch the
network. dry_run sends nothing to Burp at all — not even a health check — it
only records what would have been scanned, which is what an audit trail needs.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import time
from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, HttpResponse, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin

_DEFAULT_API_URL = "http://127.0.0.1:1337"
_DEFAULT_API_KEY_ENV = "SABER_BURP_API_KEY"
_DEFAULT_TIMEOUT_SEC = 60
_DEFAULT_SCAN_TIMEOUT_SEC = 1800

# Burp severity labels -> saber severity ("information" is Burp's word for info).
SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "information": "info",
    "info": "info",
}

# States that end the poll loop. Burp reports "succeeded" for a finished scan
# and "abandoned" for one the operator stopped; both mean "stop asking".
TERMINAL_STATES = frozenset({
    "succeeded", "completed", "finished",
    "abandoned", "failed", "cancelled", "canceled",
})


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


class BurpPlugin(SaberPlugin):
    name = "burp"
    risk_level = "active"   # a Burp scan sends live attack traffic to the target

    def __init__(self, api_url: str = _DEFAULT_API_URL,
                 api_key_env: str = _DEFAULT_API_KEY_ENV,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 scan_timeout_sec: int = _DEFAULT_SCAN_TIMEOUT_SEC,
                 http: HttpProvider | None = None,
                 scheme_probe: Any = None,
                 sleeper: Any = None) -> None:
        """`http` injects the REST client so tests never reach Burp.
        `scheme_probe` and `sleeper` are injected for the same reason: the
        probe opens real sockets and the sleeper would really sleep between
        poll cycles."""
        self._api_url = api_url
        self._explicit_api_url = api_url != _DEFAULT_API_URL
        self._api_key_env = api_key_env
        self._explicit_api_key_env = api_key_env != _DEFAULT_API_KEY_ENV
        self._timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self._scan_timeout_sec = scan_timeout_sec
        self._explicit_scan_timeout = scan_timeout_sec != _DEFAULT_SCAN_TIMEOUT_SEC
        self._http = http or RealHttp()
        self._scheme_probe = scheme_probe or self._probe_scheme
        self._sleeper = sleeper or time.sleep

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see nmap.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_api_url and cfg.burp_api_url:
            self._api_url = cfg.burp_api_url
        if not self._explicit_api_key_env and cfg.burp_api_key_env:
            self._api_key_env = cfg.burp_api_key_env
        if not self._explicit_timeout:
            self._timeout_sec = cfg.burp_timeout_sec
        if not self._explicit_scan_timeout:
            self._scan_timeout_sec = cfg.burp_scan_timeout_sec

    # ---------- transport ----------

    def _headers(self, ctx: ModuleContext) -> dict[str, str]:
        """Base headers, plus a Bearer key when the env var holds one.

        The key value is never logged — only that it is present or absent.
        """
        key = (os.environ.get(self._api_key_env) or "").strip()
        headers = {"Accept": "application/json"}
        if key:
            ctx.evidence.audit(actor=self.name, action="apikey.present",
                               target="*", detail={})
            headers["Authorization"] = f"Bearer {key}"
        else:
            ctx.evidence.audit(actor=self.name, action="apikey.missing",
                               target="*", detail={"env_var": self._api_key_env})
        return headers

    def _check_health(self, headers: dict[str, str]) -> tuple[str | None, str]:
        """Return (error message, audit action); (None, "") when Burp is up.

        401 means the key is wrong/missing-but-required: distinct from an
        unreachable daemon, because the operator's fix is different.
        """
        resp = self._http.get(f"{self._api_url}/v0.1/health",
                              headers=headers, timeout=self._timeout_sec)
        if resp.status == 404:
            # Newer Burp ships only the v2 surface; accept its health endpoint.
            resp = self._http.get(f"{self._api_url}/v2/health",
                                  headers=headers, timeout=self._timeout_sec)

        if resp.status == 401:
            return "burp API rejected the key", "daemon.unauthorized"
        if resp.error or resp.status == 0:
            return (f"burp REST API unreachable at {self._api_url}"
                    " (is burp running with the REST API enabled?)",
                    "daemon.unreachable")
        if not resp.ok:
            return (f"burp REST API unhealthy at {self._api_url}"
                    f" (HTTP {resp.status})", "daemon.unhealthy")
        return None, ""

    @staticmethod
    def _json(resp: HttpResponse) -> Any:
        try:
            return json.loads(resp.body)
        except (ValueError, TypeError):
            return None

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

    # ---------- scan ----------

    def _path(self, version: str, scan_id: str, suffix: str = "") -> str:
        base = "v0.1/scan" if version == "v0.1" else "v2/scans"
        return f"{self._api_url}/{base}/{scan_id}{suffix}"

    def _launch_scan(self, url: str, headers: dict[str, str]) -> tuple[HttpResponse, str]:
        """POST the scan, trying the flat v0.1 endpoint first and falling back
        to the v2 surface Burp Pro ships today. Returns the response and the
        version that answered, so every later request uses matching paths."""
        resp = self._http.post(f"{self._api_url}/v0.1/scan", body={"urls": [url]},
                               headers=headers, timeout=self._timeout_sec)
        if resp.status in (404, 405):
            resp = self._http.post(
                f"{self._api_url}/v2/scans",
                body={"scope": {"urls": [url]}, "scan_configuration": {}},
                headers=headers, timeout=self._timeout_sec)
            return resp, "v2"
        return resp, "v0.1"

    def _poll_once(self, scan_id: str, version: str,
                   headers: dict[str, str]) -> HttpResponse:
        return self._http.get(self._path(version, scan_id),
                              headers=headers, timeout=self._timeout_sec)

    @staticmethod
    def _state_of(resp: HttpResponse) -> str:
        data = BurpPlugin._json(resp) or {}
        return str(data.get("scan_status") or data.get("status")
                   or data.get("state") or "").lower()

    # ---------- issues ----------

    @staticmethod
    def _normalize_issue(raw: dict[str, Any]) -> dict[str, Any]:
        """One Burp issue -> saber shape. Every field is read through chained
        `.get()` so a partial object degrades to defaults instead of raising.
        """
        name = raw.get("issue_name") or raw.get("name") or "unnamed"
        url = raw.get("url") or ""
        path = raw.get("path") or ""
        return {
            "name": name,
            "severity": SEVERITY_MAP.get(str(raw.get("severity") or "info").lower(), "info"),
            "confidence": raw.get("confidence") or "",
            "url": url,
            "path": path,
            "type": raw.get("issue_type") or raw.get("label") or "",
            "detail": (raw.get("issue_detail") or raw.get("detail") or "")[:500],
            "remediation": (raw.get("remediation") or "")[:500],
        }

    def _collect_issues(self, ctx: ModuleContext, target: str, scan_id: str,
                        version: str, headers: dict[str, str]) -> list[dict[str, Any]]:
        """Fetch the issue list and record one finding per issue.

        v0.1 answers with a bare JSON array; v2 wraps it in {"issues": [...]}.
        """
        resp = self._http.get(self._path(version, scan_id, "/issues"),
                              headers=headers, timeout=self._timeout_sec)
        if not resp.ok:
            ctx.evidence.audit(actor=self.name, action="burp.issues.error",
                               target=target,
                               detail={"scan_id": scan_id, "status": resp.status,
                                       "error": resp.error})
            return []
        payload = self._json(resp)
        raw = payload if isinstance(payload, list) else (payload or {}).get("issues") or []
        findings = [self._normalize_issue(i) for i in raw if isinstance(i, dict)]
        for f in findings:
            ctx.evidence.record_finding(Finding(
                module=self.name, target=target, severity=f["severity"],
                title=f"{f['name']}: {f['url']}{f['path']}", evidence=f,
            ))
        return findings

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        headers = self._headers(ctx)

        # Fail fast if Burp's REST API is down — polling it would only hang.
        # dry_run skips even this: it records intent, sends zero traffic.
        if not ctx.dry_run:
            problem, action = self._check_health(headers)
            if problem is not None:
                ctx.evidence.audit(actor=self.name, action=action, target="*",
                                   detail={"api_url": self._api_url, "error": problem})
                return {"module": self.name, "results": [], "error": problem}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            # Burp scans a URL. A bare host is probed for https/http, like the
            # other web scanners; an operator-supplied scheme is kept as-is.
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
                ctx.evidence.audit(actor=self.name, action="burp.dry_run",
                                   target=target,
                                   detail={"would_scan": url,
                                           "api_url": self._api_url})
                results.append({"target": target, "findings": [], "dry_run": True})
                continue

            results.append(self._scan(ctx, target, url, headers))

        return {"module": self.name, "results": results}

    def _scan(self, ctx: ModuleContext, target: str, url: str,
              headers: dict[str, str]) -> dict[str, Any]:
        """Launch one scan, poll it to completion, collect its issues."""
        resp, version = self._launch_scan(url, headers)
        if not resp.ok:
            ctx.evidence.audit(actor=self.name, action="burp.scan.error",
                               target=target,
                               detail={"version": version, "status": resp.status,
                                       "error": resp.error})
            return {"target": target, "findings": [],
                    "error": f"burp scan launch failed ({version} HTTP {resp.status})"}

        launch = self._json(resp) or {}
        scan_id = launch.get("id") or launch.get("scan_id")
        if not scan_id:
            ctx.evidence.audit(actor=self.name, action="burp.scan.error",
                               target=target,
                               detail={"version": version, "body": resp.body[:200]})
            return {"target": target, "findings": [],
                    "error": f"burp scan launch returned no scan id ({version})"}

        ctx.evidence.audit(actor=self.name, action="burp.scan.start",
                           target=target,
                           detail={"url": url, "scan_id": scan_id, "version": version})

        # Poll once per interval until Burp reports a terminal state. The
        # deadline caps the whole wait; a slow scan yields partial results
        # rather than blocking the run forever.
        deadline = time.time() + self._scan_timeout_sec
        state, timed_out = "", False
        while True:
            poll = self._poll_once(scan_id, version, headers)
            if not poll.ok:
                ctx.evidence.audit(actor=self.name, action="burp.scan.error",
                                   target=target,
                                   detail={"scan_id": scan_id,
                                           "error": poll.error or f"HTTP {poll.status}"})
                return {"target": target, "findings": [], "scan_id": scan_id,
                        "error": f"burp status request failed (HTTP {poll.status})"}
            state = self._state_of(poll)
            ctx.evidence.audit(actor=self.name, action="burp.scan.poll",
                               target=target,
                               detail={"scan_id": scan_id, "status": state})
            if state in TERMINAL_STATES:
                break
            if time.time() + self._timeout_sec > deadline:
                timed_out = True
                break
            self._sleeper(self._timeout_sec)

        if timed_out:
            ctx.evidence.audit(actor=self.name, action="burp.scan.timeout",
                               target=target,
                               detail={"scan_id": scan_id,
                                       "timeout": self._scan_timeout_sec,
                                       "last_status": state})
            findings = self._collect_issues(ctx, target, scan_id, version, headers)
            ctx.evidence.audit(actor=self.name, action="burp.done", target=target,
                               detail={"findings": len(findings), "scan_id": scan_id,
                                       "status": state, "partial": True})
            return {"target": target, "findings": findings, "scan_id": scan_id,
                    "partial": True,
                    "note": f"scan {scan_id} still '{state or 'running'}' after"
                            f" {self._scan_timeout_sec}s; collected partial results"}

        findings = self._collect_issues(ctx, target, scan_id, version, headers)
        ctx.evidence.audit(actor=self.name, action="burp.done", target=target,
                           detail={"findings": len(findings), "scan_id": scan_id,
                                   "status": state})
        return {"target": target, "findings": findings, "scan_id": scan_id,
                "status": state}


from ..core.registry import registry  # noqa: E402

registry.register(BurpPlugin())
