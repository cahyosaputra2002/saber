"""Wpauth plugin — WordPress authentication surface audit.

Ported to the saber contract from tooltest/modules/wpauth.py (the operator's
own toolkit). Every probe is ONE request per surface — this answers "which
attack surface is open", never "which password is valid":

- REST user enumeration via /wp-json/wp/v2/users/ (feeds wp-login guessing)
- XML-RPC status; system.multicall is a brute-force amplifier (hundreds of
  credential attempts in one request)
- Basic Auth acceptance on the REST API (accepted dummy credentials = the
  plugin validates raw credentials per request = credential stuffing surface)
- Brute-force protection on wp-login.php: one POST with a known-wrong
  password, then the response is scanned for limit-login/captcha markers.
  It looks for a REJECTION marker, never a success condition.

risk_level is "active" rather than "passive" because the login check POSTs at
the target. Set modules.wpauth.login_probe to false to keep the module
read-only (GET of wp-login.php only), or run with --dry-run to record intent
without any traffic. This is not brute force: exactly one dummy credential,
and the password is never recorded in evidence.

All fetches go through the injectable HttpProvider and the scheme probe
through NetworkProvider, so tests never touch the network, and every target
passes the hard scope gate before anything is requested.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import urlencode

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.net import NetworkProvider, RealNetwork
from ..core.plugin import ModuleContext, SaberPlugin

# Response markers that indicate a login-protection plugin reacted to the
# dummy POST (limit-login, captcha, WAF challenge, ...).
LOCK_MARKERS = (
    "limit login", "limiter", "too many", "locked", "lockout",
    "temporarily disabled", "captcha", "recaptcha", "cloudflare turnstile",
    "human verification", "rate limit", "blocked",
)
# Stock WordPress responses to a wrong password: the login form works but
# nothing sits in front of it.
WP_WRONG_PASS_MARKERS = ("invalid", "incorrect", "error")

# REST API error codes that separate "Basic Auth not accepted" from
# "Basic Auth accepted, credentials wrong" (the plugin validates our header).
BASIC_AUTH_ACCEPTED_CODES = ("incorrect_password", "invalid_username",
                             "invalid_email", "rest_cannot_access")
BASIC_AUTH_REJECTED_CODES = ("rest_not_logged_in",)

# Dummy probe identity. The password is deliberately impossible and is never
# written to the evidence store.
DUMMY_USER = "audit-probe"
DUMMY_PASS = "NOT-A-REAL-PASSWORD-xyzzy42"

_METHOD_RE = re.compile(r"<value><string>([^<]+)</string></value>")

_CHECKS = ("rest_users", "xmlrpc", "basic_auth", "login_protection")


class WpauthPlugin(SaberPlugin):
    name = "wpauth"
    risk_level = "active"   # the login check POSTs at the target

    _UNSET: Any = object()

    def __init__(self, timeout_sec: Any = _UNSET, login_probe: Any = _UNSET,
                 http: HttpProvider | None = None,
                 net: NetworkProvider | None = None) -> None:
        """`http`/`net` are injected so tests run without a network. Timeout
        and login_probe fall back to GuardrailConfig unless set here."""
        self._explicit = not (timeout_sec is self._UNSET
                              and login_probe is self._UNSET)
        self.timeout_sec = (15 if timeout_sec is self._UNSET
                            else int(timeout_sec))
        self.login_probe = (True if login_probe is self._UNSET
                            else bool(login_probe))
        self.http: HttpProvider = http if http is not None else RealHttp()
        self.net: NetworkProvider = net if net is not None else RealNetwork()

    # ---------- helpers ----------

    def _probe_scheme(self, host: str, ips: list[str]) -> str:
        """https when 443 speaks TLS, else http when 80 answers, else https as
        one honest best effort at a dark box (same probe as webexplore)."""
        for ip in ips:
            if self.net.tls_handshake(host, ip, 443, timeout=3.0):
                return "https"
        for ip in ips:
            if self.net.tcp_connect(ip, 80, timeout=3.0):
                return "http"
        return "https"

    def _record(self, ctx: ModuleContext, target: str, severity: str,
                title: str, evidence: dict[str, Any]) -> dict[str, Any]:
        ctx.evidence.record_finding(Finding(
            module=self.name, target=target, severity=severity,
            title=title, evidence=evidence,
        ))
        return evidence

    # ---------- checks (one request per surface) ----------

    def _check_rest_users(self, base: str, target: str,
                          ctx: ModuleContext) -> tuple[str, list[dict[str, Any]]]:
        url = f"{base}/wp-json/wp/v2/users/"
        r = self.http.get(url, timeout=self.timeout_sec)
        if r.status == 0:
            ctx.evidence.audit(actor=self.name, action="wpauth.probe_failed",
                               target=target, detail={"url": url,
                                                      "error": r.error})
            return "failed", []
        if r.status in (401, 403):
            return "blocked", []   # locked down — good negative result
        if r.status != 200:
            return f"status:{r.status}", []
        try:
            users = json.loads(r.body)
        except ValueError:
            return "not-list", []
        if not isinstance(users, list):
            return "not-list", []
        findings: list[dict[str, Any]] = []
        for u in users[:20]:
            slug = u.get("slug") or u.get("name") or ""
            evidence = self._record(
                ctx, target, "low",
                f"wpauth: REST user enumeration — {slug}",
                {"surface": "wp.rest.user_enum", "url": url,
                 "user": slug, "user_id": u.get("id"),
                 "link": u.get("link", "")})
            findings.append(evidence)
        return f"exposed:{len(users)}", findings

    def _check_xmlrpc(self, base: str, target: str,
                      ctx: ModuleContext) -> tuple[str, list[dict[str, Any]]]:
        url = f"{base}/xmlrpc.php"
        body = ('<?xml version="1.0"?><methodCall><methodName>'
                'system.listMethods</methodName><params></params></methodCall>')
        r = self.http.post(url, body=body, headers={"Content-Type": "text/xml"},
                           timeout=self.timeout_sec)
        if r.status == 0:
            ctx.evidence.audit(actor=self.name, action="wpauth.probe_failed",
                               target=target, detail={"url": url,
                                                      "error": r.error})
            return "failed", []
        methods = _METHOD_RE.findall(r.body or "")
        if r.status in (403, 404, 405) or not methods:
            # Disabled, or the responder is not an XML-RPC service.
            return ("blocked" if r.status in (403, 404, 405)
                    else "non-xmlrpc"), []
        findings: list[dict[str, Any]] = []
        if "system.multicall" in methods:
            evidence = self._record(
                ctx, target, "medium",
                "wpauth: XML-RPC system.multicall exposed (brute-force amplifier)",
                {"surface": "wp.xmlrpc.multicall", "url": url,
                 "methods": len(methods)})
            findings.append(evidence)
        else:
            evidence = self._record(
                ctx, target, "low",
                "wpauth: XML-RPC exposed without system.multicall",
                {"surface": "wp.xmlrpc.exposed", "url": url,
                 "methods": len(methods)})
            findings.append(evidence)
        return f"exposed:{len(methods)}", findings

    def _check_basic_auth(self, base: str, target: str,
                          ctx: ModuleContext) -> tuple[str, list[dict[str, Any]]]:
        url = f"{base}/wp-json/wp/v2/users/me"
        token = base64.b64encode(f"{DUMMY_USER}:{DUMMY_PASS}".encode()).decode()
        r = self.http.get(url, headers={"Authorization": f"Basic {token}"},
                          timeout=self.timeout_sec)
        if r.status == 0:
            ctx.evidence.audit(actor=self.name, action="wpauth.probe_failed",
                               target=target, detail={"url": url,
                                                      "error": r.error})
            return "failed", []
        try:
            code = (json.loads(r.body) or {}).get("code", "")
        except ValueError:
            code = ""
        findings: list[dict[str, Any]] = []
        if code in BASIC_AUTH_ACCEPTED_CODES:
            evidence = self._record(
                ctx, target, "medium",
                f"wpauth: REST API accepts Basic Auth ({code})",
                {"surface": "wp.rest.basic_auth", "url": url, "code": code})
            findings.append(evidence)
            return "accepted", findings
        if r.status == 404:
            return "no-rest", []   # not a WordPress / REST disabled
        if code in BASIC_AUTH_REJECTED_CODES:
            return "rejected", []   # closed — needs cookie/application password
        evidence = self._record(
            ctx, target, "info",
            f"wpauth: Basic Auth response inconclusive (status {r.status})",
            {"surface": "wp.rest.basic_auth.unknown", "url": url,
             "status": r.status, "code": code})
        findings.append(evidence)
        return "inconclusive", findings

    def _check_login_protection(self, base: str, target: str,
                                ctx: ModuleContext
                                ) -> tuple[str, list[dict[str, Any]]]:
        url = f"{base}/wp-login.php"
        r = self.http.get(url, timeout=self.timeout_sec)
        if r.status == 0:
            ctx.evidence.audit(actor=self.name, action="wpauth.probe_failed",
                               target=target, detail={"url": url,
                                                      "error": r.error})
            return "failed", []
        if r.status >= 400:
            return "unavailable", []   # no login page at all
        if not self.login_probe:
            self._record(ctx, target, "low",
                         "wpauth: wp-login.php exposed (protection not probed)",
                         {"surface": "wp.login.exposed", "url": url})
            return "exposed:no-probe", []
        # One dummy credential, then look for a REJECTION marker only.
        data = urlencode({"log": DUMMY_USER, "pwd": DUMMY_PASS,
                          "wp-submit": "Log In",
                          "redirect_to": f"{base}/wp-admin/",
                          "testcookie": "1"}).encode("utf-8")
        rr = self.http.post(url, body=data,
                            headers={"Content-Type":
                                     "application/x-www-form-urlencoded"},
                            timeout=self.timeout_sec)
        if rr.status == 0:
            ctx.evidence.audit(actor=self.name, action="wpauth.probe_failed",
                               target=target, detail={"url": url,
                                                      "error": rr.error})
            return "failed", []
        body = (rr.body or "").lower()
        locked = [m for m in LOCK_MARKERS if m in body]
        if locked:
            ctx.evidence.audit(actor=self.name, action="wpauth.locked",
                               target=target,
                               detail={"url": url, "markers": locked[:4]})
            return f"protected:{locked[0]}", []
        if any(m in body for m in WP_WRONG_PASS_MARKERS):
            evidence = self._record(
                ctx, target, "medium",
                "wpauth: wp-login.php has no brute-force protection",
                {"surface": "wp.login.no_protection", "url": url,
                 "status": rr.status})
            return "unprotected", [evidence]
        return "inconclusive", []

    # ---------- recommendations ----------

    @staticmethod
    def _recommendations(findings: list[dict[str, Any]]) -> list[str]:
        surfaces = {f["surface"] for f in findings}
        recs: list[str] = []
        if "wp.login.no_protection" in surfaces:
            recs.append("Install a limit-login / rate-limit plugin for "
                        "wp-login.php (or edge rate-limit on the login path)")
        if "wp.rest.user_enum" in surfaces:
            recs.append("Block /wp-json/wp/v2/users/ or disable REST user "
                        "enumeration (plugin or functions.php)")
        if "wp.rest.basic_auth" in surfaces:
            recs.append("Remove the basic-auth plugin; use application "
                        "passwords (WP 5.6+) for API authentication")
        if "wp.xmlrpc.multicall" in surfaces:
            recs.append("Disable xmlrpc.php (or block system.multicall via a "
                        "security plugin)")
        elif "wp.xmlrpc.exposed" in surfaces:
            recs.append("Consider disabling xmlrpc.php if no mobile app or "
                        "Jetpack needs it")
        return recs

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.timeout_sec = ctx.config.wpauth_timeout_sec
            self.login_probe = bool(ctx.config.wpauth_login_probe)

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            # wpauth wants a base URL. Keep an explicit scheme; otherwise probe
            # the wire (https on 443 TLS, else http on 80, else https best
            # effort), exactly like the webexplore plugin.
            if "://" in target:
                base = target.rstrip("/")
            else:
                scheme = self._probe_scheme(decision.target, decision.resolved)
                ctx.evidence.audit(actor=self.name, action="scheme.probe",
                                   target=target,
                                   detail={"scheme": scheme,
                                           "resolved": decision.resolved})
                base = f"{scheme}://{target.rstrip('/')}"

            surfaces = [
                ("rest_users", lambda: self._check_rest_users(base, target, ctx)),
                ("xmlrpc", lambda: self._check_xmlrpc(base, target, ctx)),
                ("basic_auth", lambda: self._check_basic_auth(base, target, ctx)),
                ("login_protection",
                 lambda: self._check_login_protection(base, target, ctx)),
            ]
            if ctx.dry_run:
                ctx.evidence.audit(actor=self.name, action="wpauth.dry_run",
                                   target=target,
                                   detail={"would_fetch": [
                                       f"{base}/wp-json/wp/v2/users/",
                                       f"{base}/xmlrpc.php",
                                       f"{base}/wp-json/wp/v2/users/me",
                                       f"{base}/wp-login.php"],
                                       "login_probe": self.login_probe})
                results.append({"target": target, "findings": [], "checks": {},
                                "recommendations": [], "dry_run": True})
                continue

            ctx.evidence.audit(actor=self.name, action="wpauth.start",
                               target=target,
                               detail={"base": base,
                                       "login_probe": self.login_probe})
            try:
                checks: dict[str, str] = {}
                findings: list[dict[str, Any]] = []
                for name, fn in surfaces:
                    status, found = fn()
                    checks[name] = status
                    findings += found
                recs = self._recommendations(findings)
                ctx.evidence.audit(actor=self.name, action="wpauth.done",
                                   target=target,
                                   detail={"findings": len(findings),
                                           "checks": checks})
                results.append({"target": target, "findings": findings,
                                "checks": checks, "recommendations": recs})
            except Exception as exc:  # no target error escapes to the caller
                ctx.evidence.audit(actor=self.name, action="wpauth.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [], "checks": {},
                                "recommendations": [], "error": str(exc)})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(WpauthPlugin())
