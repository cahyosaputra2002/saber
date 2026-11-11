"""Probe plugin — minimal HTTP liveness & fingerprint, one GET per target.

The deliberate first touch of a production target. webexplore crawls (tens of
pages), nikto/xray run full scanner suites; probe sends exactly ONE request
per host, sleeps `probe_delay_sec` between hosts, and records only what the
server volunteers: status, redirect destination, server technology, cookie
flags, security headers. Its footprint is smaller than a single browser page
load — by design, because testing a live service you do not own is a
compliance decision, not just a technical one. The delay is a feature, not a
limitation: a run must never degrade a service it does not own.

Error bodies: the first non-2xx response body is recorded as a compact
excerpt (whitespace collapsed, capped) — the error format identifies the
service class (API JSON vs branded HTML), which is exactly the fingerprint
that decides the next move on an unknown host. Success bodies are never
kept: page content is webexplore's domain.

Cookies: only the NAME and the Secure/HttpOnly/SameSite flags are recorded —
values never enter the evidence store. Multiple Set-Cookie headers collapse
in the HTTP layer (dict merge), so cookie evidence is a sample, not a census.

Like ghrecon, the HTTP layer is injectable (HttpProvider) so tests are
hermetic, and dry_run reports intent without sending anything.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (probe_*).
_DEFAULT_TIMEOUT_SEC = 15
_DEFAULT_DELAY_SEC = 2.0

# Cheap first-line fingerprints from headers; not authoritative — like
# recon.py's SERVICE_HINTS, these only suggest where to look next.
TECH_HINTS: tuple[tuple[str, str, str], ...] = (
    ("server", "gfe", "google-front-end"),
    ("server", "gws", "google-web-server"),
    ("server", "google frontend", "google-front-end"),
    ("server", "envoy", "envoy"),
    ("server", "cloudflare", "cloudflare"),
    ("server", "nginx", "nginx"),
    ("via", "1.1 google", "google-front-end"),
    ("x-guploader", "", "google-cloud-storage"),
)

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)

# Cap on a recorded error-body excerpt: a fingerprint, not a copy of the
# response. Whitespace runs collapse first so a pretty HTML error spends
# the budget on content, not indentation.
_BODY_EXCERPT_MAX = 400

# The CORS block of the response: the served policy of an API host. A
# reflected Access-Control-Allow-Origin paired with
# Access-Control-Allow-Credentials: true is the signature of the
# cross-origin read misconfiguration class — worth recording on every
# probe, since the single GET already carries the answer.
CORS_HEADERS = (
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "access-control-max-age",
)


def _body_excerpt(body: str) -> str | None:
    """Compact excerpt of an error body, or None when there is nothing to
    fingerprint. Only non-2xx bodies are ever passed here: a 2xx body is
    page content (webexplore's domain), and the probe keeps what the
    server volunteers to identify itself, not what it serves."""
    text = (body or "").strip()
    if not text:
        return None
    text = " ".join(text.split())
    if len(text) > _BODY_EXCERPT_MAX:
        # Keep the ellipsis inside the budget so the cap is a hard cap.
        return text[: _BODY_EXCERPT_MAX - 3] + "..."
    return text


@dataclass
class ProbeResult:
    target: str
    url: str = ""
    status: int | str = 0
    final_url: str = ""
    redirected: bool = False
    server: str = ""
    tech: list[str] = field(default_factory=list)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    security_headers: dict[str, bool] = field(default_factory=dict)
    body_excerpt: str | None = None
    content_type: str | None = None
    cors: dict[str, str] = field(default_factory=dict)
    down: bool = False
    dry_run: bool = False
    error: str = ""
    verdict: str = ""
    auth_kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "url": self.url,
            "status": self.status,
            "final_url": self.final_url,
            "redirected": self.redirected,
            "server": self.server,
            "tech": self.tech,
            "cookies": self.cookies,
            "security_headers": self.security_headers,
            "body_excerpt": self.body_excerpt,
            "content_type": self.content_type,
            "cors": self.cors,
            "down": self.down,
            "dry_run": self.dry_run,
            "error": self.error,
            "verdict": self.verdict,
            "auth_kind": self.auth_kind,
        }


def _host_of(target: str) -> str:
    """Bare host from a target string: strip scheme, userinfo, port, path."""
    s = (target or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[-1]
    return s.split(":", 1)[0].strip(".")


def _target_url(target: str) -> str | None:
    """The URL probe will GET once. A target given as a full https URL is
    honored as given — scheme, host AND path — because the decisive canary
    on an internal API host lives at a specific path (e.g. /$rpc/...);
    probing that target's host root instead would answer a different
    question. A bare host keeps the host-root contract. Non-https schemes
    are refused: probe never widens into an arbitrary-scheme fetcher."""
    t = (target or "").strip()
    if "://" not in t:
        return f"https://{_host_of(t)}/"
    if t.lower().startswith("https://"):
        return t
    return None


# Auth-wall signatures on the FOLLOWED url. The URL outranks status: Google's
# SSO redirects (corp login, uberproxy, accounts sign-in) land with a plain
# 200 after following, so a status-based rule would classify them as apps.
_AUTH_WALL_SIGNS: tuple[tuple[str, str], ...] = (
    ("login.corp.google.com", "corp"),
    ("/uberproxy/", "uberproxy"),
    ("accounts.google.com/v3/signin", "accounts"),
    ("accounts.google.com/servicelogin", "accounts"),
)


def classify_verdict(
    target: str,
    status: int | str,
    final_url: str = "",
    redirected: bool = False,
    down: bool = False,
) -> tuple[str, str]:
    """Best-effort verdict for one probe row: (verdict, auth_kind).

    Engagement data shows the dominant outcomes are the Google SSO walls —
    login.corp.google.com (corp SSO), uberproxy, and the accounts.google.com
    sign-in flows — whose followed status is often a plain 200. So the URL
    signature is checked before status ranges. Everything else falls back
    to status, then to redirect direction (same host = internal).
    """
    if down:
        return "down", ""
    lowered = (final_url or "").lower()
    for sign, kind in _AUTH_WALL_SIGNS:
        if sign in lowered:
            return "auth_wall", kind
    if status in (401, 403):
        return "auth_required", ""
    if status == 404:
        return "not_found", ""
    if isinstance(status, int) and 500 <= status <= 599:
        return "error", ""
    # A cross-host landing page is an external redirect even when the caller
    # did not set the flag: the URL itself is the evidence. Same host with
    # the flag set is an internal hop (login page, canonicalization).
    if _host_of(final_url) and _host_of(final_url) != _host_of(target):
        return "redirect_external", ""
    if redirected:
        return "redirect_internal", ""
    return "live_app", ""


def _tech_hints(hdrs: dict[str, str]) -> list[str]:
    found: list[str] = []
    for key, marker, label in TECH_HINTS:
        value = hdrs.get(key, "")
        if value and (not marker or marker in value.lower()):
            if label not in found:
                found.append(label)
    return found


def _cookie_summary(set_cookie: str) -> dict[str, Any] | None:
    """Cookie NAME and flags only — the value never enters the evidence."""
    first = set_cookie.split(";", 1)[0]
    if "=" not in first:
        return None
    name = first.split("=", 1)[0].strip()
    if not name:
        return None
    rest = set_cookie.lower()
    samesite = (
        "lax"
        if "samesite=lax" in rest
        else "strict"
        if "samesite=strict" in rest
        else "none"
        if "samesite=none" in rest
        else "unset"
    )
    return {
        "name": name,
        "secure": "secure" in rest,
        "httponly": "httponly" in rest,
        "samesite": samesite,
    }


class ProbePlugin(SaberPlugin):
    name = "probe"
    risk_level = "active"  # one GET per host is still target traffic

    def __init__(
        self,
        http: HttpProvider | None = None,
        timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
        delay_sec: float = _DEFAULT_DELAY_SEC,
    ) -> None:
        """`http` injects the HTTP layer so tests never touch the network."""
        self._http = http or RealHttp()
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self.delay_sec = delay_sec
        self._explicit_delay = delay_sec != _DEFAULT_DELAY_SEC

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see ghrecon.py)."""
        cfg = ctx.config
        if not self._explicit_timeout:
            self.timeout_sec = cfg.probe_timeout_sec
        if not self._explicit_delay:
            self.delay_sec = cfg.probe_delay_sec

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        results: list[dict[str, Any]] = []

        for index, target in enumerate(targets):
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(
                    actor=self.name,
                    action="target.skipped",
                    target=target,
                    detail={"reason": decision.reason},
                )
                continue

            url = _target_url(target)
            if url is None:
                ctx.evidence.audit(
                    actor=self.name,
                    action="target.skipped",
                    target=target,
                    detail={"reason": "non-https scheme (probe speaks https only)"},
                )
                continue

            if ctx.dry_run:
                ctx.evidence.audit(
                    actor=self.name,
                    action="probe.dry_run",
                    target=target,
                    detail={"would_request": f"GET {url}"},
                )
                results.append(
                    ProbeResult(
                        target=target,
                        url=url,
                        status="dry-run",
                        dry_run=True,
                    ).to_dict()
                )
                continue

            # Rate limit BETWEEN hosts: nothing to be gentle about on the
            # first request, and every later request keeps the delay.
            if index > 0:
                time.sleep(self.delay_sec)

            resp = self._http.get(url, timeout=self.timeout_sec)
            ctx.evidence.audit(
                actor=self.name,
                action="probe.request",
                target=target,
                detail={"url": url, "status": resp.status},
            )
            results.append(self._record(target, url, resp, ctx).to_dict())

        return {"module": self.name, "results": results}

    # ---------- single target ----------

    def _record(
        self, target: str, url: str, resp: Any, ctx: ModuleContext
    ) -> ProbeResult:
        res = ProbeResult(target=target, url=url)

        if resp.status == 0:
            # Transport failure only (refused, timeout, TLS abort): the host
            # never spoke HTTP. Any HTTP status — even 404/503 — means the
            # server is ALIVE; the audit trail keeps the status either way.
            res.down = True
            res.error = resp.error or "connection failed"
            res.verdict = "down"
            ctx.evidence.audit(
                actor=self.name,
                action="probe.down",
                target=target,
                detail={"url": url, "error": res.error},
            )
            # A down host still gets an evidence row: without one the store
            # cannot tell "tested, transport failed" from "never touched",
            # and later waves waste budget re-probing known-down hosts.
            ctx.evidence.record_finding(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    title=f"HTTP down: {target}",
                    evidence={
                        "url": url,
                        "down": True,
                        "verdict": "down",
                        "auth_kind": None,
                        "error": res.error,
                        "requests_sent": 0,
                    },
                )
            )
            return res

        res.status = resp.status
        res.error = resp.error if resp.error else ""
        res.final_url = resp.url or url
        # Normalize only for the comparison: a final_url that legitimately
        # ends with "/" must not be mangled in the recorded evidence.
        res.redirected = res.final_url.rstrip("/") != url.rstrip("/")
        hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}
        res.server = hdrs.get("server", "")
        res.tech = _tech_hints(hdrs)

        cookie_hdr = hdrs.get("set-cookie", "")
        if cookie_hdr:
            summary = _cookie_summary(cookie_hdr)
            if summary:
                res.cookies = [summary]

        res.security_headers = {h: (h in hdrs) for h in SECURITY_HEADERS}
        res.content_type = hdrs.get("content-type")
        res.cors = {h: hdrs[h] for h in CORS_HEADERS if h in hdrs}
        # An error body identifies the service class (API JSON error vs
        # branded HTML frontend — decisive for clients6-style hosts); a 2xx
        # body is content the probe never keeps.
        if 200 <= resp.status < 300:
            res.body_excerpt = None
        else:
            res.body_excerpt = _body_excerpt(getattr(resp, "body", "") or "")
        res.verdict, res.auth_kind = classify_verdict(
            res.target, res.status, res.final_url, res.redirected
        )

        ctx.evidence.record_finding(
            Finding(
                module=self.name,
                target=target,
                severity="info",
                title=f"HTTP alive: {resp.status} on {target}",
                evidence={
                    "url": url,
                    "final_url": res.final_url or None,
                    "redirected": res.redirected,
                    "verdict": res.verdict,
                    "auth_kind": res.auth_kind or None,
                    "server": res.server or None,
                    "tech": res.tech,
                    "cookies": res.cookies,  # names + flags only, never values
                    "security_headers": res.security_headers,
                    "body_excerpt": res.body_excerpt,
                    "content_type": res.content_type,
                    "cors": res.cors,
                    "requests_sent": 1,
                    "note": "cookie evidence is a sample: multi Set-Cookie "
                    "headers collapse in the HTTP layer",
                },
            )
        )
        return res


from ..core.registry import registry  # noqa: E402

registry.register(ProbePlugin())
