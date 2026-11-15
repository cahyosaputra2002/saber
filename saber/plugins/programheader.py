"""Programheader plugin — program-compliant request runner.

Saber's existing guardrails protect the TARGET (blast radius). This module
protects the ENGAGEMENT: bug-bounty programs and similar authorized tests
impose rules that a request can violate without damaging anything — a
missing researcher-identity header, a burst with no delay, an unbounded
request budget, or a finding recorded without the HTTP exchange that backs it.

Three rules, each closing a failure seen in the field:

1. Identity header is MANDATORY and fail-closed. Every request carries the
   program's required header (``X-HackerOne-Research``, ``X-Bug-Bounty``,
   ``X-HackerOne-Researcher``, ...). If a header name is configured but its
   value is empty, the module refuses to send ANY request rather than
   emitting non-compliant traffic. The value comes from config or an env var
   NAME — never a secret written into the module.

2. Pacing + HARD budget. ``delay_sec`` between requests and ``max_requests``
   as a ceiling that raises ``BudgetExhausted`` and stops the run. The budget
   is enforced before the request is sent, so it can never be exceeded by one.

3. Evidence gate. ``record_finding`` is never called with a narrative. Every
   row is built from the actual ``HttpResponse`` — status, final URL, and a
   whitelisted header slice. A finding without a captured exchange is not a
   finding; that is precisely how false reports were born before.

Redirects are NOT followed (``follow_redirects=False``): in authorized
testing the 3xx and its ``Location`` are evidence, and following it silently
touches a second URL that may sit outside the observed surface.

The HTTP layer is injectable (``HttpProvider``) so tests stay hermetic, and
``dry_run`` reports exactly what would be sent without sending it.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (programheader_*).
_DEFAULT_TIMEOUT_SEC = 20
_DEFAULT_DELAY_SEC = 1.0
_DEFAULT_MAX_REQUESTS = 50
_DEFAULT_USER_AGENT = "saber/1.0 (+authorized-testing)"

# Headers worth keeping as evidence: what the server said about the request's
# fate. Everything else stays out so a capture is a receipt, not a dump.
_EVIDENCE_HEADERS = (
    "content-type",
    "content-length",
    "location",
    "x-cache",
    "server",
    "via",
    "x-request-id",
    "www-authenticate",
    "retry-after",
)


class BudgetExhausted(RuntimeError):
    """Raised when a run would exceed its hard request budget.

    Deliberately an exception, not a boolean: a budget that only warns gets
    ignored by the next loop someone writes. This stops the run and forces a
    decision about whether more traffic is actually justified.
    """


class MissingIdentity(RuntimeError):
    """Raised when the program's identity header is not fully configured.

    Fail-closed by design. A program that requires ``X-HackerOne-Research:
    <handle>`` treats traffic without it as out of policy; sending anyway
    risks the researcher's standing, which is worse than a skipped run.
    """


@dataclass
class ProgramHeaderResult:
    target: str
    url: str = ""
    method: str = "GET"
    status: int | str = 0
    final_url: str = ""
    location: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body_len: int = 0
    sent: bool = False
    dry_run: bool = False
    error: str = ""
    request_index: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "url": self.url,
            "method": self.method,
            "status": self.status,
            "final_url": self.final_url,
            "location": self.location,
            "headers": self.headers,
            "body_len": self.body_len,
            "sent": self.sent,
            "dry_run": self.dry_run,
            "error": self.error,
            "request_index": self.request_index,
        }

    def capture(self, identity_hdr: str, delay_sec: float) -> dict[str, Any]:
        """The evidence blob for one exchange, built ONLY from what happened.

        The request side records the header NAME and that it was present —
        the value identifies the researcher and is not a secret, but keeping
        the capture free of it means evidence can be shared verbatim in a
        report without leaking anything else that rode along.
        """
        return {
            "request": {
                "method": self.method,
                "url": self.url,
                "identity_header": identity_hdr or None,
                "identity_present": bool(identity_hdr),
                "delay_before_sec": delay_sec,
                "follow_redirects": False,
            },
            "response": {
                "status": self.status,
                "final_url": self.final_url or self.url,
                "location": self.location,
                "headers": self.headers,
                "body_len": self.body_len,
                "error": self.error or None,
            },
            "requests_sent": 1 if self.sent else 0,
        }


def _target_url(target: str) -> str | None:
    """URL to GET. Bare host => host root; full https URL honored as given
    (the decisive canary on an API host often lives at a specific path).

    Non-https schemes are refused: this runner speaks https only, it never
    widens into an arbitrary-scheme fetcher.
    """
    t = (target or "").strip()
    if not t:
        return None
    if "://" not in t:
        host = t.split("/", 1)[0].strip().strip(".")
        return f"https://{host}/" if host else None
    return t if t.lower().startswith("https://") else None


def _evidence_headers(raw: dict[str, str] | None) -> dict[str, str]:
    if not raw:
        return {}
    lowered = {str(k).lower(): v for k, v in raw.items()}
    return {h: lowered[h] for h in _EVIDENCE_HEADERS if h in lowered}


class ProgramHeaderPlugin(SaberPlugin):
    """Program-compliant GET runner: identity header, pacing, hard budget."""

    name = "programheader"
    risk_level = "active"

    def __init__(
        self,
        http: HttpProvider | None = None,
        *,
        header_name: str = "",
        header_value: str = "",
        header_value_env: str = "",
        user_agent: str = _DEFAULT_USER_AGENT,
        delay_sec: float = _DEFAULT_DELAY_SEC,
        max_requests: int = _DEFAULT_MAX_REQUESTS,
        timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
    ) -> None:
        """`http` injects the HTTP layer so tests never touch the network."""
        self._http = http or RealHttp()
        self.header_name = header_name
        self.header_value = header_value
        self.header_value_env = header_value_env
        self.user_agent = user_agent
        self.delay_sec = delay_sec
        self.max_requests = max_requests
        self.timeout_sec = timeout_sec
        self._explicit_delay = delay_sec != _DEFAULT_DELAY_SEC
        self._explicit_budget = max_requests != _DEFAULT_MAX_REQUESTS
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self._explicit_ua = user_agent != _DEFAULT_USER_AGENT

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see ghrecon.py)."""
        cfg = ctx.config
        if not self.header_name:
            self.header_name = cfg.programheader_header_name
        if not self.header_value and not self.header_value_env:
            self.header_value_env = cfg.programheader_header_value_env
            self.header_value = cfg.programheader_header_value
        if not self._explicit_delay:
            self.delay_sec = cfg.programheader_delay_sec
        if not self._explicit_budget:
            self.max_requests = cfg.programheader_max_requests
        if not self._explicit_timeout:
            self.timeout_sec = cfg.programheader_timeout_sec
        if not self._explicit_ua:
            self.user_agent = cfg.programheader_user_agent

    def _resolve_identity(self) -> str:
        """Header value, from config or the env var NAMED in config.

        Env wins when both are set: a handle committed to a yaml file is a
        leak waiting to happen, while the env var keeps it out of the repo.
        """
        value = ""
        if self.header_value_env:
            value = (os.environ.get(self.header_value_env) or "").strip()
        if not value:
            value = (self.header_value or "").strip()
        return value

    def _request_headers(self) -> dict[str, str]:
        """Headers every request carries. Raises MissingIdentity when the
        program's identity requirement cannot be satisfied."""
        if not self.header_name:
            raise MissingIdentity(
                "no program identity header configured "
                "(modules.programheader.header_name)"
            )
        value = self._resolve_identity()
        if not value:
            raise MissingIdentity(
                f"program identity header '{self.header_name}' has no value "
                f"(modules.programheader.header_value or env "
                f"{self.header_value_env or '<unset>'})"
            )
        return {self.header_name: value, "User-Agent": self.user_agent}

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        results: list[dict[str, Any]] = []
        sent_count = 0

        try:
            headers = self._request_headers()
        except MissingIdentity as exc:
            # Fail closed: record WHY nothing was sent, then stop the whole run.
            ctx.evidence.audit(
                actor=self.name,
                action="programheader.refused",
                target="(all targets)",
                detail={"reason": str(exc), "requests_sent": 0},
            )
            return {
                "module": self.name,
                "error": f"refused: {exc}",
                "refused": str(exc),
                "requests_sent": 0,
                "results": [],
            }

        identity_hdr = self.header_name
        index = 0

        for target in targets:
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
                    detail={"reason": "non-https or empty target"},
                )
                continue

            if ctx.dry_run:
                ctx.evidence.audit(
                    actor=self.name,
                    action="programheader.dry_run",
                    target=target,
                    detail={
                        "would_request": f"GET {url}",
                        "headers": sorted(headers),
                        "delay_sec": self.delay_sec,
                        "budget_left": self.max_requests - sent_count,
                    },
                )
                results.append(
                    ProgramHeaderResult(
                        target=target,
                        url=url,
                        status="dry-run",
                        dry_run=True,
                        request_index=index,
                    ).to_dict()
                )
                index += 1
                continue

            # Hard budget, checked BEFORE the request so it can never be
            # exceeded by one. Exhaustion stops the run; it is not a warning.
            if sent_count >= self.max_requests:
                ctx.evidence.audit(
                    actor=self.name,
                    action="programheader.budget_exhausted",
                    target=target,
                    detail={
                        "max_requests": self.max_requests,
                        "requests_sent": sent_count,
                        "not_sent": url,
                    },
                )
                raise BudgetExhausted(
                    f"request budget of {self.max_requests} exhausted; "
                    f"refused to send GET {url}"
                )

            # Pacing BETWEEN requests: nothing to be gentle about on the first.
            if sent_count > 0:
                time.sleep(self.delay_sec)

            resp = self._http.get(
                url,
                headers=headers,
                timeout=self.timeout_sec,
                follow_redirects=False,
            )
            sent_count += 1

            res = ProgramHeaderResult(
                target=target,
                url=url,
                status=resp.status,
                final_url=resp.url or url,
                headers=_evidence_headers(resp.headers),
                body_len=len(resp.body or ""),
                sent=True,
                error=resp.error or "",
                request_index=index,
            )
            res.location = res.headers.get("location")
            index += 1

            ctx.evidence.audit(
                actor=self.name,
                action="programheader.request",
                target=target,
                detail={
                    "url": url,
                    "status": resp.status,
                    "identity_header": identity_hdr,
                    "requests_sent": sent_count,
                },
            )

            # Evidence gate: the blob comes from the captured exchange, so a
            # row can never exist without the request and response behind it.
            ctx.evidence.record_finding(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    title=f"captured {resp.status} on {target}",
                    evidence=res.capture(identity_hdr, self.delay_sec),
                )
            )
            results.append(res.to_dict())

        return {
            "module": self.name,
            "requests_sent": sent_count,
            "budget": self.max_requests,
            "identity_header": identity_hdr,
            "delay_sec": self.delay_sec,
            "results": results,
        }


from ..core.registry import registry  # noqa: E402

registry.register(ProgramHeaderPlugin())
