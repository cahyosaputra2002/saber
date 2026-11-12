"""Frameaudit plugin -- framing- and isolation-protection audit (header-only).

Clickjacking is the classic High-severity class on action pages: the attacker
frames a sensitive authenticated page and overlays it with deceptive UI, so a
single victim click performs a state change the page itself would never allow
cross-origin -- the framed request carries the victim's own cookies and reads
as first-party, so CORS and CSRF tokens do not help. The page's defenses are
opting out of framing (X-Frame-Options / CSP frame-ancestors), feature
isolation (Permissions-Policy) and cross-origin document isolation
(COOP/COEP/CORP). Whether any in-scope page actually carries those protections
had never been recorded by this toolkit: probe stores content type and CORS
state only, so the whole clickjacking class stayed invisible by construction.

This probe closes that gap with the lightest possible touch: ONE plain GET per
target (browser-like, no payload, no state change) and a verdict read from
response headers alone. Response bodies are never inspected and never
recorded -- the same evidence discipline the CORS work uses:

- framing: X-Frame-Options DENY/SAMEORIGIN or an enforcing CSP
  frame-ancestors 'none'/'self'/explicit origins = protected; ALLOW-FROM or a
  wildcard/scheme source = degraded; neither header present = frameable. A
  frameable page is a clickjacking candidate, reported medium on the
  assumption the operator pointed this at an authenticated action page -- the
  finding text says exactly that, so nobody reports an intentionally
  embeddable marketing frame to a bounty program by accident.
- Referrer-Policy: unsafe-url sends the full URL, query string included, to
  any cross-origin destination. That is the same leak path the engagement's
  session-id (gsessionid) research is mapping: a token riding a query string
  is only as private as the referrer policy of every page that carries it.
- COOP/COEP/CORP/Permissions-Policy/X-Content-Type-Options: recorded as
  per-target intel -- the isolation posture the leak analysis needs, never a
  severity driver on its own.
- Set-Cookie names plus their flags (HttpOnly/Secure/SameSite/Partitioned)
  are recorded WITHOUT values. Cookie names and attribute spellings are
  configuration facts, not secrets; values never are.

Every request goes through the injectable HttpProvider, so tests never touch
the network, and the target passes the hard scope gate before the first
request is made. --dry-run records the full intent (URL, method, header list)
without producing any traffic.
"""

from __future__ import annotations

from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, HttpResponse, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin

# Headers read for the framing verdict.
_XFO = "x-frame-options"
_CSP = "content-security-policy"
_CSP_RO = "content-security-policy-report-only"
_PERM = "permissions-policy"
_FEATURE = "feature-policy"  # legacy spelling, pre-2020 name

# Isolation / referrer intel headers.
_COOP = "cross-origin-opener-policy"
_COEP = "cross-origin-embedder-policy"
_CORP = "cross-origin-resource-policy"
_REF = "referrer-policy"
_XCTO = "x-content-type-options"

_INSPECTED = sorted(
    {
        _XFO,
        _CSP,
        _CSP_RO,
        _PERM,
        _FEATURE,
        _COOP,
        _COEP,
        _CORP,
        _REF,
        _XCTO,
        "set-cookie",
    }
)


def _values(resp: HttpResponse, name: str) -> list[str]:
    """Every value of `name`, case-insensitive, preferring the multi-value
    raw header list (RealHttp keeps duplicate Set-Cookie/CSP lines there);
    the plain headers dict is the fallback for providers without it."""
    out: list[str] = []
    for key, value in getattr(resp, "raw_headers", None) or []:
        if key.lower() == name:
            out.append(str(value))
    if not out:
        for key, value in (resp.headers or {}).items():
            if key.lower() == name:
                out.append(str(value))
    return out


def _xfo_verdict(xfo_raw: str) -> str:
    """DENY | SAMEORIGIN | ALLOW-FROM | invalid | absent.

    The whole token must match: browsers ignore anything else (the old
    comma-separated "sameorigin,www" spelling is invalid, not lenient).
    ALLOW-FROM keeps its startswith test because it carries a uri value."""
    v = (xfo_raw or "").strip().upper()
    if not v:
        return "absent"
    if v == "DENY":
        return "DENY"
    if v == "SAMEORIGIN":
        return "SAMEORIGIN"
    if v.startswith("ALLOW-FROM") or v.startswith("ALLOWALL"):
        return "ALLOW-FROM"
    return "invalid"


def _frame_ancestors(csp_values: list[str]) -> tuple[str, str]:
    """(verdict, raw-source-list) of the first enforcing frame-ancestors
    directive across all CSP headers.

    Verdicts: none | self | restricted | wildcard | scheme | invalid | absent.
    Report-only CSP headers do not enforce and are ignored for the verdict
    (they are still recorded as intel)."""
    for value in csp_values:
        for directive in value.split(";"):
            tokens = directive.strip().split()
            if not tokens or tokens[0].lower() != "frame-ancestors":
                continue
            sources = " ".join(tokens[1:]).strip()
            low_tokens = [t.lower() for t in tokens[1:]]
            if not sources:
                return "invalid", ""
            if "'none'" in low_tokens:
                return "none", sources
            if low_tokens == ["'self'"]:
                return "self", sources
            if "*" in low_tokens:
                return "wildcard", sources
            # scheme sources (https:, http:, data:) frame-broaden the policy;
            # a host source like https://trusted.example does not
            if any(
                t in ("https:", "http:", "data:", "*.")
                or t.endswith(":")
                and "://" not in t
                for t in low_tokens
            ):
                return "scheme", sources
            return "restricted", sources
    return "absent", ""


def _framing_verdict(xfo_v: str, fa_v: str) -> str:
    """protected | frameable | degraded, from the effective combination."""
    if xfo_v in ("DENY", "SAMEORIGIN") or fa_v in ("none", "self", "restricted"):
        return "protected"
    if xfo_v == "ALLOW-FROM" or fa_v in ("wildcard", "scheme", "invalid"):
        return "degraded"
    return "frameable"


def _referrer_verdict(ref_raw: str) -> str:
    """Lowercased policy, or 'default' when absent (every modern engine
    falls back to strict-origin-when-cross-origin, which withholds the query
    string from cross-origin destinations)."""
    v = (ref_raw or "").strip().lower()
    return v or "default"


def _cookie_intel(set_cookie_values: list[str]) -> list[dict[str, Any]]:
    """Cookie names + attribute flags, values deliberately never parsed."""
    out: list[dict[str, Any]] = []
    for raw in set_cookie_values:
        if not raw:
            continue
        parts = raw.split(";")
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        rest = [p.strip().lower() for p in parts[1:]]
        same = next((p for p in rest if p.startswith("samesite=")), "")
        out.append(
            {
                "name": name,
                "http_only": any(p == "httponly" for p in rest),
                "secure": any(p == "secure" for p in rest),
                "partitioned": any(p == "partitioned" for p in rest),
                "same_site": same.split("=", 1)[1] if same else "unset",
            }
        )
    return out


def _classify(resp: HttpResponse) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the classification dict (what the posture is) and the intel dict
    (the raw evidence recorded for later research)."""
    xfo_values = _values(resp, _XFO)
    xfo_raw = xfo_values[0] if xfo_values else ""
    xfo_v = _xfo_verdict(xfo_raw)

    csp_values = _values(resp, _CSP)
    fa_v, fa_raw = _frame_ancestors(csp_values)
    framing = _framing_verdict(xfo_v, fa_v)

    ref_values = _values(resp, _REF)
    ref_raw = ref_values[0] if ref_values else ""
    ref_v = _referrer_verdict(ref_raw)

    coop = _values(resp, _COOP)
    coep = _values(resp, _COEP)
    corp = _values(resp, _CORP)
    perm = _values(resp, _PERM) + _values(resp, _FEATURE)
    xcto = _values(resp, _XCTO)
    csp_ro = _values(resp, _CSP_RO)
    cookies = _cookie_intel(_values(resp, "set-cookie"))

    coop_v = (coop[0] if coop else "absent").lower()
    coep_v = (coep[0] if coep else "absent").lower()
    corp_v = (corp[0] if corp else "absent").lower()
    perm_v = "present" if perm else "absent"
    xcto_v = (xcto[0] if xcto else "absent").lower()

    classification = {
        "framing": framing,
        "xfo": xfo_v,
        "frame_ancestors": fa_v,
        "referrer_policy": ref_v,
        "coop": coop_v,
        "coep": coep_v,
        "corp": corp_v,
        "permissions_policy": perm_v,
        "x_content_type_options": xcto_v,
        "csp_report_only_present": bool(csp_ro),
        "cookie_count": len(cookies),
        "summary": (
            f"framing={framing}; xfo={xfo_v}; frame-ancestors={fa_v}; "
            f"referrer={ref_v}; coop={coop_v}; coep={coep_v}; "
            f"corp={corp_v}; permissions-policy={perm_v}; "
            f"cookies={len(cookies)}"
        ),
    }

    intel = {
        "status": resp.status,
        "final_url": resp.url,
        "content_type": _values(resp, "content-type")[0]
        if _values(resp, "content-type")
        else "",
        "xfo_raw": xfo_raw,
        "csp": csp_values,
        "csp_report_only": csp_ro,
        "frame_ancestors_raw": fa_raw,
        "coop": coop,
        "coep": coep,
        "corp": corp,
        "referrer_policy_raw": ref_raw,
        "permissions_policy_raw": perm,
        "x_content_type_options_raw": xcto[0] if xcto else "",
        "cookies": cookies,
        "note": "header-only audit; body never inspected or recorded",
    }
    return classification, intel


class FrameauditPlugin(SaberPlugin):
    name = "frameaudit"
    risk_level = "active"  # one plain GET per target is still target traffic

    _UNSET: Any = object()

    def __init__(
        self,
        timeout_sec: Any = _UNSET,
        http: HttpProvider | None = None,
    ) -> None:
        """`http` is injected so tests run without a network. `timeout_sec`
        falls back to GuardrailConfig.frameaudit_timeout_sec unless set here."""
        self._explicit = timeout_sec is not self._UNSET
        self.timeout_sec = 15 if timeout_sec is self._UNSET else int(timeout_sec)
        self.http: HttpProvider = http if http is not None else RealHttp()

    # ---------- helpers ----------

    def _record(
        self,
        ctx: ModuleContext,
        target: str,
        severity: str,
        title: str,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        ctx.evidence.record_finding(
            Finding(
                module=self.name,
                target=target,
                severity=severity,
                title=title,
                evidence=evidence,
            )
        )
        return evidence

    @staticmethod
    def _normalize(target: str) -> str:
        """frameaudit wants page URLs; a bare host gets an https:// prefix."""
        if "://" in target:
            return target
        return f"https://{target}"

    def _findings(
        self,
        ctx: ModuleContext,
        target: str,
        classification: dict[str, Any],
        intel: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Severity drivers first, then the always-recorded intel row."""
        findings: list[dict[str, Any]] = []
        framing = classification["framing"]
        if framing == "frameable":
            findings.append(
                self._record(
                    ctx,
                    target,
                    "medium",
                    "framing protection absent: page is frameable"
                    " (clickjacking candidate)",
                    {
                        "severity": "medium",
                        "title": "framing protection absent: page is frameable"
                        " (clickjacking candidate)",
                        "family": "framing.absent",
                        "xfo": classification["xfo"],
                        "frame_ancestors": classification["frame_ancestors"],
                        "note": (
                            "severity assumes an authenticated state-changing"
                            " page; confirm the page performs a sensitive"
                            " action before reporting upstream"
                        ),
                        "summary": classification["summary"],
                    },
                )
            )
        elif framing == "degraded":
            findings.append(
                self._record(
                    ctx,
                    target,
                    "low",
                    "framing protection degraded (legacy or permissive"
                    " frame-ancestors source list)",
                    {
                        "severity": "low",
                        "title": "framing protection degraded (legacy or"
                        " permissive frame-ancestors source list)",
                        "family": "framing.degraded",
                        "xfo": classification["xfo"],
                        "frame_ancestors": classification["frame_ancestors"],
                        "frame_ancestors_raw": intel.get("frame_ancestors_raw", ""),
                        "note": (
                            "X-Frame-Options ALLOW-FROM is honored by no modern"
                            " browser; a scheme source (https:) or wildcard in"
                            " frame-ancestors lets any matching origin frame"
                            " the page"
                        ),
                        "summary": classification["summary"],
                    },
                )
            )
        if classification["referrer_policy"] == "unsafe-url":
            findings.append(
                self._record(
                    ctx,
                    target,
                    "low",
                    "Referrer-Policy: unsafe-url leaks the full URL (query"
                    " string included) to any origin",
                    {
                        "severity": "low",
                        "title": "Referrer-Policy: unsafe-url leaks the full"
                        " URL (query string included) to any origin",
                        "family": "referrer.unsafe-url",
                        "note": (
                            "query-string tokens (e.g. session ids carried in"
                            " URL parameters) leave the page with every"
                            " cross-origin navigation and subresource"
                        ),
                        "summary": classification["summary"],
                    },
                )
            )
        findings.append(
            self._record(
                ctx,
                target,
                "info",
                "frame header intel: isolation/referrer/cookie posture recorded",
                {
                    "severity": "info",
                    "title": "frame header intel: isolation/referrer/cookie"
                    " posture recorded",
                    "family": "intel.headers",
                    **{k: v for k, v in intel.items() if k != "note"},
                    "summary": classification["summary"],
                },
            )
        )
        return findings

    # ---------- entrypoint ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.timeout_sec = ctx.config.frameaudit_timeout_sec
        results: list[dict[str, Any]] = []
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

            url = self._normalize(target)

            if ctx.dry_run:
                ctx.evidence.audit(
                    actor=self.name,
                    action="frameaudit.dry_run",
                    target=target,
                    detail={
                        "url": url,
                        "would_send": "GET",
                        "requests": 1,
                        "inspects": _INSPECTED,
                        "note": "one plain GET; verdict from response headers"
                        " only; body never recorded",
                    },
                )
                results.append(
                    {
                        "target": target,
                        "findings": [],
                        "classification": {},
                        "dry_run": True,
                    }
                )
                continue

            ctx.evidence.audit(
                actor=self.name,
                action="frameaudit.start",
                target=target,
                detail={
                    "url": url,
                    "timeout_sec": self.timeout_sec,
                    "requests": 1,
                },
            )
            try:
                resp = self.http.get(
                    url, timeout=float(self.timeout_sec), follow_redirects=True
                )
            except Exception as exc:  # a flaky provider must not kill the run
                ctx.evidence.audit(
                    actor=self.name,
                    action="frameaudit.probe_failed",
                    target=target,
                    detail={"url": url, "error": str(exc)},
                )
                results.append(
                    {
                        "target": target,
                        "findings": [],
                        "classification": {},
                        "requests": 0,
                        "error": str(exc),
                    }
                )
                continue
            if resp.status == 0:
                ctx.evidence.audit(
                    actor=self.name,
                    action="frameaudit.probe_failed",
                    target=target,
                    detail={"url": url, "error": resp.error},
                )
                results.append(
                    {
                        "target": target,
                        "findings": [],
                        "classification": {},
                        "requests": 0,
                        "error": resp.error or "unreachable",
                    }
                )
                continue

            classification, intel = _classify(resp)
            findings = self._findings(ctx, target, classification, intel)
            ctx.evidence.audit(
                actor=self.name,
                action="frameaudit.done",
                target=target,
                detail={
                    "url": url,
                    "final_url": resp.url,
                    "status": resp.status,
                    "findings": len(findings),
                    "framing": classification["framing"],
                    "requests": 1,
                },
            )
            results.append(
                {
                    "target": target,
                    "findings": findings,
                    "classification": classification,
                    "requests": 1,
                }
            )
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(FrameauditPlugin())
