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

The header verdict alone has not been a reportable finding since the hunting
doktrin landed (docs/DOKTRIN-HUNTING.md): a vendor that receives framing
absence as "working as intended" closes the whole class unless the page also
exposes a public 1-click security-relevant action -- exactly the verdict that
closed the engagement's first clickjacking report. So this module also feeds
the doktrin's gate 2 with a FACT, not an inference: the optional action check
(RealCdpActionAssessor; off by default, inject one or set
frameaudit_action_check) loads the page in the operator's dedicated test
browser and records which 1-click action kinds the DOM exposes -- a POST form
is a state change in one submit; forms carrying PII field types are recorded
as kinds and field TYPES only. A field VALUE never leaves the page. The
verdict rides the finding as `security_action`, the key triage's policy-class
gate reads to separate reportable findings from research candidates.

Every request goes through the injectable HttpProvider, so tests never touch
the network, and the target passes the hard scope gate before the first
request is made. --dry-run records the full intent (URL, method, header list)
without producing any traffic.
"""

from __future__ import annotations

import json
import time
import urllib.request
from typing import Any, Protocol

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


# ---------- the optional action check (Doktrin 3-Gate gate 2) ----------


class ActionAssessor(Protocol):
    """Does the target page expose a security-relevant 1-click action?

    The assessor is a FACT PROVIDER, never a judge: it records which form
    kinds exist and which PII field types they hold. Downgrading a finding
    on that verdict is triage's job, per the doktrin's
    scanner -> candidates -> gate architecture."""

    def assess(self, url: str) -> dict[str, Any]:
        """Return {present, kinds, field_types, form_count, checked_via}.

        `present` is True only when a state-changing 1-click action exists
        (a POST form). Raise on failure; the plugin records the failure as
        an unproven verdict instead of catching it here."""
        ...


# One DOM pass: forms are the 1-click actions (submit). A form is
# security-relevant when it mutates state (method=POST) -- a GET form only
# reaches the kinds list when it carries PII, and the clickjacking impact
# needs the POST. Field VALUES are never read: kinds and field TYPES only,
# so nothing sensitive leaves the page. Deliberately framework-free: it
# must run against any page without assuming a SPA or a specific build.
_ACTION_JS = """(function () {
  var byType = {email: "email", tel: "tel", password: "password"};
  var byName = [
    [/e-?mail/i, "email"],
    [/(phone|tel(ephone)?|mobile)/i, "tel"],
    [/passw(or)?d/i, "password"],
    [/(credit|card|cvv|cvc|pan)/i, "card"],
    [/(ssn|social[- ]?security)/i, "ssn"],
    [/passport/i, "passport"],
    [/(birth|dob)/i, "dob"],
    [/(addr|postal|zip)/i, "address"],
    [/(user|login|account)/i, "username"]
  ];
  function tokens(el) {
    var out = [];
    var t = (el.type || "").toLowerCase();
    if (byType[t]) { out.push(byType[t]); }
    var label = (el.name || "") + " " + (el.id || "");
    for (var i = 0; i < byName.length; i++) {
      if (byName[i][0].test(label)) { out.push(byName[i][1]); }
    }
    return out;
  }
  var kinds = [], fields = [], hasPost = false;
  var forms = document.forms;
  for (var f = 0; f < forms.length; f++) {
    var method = (forms[f].getAttribute("method") || "get").toLowerCase();
    var els = forms[f].querySelectorAll("input,select,textarea");
    var formFields = [];
    for (var e = 0; e < els.length; e++) {
      formFields = formFields.concat(tokens(els[e]));
    }
    var hasPii = formFields.length > 0;
    if (method === "post") {
      hasPost = true;
      if (kinds.indexOf("form.post") < 0) { kinds.push("form.post"); }
      if (hasPii && kinds.indexOf("form.post.pii") < 0) {
        kinds.push("form.post.pii");
      }
    } else if (hasPii && kinds.indexOf("form.get.pii") < 0) {
      kinds.push("form.get.pii");
    }
    for (var p = 0; p < formFields.length; p++) {
      if (fields.indexOf(formFields[p]) < 0) { fields.push(formFields[p]); }
    }
  }
  return JSON.stringify({
    present: hasPost,
    kinds: kinds.sort(),
    field_types: fields.sort(),
    form_count: forms.length
  });
})()"""


class _RealCdpWire:
    """Live Chrome DevTools Protocol session for the action check. A
    deliberate self-contained copy of cdpcapture's transport rather than a
    cross-plugin import: plugins here import only ..core, and this check
    needs three commands, not cdpcapture's event stream."""

    def __init__(self, port: int, timeout: float) -> None:
        self.port = port
        self.timeout = timeout
        self._ws: Any = None
        self._next_id = 1

    def _connect(self) -> None:
        if self._ws is not None:
            return
        try:
            import websocket  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - depends on env
            raise RuntimeError(
                "websocket-client is required for the frameaudit action"
                " check: pip install websocket-client"
            ) from exc
        targets = json.load(
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json", timeout=2)
        )
        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            raise RuntimeError(f"no page target on CDP port {self.port}")
        self._ws = websocket.create_connection(
            pages[0]["webSocketDebuggerUrl"], timeout=self.timeout, suppress_origin=True
        )

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict:
        self._connect()
        mid = self._next_id
        self._next_id += 1
        self._ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self._ws.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                msg = json.loads(self._ws.recv())
            except Exception:
                continue
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
        raise TimeoutError(f"CDP command timeout: {method}")


class RealCdpActionAssessor:
    """ActionAssessor over the operator's dedicated test Chrome.

    The page load happens in the browser the operator already drives for
    CDP capture (default port 9223), so no second browser is launched and
    the only traffic added is one navigation the operator's own browsing
    would have produced. `wire` is injectable for hermetic tests; the real
    transport connects lazily on the first assess() and never at import
    time."""

    def __init__(
        self,
        port: int = 9223,
        timeout: float = 10.0,
        settle_sec: float = 1.5,
        wire: Any = None,
    ) -> None:
        self.port = port
        self.timeout = timeout
        self.settle_sec = settle_sec
        self._wire = wire

    def assess(self, url: str) -> dict[str, Any]:
        wire = (
            self._wire
            if self._wire is not None
            else _RealCdpWire(self.port, self.timeout)
        )
        wire.command("Page.enable", timeout=self.timeout)
        nav = wire.command("Page.navigate", {"url": url}, timeout=self.timeout)
        if nav.get("errorText"):
            raise RuntimeError(f"navigation failed for {url}: {nav['errorText']}")
        # Wait for the load to finish before sampling the DOM: a
        # half-rendered page hides the very forms the check exists to find.
        deadline = time.monotonic() + self.timeout
        while True:
            state = (
                wire.command(
                    "Runtime.evaluate",
                    {"expression": "document.readyState"},
                    timeout=self.timeout,
                ).get("result", {})
            ).get("value", "")
            if state == "complete":
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"page never reached load-complete: {url} (state={state})"
                )
            time.sleep(self.settle_sec)
        if self.settle_sec:
            time.sleep(self.settle_sec)  # let post-load scripts settle
        resp = wire.command(
            "Runtime.evaluate",
            {"expression": _ACTION_JS, "returnByValue": True},
            timeout=self.timeout,
        )
        if "exceptionDetails" in resp:
            detail = resp["exceptionDetails"]
            raise RuntimeError(
                "action probe threw: "
                + str(
                    detail.get("exception", {}).get(
                        "description", detail.get("text", "unknown error")
                    )
                )
            )
        value = (resp.get("result") or {}).get("value")
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError as exc:
                raise RuntimeError(
                    f"action probe returned no JSON verdict: {exc}"
                ) from exc
        if not isinstance(value, dict):
            raise RuntimeError("action probe returned no JSON verdict")
        return {
            "present": bool(value.get("present")),
            "kinds": sorted(str(k) for k in value.get("kinds") or []),
            "field_types": sorted({str(t) for t in value.get("field_types") or []}),
            "form_count": int(value.get("form_count") or 0),
            "checked_via": "cdp",
        }


class FrameauditPlugin(SaberPlugin):
    name = "frameaudit"
    risk_level = "active"  # one plain GET per target is still target traffic

    _UNSET: Any = object()

    def __init__(
        self,
        timeout_sec: Any = _UNSET,
        http: HttpProvider | None = None,
        assessor: ActionAssessor | None = None,
    ) -> None:
        """`http` is injected so tests run without a network. `assessor`
        injects the optional DOM action check (Doktrin 3-Gate gate 2 fact
        provider); without an injection the check only runs when the
        operator opts in through config.frameaudit_action_check, which
        builds the real CDP assessor against the dedicated test Chrome.
        `timeout_sec` falls back to GuardrailConfig.frameaudit_timeout_sec
        unless set here."""
        self._explicit = timeout_sec is not self._UNSET
        self.timeout_sec = 15 if timeout_sec is self._UNSET else int(timeout_sec)
        self.http: HttpProvider = http if http is not None else RealHttp()
        self._assessor = assessor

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

    def _assessor_for(self, ctx: ModuleContext) -> ActionAssessor | None:
        """Which assessor applies on this run, if any. Explicit injection
        wins over config so a library user never touches a config file;
        with neither the check stays off -- it is a browser page load."""
        if self._assessor is not None:
            return self._assessor
        if ctx.config.frameaudit_action_check:
            return RealCdpActionAssessor(port=ctx.config.frameaudit_cdp_port)
        return None

    def _assess(
        self,
        ctx: ModuleContext,
        target: str,
        url: str,
        classification: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Gate-2 fact provider for a frameable or degraded page: does the
        DOM expose a security-relevant 1-click action? Returns the verdict
        to embed in the finding, or None when the check did not run. A
        failed check is RECORDED as an unproven verdict and never raised:
        the doktrin treats failure as unproven, never as 'no action'."""
        if classification["framing"] not in ("frameable", "degraded"):
            return None  # a protected page has no clickjacking primitive
        assessor = self._assessor_for(ctx)
        if assessor is None:
            return None
        try:
            verdict = dict(assessor.assess(url))
        except Exception as exc:
            ctx.evidence.audit(
                actor=self.name,
                action="frameaudit.action_check",
                target=target,
                detail={"url": url, "checked_via": "failed", "error": str(exc)},
            )
            return {"present": False, "checked_via": "failed", "error": str(exc)}
        verdict.setdefault("checked_via", "cdp")
        ctx.evidence.audit(
            actor=self.name,
            action="frameaudit.action_check",
            target=target,
            detail={
                "url": url,
                "checked_via": verdict.get("checked_via"),
                "present": verdict.get("present"),
                "kinds": verdict.get("kinds"),
                "requests": 1,
            },
        )
        return verdict

    @staticmethod
    def _action_note(action: dict[str, Any]) -> str:
        """The operator guidance that replaces the pre-check assumption
        once the DOM has actually been examined."""
        if action.get("checked_via") == "failed":
            return (
                "CDP action check failed, so the action is unproven; keep as"
                " research material until the page can be assessed"
                " (Doktrin 3-Gate G2)"
            )
        if action.get("present") is True:
            kinds = ", ".join(action.get("kinds") or []) or "unknown"
            return (
                f"CDP action check: the page exposes a security-relevant"
                f" 1-click action ({kinds}); framing absence makes it a"
                f" demonstrable clickjacking primitive"
            )
        return (
            "CDP action check: no security-relevant 1-click action found;"
            " keep as research material, not a reportable finding"
            " (Doktrin 3-Gate G2)"
        )

    def _findings(
        self,
        ctx: ModuleContext,
        target: str,
        classification: dict[str, Any],
        intel: dict[str, Any],
        action: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Severity drivers first, then the always-recorded intel row. When
        the action check ran, its verdict rides the framing finding as
        `security_action` -- the key triage's policy-class gate reads."""
        findings: list[dict[str, Any]] = []
        framing = classification["framing"]
        if framing == "frameable":
            evidence: dict[str, Any] = {
                "severity": "medium",
                "title": "framing protection absent: page is frameable"
                " (clickjacking candidate)",
                "family": "framing.absent",
                "xfo": classification["xfo"],
                "frame_ancestors": classification["frame_ancestors"],
                "note": (
                    "severity assumes an authenticated state-changing page;"
                    " confirm the page performs a sensitive action before"
                    " reporting upstream (frameaudit_action_check or an"
                    " injected assessor checks this automatically)"
                ),
                "summary": classification["summary"],
            }
            if action is not None:
                evidence["security_action"] = action
                evidence["note"] = self._action_note(action)
            findings.append(
                self._record(
                    ctx,
                    target,
                    "medium",
                    "framing protection absent: page is frameable"
                    " (clickjacking candidate)",
                    evidence,
                )
            )
        elif framing == "degraded":
            evidence = {
                "severity": "low",
                "title": "framing protection degraded (legacy or permissive"
                " frame-ancestors source list)",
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
            }
            if action is not None:
                evidence["security_action"] = action
                evidence["note"] = self._action_note(action)
            findings.append(
                self._record(
                    ctx,
                    target,
                    "low",
                    "framing protection degraded (legacy or permissive"
                    " frame-ancestors source list)",
                    evidence,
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
                        "action_check": self._assessor_for(ctx) is not None,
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

            if 300 <= resp.status < 400:
                # A 3xx means the hop was NOT followed — the scope guard
                # refused a target outside the allowlist, or the server sent
                # no usable Location. There is no page to judge: a redirect
                # carries none of the destination's headers, so a framing
                # verdict here would be invented. Audit the hop, judge nothing.
                location = ""
                for k, v in resp.headers.items():
                    if k.lower() == "location":
                        location = v
                        break
                ctx.evidence.audit(
                    actor=self.name,
                    action="frameaudit.redirect_not_followed",
                    target=target,
                    detail={
                        "url": url,
                        "status": resp.status,
                        "location": location,
                        "requests": 1,
                    },
                )
                results.append(
                    {
                        "target": target,
                        "findings": [],
                        "classification": {},
                        "requests": 1,
                        "error": f"redirect not followed (HTTP {resp.status})",
                        "redirect": location,
                    }
                )
                continue

            classification, intel = _classify(resp)
            action = self._assess(ctx, target, url, classification)
            findings = self._findings(ctx, target, classification, intel, action)
            assessed = action is not None and action.get("checked_via") != "failed"
            requests = 2 if assessed else 1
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
                    "requests": requests,
                },
            )
            results.append(
                {
                    "target": target,
                    "findings": findings,
                    "classification": classification,
                    "requests": requests,
                }
            )
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(FrameauditPlugin())
