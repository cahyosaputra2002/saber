"""Frameaudit plugin tests -- fully hermetic.

FakeHttp answers from an exact URL map; unknown URLs are connection failures,
and the provider can be made to raise. Entries carry a raw header list so the
multi-value path (duplicate Set-Cookie / Content-Security-Policy lines) is
exercised exactly like RealHttp produces it. No real connection is ever
attempted.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.plugins.frameaudit import FrameauditPlugin

BASE = "http://in-scope.test"
PAGE = f"{BASE}/settings"


class FakeHttp:
    """Deterministic HTTP stand-in. Entries are (status, body, headers,
    raw_headers); _page() builds the common case where raw mirrors the dict."""

    def __init__(
        self,
        pages: dict[str, tuple[int, str, dict[str, str], list[tuple[str, str]]]]
        | None = None,
        default: tuple[int, str, dict[str, str], list[tuple[str, str]]] | None = None,
    ) -> None:
        self.pages = dict(pages or {})
        self.default = default
        self.gets: list[str] = []
        self.raise_get: bool = False

    def _entry(
        self, url: str
    ) -> tuple[int, str, dict[str, str], list[tuple[str, str]]] | None:
        return self.pages.get(url, self.default)

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.gets.append(url)
        if self.raise_get:
            raise OSError("get exploded")
        entry = self._entry(url)
        if entry is None:
            return HttpResponse(status=0, url=url, body="", error="connection refused")
        status, body, hdrs, raw = entry
        return HttpResponse(
            status=status,
            url=url,
            body=body,
            headers=dict(hdrs),
            raw_headers=list(raw),
        )

    def post(
        self,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        # frameaudit only sends GETs; the method exists so the fake satisfies
        # the HttpProvider protocol.
        return self.get(url, headers, timeout, follow_redirects)

    def request(
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        return self.get(url, headers, timeout, follow_redirects)


def _page(
    status: int = 200,
    body: str = "",
    headers: dict[str, str] | None = None,
    raw: list[tuple[str, str]] | None = None,
) -> tuple[int, str, dict[str, str], list[tuple[str, str]]]:
    hdrs = dict(headers or {})
    return (
        status,
        body,
        hdrs,
        list(raw) if raw is not None else list(hdrs.items()),
    )


def _RESOLVE(host: str) -> list[str]:
    """Only the engagement host resolves -- anything else is out of scope."""
    return ["10.10.14.10"] if host == "in-scope.test" else []


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(
        allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
        deny=["10.10.14.12"],
    )
    gate = ScopeGate(scope, resolver=_RESOLVE)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def _run(
    ctx_n: ModuleContext,
    pages: dict[str, Any] | None = None,
    default: Any = None,
    targets: list[str] | None = None,
) -> tuple[dict[str, Any], FakeHttp]:
    http = FakeHttp(pages=pages or {}, default=default)
    out = FrameauditPlugin(http=http).run(targets or [PAGE], ctx_n)
    return out, http


def _titles(ctx_n: ModuleContext, target: str = PAGE) -> list[str]:
    return [f["title"] for f in ctx_n.evidence.findings_for(target)]


def _severities(ctx_n: ModuleContext, target: str = PAGE) -> list[str]:
    return [f["severity"] for f in ctx_n.evidence.findings_for(target)]


def _intel(ctx_n: ModuleContext, target: str = PAGE) -> dict[str, Any]:
    rows = [
        f["evidence"]
        for f in ctx_n.evidence.findings_for(target)
        if f["evidence"].get("family") == "intel.headers"
    ]
    return rows[0]


def _audit_actions(ctx_n: ModuleContext) -> list[str]:
    rows = ctx_n.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


# ---------------------------------------------------------------- dry run


def test_dry_run_never_fetches(ctx: ModuleContext) -> None:
    """dry_run reports intent only -- not a single request goes out."""
    ctx.dry_run = True
    out, http = _run(ctx, pages={PAGE: _page(headers={})})
    assert http.gets == []
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert "frameaudit.dry_run" in _audit_actions(ctx)
    assert _titles(ctx) == []  # intent audited, nothing recorded as a finding


# ---------------------------------------------------------------- scope gate


def test_out_of_scope_target_is_skipped(ctx: ModuleContext) -> None:
    """The hard scope gate runs before any request."""
    out, http = _run(
        ctx,
        pages={},
        targets=["http://out-of-scope.test/settings", PAGE],
    )
    assert http.gets == [PAGE]  # only the in-scope page was fetched
    assert [r["target"] for r in out["results"]] == [PAGE]
    assert "target.skipped" in _audit_actions(ctx)


# ---------------------------------------------------------------- framing: protected


def test_xfo_deny_is_protected(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={PAGE: _page(headers={"X-Frame-Options": "DENY"})},
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "protected"
    assert cl["xfo"] == "DENY"
    assert "medium" not in _severities(ctx)
    assert "low" not in _severities(ctx)
    # intel is still recorded
    assert "frame header intel" in _titles(ctx)[0]


def test_csp_frame_ancestors_self_is_protected(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={
                    "Content-Security-Policy": "default-src 'self'; "
                    "frame-ancestors 'self'"
                }
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "protected"
    assert cl["frame_ancestors"] == "self"
    assert "medium" not in _severities(ctx)


def test_csp_frame_ancestors_none_counts_even_without_xfo(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={
                    "Content-Security-Policy": "frame-ancestors 'none'",
                    "Cross-Origin-Opener-Policy": "same-origin",
                    "Referrer-Policy": "strict-origin-when-cross-origin",
                }
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "protected"
    assert cl["frame_ancestors"] == "none"
    assert cl["coop"] == "same-origin"
    assert cl["referrer_policy"] == "strict-origin-when-cross-origin"


def test_frame_ancestors_explicit_origin_is_restricted(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={
                    "Content-Security-Policy": "frame-ancestors "
                    "https://trusted.example.com"
                }
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "protected"
    assert cl["frame_ancestors"] == "restricted"


def test_multiple_csp_headers_first_frame_ancestors_wins(ctx: ModuleContext) -> None:
    """Duplicate CSP lines: the frame-ancestors directive is found across
    all of them, not only in the first policy."""
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={"Content-Security-Policy": "default-src 'none'"},
                raw=[
                    ("Content-Security-Policy", "default-src 'none'"),
                    ("Content-Security-Policy", "frame-ancestors 'none'"),
                ],
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "protected"
    assert cl["frame_ancestors"] == "none"


# ---------------------------------------------------------------- framing: frameable


def test_no_framing_protection_is_medium_clickjack_candidate(
    ctx: ModuleContext,
) -> None:
    """Neither XFO nor frame-ancestors: the page is frameable -- a
    clickjacking candidate, medium on the action-page assumption."""
    out, _ = _run(
        ctx,
        pages={PAGE: _page(headers={"Content-Type": "text/html"})},
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "frameable"
    assert cl["xfo"] == "absent"
    assert cl["frame_ancestors"] == "absent"
    assert "medium" in _severities(ctx)
    assert any("clickjacking candidate" in t for t in _titles(ctx))


def test_report_only_csp_does_not_protect(ctx: ModuleContext) -> None:
    """Content-Security-Policy-Report-Only never enforces: a report-only
    frame-ancestors 'none' leaves the page frameable."""
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={
                    "Content-Security-Policy-Report-Only": "frame-ancestors 'none'"
                }
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "frameable"
    assert cl["csp_report_only_present"] is True
    assert "medium" in _severities(ctx)


def test_invalid_xfo_is_not_protective(ctx: ModuleContext) -> None:
    """A misspelled X-Frame-Options is ignored by browsers, so the page is
    effectively frameable -- medium, not a 'partially protected' low."""
    out, _ = _run(
        ctx,
        pages={PAGE: _page(headers={"X-Frame-Options": "sameorigin,www"})},
    )
    cl = out["results"][0]["classification"]
    assert cl["xfo"] == "invalid"
    assert cl["framing"] == "frameable"
    assert "medium" in _severities(ctx)


# ---------------------------------------------------------------- framing: degraded


def test_allow_from_is_degraded_low(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={"X-Frame-Options": "ALLOW-FROM https://embed.example.com"}
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "degraded"
    assert cl["xfo"] == "ALLOW-FROM"
    assert _severities(ctx).count("low") == 1


def test_frame_ancestors_scheme_source_is_degraded(ctx: ModuleContext) -> None:
    """frame-ancestors https: lets ANY https origin frame the page."""
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(headers={"Content-Security-Policy": "frame-ancestors https:"})
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "degraded"
    assert cl["frame_ancestors"] == "scheme"
    assert _severities(ctx).count("low") == 1


def test_frame_ancestors_wildcard_is_degraded(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={PAGE: _page(headers={"Content-Security-Policy": "frame-ancestors *"})},
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "degraded"
    assert cl["frame_ancestors"] == "wildcard"


# ---------------------------------------------------------------- referrer


def test_unsafe_referrer_policy_is_low_finding(ctx: ModuleContext) -> None:
    """unsafe-url leaks the full URL -- query-string tokens included -- to
    any cross-origin destination."""
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "unsafe-url",
                }
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["referrer_policy"] == "unsafe-url"
    assert "low" in _severities(ctx)
    assert any("unsafe-url" in t for t in _titles(ctx))


def test_absent_referrer_policy_records_default(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={PAGE: _page(headers={"X-Frame-Options": "DENY"})},
    )
    cl = out["results"][0]["classification"]
    assert cl["referrer_policy"] == "default"
    assert "low" not in _severities(ctx)


# ---------------------------------------------------------------- cookie intel


def test_cookie_names_and_flags_recorded_without_values(ctx: ModuleContext) -> None:
    """Two Set-Cookie lines arrive as duplicate raw headers; both are
    recorded as name+flags, and no cookie VALUE ever lands in the store."""
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={"X-Frame-Options": "DENY", "Set-Cookie": "b=2; HttpOnly"},
                raw=[
                    ("X-Frame-Options", "DENY"),
                    (
                        "Set-Cookie",
                        "a=SECRETVALUE42; Secure; SameSite=None; Partitioned",
                    ),
                    ("Set-Cookie", "b=2; Path=/; HttpOnly; SameSite=Lax"),
                ],
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["cookie_count"] == 2
    intel = _intel(ctx)
    cookies = {c["name"]: c for c in intel["cookies"]}
    assert set(cookies) == {"a", "b"}
    assert cookies["a"]["secure"] is True
    assert cookies["a"]["same_site"] == "none"
    assert cookies["a"]["partitioned"] is True
    assert cookies["a"]["http_only"] is False
    assert cookies["b"]["http_only"] is True
    assert cookies["b"]["same_site"] == "lax"
    # the value never enters the evidence store, in any finding
    blob = json.dumps(
        [f["evidence"] for f in ctx.evidence.findings_for(PAGE)],
        sort_keys=True,
    )
    assert "SECRETVALUE42" not in blob


def test_cookie_intel_falls_back_to_headers_dict(ctx: ModuleContext) -> None:
    """A provider without raw_headers still yields cookie intel from the
    plain headers dict."""
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={"X-Frame-Options": "DENY", "Set-Cookie": "sid=1; Secure"}
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["cookie_count"] == 1
    intel = _intel(ctx)
    assert intel["cookies"][0]["name"] == "sid"
    assert intel["cookies"][0]["secure"] is True
    assert intel["cookies"][0]["same_site"] == "unset"


# ---------------------------------------------------------------- robustness


def test_unreachable_target_is_reported_not_raised(ctx: ModuleContext) -> None:
    out, http = _run(ctx, pages={})  # unknown URL -> connection refused
    assert http.gets == [PAGE]
    res = out["results"][0]
    assert res["error"]
    assert res["requests"] == 0
    assert "frameaudit.probe_failed" in _audit_actions(ctx)
    assert _titles(ctx) == []


def test_provider_exception_is_reported_not_raised(ctx: ModuleContext) -> None:
    http = FakeHttp()
    http.raise_get = True
    out = FrameauditPlugin(http=http).run([PAGE], ctx)
    res = out["results"][0]
    assert "get exploded" in res["error"]
    assert res["requests"] == 0
    assert "frameaudit.probe_failed" in _audit_actions(ctx)


def test_bare_host_gets_https_prefix(ctx: ModuleContext) -> None:
    out, http = _run(
        ctx,
        pages={f"https://in-scope.test": _page(headers={"X-Frame-Options": "DENY"})},
        targets=["in-scope.test"],
    )
    assert http.gets == ["https://in-scope.test"]
    assert out["results"][0]["classification"]["framing"] == "protected"


def test_non_html_status_still_audited(ctx: ModuleContext) -> None:
    """A 404 or a JSON response still gets header intel -- misconfigurations
    are not limited to HTML pages."""
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                status=404,
                headers={"Content-Type": "application/json"},
            )
        },
    )
    cl = out["results"][0]["classification"]
    assert cl["framing"] == "frameable"
    assert _intel(ctx)["status"] == 404
    assert _intel(ctx)["content_type"] == "application/json"


# ---------------------------------------------------------------- config wiring


def test_timeout_falls_back_to_guardrail_config(ctx: ModuleContext) -> None:
    ctx.config = GuardrailConfig(frameaudit_timeout_sec=7)
    plugin = FrameauditPlugin(http=FakeHttp(pages={PAGE: _page(headers={})}))
    plugin.run([PAGE], ctx)
    assert plugin.timeout_sec == 7


def test_explicit_timeout_wins_over_config(ctx: ModuleContext) -> None:
    ctx.config = GuardrailConfig(frameaudit_timeout_sec=7)
    plugin = FrameauditPlugin(timeout_sec=3, http=FakeHttp(pages={PAGE: _page()}))
    assert plugin.timeout_sec == 3


def test_default_timeout_is_15(ctx: ModuleContext) -> None:
    assert GuardrailConfig().frameaudit_timeout_sec == 15


def test_audit_trail_records_start_and_done(ctx: ModuleContext) -> None:
    _run(ctx, pages={PAGE: _page(headers={"X-Frame-Options": "DENY"})})
    actions = _audit_actions(ctx)
    assert "frameaudit.start" in actions
    assert "frameaudit.done" in actions


def test_result_shape_is_json_serializable(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={
            PAGE: _page(
                headers={
                    "X-Frame-Options": "DENY",
                    "Set-Cookie": "sid=1",
                }
            )
        },
    )
    # must survive a JSON round-trip: the CLI writes this shape
    blob = json.dumps(out, sort_keys=True, default=str)
    assert json.loads(blob)["module"] == "frameaudit"


# ------------------------------- action check (v2) --------------------------
#
# Doktrin 3-Gate gate 2 fact provider: framing absence is only a reportable
# class when the page exposes a security-relevant 1-click action. The check
# is optional (off by default; an injected assessor or
# frameaudit_action_check enables it) and records a DOM verdict only:
# action kinds + the PII field types that mark a form sensitive. Never a
# field value, never the page body.


_FRAMEABLE = _page(headers={"Content-Type": "text/html"})
_DEGRADED = _page(headers={"X-Frame-Options": "ALLOW-FROM https://embed.test"})
_PROTECTED = _page(headers={"X-Frame-Options": "DENY"})


class FakeAssessor:
    """Deterministic ActionAssessor stand-in: canned verdicts per URL plus a
    failure mode. No browser is ever opened."""

    def __init__(
        self,
        verdicts: dict[str, dict] | None = None,
        fail: BaseException | None = None,
    ) -> None:
        self.verdicts = dict(verdicts or {})
        self.fail = fail
        self.calls: list[str] = []

    def assess(self, url: str) -> dict[str, Any]:
        self.calls.append(url)
        if self.fail is not None:
            raise self.fail
        if url not in self.verdicts:
            raise RuntimeError(f"no canned verdict for {url}")
        return self.verdicts[url]


_PRESENT = {
    "present": True,
    "kinds": ["form.post.pii"],
    "field_types": ["email", "tel"],
    "form_count": 1,
}
_ABSENT = {"present": False, "kinds": [], "field_types": [], "form_count": 2}


def _act_ctx(tmp_path: Path, **flags: object) -> ModuleContext:
    """A context whose config carries frameaudit action-check settings, the
    same way the triage tests set KEV fields: directly, so these tests do
    not depend on config-file parsing. The scope gate carries the file's
    stub resolver: without it the gate default-denies a test hostname."""
    cfg = GuardrailConfig()
    for key, value in flags.items():
        setattr(cfg, key, value)
    gate = ScopeGate(
        Scope(allow=["in-scope.test", "*.in-scope.test"]),
        resolver=lambda host: ["10.10.14.10"] if host == "in-scope.test" else [],
    )
    store = EvidenceStore(tmp_path / "act.db")
    return ModuleContext(scope=gate, evidence=store, config=cfg)


def _run_act(
    ctx_n: ModuleContext,
    pages: dict[str, Any],
    assessor: Any,
    targets: list[str] | None = None,
) -> dict[str, Any]:
    plugin = FrameauditPlugin(http=FakeHttp(pages=pages), assessor=assessor)
    return plugin.run(targets or [PAGE], ctx_n)


def _framing_evidence(ctx_n: ModuleContext, target: str = PAGE) -> dict[str, Any]:
    rows = [
        f["evidence"]
        for f in ctx_n.evidence.findings_for(target)
        if f["evidence"].get("family") == "framing.absent"
    ]
    assert rows, "no framing.absent finding recorded"
    return rows[0]


def test_action_check_marks_finding_with_security_action(tmp_path: Path) -> None:
    """A frameable page with a proven 1-click action carries the verdict:
    kinds + PII field types on the finding, and an audit trail entry."""
    ctx_n = _act_ctx(tmp_path)
    assessor = FakeAssessor(verdicts={PAGE: _PRESENT})

    out = _run_act(ctx_n, {PAGE: _FRAMEABLE}, assessor)

    ev = _framing_evidence(ctx_n)
    assert ev["security_action"]["present"] is True
    assert ev["security_action"]["kinds"] == ["form.post.pii"]
    assert sorted(ev["security_action"]["field_types"]) == ["email", "tel"]
    assert ev["security_action"]["checked_via"] == "cdp"
    assert assessor.calls == [PAGE]
    assert "frameaudit.action_check" in _audit_actions(ctx_n)
    # the browser page load is billed alongside the header GET
    assert out["results"][0]["requests"] == 2


def test_action_check_absent_is_recorded_as_unproven(tmp_path: Path) -> None:
    """A frameable page with NO action still emits the finding, with the
    unproven verdict attached: triage's policy-class gate demotes it to a
    candidate, the plugin only records the fact."""
    ctx_n = _act_ctx(tmp_path)
    assessor = FakeAssessor(verdicts={PAGE: _ABSENT})

    _run_act(ctx_n, {PAGE: _FRAMEABLE}, assessor)

    ev = _framing_evidence(ctx_n)
    assert ev["security_action"]["present"] is False
    assert "medium" in _severities(ctx_n)


def test_action_check_failure_is_recorded_not_raised(tmp_path: Path) -> None:
    """A dead browser is a recorded 'failed' verdict, not a crashed run --
    and the failure is treated as unproven, never as 'no action'."""
    ctx_n = _act_ctx(tmp_path)
    assessor = FakeAssessor(fail=RuntimeError("no page target on CDP port 9223"))

    out = _run_act(ctx_n, {PAGE: _FRAMEABLE}, assessor)

    ev = _framing_evidence(ctx_n)
    assert ev["security_action"]["present"] is False
    assert ev["security_action"]["checked_via"] == "failed"
    assert "no page target" in ev["security_action"]["error"]
    assert out["results"][0]["requests"] == 1  # header GET only; no page load


def test_injected_assessor_runs_even_without_config_flag(tmp_path: Path) -> None:
    """Explicit injection is stronger than the config default: a library
    user passing an assessor gets assessments without touching config."""
    ctx_n = _act_ctx(tmp_path)  # frameaudit_action_check left at default
    assessor = FakeAssessor(verdicts={PAGE: _PRESENT})

    _run_act(ctx_n, {PAGE: _FRAMEABLE}, assessor)

    assert assessor.calls == [PAGE]


def test_action_check_never_runs_without_assessor_or_flag(tmp_path: Path) -> None:
    """Default off and nothing injected: no CDP connection is attempted and
    the finding carries no security_action record (unassessed)."""
    ctx_n = _act_ctx(tmp_path)
    plugin = FrameauditPlugin(http=FakeHttp(pages={PAGE: _FRAMEABLE}))

    plugin.run([PAGE], ctx_n)

    ev = _framing_evidence(ctx_n)
    assert "security_action" not in ev
    assert "frameaudit.action_check" not in _audit_actions(ctx_n)


def test_action_check_skipped_for_protected_pages(tmp_path: Path) -> None:
    """A protected page has no clickjacking primitive: the assessor is never
    consulted, even with the check enabled."""
    ctx_n = _act_ctx(tmp_path, frameaudit_action_check=True)
    assessor = FakeAssessor(verdicts={PAGE: _PRESENT})
    plugin = FrameauditPlugin(
        http=FakeHttp(pages={PAGE: _PROTECTED}), assessor=assessor
    )

    plugin.run([PAGE], ctx_n)

    assert assessor.calls == []
    assert "medium" not in _severities(ctx_n)


def test_action_check_runs_for_degraded_pages(tmp_path: Path) -> None:
    """ALLOW-FROM is ignored by every modern browser: a degraded page is as
    frameable as an unprotected one, so it gets assessed too."""
    ctx_n = _act_ctx(tmp_path)
    assessor = FakeAssessor(verdicts={PAGE: _PRESENT})

    _run_act(ctx_n, {PAGE: _DEGRADED}, assessor)

    assert assessor.calls == [PAGE]
    rows = [
        f["evidence"]
        for f in ctx_n.evidence.findings_for(PAGE)
        if f["evidence"].get("family") == "framing.degraded"
    ]
    assert rows[0]["security_action"]["present"] is True


def test_action_check_dry_run_never_opens_the_page(tmp_path: Path) -> None:
    """dry_run plans without navigating: the intent is audited, the assessor
    is never called."""
    ctx_n = _act_ctx(tmp_path, frameaudit_action_check=True)
    ctx_n.dry_run = True
    assessor = FakeAssessor(verdicts={PAGE: _PRESENT})

    _run_act(ctx_n, {PAGE: _FRAMEABLE}, assessor)

    assert assessor.calls == []


def test_real_cdp_assessor_navigates_and_parses_the_verdict() -> None:
    """The CDP assessor speaks the wire: enable, navigate, wait for load,
    evaluate -- then parses the page's JSON verdict into the contract keys.
    A wire object stands in for Chrome; no websocket is opened."""
    from saber.plugins.frameaudit import RealCdpActionAssessor

    class FakeWire:
        def __init__(self) -> None:
            self.commands: list[tuple[str, dict | None]] = []

        def command(
            self, method: str, params: dict | None = None, timeout: float = 10.0
        ) -> dict:
            self.commands.append((method, params))
            if method == "Page.navigate":
                return {}
            if method == "Runtime.evaluate":
                expr = (params or {}).get("expression", "")
                if "readyState" in expr:
                    return {"result": {"value": "complete"}}
                return {
                    "result": {
                        "value": json.dumps(
                            {
                                "present": True,
                                "kinds": ["form.post.pii"],
                                "field_types": ["email"],
                                "form_count": 1,
                            }
                        )
                    }
                }
            return {}

    wire = FakeWire()
    assessor = RealCdpActionAssessor(wire=wire, settle_sec=0)

    verdict = assessor.assess(PAGE)

    assert verdict == {
        "present": True,
        "kinds": ["form.post.pii"],
        "field_types": ["email"],
        "form_count": 1,
        "checked_via": "cdp",
    }
    methods = [m for m, _ in wire.commands]
    assert methods[:3] == ["Page.enable", "Page.navigate", "Runtime.evaluate"]
    nav = [p for m, p in wire.commands if m == "Page.navigate"][0]
    assert nav == {"url": PAGE}


def test_real_cdp_assessor_polls_until_load_complete() -> None:
    """A page still rendering answers 'interactive' first: the assessor
    waits instead of sampling a half-rendered DOM."""
    from saber.plugins.frameaudit import RealCdpActionAssessor

    class SlowWire:
        def __init__(self) -> None:
            self.states = ["interactive", "complete"]
            self.evals = 0

        def command(self, method, params=None, timeout=10.0):
            if method == "Runtime.evaluate":
                expr = (params or {}).get("expression", "")
                if "readyState" in expr:
                    self.evals += 1
                    return {"result": {"value": self.states.pop(0)}}
                return {"result": {"value": json.dumps({"present": False})}}
            return {}

    assessor = RealCdpActionAssessor(wire=SlowWire(), settle_sec=0)
    verdict = assessor.assess(PAGE)

    assert verdict["present"] is False


def test_real_cdp_assessor_survives_a_wire_error() -> None:
    """A CDP command that raises propagates as a RuntimeError the plugin
    records -- never as an unhandled crash."""
    from saber.plugins.frameaudit import RealCdpActionAssessor

    class DeadWire:
        def command(self, method, params=None, timeout=10.0):
            raise RuntimeError("websocket closed")

    assessor = RealCdpActionAssessor(wire=DeadWire(), settle_sec=0)
    with pytest.raises(RuntimeError, match="websocket closed"):
        assessor.assess(PAGE)


# ------------------------------------------------------ unfollowed redirect
#
# The redirect scope guard (core/registry._guard_redirects) stops a hop the
# allowlist does not cover and surfaces the 3xx. A 3xx response carries none
# of the destination's headers, so judging it would fabricate a verdict —
# "frameable" on a redirect is exactly the false claim the Doktrin forbids.


def test_redirect_response_is_not_judged(ctx: ModuleContext) -> None:
    """An unfollowed redirect is 'no page to judge', not a clickjacking
    candidate: no framing verdict, no finding, and the hop is audited."""
    out, http = _run(
        ctx,
        pages={
            PAGE: _page(
                302,
                "",
                {"Location": "http://out-of-scope.test/x"},
            )
        },
    )
    res = out["results"][0]

    assert res["classification"] == {}
    assert res["findings"] == []
    assert "302" in res["error"]
    assert _titles(ctx) == []
    audit = ctx.evidence._conn.execute(
        "SELECT action, detail FROM audit_log WHERE action='frameaudit.redirect_not_followed'"
    ).fetchall()
    assert audit, "the refused hop must be auditable"
    assert "out-of-scope.test" in audit[0][1]


def test_redirect_without_scope_guard_still_not_judged(ctx: ModuleContext) -> None:
    """A 301 is the same story: server-side scheme/host move, page unseen."""
    out, _ = _run(
        ctx,
        pages={PAGE: _page(301, "", {"Location": "https://www2.in-scope.test/"})},
    )
    res = out["results"][0]
    assert res["classification"] == {}
    assert res["findings"] == []
