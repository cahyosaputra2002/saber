"""Frameaudit plugin tests -- fully hermetic.

FakeHttp answers from an exact URL map; unknown URLs are connection failures,
and the provider can be made to raise. Entries carry a raw header list so the
multi-value path (duplicate Set-Cookie / Content-Security-Policy lines) is
exercised exactly like RealHttp produces it. No real connection is ever
attempted.
"""

from __future__ import annotations

import json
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
