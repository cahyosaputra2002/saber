"""Deepdiver plugin tests -- fully hermetic (Fase 2a: bundle collector).

FakeHttp answers from an exact URL map; unknown URLs are connection
failures, and chosen URLs can be made to raise. No real connection is
ever attempted.

The contracts under test mirror the winning research from Issue 585135317
(delivery.wing.com): one GET of the page, then one GET per in-scope
<script src> -- third-party, inline and non-http scripts are skipped, and
what lands in the evidence store are provenance pointers, not content.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.plugins.deepdiver import DeepdiverPlugin

BASE = "http://in-scope.test"
PAGE = f"{BASE}/"
BUNDLE_URL = f"{BASE}/static/bundle.js?version=20221107"
BUNDLE_BODY = "console.log(1);"

HTML_WITH_BUNDLE = (
    "<!DOCTYPE html>\n<html><head>\n"
    '<script src="/static/bundle.js?version=20221107"></script>\n'
    '<script src="https://third-party.test/lib.js"></script>\n'
    "<script>var inline = 1;</script>\n"
    "</head><body></body></html>\n"
)


class FakeHttp:
    """Deterministic HTTP stand-in mirroring test_frameaudit's fake."""

    def __init__(
        self,
        pages: dict[str, tuple[int, str]] | None = None,
        raise_on: set[str] | None = None,
        final_urls: dict[str, str] | None = None,
    ) -> None:
        self.pages = dict(pages or {})
        self.raise_on = set(raise_on or {})
        self.final_urls = dict(final_urls or {})
        self.gets: list[str] = []

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.gets.append(url)
        if url in self.raise_on:
            raise OSError(f"get exploded: {url}")
        entry = self.pages.get(url)
        if entry is None:
            return HttpResponse(status=0, url=url, body="", error="connection refused")
        status, body = entry
        return HttpResponse(
            status=status,
            url=self.final_urls.get(url, url),
            body=body,
            headers={},
            raw_headers=[],
        )

    def post(
        self,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        # deepdiver only sends GETs; the method exists so the fake satisfies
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


def _RESOLVE(host: str) -> list[str]:
    """Only the engagement host resolves -- anything else is out of scope."""
    return ["10.10.14.10"] if host == "in-scope.test" else []


@pytest.fixture
def ctx(tmp_path: Path) -> ModuleContext:
    scope = Scope(
        allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
        deny=["10.10.14.12"],
    )
    gate = ScopeGate(scope, resolver=_RESOLVE)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def _run(
    ctx_n: ModuleContext,
    pages: dict[str, tuple[int, str]] | None = None,
    targets: list[str] | None = None,
    raise_on: set[str] | None = None,
    final_urls: dict[str, str] | None = None,
    **kwargs: Any,
) -> tuple[dict[str, Any], FakeHttp]:
    http = FakeHttp(pages=pages, raise_on=raise_on, final_urls=final_urls)
    plugin = DeepdiverPlugin(http=http, **kwargs)
    out = plugin.run(targets or [PAGE], ctx_n)
    return out, http


def _audit_actions(ctx_n: ModuleContext) -> list[str]:
    rows = ctx_n.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _bundle_finding(ctx_n: ModuleContext, target: str = PAGE) -> dict[str, Any]:
    rows = [
        f["evidence"]
        for f in ctx_n.evidence.findings_for(target)
        if f["evidence"].get("family") == "bundle.collected"
    ]
    assert rows, "no bundle.collected finding recorded"
    return rows[0]


# ------------------------------------------------------------- collection


def test_collects_in_scope_bundle_and_skips_third_party(ctx: ModuleContext) -> None:
    """The page GET plus each in-scope script src: third-party and inline
    scripts never produce a request, and the skip is audited."""
    out, http = _run(
        ctx,
        pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, BUNDLE_BODY)},
    )

    res = out["results"][0]
    assert http.gets == [PAGE, BUNDLE_URL]
    assert res["requests"] == 2
    assert res["bundles"] == [
        {
            "url": BUNDLE_URL,
            "sha256": hashlib.sha256(BUNDLE_BODY.encode()).hexdigest(),
            "size": len(BUNDLE_BODY),
            "status": 200,
        }
    ]
    assert "deepdiver.bundle_out_of_scope" in _audit_actions(ctx)
    assert "deepdiver.done" in _audit_actions(ctx)


def test_bundle_recorded_as_intel_finding(ctx: ModuleContext) -> None:
    """A collected bundle lands in the store as provenance pointers -- url,
    digest, size -- never as bundle content."""
    _run(ctx, pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, BUNDLE_BODY)})

    ev = _bundle_finding(ctx)
    assert ev["url"] == BUNDLE_URL
    assert ev["sha256"] == hashlib.sha256(BUNDLE_BODY.encode()).hexdigest()
    assert ev["size"] == len(BUNDLE_BODY)
    rows = ctx.evidence.findings_for(PAGE)
    assert [r["severity"] for r in rows] == ["info"]
    assert all(r["module"] == "deepdiver" for r in rows)


def test_relative_script_resolves_against_final_url(ctx: ModuleContext) -> None:
    """A redirect changes the resolution base: a relative src must resolve
    against the FINAL url, not the requested one."""
    final = f"{BASE}/final/index.html"
    resolved = f"{BASE}/final/app/bundle.js"
    out, http = _run(
        ctx,
        pages={
            PAGE: (200, '<html><script src="app/bundle.js"></script></html>'),
            resolved: (200, "var f=1;"),
        },
        final_urls={PAGE: final},
    )

    assert http.gets == [PAGE, resolved]
    assert out["results"][0]["url"] == final
    assert [b["url"] for b in out["results"][0]["bundles"]] == [resolved]


def test_no_scripts_page_collects_nothing(ctx: ModuleContext) -> None:
    """A page without script srcs is still a result -- just an empty map."""
    out, http = _run(ctx, pages={PAGE: (200, "<html><body>no js</body></html>")})

    assert http.gets == [PAGE]
    assert out["results"][0]["bundles"] == []
    assert out["results"][0]["requests"] == 1


def test_unsupported_scheme_script_is_skipped(ctx: ModuleContext) -> None:
    """data:/blob: srcs are never fetched; the skip is audited."""
    out, http = _run(
        ctx,
        pages={
            PAGE: (200, '<html><script src="data:text/javascript,x"></script></html>')
        },
    )

    assert http.gets == [PAGE]
    assert out["results"][0]["bundles"] == []
    assert "deepdiver.bundle_unsupported" in _audit_actions(ctx)


def test_max_bundles_limit_is_respected(ctx: ModuleContext) -> None:
    """A script-heavy page cannot turn the passive audit into a crawl: the
    first `max_bundles` in-scope srcs are taken, the rest are bounded."""
    pages: dict[str, tuple[int, str]] = {
        PAGE: (
            200,
            "<html><head>"
            + "".join(f'<script src="/s/{i}.js"></script>' for i in range(10))
            + "</head></html>",
        )
    }
    for i in range(10):
        pages[f"{BASE}/s/{i}.js"] = (200, f"var a{i}=1;")

    out, http = _run(ctx, pages=pages, max_bundles=3)

    res = out["results"][0]
    assert [b["url"] for b in res["bundles"]] == [f"{BASE}/s/{i}.js" for i in range(3)]
    assert http.gets == [PAGE] + [f"{BASE}/s/{i}.js" for i in range(3)]
    assert res["requests"] == 4
    assert "deepdiver.bundle_limit" in _audit_actions(ctx)


# ------------------------------------------------------------- guardrails


def test_dry_run_never_fetches(ctx: ModuleContext) -> None:
    """dry_run reports intent only -- not a single request goes out."""
    ctx.dry_run = True
    out, http = _run(ctx, pages={PAGE: (200, HTML_WITH_BUNDLE)})

    assert http.gets == []
    res = out["results"][0]
    assert res["dry_run"] is True
    assert res["requests"] == 0
    assert "deepdiver.dry_run" in _audit_actions(ctx)
    assert ctx.evidence.findings_for(PAGE) == []


def test_out_of_scope_target_is_skipped(ctx: ModuleContext) -> None:
    """The hard scope gate runs before any request."""
    out, http = _run(
        ctx,
        pages={},
        targets=["http://out-of-scope.test/", PAGE],
    )

    assert http.gets == [PAGE]  # only the in-scope page was fetched
    assert [r["target"] for r in out["results"]] == [PAGE]
    assert "target.skipped" in _audit_actions(ctx)


def test_html_fetch_failure_is_recorded_not_raised(ctx: ModuleContext) -> None:
    """A dead page is a recorded error, not a crashed run."""
    out, http = _run(ctx, pages={}, raise_on={PAGE})

    res = out["results"][0]
    assert http.gets == [PAGE]
    assert res["requests"] == 0
    assert "get exploded" in res["error"]
    assert "deepdiver.probe_failed" in _audit_actions(ctx)


def test_html_unreachable_is_recorded_not_raised(ctx: ModuleContext) -> None:
    """status 0 (connection refused) is the provider's failure shape."""
    out, _ = _run(ctx, pages={})

    res = out["results"][0]
    assert res["requests"] == 0
    assert res["error"] == "connection refused"
    assert "deepdiver.probe_failed" in _audit_actions(ctx)


def test_bundle_fetch_failure_records_error_and_continues(ctx: ModuleContext) -> None:
    """One unreachable bundle does not kill the mapping: the page is
    recorded, the failure is audited, and the rest still resolve."""
    other = f"{BASE}/s/other.js"
    html = (
        "<html><head>"
        '<script src="/static/bundle.js?version=20221107"></script>'
        '<script src="/s/other.js"></script>'
        "</head></html>"
    )
    out, http = _run(
        ctx,
        pages={PAGE: (200, html), other: (200, "var o=1;")},
        raise_on={BUNDLE_URL},
    )

    res = out["results"][0]
    assert [b["url"] for b in res["bundles"]] == [other]
    assert res["bundle_errors"] == [
        {"url": BUNDLE_URL, "error": "get exploded: " + BUNDLE_URL}
    ]
    assert res["requests"] == 2  # page + the bundle that succeeded
    assert "deepdiver.bundle_fetch_failed" in _audit_actions(ctx)


# ------------------------------------------------------------- shape/config


def test_result_shape_is_json_serializable(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, BUNDLE_BODY)},
    )
    blob = json.dumps(out, sort_keys=True, default=str)
    assert json.loads(blob)["module"] == "deepdiver"


def test_timeout_defaults_to_config(ctx: ModuleContext) -> None:
    """Without an explicit timeout the config field drives the request."""
    assert GuardrailConfig().deepdiver_timeout_sec == 30

    ctx.config = GuardrailConfig(deepdiver_timeout_sec=7)
    plugin = DeepdiverPlugin(http=FakeHttp(pages={PAGE: (200, "<html></html>")}))
    assert plugin.timeout_sec == 30  # resolved per-run, not at construction
    plugin.run([PAGE], ctx)
    assert plugin.timeout_sec == 7

    explicit = DeepdiverPlugin(timeout_sec=9, http=FakeHttp())
    ctx2 = ModuleContext(
        scope=ctx.scope,
        evidence=EvidenceStore(Path(ctx.evidence.path).parent / "t2.db"),
        config=GuardrailConfig(deepdiver_timeout_sec=7),
    )
    explicit.run([PAGE], ctx2)
    assert explicit.timeout_sec == 9  # explicit wins over config
