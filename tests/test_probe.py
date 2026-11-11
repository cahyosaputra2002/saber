"""Probe plugin tests — fully hermetic via a stub HttpProvider.

No request ever leaves the process: every HTTP response is injected and the
stub records the URLs it was handed — including that probe sends exactly ONE
request per target, never more.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.http import HttpResponse
from saber.core.plugin import ModuleContext
from saber.core.scope import Scope, ScopeGate
from saber.plugins.probe import ProbePlugin, _cookie_summary


# ---------- fakes ----------


def stub_resolver(host: str) -> list[str]:
    """Hermetic resolver: every *.wing.com name 'exists', nothing else."""
    if host == "wing.com" or host.endswith(".wing.com"):
        return ["203.0.113.7"]
    return []


class FakeHttp:
    """Deterministic stand-in for RealHttp."""

    def __init__(self, pages: dict[str, HttpResponse] | None = None) -> None:
        self.pages = dict(pages or {})
        self.calls: list[dict] = []

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.calls.append({"url": url, "timeout": timeout})
        if url in self.pages:
            return self.pages[url]
        return HttpResponse(status=0, url=url, body="", error="connection refused")


class RaisingHttp(FakeHttp):
    """Any GET is a bug — used to prove dry_run sends nothing."""

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        raise AssertionError(f"unexpected http.get({url})")


def ok_page(
    url: str, status: int = 200, headers: dict[str, str] | None = None
) -> HttpResponse:
    return HttpResponse(
        status=status, url=url, body="<html></html>", headers=headers or {}
    )


def make_ctx(
    tmp_path,
    allow: list[str],
    dry: bool = False,
    config: GuardrailConfig | None = None,
    gate_resolver=stub_resolver,
) -> ModuleContext:
    store = EvidenceStore(tmp_path / "t.db")
    gate = ScopeGate(Scope(allow=list(allow)), resolver=gate_resolver)
    return ModuleContext(
        scope=gate, evidence=store, config=config or GuardrailConfig(), dry_run=dry
    )


def run(plugin: ProbePlugin, ctx: ModuleContext, targets: list[str]) -> dict:
    return plugin.run(targets, ctx)


def audit_actions(ctx: ModuleContext) -> list[str]:
    return [
        a
        for (a,) in ctx.evidence._conn.execute(  # noqa: SLF001
            "SELECT action FROM audit_log"
        ).fetchall()
    ]


# ---------- dry run ----------


def test_dry_run_sends_nothing(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = run(ProbePlugin(http=RaisingHttp()), ctx, ["www.wing.com"])
    res = out["results"][0]
    assert res["status"] == "dry-run"
    assert res["url"] == "https://www.wing.com/"
    assert res["dry_run"] is True
    assert "probe.dry_run" in audit_actions(ctx)


def test_dry_run_skips_out_of_scope(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = run(ProbePlugin(http=RaisingHttp()), ctx, ["evil.com"])
    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


# ---------- budget: one request per target ----------


def test_exactly_one_request_per_target(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page("https://www.wing.com/"),
            "https://api.wing.com/": ok_page("https://api.wing.com/"),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(
        ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com", "api.wing.com"]
    )
    assert [c["url"] for c in http.calls] == [
        "https://www.wing.com/",
        "https://api.wing.com/",
    ]
    assert len(out["results"]) == 2
    assert "probe.request" in audit_actions(ctx)


def test_url_target_probes_that_path(tmp_path) -> None:
    """A target given as a full https URL is probed AT that path, not at
    the host root: the canary GET that decides whether an internal RPC
    endpoint (/$rpc/..., /v1/...) exposes anything lives at a specific
    path. Bare hosts keep the host-root contract. Still exactly one GET
    per target either way."""
    url = "https://api.wing.com/$rpc/wing.internal.v1/Svc/Get"
    http = FakeHttp(
        {
            url: HttpResponse(
                status=404, url=url, body='{"error": {"code": 404}}', headers={}
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, [url])

    assert [c["url"] for c in http.calls] == [url]
    assert out["results"][0]["url"] == url
    assert out["results"][0]["status"] == 404
    assert ctx.evidence.findings_for(url)
    # A bare-host run against the same host still probes the root.
    http2 = FakeHttp({"https://api.wing.com/": ok_page("https://api.wing.com/")})
    ctx2 = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http2, delay_sec=0), ctx2, ["api.wing.com"])
    assert [c["url"] for c in http2.calls] == ["https://api.wing.com/"]


def test_non_https_scheme_target_skipped(tmp_path) -> None:
    """Probe speaks https only: an explicit non-https URL target is
    skipped with an audit row, never fetched. ftp/file/http schemes must
    not turn the one-GET-module into an arbitrary-scheme fetcher."""
    http = RaisingHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(
        ProbePlugin(http=http, delay_sec=0),
        ctx,
        ["ftp://wing.com/x", "http://api.wing.com/"],
    )

    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


def test_http_error_status_is_alive_not_down(tmp_path) -> None:
    """RealHttp sets error="HTTP 404" on HTTPError, but a server answering
    404/503 is alive — only a transport failure (status 0) counts as down."""
    http = FakeHttp(
        {
            "https://www.wing.com/": HttpResponse(
                status=404,
                url="https://www.wing.com/",
                body="not found",
                headers={"server": "ESF"},
                error="HTTP 404",
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    res = out["results"][0]
    assert res["status"] == 404
    assert res["down"] is False
    assert res["server"] == "ESF"
    assert len(ctx.evidence.findings_for("www.wing.com")) == 1


def test_down_host_records_down_finding(tmp_path) -> None:
    """A down host still gets an evidence row. Without it the store cannot
    tell "tested, transport failed" from "never touched" — a 240-host DNS
    wave showed the gap when 15 down hosts (mail/DNS infra, blogger hosts)
    left no trace, making them look unprobed and re-runs waste budget."""
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=FakeHttp(), delay_sec=0), ctx, ["down.wing.com"])
    res = out["results"][0]
    assert res["down"] is True
    assert res["status"] == 0
    assert "probe.down" in audit_actions(ctx)
    finds = ctx.evidence.findings_for("down.wing.com")
    assert len(finds) == 1
    ev = finds[0]["evidence"]
    assert ev["verdict"] == "down"
    assert ev["error"]
    assert ev["requests_sent"] == 0


# ---------- evidence ----------


def test_status_server_and_tech_recorded(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://www.wing.com/",
                headers={"server": "gws", "x-guploader": "gcs"},
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    res = out["results"][0]
    assert res["status"] == 200
    assert res["server"] == "gws"
    assert "google-web-server" in res["tech"]
    assert "google-cloud-storage" in res["tech"]

    findings = ctx.evidence.findings_for("www.wing.com")
    assert len(findings) == 1
    assert findings[0]["severity"] == "info"
    assert findings[0]["evidence"]["requests_sent"] == 1


def test_error_body_excerpt_recorded(tmp_path) -> None:
    """An error body is the service's fingerprint: a Google clients6 API
    root answers 404 with a distinctive JSON error, an HTML frontend with
    a branded page — the difference tells the next move (endpoint hunt vs
    app surface). Recording it costs nothing extra: probe already has the
    body in hand from its single GET."""
    http = FakeHttp(
        {
            "https://api.wing.com/": HttpResponse(
                status=404,
                url="https://api.wing.com/",
                body='{"error": {"code": 404, "message": "Not Found"}}',
                headers={"server": "ESF"},
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["api.wing.com"])

    ev = ctx.evidence.findings_for("api.wing.com")[0]["evidence"]
    assert ev["body_excerpt"].startswith('{"error": {"code": 404')


def test_error_body_excerpt_capped_and_collapsed(tmp_path) -> None:
    """The excerpt is a fingerprint, not a copy: long error bodies are
    capped at a fixed budget and runs of whitespace collapse so a pretty
    HTML error page spends its budget on content, not indentation."""
    long_body = "<html>\n  <body>\n    " + "x" * 2000 + "\n  </body>\n</html>"
    http = FakeHttp(
        {
            "https://api.wing.com/": HttpResponse(
                status=503,
                url="https://api.wing.com/",
                body=long_body,
                headers={},
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["api.wing.com"])

    ev = ctx.evidence.findings_for("api.wing.com")[0]["evidence"]
    excerpt = ev["body_excerpt"]
    assert len(excerpt) <= 400
    assert "\n" not in excerpt
    assert excerpt.startswith("<html> <body>")


def test_success_body_never_recorded(tmp_path) -> None:
    """A 2xx body is page content — webexplore's domain, not probe's.
    Recording homepage excerpts would bloat the evidence store with data
    the probe module was never meant to keep."""
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://www.wing.com/",
                headers={"server": "gws"},
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])

    ev = ctx.evidence.findings_for("www.wing.com")[0]["evidence"]
    assert ev["body_excerpt"] is None


def test_content_type_and_cors_headers_recorded(tmp_path) -> None:
    """Two headers decide the story on an unknown API host: the served
    Content-Type (application/json+protobuf means a live RPC surface,
    text/html a generic error page) and the CORS block (a reflected
    Access-Control-Allow-Origin with credentials is a cross-origin read
    misconfiguration class). Probe already received both in its single
    GET — record them instead of discarding."""
    http = FakeHttp(
        {
            "https://api.wing.com/": HttpResponse(
                status=404,
                url="https://api.wing.com/",
                body='{"error": {"code": 404}}',
                headers={
                    "server": "ESF",
                    "Content-Type": "application/json+protobuf; charset=utf-8",
                    "Access-Control-Allow-Origin": "https://app.wing.com",
                    "Access-Control-Allow-Credentials": "true",
                    "Access-Control-Allow-Methods": "POST, OPTIONS",
                    "Access-Control-Expose-Headers": "grpc-status",
                },
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["api.wing.com"])

    ev = ctx.evidence.findings_for("api.wing.com")[0]["evidence"]
    assert ev["content_type"] == "application/json+protobuf; charset=utf-8"
    cors = ev["cors"]
    assert cors["access-control-allow-origin"] == "https://app.wing.com"
    assert cors["access-control-allow-credentials"] == "true"
    assert cors["access-control-allow-methods"] == "POST, OPTIONS"
    assert cors["access-control-expose-headers"] == "grpc-status"
    # Header lookup is case-insensitive: providers do not normalize case.
    assert out["results"][0]["content_type"].startswith("application/json+protobuf")


def test_cors_absent_when_not_served(tmp_path) -> None:
    """A host that sets no CORS headers records an empty block — the
    evidence must distinguish 'no CORS policy' from 'never tested'."""
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://www.wing.com/", headers={"server": "gws"}
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])

    ev = ctx.evidence.findings_for("www.wing.com")[0]["evidence"]
    assert ev["cors"] == {}
    assert ev["content_type"] is None


def test_redirect_destination_recorded(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page("https://www.wing.com/login?next=/"),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    res = out["results"][0]
    assert res["redirected"] is True
    assert res["final_url"] == "https://www.wing.com/login?next=/"


def test_no_redirect_when_url_unchanged(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page("https://www.wing.com/"),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["redirected"] is False


def test_cookie_values_never_recorded(tmp_path) -> None:
    """Set-Cookie values are session material. Only NAME + flags may enter
    the evidence store — the value must not appear anywhere in it."""
    secret = "SUPERSECRETSIDVALUE123"
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://www.wing.com/",
                headers={"set-cookie": f"SID={secret}; Secure; HttpOnly; SameSite=Lax"},
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])

    finding = ctx.evidence.findings_for("www.wing.com")[0]
    assert secret not in json.dumps(finding)
    cookie = finding["evidence"]["cookies"][0]
    assert cookie["name"] == "SID"
    assert cookie["secure"] is True
    assert cookie["httponly"] is True
    assert cookie["samesite"] == "lax"
    assert res_cookie_summary_flags() == {
        "name": "SID",
        "secure": True,
        "httponly": True,
        "samesite": "lax",
    }


def res_cookie_summary_flags() -> dict:
    """Unit check helper exposed separately for the flags-only contract."""
    return _cookie_summary("SID=abc; Secure; HttpOnly; SameSite=Lax")


def test_cookie_without_flags_still_named(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://www.wing.com/", headers={"set-cookie": "prefs=dark"}
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    cookies = ctx.evidence.findings_for("www.wing.com")[0]["evidence"]["cookies"]
    assert cookies == [
        {"name": "prefs", "secure": False, "httponly": False, "samesite": "unset"}
    ]


def test_security_headers_presence_map(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://www.wing.com/",
                headers={
                    "strict-transport-security": "max-age=31536000",
                    "x-frame-options": "SAMEORIGIN",
                },
            ),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    sec = out["results"][0]["security_headers"]
    assert sec["strict-transport-security"] is True
    assert sec["x-frame-options"] is True
    assert sec["content-security-policy"] is False
    assert sec["x-content-type-options"] is False


# ---------- rate limiting ----------


def test_delay_between_hosts_from_config(tmp_path, monkeypatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("saber.plugins.probe.time.sleep", sleeps.append)
    pages = {
        "https://www.wing.com/": ok_page("https://www.wing.com/"),
        "https://api.wing.com/": ok_page("https://api.wing.com/"),
    }
    cfg = replace(GuardrailConfig(), probe_delay_sec=0.375)
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    run(ProbePlugin(http=FakeHttp(pages)), ctx, ["www.wing.com", "api.wing.com"])
    # one sleep BETWEEN two hosts — nothing before the first request
    assert sleeps == [0.375]


def test_explicit_delay_wins_over_config(tmp_path, monkeypatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("saber.plugins.probe.time.sleep", sleeps.append)
    pages = {
        "https://www.wing.com/": ok_page("https://www.wing.com/"),
        "https://api.wing.com/": ok_page("https://api.wing.com/"),
    }
    cfg = replace(GuardrailConfig(), probe_delay_sec=0.375)
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    run(
        ProbePlugin(http=FakeHttp(pages), delay_sec=0.9),
        ctx,
        ["www.wing.com", "api.wing.com"],
    )
    assert sleeps == [0.9]


def test_timeout_read_from_config(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page("https://www.wing.com/"),
        }
    )
    cfg = replace(GuardrailConfig(), probe_timeout_sec=7)
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert http.calls[0]["timeout"] == 7


def test_yaml_keys_documented_in_example_map(tmp_path) -> None:
    """saber.yaml.example documents modules.probe.probe_*; load_config must
    accept the prefixed form as well as the bare one (bare wins when both).

    Regression guard: the ctlogs/probe mappings were once parsed but never
    passed to the constructor — config was silently ignored.
    """
    from saber.core.config import load_config

    prefixed = tmp_path / "prefixed.yaml"
    prefixed.write_text(
        "modules:\n  probe:\n    probe_timeout_sec: 9\n    probe_delay_sec: 1.5\n",
        encoding="utf-8",
    )
    cfg = load_config(prefixed)
    assert cfg.probe_timeout_sec == 9
    assert cfg.probe_delay_sec == 1.5

    bare = tmp_path / "bare.yaml"
    bare.write_text(
        "modules:\n  probe:\n    timeout_sec: 4\n    delay_sec: 0.5\n",
        encoding="utf-8",
    )
    cfg = load_config(bare)
    assert cfg.probe_timeout_sec == 4
    assert cfg.probe_delay_sec == 0.5

    both = tmp_path / "both.yaml"
    both.write_text(
        "modules:\n  probe:\n    timeout_sec: 3\n    probe_timeout_sec: 9\n",
        encoding="utf-8",
    )
    assert load_config(both).probe_timeout_sec == 3


# ---------- verdict classifier ----------


def test_classify_verdict_unit() -> None:
    """Pure-function checks for rules the integration tests don't reach."""
    from saber.plugins.probe import classify_verdict as cv

    cases = [
        (("t.x", 0, "", False, True), ("down", "")),
        (("t.x", 302, "https://t.x/uberproxy/t.x/"), ("auth_wall", "uberproxy")),
        (
            ("t.x", 200, "https://accounts.google.com/servicelogin"),
            ("auth_wall", "accounts"),
        ),
        (("t.x", 401, "https://t.x/"), ("auth_required", "")),
        (("t.x", 404, "https://t.x/"), ("not_found", "")),
        (("t.x", 500, "https://t.x/"), ("error", "")),
        (("t.x", 302, "https://other.example/x"), ("redirect_external", "")),
        (("t.x", 200, "https://t.x/a"), ("live_app", "")),
    ]
    for args, want in cases:
        assert cv(*args) == want, args


def test_verdict_auth_wall_corp(tmp_path) -> None:
    """The corp SSO wall: redirect followed, login.corp.google.com in the
    final URL — status after follow is a plain 200, so the URL signature
    must outrank status."""
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://login.corp.google.com/?continue=https://www.wing.com/"
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    res = out["results"][0]
    assert res["verdict"] == "auth_wall"
    assert res["auth_kind"] == "corp"


def test_verdict_auth_wall_uberproxy(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://www.wing.com/uberproxy/www.wing.com/"
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["verdict"] == "auth_wall"
    assert out["results"][0]["auth_kind"] == "uberproxy"


def test_verdict_auth_wall_accounts(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://accounts.google.com/v3/signin/identifier?continue=x"
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["verdict"] == "auth_wall"
    assert out["results"][0]["auth_kind"] == "accounts"


def test_verdict_auth_required_401_403(tmp_path) -> None:
    for status in (401, 403):
        http = FakeHttp(
            {"https://www.wing.com/": ok_page("https://www.wing.com/", status=status)}
        )
        ctx = make_ctx(tmp_path, ["*.wing.com"])
        out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
        assert out["results"][0]["verdict"] == "auth_required", status


def test_verdict_not_found_404(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": HttpResponse(
                status=404, url="https://www.wing.com/", body="", headers={}
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["verdict"] == "not_found"


def test_verdict_error_5xx(tmp_path) -> None:
    http = FakeHttp(
        {"https://www.wing.com/": ok_page("https://www.wing.com/", status=503)}
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["verdict"] == "error"


def test_verdict_redirect_external(tmp_path) -> None:
    http = FakeHttp({"https://www.wing.com/": ok_page("https://example.com/blog")})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["verdict"] == "redirect_external"


def test_verdict_redirect_internal(tmp_path) -> None:
    http = FakeHttp(
        {"https://www.wing.com/": ok_page("https://www.wing.com/login?next=/")}
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["verdict"] == "redirect_internal"


def test_verdict_live_app(tmp_path) -> None:
    http = FakeHttp({"https://www.wing.com/": ok_page("https://www.wing.com/")})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    assert out["results"][0]["verdict"] == "live_app"


def test_verdict_down(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(ProbePlugin(http=FakeHttp(), delay_sec=0), ctx, ["down.wing.com"])
    assert out["results"][0]["verdict"] == "down"


def test_verdict_recorded_in_evidence(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": ok_page(
                "https://login.corp.google.com/?continue=https://www.wing.com/"
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run(ProbePlugin(http=http, delay_sec=0), ctx, ["www.wing.com"])
    ev = ctx.evidence.findings_for("www.wing.com")[0]["evidence"]
    assert ev["verdict"] == "auth_wall"
    assert ev["auth_kind"] == "corp"
