"""Burp plugin tests — hermetic: no request ever leaves the process.

A fake HttpProvider answers REST calls with canned JSON (and blows up if the
plugin reaches for Burp when it should not), so launch, polling, issue
collection, scope handling, and evidence recording are asserted deterministically.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import DEFAULT_TIMEOUT, HttpResponse
from saber.plugins.burp import BurpPlugin

API = "http://127.0.0.1:1337"
KEY = "test-secret-key"

HEALTH = ("GET", "/v0.1/health")
LAUNCH = ("POST", "/v0.1/scan")
LAUNCH_V2 = ("POST", "/v2/scans")
STATUS = ("GET", "/v0.1/scan/abc")
ISSUES = ("GET", "/v0.1/scan/abc/issues")

# One real vuln plus one info banner, in both the v0.1 and v2 issue shapes.
ISSUE_LIST = [
    {"issue_name": "SQL injection", "issue_detail": "Union-based SQLi in /search.",
     "severity": "high", "confidence": "certain", "url": "http://in-scope.test",
     "path": "/search", "issue_type": "server_side_injection",
     "remediation": "Use parameterized queries."},
    {"name": "Information disclosure", "detail": "Version banner exposed.",
     "severity": "information", "confidence": "firm",
     "url": "http://in-scope.test", "path": "/", "label": "info_banner",
     "remediation": "Suppress the banner."},
]


def no_sleep(_seconds: float) -> None:
    """Injected sleeper: a poll cycle must never really wait in a test."""


def resp(status: int, payload: Any) -> HttpResponse:
    return HttpResponse(status, "", json.dumps(payload))


def health() -> HttpResponse:
    return resp(200, {"status": "ok"})


def seq(*responses: HttpResponse) -> Any:
    """Stateful route: answers each call with the next canned response."""
    it = iter(responses)

    def _next() -> HttpResponse:
        return next(it)

    return _next


def succeeded() -> HttpResponse:
    return resp(200, {"scan_status": "succeeded"})


class FakeHttp:
    """Routes on (METHOD, path). A route is an HttpResponse, the string
    'raise' (fail the test — proves the plugin stayed away), or a callable
    returning HttpResponse for stateful poll sequences."""

    def __init__(self, routes: dict | None = None, strict: bool = True):
        self.routes = dict(routes or {})
        self.calls: list[dict[str, Any]] = []
        self.strict = strict

    def _call(self, method: str, url: str, body: Any, headers: Any) -> HttpResponse:
        self.calls.append({"method": method, "url": url, "body": body,
                           "headers": dict(headers or {})})
        path = urlsplit(url).path
        route = self.routes.get((method, path))
        if route is None:
            if self.strict:
                raise AssertionError(f"unexpected {method} {url}")
            return HttpResponse(status=404, url=url, body="", error="HTTP 404")
        if route == "raise":
            raise AssertionError(f"unexpected {method} {url}")
        return route() if callable(route) else route

    def get(self, url: str, headers: Any = None,
            timeout: float = DEFAULT_TIMEOUT) -> HttpResponse:
        return self._call("GET", url, None, headers)

    def post(self, url: str, body: Any = None, headers: Any = None,
             timeout: float = DEFAULT_TIMEOUT) -> HttpResponse:
        return self._call("POST", url, body, headers)

    def posts(self, path: str) -> list[dict[str, Any]]:
        return [c for c in self.calls
                if c["method"] == "POST" and urlsplit(c["url"]).path == path]


def full_http(issues: Any = ISSUE_LIST, status: HttpResponse | None = None,
              strict: bool = True) -> FakeHttp:
    """Every endpoint a successful v0.1 scan touches, pre-routed."""
    return FakeHttp({
        HEALTH: health(),
        LAUNCH: resp(201, {"id": "abc"}),
        STATUS: status if status is not None else succeeded(),
        ISSUES: resp(200, issues),
    }, strict=strict)


def make_plugin(**kw: Any) -> BurpPlugin:
    params: dict[str, Any] = {"http": full_http(),
                              "scheme_probe": lambda host, ips: "https",
                              "sleeper": no_sleep}
    params.update(kw)
    return BurpPlugin(**params)


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def audit_details(ctx: ModuleContext, action: str) -> list[Any]:
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action = ?", (action,)).fetchall()
    return [json.loads(r[0]) for r in rows]


# ---------------------------------------------------------------- dry run

def test_burp_dry_run_sends_nothing_to_burp(ctx: ModuleContext) -> None:
    """dry_run records intent only — not even a health check."""
    http = FakeHttp({}, strict=True)  # any call fails the test
    plugin = BurpPlugin(http=http, scheme_probe=lambda host, ips: "https")
    ctx.dry_run = True

    out = plugin.run(["https://in-scope.test"], ctx)

    assert http.calls == []
    assert out["results"] == [
        {"target": "https://in-scope.test", "findings": [], "dry_run": True}]
    assert "burp.dry_run" in audit_actions(ctx)
    assert audit_details(ctx, "burp.dry_run")[0]["would_scan"] == \
        "https://in-scope.test"


# ------------------------------------------------------------- daemon down

def test_burp_unreachable_fails_fast(ctx: ModuleContext) -> None:
    http = FakeHttp({HEALTH: HttpResponse(0, f"{API}/v0.1/health", "",
                                          error="connection refused")})
    plugin = BurpPlugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    assert out["results"] == []
    assert "unreachable" in out["error"]
    assert "daemon.unreachable" in audit_actions(ctx)


def test_burp_health_401_means_key_rejected(ctx: ModuleContext) -> None:
    http = FakeHttp({HEALTH: HttpResponse(401, f"{API}/v0.1/health",
                                          '{"error": "invalid key"}',
                                          error="HTTP 401")})
    plugin = BurpPlugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    assert out["error"] == "burp API rejected the key"
    assert "daemon.unauthorized" in audit_actions(ctx)


# ------------------------------------------------------------------ scope

def test_burp_skips_out_of_scope_target(ctx: ModuleContext) -> None:
    http = FakeHttp({HEALTH: health()}, strict=True)  # a scan would fail loudly
    plugin = BurpPlugin(http=http)

    out = plugin.run(["evil.test"], ctx)  # not in the allow list

    assert out["results"] == []
    assert [c["url"] for c in http.calls] == [f"{API}/v0.1/health"]
    assert "target.skipped" in audit_actions(ctx)


# ------------------------------------------------------------- v0.1 happy

def test_burp_v01_scan_polls_and_records_findings(ctx: ModuleContext) -> None:
    http = full_http(status=seq(resp(200, {"scan_status": "running"}),
                                resp(200, {"scan_status": "succeeded"})))
    plugin = make_plugin(http=http)

    out = plugin.run(["in-scope.test"], ctx)

    res = out["results"][0]
    assert res["scan_id"] == "abc"
    assert res["status"] == "succeeded"
    # polling ran twice (running -> succeeded) and slept between cycles
    status_calls = [c for c in http.calls if c["method"] == "GET"
                    and c["url"].endswith("/v0.1/scan/abc")
                    and not c["url"].endswith("/issues")]
    assert len(status_calls) == 2
    # launched against the probed https URL
    assert http.posts("/v0.1/scan")[0]["body"] == {"urls": ["https://in-scope.test"]}
    assert "burp.scan.start" in audit_actions(ctx)
    assert "burp.done" in audit_actions(ctx)


def test_burp_normalizes_severity_and_records_evidence(ctx: ModuleContext) -> None:
    plugin = make_plugin()

    out = plugin.run(["in-scope.test"], ctx)

    assert [f["severity"] for f in out["results"][0]["findings"]] == ["high", "info"]
    rows = ctx.evidence.findings_for("in-scope.test")
    assert [r["severity"] for r in rows] == ["high", "info"]
    assert [r["module"] for r in rows] == ["burp", "burp"]
    titles = [r["title"] for r in rows]
    assert "SQL injection: http://in-scope.test/search" in titles


def test_burp_polls_at_most_once_per_cycle(ctx: ModuleContext) -> None:
    http = full_http(status=seq(resp(200, {"scan_status": "running"}),
                                resp(200, {"scan_status": "running"}),
                                resp(200, {"scan_status": "succeeded"})))
    plugin = make_plugin(http=http)

    plugin.run(["in-scope.test"], ctx)

    assert audit_actions(ctx).count("burp.scan.poll") == 3


# --------------------------------------------------------------- v2 path

def test_burp_falls_back_to_v2_when_v01_is_gone(ctx: ModuleContext) -> None:
    http = FakeHttp({
        HEALTH: health(),
        LAUNCH: HttpResponse(404, f"{API}/v0.1/scan", "", error="HTTP 404"),
        LAUNCH_V2: resp(201, {"scan_id": "xyz"}),
        ("GET", "/v2/scans/xyz"): seq(resp(200, {"status": "running"}),
                                      resp(200, {"status": "succeeded"})),
        ("GET", "/v2/scans/xyz/issues"): resp(200, {"issues": ISSUE_LIST}),
    })
    plugin = make_plugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    res = out["results"][0]
    assert res["scan_id"] == "xyz"
    assert len(res["findings"]) == 2
    body = http.posts("/v2/scans")[0]["body"]
    assert body["scope"] == {"urls": ["https://in-scope.test"]}
    assert "scan_configuration" in body
    # v0.1 was tried first, then abandoned
    assert len(http.posts("/v0.1/scan")) == 1
    assert len(http.posts("/v2/scans")) == 1


# --------------------------------------------------------------- timeout

def test_burp_scan_timeout_yields_partial_results(ctx: ModuleContext) -> None:
    """A scan that never finishes stops at scan_timeout_sec with whatever
    Burp found so far, instead of blocking the run."""
    http = full_http(status=resp(200, {"scan_status": "running"}))
    plugin = make_plugin(http=http, scan_timeout_sec=0)

    out = plugin.run(["in-scope.test"], ctx)

    res = out["results"][0]
    assert res["partial"] is True
    assert "burp.scan.timeout" in audit_actions(ctx)
    assert len(res["findings"]) == 2  # issues collected despite the timeout


# --------------------------------------------------------------- payload

def test_burp_truncates_long_issue_text(ctx: ModuleContext) -> None:
    issues = [{"issue_name": "X", "issue_detail": "A" * 5000,
               "remediation": "B" * 5000, "severity": "high",
               "url": "http://in-scope.test", "path": "/p"}]
    plugin = make_plugin(http=full_http(issues=issues))

    plugin.run(["in-scope.test"], ctx)

    ev = ctx.evidence.findings_for("in-scope.test")[0]["evidence"]
    assert len(ev["detail"]) == 500
    assert len(ev["remediation"]) == 500


# ---------------------------------------------------------------- errors

def test_burp_launch_error_is_handled(ctx: ModuleContext) -> None:
    http = FakeHttp({
        HEALTH: health(),
        LAUNCH: HttpResponse(0, f"{API}/v0.1/scan", "", error="connection reset"),
    })
    plugin = make_plugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    assert "launch failed" in out["results"][0]["error"]
    assert out["results"][0]["findings"] == []
    assert "burp.scan.error" in audit_actions(ctx)


def test_burp_status_error_is_handled(ctx: ModuleContext) -> None:
    http = full_http(status=HttpResponse(500, f"{API}/v0.1/scan/abc", "",
                                         error="HTTP 500"))
    plugin = make_plugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    assert "status request failed" in out["results"][0]["error"]
    assert out["results"][0]["findings"] == []
    assert "burp.scan.error" in audit_actions(ctx)


def test_burp_missing_scan_id_is_handled(ctx: ModuleContext) -> None:
    http = FakeHttp({HEALTH: health(), LAUNCH: resp(201, {"oops": True})})
    plugin = make_plugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    assert "no scan id" in out["results"][0]["error"]
    assert out["results"][0]["findings"] == []


# --------------------------------------------------------------- api key

def test_burp_api_key_from_env_is_sent_as_bearer(ctx: ModuleContext,
                                                 monkeypatch) -> None:
    monkeypatch.setenv("SABER_BURP_API_KEY", KEY)
    http = full_http()
    plugin = make_plugin(http=http)

    plugin.run(["https://in-scope.test"], ctx)

    assert all(c["headers"]["Authorization"] == f"Bearer {KEY}" for c in http.calls)
    assert all(c["headers"]["Accept"] == "application/json" for c in http.calls)
    assert "apikey.present" in audit_actions(ctx)
    # the key value itself must never reach the audit log
    rows = ctx.evidence._conn.execute("SELECT detail FROM audit_log").fetchall()
    assert not any(KEY in r[0] for r in rows)


def test_burp_missing_api_key_audited_and_omitted(ctx: ModuleContext,
                                                  monkeypatch) -> None:
    monkeypatch.delenv("SABER_BURP_API_KEY", raising=False)
    http = full_http()
    plugin = make_plugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    assert out["results"][0]["scan_id"] == "abc"  # ran without a key
    assert "apikey.missing" in audit_actions(ctx)
    assert audit_details(ctx, "apikey.missing")[0]["env_var"] == "SABER_BURP_API_KEY"
    assert all("Authorization" not in c["headers"] for c in http.calls)


# --------------------------------------------------------------- scheme

def test_burp_probes_scheme_for_bare_host(ctx: ModuleContext) -> None:
    http = full_http()
    plugin = make_plugin(http=http, scheme_probe=lambda host, ips: "http")

    plugin.run(["in-scope.test"], ctx)

    assert http.posts("/v0.1/scan")[0]["body"] == {"urls": ["http://in-scope.test"]}
    assert "scheme.probe" in audit_actions(ctx)


def test_burp_keeps_operator_supplied_scheme(ctx: ModuleContext) -> None:
    """An explicit scheme is never re-probed."""
    http = FakeHttp({}, strict=True)
    plugin = BurpPlugin(http=http, sleeper=no_sleep)
    ctx.dry_run = True

    plugin.run(["http://in-scope.test"], ctx)

    assert audit_details(ctx, "burp.dry_run")[0]["would_scan"] == "http://in-scope.test"


# --------------------------------------------------------------- config

def test_burp_reads_config_when_args_are_default(ctx: ModuleContext) -> None:
    ctx.config = GuardrailConfig(burp_api_url="http://9.9.9.9:1337",
                                 burp_timeout_sec=5,
                                 burp_scan_timeout_sec=10)
    http = FakeHttp({
        ("GET", "/v0.1/health"): health(),
        ("POST", "/v0.1/scan"): resp(201, {"id": "abc"}),
        ("GET", "/v0.1/scan/abc"): succeeded(),
        ("GET", "/v0.1/scan/abc/issues"): resp(200, []),
    })
    plugin = make_plugin(http=http)

    out = plugin.run(["https://in-scope.test"], ctx)

    assert http.calls[0]["url"].startswith("http://9.9.9.9:1337")
    assert out["results"][0]["scan_id"] == "abc"


def test_burp_explicit_api_url_wins_over_config(ctx: ModuleContext) -> None:
    ctx.config = GuardrailConfig(burp_api_url="http://9.9.9.9:1337")
    explicit = "http://127.0.0.1:9999"
    http = FakeHttp({}, strict=True)  # dry_run must not touch Burp anyway
    plugin = BurpPlugin(api_url=explicit, http=http, sleeper=no_sleep)
    ctx.dry_run = True  # only intent is recorded; config must not rewrite it

    plugin.run(["https://in-scope.test"], ctx)

    assert audit_details(ctx, "burp.dry_run")[0]["api_url"] == explicit
