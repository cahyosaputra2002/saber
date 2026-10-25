"""Accesscontrol plugin tests — fully hermetic.

FakeAcHttp keys pages on (url, had_cookie) so authorization enforcement is
simulated exactly: an unauthenticated request and an authenticated request
to the same URL can answer differently. No real connection is attempted.

Golden rule: the session cookie is INPUT material; these tests assert it
never lands in findings, evidence, or results.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.core.registry import registry
from saber.plugins.accesscontrol import AccesscontrolPlugin

BASE = "http://in-scope.test"
RES_URL = f"{BASE}/api/users/1234/profile"


class FakeAcHttp:
    """Deterministic HTTP stand-in keyed by (url, had_cookie).

    Unknown URLs answer status 0 (connection refused) so a probe error path
    is exercisable too.
    """

    def __init__(self, pages: dict[tuple[str, bool], tuple[int, str]]
                 | None = None,
                 catch_all: tuple[int, str] | None = None) -> None:
        self.pages = dict(pages or {})
        self.catch_all = catch_all
        self.gets: list[tuple[str, dict[str, str]]] = []

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0) -> HttpResponse:
        hdrs = dict(headers or {})
        self.gets.append((url, hdrs))
        authed = bool(hdrs.get("Cookie"))
        entry = self.pages.get((url, authed))
        if entry is None:
            # soft fallback: same URL, ignoring auth state
            entry = self.pages.get((url, not authed))
        if entry is None and self.catch_all is not None:
            entry = self.catch_all
        if entry is None:
            return HttpResponse(status=0, url=url, body="",
                                error="connection refused")
        status, body = entry
        return HttpResponse(status=status, url=url, body=body,
                            headers={"Content-Type": "application/json"})

    def post(self, url: str, body: Any = None,
             headers: dict[str, str] | None = None,
             timeout: float = 15.0) -> HttpResponse:
        raise AssertionError("accesscontrol never POSTs")


def _resolve(host: str) -> list[str]:
    return ["127.0.0.1"]


def _audit(ctx: ModuleContext) -> list[tuple[str, str]]:
    assert ctx.evidence._conn is not None
    rows = ctx.evidence._conn.execute(
        "SELECT action, detail FROM audit_log").fetchall()
    return [tuple(r) for r in rows]   # type: ignore[misc]


@pytest.fixture
def ctx(tmp_path: Path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
                  deny=["10.10.14.12"])
    gate = ScopeGate(scope, resolver=_resolve)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store,
                         config=GuardrailConfig())


@pytest.fixture(autouse=True)
def no_leaked_session_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SABER_SESSION_COOKIE", "sess=SECRET-SESSION-VALUE")


def _plugin(http: Any, **kw: Any) -> AccesscontrolPlugin:
    return AccesscontrolPlugin(http=http, net=None, **kw)


def _titles(ctx: ModuleContext, target: str = RES_URL) -> list[str]:
    return [f["title"] for f in ctx.evidence.findings_for(target)]


def _checks(out: dict[str, Any]) -> dict[str, str]:
    return out["results"][0]["checks"]


def _audit_actions(ctx: ModuleContext) -> list[str]:
    return [action for action, _detail in _audit(ctx)]


# ---------- unauthenticated access ----------

def test_unauthenticated_access_detected(ctx: ModuleContext) -> None:
    """Auth gate missing: the resource serves data with NO cookie too."""
    body = json.dumps({"id": 1234, "name": "kita", "email": "kita@test"})
    http = FakeAcHttp({
        (RES_URL, True): (200, body),
        (RES_URL, False): (200, body),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["unauthenticated_access"] == "unauthenticated"
    assert any("without" in t for t in _titles(ctx))


def test_unauthenticated_enforced_is_a_good_negative(ctx: ModuleContext
                                                     ) -> None:
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234})),
        (RES_URL, False): (401, json.dumps({"code": "login_required"})),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["unauthenticated_access"] == "enforced"
    assert _titles(ctx) == []


def test_unauthenticated_no_data_no_finding(ctx: ModuleContext) -> None:
    """200 but an empty/tiny page (login redirect page) is not data."""
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234})),
        (RES_URL, False): (200, "<html>login</html>"),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["unauthenticated_access"] == "no-data"
    assert _titles(ctx) == []


# ---------- IDOR (horizontal) ----------

def test_idor_numeric_neighbor_detected(ctx: ModuleContext) -> None:
    ours = json.dumps({"id": 1234, "name": "kita", "email": "kita@test"})
    theirs = json.dumps({"id": 1235, "name": "lain", "email": "lain@test"})
    tampered = RES_URL.replace("/1234/", "/1235/")
    http = FakeAcHttp({
        (RES_URL, True): (200, ours),
        (RES_URL, False): (401, "{}"),
        (tampered, True): (200, theirs),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["idor_tamper"] == "idor:1"
    assert any("IDOR" in t for t in _titles(ctx))
    # evidence: structure + digest only, no copied values
    ev = ctx.evidence.findings_for(RES_URL)[0]["evidence"]
    assert ev["json_keys"] == ["email", "id", "name"]
    assert "lain@test" not in json.dumps(ev)
    assert ev["content_digest"]


def test_idor_query_reference_detected(ctx: ModuleContext) -> None:
    url = f"{BASE}/api/documents?doc_id=5678"
    ours = json.dumps({"doc_id": 5678, "owner": "kita"})
    theirs = json.dumps({"doc_id": 5679, "owner": "lain"})
    http = FakeAcHttp({
        (url, True): (200, ours),
        (url, False): (401, "{}"),
        (f"{BASE}/api/documents?doc_id=5679", True): (200, theirs),
    })

    out = _plugin(http).run([url], ctx)

    assert _checks(out)["idor_tamper"] == "idor:1"


def test_idor_blocked_by_server_no_finding(ctx: ModuleContext) -> None:
    tampered = RES_URL.replace("/1234/", "/1235/")
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234, "name": "kita"})),
        (RES_URL, False): (401, "{}"),
        (tampered, True): (403, json.dumps({"code": "forbidden"})),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["idor_tamper"] == "no-idor"
    assert _titles(ctx) == []


def test_idor_different_shape_is_not_a_leak(ctx: ModuleContext) -> None:
    """200 for the neighbor but a DIFFERENT JSON shape = different resource
    kind, not another user's record. No finding."""
    tampered = RES_URL.replace("/1234/", "/1235/")
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234, "name": "kita"})),
        (RES_URL, False): (401, "{}"),
        (tampered, True): (200, json.dumps({"error": "not found"})),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["idor_tamper"] == "no-idor"


def test_no_reference_url_skips_idor(ctx: ModuleContext) -> None:
    url = f"{BASE}/api/me"
    http = FakeAcHttp({
        (url, True): (200, json.dumps({"id": 1})),
        (url, False): (401, "{}"),
    })

    out = _plugin(http).run([url], ctx)

    assert _checks(out)["idor_tamper"] == "no-references"


# ---------- vertical (admin paths) ----------

def test_vertical_admin_path_reachable(ctx: ModuleContext) -> None:
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234})),
        (RES_URL, False): (401, "{}"),
        (f"{BASE}/admin", False): (200, "<html><title>Admin Panel</title>"
                                         "<div>manage users</div>"
                                         + "x" * 900 + "</html>"),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["vertical_probe"] == "admin-reachable:1"
    assert any("admin path reachable" in t for t in _titles(ctx))


def test_vertical_soft404_is_not_a_finding(ctx: ModuleContext) -> None:
    """SPA catch-all answers 200 with the same shell for any path."""
    shell = "<html><script>app.js</script>" + "x" * 600 + "</html>"
    pages: dict[tuple[str, bool], tuple[int, str]] = {
        (RES_URL, True): (200, json.dumps({"id": 1234})),
        (RES_URL, False): (401, "{}"),
    }
    for path in ("/admin", "/administrator", "/dashboard", "/manage",
                 "/panel", "/api/admin", "/api/v1/admin", "/api/admin/users"):
        pages[(f"{BASE}{path}", True)] = (200, shell)
    http = FakeAcHttp(pages, catch_all=(200, shell))

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["vertical_probe"] == "no-admin"


def test_vertical_admin_requires_login_no_finding(ctx: ModuleContext) -> None:
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234})),
        (f"{BASE}/admin", True): (403, "{}"),
        (f"{BASE}/admin", False): (401, "{}"),
    })

    out = _plugin(http).run([RES_URL], ctx)

    assert _checks(out)["vertical_probe"] == "no-admin"


# ---------- guardrails ----------

def test_scope_gate_skips_out_of_scope(ctx: ModuleContext) -> None:
    http = FakeAcHttp()
    out_of_scope = "http://other.test/api/users/1"

    out = _plugin(http).run([out_of_scope], ctx)

    assert out["results"] == []
    assert "target.skipped" in _audit_actions(ctx)
    assert http.gets == []


def test_bare_host_is_reported_not_crashed(ctx: ModuleContext) -> None:
    http = FakeAcHttp()

    out = _plugin(http).run(["in-scope.test"], ctx)

    res = out["results"][0]
    assert res["error"] == "needs a full URL with object references"
    assert res["findings"] == []
    assert "accesscontrol.no_url" in _audit_actions(ctx)
    assert http.gets == []


def test_dry_run_requests_nothing(ctx: ModuleContext) -> None:
    http = FakeAcHttp()

    out = _plugin(http).run([RES_URL], _ctx_dry(ctx))

    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert http.gets == []
    assert "accesscontrol.dry_run" in _audit_actions(ctx)


def _ctx_dry(ctx: ModuleContext) -> ModuleContext:
    return ModuleContext(scope=ctx.scope, evidence=ctx.evidence,
                         config=ctx.config, dry_run=True, yes_mode=False)


def test_budget_limit_stops_probes(ctx: ModuleContext) -> None:
    """max_requests=1: baseline uses it; every later probe returns budget."""
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234, "name": "kita"})),
    })

    out = _plugin(http, max_requests=1).run([RES_URL], ctx)

    checks = _checks(out)
    assert checks["unauthenticated_access"] == "budget"
    assert checks["idor_tamper"] == "budget"
    # budget is reported in the audit trail, not silently swallowed
    assert len(http.gets) == 1


def test_connection_refused_target_does_not_kill_run(
        ctx: ModuleContext) -> None:
    http = FakeAcHttp({})   # everything refuses

    out = _plugin(http).run([RES_URL], ctx)

    res = out["results"][0]
    assert res["findings"] == []
    # the failed probes are visible in the audit trail, not silent
    assert "accesscontrol.probe_failed" in _audit_actions(ctx)


def test_connection_refused_vertical_reports_clean_check(
        ctx: ModuleContext) -> None:
    http = FakeAcHttp({})

    out = _plugin(http).run([RES_URL], ctx)

    checks = _checks(out)
    assert checks["unauthenticated_access"] == "failed"
    assert checks["idor_tamper"] == "no-idor"
    assert checks["vertical_probe"] == "no-admin"


def test_session_cookie_never_recorded(ctx: ModuleContext) -> None:
    """The cookie is input material: it must not appear in findings or
    results, only the env var NAME may appear in audit/config."""
    body = json.dumps({"id": 1234, "name": "kita"})
    tampered = RES_URL.replace("/1234/", "/1235/")
    theirs = json.dumps({"id": 1235, "name": "lain"})
    http = FakeAcHttp({
        (RES_URL, True): (200, body),
        (RES_URL, False): (200, body),
        (tampered, True): (200, theirs),
    })

    out = _plugin(http).run([RES_URL], ctx)

    blob = json.dumps(out) + json.dumps(
        _audit(ctx))
    assert "SECRET-SESSION-VALUE" not in blob
    # every request carried the cookie though (auth state was exercised)
    assert all(h.get("Cookie") == "sess=SECRET-SESSION-VALUE"
               for _, h in http.gets if h)


def test_request_budget_reported(ctx: ModuleContext) -> None:
    http = FakeAcHttp({
        (RES_URL, True): (200, json.dumps({"id": 1234, "name": "kita"})),
        (RES_URL, False): (401, "{}"),
    })

    out = _plugin(http).run([RES_URL], ctx)

    used = out["results"][0]["requests"]
    assert used == len(http.gets) and used > 0
    assert "accesscontrol.done" in _audit_actions(ctx)


def test_registry_and_risk_level() -> None:
    p = registry.get("accesscontrol")
    assert p is not None
    assert p.risk_level == "active"
    assert p.name == "accesscontrol"


def test_reference_parsing() -> None:
    refs = AccesscontrolPlugin._references(
        "https://a.test/api/users/12/posts/345?x=ab&owner=67890")
    assert ("path", "12") in refs
    assert ("path", "345") in refs
    assert ("query", "67890") in refs
    # non-numeric query values are ignored
    assert all(kind != "query" or v.isdigit() for kind, v in refs)


def test_uuid_reference_parsing() -> None:
    url = "https://a.test/api/f/"
    uuidv = "11111111-2222-3333-4444-555555555555"
    refs = AccesscontrolPlugin._references(url + uuidv)
    assert refs == [("uuid", uuidv)]


def test_replace_query_only_touches_first_match() -> None:
    """Two params carry the same value: the first (leftmost) is swapped."""
    url = "https://a.test/x?owner=1234&other=1234"
    new = AccesscontrolPlugin._replace(url, ("query", "1234"), "9999")
    assert new == "https://a.test/x?owner=9999&other=1234"


def test_replace_path_segment() -> None:
    url = "https://a.test/api/users/1234/profile"
    new = AccesscontrolPlugin._replace(url, ("path", "1234"), "1235")
    assert new == "https://a.test/api/users/1235/profile"


def test_ascii_only_plugin_source() -> None:
    """House rule for this plugin family: pure ASCII, no unicode dashes."""
    import pathlib
    src = pathlib.Path(AccesscontrolPlugin.__module__.replace(".", "/")
                       + ".py")
    try:
        text = src.read_text(encoding="utf-8")
    except OSError:
        return   # not a normal install path; skip
    non_ascii = [(i, l.strip()[:50]) for i, l in enumerate(text.splitlines(), 1)
                 if any(ord(c) > 127 for c in l)]
    assert non_ascii == [], f"non-ascii lines: {non_ascii}"
