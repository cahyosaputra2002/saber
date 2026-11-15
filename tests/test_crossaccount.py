"""Crossaccount plugin tests — hermetic via a stub HttpProvider.

The module exists to answer one question with evidence: can account B read an
object that belongs to account A? Everything else is a guardrail around it,
and the guardrails are what the tests assert hardest, because the failure mode
of this test class is a FALSE report:

- no credentials -> refuse, send nothing (fail-closed)
- control endpoint fails for either account -> refuse to judge anything
- both "accounts" turn out to be the same identity -> refuse (a test with one
  session cannot prove separation)
- B denied (401/403/404) -> NOT a finding, that is the boundary working
- B gets 200 but a DIFFERENT object -> NOT a finding (server substituted)
- B gets 200 with the SAME object id -> finding
- evidence never stores the object payload, only names, lengths and digests
"""

from __future__ import annotations

import json

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.http import HttpResponse
from saber.core.plugin import ModuleContext
from saber.core.scope import Scope, ScopeGate
from saber.plugins.crossaccount import (
    BudgetExhausted,
    CrossAccountPlugin,
    MissingCredential,
    _auth_headers,
    _extract_ids,
)


# ---------- fakes ----------

AUTH_A = "session=AAA"
AUTH_B = "session=BBB"
CONTROL = "https://api.wing.com/v1/me"
OBJECT = "https://api.wing.com/v1/orders/9001"


def stub_resolver(host: str) -> list[str]:
    """Hermetic resolver: every *.wing.com name 'exists', nothing else."""
    if host == "wing.com" or host.endswith(".wing.com"):
        return ["203.0.113.7"]
    return []


def who(headers: dict[str, str]) -> str:
    cookie = headers.get("Cookie", "")
    if cookie == AUTH_A:
        return "a"
    if cookie == AUTH_B:
        return "b"
    return "anon"


def json_page(url: str, payload, status: int = 200) -> HttpResponse:
    return HttpResponse(
        status=status,
        url=url,
        body=json.dumps(payload),
        headers={"Content-Type": "application/json"},
    )


class FakeHttp:
    """Routes by (url, account) — the same URL answers differently per session."""

    def __init__(self, routes: dict[tuple[str, str], HttpResponse]) -> None:
        self.routes = routes
        self.calls: list[dict] = []

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 20.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        hdrs = dict(headers or {})
        self.calls.append({"url": url, "headers": hdrs, "who": who(hdrs)})
        page = self.routes.get((url, who(hdrs)))
        if page is not None:
            return page
        return HttpResponse(status=403, url=url, body="denied")

    def urls(self) -> list[str]:
        return [c["url"] for c in self.calls]


class RaisingHttp:
    """Any GET is a bug — used to prove refusals and dry_run send nothing."""

    def get(self, url, headers=None, timeout=20.0, follow_redirects=True):
        raise AssertionError(f"unexpected http.get({url})")


def make_ctx(
    tmp_path, allow: list[str], dry: bool = False, config: GuardrailConfig | None = None
) -> ModuleContext:
    store = EvidenceStore(tmp_path / "t.db")
    gate = ScopeGate(Scope(allow=list(allow)), resolver=stub_resolver)
    return ModuleContext(
        scope=gate, evidence=store, config=config or identity_config(), dry_run=dry
    )


def identity_config(**extra) -> GuardrailConfig:
    opts = dict(
        programheader_header_name="X-HackerOne-Research",
        programheader_header_value="tester",
        programheader_delay_sec=0.0,
    )
    opts.update(extra)
    return GuardrailConfig(**opts)


def plugin(http, **kwargs) -> CrossAccountPlugin:
    """Ready-to-judge plugin: both credentials set, no pacing."""
    opts = {
        "account_a_auth": AUTH_A,
        "account_b_auth": AUTH_B,
        "control_url": CONTROL,
        "delay_sec": 0.0,
    }
    opts.update(kwargs)
    return CrossAccountPlugin(http=http, **opts)


def standard_routes(
    *,
    object_a: dict | None = None,
    object_b: HttpResponse | None = None,
    control_a: dict | None = None,
    control_b: dict | None = None,
    anon_object: HttpResponse | None = None,
) -> dict[tuple[str, str], HttpResponse]:
    return {
        (CONTROL, "a"): json_page(CONTROL, control_a or {"id": "user-a", "name": "A"}),
        (CONTROL, "b"): json_page(CONTROL, control_b or {"id": "user-b", "name": "B"}),
        (OBJECT, "a"): json_page(OBJECT, object_a or {"id": "9001", "owner": "a"}),
        (OBJECT, "b"): object_b or HttpResponse(status=403, url=OBJECT, body="denied"),
        (OBJECT, "anon"): anon_object
        or HttpResponse(status=401, url=OBJECT, body="auth required"),
    }


def audit_actions(ctx: ModuleContext) -> list[str]:
    return [
        a
        for (a,) in ctx.evidence._conn.execute(  # noqa: SLF001
            "SELECT action FROM audit_log"
        ).fetchall()
    ]


def findings(ctx: ModuleContext) -> list[dict]:
    return ctx.evidence.all_findings()


# ---------- credential header shaping ----------


def test_cookie_value_becomes_cookie_header() -> None:
    assert _auth_headers("session=abc; other=1") == {"Cookie": "session=abc; other=1"}


def test_bearer_value_becomes_authorization_header() -> None:
    assert _auth_headers("Bearer eyJhbGciOi.x.y") == {
        "Authorization": "Bearer eyJhbGciOi.x.y"
    }
    assert _auth_headers("bearer lower") == {"Authorization": "bearer lower"}


def test_custom_header_form_is_honored() -> None:
    """A named scheme keeps the module usable for APIs that use X-Api-Key."""
    assert _auth_headers("X-Api-Key: k123") == {"X-Api-Key": "k123"}


def test_empty_credential_header_is_empty() -> None:
    assert _auth_headers("") == {}


# ---------- identifier extraction ----------


def test_extract_plain_and_nested_ids() -> None:
    ids = _extract_ids(json.dumps({"id": "9001", "order_id": "77", "title": "x"}))
    assert ids == {"id": "9001", "order_id": "77"}


def test_extract_mongo_oid_form() -> None:
    ids = _extract_ids(json.dumps({"_id": {"$oid": "6af9604ed223832f1b2723b3"}}))
    assert ids == {"_id": "6af9604ed223832f1b2723b3"}


def test_extract_walks_one_level_of_wrapping() -> None:
    ids = _extract_ids(json.dumps({"data": {"id": "42"}, "id": "top"}))
    assert ids == {"id": "top", "data.id": "42"}


def test_extract_ignores_non_json_and_scalar_ids() -> None:
    assert _extract_ids("<html></html>") == {}
    assert _extract_ids(json.dumps({"id": 42, "uuid": ""})) == {}


# ---------- fail-closed refusals ----------


def test_missing_credentials_raises_and_sends_nothing(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    with pytest.raises(MissingCredential):
        plugin(RaisingHttp(), account_a_auth="", account_b_auth="").run([OBJECT], ctx)

    assert "crossaccount.refused" in audit_actions(ctx)


def test_missing_one_credential_raises(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    with pytest.raises(MissingCredential):
        plugin(RaisingHttp(), account_b_auth="").run([OBJECT], ctx)


def test_missing_identity_header_refuses(tmp_path) -> None:
    """Program compliance outranks convenience: no identity header, no traffic."""
    cfg = GuardrailConfig(programheader_header_name="", programheader_delay_sec=0)
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    with pytest.raises(MissingCredential):
        plugin(RaisingHttp()).run([OBJECT], ctx)


def test_no_control_url_refuses(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(RaisingHttp(), control_url="").run([OBJECT], ctx)

    assert out["refused"]
    assert out["requests_sent"] == 0


def test_control_failing_for_account_a_refuses_to_judge(tmp_path) -> None:
    routes = standard_routes()
    routes[(CONTROL, "a")] = HttpResponse(status=401, url=CONTROL, body="bad token")
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(FakeHttp(routes)).run([OBJECT], ctx)

    assert out["refused"].startswith("session")
    assert out["requests_sent"] == 1  # control A only
    assert findings(ctx) == []
    assert "crossaccount.session_invalid" in audit_actions(ctx)


def test_control_failing_for_account_b_refuses_to_judge(tmp_path) -> None:
    routes = standard_routes()
    routes[(CONTROL, "b")] = HttpResponse(status=403, url=CONTROL, body="no")
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(FakeHttp(routes)).run([OBJECT], ctx)

    assert out["refused"].startswith("session")
    assert findings(ctx) == []


def test_identical_control_bodies_mean_one_identity(tmp_path) -> None:
    """Two credentials that resolve to the SAME account prove nothing about
    separation; judging anyway would manufacture a false finding."""
    routes = standard_routes(control_b={"id": "user-a", "name": "A"})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(FakeHttp(routes)).run([OBJECT], ctx)

    assert out["refused"].startswith("shared-identity")
    assert findings(ctx) == []


# ---------- verdicts ----------


def test_denied_second_account_is_not_a_finding(tmp_path) -> None:
    http = FakeHttp(standard_routes())
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run([OBJECT], ctx)

    assert out["results"][0]["verdict"] == "protected"
    assert findings(ctx) == []


def test_same_object_id_is_a_finding(tmp_path) -> None:
    http = FakeHttp(
        standard_routes(object_b=json_page(OBJECT, {"id": "9001", "owner": "a"}))
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run([OBJECT], ctx)

    assert out["results"][0]["verdict"] == "idor-same-object"
    rows = findings(ctx)
    assert len(rows) == 1
    assert rows[0]["severity"] in ("high", "critical")
    ev = rows[0]["evidence"]
    assert ev["url"] == OBJECT
    assert ev["status_second"] == 200
    assert ev["matched_fields"] == ["id"]
    # PoC discipline: names, lengths and digests — never the payload.
    assert "body_second" not in ev
    assert ev["id_prefix"].startswith("9001")


def test_different_object_is_not_a_finding(tmp_path) -> None:
    http = FakeHttp(
        standard_routes(object_b=json_page(OBJECT, {"id": "777", "owner": "b"}))
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run([OBJECT], ctx)

    assert out["results"][0]["verdict"] == "different-object"
    assert findings(ctx) == []


def test_identical_body_without_id_is_weak_evidence(tmp_path) -> None:
    """Same bytes but no identifier to compare: real signal, unproven claim.
    Recorded as medium with an explicit warning, never as high."""
    payload = {"title": "same bytes", "total": 12}
    routes = standard_routes(object_a=payload, object_b=json_page(OBJECT, payload))
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(FakeHttp(routes)).run([OBJECT], ctx)

    assert out["results"][0]["verdict"] == "identical-body"
    rows = findings(ctx)
    assert len(rows) == 1
    assert rows[0]["severity"] == "medium"
    assert "confirm" in rows[0]["evidence"]["note"].lower()


def test_object_unreadable_by_owner_is_not_judged(tmp_path) -> None:
    routes = standard_routes()
    routes[(OBJECT, "a")] = HttpResponse(status=404, url=OBJECT, body="missing")
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(FakeHttp(routes)).run([OBJECT], ctx)

    assert out["results"][0]["verdict"] == "baseline-unavailable"
    assert findings(ctx) == []


def test_unauthenticated_access_is_critical(tmp_path) -> None:
    routes = standard_routes(
        anon_object=json_page(OBJECT, {"id": "9001", "owner": "a"})
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(FakeHttp(routes)).run([OBJECT], ctx)

    severities = {r["severity"] for r in findings(ctx)}
    assert "critical" in severities
    assert out["results"][0]["anonymous_status"] == 200


# ---------- traffic discipline ----------


def test_identity_header_rides_on_every_request(tmp_path) -> None:
    http = FakeHttp(standard_routes())
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(http).run([OBJECT], ctx)

    assert http.calls
    for call in http.calls:
        assert call["headers"]["X-HackerOne-Research"] == "tester"
        assert "User-Agent" in call["headers"]


def test_credentials_are_never_leaked_into_evidence(tmp_path) -> None:
    http = FakeHttp(
        standard_routes(object_b=json_page(OBJECT, {"id": "9001", "owner": "a"}))
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(http).run([OBJECT], ctx)

    blob = json.dumps(findings(ctx))
    assert "AAA" not in blob
    assert "BBB" not in blob


def test_budget_exhaustion_never_over_sends(tmp_path) -> None:
    routes = standard_routes(
        object_b=json_page(OBJECT, {"id": "9001", "owner": "a"}),
    )
    second = "https://api.wing.com/v1/orders/9002"
    routes[(second, "a")] = json_page(second, {"id": "9002"})
    http = FakeHttp(routes)
    ctx = make_ctx(tmp_path, ["*.wing.com"])

    with pytest.raises(BudgetExhausted):
        # 2 controls + 3 per object => the third request of object 1 is #5
        plugin(http, max_requests=5).run([OBJECT, second], ctx)

    assert len(http.calls) == 5
    assert "crossaccount.budget_exhausted" in audit_actions(ctx)


def test_pacing_only_between_requests(tmp_path, monkeypatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr(
        "saber.plugins.crossaccount.time.sleep", lambda s: slept.append(s)
    )
    http = FakeHttp(standard_routes())
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(http, delay_sec=1.5).run([OBJECT], ctx)

    # control A, control B, object A, object B, object anon
    assert len(http.calls) == 5
    assert slept == [1.5, 1.5, 1.5, 1.5]


def test_dry_run_sends_nothing(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = plugin(RaisingHttp()).run([OBJECT], ctx)

    assert out["requests_sent"] == 0
    assert out["results"][0]["dry_run"] is True
    assert "crossaccount.dry_run" in audit_actions(ctx)


def test_out_of_scope_target_skipped(tmp_path) -> None:
    http = FakeHttp(standard_routes())
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run(["https://evil.example/v1/orders/1"], ctx)

    assert out["results"] == []
    assert all("evil.example" not in u for u in http.urls())
    assert "target.skipped" in audit_actions(ctx)


def test_anonymous_probe_can_be_disabled(tmp_path) -> None:
    http = FakeHttp(standard_routes())
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(http, check_unauthenticated=False).run([OBJECT], ctx)

    assert http.calls
    assert all(c["who"] != "anon" for c in http.calls)


def test_env_var_supplies_credentials(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SABER_ACC_A", AUTH_A)
    monkeypatch.setenv("SABER_ACC_B", AUTH_B)
    http = FakeHttp(standard_routes())
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(
        http,
        account_a_auth="",
        account_b_auth="",
        account_a_env="SABER_ACC_A",
        account_b_env="SABER_ACC_B",
    ).run([OBJECT], ctx)

    assert {c["who"] for c in http.calls} == {"a", "b", "anon"}
