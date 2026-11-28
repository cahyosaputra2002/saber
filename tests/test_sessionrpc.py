"""SessionRPC plugin tests — fully hermetic (stub replay HTTP provider).

Born from the Google VRP engagement (Fase 7, Tahap 3): the workflow
"capture cURL replay → one delta → classify response" produced the first
reportable finding (CORS misconfig on clients6 RPC). These tests pin the
behavior that made it decisive:

- exactly ONE request per (capture, mode) pair — never more
- the capture URL must pass the scope gate before any replay (a capture
  from another engagement must never fly against this scope's rules)
- dry_run sends nothing; classification is header-only (response bodies
  never recorded — they may carry the operator's own session data)
- the budget guardrail refuses (fail-closed) a planned run that would
  exceed sessionrpc_max_requests
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.http import HttpResponse
from saber.core.plugin import ModuleContext
from saber.core.scope import Scope, ScopeGate
from saber.plugins import sessionrpc as sessionrpc_mod
from saber.plugins.sessionrpc import (
    DEFAULT_EVIL_ORIGIN,
    Capture,
    SessionRpcPlugin,
    build_request,
    classify,
    cors_headers,
    non_simple_headers,
    normalize_headers,
    parse_curl,
    scan_token_patterns,
)


# ---------- fakes ----------


def stub_resolver(host: str) -> list[str]:
    """Hermetic resolver: every *.wing.com name 'exists', nothing else."""
    if host == "wing.com" or host.endswith(".wing.com"):
        return ["203.0.113.7"]
    return []


class FakeReplayHttp:
    """Deterministic stand-in for the replay HTTP layer."""

    def __init__(
        self, responses: dict[tuple[str, str], HttpResponse] | None = None
    ) -> None:
        self.responses = dict(responses or {})
        self.calls: list[dict] = []

    def request(
        self,
        method: str,
        url: str,
        body: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.calls.append(
            {"method": method, "url": url, "body": body, "headers": dict(headers or {})}
        )
        resp = self.responses.get((method, url))
        if resp is not None:
            return resp
        return HttpResponse(status=0, url=url, body="", error="connection refused")


class RaisingReplayHttp(FakeReplayHttp):
    """Any request is a bug — used to prove dry_run sends nothing."""

    def request(
        self,
        method: str,
        url: str,
        body: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        raise AssertionError(f"unexpected http.request({method} {url})")


def ok(
    url: str, status: int = 200, headers: dict[str, str] | None = None
) -> HttpResponse:
    return HttpResponse(status=status, url=url, body="", headers=headers or {})


def make_ctx(
    tmp_path,
    allow: list[str],
    dry: bool = False,
    config: GuardrailConfig | None = None,
) -> ModuleContext:
    store = EvidenceStore(tmp_path / "t.db")
    gate = ScopeGate(Scope(allow=list(allow)), resolver=stub_resolver)
    return ModuleContext(
        scope=gate, evidence=store, config=config or GuardrailConfig(), dry_run=dry
    )


def audit_actions(ctx: ModuleContext) -> list[str]:
    return [
        a
        for (a,) in ctx.evidence._conn.execute(  # noqa: SLF001
            "SELECT action FROM audit_log"
        ).fetchall()
    ]


def findings(ctx: ModuleContext) -> list[dict]:
    return ctx.evidence.all_findings()


CAPTURE_URL = "https://api.wing.com/$rpc/demo.Service/Run"


def sample_curl(url: str = CAPTURE_URL, with_cookie: bool = True) -> str:
    """A synthetic DevTools-style cURL capture (no real credentials)."""
    lines = [
        "curl '" + url + "' \\",
        "  -X POST \\",
    ]
    if with_cookie:
        lines.append("  -H 'Cookie: SAPISID=fake; SID=fake' \\")
    lines += [
        "  -H 'Authorization: SAPISIDHASH 00000 fake' \\",
        "  -H 'Content-Type: application/json+protobuf' \\",
        "  -H 'X-Goog-Api-Key: fake' \\",
        "  -H 'Origin: https://www.wing.com' \\",
        "  -H 'Referer: https://www.wing.com/' \\",
        "  -H 'Accept-Language: en-US' \\",
        "  --data-raw '[\"demobody\"]' \\",
        "  --compressed",
    ]
    return "\n".join(lines)


def write_capture(tmp_path: Path, name: str = "cap.sh", url: str = CAPTURE_URL) -> str:
    p = tmp_path / name
    p.write_text(sample_curl(url), encoding="utf-8")
    return str(p)


# ---------- parse_curl ----------


def test_parse_curl_extracts_url_method_headers_body() -> None:
    cap = parse_curl(sample_curl())
    assert cap is not None
    assert cap.url == CAPTURE_URL
    assert cap.method == "POST"
    assert cap.body == '["demobody"]'
    assert cap.headers["Content-Type"] == "application/json+protobuf"
    assert "Cookie" in cap.headers


def test_parse_curl_without_data_defaults_to_get() -> None:
    cap = parse_curl("curl 'https://api.wing.com/x' --compressed")
    assert cap is not None
    assert cap.method == "GET"
    assert cap.body == ""


def test_parse_curl_data_implies_post_even_without_x() -> None:
    cap = parse_curl("curl 'https://api.wing.com/x' --data-raw 'a=b'")
    assert cap is not None
    assert cap.method == "POST"


def test_parse_curl_without_url_returns_none() -> None:
    assert parse_curl("curl --compressed -H 'Accept: */*'") is None


# ---------- normalize_headers ----------


def test_normalize_drops_http2_pseudo_headers() -> None:
    out = normalize_headers({":scheme": "https", "Content-Type": "text/plain", "": "x"})
    assert ":scheme" not in out
    assert "" not in out
    assert out == {"Content-Type": "text/plain"}


def test_normalize_dedupes_case_insensitive_first_wins() -> None:
    out = normalize_headers(
        {"Authorization": "first", "authorization": "second", "Accept": "*/*"}
    )
    assert out["Authorization"] == "first"
    assert len(out) == 2


def test_normalize_drops_host_and_content_length() -> None:
    out = normalize_headers(
        {"Host": "api.wing.com", "content-length": "12", "Accept": "*/*"}
    )
    assert out == {"Accept": "*/*"}


# ---------- non_simple_headers ----------


def test_non_simple_flags_custom_headers_only() -> None:
    hs = {
        "Accept": "*/*",
        "Accept-Language": "en-US",
        "Content-Type": "application/json+protobuf",
        "X-Goog-Api-Key": "fake",
    }
    assert non_simple_headers(hs) == ["content-type", "x-goog-api-key"]


def test_non_simple_passes_safelisted_content_types() -> None:
    assert non_simple_headers({"Content-Type": "text/plain"}) == []
    assert (
        non_simple_headers({"Content-Type": "application/x-www-form-urlencoded"}) == []
    )


# ---------- build_request: one delta per mode ----------


def test_build_request_origin_replaces_origin_only() -> None:
    cap = parse_curl(sample_curl())
    pre = build_request(cap, "origin", DEFAULT_EVIL_ORIGIN)
    assert pre.method == "POST"
    assert pre.headers["Origin"] == DEFAULT_EVIL_ORIGIN
    assert (
        "Authorization" in pre.headers
    )  # auth kept: origin mode tests reflection only
    assert pre.body == '["demobody"]'


def test_build_request_authstrip_removes_authorization_only() -> None:
    cap = parse_curl(sample_curl())
    pre = build_request(cap, "authstrip", DEFAULT_EVIL_ORIGIN)
    assert "Authorization" not in pre.headers
    assert (
        "Cookie" in pre.headers
    )  # cookie kept: this is what a SameSite=None browser does
    assert pre.headers["Origin"] == "https://www.wing.com"  # origin untouched


def test_build_request_attacker_combines_evil_origin_and_no_auth() -> None:
    cap = parse_curl(sample_curl())
    pre = build_request(cap, "attacker", DEFAULT_EVIL_ORIGIN)
    assert pre.headers["Origin"] == DEFAULT_EVIL_ORIGIN
    assert pre.headers["Referer"] == DEFAULT_EVIL_ORIGIN + "/"
    assert "Authorization" not in pre.headers
    assert "Cookie" in pre.headers


def test_build_request_preflight_is_options_with_cors_headers_only() -> None:
    cap = parse_curl(sample_curl())
    pre = build_request(cap, "preflight", DEFAULT_EVIL_ORIGIN)
    assert pre.method == "OPTIONS"
    assert pre.headers["Origin"] == DEFAULT_EVIL_ORIGIN
    assert pre.headers["Access-Control-Request-Method"] == "POST"
    # requested headers = the capture's non-simple ones
    assert set(pre.headers["Access-Control-Request-Headers"].split(",")) == {
        "content-type",
        "x-goog-api-key",
    }
    assert "Cookie" not in pre.headers  # preflight never carries credentials
    assert "Authorization" not in pre.headers
    assert pre.body == ""


def test_build_request_simple_drops_custom_headers() -> None:
    cap = parse_curl(sample_curl())
    pre = build_request(cap, "simple", DEFAULT_EVIL_ORIGIN)
    assert pre.method == "POST"
    assert pre.headers["Content-Type"] == "text/plain"
    assert "X-Goog-Api-Key" not in pre.headers
    assert "Authorization" not in pre.headers
    assert pre.headers["Origin"] == DEFAULT_EVIL_ORIGIN
    assert "Cookie" in pre.headers  # a browser form POST does attach the session cookie


# ---------- classify ----------


def _cors(**kw: str) -> dict[str, str]:
    return kw


def test_classify_reflected_acao_with_credentials_flags_misconfig_chain() -> None:
    c = classify(
        "origin",
        400,
        _cors(
            **{
                "Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN,
                "Access-Control-Allow-Credentials": "true",
            }
        ),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        ["content-type"],
    )
    assert c.origin_reflected is True
    assert c.credentials_allowed is True
    assert c.misconfig_chain is True


def test_classify_non_reflected_acao_flags_nothing() -> None:
    c = classify(
        "origin",
        200,
        _cors(**{"Access-Control-Allow-Origin": "https://www.wing.com"}),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        ["content-type"],
    )
    assert c.origin_reflected is False
    assert c.misconfig_chain is False


def test_classify_authstrip_2xx_is_cookie_only_auth() -> None:
    c = classify("authstrip", 204, {}, DEFAULT_EVIL_ORIGIN, "POST", [])
    assert c.cookie_only_auth is True
    assert c.auth_enforced is False


def test_classify_authstrip_401_is_auth_enforced() -> None:
    c = classify("authstrip", 401, {}, DEFAULT_EVIL_ORIGIN, "POST", [])
    assert c.auth_enforced is True
    assert c.cookie_only_auth is False


def test_classify_attacker_2xx_is_csrf_executable() -> None:
    c = classify(
        "attacker",
        200,
        _cors(**{"Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN}),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        ["content-type"],
    )
    assert c.csrf_executable is True
    assert c.origin_reflected is True
    # waa-pa case: no ACAC for untrusted origin — the read side stays blocked
    assert c.credentials_allowed is False
    assert c.misconfig_chain is False


def test_classify_preflight_approved_when_method_and_headers_echoed() -> None:
    c = classify(
        "preflight",
        200,
        _cors(
            **{
                "Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN,
                "Access-Control-Allow-Methods": "DELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT",
                "Access-Control-Allow-Headers": "content-type,x-goog-api-key",
            }
        ),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        ["content-type", "x-goog-api-key"],
    )
    assert c.preflight_approved is True
    assert c.methods_unrestricted is True


def test_classify_preflight_approved_by_wildcard_headers() -> None:
    c = classify(
        "preflight",
        200,
        _cors(
            **{
                "Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN,
                "Access-Control-Allow-Methods": "POST",
                "Access-Control-Allow-Headers": "*",
            }
        ),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        ["content-type", "x-goog-api-key"],
    )
    assert c.preflight_approved is True
    assert c.methods_unrestricted is False


def test_classify_preflight_blocked_when_method_missing() -> None:
    c = classify(
        "preflight",
        200,
        _cors(
            **{
                "Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN,
                "Access-Control-Allow-Methods": "GET,HEAD,OPTIONS",
                "Access-Control-Allow-Headers": "*",
            }
        ),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        ["content-type"],
    )
    assert c.preflight_approved is False


def test_cors_headers_lowercases_names() -> None:
    out = cors_headers({"Access-Control-Allow-Origin": "x", "Server": "nginx"})
    assert out == {"access-control-allow-origin": "x"}


# ---------- plugin: dry run, scope gate, budget ----------


def test_dry_run_sends_nothing(tmp_path) -> None:
    cap = write_capture(tmp_path)
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = SessionRpcPlugin(http=RaisingReplayHttp(), delay_sec=0).run([cap], ctx)
    res = out["results"][0]
    assert res["dry_run"] is True
    assert res["status"] == "dry-run"
    assert "sessionrpc.dry_run" in audit_actions(ctx)


def test_dry_run_skips_out_of_scope_capture(tmp_path) -> None:
    cap = write_capture(tmp_path, url="https://evil.example/rpc")
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = SessionRpcPlugin(http=RaisingReplayHttp(), delay_sec=0).run([cap], ctx)
    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


def test_nonexistent_capture_skipped(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = SessionRpcPlugin(http=RaisingReplayHttp(), delay_sec=0).run(
        [str(tmp_path / "nope.sh")], ctx
    )
    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


def test_non_https_capture_refused(tmp_path) -> None:
    cap = write_capture(tmp_path, url="http://api.wing.com/rpc")
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = SessionRpcPlugin(http=RaisingReplayHttp(), delay_sec=0).run([cap], ctx)
    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


def test_directory_target_expands_to_capture_files(tmp_path) -> None:
    caps = tmp_path / "caps"
    caps.mkdir()
    write_capture(caps, "one.sh")
    write_capture(caps, "two.sh")
    (caps / "ignored.txt").write_text("not a capture", encoding="utf-8")
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    plugin = SessionRpcPlugin(http=RaisingReplayHttp(), delay_sec=0)
    out = plugin.run([str(caps)], ctx)
    assert len(out["results"]) == 2 * len(plugin.modes)


def test_encrypted_capture_files_are_discovered(tmp_path) -> None:
    """`modules.cdpcapture.encrypt` writes `<key>.sh.enc`. The replay side
    used to glob only `*.sh`, so every encrypted capture silently vanished."""
    caps = tmp_path / "caps"
    caps.mkdir()
    write_capture(caps, "plain.sh")
    (caps / "sealed.sh.enc").write_bytes(b"ciphertext")
    assert sessionrpc_mod._looks_like_capture_path("sealed.sh.enc")
    from saber.cli.app import _is_path_target

    assert _is_path_target("missing-capture.sh.enc")
    assert [p.name for p in sessionrpc_mod._capture_files(caps)] == [
        "plain.sh",
        "sealed.sh.enc",
    ]


def test_encrypted_capture_without_a_key_is_audited(tmp_path, monkeypatch) -> None:
    caps = tmp_path / "caps"
    caps.mkdir()
    (caps / "sealed.sh.enc").write_bytes(b"ciphertext")
    monkeypatch.delenv("SABER_CAPTURE_KEY", raising=False)
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    plugin = SessionRpcPlugin(http=RaisingReplayHttp(), delay_sec=0)

    out = plugin.run([str(caps)], ctx)

    assert out["results"] == []
    rows = ctx.evidence._conn.execute(  # noqa: SLF001
        "SELECT action, detail FROM audit_log"
    ).fetchall()
    assert any(
        action == "target.skipped" and "decrypt" in str(detail)
        for action, detail in rows
    ), rows


def test_encrypted_capture_roundtrips_when_the_key_is_present(
    tmp_path, monkeypatch
) -> None:
    pytest.importorskip("cryptography")
    from cryptography.fernet import Fernet

    from saber.core.securefile import write_secret_text

    monkeypatch.setenv("SABER_CAPTURE_KEY", Fernet.generate_key().decode())
    caps = tmp_path / "caps"
    caps.mkdir()
    wrote = write_secret_text(caps / "sealed.sh", sample_curl(), encrypt=True)
    assert str(wrote["path"]).endswith(".sh.enc")

    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    plugin = SessionRpcPlugin(http=RaisingReplayHttp(), delay_sec=0)
    out = plugin.run([str(caps)], ctx)
    assert len(out["results"]) == len(plugin.modes)


def test_exactly_one_request_per_capture_and_mode(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): ok(
                CAPTURE_URL, 200, {"Access-Control-Allow-Origin": "*"}
            ),
            ("OPTIONS", CAPTURE_URL): ok(CAPTURE_URL, 200),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = SessionRpcPlugin(http=http, modes=["origin", "preflight"], delay_sec=0)
    out = plugin.run([cap], ctx)
    methods = [c["method"] for c in http.calls]
    assert methods == ["POST", "OPTIONS"]
    assert [r["mode"] for r in out["results"]] == ["origin", "preflight"]
    assert "sessionrpc.request" in audit_actions(ctx)


def test_budget_refused_when_planned_exceeds_max(tmp_path) -> None:
    c1 = write_capture(tmp_path, "one.sh")
    c2 = write_capture(tmp_path, "two.sh")
    http = FakeReplayHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = SessionRpcPlugin(
        http=http,
        modes=["origin", "authstrip", "attacker"],
        max_requests=4,
        delay_sec=0,
    )
    out = plugin.run([c1, c2], ctx)
    # 2 captures x 3 modes = 6 planned > max 4 -> fail closed, zero requests
    assert http.calls == []
    assert out["results"] == []
    assert "budget" in out["error"].lower()
    assert "sessionrpc.budget_refused" in audit_actions(ctx)


# ---------- plugin: findings ----------


def test_run_records_finding_for_reflected_origin(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): ok(
                CAPTURE_URL, 200, {"Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN}
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    SessionRpcPlugin(http=http, modes=["origin"], delay_sec=0).run([cap], ctx)
    fs = findings(ctx)
    assert any("reflected" in f["title"].lower() for f in fs)
    assert all(f["module"] == "sessionrpc" for f in fs)


def test_run_records_misconfig_chain_finding(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): ok(
                CAPTURE_URL,
                200,
                {
                    "Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN,
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    SessionRpcPlugin(http=http, modes=["origin"], delay_sec=0).run([cap], ctx)
    fs = findings(ctx)
    assert any(
        f["severity"] == "medium" and "credentials" in f["title"].lower() for f in fs
    )


def test_run_records_csrf_executable_finding(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): ok(
                CAPTURE_URL, 200, {"Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN}
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    SessionRpcPlugin(http=http, modes=["attacker"], delay_sec=0).run([cap], ctx)
    fs = findings(ctx)
    assert any("cross-site" in f["title"].lower() for f in fs)


def test_run_records_no_finding_when_origin_not_reflected(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): ok(
                CAPTURE_URL,
                200,
                {"Access-Control-Allow-Origin": "https://www.wing.com"},
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    SessionRpcPlugin(http=http, modes=["origin"], delay_sec=0).run([cap], ctx)
    assert findings(ctx) == []


def test_transport_failure_recorded_not_raised(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp()  # no response wired -> status 0
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = SessionRpcPlugin(http=http, modes=["origin"], delay_sec=0).run([cap], ctx)
    res = out["results"][0]
    assert res["status"] == 0
    assert res["error"]


# ---------- network targets: captures pulled from the captures dir ----------


def test_host_target_replays_matching_capture_from_dir(tmp_path) -> None:
    caps = tmp_path / "captures"
    caps.mkdir()
    write_capture(caps, "one.sh", url="https://www.wing.com/$rpc/x")
    http = FakeReplayHttp(
        {
            ("POST", "https://www.wing.com/$rpc/x"): ok(
                "https://www.wing.com/$rpc/x",
                200,
                {"Access-Control-Allow-Origin": DEFAULT_EVIL_ORIGIN},
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = SessionRpcPlugin(
        http=http, modes=["origin"], captures_dir=str(caps), delay_sec=0
    )
    out = plugin.run(["www.wing.com"], ctx)
    assert [c["url"] for c in http.calls] == ["https://www.wing.com/$rpc/x"]
    assert out["results"][0]["capture"] == "one.sh"
    assert out["requests_sent"] == 1


def test_host_target_skips_capture_of_different_host(tmp_path) -> None:
    caps = tmp_path / "captures"
    caps.mkdir()
    write_capture(caps, "one.sh", url="https://api.wing.com/$rpc/x")
    http = FakeReplayHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = SessionRpcPlugin(
        http=http, modes=["origin"], captures_dir=str(caps), delay_sec=0
    )
    out = plugin.run(["www.wing.com"], ctx)
    assert http.calls == []
    assert out["results"] == []
    assert "sessionrpc.no_matching_captures" in audit_actions(ctx)


def test_host_target_without_captures_dir_explains_itself(tmp_path) -> None:
    http = FakeReplayHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = SessionRpcPlugin(http=http, modes=["origin"], delay_sec=0)
    out = plugin.run(["www.wing.com"], ctx)
    assert http.calls == []
    assert out["results"] == []
    assert "sessionrpc.no_captures_dir" in audit_actions(ctx)


def test_url_target_pulls_matching_capture_from_dir(tmp_path) -> None:
    caps = tmp_path / "captures"
    caps.mkdir()
    write_capture(caps, "one.sh", url="https://api.wing.com/$rpc/x")
    http = FakeReplayHttp(
        {
            ("POST", "https://api.wing.com/$rpc/x"): ok(
                "https://api.wing.com/$rpc/x", 204
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = SessionRpcPlugin(
        http=http, modes=["authstrip"], captures_dir=str(caps), delay_sec=0
    )
    out = plugin.run(["https://api.wing.com/some/path"], ctx)
    assert [c["method"] for c in http.calls] == ["POST"]
    assert out["results"][0]["mode"] == "authstrip"


def test_host_target_out_of_scope_capture_skipped(tmp_path) -> None:
    caps = tmp_path / "captures"
    caps.mkdir()
    write_capture(caps, "one.sh", url="https://evil.example/rpc")
    http = FakeReplayHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = SessionRpcPlugin(
        http=http, modes=["origin"], captures_dir=str(caps), delay_sec=0
    )
    out = plugin.run(["www.wing.com"], ctx)
    assert http.calls == []
    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


# ---------- plugin: defaults + config ----------


def test_default_modes_are_origin_authstrip_attacker() -> None:
    assert SessionRpcPlugin().modes == ["origin", "authstrip", "attacker"]


def test_config_fills_unset_values(tmp_path) -> None:
    ctx = make_ctx(
        tmp_path,
        ["*.wing.com"],
        config=GuardrailConfig(
            sessionrpc_modes=["origin"],
            sessionrpc_evil_origin="https://attacker.test",
            sessionrpc_timeout_sec=7,
            sessionrpc_max_requests=3,
            sessionrpc_delay_sec=0.5,
        ),
    )
    plugin = SessionRpcPlugin(http=FakeReplayHttp(), delay_sec=0)
    plugin._apply_config(ctx)
    assert plugin.modes == ["origin"]
    assert plugin.evil_origin == "https://attacker.test"
    assert plugin.timeout_sec == 7
    assert plugin.max_requests == 3


def test_explicit_constructor_values_beat_config(tmp_path) -> None:
    ctx = make_ctx(
        tmp_path, ["*.wing.com"], config=GuardrailConfig(sessionrpc_timeout_sec=7)
    )
    plugin = SessionRpcPlugin(timeout_sec=99, delay_sec=0)
    plugin._apply_config(ctx)
    assert plugin.timeout_sec == 99


# ---------- registry ----------


def test_registered_in_registry() -> None:
    import saber.plugins.sessionrpc  # noqa: F401 — registration side effect

    from saber.core.registry import registry

    assert "sessionrpc" in registry.names()
    assert registry.get("sessionrpc").risk_level == "exploit"


# ---------- mode: orignull (sandboxed-iframe / opaque-origin vector) ----------


def test_build_request_orignull_sets_opaque_origin_and_drops_referer_and_auth() -> None:
    cap = parse_curl(sample_curl())
    pre = build_request(cap, "orignull", DEFAULT_EVIL_ORIGIN)
    # an <iframe sandbox> (no allow-same-origin) is an opaque origin: the
    # browser sends `Origin: null`, no Referer, SameSite=None cookies attach
    # (cross-site context), and the attacker cannot mint an origin-bound hash.
    assert pre.headers["Origin"] == "null"
    assert "Referer" not in pre.headers
    assert "Authorization" not in pre.headers
    assert "Cookie" in pre.headers
    assert pre.method == "POST"


def test_classify_orignull_2xx_is_csrf_executable_for_opaque_origin() -> None:
    c = classify(
        "orignull",
        200,
        _cors(**{"Access-Control-Allow-Origin": "null"}),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        [],
    )
    assert c.csrf_executable is True
    assert c.origin_reflected is True  # ACAO echoes the literal "null"


def test_classify_orignull_reflected_null_with_acac_is_misconfig_chain() -> None:
    c = classify(
        "orignull",
        200,
        _cors(
            **{
                "Access-Control-Allow-Origin": "null",
                "Access-Control-Allow-Credentials": "true",
            }
        ),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        ["content-type"],
    )
    # the full sandboxed-iframe chain: credentialed read from an opaque origin
    assert c.origin_reflected is True
    assert c.credentials_allowed is True
    assert c.misconfig_chain is True


def test_classify_orignull_not_reflected_null_flags_nothing() -> None:
    c = classify(
        "orignull",
        200,
        _cors(**{"Access-Control-Allow-Origin": "https://www.wing.com"}),
        DEFAULT_EVIL_ORIGIN,
        "POST",
        [],
    )
    assert c.origin_reflected is False
    assert c.misconfig_chain is False


def test_run_orignull_mode_finds_opaque_origin_chain(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): ok(
                CAPTURE_URL,
                200,
                {
                    "Access-Control-Allow-Origin": "null",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = SessionRpcPlugin(http=http, modes=["orignull"], delay_sec=0).run([cap], ctx)
    fs = findings(ctx)
    assert any(f["severity"] == "medium" for f in fs)
    assert out["requests_sent"] == 1


# ---------- tokenleak mode (Fase 9: which endpoint returns a session
# token in the operator's own response body; readability is a separate
# origin/attacker delta, one delta per run stays the module contract) ----------


def test_build_request_tokenleak_replays_capture_verbatim() -> None:
    """tokenleak applies NO delta: the capture replays on the operator's
    own session (Origin and Authorization stay intact) so the operator's
    OWN body can be scanned."""
    cap = parse_curl(sample_curl())
    assert cap is not None
    pre = build_request(cap, "tokenleak", DEFAULT_EVIL_ORIGIN)
    assert pre.method == "POST"
    assert pre.url == CAPTURE_URL
    assert pre.headers["Origin"] == "https://www.wing.com"
    assert pre.headers["Authorization"] == "SAPISIDHASH 00000 fake"
    assert "Cookie" in pre.headers


def test_scan_token_patterns_flags_gsessionid_in_object() -> None:
    body = '{"other": 1, "gsessionid": "0123456789abcdef"}'
    assert scan_token_patterns(body) == ["gsessionid"]


def test_scan_token_patterns_flags_nested_array_form() -> None:
    """grpc-web/protobuf-json nests gsessionid in arrays, not objects."""
    body = '[["w2",["demo"],["gsessionid","0123456789abcdef"]]]'
    assert scan_token_patterns(body) == ["gsessionid"]


def test_scan_token_patterns_flags_query_string_form() -> None:
    body = "ok\n  gsessionid=0123456789abcdef&x=1"
    assert scan_token_patterns(body) == ["gsessionid"]


def test_scan_token_patterns_clean_body_yields_nothing() -> None:
    body = '{"items": [1, 2], "next": "page"}'
    assert scan_token_patterns(body) == []


def test_scan_token_patterns_requires_a_real_value() -> None:
    """Mutation guard: a bare key with an empty value is not a token leak."""
    body = '{"gsessionid": ""}'
    assert scan_token_patterns(body) == []


def test_scan_token_patterns_flags_anonymous_protojson_sid() -> None:
    """chooseServer answers in protojson: the channel sid rides as a BARE
    array element (43-char base64url), no key name anywhere."""
    body = '[["YyxpmNhnUjR3s1test123XyZab9W2qLm4CdEfGHiJ5K", 3, 10000]]'
    assert scan_token_patterns(body) == ["gsessionid-candidate"]


def test_scan_token_patterns_lowercase_only_string_is_not_sid_candidate() -> None:
    """Mutation guard: a 43-char lowercase-only string is not a random
    sid (random base64url mixes cases + digits)."""
    body = '[["yellowsunshineoverthehilltodayismorning", 3, 10000]]'
    assert scan_token_patterns(body) == []


def test_scan_token_patterns_wrong_length_string_is_not_sid_candidate() -> None:
    body = '[["YyxpmNhnUjR3s1testXyZab9W2qLm4Cplusmore", 3, 10000]]'
    assert "gsessionid-candidate" not in scan_token_patterns(body)


def test_run_tokenleak_records_pattern_names_not_values(tmp_path) -> None:
    """The finding carries matched pattern NAMES ONLY — the token value
    must never surface in any finding, result, or audit entry."""
    cap = write_capture(tmp_path)
    secret = "0123456789abcdefGSESSIONSECRETVALUE"
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): HttpResponse(
                status=200,
                url=CAPTURE_URL,
                body='{"gsessionid": "' + secret + '"}',
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = SessionRpcPlugin(http=http, modes=["tokenleak"], delay_sec=0).run([cap], ctx)
    fs = findings(ctx)
    assert out["requests_sent"] == 1
    assert len(fs) == 1
    f = fs[0]
    assert "gsessionid" in f["evidence"]["token_patterns"]
    blob = json.dumps(out) + json.dumps(fs) + json.dumps(audit_actions(ctx))
    assert secret not in blob


def test_run_tokenleak_clean_body_records_no_finding(tmp_path) -> None:
    cap = write_capture(tmp_path)
    http = FakeReplayHttp({("POST", CAPTURE_URL): ok(CAPTURE_URL, 200)})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    SessionRpcPlugin(http=http, modes=["tokenleak"], delay_sec=0).run([cap], ctx)
    assert findings(ctx) == []


def test_run_tokenleak_anonymous_protojson_sid_records_candidate(tmp_path) -> None:
    """chooseServer-style protojson body: the CANDIDATE sid is flagged.
    The value itself must stay out of every record the module writes."""
    cap = write_capture(tmp_path)
    sid = "YyxpmNhnUjR3s1test123XyZab9W2qLm4CdEfGHiJ5K"
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): HttpResponse(
                status=200,
                url=CAPTURE_URL,
                body="[[" + json.dumps(sid) + ", 3, 10000]]",
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = SessionRpcPlugin(http=http, modes=["tokenleak"], delay_sec=0).run([cap], ctx)
    fs = findings(ctx)
    assert len(fs) == 1
    assert "gsessionid-candidate" in fs[0]["evidence"]["token_patterns"]
    assert sid not in json.dumps(out) + json.dumps(fs)


# ---------- configurable auth surface --------------------------------------
#
# The deltas stripped an Authorization header (the Google shape). Meta web RPC
# authenticates with cookies + fb_dtsg (in the body) and x-csrftoken, so
# `authstrip` on a Meta capture would be a no-op. Which headers and body fields
# count as the auth surface is now configurable; defaults are unchanged.


def _meta_capture() -> Capture:
    return Capture(
        url="https://www.facebook.com/api/graphql/",
        method="POST",
        headers={
            "Cookie": "c_user=1; xs=fake",
            "X-Fb-Friendly-Name": "ComposerStoryCreateMutation",
            "X-Csrftoken": "tok",
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://www.facebook.com",
        },
        body="av=1&fb_dtsg=abc&variables=%7B%7D",
    )


def test_authstrip_default_leaves_a_non_authorization_csrf_header() -> None:
    pre = build_request(_meta_capture(), "authstrip", DEFAULT_EVIL_ORIGIN)
    assert "X-Csrftoken" in pre.headers  # default only strips Authorization
    assert "Cookie" in pre.headers


def test_authstrip_strips_configured_auth_headers() -> None:
    pre = build_request(
        _meta_capture(), "authstrip", DEFAULT_EVIL_ORIGIN, auth_headers=["x-csrftoken"]
    )
    assert "X-Csrftoken" not in pre.headers
    assert "Cookie" in pre.headers  # SameSite=None attacker keeps the cookie
    assert pre.headers["Origin"] == "https://www.facebook.com"


def test_attacker_and_orignull_strip_configured_auth_headers() -> None:
    for mode in ("attacker", "orignull"):
        pre = build_request(
            _meta_capture(), mode, DEFAULT_EVIL_ORIGIN, auth_headers=["x-csrftoken"]
        )
        assert "X-Csrftoken" not in pre.headers


def test_body_fields_are_stripped_from_urlencoded_body() -> None:
    pre = build_request(
        _meta_capture(), "authstrip", DEFAULT_EVIL_ORIGIN, auth_body_fields=["fb_dtsg"]
    )
    assert "fb_dtsg" not in pre.body
    assert "av=1" in pre.body
    assert "variables=%7B%7D" in pre.body


def test_body_field_strip_is_a_noop_on_non_urlencoded_body() -> None:
    cap = Capture(url=CAPTURE_URL, method="POST", headers={}, body='{"a":1}')
    pre = build_request(
        cap, "attacker", DEFAULT_EVIL_ORIGIN, auth_body_fields=["fb_dtsg"]
    )
    assert pre.body == '{"a":1}'


def test_simple_mode_also_drops_configured_body_fields() -> None:
    pre = build_request(
        _meta_capture(), "simple", DEFAULT_EVIL_ORIGIN, auth_body_fields=["fb_dtsg"]
    )
    assert "fb_dtsg" not in pre.body
    assert pre.headers["Content-Type"] == "text/plain"


def test_config_auth_surface_reaches_the_plugin(tmp_path) -> None:
    from saber.core.config import load_config

    cfgfile = tmp_path / "eng.yaml"
    cfgfile.write_text(
        "modules:\n"
        "  sessionrpc:\n"
        '    auth_headers: ["x-csrftoken"]\n'
        '    auth_body_fields: ["fb_dtsg"]\n',
        encoding="utf-8",
    )
    cfg = load_config(cfgfile)
    assert cfg.sessionrpc_auth_headers == ["x-csrftoken"]
    assert cfg.sessionrpc_auth_body_fields == ["fb_dtsg"]
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    plugin = SessionRpcPlugin()
    plugin._apply_config(ctx)
    assert plugin.auth_headers == ["x-csrftoken"]
    assert plugin.auth_body_fields == ["fb_dtsg"]


def test_auth_surface_defaults_preserve_google_chain() -> None:
    from saber.core.config import load_config

    cfg = load_config(None)
    assert cfg.sessionrpc_auth_headers == ["authorization"]
    assert cfg.sessionrpc_auth_body_fields == []


# ---------- error-envelope awareness (status is not enough) ----------------
#
# /api/graphql/ answers HTTP 200 even when the body is an error envelope
# ("errors", no "data"). Classifying from status alone flagged a Meta replay
# as `csrf_executable` on nothing but a 200 (field: valid, attacker and
# attacker_nocookie all returned 200 with errors; the verbatim replay itself
# had failed). The body is read ONLY to derive booleans — never recorded.


def test_body_proof_reads_data_as_execution() -> None:
    from saber.plugins.sessionrpc import body_execution_proof

    assert body_execution_proof('{"data":{"node":{"id":"1"}}}') is True
    # a GraphQL partial success still carries data
    assert body_execution_proof('{"data":null,"errors":[{"message":"x"}]}') is True


def test_body_proof_reads_an_error_envelope_as_rejection() -> None:
    from saber.plugins.sessionrpc import body_execution_proof

    assert body_execution_proof('{"errors":[{"message":"x"}]}') is False
    # the exact Meta shape: errorSummary, no data, still HTTP 200
    assert (
        body_execution_proof('{"error":1357004,"errorSummary":"Maaf, ada masalah"}')
        is False
    )


def test_body_proof_is_none_for_binary_and_nonjson_bodies() -> None:
    from saber.plugins.sessionrpc import body_execution_proof

    assert body_execution_proof("") is None
    assert body_execution_proof("<html>403</html>") is None
    # an undecoded zstd body (replacement chars) is unreadable, NOT a success
    assert body_execution_proof("(\ufffd/\ufffd\x00X\x04\x06\x002\ufffd") is None


def test_classify_attacker_with_rejection_proof_is_not_executable() -> None:
    c = classify("attacker", 200, {}, DEFAULT_EVIL_ORIGIN, "POST", [], False, True)
    assert c.csrf_executable is False
    assert c.cookie_only_auth is False
    assert c.auth_enforced is True  # the server rejected it
    assert c.error_envelope is True


def test_classify_attacker_with_unknown_proof_is_unconfirmed_not_executable() -> None:
    """An unreadable body must never be fabricated into execution."""
    c = classify("attacker", 200, {}, DEFAULT_EVIL_ORIGIN, "POST", [], None, True)
    assert c.csrf_executable is False
    assert c.execution_unconfirmed is True


def test_classify_attacker_with_success_proof_is_executable() -> None:
    c = classify("attacker", 200, {}, DEFAULT_EVIL_ORIGIN, "POST", [], True, True)
    assert c.csrf_executable is True


def test_classify_default_keeps_status_only_behaviour() -> None:
    """Without require_proof the verdict stays status-only (the Google chain)."""
    c = classify("attacker", 200, {}, DEFAULT_EVIL_ORIGIN, "POST", [])
    assert c.csrf_executable is True


def test_error_envelope_detection_forces_identity_and_suppresses_csrf(tmp_path) -> None:
    """End to end: with detection on, the replay asks for an uncompressed body
    and a 200-with-errors mints no CSRF finding."""
    from saber.core.http import HttpResponse

    cap = write_capture(tmp_path)
    http = FakeReplayHttp(
        {
            ("POST", CAPTURE_URL): HttpResponse(
                status=200,
                url=CAPTURE_URL,
                body='{"error":1357004,"errorSummary":"Maaf, ada masalah"}',
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = SessionRpcPlugin(
        http=http, modes=["attacker"], delay_sec=0, detect_error_envelope=True
    ).run([cap], ctx)

    assert http.calls[0]["headers"].get("Accept-Encoding") == "identity"
    assert out["results"][0]["classification"]["csrf_executable"] is False
    assert out["results"][0]["classification"]["error_envelope"] is True
    assert not any("execution" in f["title"].lower() for f in findings(ctx))


def test_config_error_envelope_flag_reaches_the_plugin(tmp_path) -> None:
    from saber.core.config import load_config

    cfgfile = tmp_path / "eng.yaml"
    cfgfile.write_text(
        "modules:\n  sessionrpc:\n    detect_error_envelope: true\n",
        encoding="utf-8",
    )
    cfg = load_config(cfgfile)
    assert cfg.sessionrpc_detect_error_envelope is True
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    plugin = SessionRpcPlugin()
    plugin._apply_config(ctx)
    assert plugin.detect_error_envelope is True
    assert load_config(None).sessionrpc_detect_error_envelope is False
