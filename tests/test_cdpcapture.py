"""CdpCapture plugin tests — fully hermetic (FakeWire, zero browser, zero network).

Born from the Google VRP engagement (Fase 7, Tahap 1, Nov 2026): the capture
workflow was a scratch script that had to be re-run because a CDP event race
silently dropped the Cookie header from one capture (ogads-pa). These tests
pin the workflow contract that made the re-capture decisive:

- a replayable AUTHENTICATED request = https + mutating verb + Authorization
  header (preflight OPTIONS, GETs, http URLs are never captured)
- when Network.requestWillBeSentExtraInfo does not merge (known CDP race),
  the Cookie header is SYNTHESIZED from Network.getAllCookies with browser
  cookie-domain matching (domain-tree for dot-prefixed cookies)
- the extraInfo cookie always WINS over synthesis (no silent overwrite)
- captures are written ONLY to an explicitly configured outdir (never a
  repo/CWD default — capture files contain live session cookies)
- every captured URL must pass the scope gate before it is written
- dry-run plans without ever connecting to a browser
- output format round-trips: sessionrpc.parse_curl reads our captures back
"""

from __future__ import annotations

from pathlib import Path

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.plugin import ModuleContext
from saber.core.scope import Scope, ScopeGate
from saber.plugins.cdpcapture import (
    CdpCapturePlugin,
    build_curl,
    cookie_matches,
    host_matches,
    is_replayable_auth_request,
    synthesize_cookie,
)
from saber.plugins.sessionrpc import parse_curl


# ---------- fakes ----------


def stub_resolver(host: str) -> list[str]:
    if host == "wing.com" or host.endswith(".wing.com"):
        return ["203.0.113.7"]
    return []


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


PAGE = "https://www.wing.com/"
CAPTURE_URL = "https://api.wing.com/$rpc/demo.Service/Run"


def ev_request(
    rid: str,
    url: str,
    method: str = "POST",
    headers: dict | None = None,
    post: str | None = None,
) -> dict:
    return {
        "method": "Network.requestWillBeSent",
        "params": {
            "requestId": rid,
            "request": {
                "url": url,
                "method": method,
                "headers": headers or {},
                "postData": post,
            },
        },
    }


def ev_extra(rid: str, headers: dict) -> dict:
    return {
        "method": "Network.requestWillBeSentExtraInfo",
        "params": {"requestId": rid, "headers": headers},
    }


def ev_response(rid: str, status: int) -> dict:
    return {
        "method": "Network.responseReceived",
        "params": {"requestId": rid, "response": {"status": status}},
    }


class FakeWire:
    """Deterministic stand-in for a live CDP session."""

    def __init__(self, commands: dict | None = None) -> None:
        self._commands = dict(commands or {})
        self._chunks: list[list[dict]] = []
        self.calls: list[tuple] = []

    def queue(self, *events: dict) -> "FakeWire":
        self._chunks.append(list(events))
        return self

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict:
        self.calls.append((method, params))
        if method == "Network.getRequestPostData":
            rid = (params or {}).get("requestId")
            return {"postData": self._commands.get(f"postData:{rid}", "")}
        return dict(self._commands.get(method, {}))

    def drain(self, seconds: float) -> list[dict]:
        if self._chunks:
            return self._chunks.pop(0)
        return []


def plugin_with(
    wire: FakeWire,
    tmp_path: Path,
    outdir: str | None = None,
    **kw,
) -> CdpCapturePlugin:
    defaults = dict(
        wire=wire,
        pages=[PAGE],
        host_patterns=["*.wing.com"],
        login_cookie="SID",
        login_domain="wing.com",
        login_timeout=5,
        capture_timeout=0.05,
        max_captures=12,
    )
    defaults.update(kw)
    if outdir is not None:
        defaults["outdir"] = outdir
    return CdpCapturePlugin(**defaults)


def run_ok(
    plugin: CdpCapturePlugin, ctx: ModuleContext, targets: list[str] | None = None
):
    return plugin.run(targets if targets is not None else [PAGE], ctx)


# ---------- pure helpers ----------


def test_host_matches_wildcard_and_exact() -> None:
    assert host_matches("api.wing.com", "*.wing.com")
    assert host_matches("a.b.wing.com", "*.wing.com")
    assert not host_matches("wing.com", "*.wing.com")  # wildcard = subdomains only
    assert not host_matches("evil.example", "*.wing.com")
    assert host_matches("api.wing.com", "api.wing.com")
    assert not host_matches("x.api.wing.com", "api.wing.com")


def test_is_replayable_auth_request() -> None:
    assert is_replayable_auth_request("POST", CAPTURE_URL, {"Authorization": "x"})
    assert is_replayable_auth_request("PUT", CAPTURE_URL, {"authorization": "x"})
    assert not is_replayable_auth_request(
        "OPTIONS", CAPTURE_URL, {"Authorization": "x"}
    )
    assert not is_replayable_auth_request("GET", CAPTURE_URL, {"Authorization": "x"})
    assert not is_replayable_auth_request(
        "POST", "http://api.wing.com/r", {"Authorization": "x"}
    )
    assert not is_replayable_auth_request("POST", CAPTURE_URL, {"Accept": "*/*"})


def test_cookie_matches_domain_tree_and_host_only() -> None:
    assert cookie_matches("api.wing.com", {"domain": ".wing.com"})
    assert cookie_matches("wing.com", {"domain": ".wing.com"})
    assert not cookie_matches("api.example", {"domain": ".wing.com"})
    assert cookie_matches("api.wing.com", {"domain": "api.wing.com"})
    assert not cookie_matches("wing.com", {"domain": "api.wing.com"})
    assert not cookie_matches("api.wing.com", {"domain": ""})


def test_synthesize_cookie_only_matching_domain() -> None:
    cookies = [
        {"name": "SID", "value": "v1", "domain": ".wing.com"},
        {"name": "OTHER", "value": "v2", "domain": ".example"},
        {"name": "", "value": "v3", "domain": ".wing.com"},
    ]
    out = synthesize_cookie(cookies, CAPTURE_URL)
    assert out == "SID=v1"


# ---------- plugin: dry run ----------


def test_dry_run_plans_without_touching_the_browser(tmp_path) -> None:
    class ExplodingWire(FakeWire):
        def command(self, *a, **k):
            raise AssertionError("dry-run must never talk to the browser")

    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    plugin = plugin_with(ExplodingWire(), tmp_path, outdir=str(tmp_path / "caps"))
    out = run_ok(plugin, ctx)
    assert out["error"] == ""
    assert [r["page"] for r in out["results"]] == [PAGE]
    assert all(r["dry_run"] for r in out["results"])


def test_dry_run_refuses_without_outdir(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    plugin = plugin_with(FakeWire(), tmp_path)  # outdir default "" = fail-closed
    out = run_ok(plugin, ctx)
    assert out["results"] == []
    assert "outdir" in out["error"]
    assert "cdpcapture.outdir_missing" in audit_actions(ctx)


def test_no_pages_configured_is_an_error(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    plugin = CdpCapturePlugin(
        wire=FakeWire(), host_patterns=["*.wing.com"], outdir=str(tmp_path / "caps")
    )
    out = plugin.run([], ctx)
    assert out["results"] == []
    assert "page" in out["error"].lower()


# ---------- plugin: live capture (fake wire) ----------


def test_login_not_detected_is_an_error_not_a_capture(tmp_path) -> None:
    wire = FakeWire(commands={"Network.getAllCookies": {"cookies": []}})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps"), login_timeout=0)
    out = run_ok(plugin, ctx)
    assert out["results"] == []
    assert "login" in out["error"].lower()
    assert "cdpcapture.login_timeout" in audit_actions(ctx)
    assert not (tmp_path / "caps").exists()


def test_captures_replayable_authenticated_request(tmp_path) -> None:
    caps = tmp_path / "caps"
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    ).queue(
        ev_request(
            "r1",
            CAPTURE_URL,
            "POST",
            {"Authorization": "hash", "Content-Type": "application/json"},
            "[1]",
        ),
        ev_response("r1", 200),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run_ok(plugin_with(wire, tmp_path, outdir=str(caps)), ctx)
    files = list(caps.glob("*.sh"))
    assert len(files) == 1
    rec = parse_curl(files[0].read_text(encoding="utf-8"))
    assert rec is not None
    assert rec.url == CAPTURE_URL
    assert rec.method == "POST"
    assert rec.headers["Authorization"] == "hash"
    assert "sessionrpc" not in out["module"]
    assert out["captures"] == 1
    assert "cdpcapture.capture" in audit_actions(ctx)


def test_synthesizes_cookie_when_extra_info_race_drops_it(tmp_path) -> None:
    """The ogads-pa field lesson: extraInfo can fail to merge; the capture
    must still leave the forge with a full cookie header."""
    caps = tmp_path / "caps"
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [
                    {"name": "SID", "value": "synth-sid", "domain": ".wing.com"},
                    {"name": "SAPISID", "value": "synth-sapi", "domain": ".wing.com"},
                ]
            }
        }
    ).queue(
        ev_request("r1", CAPTURE_URL, "POST", {"Authorization": "hash"}, "[1]"),
        ev_response("r1", 200),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run_ok(plugin_with(wire, tmp_path, outdir=str(caps)), ctx)
    cap = list(caps.glob("*.sh"))[0].read_text(encoding="utf-8")
    assert "Cookie: SID=synth-sid; SAPISID=synth-sapi" in cap
    fs = ctx.evidence.all_findings()
    assert fs[0]["evidence"]["cookie_source"] == "synthesized"


def test_extra_info_cookie_wins_over_synthesis(tmp_path) -> None:
    caps = tmp_path / "caps"
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [
                    {"name": "SID", "value": "synth-value", "domain": ".wing.com"}
                ]
            }
        }
    ).queue(
        ev_request("r1", CAPTURE_URL, "POST", {"Authorization": "hash"}, "[1]"),
        ev_extra("r1", {"Cookie": "SID=extra-value"}),
        ev_response("r1", 200),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run_ok(plugin_with(wire, tmp_path, outdir=str(caps)), ctx)
    cap = list(caps.glob("*.sh"))[0].read_text(encoding="utf-8")
    assert "Cookie: SID=extra-value" in cap
    assert "synth-value" not in cap
    assert ctx.evidence.all_findings()[0]["evidence"]["cookie_source"] == "extra_info"


def test_skips_out_of_scope_capture_url(tmp_path) -> None:
    # host_patterns is a capture-intent filter, NOT a security boundary:
    # a URL can match the pattern yet be denied by the engagement scope.
    # The scope gate is the final authority before any file is written.
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    ).queue(
        ev_request(
            "r1",
            "https://other.wing.com/$rpc/x/Run",
            "POST",
            {"Authorization": "h"},
            "[1]",
        ),
        ev_response("r1", 200),
    )
    ctx = make_ctx(tmp_path, ["api.wing.com"])  # scope: api.wing.com only
    out = run_ok(plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps")), ctx)
    assert out["captures"] == 0
    assert "target.skipped" in audit_actions(ctx)
    assert not (tmp_path / "caps").exists() or not list(
        (tmp_path / "caps").glob("*.sh")
    )


def test_skips_non_matching_host_and_non_replayable_requests(tmp_path) -> None:
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    ).queue(
        # wrong host (not in host_patterns)
        ev_request(
            "r1",
            "https://other.example/$rpc/x/Run",
            "POST",
            {"Authorization": "h"},
            "[1]",
        ),
        # GET: not replayable
        ev_request(
            "r2", "https://api.wing.com/$rpc/x/Run", "GET", {"Authorization": "h"}
        ),
        # preflight OPTIONS: never carries credentials
        ev_request(
            "r3", "https://api.wing.com/$rpc/x/Run", "OPTIONS", {"Authorization": "h"}
        ),
        # no auth header: not an authenticated request
        ev_request(
            "r4", "https://api.wing.com/$rpc/x/Run", "POST", {"Accept": "*/*"}, "[1]"
        ),
        ev_response("r1", 200),
        ev_response("r2", 200),
        ev_response("r3", 200),
        ev_response("r4", 200),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run_ok(plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps")), ctx)
    assert out["captures"] == 0


def test_max_captures_budget_stops_collection(tmp_path) -> None:
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    ).queue(
        ev_request(
            "r1", "https://a.wing.com/$rpc/s/One", "POST", {"Authorization": "h"}, "[1]"
        ),
        ev_request(
            "r2", "https://b.wing.com/$rpc/s/Two", "POST", {"Authorization": "h"}, "[2]"
        ),
        ev_request(
            "r3",
            "https://c.wing.com/$rpc/s/Three",
            "POST",
            {"Authorization": "h"},
            "[3]",
        ),
        ev_response("r1", 200),
        ev_response("r2", 200),
        ev_response("r3", 200),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps"), max_captures=2)
    out = run_ok(plugin, ctx)
    assert out["captures"] == 2
    assert "cdpcapture.budget_reached" in audit_actions(ctx)
    assert len(list((tmp_path / "caps").glob("*.sh"))) == 2


def test_finding_evidence_carries_no_secret_values(tmp_path) -> None:
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    ).queue(
        ev_request(
            "r1",
            CAPTURE_URL,
            "POST",
            {"Authorization": "SECRET-HASH-VALUE", "Cookie": "SID=SECRET-SESSION"},
            "[1]",
        ),
        ev_response("r1", 200),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run_ok(plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps")), ctx)
    fs = ctx.evidence.all_findings()
    assert len(fs) == 1
    blob = str(fs[0]["evidence"])
    assert "SECRET-HASH-VALUE" not in blob
    assert "SECRET-SESSION" not in blob
    assert fs[0]["severity"] == "info"
    assert "capture" in fs[0]["title"].lower()


def test_bare_host_target_becomes_https_page(tmp_path) -> None:
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps"))
    out = plugin.run(["www.wing.com"], ctx)
    navs = [c for c in wire.calls if c[0] == "Page.navigate"]
    assert navs == [("Page.navigate", {"url": "https://www.wing.com"})]
    assert out["error"] == ""


# ---------- config ----------


def test_config_fills_unset_values(tmp_path) -> None:
    ctx = make_ctx(
        tmp_path,
        ["*.wing.com"],
        config=GuardrailConfig(
            cdpcapture_pages=["https://cfg.wing.com/"],
            cdpcapture_host_patterns=["*.cfg.wing.com"],
            cdpcapture_cdp_port=9224,
            cdpcapture_login_cookie="SID",
            cdpcapture_login_domain="cfg.wing.com",
            cdpcapture_login_timeout=3,
            cdpcapture_capture_timeout=1,
            cdpcapture_max_captures=5,
            cdpcapture_outdir="C:\\caps",
        ),
    )
    plugin = CdpCapturePlugin()
    plugin._apply_config(ctx)
    assert plugin.pages == ["https://cfg.wing.com/"]
    assert plugin.host_patterns == ["*.cfg.wing.com"]
    assert plugin.port == 9224
    assert plugin.login_cookie == "SID"
    assert plugin.login_domain == "cfg.wing.com"
    assert plugin.login_timeout == 3
    assert plugin.capture_timeout == 1
    assert plugin.max_captures == 5
    assert plugin.outdir == "C:\\caps"


def test_explicit_constructor_values_beat_config(tmp_path) -> None:
    ctx = make_ctx(
        tmp_path, ["*.wing.com"], config=GuardrailConfig(cdpcapture_max_captures=5)
    )
    plugin = CdpCapturePlugin(max_captures=99)
    plugin._apply_config(ctx)
    assert plugin.max_captures == 99


def test_config_end_to_end_prefixed_bare_and_bare_wins(tmp_path) -> None:
    """saber.yaml.example documents modules.cdpcapture.cdpcapture_*;
    load_config must accept the prefixed form as well as the bare one
    (bare wins when both). Regression guard per the config-yaml-silent-ignore
    lesson: parsing without wiring to the constructor is a silent ignore.
    """
    from saber.core.config import load_config

    prefixed = tmp_path / "prefixed.yaml"
    prefixed.write_text(
        "modules:\n"
        "  cdpcapture:\n"
        "    cdpcapture_cdp_port: 9224\n"
        "    cdpcapture_login_timeout: 9\n"
        "    cdpcapture_max_captures: 33\n"
        '    cdpcapture_outdir: "C:\\\\caps"\n',
        encoding="utf-8",
    )
    cfg = load_config(prefixed)
    assert cfg.cdpcapture_cdp_port == 9224
    assert cfg.cdpcapture_login_timeout == 9
    assert cfg.cdpcapture_max_captures == 33
    assert cfg.cdpcapture_outdir == "C:\\caps"

    bare = tmp_path / "bare.yaml"
    bare.write_text(
        "modules:\n"
        "  cdpcapture:\n"
        "    cdp_port: 9225\n"
        "    login_timeout: 4\n"
        "    max_captures: 12\n",
        encoding="utf-8",
    )
    cfg = load_config(bare)
    assert cfg.cdpcapture_cdp_port == 9225
    assert cfg.cdpcapture_login_timeout == 4
    assert cfg.cdpcapture_max_captures == 12

    both = tmp_path / "both.yaml"
    both.write_text(
        "modules:\n  cdpcapture:\n    max_captures: 3\n"
        "    cdpcapture_max_captures: 9\n",
        encoding="utf-8",
    )
    assert load_config(both).cdpcapture_max_captures == 3


def test_config_round_trips_into_plugin_defaults(tmp_path) -> None:
    """Full chain load_config -> _apply_config (the config contract the
    CLI relies on): every documented key reaches the plugin."""
    from saber.core.config import load_config

    cfgfile = tmp_path / "eng.yaml"
    cfgfile.write_text(
        "modules:\n"
        "  cdpcapture:\n"
        '    pages: ["https://a.wing.com/", "https://b.wing.com/"]\n'
        '    host_patterns: ["*.a.wing.com"]\n'
        "    login_cookie: SID\n"
        "    login_domain: a.wing.com\n"
        "    capture_timeout: 7\n",
        encoding="utf-8",
    )
    ctx = make_ctx(tmp_path, ["*.a.wing.com"], config=load_config(cfgfile))
    plugin = CdpCapturePlugin()
    plugin._apply_config(ctx)
    assert plugin.pages == ["https://a.wing.com/", "https://b.wing.com/"]
    assert plugin.host_patterns == ["*.a.wing.com"]
    assert plugin.login_cookie == "SID"
    assert plugin.login_domain == "a.wing.com"
    assert plugin.capture_timeout == 7


# ---------- option: refresh_storage (re-trigger first-visit RPCs) ----------


def test_refresh_storage_clears_origin_state_but_never_cookies(tmp_path) -> None:
    """Field lesson from the VRP widening (13 Nov): authenticated clients6
    RPCs are one-shot per profile state; plain re-navigation yields ZERO
    captures because service workers / cache / page storage hold the
    one-shot flags. refresh_storage clears origin state (SW, cache,
    page storage) per page — cookies are NEVER cleared (no re-login)."""
    calls: list[tuple] = []

    class RecordingWire(FakeWire):
        def command(self, method, params=None, timeout=10.0):
            calls.append((method, params))
            if method == "Network.getRequestPostData":
                return {"postData": ""}
            if method == "Storage.clearDataForOrigin":
                return {}
            return dict(self._commands.get(method, {}))

    wire = RecordingWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin = plugin_with(
        wire,
        tmp_path,
        outdir=str(tmp_path / "caps"),
        refresh_storage=True,
    )
    run_ok(plugin, ctx)
    clears = [c for c in calls if c[0] == "Storage.clearDataForOrigin"]
    assert len(clears) == 1  # one per page
    origin = clears[0][1]["origin"]
    assert origin == "https://www.wing.com"
    types = clears[0][1]["storageTypes"]
    assert "cookies" not in types.split(",")
    assert "service_workers" in types.split(",")
    assert "cache_storage" in types.split(",")
    # page storage reset keeps the login cookie intact
    login_clears = [c for c in clears if "cookies" in c[1]["storageTypes"]]
    assert login_clears == []


def test_refresh_storage_off_by_default_no_clear_calls(tmp_path) -> None:
    calls: list[tuple] = []

    class RecordingWire(FakeWire):
        def command(self, method, params=None, timeout=10.0):
            calls.append((method, params))
            return dict(self._commands.get(method, {}))

    wire = RecordingWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run_ok(plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps")), ctx)
    assert not any(c[0] == "Storage.clearDataForOrigin" for c in calls)


def test_refresh_storage_config_fills_unset(tmp_path) -> None:
    ctx = make_ctx(
        tmp_path,
        ["*.wing.com"],
        config=GuardrailConfig(cdpcapture_refresh_storage=True),
    )
    plugin = CdpCapturePlugin()
    plugin._apply_config(ctx)
    assert plugin.refresh_storage is True


def test_refresh_storage_explicit_off_beats_config(tmp_path) -> None:
    ctx = make_ctx(
        tmp_path,
        ["*.wing.com"],
        config=GuardrailConfig(cdpcapture_refresh_storage=True),
    )
    plugin = CdpCapturePlugin(refresh_storage=False)
    plugin._apply_config(ctx)
    assert plugin.refresh_storage is False


# ---------- registry ----------


def test_registered_in_registry() -> None:
    import saber.plugins.cdpcapture  # noqa: F401 — registration side effect

    from saber.core.registry import registry

    assert "cdpcapture" in registry.names()
    assert registry.get("cdpcapture").risk_level == "active"


# ---------- output format ----------


def test_build_curl_roundtrips_through_sessionrpc_parser() -> None:
    rec = {
        "url": CAPTURE_URL,
        "method": "PUT",
        "headers": {"Authorization": "h", "Content-Type": "application/json"},
        "postData": "[42]",
    }
    text = build_curl(rec)
    cap = parse_curl(text)
    assert cap is not None
    assert cap.url == CAPTURE_URL
    assert cap.method == "PUT"
    assert cap.body == "[42]"
    assert cap.headers["Authorization"] == "h"


# ---------- configurable auth signal ---------------------------------------
#
# The replayability signal was hard-coded to an Authorization header (the
# Google SAPISIDHASH shape). Meta web RPC (www.facebook.com/api/graphql)
# authenticates with cookies + fb_dtsg and carries NO Authorization header,
# so that whole surface would be invisible to the collector. The signal is
# now configurable; the default keeps the Google chain byte-for-byte.


def test_auth_signal_defaults_to_authorization_header() -> None:
    assert is_replayable_auth_request("POST", CAPTURE_URL, {"Authorization": "x"})
    assert not is_replayable_auth_request(
        "POST", CAPTURE_URL, {"X-Fb-Friendly-Name": "x", "Cookie": "c_user=1"}
    )


def test_auth_signal_can_be_reconfigured_for_a_cookie_csrf_api() -> None:
    hs = {"X-Fb-Friendly-Name": "ComposerStoryCreateMutation", "Cookie": "c_user=1"}
    assert is_replayable_auth_request(
        "POST", CAPTURE_URL, hs, auth_headers=["x-fb-friendly-name"]
    )
    # https + mutating verb gates still apply
    assert not is_replayable_auth_request(
        "GET", CAPTURE_URL, hs, auth_headers=["x-fb-friendly-name"]
    )


def test_auth_signal_accepts_several_header_names_case_insensitively() -> None:
    assert is_replayable_auth_request(
        "POST",
        CAPTURE_URL,
        {"X-Csrftoken": "t"},
        auth_headers=["Authorization", "X-CSRFToken"],
    )


def test_collect_uses_configured_auth_signal() -> None:
    from saber.plugins.cdpcapture import CdpCaptureCore

    core = CdpCaptureCore()
    core.on_event(
        {
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "1",
                "request": {
                    "url": "https://api.wing.com/api/graphql/",
                    "method": "POST",
                    "headers": {"X-Fb-Friendly-Name": "X"},
                },
            },
        }
    )
    assert core.collect(["api.wing.com"], 5, []) == []
    out = core.collect(["api.wing.com"], 5, [], auth_headers=["x-fb-friendly-name"])
    assert [r.url for r in out] == ["https://api.wing.com/api/graphql/"]


def test_config_auth_headers_reach_the_plugin(tmp_path) -> None:
    from saber.core.config import load_config

    cfgfile = tmp_path / "eng.yaml"
    cfgfile.write_text(
        'modules:\n  cdpcapture:\n    auth_headers: ["x-fb-friendly-name"]\n',
        encoding="utf-8",
    )
    cfg = load_config(cfgfile)
    assert cfg.cdpcapture_auth_headers == ["x-fb-friendly-name"]
    ctx = make_ctx(tmp_path, ["api.wing.com"], config=cfg)
    plugin = CdpCapturePlugin()
    plugin._apply_config(ctx)
    assert plugin.auth_headers == ["x-fb-friendly-name"]


def test_auth_headers_default_is_authorization() -> None:
    from saber.core.config import load_config

    assert load_config(None).cdpcapture_auth_headers == ["authorization"]


# ---------- out-of-order CDP events (faithful capture) ---------------------
#
# CDP gives no ordering guarantee between requestWillBeSent and
# requestWillBeSentExtraInfo ("there is no guarantee whether ... will be
# fired first"). Measured on the Meta engagement: 14 of 67 extraInfo events
# arrived FIRST. The collector dropped those (record not created yet), losing
# the network-stack headers — Origin, Sec-Fetch-*, Accept — so every capture
# replayed as a foreign request: the verbatim replay failed live ("Permintaan
# Anda tidak dapat diproses") until those headers were restored by hand.
# 67 events, 38 carried a cookie: the drop silently forced cookie synthesis.


def test_extra_info_arriving_before_the_request_is_not_lost() -> None:
    from saber.plugins.cdpcapture import CdpCaptureCore

    core = CdpCaptureCore()
    core.on_event(ev_extra("r1", {"Cookie": "c=1", "Sec-Fetch-Site": "same-origin"}))
    core.on_event(ev_request("r1", "https://api.wing.com/x", "POST", {"Accept": "*/*"}))

    rec = core.records["r1"]
    assert rec.headers["Cookie"] == "c=1"
    assert rec.headers["Sec-Fetch-Site"] == "same-origin"
    assert rec.headers["Accept"] == "*/*"
    assert rec.extra_cookie is True


def test_response_arriving_before_the_request_is_not_lost() -> None:
    from saber.plugins.cdpcapture import CdpCaptureCore

    core = CdpCaptureCore()
    core.on_event(ev_response("r1", 200))
    core.on_event(ev_request("r1", "https://api.wing.com/x", "POST", {}))

    assert core.records["r1"].status == 200


def test_extra_info_header_wins_case_insensitively() -> None:
    """requestWillBeSent and extraInfo use different casing; a naive update
    leaves both (`Content-Type` AND `content-type`). The network-stack
    (extraInfo) value is the final one the browser sent, so it must win and
    the duplicate must go."""
    from saber.plugins.cdpcapture import CdpCaptureCore

    core = CdpCaptureCore()
    core.on_event(
        ev_request("r1", "https://api.wing.com/x", "POST", {"Content-Type": "a"})
    )
    core.on_event(ev_extra("r1", {"content-type": "b"}))

    rec = core.records["r1"]
    assert [k for k in rec.headers if k.lower() == "content-type"] == ["content-type"]
    assert rec.headers["content-type"] == "b"


def test_collect_keeps_a_cookie_from_an_out_of_order_extra_info() -> None:
    from saber.plugins.cdpcapture import CdpCaptureCore

    core = CdpCaptureCore()
    core.on_event(ev_extra("r1", {"Cookie": "c=1", "X-Fb-Friendly-Name": "Q"}))
    core.on_event(ev_request("r1", "https://api.wing.com/graphql/", "POST", {}))

    out = core.collect(["api.wing.com"], 5, [], auth_headers=["x-fb-friendly-name"])
    assert len(out) == 1
    assert out[0].extra_cookie is True  # real cookie, not synthesized


# ---------- capture_verbs: opt-in GET capture for read/authorization replay --
#
# cdpcapture shipped mutating-only ("a GET answer cannot be turned into a
# write"). That gate is correct for write-impact hunting, but blind to the
# access-control class: an authenticated GET that carries a resource id is
# exactly what you replay to test authorization/IDOR. Born from the Ping
# Identity AIC engagement (19 Nov 2026), where the enduser SPA reads everything
# through Authorization-bearing GETs (/openidm/managed/alpha_user/<uuid>,
# /iga/governance/...) and the mutating-only gate harvested one endpoint.
# The verb set is now configurable; the DEFAULT keeps mutating-only.


def test_verb_gate_defaults_to_mutating_only() -> None:
    hs = {"authorization": "Bearer x"}
    assert is_replayable_auth_request("POST", CAPTURE_URL, hs)
    assert not is_replayable_auth_request("GET", CAPTURE_URL, hs)


def test_verb_gate_can_opt_into_get_for_read_replay() -> None:
    hs = {"authorization": "Bearer x"}
    assert is_replayable_auth_request("GET", CAPTURE_URL, hs, verbs=["GET", "POST"])
    # the https + auth-header gates still apply to a widened verb set
    assert not is_replayable_auth_request(
        "GET", "http://api.wing.com/x", hs, verbs=["GET"]
    )
    assert not is_replayable_auth_request(
        "GET", CAPTURE_URL, {"accept": "*/*"}, verbs=["GET"]
    )


def test_collect_can_include_get_when_verbs_configured() -> None:
    from saber.plugins.cdpcapture import CdpCaptureCore

    core = CdpCaptureCore()
    core.on_event(
        ev_request("r1", "https://api.wing.com/v1/me", "GET", {"Authorization": "B"})
    )
    core.on_event(
        ev_request("r2", "https://api.wing.com/v1/other", "GET", {"Accept": "*/*"})
    )

    # default: GETs are not harvested
    assert core.collect(["api.wing.com"], 5, []) == []
    # opt-in: the authenticated GET is captured, the unauthenticated one is not
    out = core.collect(["api.wing.com"], 5, [], verbs=["POST", "GET"])
    assert [r.url for r in out] == ["https://api.wing.com/v1/me"]


def test_capture_verbs_default_is_mutating_only() -> None:
    from saber.core.config import load_config

    assert load_config(None).cdpcapture_capture_verbs == [
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
    ]


def test_config_capture_verbs_reach_the_plugin(tmp_path) -> None:
    from saber.core.config import load_config

    cfgfile = tmp_path / "eng.yaml"
    cfgfile.write_text(
        'modules:\n  cdpcapture:\n    capture_verbs: ["POST", "GET"]\n',
        encoding="utf-8",
    )
    cfg = load_config(cfgfile)
    assert cfg.cdpcapture_capture_verbs == ["POST", "GET"]
    ctx = make_ctx(tmp_path, ["api.wing.com"], config=cfg)
    plugin = CdpCapturePlugin()
    plugin._apply_config(ctx)
    assert plugin.capture_verbs == ["POST", "GET"]


# ---------- a vanished POST body must not kill the run ----------------------
#
# Field lesson (Ping Identity AIC, 19 Nov 2026): a captured POST whose body the
# renderer already dropped answers Network.getRequestPostData with
# "No post data available for the request". Raising there aborted the whole
# write loop — the eight captures already written survived, but every capture
# after the offending POST was silently lost. A body-less capture is still
# useful (headers + URL are what sessionrpc replays), so the failure is
# recorded and the budget continues.


def test_a_vanished_post_body_does_not_abort_the_remaining_captures(
    tmp_path,
) -> None:
    caps = tmp_path / "caps"

    class BodylessWire(FakeWire):
        def command(self, method, params=None, timeout=10.0):
            if method == "Network.getRequestPostData":
                raise RuntimeError("No post data available for the request")
            return super().command(method, params, timeout)

    wire = BodylessWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    ).queue(
        ev_request("r1", "https://api.wing.com/a", "POST", {"Authorization": "h"}),
        ev_response("r1", 200),
        ev_request(
            "r2", "https://api.wing.com/b", "POST", {"Authorization": "h"}, "x=1"
        ),
        ev_response("r2", 200),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run_ok(plugin_with(wire, tmp_path, outdir=str(caps)), ctx)

    assert out["captures"] == 2
    files = sorted(caps.glob("*.sh"))
    assert len(files) == 2
    urls = {parse_curl(p.read_text(encoding="utf-8")).url for p in files}
    assert urls == {"https://api.wing.com/a", "https://api.wing.com/b"}
    assert "cdpcapture.post_data_unavailable" in audit_actions(ctx)


# ---------- two requests, same path: distinct files, no silent overwrite -----
#
# Field lesson (Ping Identity AIC, 19 Nov 2026): capture_key was host+leaf, so
# /iga/governance/user/<uuid>/tasks?type=request and the same path with
# type=fulfillment produced ONE filename and the second silently overwrote the
# first — the replay library lost a capture and nobody noticed. The key now
# carries a short digest of method + full URL (query included), derived and
# never random, so the same request always maps to the same file.


def test_same_path_with_different_query_never_overwrites(tmp_path) -> None:
    caps = tmp_path / "caps"
    wire = FakeWire(
        commands={
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            }
        }
    ).queue(
        ev_request(
            "r1",
            "https://api.wing.com/tasks?type=request",
            "POST",
            {"Authorization": "h"},
            "a=1",
        ),
        ev_request(
            "r2",
            "https://api.wing.com/tasks?type=fulfillment",
            "POST",
            {"Authorization": "h"},
            "b=2",
        ),
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run_ok(plugin_with(wire, tmp_path, outdir=str(caps)), ctx)

    files = sorted(caps.glob("*.sh"))
    assert out["captures"] == 2
    assert len(files) == 2, "distinct requests must never share a capture file"
    urls = {parse_curl(p.read_text(encoding="utf-8")).url for p in files}
    assert urls == {
        "https://api.wing.com/tasks?type=request",
        "https://api.wing.com/tasks?type=fulfillment",
    }


def test_capture_key_is_stable_across_runs() -> None:
    """The digest is derived from the request, not from a counter or a clock:
    the same request must keep the same file name run after run."""
    from saber.plugins.cdpcapture import capture_key

    url = "https://api.wing.com/tasks?type=request"
    assert capture_key(url, "POST") == capture_key(url, "POST")
    assert capture_key(url, "POST") != capture_key(url, "GET")
    assert capture_key(url, "POST") != capture_key(
        "https://api.wing.com/tasks?type=fulfillment", "POST"
    )


# ---------- a re-navigation to the loaded page must actually reload ----------
#
# Field lesson (Ping Identity AIC, 19 Nov 2026): Page.navigate to the URL the
# tab already shows is a same-document no-op — the SPA does not re-run its data
# loads, so the module reported success with ZERO captures. The operator had to
# hand-nudge the URL (&saber=1) to get a harvest. Reload instead.


def _url_wire(current: str, page: str = PAGE) -> FakeWire:
    return FakeWire(
        commands={
            "Runtime.evaluate": {"result": {"value": current}},
            "Network.getAllCookies": {
                "cookies": [{"name": "SID", "value": "s", "domain": ".wing.com"}]
            },
        }
    ).queue(ev_request("r1", CAPTURE_URL, "POST", {"Authorization": "h"}, "[1]"))


def test_navigating_to_the_loaded_url_reloads_instead(tmp_path) -> None:
    wire = _url_wire(PAGE)
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run_ok(plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps")), ctx)

    methods = [m for (m, _) in wire.calls]
    assert "Page.reload" in methods, "a same-URL target must be reloaded"
    assert methods.index("Page.reload") > methods.index("Page.enable")
    assert "cdpcapture.reload" in audit_actions(ctx)


def test_navigating_elsewhere_still_uses_page_navigate(tmp_path) -> None:
    wire = _url_wire("https://www.wing.com/other")
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    run_ok(plugin_with(wire, tmp_path, outdir=str(tmp_path / "caps")), ctx)

    methods = [m for (m, _) in wire.calls]
    assert "Page.navigate" in methods
    assert "Page.reload" not in methods
