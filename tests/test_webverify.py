"""Webverify plugin tests -- fully hermetic.

FakeHttp answers from an exact URL map, then ordered substring matchers, then
an optional default; unknown URLs are connection failures. `delays` sleeps
before answering so the time-based SQLi clock can be exercised against a real
(short) latency, and the provider can be made to raise instead of answering.
No real connection is ever attempted.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.plugins.webverify import MARKER, WebverifyPlugin, _sub

BASE = "http://in-scope.test"
URL = f"{BASE}/?q=PAYLOAD"
FILE_URL = f"{BASE}/?file=PAYLOAD"

# Baseline and default bodies differ by 7 bytes: under the 50-byte boolean
# threshold, so a quiet parameter never invents a boolean signal.
BASELINE_BODY = "results for ptkprobe (baseline)"
DEFAULT_BODY = "no results for this query"

SQLI_ERROR_BODY = "You have an error in your SQL syntax near '1'' at line 1"
CMDI_KEY = _sub(URL, "; echo ptk${IFS}probe")
CMDI_EXECUTED_BODY = "output: ptk probe done"
CMDI_RAW_BODY = "you typed: ; echo ptk${IFS}probe"
PASSWD_BODY = "root:x:0:0:root:/root:/bin/bash\n"
PHP_FILTER_BODY = base64.b64encode(PASSWD_BODY.encode()).decode()


class FakeHttp:
    """Deterministic HTTP stand-in for every probe family."""

    def __init__(
        self,
        pages: dict[str, tuple[int, str, dict[str, str]]] | None = None,
        matchers: list[tuple[str, tuple[int, str, dict[str, str]]]] | None = None,
        default: tuple[int, str, dict[str, str]] | None = None,
        delays: dict[str, float] | None = None,
    ) -> None:
        self.pages = dict(pages or {})
        self.matchers = list(matchers or [])
        self.default = default
        self.delays = dict(delays or {})
        self.gets: list[tuple[str, bool]] = []
        self.raise_get: bool = False

    def _entry(self, url: str) -> tuple[int, str, dict[str, str]] | None:
        entry = self.pages.get(url)
        if entry is not None:
            return entry
        for key, candidate in self.matchers:
            if key in url:
                return candidate
        return self.default

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.gets.append((url, follow_redirects))
        if self.raise_get:
            raise OSError("get exploded")
        for key, delay in self.delays.items():
            if key in url:
                time.sleep(delay)
                break
        entry = self._entry(url)
        if entry is None:
            return HttpResponse(status=0, url=url, body="", error="connection refused")
        status, body, hdrs = entry
        return HttpResponse(status=status, url=url, body=body, headers=dict(hdrs))

    def post(
        self,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        # webverify only sends GETs; the method exists so the fake satisfies
        # the HttpProvider protocol.
        return self.get(url, headers, timeout, follow_redirects)


def _pages(
    **extra: tuple[int, str, dict[str, str]],
) -> dict[str, tuple[int, str, dict[str, str]]]:
    pages: dict[str, tuple[int, str, dict[str, str]]] = {
        _sub(URL, MARKER): (200, BASELINE_BODY, {}),
    }
    pages.update(extra)
    return pages


def _file_pages(
    **extra: tuple[int, str, dict[str, str]],
) -> dict[str, tuple[int, str, dict[str, str]]]:
    pages: dict[str, tuple[int, str, dict[str, str]]] = {
        _sub(FILE_URL, MARKER): (200, BASELINE_BODY, {}),
    }
    pages.update(extra)
    return pages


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


def _titles(ctx_n: ModuleContext, target: str = URL) -> list[str]:
    return [f["title"] for f in ctx_n.evidence.findings_for(target)]


def _checks(out: dict[str, Any]) -> dict[str, str]:
    return out["results"][0]["checks"]


def _audit_actions(ctx_n: ModuleContext) -> list[str]:
    rows = ctx_n.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


# ---------------------------------------------------------------- dry run


def test_dry_run_never_fetches(ctx: ModuleContext) -> None:
    """dry_run reports intent only -- not a single request goes out."""
    ctx.dry_run = True
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert http.gets == []
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert "webverify.dry_run" in _audit_actions(ctx)


def test_dry_run_audits_intent(ctx: ModuleContext) -> None:
    ctx.dry_run = True
    plugin = WebverifyPlugin(http=FakeHttp(_pages()))
    plugin.run([URL], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='webverify.dry_run'"
    ).fetchall()
    detail = json.loads(rows[0][0])
    assert detail["would_fetch"] == f"{BASE}/?q=ptkprobe"
    assert detail["payloads"] == {
        "sqli": 15,
        "xss": 7,
        "cmdi": 8,
        "lfi": 8,
        "redirect": 4,
    }
    assert detail["max_requests"] == 0


# ---------------------------------------------------------------- scope


def test_out_of_scope_target_is_skipped(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages())
    plugin = WebverifyPlugin(http=http)
    out = plugin.run(["http://out-of-scope.test/?q=PAYLOAD"], ctx)

    assert out["results"] == []
    assert http.gets == []
    actions = _audit_actions(ctx)
    assert "target.skipped" in actions
    assert "webverify.start" not in actions


def test_target_without_placeholder_is_error(ctx: ModuleContext) -> None:
    """A URL without the placeholder cannot be probed; nothing is sent."""
    http = FakeHttp(_pages())
    plugin = WebverifyPlugin(http=http)
    out = plugin.run(["http://in-scope.test/search?q=test"], ctx)

    assert http.gets == []
    assert "error" in out["results"][0]
    assert "PAYLOAD" in out["results"][0]["error"]
    assert "webverify.invalid_target" in _audit_actions(ctx)


def test_target_without_scheme_is_error(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages())
    plugin = WebverifyPlugin(http=http)
    out = plugin.run(["in-scope.test/search?q=PAYLOAD"], ctx)

    assert http.gets == []
    assert "error" in out["results"][0]
    assert "webverify.invalid_target" in _audit_actions(ctx)


# ---------------------------------------------------------------- SQLi


def test_sqli_error_based(ctx: ModuleContext) -> None:
    http = FakeHttp(
        _pages(**{_sub(URL, "'"): (200, SQLI_ERROR_BODY, {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["sqli"] == "error:1"
    assert any("error-based SQL injection" in t for t in _titles(ctx))
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["severity"] == "high"
    assert rows[0]["evidence"]["markers"] == [
        "sql syntax",
        "you have an error in your sql",
    ]
    recs = out["results"][0]["recommendations"]
    assert any("parameterized" in r for r in recs)


def test_sqli_boolean_size_delta(ctx: ModuleContext) -> None:
    """Same status, body grows past the 50-byte heuristic: boolean signal,
    reported low and marked possible -- never an error-based confirmation."""
    http = FakeHttp(
        _pages(**{_sub(URL, "' OR '1'='1"): (200, "W" * 200, {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["sqli"] == "boolean:1"
    assert any("boolean-based" in t for t in _titles(ctx))
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["severity"] == "low"
    assert rows[0]["evidence"]["baseline_bytes"] == len(BASELINE_BODY)


def test_sqli_time_based(ctx: ModuleContext) -> None:
    """Real (short) latency beats a small threshold: all five sleep payloads
    confirm, but the real 4.0s default would never fire on a fast fake."""
    http = FakeHttp(
        _pages(),
        default=(200, DEFAULT_BODY, {}),
        delays={"SLEEP": 0.05, "WAITFOR": 0.05, "pg_sleep": 0.05},
    )
    plugin = WebverifyPlugin(sleep_sec=1, time_threshold=0.02, http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["sqli"] == "time:5"
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["severity"] == "high"
    assert len(rows[0]["evidence"]["delays"]) == 5
    assert all(v >= 0.05 for v in rows[0]["evidence"]["delays"].values())


def test_all_clean_when_parameter_is_safe(ctx: ModuleContext) -> None:
    """Quiet parameter, uniform responses: every family clean, no findings."""
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out) == {
        "sqli": "clean",
        "xss": "clean",
        "cmdi": "clean",
        "lfi": "clean",
        "redirect": "clean",
    }
    assert out["results"][0]["findings"] == []
    assert out["results"][0]["recommendations"] == []
    assert "webverify.done" in _audit_actions(ctx)


# ---------------------------------------------------------------- XSS


def test_xss_unescaped_reflection(ctx: ModuleContext) -> None:
    payload = "<script>alert(1)</script>"
    marked = f"{MARKER}{payload}{MARKER}"
    http = FakeHttp(
        _pages(**{_sub(URL, marked): (200, f"Value: {marked}", {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["xss"] == "unescaped:1"
    assert any("reflected XSS" in t for t in _titles(ctx))
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["severity"] == "high"
    assert rows[0]["evidence"]["payloads"] == [payload]
    assert any("Output-encode" in r for r in out["results"][0]["recommendations"])


def test_xss_encoded_reflection_needs_context(ctx: ModuleContext) -> None:
    """The payload only comes back percent-encoded (or metacharacter-free):
    not a confirmation, but worth a manual context check."""
    payload = "javascript:alert(1)"
    marked = f"{MARKER}{payload}{MARKER}"
    http = FakeHttp(
        _pages(**{_sub(URL, marked): (200, "Value: javascript%3Aalert%281%29", {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["xss"] == "encoded:1"
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["severity"] == "info"
    assert "manual context check" in rows[0]["title"]


def test_xss_no_reflection_skips_payloads(ctx: ModuleContext) -> None:
    """The baseline marker is not reflected at all: zero XSS payload requests
    are sent, because none of them could matter."""
    http = FakeHttp(
        _pages(**{_sub(URL, MARKER): (200, "no marker in this body", {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["xss"] == "no-reflection"
    assert not any("alert" in u for u, _ in http.gets)


# ---------------------------------------------------------------- CMDi


def test_cmdi_executed(ctx: ModuleContext) -> None:
    http = FakeHttp(
        _pages(**{CMDI_KEY: (200, CMDI_EXECUTED_BODY, {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["cmdi"] == "executed:1"
    assert any("command injection" in t for t in _titles(ctx))
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["severity"] == "critical"
    assert rows[0]["evidence"]["payloads"] == ["; echo ptk${IFS}probe"]
    assert any("shell invocations" in r for r in out["results"][0]["recommendations"])


def test_cmdi_raw_reflection_is_not_execution(ctx: ModuleContext) -> None:
    """The literal payload spelling in the body means the app echoed the
    request back -- the shell never ran it. No finding, no crash."""
    http = FakeHttp(
        _pages(**{CMDI_KEY: (200, CMDI_RAW_BODY, {})}), default=(200, DEFAULT_BODY, {})
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["cmdi"] == "clean"
    assert _titles(ctx) == []


# ---------------------------------------------------------------- LFI


def test_lfi_passwd_readable(ctx: ModuleContext) -> None:
    http = FakeHttp(
        _file_pages(
            **{
                _sub(FILE_URL, "../../../../etc/passwd", encode=False): (
                    200,
                    PASSWD_BODY,
                    {},
                )
            }
        ),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([FILE_URL], ctx)

    assert _checks(out) == {
        "sqli": "clean",
        "xss": "clean",
        "cmdi": "clean",
        "lfi": "read:1",
        "redirect": "clean",
    }
    assert any("/etc/passwd (Linux) readable" in t for t in _titles(ctx, FILE_URL))
    rows = ctx.evidence.findings_for(FILE_URL)
    assert rows[0]["severity"] == "high"
    assert rows[0]["evidence"]["payloads"] == ["../../../../etc/passwd"]


def test_lfi_php_filter_wrapped(ctx: ModuleContext) -> None:
    key = _sub(
        FILE_URL,
        "php://filter/convert.base64-encode/resource=/etc/passwd",
        encode=False,
    )
    http = FakeHttp(
        _file_pages(**{key: (200, PHP_FILTER_BODY, {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([FILE_URL], ctx)

    assert _checks(out)["lfi"] == "read:1"
    assert any("(via php://filter)" in t for t in _titles(ctx, FILE_URL))


# ---------------------------------------------------------------- redirect


def test_open_redirect_to_canary_domain(ctx: ModuleContext) -> None:
    http = FakeHttp(
        _pages(),
        matchers=[
            ("evil.example.com", (302, "", {"Location": "https://evil.example.com/"}))
        ],
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["redirect"] == "redirected:4"
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["severity"] == "medium"
    assert rows[0]["evidence"]["locations"] == ["https://evil.example.com/"]
    # The 3xx must be read directly: every canary request disables following.
    canary = [(u, fr) for u, fr in http.gets if "evil.example.com" in u]
    assert len(canary) == 4
    assert all(not fr for _, fr in canary)
    assert any("allowlist of hosts" in r for r in out["results"][0]["recommendations"])


def test_same_host_redirect_is_not_open(ctx: ModuleContext) -> None:
    http = FakeHttp(
        _pages(),
        matchers=[("evil.example.com", (302, "", {"Location": "/login"}))],
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert _checks(out)["redirect"] == "clean"
    assert _titles(ctx) == []


# ------------------------------------------------------- error paths


def test_unreachable_target(ctx: ModuleContext) -> None:
    """Empty map: every URL is a connection failure. Families that see
    nothing but failures report unreachable, never an accidental clean."""
    http = FakeHttp()
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    checks = _checks(out)
    assert set(checks.values()) == {"unreachable"}
    assert out["results"][0]["findings"] == []
    assert out["results"][0]["requests"] == 22
    # sqli baseline + xss baseline + 8 cmdi + 8 lfi + 4 redirect payloads
    assert _audit_actions(ctx).count("webverify.probe_failed") == 22


def test_provider_exception_is_contained(ctx: ModuleContext) -> None:
    """A provider that raises on every request is contained: each family
    scores unreachable and the run still completes with a full report."""
    http = FakeHttp(_pages())
    http.raise_get = True
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    checks = _checks(out)
    assert set(checks.values()) == {"unreachable"}
    assert out["results"][0]["requests"] == 5  # one attempt per family
    assert _audit_actions(ctx).count("webverify.probe_failed") == 5
    assert "error" not in out["results"][0]
    assert "webverify.done" in _audit_actions(ctx)


def test_budget_caps_requests(ctx: ModuleContext) -> None:
    """max_requests=3: baseline plus two payloads, then the cap is sticky for
    the rest of the target's families."""
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(max_requests=3, http=http)
    out = plugin.run([URL], ctx)

    assert len(http.gets) == 3
    assert set(_checks(out).values()) == {"budget"}
    assert out["results"][0]["findings"] == []
    assert out["results"][0]["requests"] == 3
    assert "webverify.budget" in _audit_actions(ctx)


def test_family_exception_is_contained(ctx: ModuleContext, monkeypatch) -> None:
    """A family raising mid-run becomes a per-family error; the other
    families still complete and the target has no top-level error."""

    def _boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("xss boom")

    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(http=http)
    monkeypatch.setattr(plugin, "_xss", _boom)
    out = plugin.run([URL], ctx)

    checks = _checks(out)
    assert set(checks) == {"sqli", "xss", "cmdi", "lfi", "redirect"}
    assert checks["xss"] == "error"
    assert checks["sqli"] == "clean"
    assert "xss.error" in _audit_actions(ctx)
    assert "webverify.done" in _audit_actions(ctx)
    assert "error" not in out["results"][0]


def test_result_is_json_serializable(ctx: ModuleContext) -> None:
    http = FakeHttp(
        _pages(**{_sub(URL, "'"): (200, SQLI_ERROR_BODY, {})}),
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(
        sleep_sec=1, time_threshold=0.02, http=http, max_requests=3
    )
    out = plugin.run([URL], ctx)

    assert json.dumps(out)
    for finding in out["results"][0]["findings"]:
        assert json.dumps(finding)


# ---------------------------------------------------------------- config


def test_prefixed_yaml_keys_accepted(tmp_path) -> None:
    """saber.yaml.example documents modules.webverify.webverify_*; load_config
    must accept the prefixed form as well as the bare one, and the bare key
    wins when both are set."""
    from saber.core.config import load_config

    prefixed = tmp_path / "prefixed.yaml"
    prefixed.write_text(
        "modules:\n"
        "  webverify:\n"
        "    webverify_timeout_sec: 9\n"
        "    webverify_sleep_sec: 2\n"
        "    webverify_time_threshold: 1.5\n"
        "    webverify_max_requests: 7\n"
        '    webverify_families: ["redirect", "xss"]\n',
        encoding="utf-8",
    )
    cfg = load_config(prefixed)
    assert cfg.webverify_timeout_sec == 9
    assert cfg.webverify_sleep_sec == 2
    assert cfg.webverify_time_threshold == 1.5
    assert cfg.webverify_max_requests == 7
    assert cfg.webverify_families == ["redirect", "xss"]

    bare = tmp_path / "bare.yaml"
    bare.write_text(
        "modules:\n"
        "  webverify:\n"
        "    timeout_sec: 4\n"
        "    sleep_sec: 1\n"
        "    time_threshold: 0.5\n"
        "    max_requests: 3\n"
        '    families: ["lfi"]\n',
        encoding="utf-8",
    )
    cfg = load_config(bare)
    assert cfg.webverify_timeout_sec == 4
    assert cfg.webverify_sleep_sec == 1
    assert cfg.webverify_time_threshold == 0.5
    assert cfg.webverify_max_requests == 3
    assert cfg.webverify_families == ["lfi"]

    both = tmp_path / "both.yaml"
    both.write_text(
        "modules:\n  webverify:\n    timeout_sec: 3\n    webverify_timeout_sec: 9\n",
        encoding="utf-8",
    )
    assert load_config(both).webverify_timeout_sec == 3


def test_config_applies_when_ctor_args_absent(ctx: ModuleContext) -> None:
    cfg = GuardrailConfig()
    cfg.webverify_timeout_sec = 7
    cfg.webverify_sleep_sec = 2
    cfg.webverify_time_threshold = 1.0
    cfg.webverify_max_requests = 4
    ctx.config = cfg

    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert plugin.timeout_sec == 7
    assert plugin.sleep_sec == 2
    assert plugin.time_threshold == 1.0
    assert plugin.max_requests == 4
    # The config cap is observable: baseline + 3 payloads, then the cap.
    assert set(_checks(out).values()) == {"budget"}
    assert len(http.gets) == 4


def test_ctor_args_win_over_config(ctx: ModuleContext) -> None:
    cfg = GuardrailConfig()
    cfg.webverify_sleep_sec = 9
    cfg.webverify_time_threshold = 9.0
    ctx.config = cfg

    http = FakeHttp(
        _pages(),
        default=(200, DEFAULT_BODY, {}),
        delays={"SLEEP": 0.05, "WAITFOR": 0.05, "pg_sleep": 0.05},
    )
    plugin = WebverifyPlugin(sleep_sec=1, time_threshold=0.02, http=http)
    out = plugin.run([URL], ctx)

    assert plugin.sleep_sec == 1
    assert plugin.time_threshold == 0.02
    assert _checks(out)["sqli"] == "time:5"


# ------------------------------------------------------- family selection


def test_families_constructor_arg_runs_only_selected(ctx: ModuleContext) -> None:
    """redirect-only: exactly 4 canary GETs — the other families' payloads
    (38 requests of SQLi/XSS/CMDi/LFI noise) never touch the target."""
    http = FakeHttp(
        _pages(),
        matchers=[
            (
                "evil.example.com",
                (302, "", {"Location": "https://evil.example.com/"}),
            )
        ],
        default=(200, DEFAULT_BODY, {}),
    )
    plugin = WebverifyPlugin(families=["redirect"], http=http)
    out = plugin.run([URL], ctx)

    checks = _checks(out)
    assert list(checks) == ["redirect"]
    assert checks["redirect"] == "redirected:4"
    assert out["results"][0]["requests"] == 4
    assert len(http.gets) == 4
    rows = ctx.evidence.findings_for(URL)
    assert rows[0]["evidence"]["family"] == "redirect.open"


def test_families_from_config(ctx: ModuleContext) -> None:
    cfg = GuardrailConfig()
    cfg.webverify_families = ["redirect"]
    ctx.config = cfg
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert list(_checks(out)) == ["redirect"]
    assert out["results"][0]["requests"] == 4


def test_ctor_families_win_over_config(ctx: ModuleContext) -> None:
    cfg = GuardrailConfig()
    cfg.webverify_families = ["redirect"]
    ctx.config = cfg
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(families=["lfi"], http=http)
    out = plugin.run([URL], ctx)

    assert list(_checks(out)) == ["lfi"]
    # lfi sends its 8 payloads, no baseline, no canary redirect requests
    assert out["results"][0]["requests"] == 8
    assert not any("evil.example.com" in u for u, _ in http.gets)


def test_empty_families_means_all(ctx: ModuleContext) -> None:
    cfg = GuardrailConfig()  # default: [] → all five families
    ctx.config = cfg
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(http=http)
    out = plugin.run([URL], ctx)

    assert set(_checks(out)) == {"sqli", "xss", "cmdi", "lfi", "redirect"}


def test_unknown_family_name_is_an_error(ctx: ModuleContext) -> None:
    """An unknown family name is a usage error: audited, reported per target,
    and no traffic is sent."""
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(families=["nope"], http=http)
    out = plugin.run([URL], ctx)

    assert http.gets == []
    assert "unknown family name" in out["results"][0]["error"]
    assert out["results"][0]["findings"] == []
    assert "webverify.invalid_families" in _audit_actions(ctx)
    assert "webverify.start" not in _audit_actions(ctx)


def test_dry_run_counts_only_selected_families(ctx: ModuleContext) -> None:
    ctx.dry_run = True
    http = FakeHttp()
    plugin = WebverifyPlugin(families=["redirect", "cmdi"], http=http)
    plugin.run([URL], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='webverify.dry_run'"
    ).fetchall()
    assert '"redirect": 4' in rows[0][0]
    assert '"cmdi": 8' in rows[0][0]
    assert "sqli" not in rows[0][0]


def test_start_audits_selected_families(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages(), default=(200, DEFAULT_BODY, {}))
    plugin = WebverifyPlugin(families=["redirect"], http=http)
    plugin.run([URL], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='webverify.start'"
    ).fetchall()
    assert '"families": ["redirect"]' in rows[0][0]


# ---------------------------------------------------------------- identity


def test_plugin_identity() -> None:
    plugin = WebverifyPlugin()
    assert plugin.name == "webverify"
    assert plugin.risk_level == "active"
