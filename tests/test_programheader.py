"""Programheader plugin tests — hermetic via a stub HttpProvider.

The module's whole point is compliance, so the tests assert compliance
properties, not just "it fetched something":

- the program identity header rides on EVERY request
- a configured-but-empty identity REFUSES the run (fail-closed)
- the hard budget stops the run and never over-sends
- pacing happens between requests only
- redirects are not followed (the 3xx is evidence)
- every recorded row is backed by a captured exchange
"""

from __future__ import annotations

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.http import HttpResponse
from saber.core.plugin import ModuleContext
from saber.core.scope import Scope, ScopeGate
from saber.plugins.programheader import (
    BudgetExhausted,
    MissingIdentity,
    ProgramHeaderPlugin,
    _evidence_headers,
    _target_url,
)


# ---------- fakes ----------


def stub_resolver(host: str) -> list[str]:
    """Hermetic resolver: every *.wing.com name 'exists', nothing else."""
    if host == "wing.com" or host.endswith(".wing.com"):
        return ["203.0.113.7"]
    return []


class FakeHttp:
    """Deterministic stand-in for RealHttp; records every call."""

    def __init__(self, pages: dict[str, HttpResponse] | None = None) -> None:
        self.pages = dict(pages or {})
        self.calls: list[dict] = []

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 20.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.calls.append(
            {
                "url": url,
                "headers": dict(headers or {}),
                "timeout": timeout,
                "follow_redirects": follow_redirects,
            }
        )
        if url in self.pages:
            return self.pages[url]
        return HttpResponse(status=0, url=url, body="", error="connection refused")


class RaisingHttp(FakeHttp):
    """Any GET is a bug — used to prove dry_run sends nothing."""

    def get(self, url, headers=None, timeout=20.0, follow_redirects=True):
        raise AssertionError(f"unexpected http.get({url})")


def page(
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
) -> ModuleContext:
    store = EvidenceStore(tmp_path / "t.db")
    gate = ScopeGate(Scope(allow=list(allow)), resolver=stub_resolver)
    return ModuleContext(
        scope=gate, evidence=store, config=config or GuardrailConfig(), dry_run=dry
    )


def plugin(http, **kwargs) -> ProgramHeaderPlugin:
    """Compliant plugin by default: identity configured, no pacing."""
    opts = {
        "header_name": "X-HackerOne-Research",
        "header_value": "tester",
        "delay_sec": 0,
    }
    opts.update(kwargs)
    return ProgramHeaderPlugin(http=http, **opts)


def audit_actions(ctx: ModuleContext) -> list[str]:
    return [
        a
        for (a,) in ctx.evidence._conn.execute(  # noqa: SLF001
            "SELECT action FROM audit_log"
        ).fetchall()
    ]


def findings(ctx: ModuleContext) -> list[dict]:
    return ctx.evidence.all_findings()


# ---------- URL shaping ----------


def test_bare_host_becomes_https_host_root() -> None:
    assert _target_url("www.wing.com") == "https://www.wing.com/"
    assert _target_url("www.wing.com/") == "https://www.wing.com/"


def test_full_url_honored_as_given() -> None:
    url = "https://api.wing.com/v1/me?x=1"
    assert _target_url(url) == url


@pytest.mark.parametrize("bad", ["http://www.wing.com/", "ftp://x/", "", "   "])
def test_non_https_and_empty_refused(bad: str) -> None:
    assert _target_url(bad) is None


# ---------- identity header ----------


def test_identity_header_on_every_request(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": page("https://www.wing.com/"),
            "https://api.wing.com/": page("https://api.wing.com/"),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run(["www.wing.com", "api.wing.com"], ctx)

    assert len(http.calls) == 2
    for call in http.calls:
        assert call["headers"]["X-HackerOne-Research"] == "tester"
        assert "User-Agent" in call["headers"]
    assert out["identity_header"] == "X-HackerOne-Research"


def test_missing_header_name_refuses_run(tmp_path) -> None:
    http = FakeHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http, header_name="").run(["www.wing.com"], ctx)

    assert out["requests_sent"] == 0
    assert out["results"] == []
    assert "refused" in out
    assert http.calls == []
    assert "programheader.refused" in audit_actions(ctx)


def test_empty_identity_value_refuses_run(tmp_path) -> None:
    """Fail-closed: a program that requires the header must never receive
    traffic without it, so an unset value stops the run instead of
    degrading to a bare request."""
    http = FakeHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http, header_value="").run(["www.wing.com"], ctx)

    assert out["requests_sent"] == 0
    assert http.calls == []
    assert "programheader.refused" in audit_actions(ctx)


def test_env_var_supplies_identity(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SABER_TEST_IDENTITY", "from-env")
    http = FakeHttp({"https://www.wing.com/": page("https://www.wing.com/")})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(
        http,
        header_value="",
        header_value_env="SABER_TEST_IDENTITY",
    ).run(["www.wing.com"], ctx)

    assert http.calls[0]["headers"]["X-HackerOne-Research"] == "from-env"


def test_env_var_beats_literal_config(tmp_path, monkeypatch) -> None:
    """Env wins: a handle in yaml is a leak waiting to happen, so the env
    var must be able to override it without editing the file."""
    monkeypatch.setenv("SABER_TEST_IDENTITY", "from-env")
    http = FakeHttp({"https://www.wing.com/": page("https://www.wing.com/")})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(
        http,
        header_value="from-yaml",
        header_value_env="SABER_TEST_IDENTITY",
    ).run(["www.wing.com"], ctx)

    assert http.calls[0]["headers"]["X-HackerOne-Research"] == "from-env"


def test_identity_from_config_block(tmp_path) -> None:
    http = FakeHttp({"https://www.wing.com/": page("https://www.wing.com/")})
    cfg = GuardrailConfig(
        programheader_header_name="X-Bug-Bounty",
        programheader_header_value="cfg-handle",
        programheader_delay_sec=0,
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    ProgramHeaderPlugin(http=http, delay_sec=0).run(["www.wing.com"], ctx)

    assert http.calls[0]["headers"]["X-Bug-Bounty"] == "cfg-handle"


# ---------- hard budget ----------


def test_budget_exhaustion_stops_run_and_never_over_sends(tmp_path) -> None:
    pages = {
        f"https://h{i}.wing.com/": page(f"https://h{i}.wing.com/") for i in range(5)
    }
    http = FakeHttp(pages)
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    targets = [f"h{i}.wing.com" for i in range(5)]

    with pytest.raises(BudgetExhausted):
        plugin(http, max_requests=2).run(targets, ctx)

    # Exactly the budget was sent — not one more.
    assert len(http.calls) == 2
    assert "programheader.budget_exhausted" in audit_actions(ctx)


def test_budget_larger_than_targets_is_fine(tmp_path) -> None:
    http = FakeHttp({"https://www.wing.com/": page("https://www.wing.com/")})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http, max_requests=10).run(["www.wing.com"], ctx)

    assert out["requests_sent"] == 1
    assert out["budget"] == 10


# ---------- pacing ----------


def test_pacing_sleeps_between_but_not_before_first(tmp_path, monkeypatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr(
        "saber.plugins.programheader.time.sleep", lambda s: slept.append(s)
    )
    http = FakeHttp(
        {
            "https://a.wing.com/": page("https://a.wing.com/"),
            "https://b.wing.com/": page("https://b.wing.com/"),
            "https://c.wing.com/": page("https://c.wing.com/"),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(http, delay_sec=1.5).run(["a.wing.com", "b.wing.com", "c.wing.com"], ctx)

    # Three requests => two gaps, never a leading sleep.
    assert slept == [1.5, 1.5]


def test_no_sleep_single_request(tmp_path, monkeypatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr(
        "saber.plugins.programheader.time.sleep", lambda s: slept.append(s)
    )
    http = FakeHttp({"https://a.wing.com/": page("https://a.wing.com/")})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(http, delay_sec=1.5).run(["a.wing.com"], ctx)

    assert slept == []


# ---------- scope + dry run ----------


def test_out_of_scope_skipped_without_request(tmp_path) -> None:
    http = FakeHttp()
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run(["evil.com"], ctx)

    assert http.calls == []
    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


def test_dry_run_sends_nothing_but_reports_plan(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = plugin(RaisingHttp(), max_requests=3).run(
        ["www.wing.com", "api.wing.com"], ctx
    )

    assert out["requests_sent"] == 0
    assert [r["url"] for r in out["results"]] == [
        "https://www.wing.com/",
        "https://api.wing.com/",
    ]
    assert all(r["dry_run"] for r in out["results"])
    assert "programheader.dry_run" in audit_actions(ctx)


# ---------- redirects + evidence gate ----------


def test_redirects_not_followed_and_location_captured(tmp_path) -> None:
    http = FakeHttp(
        {
            "https://www.wing.com/": page(
                "https://www.wing.com/",
                status=302,
                headers={"Location": "https://elsewhere.example/x"},
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run(["www.wing.com"], ctx)

    assert http.calls[0]["follow_redirects"] is False
    assert out["results"][0]["status"] == 302
    assert out["results"][0]["location"] == "https://elsewhere.example/x"


def test_every_finding_backed_by_captured_exchange(tmp_path) -> None:
    """The evidence gate: no row without request+response. This is the rule
    that the pre-fix workflow violated (claims without captures)."""
    http = FakeHttp(
        {"https://www.wing.com/": page("https://www.wing.com/", status=403)}
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    plugin(http).run(["www.wing.com"], ctx)

    rows = findings(ctx)
    assert len(rows) == 1
    ev = rows[0]["evidence"]
    assert ev["request"]["method"] == "GET"
    assert ev["request"]["url"] == "https://www.wing.com/"
    assert ev["response"]["status"] == 403
    assert ev["requests_sent"] == 1
    # Only whitelisted headers are kept — a capture is a receipt, not a dump.
    assert set(ev["response"]["headers"]) <= {
        "content-type",
        "content-length",
        "location",
        "x-cache",
        "server",
        "via",
        "x-request-id",
        "www-authenticate",
        "retry-after",
    }


def test_evidence_header_whitelist() -> None:
    kept = _evidence_headers(
        {
            "Content-Type": "application/json",
            "X-Cache": "Error from cloudfront",
            "Set-Cookie": "session=secret",
            "X-Amz-Cf-Id": "noise",
        }
    )
    assert kept == {
        "content-type": "application/json",
        "x-cache": "Error from cloudfront",
    }


def test_transport_failure_recorded_with_zero_status(tmp_path) -> None:
    http = FakeHttp()  # every URL => status 0
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = plugin(http).run(["www.wing.com"], ctx)

    assert out["results"][0]["status"] == 0
    assert out["results"][0]["sent"] is True
    rows = findings(ctx)
    assert rows[0]["evidence"]["response"]["error"] == "connection refused"
