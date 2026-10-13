"""GhRecon plugin tests — fully hermetic via a stub HttpProvider.

No request ever leaves the process: every GitHub API response is injected, and
the stub records the URLs/headers it was handed so the tests can assert on
them (including that the bearer token is attached when present).
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.http import HttpResponse
from saber.core.plugin import ModuleContext
from saber.core.registry import registry
from saber.core.scope import Scope, ScopeGate
from saber.plugins.ghrecon import GhReconPlugin, extract_owner

API = "https://api.github.com"


# ---------- fakes ----------

class FakeHttp:
    """Deterministic stand-in for RealHttp. Unknown URLs → 404 like GitHub."""

    def __init__(self, pages: dict[str, HttpResponse] | None = None) -> None:
        self.pages = dict(pages or {})
        self.calls: list[dict] = []

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0) -> HttpResponse:
        self.calls.append({"url": url, "headers": dict(headers or {}),
                           "timeout": timeout})
        if url in self.pages:
            return self.pages[url]
        # GitHub refuses anonymous code search with 401; repos/orgs 404.
        if "/search/code" in url:
            return HttpResponse(status=401, url=url, body="{}",
                                headers={"x-ratelimit-remaining": "40"})
        return HttpResponse(status=404, url=url, body="{}",
                            headers={"x-ratelimit-remaining": "5000"})


class RaisingHttp(FakeHttp):
    """Any GET is a bug — used to prove dry_run sends nothing."""

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0) -> HttpResponse:
        raise AssertionError(f"unexpected http.get({url})")


def repos_url(owner: str, page: int = 1) -> str:
    return f"{API}/users/{owner}/repos?per_page=100&page={page}"


def code_url(owner: str, term: str) -> str:
    return f"{API}/search/code?q={owner}+{term}&per_page=100"


def org_url(owner: str) -> str:
    return f"{API}/users/{owner}"


def repo(name: str, pushed: str = "2020-01-01T00:00:00Z", **kw) -> dict:
    return {
        "name": name,
        "full_name": f"octocat/{name}",
        "html_url": f"https://github.com/octocat/{name}",
        "description": kw.get("description", "demo"),
        "language": kw.get("language", "Python"),
        "pushed_at": pushed,
        "default_branch": "main",
        "visibility": "public",
        "size": 42,
        "fork": False,
    }


def ok(body: Any, headers: dict[str, str] | None = None) -> HttpResponse:
    return HttpResponse(status=200, url="", body=json.dumps(body),
                        headers=headers or {"x-ratelimit-remaining": "5000"})


def status(status: int, body: Any = None, headers=None) -> HttpResponse:
    payload = "" if body is None else json.dumps(body)
    return HttpResponse(status=status, url="", body=payload, error="",
                        headers=headers or {})


@pytest.fixture
def http() -> FakeHttp:
    return FakeHttp()


@pytest.fixture
def ctx(tmp_path, monkeypatch) -> ModuleContext:
    monkeypatch.delenv("SABER_GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("SABER_OTHER_TOKEN", raising=False)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=ScopeGate(Scope()), evidence=store,
                         config=GuardrailConfig())


@pytest.fixture
def dry_ctx(ctx: ModuleContext) -> ModuleContext:
    return replace(ctx, dry_run=True)


def audit_rows(ctx: ModuleContext) -> list[tuple[str, str]]:
    return ctx.evidence._conn.execute(  # noqa: SLF001
        "SELECT action, detail FROM audit_log"
    ).fetchall()


def actions(ctx: ModuleContext) -> list[str]:
    return [a for a, _ in audit_rows(ctx)]


def run(plugin: GhReconPlugin, ctx: ModuleContext, targets: list[str]) -> dict:
    return plugin.run(targets, ctx)


# ---------- target interpretation ----------

def test_skips_hostname_target(ctx: ModuleContext, http: FakeHttp) -> None:
    out = run(GhReconPlugin(http=http), ctx, ["example.com"])
    assert out["results"] == []
    assert http.calls == []
    assert ("target.skipped",
            json.dumps({"reason": "target is not a github owner"})) in audit_rows(ctx)


def test_skips_ip_and_non_github_url(ctx: ModuleContext, http: FakeHttp) -> None:
    out = run(GhReconPlugin(http=http), ctx,
              ["192.168.1.1", "https://example.com/octocat", ""])
    assert out["results"] == []
    assert http.calls == []
    skipped = [a for a in actions(ctx) if a == "target.skipped"]
    assert len(skipped) == 3


@pytest.mark.parametrize("target,owner", [
    ("octocat", "octocat"),
    ("github.com/octocat", "octocat"),
    ("https://github.com/octocat", "octocat"),
    ("HTTPS://GitHub.Com/Octocat/", "Octocat"),
    ("https://github.com/octocat?tab=repositories", "octocat"),
])
def test_extract_owner(target: str, owner: str) -> None:
    assert extract_owner(target) == owner


@pytest.mark.parametrize("target", [
    "example.com", "1.2.3.4", "https://gitlab.com/octocat", "github.com",
    "https://github.com/", "octocat.example.com", "-bad-", "a" * 40,
])
def test_extract_owner_rejects(target: str) -> None:
    assert extract_owner(target) is None


# ---------- dry run ----------

def test_dry_run_sends_nothing(dry_ctx: ModuleContext) -> None:
    plugin = GhReconPlugin(http=RaisingHttp())
    out = run(plugin, dry_ctx, ["github.com/octocat"])
    res = out["results"][0]
    assert res["owner"] == "octocat"
    assert res["dry_run"] is True
    assert res["would_query"] == "repos + code search"
    assert "ghrecon.dry_run" in actions(dry_ctx)


def test_dry_run_skips_non_owner(dry_ctx: ModuleContext) -> None:
    out = run(GhReconPlugin(http=RaisingHttp()), dry_ctx, ["example.com"])
    assert out["results"] == []


# ---------- repos ----------

def test_queries_repos_for_plain_owner(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert out["results"][0]["owner"] == "octocat"
    assert out["results"][0]["repos_found"] == 1
    assert any(c["url"] == repos_url("octocat") for c in http.calls)
    assert "ghrecon.repos.page" in actions(ctx)


def test_repo_metadata_becomes_info_findings(ctx: ModuleContext,
                                             http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("hello-world"),
                                           repo("goodbye-world")])
    run(GhReconPlugin(http=http), ctx, ["octocat"])
    rows = ctx.evidence.findings_for("octocat")
    titles = sorted(r["title"] for r in rows)
    assert titles == ["github repo: octocat/goodbye-world",
                      "github repo: octocat/hello-world"]
    assert all(r["severity"] == "info" for r in rows)
    ev = next(r["evidence"] for r in rows if "hello-world" in r["title"])
    assert ev["language"] == "Python"
    assert ev["html_url"] == "https://github.com/octocat/hello-world"


def test_sensitive_repo_name_is_low_severity(ctx: ModuleContext,
                                             http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("vpn-config-backup"),
                                           repo("hello-world")])
    run(GhReconPlugin(http=http), ctx, ["octocat"])
    rows = ctx.evidence.findings_for("octocat")
    by_title = {r["title"]: r for r in rows}
    assert "sensitive-looking repo: vpn-config-backup" in by_title
    assert by_title["sensitive-looking repo: vpn-config-backup"]["severity"] == "low"
    assert by_title["github repo: octocat/hello-world"]["severity"] == "info"


def test_active_repo_flag_in_evidence(ctx: ModuleContext, http: FakeHttp) -> None:
    from datetime import datetime, timedelta, timezone
    recent = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    http.pages[repos_url("octocat")] = ok([repo("fresh", pushed=recent),
                                           repo("stale", pushed="2019-01-01T00:00:00Z")])
    run(GhReconPlugin(http=http), ctx, ["octocat"])
    ev = {r["title"]: r["evidence"]
          for r in ctx.evidence.findings_for("octocat")}
    assert ev["github repo: octocat/fresh"]["active_30d"] is True
    assert ev["github repo: octocat/stale"]["active_30d"] is False


def test_owner_notfound(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("ghost")] = status(404, {"message": "Not Found"})
    out = run(GhReconPlugin(http=http), ctx, ["github.com/ghost"])
    res = out["results"][0]
    assert res["repos_found"] == 0
    assert ctx.evidence.findings_for("github.com/ghost") == []
    assert "owner.notfound" in actions(ctx)


def test_403_stops_pagination(ctx: ModuleContext, http: FakeHttp) -> None:
    page1 = [repo(f"r{i:03d}") for i in range(100)]
    http.pages[repos_url("octocat", 1)] = ok(page1)
    http.pages[repos_url("octocat", 2)] = status(
        403, {"message": "rate limit"},
        headers={"x-ratelimit-remaining": "0"})
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    res = out["results"][0]
    assert res["repos_found"] == 100          # page 1 kept
    assert res["note"].startswith("partial result")
    repo_calls = [c for c in http.calls if "/repos?" in c["url"]]
    assert len(repo_calls) == 2               # no page 3
    assert "ratelimited" in actions(ctx)


def test_ratelimit_header_stops_pagination(ctx: ModuleContext,
                                           http: FakeHttp) -> None:
    page1 = [repo(f"r{i:03d}") for i in range(100)]
    http.pages[repos_url("octocat", 1)] = ok(
        page1, headers={"x-ratelimit-remaining": "0"})
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert out["results"][0]["repos_found"] == 100
    repo_calls = [c for c in http.calls if "/repos?" in c["url"]]
    assert len(repo_calls) == 1
    assert "ratelimited" in actions(ctx)


def test_network_error_does_not_raise(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = HttpResponse(status=0, url="",
                                                    body="", error="boom")
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert out["results"][0]["error"]
    assert out["results"][0]["repos_found"] == 0
    assert "repos.error" in actions(ctx)


def test_malformed_json_does_not_raise(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = HttpResponse(status=200, url="",
                                                    body="not-json{]")
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert out["results"][0]["repos_found"] == 0
    assert out["results"][0]["error"]
    assert "repos.error" in actions(ctx)


def test_pagination_respects_max_pages(ctx: ModuleContext, http: FakeHttp) -> None:
    for page in (1, 2, 3):
        http.pages[repos_url("octocat", page)] = ok(
            [repo(f"r{i:03d}") for i in range(100)])
    out = run(GhReconPlugin(http=http, max_pages=2), ctx, ["octocat"])
    assert out["results"][0]["repos_found"] == 200
    repo_calls = [c for c in http.calls if "/repos?" in c["url"]]
    assert len(repo_calls) == 2


# ---------- code search ----------

def test_codesearch_unauthenticated_skips(ctx: ModuleContext,
                                          http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    http.pages[code_url("octocat", "password")] = status(
        401, {"message": "Requires authentication"})
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    rows = ctx.evidence.findings_for("octocat")
    assert all(r["severity"] != "medium" for r in rows)
    assert "codesearch.unauthenticated" in actions(ctx)
    assert "code search skipped" in out["results"][0]["note"]
    # the second term is not even tried once auth is refused
    assert not any(c["url"] == code_url("octocat", "api_key")
                   for c in http.calls)


def test_codesearch_authenticated_records_medium(ctx: ModuleContext,
                                                 http: FakeHttp,
                                                 monkeypatch) -> None:
    monkeypatch.setenv("SABER_GITHUB_TOKEN", "ghp_demo_token")
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    http.pages[code_url("octocat", "password")] = ok({
        "items": [
            {"path": "config/settings.yml", "html_url": "https://github.com/octocat/hello-world/blob/main/config/settings.yml",
             "repository": {"full_name": "octocat/hello-world"}},
            {"path": "legacy.env", "html_url": "https://github.com/octocat/hello-world/blob/main/legacy.env",
             "repository": {"full_name": "octocat/hello-world"}},
        ]})
    http.pages[code_url("octocat", "api_key")] = ok({
        "items": [
            {"path": "app.py", "html_url": "https://github.com/octocat/hello-world/blob/main/app.py",
             "repository": {"full_name": "octocat/hello-world"}},
        ]})
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    rows = [r for r in ctx.evidence.findings_for("octocat")
            if r["severity"] == "medium"]
    assert len(rows) == 3
    assert ("possible credential reference in octocat/hello-world/config/settings.yml"
            in {r["title"] for r in rows})
    ev = rows[0]["evidence"]
    assert ev["path"] and ev["repo"] and ev["url"]
    assert "snippet" not in ev                     # never carry raw code
    assert out["results"][0]["code_hits"] == 3


def test_codesearch_422_skips(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    http.pages[code_url("octocat", "password")] = status(
        422, {"message": "Validation Failed"})
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert not [r for r in ctx.evidence.findings_for("octocat")
                if r["severity"] == "medium"]
    assert "codesearch.unauthenticated" in actions(ctx)
    assert "code search skipped" in out["results"][0]["note"]


# ---------- org metadata ----------

def test_org_public_contacts_recorded(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([])
    http.pages[org_url("octocat")] = ok({
        "email": "security@example.com", "blog": "https://example.com",
        "twitter_username": "octocat", "company": "Example",
        "created_at": "2011-01-25T18:44:36Z", "public_repos": 8,
        "followers": 100,
    })
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    by_title = {r["title"]: r["evidence"]
                for r in ctx.evidence.findings_for("octocat")}
    assert "org public contact: email" in by_title
    assert by_title["org public contact: email"]["value"] == "security@example.com"
    assert "org public contact: blog" in by_title
    assert out["results"][0]["org"]["public_repos"] == 8


def test_org_metadata_404_is_not_fatal(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    # org profile unregistered → stub 404
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert out["results"][0]["org"] == {}
    assert "ghrecon.done" in actions(ctx)


# ---------- token handling ----------

def test_missing_token_stays_anonymous(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert out["results"][0]["repos_found"] == 1
    assert "token.missing" in actions(ctx)
    assert not any("Authorization" in c["headers"] for c in http.calls)


def test_present_token_adds_bearer_header(ctx: ModuleContext, http: FakeHttp,
                                          monkeypatch) -> None:
    monkeypatch.setenv("SABER_GITHUB_TOKEN", "ghp_secret_value")
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    http.pages[code_url("octocat", "password")] = status(401)
    http.pages[org_url("octocat")] = ok({})
    run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert "token.present" in actions(ctx)
    for call in http.calls:
        assert call["headers"]["Authorization"] == "Bearer ghp_secret_value"
        assert call["headers"]["Accept"] == "application/vnd.github+json"
        assert call["headers"]["User-Agent"] == "saber/1.0"
    # the token value must never leak into the audit trail
    blob = " ".join(d for _, d in audit_rows(ctx))
    assert "ghp_secret_value" not in blob


def test_token_env_name_from_config(ctx: ModuleContext, http: FakeHttp,
                                    monkeypatch) -> None:
    monkeypatch.setenv("SABER_OTHER_TOKEN", "ghp_other")
    ctx.config = replace(ctx.config, ghrecon_token_env="SABER_OTHER_TOKEN",
                         ghrecon_timeout_sec=7)
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    http.pages[org_url("octocat")] = ok({})
    run(GhReconPlugin(http=http), ctx, ["octocat"])
    for call in http.calls:
        assert call["headers"]["Authorization"] == "Bearer ghp_other"
        assert call["timeout"] == 7


# ---------- result shape / registry ----------

def test_clean_run_has_no_error_key(ctx: ModuleContext, http: FakeHttp) -> None:
    http.pages[repos_url("octocat")] = ok([repo("hello-world")])
    http.pages[org_url("octocat")] = ok({})
    out = run(GhReconPlugin(http=http), ctx, ["octocat"])
    assert out["module"] == "ghrecon"
    assert "error" not in out
    res = out["results"][0]
    assert res["owner"] == "octocat"
    assert res["repos_found"] == 1
    assert res["findings"] == 1
    assert "ghrecon.done" in actions(ctx)


def test_plugin_is_registered() -> None:
    assert "ghrecon" in registry.names()
    assert registry.get("ghrecon").risk_level == "passive"
