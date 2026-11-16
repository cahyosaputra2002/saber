"""WebExplore plugin tests — fully hermetic.

FakeHttp answers from a URL -> (status, body, headers) map and StubNet answers
the scheme probe deterministically. No real connection is ever attempted;
FakeHttp.get raises if called where it must not be.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.plugins.webexplore import WebExplorePlugin

BASE = "http://in-scope.test"

INDEX_HTML = f"""<!DOCTYPE html>
<html><body>
  <a href="/about">About</a>
  <a href="/contact?token=[REDACTED]">Contact</a>
  <a href="/contact?token=[REDACTED]">Contact again</a>
  <a href="https://evil.example.com/x">Off-site</a>
  <a href="#anchor">Anchor</a>
  <a href="mailto:nobody@example.com">Mail</a>
  <form action="/login" method="post">
    <input type="text" name="username">
    <input type="password" name="password">
  </form>
  <form action="/search" method="get">
    <input name="q">
  </form>
  <!-- TODO: remove debug password=[REDACTED] -->
  <!-- perfectly innocent comment -->
  <script src="/static/app.js"></script>
  <link rel="stylesheet" href="/static/style.css">
</body></html>
"""

ROBOTS_TXT = """User-agent: *
Disallow: /admin
Sitemap: http://in-scope.test/sitemap.xml
"""

SITEMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://in-scope.test/from-sitemap</loc></url>
</urlset>
"""


class FakeHttp:
    """Deterministic HTTP stand-in. Unknown URLs are connection failures."""

    def __init__(
        self,
        pages: dict[str, tuple[int, str, dict[str, str]]] | None = None,
        boom: bool = False,
    ) -> None:
        self.pages = dict(pages or {})
        self.boom = boom  # True → any get() is a contract violation
        self.gets: list[str] = []

    def get(
        self, url: str, headers: dict[str, str] | None = None, timeout: float = 15.0
    ) -> HttpResponse:
        if self.boom:
            raise AssertionError(f"webexplore must not fetch in dry-run: {url}")
        self.gets.append(url)
        entry = self.pages.get(url)
        if entry is None:  # fall back to the query-less URL
            entry = self.pages.get(str(urlsplit(url)._replace(query="").geturl()))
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
    ) -> HttpResponse:
        raise AssertionError(f"webexplore must not POST: {url}")


class StubNet:
    """Deterministic network stand-in for the scheme probe."""

    def __init__(
        self,
        tls_ports: set[int] | None = None,
        open_ports: dict[str, list[int]] | None = None,
    ) -> None:
        self.tls_ports = set(tls_ports) if tls_ports is not None else {443}
        self.open_ports = dict(open_ports or {"10.10.14.10": [80]})
        self.tls_calls: list[tuple[str, int]] = []
        self.tcp_calls: list[tuple[str, int]] = []

    def resolve(self, host: str) -> list[str]:
        return ["10.10.14.10"]

    def tcp_connect(self, ip: str, port: int, timeout: float) -> bool:
        self.tcp_calls.append((ip, port))
        return port in self.open_ports.get(ip, [])

    def banner_grab(self, ip: str, port: int, timeout: float, payload: bytes) -> bytes:
        return b""

    def tls_handshake(
        self, host: str, ip: str, port: int, timeout: float
    ) -> str | None:
        self.tls_calls.append((ip, port))
        return "TLSv1.3" if port in self.tls_ports else None


def _site(
    **extra: tuple[int, str, dict[str, str]],
) -> dict[str, tuple[int, str, dict[str, str]]]:
    pages: dict[str, tuple[int, str, dict[str, str]]] = {
        BASE: (200, INDEX_HTML, {"Server": "nginx/1.25"}),
        f"{BASE}/about": (200, "<html><body>about</body></html>", {}),
        f"{BASE}/contact": (200, "<html><body>contact</body></html>", {}),
        f"{BASE}/login": (200, "<html><body>login</body></html>", {}),
        f"{BASE}/search": (200, "<html><body>search</body></html>", {}),
        f"{BASE}/static/app.js": (200, "var x=1;", {}),
        f"{BASE}/static/style.css": (200, "body{}", {}),
    }
    pages.update(extra)
    return pages


def _RESOLVE(host: str) -> list[str]:
    """Only the engagement host resolves — anything else is out of scope."""
    return ["10.10.14.10"] if host == "in-scope.test" else []


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(
        allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
        deny=["10.10.14.12"],
    )
    gate = ScopeGate(scope, resolver=_RESOLVE)
    store = EvidenceStore(tmp_path / "t.db")
    # Delay 0: tests run flat out; the inter-request delay has its own tests.
    return ModuleContext(
        scope=gate, evidence=store, config=GuardrailConfig(webexplore_delay_sec=0.0)
    )


def _titles(ctx: ModuleContext, target: str = BASE) -> list[str]:
    return [f["title"] for f in ctx.evidence.findings_for(target)]


def _endpoints(out: dict[str, Any]) -> list[tuple[str, str]]:
    return [(e["path"], e["method"]) for e in out["results"][0]["endpoints"]]


# ---------------------------------------------------------------- dry run


def test_dry_run_never_fetches(ctx: ModuleContext) -> None:
    """dry_run reports intent only — not a single GET goes out."""
    http = FakeHttp(boom=True)
    ctx.dry_run = True
    plugin = WebExplorePlugin(http=http)
    out = plugin.run([BASE], ctx)

    assert http.gets == []
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["base_url"] == BASE
    audit = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    assert any(r[0] == "webexplore.dry_run" for r in audit)


def test_dry_run_audits_what_it_would_fetch(ctx: ModuleContext) -> None:
    http = FakeHttp(boom=True)
    ctx.dry_run = True
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='webexplore.dry_run'"
    ).fetchall()
    assert "would_fetch" in rows[0][0]


# ----------------------------------------------------------------- scope


def test_skips_out_of_scope_target(ctx: ModuleContext) -> None:
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    out = plugin.run(["8.8.8.8"], ctx)

    assert out["results"] == []
    assert http.gets == []
    audit = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    assert any(r[0] == "target.skipped" for r in audit)


# ------------------------------------------------------------------- BFS


def test_crawl_discovers_links_and_forms(ctx: ModuleContext) -> None:
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    out = plugin.run([BASE], ctx)

    eps = _endpoints(out)
    assert ("/about", "GET") in eps
    assert ("/login", "POST") in eps  # method comes from the form
    assert ("/search", "GET") in eps
    assert ("/static/app.js", "GET") in eps
    assert ("/", "GET") in eps
    assert out["results"][0]["pages_fetched"] == len(http.gets)


def test_crawl_respects_max_depth(ctx: ModuleContext) -> None:
    pages = _site(
        **{
            BASE: (200, '<a href="/about">about</a>', {}),
            f"{BASE}/about": (200, '<a href="/deep">deep</a>', {}),
            f"{BASE}/deep": (200, "<html>deep</html>", {}),
        }
    )
    http = FakeHttp(pages)
    plugin = WebExplorePlugin(max_depth=1, http=http)
    plugin.run([BASE], ctx)

    assert f"{BASE}/about" in http.gets
    assert f"{BASE}/deep" not in http.gets  # depth 2 > max_depth


def test_crawl_respects_max_pages(ctx: ModuleContext) -> None:
    """The budget caps total fetches, base page included."""
    pages = _site(
        **{
            BASE: (200, '<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>', {}),
        }
    )
    http = FakeHttp(pages)
    plugin = WebExplorePlugin(max_pages=2, http=http)
    out = plugin.run([BASE], ctx)

    assert len(http.gets) == 2
    assert out["results"][0]["pages_fetched"] == 2
    assert "/a" not in " ".join(http.gets)


def test_cross_host_link_is_not_fetched(ctx: ModuleContext) -> None:
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert not any("evil.example.com" in u for u in http.gets)
    audit = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    assert any(r[0] == "cross_host.skipped" for r in audit)


IFRAME_HTML = """<!DOCTYPE html>
<html><body>
  <iframe src="https://realtimesupport.clients6.google.com/static/proxy.html"></iframe>
  <iframe src="/local/embed"></iframe>
  <iframe src="javascript:void(0)"></iframe>
</body></html>
"""


def test_iframe_srcs_are_audited_never_fetched(ctx: ModuleContext) -> None:
    """Iframes embed whole applications — the crawler never crawls into them,
    but their src URLs are recon gold: Google's support chat widget lives in
    an iframe on clients6.google.com (the $14,337 realtimesupport bug class),
    and webexplore used to be blind to iframes entirely. The resolved src is
    recorded in the audit log (with a cross-host flag); nothing is fetched,
    and non-http schemes (javascript:) are ignored."""
    http = FakeHttp(_site(**{f"{BASE}/embed": (200, IFRAME_HTML, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE + "/embed"], ctx)

    assert not any("clients6" in u for u in http.gets)
    assert f"{BASE}/local/embed" not in http.gets
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='webexplore.iframe'"
    ).fetchall()
    iframes = [json.loads(r[0]) for r in rows]
    assert any(
        d["url"] == "https://realtimesupport.clients6.google.com/static/proxy.html"
        and d["cross_host"] is True
        for d in iframes
    )
    assert any(
        d["url"] == f"{BASE}/local/embed" and d["cross_host"] is False for d in iframes
    )
    assert all(not d["url"].startswith("javascript:") for d in iframes)


JS_INTEL_BODY = """var config = {
  apiKey: "AIzaSyAP9Wa9ATduqP-sOu3NFacCRoqYfPck4_o",
  chat: "https://realtimesupport.clients6.google.com/v2/changes:list",
  rpc: "google.internal.realtimesupport.v2.ChangeService2",
  api: "https://firefly-pa.googleapis.com/$rpc/StudioManagement"
};
"""

INNERTUBE_BODY = """var c = {
  browse: "/youtubei/v1/browse",
  player: "/youtubei/v1/player"
};
"""


def test_js_body_intel_is_harvested(ctx: ModuleContext) -> None:
    """A crawled same-host JS body is public recon material: Google VRP bugs
    worth $14k-$148k were found by reading exactly this surface — API keys
    (Dalton's realtimesupport key), clients6 google.com hosts (the internal
    API alias), googleapis endpoints, and google.internal.* RPC names
    (Brutecat's proto-leak class). The crawler already fetches the body;
    this harvests the intel without a single extra request."""
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, JS_INTEL_BODY, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    findings = [
        f for f in ctx.evidence.findings_for(BASE) if f["title"].startswith("js intel")
    ]
    kinds = {f["title"].split(": ", 1)[1] for f in findings}
    assert "google_api_key" in kinds
    assert "clients6_host" in kinds
    assert "google_internal_rpc" in kinds
    assert "googleapis_host" in kinds
    key = [f for f in findings if f["title"].endswith("google_api_key")][0]
    assert key["evidence"]["values"] == ["AIzaSyAP9Wa9ATduqP-sOu3NFacCRoqYfPck4_o"]
    clients6 = [f for f in findings if f["title"].endswith("clients6_host")][0]
    assert clients6["evidence"]["values"] == [
        "https://realtimesupport.clients6.google.com"
    ]


def test_js_intel_innertube_endpoint_on_same_host_is_harvested(
    ctx: ModuleContext,
) -> None:
    """YouTube's innertube backend is also served on the app's own host:
    /youtubei/v1/... under *.youtube.com is in engagement scope, unlike
    youtubei.googleapis.com. A path literal in a same-host JS body points
    at where that backend lives, and is exactly the shape a canary GET
    decision needs — the same harvest, zero extra requests."""
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, INNERTUBE_BODY, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    findings = [
        f for f in ctx.evidence.findings_for(BASE) if f["title"].startswith("js intel")
    ]
    kinds = {f["title"].split(": ", 1)[1] for f in findings}
    assert "innertube_endpoint" in kinds
    endpoints = [f for f in findings if f["title"].endswith("innertube_endpoint")][0]
    assert endpoints["evidence"]["values"] == [
        "/youtubei/v1/browse",
        "/youtubei/v1/player",
    ]


def test_js_intel_not_injected_into_findings_of_html_pages(
    ctx: ModuleContext,
) -> None:
    """An HTML page with a literal 'google.internal.foo' string is not a JS
    body — the harvest targets fetched JavaScript, not markup the crawler
    already parses structurally."""
    http = FakeHttp(_site(**{BASE: (200, "<html>google.internal.foo</html>", {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert not any(
        f["title"].startswith("js intel") for f in ctx.evidence.findings_for(BASE)
    )


KEVLAR_URL = (
    f"{BASE}/s/_/ytmainappweb/_/js/k=ytmainappweb.kevlar_base/m=kevlar_base_module"
)


def test_js_intel_harvested_when_content_type_is_javascript(ctx: ModuleContext) -> None:
    """YouTube serves its largest JS bundle at a path that does NOT end in
    .js: /s/_/ytmainappweb/_/js/k=.../m=kevlar_base_module. The production
    crawl of www.youtube.com fetched kevlar_base as an endpoint but the
    extension gate silently skipped the biggest recon surface on the host.
    A served Content-Type of text/javascript is the authoritative signal —
    real CDNs (Google's included) set it on such bundles."""
    index = (
        "<!DOCTYPE html><html><body>"
        f'<a href="{KEVLAR_URL}">Bundle</a>'
        '<a href="/esm-bundle">ESM</a>'
        "</body></html>"
    )
    http = FakeHttp(
        _site(
            **{
                BASE: (200, index, {"Server": "nginx/1.25"}),
                KEVLAR_URL: (200, JS_INTEL_BODY, {"Content-Type": "text/javascript"}),
                f"{BASE}/esm-bundle": (
                    200,
                    JS_INTEL_BODY,
                    {"Content-Type": "application/javascript; charset=utf-8"},
                ),
            }
        )
    )
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    findings = [
        f for f in ctx.evidence.findings_for(BASE) if f["title"].startswith("js intel")
    ]
    urls = {f["evidence"]["url"] for f in findings}
    assert KEVLAR_URL in urls
    assert f"{BASE}/esm-bundle" in urls


def test_html_with_html_content_type_is_never_scanned_even_if_linked(
    ctx: ModuleContext,
) -> None:
    """Content-Type is a gate, not a free pass: a page served as text/html
    that happens to carry a .js-ish path must not be scanned — markup is the
    crawler's structural domain, and scanning it would double-report."""
    http = FakeHttp(
        _site(
            **{
                f"{BASE}/static/app.js": (
                    200,
                    "<html>google.internal.foo</html>",
                    {"Content-Type": "text/html"},
                )
            }
        )
    )
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert not any(
        f["title"].startswith("js intel") for f in ctx.evidence.findings_for(BASE)
    )


def test_endpoints_are_deduplicated(ctx: ModuleContext) -> None:
    """Two links to /contact with different queries = one endpoint."""
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    out = plugin.run([BASE], ctx)

    paths = [e["path"] for e in out["results"][0]["endpoints"]]
    assert paths.count("/contact") == 1


# -------------------------------------------------------------- findings


def test_login_form_finding(ctx: ModuleContext) -> None:
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    titles = _titles(ctx)
    assert "login form at http://in-scope.test/login" in titles


def test_sensitive_parameter_finding_hides_value(ctx: ModuleContext) -> None:
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = [
        f
        for f in ctx.evidence.findings_for(BASE)
        if f["title"].startswith("sensitive parameter in URL")
    ]
    assert len(rows) == 1
    assert rows[0]["severity"] == "medium"
    assert rows[0]["evidence"]["param"] == "token"
    # the VALUE must never be recorded — not in the url, not anywhere
    assert rows[0]["evidence"]["url"] == f"{BASE}/contact"
    assert "s3cr3t" not in json.dumps(rows[0]["evidence"])
    assert "letmein" not in json.dumps(rows[0]["evidence"])


def test_sensitive_html_comment_finding(ctx: ModuleContext) -> None:
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = [
        f
        for f in ctx.evidence.findings_for(BASE)
        if f["title"].startswith("html comment may leak info")
    ]
    assert len(rows) == 1
    assert rows[0]["severity"] == "low"
    assert "TODO" in rows[0]["evidence"]["snippet"]
    # full comment is truncated to a 200-char snippet
    assert len(rows[0]["evidence"]["snippet"]) <= 200


def test_technology_fingerprint_finding(ctx: ModuleContext) -> None:
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    titles = _titles(ctx)
    assert "technology fingerprint: Server: nginx/1.25" in titles


def test_directory_listing_finding(ctx: ModuleContext) -> None:
    pages = _site(**{BASE: (200, "<html>Index of /var/www</html>", {})})
    http = FakeHttp(pages)
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = [
        f
        for f in ctx.evidence.findings_for(BASE)
        if f["title"].startswith("directory listing")
    ]
    assert len(rows) == 1
    assert rows[0]["severity"] == "medium"


def test_robots_and_sitemap_are_parsed(ctx: ModuleContext) -> None:
    pages = _site(
        **{
            f"{BASE}/robots.txt": (200, ROBOTS_TXT, {}),
            f"{BASE}/sitemap.xml": (200, SITEMAP_XML, {}),
            f"{BASE}/admin": (200, "<html>admin</html>", {}),
            f"{BASE}/from-sitemap": (200, "<html>from sitemap</html>", {}),
        }
    )
    http = FakeHttp(pages)
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    titles = _titles(ctx)
    assert "robots.txt present" in titles
    assert "sitemap.xml present" in titles
    # disallowed path + sitemap URL both become crawl targets
    assert f"{BASE}/admin" in http.gets
    assert f"{BASE}/from-sitemap" in http.gets

    robots = [
        f for f in ctx.evidence.findings_for(BASE) if f["title"] == "robots.txt present"
    ][0]
    assert robots["evidence"]["disallow_entries"] == 1
    assert robots["evidence"]["sitemap_present"] is True
    # the paths themselves are the intel: a site declaring "do not crawl" is
    # marking its interesting surface, and a count alone cannot seed further
    # work (support.google.com carries 7 such entries)
    assert robots["evidence"]["disallow_paths"] == ["/admin"]


def test_findings_land_in_evidence_store(ctx: ModuleContext, tmp_path) -> None:
    """Findings are persisted, not just returned in the result dict."""
    http = FakeHttp(_site())
    plugin = WebExplorePlugin(http=http)
    out = plugin.run([BASE], ctx)

    stored = ctx.evidence.findings_for(BASE)
    assert len(stored) == out["results"][0]["findings_count"]
    assert len(stored) > 0
    assert all(f["module"] == "webexplore" for f in stored)


def test_error_page_is_skipped_without_crashing(ctx: ModuleContext) -> None:
    """A connection failure on a discovered link is audited and moved past."""
    pages = _site(**{BASE: (200, '<a href="/broken">broken</a>', {})})
    http = FakeHttp(pages)  # /broken is not in the map
    plugin = WebExplorePlugin(http=http)
    out = plugin.run([BASE], ctx)

    assert f"{BASE}/broken" in http.gets
    eps = _endpoints(out)
    assert ("/broken", "GET") not in eps  # never parsed into an endpoint
    assert out["results"][0]["findings_count"] > 0


def test_provider_exception_does_not_kill_crawl(ctx: ModuleContext) -> None:
    class ExplodingHttp(FakeHttp):
        def get(self, url, headers=None, timeout=15.0):
            raise OSError("provider exploded")

    plugin = WebExplorePlugin(http=ExplodingHttp())
    out = plugin.run([BASE], ctx)

    # base + robots.txt + sitemap.xml all attempted, all survive the explosion
    assert out["results"][0]["pages_fetched"] == 3
    audit = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    assert any(r[0] == "webexplore.fetch" for r in audit)


# --------------------------------------------------------- scheme probing


def test_scheme_probe_prefers_https(ctx: ModuleContext) -> None:
    net = StubNet(tls_ports={443})
    http = FakeHttp({"https://in-scope.test": (200, "<html>hi</html>", {})})
    plugin = WebExplorePlugin(http=http, net=net)
    out = plugin.run(["in-scope.test"], ctx)

    assert out["results"][0]["base_url"] == "https://in-scope.test"
    assert ("10.10.14.10", 443) in net.tls_calls


def test_scheme_probe_falls_back_to_http(ctx: ModuleContext) -> None:
    net = StubNet(tls_ports=set())  # 443 speaks no TLS
    http = FakeHttp({BASE: (200, "<html>hi</html>", {})})
    plugin = WebExplorePlugin(http=http, net=net)
    out = plugin.run(["in-scope.test"], ctx)

    assert out["results"][0]["base_url"] == BASE
    assert ("10.10.14.10", 80) in net.tcp_calls


# --------------------------------------------------------------- config


def test_config_applied_when_not_explicit(ctx: ModuleContext) -> None:
    """No explicit limits → saber.yaml / GuardrailConfig decides them."""
    pages = _site(
        **{
            BASE: (200, '<a href="/about">about</a>', {}),
            f"{BASE}/about": (200, '<a href="/deep">deep</a>', {}),
            f"{BASE}/deep": (200, "<html>deep</html>", {}),
        }
    )
    http = FakeHttp(pages)
    ctx.config.webexplore_max_depth = 0  # base page only
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert f"{BASE}/about" not in http.gets


def test_explicit_limits_win_over_config(ctx: ModuleContext) -> None:
    pages = _site(
        **{
            BASE: (200, '<a href="/about">about</a>', {}),
            f"{BASE}/about": (200, '<a href="/deep">deep</a>', {}),
            f"{BASE}/deep": (200, "<html>deep</html>", {}),
        }
    )
    http = FakeHttp(pages)
    ctx.config.webexplore_max_depth = 0
    plugin = WebExplorePlugin(max_depth=1, http=http)  # explicit
    plugin.run([BASE], ctx)

    assert f"{BASE}/about" in http.gets
    assert f"{BASE}/deep" not in http.gets


# ------------------------------------------------------- rate limiting


def _delay_ctx(tmp_path, delay: float, **cfg_extra) -> ModuleContext:
    """Context with only the given webexplore config — delay tests are about
    pacing, not scope, so the scope is the same single host."""
    cfg = GuardrailConfig(webexplore_delay_sec=delay, **cfg_extra)
    scope = Scope(allow=["in-scope.test"], deny=[])
    return ModuleContext(
        scope=ScopeGate(scope, resolver=_RESOLVE),
        evidence=EvidenceStore(tmp_path / "t.db"),
        config=cfg,
    )


def test_delay_between_requests_from_config(tmp_path, monkeypatch) -> None:
    """The crawl sleeps `delay_sec` BETWEEN requests — never before the first
    one — so a crawl of a production target stays paced, not hammering."""
    sleeps: list[float] = []
    monkeypatch.setattr("saber.plugins.webexplore.time.sleep", sleeps.append)
    pages = _site(
        **{
            BASE: (200, '<a href="/a">a</a><a href="/b">b</a>', {}),
            f"{BASE}/a": (200, "<html>a</html>", {}),
            f"{BASE}/b": (200, "<html>b</html>", {}),
        }
    )
    http = FakeHttp(pages)
    ctx = _delay_ctx(tmp_path, 0.5, webexplore_max_depth=0)
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert f"{BASE}/a" not in http.gets  # depth 0: base page only
    # base + robots.txt + sitemap.xml attempts, only base exists in the map
    assert len(http.gets) == 3
    assert sleeps == [0.5, 0.5]  # one sleep between each pair of fetches


def test_delay_counted_against_failed_fetches_too(tmp_path, monkeypatch) -> None:
    """A connection failure still counts as an attempt: the NEXT request keeps
    the delay. (Compliance does not pause because the server said no.)"""
    sleeps: list[float] = []
    monkeypatch.setattr("saber.plugins.webexplore.time.sleep", sleeps.append)
    pages = _site(**{BASE: (200, '<a href="/broken">broken</a>', {})})
    http = FakeHttp(pages)  # /broken missing → connection failure
    ctx = _delay_ctx(tmp_path, 0.25, webexplore_max_depth=1)
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert f"{BASE}/broken" in http.gets
    assert len(sleeps) == len(http.gets) - 1


def test_explicit_delay_wins_over_config(tmp_path, monkeypatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("saber.plugins.webexplore.time.sleep", sleeps.append)
    pages = _site(**{BASE: (200, '<a href="/a">a</a>', {})})
    http = FakeHttp(pages)
    ctx = _delay_ctx(tmp_path, 0.5)
    plugin = WebExplorePlugin(delay_sec=0.75, http=http)
    plugin.run([BASE], ctx)

    assert sleeps == [0.75] * (len(http.gets) - 1)


def test_delay_disabled_when_zero(tmp_path, monkeypatch) -> None:
    """delay_sec = 0 is the explicit off-switch — no sleep at all."""
    sleeps: list[float] = []
    monkeypatch.setattr("saber.plugins.webexplore.time.sleep", sleeps.append)
    pages = _site(**{BASE: (200, '<a href="/a">a</a>', {})})
    http = FakeHttp(pages)
    ctx = _delay_ctx(tmp_path, 0.0)
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert sleeps == []
    assert len(http.gets) >= 2


def test_dry_run_audits_delay_sec(tmp_path) -> None:
    """The dry-run contract must advertise the pacing it would use."""
    from dataclasses import replace

    ctx = _delay_ctx(tmp_path, 0.0)
    ctx.config = replace(ctx.config, webexplore_delay_sec=1.25)
    ctx.dry_run = True
    http = FakeHttp(boom=True)
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='webexplore.dry_run'"
    ).fetchall()
    assert '"delay_sec": 1.25' in rows[0][0]


# --------------------------------------------------------- DOM sink markers

JS_DOM_SINK_BODY = (
    'window.addEventListener("message", function(e) {\n'
    "  var d = JSON.parse(e.data);\n"
    '  document.getElementById("out").innerHTML = d.html;\n'
    "});\n"
    "window.onmessage = function (event) {\n"
    '  if (event.origin !== "https://trusted.example") return;\n'
    "  handle(event.data);\n"
    "};\n"
    'addMessageHandler("message", function (msg) { sink(msg.data); });\n'
    "function run(code) { eval(code); }\n"
    'var F = Function("return 1");\n'
    "var h = location.hash;\n"
    "var m = medieval(1);  // not an eval sink despite the substring\n"
)

LISTENER_BODY_NO_CHECK = (
    'window.addEventListener("message", function(e) {\n  render(e.data);\n});\n'
)


def _js_kinds(ctx: ModuleContext) -> set[str]:
    return {
        f["title"].split(": ", 1)[1]
        for f in ctx.evidence.findings_for(BASE)
        if f["title"].startswith("js intel")
    }


def _listener_rows(ctx: ModuleContext) -> list[dict]:
    return [
        f
        for f in ctx.evidence.findings_for(BASE)
        if "postMessage listener" in f["title"]
    ]


def test_dom_sink_markers_harvested(ctx: ModuleContext) -> None:
    """eval()/Function() and location.hash reads are the classic DOM sink
    plumbing; a same-host JS body is public recon material and the crawler
    already has it in hand. Markers are recorded as info intel — they say
    the code path exists, nothing more."""
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, JS_DOM_SINK_BODY, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    kinds = _js_kinds(ctx)
    assert "dom_eval_sink" in kinds
    assert "dom_function_sink" in kinds
    assert "location_hash_read" in kinds
    # "medieval(" must not read as an eval sink
    eval_row = [
        f for f in ctx.evidence.findings_for(BASE) if "dom_eval_sink" in f["title"]
    ][0]
    assert eval_row["evidence"]["values"] == ["eval("]
    assert eval_row["severity"] == "info"


def test_postmessage_listener_without_origin_check_is_low(ctx: ModuleContext) -> None:
    """A message handler whose window never references .origin accepts ANY
    origin's messages — a cross-origin sink candidate. A compiled bundle may
    validate in another chunk, so this is a LOW triage cue, never a verdict."""
    http = FakeHttp(
        _site(**{f"{BASE}/static/app.js": (200, LISTENER_BODY_NO_CHECK, {})})
    )
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = _listener_rows(ctx)
    assert len(rows) == 1
    assert rows[0]["severity"] == "low"
    assert rows[0]["title"] == (
        "postMessage listener without local origin validation (sink candidate)"
    )
    assert rows[0]["evidence"]["origin_checked_locally"] is False
    assert rows[0]["evidence"]["line"] == 1
    assert "addEventListener" in rows[0]["evidence"]["snippet"]
    assert len(rows[0]["evidence"]["snippet"]) <= 200


def test_postmessage_listener_with_origin_check_is_info(ctx: ModuleContext) -> None:
    """The healthy case is recorded too: a handler validating event.origin is
    an info row, so the intel map shows which listeners were checked."""
    body = (
        'window.addEventListener("message", function(event) {\n'
        '  if (event.origin !== "https://trusted.example") return;\n'
        "  handle(event.data);\n"
        "});\n"
    )
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, body, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = _listener_rows(ctx)
    assert len(rows) == 1
    assert rows[0]["severity"] == "info"
    assert rows[0]["title"] == "postMessage listener with local .origin reference"
    assert rows[0]["evidence"]["origin_checked_locally"] is True


def test_minified_origin_reference_still_detected(ctx: ModuleContext) -> None:
    """Minified code keeps the .origin property read whatever the parameter
    is named (t.origin), and a bracket spelling ["origin"] counts too."""
    body = (
        "window.onmessage=function(t){if(t.origin!==l)return;n(t.data)};\n"
        'self.onmessage=function(x){q(x["origin"])&&r(x.data)};\n'
    )
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, body, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = _listener_rows(ctx)
    assert len(rows) == 2
    assert all(r["severity"] == "info" for r in rows)


def test_postmessage_listeners_capped(ctx: ModuleContext) -> None:
    """A bundle with many listeners produces a bounded set of findings plus
    one cap note, not a finding storm."""
    body = "".join(
        f'window.addEventListener("message", function(e) {{ s{i}(e.data); }});\n'
        for i in range(12)
    )
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, body, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = _listener_rows(ctx)
    assert len(rows) == 11  # 10 listeners + 1 cap note
    assert sum(1 for r in rows if r["severity"] == "low") == 10
    cap = [r for r in rows if r["title"].startswith("postMessage listeners:")][0]
    assert cap["evidence"]["cap"] == 10


def test_dom_sink_harvest_targets_js_only(ctx: ModuleContext) -> None:
    """An HTML page carrying a postMessage listener literal is markup the
    crawler parses structurally — the sink harvest reads JS bodies."""
    http = FakeHttp(
        _site(
            **{
                BASE: (
                    200,
                    '<html><script>window.addEventListener("message",'
                    "function(e){sink(e.data)});</script></html>",
                    {},
                )
            }
        )
    )
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    assert _listener_rows(ctx) == []
    assert "dom_eval_sink" not in _js_kinds(ctx)


# -------------------------------------------------- message plumbing noise
#
# Field lesson (Meta engagement, 16 Nov 2026): the broad `.onmessage=` half
# of the listener pattern counted socket/MessageChannel/worker plumbing as
# "cross-origin sink candidates" — 14 LOW rows, of which only a couple were
# even page-level. The RECEIVER decides, not the property name.

PLUMBING_BODY = (
    "var ws = new WebSocket(u);\n"
    "ws.onmessage = function(e) { handle(e.data); };\n"
    "port.onmessage = function(e) { push(e.data); };\n"
    "this.#M.onmessage = function(e) { route(e.data); };\n"
    '(ch = new BroadcastChannel("x")).onmessage = function(e) { bc(e.data); };\n'
    'n.addEventListener("message", function(e) { fan(e.data); });\n'
)


def _plumbing_rows(ctx: ModuleContext) -> list[dict]:
    return [
        f
        for f in ctx.evidence.findings_for(BASE)
        if f["title"].startswith("message plumbing")
    ]


def test_non_page_message_plumbing_is_info_not_low(ctx: ModuleContext) -> None:
    """A `.onmessage=` on a socket, port, worker or private field receives
    from its own peer — it is plumbing, never a cross-origin sink. The intel
    is kept as ONE info row so nothing is silently lost, and not a single
    LOW is minted for it (deepdiver's field lesson, applied to webexplore)."""
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, PLUMBING_BODY, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = ctx.evidence.findings_for(BASE)
    listener_lows = [
        f
        for f in rows
        if f["severity"] == "low" and "postMessage listener" in f["title"]
    ]
    assert listener_lows == []
    plumbing = _plumbing_rows(ctx)
    assert len(plumbing) == 1
    assert plumbing[0]["severity"] == "info"
    assert {"ws", "port", "this.#M", "n", "(unattributable)"} <= set(
        plumbing[0]["evidence"]["receivers"]
    )


def test_page_level_listeners_stay_low(ctx: ModuleContext) -> None:
    """window/self/globalThis — and a bare global addEventListener — are the
    page's own message channel: the real cross-origin sink class stays LOW.
    A lookalike `bareListener(...)` must not be mistaken for a listener."""
    body = (
        'bareListener("message", function(e) { z(e.data); });\n'
        'addEventListener("message", function(e) { a(e.data); });\n'
        'window.addEventListener("message", function(e) { b(e.data); });\n'
        "globalThis.onmessage = function(e) { c(e.data); };\n"
    )
    http = FakeHttp(_site(**{f"{BASE}/static/app.js": (200, body, {})}))
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = _listener_rows(ctx)
    assert len(rows) == 3
    assert all(r["severity"] == "low" for r in rows)
    assert _plumbing_rows(ctx) == []


# ------------------------------------------------------ login form dedupe
#
# An SPA serves the same login shell on every path. Recording a LOW per
# page minted 53 rows on the Meta engagement, most on paths like
# /sitemap.xml that are not login pages at all.

SHELL_HTML = (
    "<html><body>"
    '<a href="/about">a</a><a href="/contact">c</a>'
    '<form action="" method="post">'
    '<input name="email"><input type="password" name="pass">'
    "</form></body></html>"
)


def test_login_form_reported_once_across_spa_shell(ctx: ModuleContext) -> None:
    """The same form served on three paths collapses to a single finding
    that records where it was seen — the surface, not the page count."""
    http = FakeHttp(
        {
            BASE: (200, SHELL_HTML, {}),
            f"{BASE}/about": (200, SHELL_HTML, {}),
            f"{BASE}/contact": (200, SHELL_HTML, {}),
        }
    )
    plugin = WebExplorePlugin(http=http)
    plugin.run([BASE], ctx)

    rows = [
        f
        for f in ctx.evidence.findings_for(BASE)
        if f["title"].startswith("login form at ")
    ]
    assert len(rows) == 1
    assert rows[0]["severity"] == "low"
    ev = rows[0]["evidence"]
    assert ev["occurrences"] == 3
    assert set(ev["pages"]) == {BASE, f"{BASE}/about", f"{BASE}/contact"}
    assert ev["password_field"] is True
