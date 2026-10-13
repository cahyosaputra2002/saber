"""RDNS plugin tests — fully hermetic: no request, no DNS, no real sleep.

A fake HttpProvider answers with canned ip.thc.org text pages, and the token
bucket is driven by an injected constant clock and a recording sleeper, so the
parser, pagination, throttling, scope handling, dry-run, failure modes and
evidence recording are all asserted deterministically.
"""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.http import HttpResponse
from saber.core.plugin import ModuleContext
from saber.core.registry import registry
from saber.core.scope import Scope, ScopeDecision, ScopeGate
from saber.plugins.rdns import RdnsPage, RdnsPlugin, TokenBucket, parse_rdns

BASE = "https://ip.thc.org"

PAGE1 = (
    ";ASN: 13335\n"
    ";Org: Cloudflare, Inc.\n"
    ";City: San Francisco\n"
    ";Country: United States\n"
    ";GPS: 37.7757,-122.393\n"
    ";IP: 1.1.1.1\n"
    ";;Entries: 3/6130749\n"
    ";;Rate Limit: You can make 250 requests (Replenishes at 0.50/sec)\n"
    ";;Next Page: https://ip.thc.org/1.1.1.1?p=token-page-2\n"
    "  one.one.one.one  \n"
    "\n"
    "1.1.1.1.in-addr.arpa\n"
    "cloudflare-dns.com\n"
)

PAGE2 = (
    ";ASN: 13335\n"
    ";Org: Cloudflare, Inc.\n"
    ";;Entries: 2/6130749\n"
    ";;Rate Limit: You can make 248 requests (Replenishes at 0.50/sec)\n"
    "host-1.example.net\n"
    "host-2.example.net\n"
)

NOT_FOUND_BODY = ";;Entries: 0/6130749\n"

PAGE1_HOSTNAMES = ["one.one.one.one", "1.1.1.1.in-addr.arpa", "cloudflare-dns.com"]
PAGE2_HOSTNAMES = ["host-1.example.net", "host-2.example.net"]

IN_SCOPE = "10.10.14.10"
IN_SCOPE_2 = "10.10.14.11"
DENIED = "10.10.14.5"               # denied inside an allowed /24, on purpose
LOOKED_UP = "1.1.1.1"               # allow-listed as a bare address


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------

class FakeRdns:
    """Deterministic stand-in for RealHttp. Unknown URLs -> 404 like the API."""

    def __init__(self, pages: dict[str, HttpResponse] | None = None,
                 default_status: int = 404) -> None:
        self.pages = dict(pages or {})
        self.default_status = default_status
        self.calls: list[dict] = []

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0) -> HttpResponse:
        self.calls.append({"url": url, "headers": dict(headers or {}),
                           "timeout": timeout})
        if url in self.pages:
            return self.pages[url]
        return HttpResponse(status=self.default_status, url=url,
                            body=NOT_FOUND_BODY)


class EndlessRdns(FakeRdns):
    """Every page points at a fresh next page — used to prove max_pages holds."""

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0) -> HttpResponse:
        self.calls.append({"url": url, "headers": dict(headers or {}),
                           "timeout": timeout})
        body = PAGE1.replace("https://ip.thc.org/1.1.1.1?p=token-page-2",
                             url + "&p=more")
        return HttpResponse(status=200, url=url, body=body)


class RaisingRdns(FakeRdns):
    """Any GET is a bug — used to prove dry_run sends nothing."""

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0) -> HttpResponse:
        raise AssertionError(f"unexpected http.get({url})")


class BareScope:
    """A scope gate without a resolver — hostnames cannot be resolved here."""

    def check(self, target: str) -> ScopeDecision:
        return ScopeDecision(target=target, resolved=[], allowed=True,
                             reason="always allowed")


class FakeClock:
    """Returns a constant timestamp, so elapsed time is always zero."""

    def __init__(self, t: float = 1000.0) -> None:
        self.t = t
        self.calls = 0

    def __call__(self) -> float:
        self.calls += 1
        return self.t


# ---------------------------------------------------------------------------
# fixtures / helpers
# ---------------------------------------------------------------------------

def make_ctx(tmp_path, allow: list[str] | None = None,
             deny: list[str] | None = None, resolver=None,
             dry_run: bool = False, config=None) -> ModuleContext:
    store = EvidenceStore(tmp_path / "t.db")
    scope = Scope(allow=list(allow or ["10.10.14.0/24", LOOKED_UP]),
                  deny=list(deny or [DENIED]))
    return ModuleContext(
        scope=ScopeGate(scope, resolver=resolver),
        evidence=store,
        config=config or GuardrailConfig(),
        dry_run=dry_run,
    )


@pytest.fixture
def http() -> FakeRdns:
    return FakeRdns()


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    return make_ctx(tmp_path)


@pytest.fixture
def dry_ctx(tmp_path) -> ModuleContext:
    return make_ctx(tmp_path, dry_run=True)


def audit_rows(ctx: ModuleContext) -> list[tuple[str, str]]:
    return ctx.evidence._conn.execute(  # noqa: SLF001
        "SELECT action, detail FROM audit_log"
    ).fetchall()


def actions(ctx: ModuleContext) -> list[str]:
    return [a for a, _ in audit_rows(ctx)]


def audit_detail(ctx: ModuleContext, action: str) -> list[str]:
    return [d for a, d in audit_rows(ctx) if a == action]


def page_urls(http: FakeRdns) -> list[str]:
    return [c["url"] for c in http.calls]


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

def test_parse_headers_and_entries():
    page = parse_rdns(PAGE1)
    assert page.hostnames == PAGE1_HOSTNAMES
    assert page.meta["ASN"] == "13335"
    assert page.meta["Org"] == "Cloudflare, Inc."
    assert page.meta["City"] == "San Francisco"
    assert page.meta["Country"] == "United States"
    assert page.meta["GPS"] == "37.7757,-122.393"
    assert page.meta["IP"] == "1.1.1.1"


def test_parse_strips_whitespace_and_blank_lines():
    page = parse_rdns("\n  \t\n  one.example.com  \n\n\ttwo.example.com\t\n\n")
    assert page.hostnames == ["one.example.com", "two.example.com"]


def test_parse_next_page_url():
    assert parse_rdns(PAGE1).next_url == f"{BASE}/1.1.1.1?p=token-page-2"


def test_parse_no_next_page():
    assert parse_rdns(PAGE2).next_url is None


def test_parse_entries_count_fields():
    page = parse_rdns(PAGE1)
    assert page.entries == 3
    assert page.entries_total == 6130749


def test_parse_entries_count_matches_parsed_lines():
    assert parse_rdns(PAGE2).entries == len(PAGE2_HOSTNAMES)


def test_parse_rate_limit_header():
    page = parse_rdns(PAGE1)
    assert page.rate_remaining == 250
    assert page.rate_per_sec == "0.50"


def test_parse_rate_limit_header_second_page():
    page = parse_rdns(PAGE2)
    assert page.rate_remaining == 248


def test_parse_empty_body():
    page = parse_rdns("")
    assert page.hostnames == []
    assert page.next_url is None
    assert page.entries is None


def test_parse_none_body():
    assert parse_rdns(None).hostnames == []


def test_parse_garbage_body_does_not_crash():
    page = parse_rdns(";;;;\n;Nope\n;;;Broken:\n   \n@@@\n%%\n<not-a-host>\n")
    assert page.hostnames == []
    assert page.next_url is None


def test_parse_filters_non_hostname_lines():
    body = "ok.example.com\nnot a host\n-example.com\nlocalhost\n1.2.3.4\n"
    assert parse_rdns(body).hostnames == ["ok.example.com", "localhost",
                                          "1.2.3.4"]


def test_parse_header_without_colon_is_ignored():
    page = parse_rdns(";decorative banner\n;ASN: 1\nhost.example.com\n")
    assert page.hostnames == ["host.example.com"]
    assert "decorative banner" not in page.meta
    assert page.meta["ASN"] == "1"


def test_rdns_page_defaults():
    page = RdnsPage()
    assert page.hostnames == []
    assert page.meta == {}
    assert page.entries is None
    assert page.entries_total is None
    assert page.rate_remaining is None


# ---------------------------------------------------------------------------
# token bucket
# ---------------------------------------------------------------------------

def test_token_bucket_rejects_bad_params():
    with pytest.raises(ValueError):
        TokenBucket(0, 10)
    with pytest.raises(ValueError):
        TokenBucket(1, 0)


def test_token_bucket_burst_never_waits():
    bucket = TokenBucket(0.5, 250)
    waits = [bucket.acquire() for _ in range(100)]
    assert all(w == 0.0 for w in waits)
    assert bucket.wait_count == 0


def test_token_bucket_waits_for_refill():
    sleeps: list[float] = []
    bucket = TokenBucket(0.5, 1, clock=FakeClock(), sleeper=sleeps.append)
    assert bucket.acquire() == 0.0          # the single burst token
    assert bucket.acquire() == 2.0          # 1 token / 0.5 per sec
    assert bucket.acquire() == 2.0
    assert sleeps == [2.0, 2.0]
    assert bucket.wait_count == 2
    assert bucket.wait_total == 4.0


# ---------------------------------------------------------------------------
# plugin metadata & registration
# ---------------------------------------------------------------------------
def test_every_page_is_audited(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=200, url="", body=PAGE1)
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    plugin.run([LOOKED_UP], ctx)
    details = audit_detail(ctx, "rdns.page")
    # PAGE1 advertises a next page, which the fake answers with 404.
    assert len(details) == 2
    assert '"status": 200' in details[0]
    assert '"status": 404' in details[1]


def test_plugin_metadata():
    plugin = RdnsPlugin()
    assert plugin.name == "rdns"
    assert plugin.risk_level == "passive"


def test_plugin_self_registers():
    plugin = registry.get("rdns")
    assert plugin is not None
    assert isinstance(plugin, RdnsPlugin)


def test_returns_module_shape(http, ctx):
    plugin = RdnsPlugin(http=http)
    out = plugin.run([], ctx)
    assert out["module"] == "rdns"
    assert out["results"] == []
    assert page_urls(http) == []


# ---------------------------------------------------------------------------
# single-IP query
# ---------------------------------------------------------------------------

def test_single_ip_query_records_finding(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=200, url="", body=PAGE1)
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([LOOKED_UP], ctx)

    assert out["results"][0]["hostnames"] == PAGE1_HOSTNAMES
    assert out["results"][0]["status"] == "ok"
    assert out["results"][0]["org"] == "Cloudflare, Inc."
    found = ctx.evidence.findings_for(LOOKED_UP)
    assert len(found) == 1
    assert found[0]["severity"] == "info"
    assert found[0]["evidence"]["asn"] == "13335"
    assert found[0]["evidence"]["hostnames"] == PAGE1_HOSTNAMES
    assert found[0]["evidence"]["entries_total"] == 6130749
    assert found[0]["evidence"]["source"] == "ip.thc.org"


def test_query_url_user_agent_and_timeout(http, ctx):
    plugin = RdnsPlugin(http=http)
    plugin.run([IN_SCOPE], ctx)
    assert page_urls(http) == [f"{BASE}/{IN_SCOPE}?l=100"]
    call = http.calls[0]
    assert call["headers"]["User-Agent"] == "saber-rdns/1.0 (+authorized-use)"
    assert call["timeout"] == 30


def test_run_done_audit(http, ctx):
    plugin = RdnsPlugin(http=http)
    plugin.run([IN_SCOPE], ctx)
    assert "rdns.done" in actions(ctx)


# ---------------------------------------------------------------------------
# pagination
# ---------------------------------------------------------------------------

def test_pagination_follows_next_page(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=200, url="", body=PAGE1)
    http.pages[f"{BASE}/{LOOKED_UP}?p=token-page-2"] = HttpResponse(
        status=200, url="", body=PAGE2)
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([LOOKED_UP], ctx)

    assert page_urls(http) == [f"{BASE}/{LOOKED_UP}?l=100",
                               f"{BASE}/{LOOKED_UP}?p=token-page-2"]
    assert out["results"][0]["hostnames"] == PAGE1_HOSTNAMES + PAGE2_HOSTNAMES
    assert out["results"][0]["pages"] == 2
    assert out["results"][0]["rate_limit_remaining"] == 248


def test_pagination_stops_without_next_page(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=200, url="", body=PAGE2)
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    plugin.run([LOOKED_UP], ctx)
    assert len(http.calls) == 1


def test_max_pages_cap_is_respected(tmp_path):
    http = EndlessRdns()
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(max_pages=2, http=http)
    out = plugin.run([IN_SCOPE], ctx)
    assert len(http.calls) == 2
    assert out["results"][0]["pages"] == 2


def test_max_pages_from_config(tmp_path):
    http = EndlessRdns()
    cfg = SimpleNamespace(rdns_max_pages=3)
    ctx = make_ctx(tmp_path, config=cfg)
    plugin = RdnsPlugin(http=http)
    plugin.run([IN_SCOPE], ctx)
    assert len(http.calls) == 3


def test_entry_count_mismatch_is_audited(http, tmp_path):
    body = PAGE1.replace(";;Entries: 3/6130749", ";;Entries: 9/6130749")
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=200, url="", body=body)
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    plugin.run([LOOKED_UP], ctx)
    details = audit_detail(ctx, "rdns.entrymismatch")
    assert len(details) == 1
    assert '"declared": 9' in details[0]
    assert '"parsed": 3' in details[0]


# ---------------------------------------------------------------------------
# throttling
# ---------------------------------------------------------------------------

def test_throttle_does_not_wait_within_burst(http, tmp_path):
    ctx = make_ctx(tmp_path)
    clock = FakeClock()
    sleeps: list[float] = []
    plugin = RdnsPlugin(http=http, clock=clock, sleeper=sleeps.append)
    plugin.run([IN_SCOPE, IN_SCOPE_2, LOOKED_UP], ctx)
    assert sleeps == []
    assert "rate.limit.wait" not in actions(ctx)


def test_throttle_waits_one_per_two_seconds(tmp_path):
    http = FakeRdns()
    ctx = make_ctx(tmp_path)
    clock = FakeClock()
    sleeps: list[float] = []
    plugin = RdnsPlugin(rate_per_sec=0.5, burst=1, http=http,
                        clock=clock, sleeper=sleeps.append)
    plugin.run([IN_SCOPE, IN_SCOPE_2], ctx)

    # First request consumes the burst token; the second waits exactly 2.0s.
    assert sleeps == [2.0]
    assert plugin._bucket.wait_count == 1   # noqa: SLF001
    waits = audit_detail(ctx, "rate.limit.wait")
    assert len(waits) == 1
    assert '"wait_sec": 2.0' in waits[0]
    assert '"rate_per_sec": 0.5' in waits[0]


# ---------------------------------------------------------------------------
# scope & targets
# ---------------------------------------------------------------------------

def test_scope_refused_sends_nothing(http, ctx):
    plugin = RdnsPlugin(http=http)
    out = plugin.run([DENIED], ctx)
    assert page_urls(http) == []
    assert out["results"] == []
    refused = audit_detail(ctx, "scope.refused")
    assert len(refused) == 1
    assert DENIED in refused[0]


def test_out_of_scope_ip_is_refused(http, tmp_path):
    ctx = make_ctx(tmp_path, allow=["10.10.14.0/24"])
    plugin = RdnsPlugin(http=http)
    plugin.run(["8.8.8.8"], ctx)
    assert page_urls(http) == []
    assert "scope.refused" in actions(ctx)


def test_cidr_expansion(http, tmp_path):
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    out = plugin.run(["10.10.14.0/30"], ctx)
    # /30 yields .1 and .2 (network + broadcast excluded by expand_targets)
    assert page_urls(http) == [f"{BASE}/10.10.14.1?l=100",
                               f"{BASE}/10.10.14.2?l=100"]
    assert len(out["results"]) == 2


def test_url_target_is_normalized_to_host(http, tmp_path):
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    plugin.run(["http://1.1.1.1:8080/path"], ctx)
    assert page_urls(http) == [f"{BASE}/{LOOKED_UP}?l=100"]


def test_hostname_resolved_and_scoped(http, tmp_path):
    def resolver(host: str) -> list[str]:
        # The gate reuses this resolver for the scope check too, so it must
        # also answer for the address it just returned.
        if host in ("lab.test", "10.10.14.20"):
            return ["10.10.14.20"]
        return []

    ctx = make_ctx(tmp_path, resolver=resolver)
    plugin = RdnsPlugin(http=http)
    out = plugin.run(["lab.test"], ctx)
    assert page_urls(http) == [f"{BASE}/10.10.14.20?l=100"]
    assert out["results"][0]["ip"] == "10.10.14.20"
    assert out["results"][0]["target"] == "lab.test"


def test_hostname_unresolvable_is_skipped(http, tmp_path):
    ctx = make_ctx(tmp_path, resolver=lambda host: [])
    plugin = RdnsPlugin(http=http)
    out = plugin.run(["ghost.example"], ctx)
    assert page_urls(http) == []
    assert out["results"] == []
    skipped = audit_detail(ctx, "target.skipped")
    assert len(skipped) == 1
    assert '"reason": "not an IP"' in skipped[0]


def test_hostname_skipped_when_scope_has_no_resolver(http, tmp_path):
    ctx = make_ctx(tmp_path)
    ctx.scope = BareScope()          # type: ignore[assignment]
    plugin = RdnsPlugin(http=http)
    plugin.run(["lab.test"], ctx)
    assert page_urls(http) == []
    assert '"reason": "not an IP"' in audit_detail(ctx, "target.skipped")[0]


def test_duplicate_ip_is_queried_once(http, tmp_path):
    def resolver(host: str) -> list[str]:
        if host in ("lab.test", IN_SCOPE):
            return [IN_SCOPE]
        return []

    ctx = make_ctx(tmp_path, resolver=resolver)
    plugin = RdnsPlugin(http=http)
    plugin.run(["lab.test", IN_SCOPE, IN_SCOPE], ctx)
    assert page_urls(http) == [f"{BASE}/{IN_SCOPE}?l=100"]


# ---------------------------------------------------------------------------
# results, failures & disclosure
# ---------------------------------------------------------------------------

def test_empty_result_still_recorded(http, ctx):
    plugin = RdnsPlugin(http=http)
    out = plugin.run([IN_SCOPE], ctx)
    assert out["results"][0]["status"] == "empty"
    assert out["results"][0]["hostnames"] == []
    found = ctx.evidence.findings_for(IN_SCOPE)
    assert len(found) == 1
    assert found[0]["severity"] == "info"
    assert "no hostnames" in found[0]["title"]


def test_malformed_response_does_not_crash(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=200, url="", body=";;;;\n@@@\nnot a host at all\n")
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([LOOKED_UP], ctx)
    assert out["results"][0]["status"] == "empty"
    assert ctx.evidence.findings_for(LOOKED_UP)


def test_transport_error_recorded_not_raised(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=0, url="", body="", error="connection reset")
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([LOOKED_UP], ctx)
    assert out["results"][0]["status"] == "error"
    assert out["results"][0]["findings"] == 0
    assert ctx.evidence.findings_for(LOOKED_UP) == []
    assert "error" in out
    assert "rdns.error" in actions(ctx)


def test_http_500_is_an_error(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=500, url="", body="oops")
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([LOOKED_UP], ctx)
    assert out["results"][0]["status"] == "error"
    assert len(http.calls) == 1          # no retry, no pagination


def test_rate_limit_response_stops_pagination(http, tmp_path):
    http.pages[f"{BASE}/{LOOKED_UP}?l=100"] = HttpResponse(
        status=429, url="", body=";;Rate Limit: slow down")
    ctx = make_ctx(tmp_path)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([LOOKED_UP], ctx)
    assert out["results"][0]["status"] == "ratelimited"
    assert "rdns.ratelimited" in actions(ctx)
    assert len(http.calls) == 1


def test_thirdparty_disclosure_audited_first(http, ctx):
    plugin = RdnsPlugin(http=http)
    plugin.run([IN_SCOPE], ctx)
    first = actions(ctx)[0]
    assert first == "thirdparty.disclosure"
    detail = audit_detail(ctx, "thirdparty.disclosure")[0]
    assert "ip.thc.org" in detail
    assert '"dry_run": false' in detail


# ---------------------------------------------------------------------------
# dry run
# ---------------------------------------------------------------------------

def test_dry_run_touches_no_network(tmp_path):
    http = RaisingRdns()
    ctx = make_ctx(tmp_path, dry_run=True)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([IN_SCOPE], ctx)

    assert page_urls(http) == []
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["would_query"] == f"{BASE}/{IN_SCOPE}?l=100"
    assert "dry.run" in actions(ctx)
    assert ctx.evidence.all_findings() == []


def test_dry_run_estimates_duration(tmp_path):
    http = RaisingRdns()
    ctx = make_ctx(tmp_path, dry_run=True)
    plugin = RdnsPlugin(http=http)
    plugin.run([f"{IN_SCOPE}/30"], ctx)     # /30 -> 2 addresses
    detail = audit_detail(ctx, "dry.run")[0]
    assert '"ips": 2' in detail
    assert '"pages_per_ip": 5' in detail
    assert '"estimated_requests": 10' in detail
    # 10 requests stay well inside the 250-token burst: no waiting expected.
    assert '"estimated_duration_sec": 0.0' in detail


def test_dry_run_discloses_nothing_but_documents_intent(tmp_path):
    http = RaisingRdns()
    ctx = make_ctx(tmp_path, dry_run=True)
    plugin = RdnsPlugin(http=http)
    plugin.run([IN_SCOPE], ctx)
    detail = audit_detail(ctx, "thirdparty.disclosure")[0]
    assert '"dry_run": true' in detail


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------

def test_config_override(tmp_path):
    http = FakeRdns()
    cfg = SimpleNamespace(
        rdns_base_url="https://thc.test",
        rdns_max_results=7,
        rdns_max_pages=1,
        rdns_rate_per_sec=0.5,
        rdns_burst=250,
        rdns_timeout_sec=12,
        rdns_user_agent="custom-agent/9",
    )
    ctx = make_ctx(tmp_path, config=cfg)
    http.pages["https://thc.test/10.10.14.10?l=7"] = HttpResponse(
        status=200, url="", body=PAGE1)
    plugin = RdnsPlugin(http=http)
    out = plugin.run([IN_SCOPE], ctx)

    assert page_urls(http) == ["https://thc.test/10.10.14.10?l=7"]
    assert http.calls[0]["headers"]["User-Agent"] == "custom-agent/9"
    assert http.calls[0]["timeout"] == 12
    assert out["results"][0]["hostnames"] == PAGE1_HOSTNAMES


def test_explicit_constructor_beats_config(tmp_path):
    http = FakeRdns()
    cfg = SimpleNamespace(rdns_max_results=7, rdns_timeout_sec=12)
    ctx = make_ctx(tmp_path, config=cfg)
    plugin = RdnsPlugin(max_results=25, http=http)
    plugin.run([IN_SCOPE], ctx)
    assert page_urls(http) == [f"{BASE}/{IN_SCOPE}?l=25"]
    assert http.calls[0]["timeout"] == 12


def test_missing_config_fields_fall_back_to_defaults(http, ctx):
    plugin = RdnsPlugin(http=http)
    plugin.run([IN_SCOPE], ctx)
    assert page_urls(http) == [f"{BASE}/{IN_SCOPE}?l=100"]


def test_context_replace_keeps_defaults(tmp_path, ctx):
    plugin = RdnsPlugin(http=FakeRdns())
    dry = replace(ctx, dry_run=True)
    assert plugin.run([IN_SCOPE], dry)["results"][0]["dry_run"] is True
