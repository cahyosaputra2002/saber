"""Deepdiver plugin tests -- fully hermetic (Fase 2a: bundle collector).

FakeHttp answers from an exact URL map; unknown URLs are connection
failures, and chosen URLs can be made to raise. No real connection is
ever attempted.

The contracts under test mirror the winning research from Issue 585135317
(delivery.wing.com): one GET of the page, then one GET per in-scope
<script src> -- third-party, inline and non-http scripts are skipped, and
what lands in the evidence store are provenance pointers, not content.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from saber.core import EvidenceStore, Finding, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.plugins.deepdiver import (
    Bundle,
    CdpReproducer,
    DeepdiverPlugin,
    TrustMap,
    compose_chains,
    extract_trust_map,
)

BASE = "http://in-scope.test"
PAGE = f"{BASE}/"
BUNDLE_URL = f"{BASE}/static/bundle.js?version=20221107"
BUNDLE_BODY = "console.log(1);"

HTML_WITH_BUNDLE = (
    "<!DOCTYPE html>\n<html><head>\n"
    '<script src="/static/bundle.js?version=20221107"></script>\n'
    '<script src="https://third-party.test/lib.js"></script>\n'
    "<script>var inline = 1;</script>\n"
    "</head><body></body></html>\n"
)


class FakeHttp:
    """Deterministic HTTP stand-in mirroring test_frameaudit's fake."""

    def __init__(
        self,
        pages: dict[str, tuple[int, str]] | None = None,
        raise_on: set[str] | None = None,
        final_urls: dict[str, str] | None = None,
    ) -> None:
        self.pages = dict(pages or {})
        self.raise_on = set(raise_on or {})
        self.final_urls = dict(final_urls or {})
        self.gets: list[str] = []

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.gets.append(url)
        if url in self.raise_on:
            raise OSError(f"get exploded: {url}")
        entry = self.pages.get(url)
        if entry is None:
            return HttpResponse(status=0, url=url, body="", error="connection refused")
        status, body = entry
        return HttpResponse(
            status=status,
            url=self.final_urls.get(url, url),
            body=body,
            headers={},
            raw_headers=[],
        )

    def post(
        self,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        # deepdiver only sends GETs; the method exists so the fake satisfies
        # the HttpProvider protocol.
        return self.get(url, headers, timeout, follow_redirects)

    def request(
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        return self.get(url, headers, timeout, follow_redirects)


def _RESOLVE(host: str) -> list[str]:
    """Only the engagement host resolves -- anything else is out of scope."""
    return ["10.10.14.10"] if host == "in-scope.test" else []


@pytest.fixture
def ctx(tmp_path: Path) -> ModuleContext:
    scope = Scope(
        allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
        deny=["10.10.14.12"],
    )
    gate = ScopeGate(scope, resolver=_RESOLVE)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def _run(
    ctx_n: ModuleContext,
    pages: dict[str, tuple[int, str]] | None = None,
    targets: list[str] | None = None,
    raise_on: set[str] | None = None,
    final_urls: dict[str, str] | None = None,
    **kwargs: Any,
) -> tuple[dict[str, Any], FakeHttp]:
    http = FakeHttp(pages=pages, raise_on=raise_on, final_urls=final_urls)
    plugin = DeepdiverPlugin(http=http, **kwargs)
    out = plugin.run(targets or [PAGE], ctx_n)
    return out, http


def _audit_actions(ctx_n: ModuleContext) -> list[str]:
    rows = ctx_n.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _bundle_finding(ctx_n: ModuleContext, target: str = PAGE) -> dict[str, Any]:
    rows = [
        f["evidence"]
        for f in ctx_n.evidence.findings_for(target)
        if f["evidence"].get("family") == "bundle.collected"
    ]
    assert rows, "no bundle.collected finding recorded"
    return rows[0]


# ------------------------------------------------------------- collection


def test_collects_in_scope_bundle_and_skips_third_party(ctx: ModuleContext) -> None:
    """The page GET plus each in-scope script src: third-party and inline
    scripts never produce a request, and the skip is audited."""
    out, http = _run(
        ctx,
        pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, BUNDLE_BODY)},
    )

    res = out["results"][0]
    assert http.gets == [PAGE, BUNDLE_URL]
    assert res["requests"] == 2
    assert res["bundles"] == [
        {
            "url": BUNDLE_URL,
            "sha256": hashlib.sha256(BUNDLE_BODY.encode()).hexdigest(),
            "size": len(BUNDLE_BODY),
            "status": 200,
        }
    ]
    assert "deepdiver.bundle_out_of_scope" in _audit_actions(ctx)
    assert "deepdiver.done" in _audit_actions(ctx)


def test_bundle_recorded_as_intel_finding(ctx: ModuleContext) -> None:
    """A collected bundle lands in the store as provenance pointers -- url,
    digest, size -- never as bundle content."""
    _run(ctx, pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, BUNDLE_BODY)})

    ev = _bundle_finding(ctx)
    assert ev["url"] == BUNDLE_URL
    assert ev["sha256"] == hashlib.sha256(BUNDLE_BODY.encode()).hexdigest()
    assert ev["size"] == len(BUNDLE_BODY)
    rows = ctx.evidence.findings_for(PAGE)
    assert [r["severity"] for r in rows] == ["info"]
    assert all(r["module"] == "deepdiver" for r in rows)


def test_relative_script_resolves_against_final_url(ctx: ModuleContext) -> None:
    """A redirect changes the resolution base: a relative src must resolve
    against the FINAL url, not the requested one."""
    final = f"{BASE}/final/index.html"
    resolved = f"{BASE}/final/app/bundle.js"
    out, http = _run(
        ctx,
        pages={
            PAGE: (200, '<html><script src="app/bundle.js"></script></html>'),
            resolved: (200, "var f=1;"),
        },
        final_urls={PAGE: final},
    )

    assert http.gets == [PAGE, resolved]
    assert out["results"][0]["url"] == final
    assert [b["url"] for b in out["results"][0]["bundles"]] == [resolved]


def test_no_scripts_page_collects_nothing(ctx: ModuleContext) -> None:
    """A page without script srcs is still a result -- just an empty map."""
    out, http = _run(ctx, pages={PAGE: (200, "<html><body>no js</body></html>")})

    assert http.gets == [PAGE]
    assert out["results"][0]["bundles"] == []
    assert out["results"][0]["requests"] == 1


def test_unsupported_scheme_script_is_skipped(ctx: ModuleContext) -> None:
    """data:/blob: srcs are never fetched; the skip is audited."""
    out, http = _run(
        ctx,
        pages={
            PAGE: (200, '<html><script src="data:text/javascript,x"></script></html>')
        },
    )

    assert http.gets == [PAGE]
    assert out["results"][0]["bundles"] == []
    assert "deepdiver.bundle_unsupported" in _audit_actions(ctx)


def test_max_bundles_limit_is_respected(ctx: ModuleContext) -> None:
    """A script-heavy page cannot turn the passive audit into a crawl: the
    first `max_bundles` in-scope srcs are taken, the rest are bounded."""
    pages: dict[str, tuple[int, str]] = {
        PAGE: (
            200,
            "<html><head>"
            + "".join(f'<script src="/s/{i}.js"></script>' for i in range(10))
            + "</head></html>",
        )
    }
    for i in range(10):
        pages[f"{BASE}/s/{i}.js"] = (200, f"var a{i}=1;")

    out, http = _run(ctx, pages=pages, max_bundles=3)

    res = out["results"][0]
    assert [b["url"] for b in res["bundles"]] == [f"{BASE}/s/{i}.js" for i in range(3)]
    assert http.gets == [PAGE] + [f"{BASE}/s/{i}.js" for i in range(3)]
    assert res["requests"] == 4
    assert "deepdiver.bundle_limit" in _audit_actions(ctx)


# ------------------------------------------------------------- guardrails


def test_dry_run_never_fetches(ctx: ModuleContext) -> None:
    """dry_run reports intent only -- not a single request goes out."""
    ctx.dry_run = True
    out, http = _run(ctx, pages={PAGE: (200, HTML_WITH_BUNDLE)})

    assert http.gets == []
    res = out["results"][0]
    assert res["dry_run"] is True
    assert res["requests"] == 0
    assert "deepdiver.dry_run" in _audit_actions(ctx)
    assert ctx.evidence.findings_for(PAGE) == []


def test_out_of_scope_target_is_skipped(ctx: ModuleContext) -> None:
    """The hard scope gate runs before any request."""
    out, http = _run(
        ctx,
        pages={},
        targets=["http://out-of-scope.test/", PAGE],
    )

    assert http.gets == [PAGE]  # only the in-scope page was fetched
    assert [r["target"] for r in out["results"]] == [PAGE]
    assert "target.skipped" in _audit_actions(ctx)


def test_html_fetch_failure_is_recorded_not_raised(ctx: ModuleContext) -> None:
    """A dead page is a recorded error, not a crashed run."""
    out, http = _run(ctx, pages={}, raise_on={PAGE})

    res = out["results"][0]
    assert http.gets == [PAGE]
    assert res["requests"] == 0
    assert "get exploded" in res["error"]
    assert "deepdiver.probe_failed" in _audit_actions(ctx)


def test_html_unreachable_is_recorded_not_raised(ctx: ModuleContext) -> None:
    """status 0 (connection refused) is the provider's failure shape."""
    out, _ = _run(ctx, pages={})

    res = out["results"][0]
    assert res["requests"] == 0
    assert res["error"] == "connection refused"
    assert "deepdiver.probe_failed" in _audit_actions(ctx)


def test_bundle_fetch_failure_records_error_and_continues(ctx: ModuleContext) -> None:
    """One unreachable bundle does not kill the mapping: the page is
    recorded, the failure is audited, and the rest still resolve."""
    other = f"{BASE}/s/other.js"
    html = (
        "<html><head>"
        '<script src="/static/bundle.js?version=20221107"></script>'
        '<script src="/s/other.js"></script>'
        "</head></html>"
    )
    out, http = _run(
        ctx,
        pages={PAGE: (200, html), other: (200, "var o=1;")},
        raise_on={BUNDLE_URL},
    )

    res = out["results"][0]
    assert [b["url"] for b in res["bundles"]] == [other]
    assert res["bundle_errors"] == [
        {"url": BUNDLE_URL, "error": "get exploded: " + BUNDLE_URL}
    ]
    assert res["requests"] == 2  # page + the bundle that succeeded
    assert "deepdiver.bundle_fetch_failed" in _audit_actions(ctx)


# ------------------------------------------------------------- shape/config


def test_result_shape_is_json_serializable(ctx: ModuleContext) -> None:
    out, _ = _run(
        ctx,
        pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, BUNDLE_BODY)},
    )
    blob = json.dumps(out, sort_keys=True, default=str)
    assert json.loads(blob)["module"] == "deepdiver"


def test_timeout_defaults_to_config(ctx: ModuleContext) -> None:
    """Without an explicit timeout the config field drives the request."""
    assert GuardrailConfig().deepdiver_timeout_sec == 30

    ctx.config = GuardrailConfig(deepdiver_timeout_sec=7)
    plugin = DeepdiverPlugin(http=FakeHttp(pages={PAGE: (200, "<html></html>")}))
    assert plugin.timeout_sec == 30  # resolved per-run, not at construction
    plugin.run([PAGE], ctx)
    assert plugin.timeout_sec == 7

    explicit = DeepdiverPlugin(timeout_sec=9, http=FakeHttp())
    ctx2 = ModuleContext(
        scope=ctx.scope,
        evidence=EvidenceStore(Path(ctx.evidence.path).parent / "t2.db"),
        config=GuardrailConfig(deepdiver_timeout_sec=7),
    )
    explicit.run([PAGE], ctx2)
    assert explicit.timeout_sec == 9  # explicit wins over config


# ---------------------------------------- static trust-map extraction (2b)
#
# Zero requests, pure text extraction over collected bundles. The contracts
# mirror the winning research from Issue 585135317: a hidden 0x0 iframe that
# is the submit TARGET of a form builder, a POST to a third-party host with
# PII fields beside it, an open postMessage listener, route literals with a
# public-vs-gated verdict, and UPPER_SNAKE state transitions.

_SHA = "a" * 64


def _extract(body: str, page_host: str = "in-scope.test") -> TrustMap:
    return extract_trust_map(
        Bundle(
            url=f"{BASE}/b.js",
            status=200,
            sha256=_SHA,
            size=len(body),
            body=body,
        ),
        page_host,
    )


def _kinds(tm: TrustMap) -> set[str]:
    return {s["kind"] for s in tm.sinks}


# ------------------------------------------------------------ sinks: iframe


def test_sink_iframe_hidden_iframe_tag() -> None:
    """A 0x0/display:none iframe written into the page is the hidden sink."""
    tm = _extract(
        'document.write(\'<iframe name="hiddenFrame"'
        ' style="display:none;width:0;height:0"></iframe>\');'
    )

    assert "sink.iframe_hidden" in _kinds(tm)
    row = [s for s in tm.sinks if s["kind"] == "sink.iframe_hidden"][0]
    assert row["detail"]["iframe_name"] == "hiddenFrame"
    assert row["detail"]["via"] == "iframe-tag"
    assert row["line"] >= 1
    assert row["snippet"]


def test_sink_iframe_hidden_form_target_links_the_submit() -> None:
    """`f.target = "hiddenFrame"` is the submit path INTO the hidden frame:
    the sink with the form-target side of the relationship."""
    tm = _extract(
        'document.write(\'<iframe name="hiddenFrame"'
        ' style="display:none;width:0;height:0"></iframe>\');'
        'var f = document.createElement("form"); f.target = "hiddenFrame";'
    )

    via_target = [
        s
        for s in tm.sinks
        if s["kind"] == "sink.iframe_hidden" and s["detail"]["via"] == "form-target"
    ]
    assert via_target
    assert via_target[0]["detail"]["iframe_name"] == "hiddenFrame"


def test_visible_iframe_is_not_a_sink() -> None:
    """A visible iframe is an embed, not a hidden sink."""
    tm = _extract("document.write('<iframe name=\"widget\"></iframe>');")

    assert "sink.iframe_hidden" not in _kinds(tm)


# --------------------------------------------------- sinks: postMessage


def test_postmessage_listener_without_origin_check_is_a_sink() -> None:
    """A message listener that never compares e.origin accepts any origin --
    the CONSENT_UPDATE defect shape."""
    tm = _extract(
        'window.addEventListener("message", function (e) {'
        ' if (e.data && e.data.action === "CONSENT_UPDATE")'
        ' { gtag("consent", "update"); } });'
    )

    assert "sink.postmessage_listener" in _kinds(tm)
    row = [s for s in tm.sinks if s["kind"] == "sink.postmessage_listener"][0]
    assert row["detail"]["origin_checked"] is False


def test_postmessage_listener_with_origin_check_is_not_a_sink() -> None:
    """A listener that compares e.origin is gated -- not an open sink."""
    tm = _extract(
        'window.addEventListener("message", function (e) {'
        ' if (e.origin === "https://widget.test") { handle(e.data); } });'
    )

    assert "sink.postmessage_listener" not in _kinds(tm)


# --------------------------------------------------- sinks: external POST


def test_post_external_xhr_to_third_party_host() -> None:
    """A POST to a literal third-party URL is the exfil sink; PII field
    markers near it are recorded as detail, never values."""
    tm = _extract(
        "var x = new XMLHttpRequest();"
        ' x.open("POST", "https://webto.salesforce.com/servlet/servlet.WebToLead");'
        ' x.send("email=" + e + "&address=" + a);'
    )

    assert "sink.post_external" in _kinds(tm)
    row = [s for s in tm.sinks if s["kind"] == "sink.post_external"][0]
    assert row["detail"]["host"] == "webto.salesforce.com"
    assert row["detail"]["method"] == "POST"
    assert row["detail"]["external"] is True
    assert "email" in row["detail"]["pii_markers"]


def test_post_external_same_host_is_not_external() -> None:
    """A POST to the page's own host is app traffic, not a third-party sink."""
    tm = _extract(
        "var x = new XMLHttpRequest();"
        ' x.open("POST", "https://in-scope.test/api/lead");'
    )

    assert "sink.post_external" not in _kinds(tm)


def test_post_external_fetch_form_action_also_detected() -> None:
    """fetch(method:POST) and <form action=https...> are the same sink class."""
    tm = _extract('fetch("https://collector.example.test/ingest", {method: "POST"});')
    tm2 = _extract(
        'var f = document.createElement("form");'
        ' f.action = "https://collector.example.test/submit";'
    )

    assert "sink.post_external" in _kinds(tm)
    assert "sink.post_external" in _kinds(tm2)


# --------------------------------------------------- sinks: dynamic exec


def test_dynamic_exec_is_recorded() -> None:
    """eval/new Function are recorded as research intel only."""
    tm = _extract('var z = eval("(1)"); var g = new Function("return 1");')

    assert "sink.dynamic_exec" in _kinds(tm)


# ----------------------------------------------------------- routes/gates


def test_routes_and_public_gate_classification() -> None:
    """A route literal with no gate marker nearby is public -- the /check
    class that made the wing vector exploitable without any account."""
    tm = _extract('var r = "/check"; loadWidget(r);')

    assert tm.routes == ["/check"]
    assert tm.route_gates["/check"] == {"public": True, "gate_markers": []}


def test_route_with_gate_markers_is_not_public() -> None:
    """A route near login/auth markers is gated: the composer must not chain
    it into a victim-reachable flow."""
    tm = _extract(
        'var r = "/dashboard"; if (!isAuthenticated) { location.href = "/login"; }'
    )

    assert tm.routes == ["/dashboard", "/login"]
    assert tm.route_gates["/dashboard"]["public"] is False
    assert "login" in " ".join(tm.route_gates["/dashboard"]["gate_markers"]).lower()


def test_companion_app_markers_collected() -> None:
    """`app-<name>` literals are the route companions (app-address-checker)."""
    tm = _extract('var W = "app-address-checker", r = "/check";')

    assert "app-address-checker" in tm.companions


# ------------------------------------------------------------ state machine


def test_state_machine_transitions_extracted() -> None:
    """UPPER_SNAKE->UPPER_SNAKE maps and switch-returns are transitions."""
    tm = _extract(
        "function gR(s) { return {"
        ' "ENTER_ADDRESS": "IN_PROGRESS",'
        ' "IN_PROGRESS": "NO_SERVICE",'
        ' "NO_SERVICE": "CONTACT_FORM_SUBMITTED"'
        " }[s]; }"
    )

    pairs = {(t["from"], t["to"]) for t in tm.state_machines}
    assert ("ENTER_ADDRESS", "IN_PROGRESS") in pairs
    assert ("NO_SERVICE", "CONTACT_FORM_SUBMITTED") in pairs


# ------------------------------------------------- regression: wing vector


WING_BUNDLE = """
var FRAME = "hiddenFrame";
document.write('<iframe name="hiddenFrame" style="display:none;width:0;height:0"></iframe>');
function gR(s) {
  return {"ENTER_ADDRESS": "IN_PROGRESS", "IN_PROGRESS": "NO_SERVICE",
          "NO_SERVICE": "CONTACT_FORM_SUBMITTED"}[s];
}
function hR(addr) {
  var f = document.createElement("form");
  f.target = "hiddenFrame";
  f.method = "POST";
  f.action = "https://webto.salesforce.com/servlet/servlet.WebToLead";
  f.appendChild(field("email", addr.email));
  f.appendChild(field("address", addr.street));
  return f;
}
window.addEventListener("message", function (e) {
  if (e.data && e.data.action === "CONSENT_UPDATE") { gtag("consent", "update"); }
});
var ROUTE_CHECK = "/check";
var WIDGET = "app-address-checker";
"""


def test_wing_bundle_regression() -> None:
    """The literal shape of the Issue 585135317 research, reproduced from a
    synthetic bundle: every primitive the composer needs must be present."""
    tm = _extract(WING_BUNDLE, page_host="delivery.wing.com")

    kinds = _kinds(tm)
    assert "sink.iframe_hidden" in kinds
    assert "sink.post_external" in kinds
    assert "sink.postmessage_listener" in kinds

    post = [s for s in tm.sinks if s["kind"] == "sink.post_external"][0]
    assert post["detail"]["host"] == "webto.salesforce.com"
    assert "email" in post["detail"]["pii_markers"]

    iframe = [
        s
        for s in tm.sinks
        if s["kind"] == "sink.iframe_hidden" and s["detail"]["via"] == "form-target"
    ]
    assert iframe and iframe[0]["detail"]["iframe_name"] == "hiddenFrame"

    assert "/check" in tm.routes
    assert "app-address-checker" in tm.companions
    assert tm.route_gates["/check"]["public"] is True

    pairs = {(t["from"], t["to"]) for t in tm.state_machines}
    assert ("ENTER_ADDRESS", "IN_PROGRESS") in pairs
    assert ("NO_SERVICE", "CONTACT_FORM_SUBMITTED") in pairs


def test_plain_bundle_produces_empty_trust_map() -> None:
    """No markers, no map -- the extractor must stay quiet on innocuous
    bundles (false positives have real cost under the doktrin)."""
    tm = _extract('console.log("hi"); var a = 1; var b = a + 2;')

    assert tm.routes == []
    assert tm.sinks == []
    assert tm.state_machines == []
    assert tm.companions == []
    assert tm.route_gates == {}


def test_trust_map_to_dict_is_json_serializable() -> None:
    tm = _extract(WING_BUNDLE, page_host="delivery.wing.com")
    blob = json.dumps(tm.to_dict(), sort_keys=True, default=str)
    assert json.loads(blob)["routes"] is not None


# ------------------------------------------------- field-data fixes (Fase 3)
#
# Verbatim fragments of the LIVE delivery.wing.com bundle (passive Fase 3
# run, 2026-11-13, bundle.js?version=20221107, 1,020,796 bytes): the
# synthetic WING_BUNDLE above could not teach three shapes the real
# target actually uses -- Angular routes carry no leading slash, the
# hidden iframe is a compiled template attribute array (there is no
# <iframe> tag anywhere in page HTML or bundle), and the ONLY message
# plumbing in the bundle is lottie's worker-internal .onmessage (zero
# window-level listeners). Each test below is a contract the field data
# demanded; pre-fix the live run returned routes=0 and two phantom
# postMessage sinks, which blocked the real chain and invented a fake one.

WING_FIELD = """
var ra=function(){function c(g){return window.Worker&&window.Blob&&Qc?(g=new Blob(["var _workerSelf = self; self.onmessage = ",g.toString()],{type:"text/javascript"}),g=jb.trustedResourceUrl(g),jb.dom.createWorker(g)):(d=g,n)}function a(){e||(e=c(function(g){h.postMessage({id:g.data.id,payload:q,status:"success"})}))}}();
var assetProxy={};assetProxy.onmessage=function(g){h.postMessage({id:g.data.id,payload:g.data.payload,status:"success"})};
mR.Ia=ep({type:mR,N:[["app-address-checker"]],Ca:10,Da:8,ra:()=>[["ngForm","ngForm"],[1,"container",3,"ngSwitch"],[4,"ngSwitchCase"],["name","hiddenFrame","width","0","height","0","border","0",2,"display","none"],[1,"heading"],[3,"addressInvalid"]]});
function hR(a){var f=document.createElement("form"),g=jR(a,"street_number")+" "+jR(a,"route");f.method="POST";f.action="https://webto.salesforce.com/servlet/servlet.WebToLead?encoding=UTF-8&orgId=00D0b000000wXWJ";e?f.appendChild(kR("retURL",`https://delivery.wing.com/check?submitted=true`)):f.target="hiddenFrame";f.appendChild(kR("email",b));f.appendChild(kR("lead_source","Website Address Checker"));}
var ROUTES=[{path:"check",component:AddressCheckerComponent},{path:"home",component:HomeComponent}];
var loader={animationPath:"assets/lottie/drone.json"};
"""


SOCKET_LISTENER_BODY = (
    "var n=new WebSocket(u);n.onerror=function(){};function w(){"
    'return n.addEventListener("message",r),()=>{n.removeEventListener("message",r),n.close()}};'
)


def test_socket_addEventListener_is_not_a_page_sink() -> None:
    """Field evidence (meta.ai, 16 Nov 2026): `n.addEventListener("message")`
    on a WebSocket — the cleanup removes the listener and closes the socket —
    composed a phantom message-forge chain. The receiver decides: only the
    page's own globals are reachable from a foreign origin."""
    tm = _extract(SOCKET_LISTENER_BODY)

    assert "sink.postmessage_listener" not in _kinds(tm)


def test_bare_addEventListener_is_still_a_page_sink() -> None:
    """The complement: a bare global `addEventListener("message")` IS the
    page's channel, so the sink class must survive the narrowing."""
    tm = _extract('addEventListener("message", function (e) { handle(e.data); });')

    rows = [s for s in tm.sinks if s["kind"] == "sink.postmessage_listener"]
    assert rows and rows[0]["detail"]["origin_checked"] is False


def test_window_getEventListener_is_a_page_sink() -> None:
    tm = _extract('window.addEventListener("message", function (e) { go(e.data); });')

    rows = [s for s in tm.sinks if s["kind"] == "sink.postmessage_listener"]
    assert rows


def test_out_of_scope_landing_is_refused(ctx: ModuleContext) -> None:
    """A browser navigation follows redirects the HTTP guard never sees (live:
    surfacing on `www.` hosts while only the apex was allowlisted). The landing
    URL must pass the hard gate before anything is collected from it."""
    from saber.plugins.deepdiver import Fetched

    class RedirectingSource:
        def page(self, url: str) -> Fetched:
            return Fetched(
                200,
                "http://evil.test/",
                "<html><script src='/b.js'></script></html>",
            )

        def body(self, url: str) -> Fetched:
            raise AssertionError("must not collect from an out-of-scope landing")

    plugin = DeepdiverPlugin(http=FakeHttp(), source=RedirectingSource())
    out = plugin.run([PAGE], ctx)

    res = out["results"][0]
    assert res["bundles"] == []
    assert "scope" in str(res.get("error", "")).lower()
    assert "deepdiver.redirect_out_of_scope" in _audit_actions(ctx)


def test_in_scope_landing_still_collects(ctx: ModuleContext) -> None:
    """The complement: an in-scope landing (the normal case) is unaffected."""
    from saber.plugins.deepdiver import Fetched

    class SameHostSource:
        def page(self, url: str) -> Fetched:
            return Fetched(
                200, f"{BASE}/", "<html><script src='/b.js'></script></html>"
            )

        def body(self, url: str) -> Fetched:
            return Fetched(200, url, "var x=1;")

    plugin = DeepdiverPlugin(http=FakeHttp(), source=SameHostSource())
    out = plugin.run([PAGE], ctx)

    assert len(out["results"][0]["bundles"]) == 1


def test_angular_path_route_normalized_to_leading_slash() -> None:
    """Angular route config writes `path:"check"` with NO leading slash;
    the route must land in the map as the public `/check` the composer
    keys on. Field: the live wing bundles returned routes=0 pre-fix."""
    tm = _extract('var R=[{path:"check",component:C}];')

    assert tm.routes == ["/check"]
    assert tm.route_gates["/check"] == {"public": True, "gate_markers": []}


def test_angular_path_merges_with_literal_route() -> None:
    """A leading-slash literal and a bare Angular path for the same route
    are ONE route with merged gate markers, not two competing entries."""
    tm = _extract('var r="/check"; var R=[{path:"check"}];')

    assert tm.routes == ["/check"]


def test_animation_path_is_not_a_route() -> None:
    """`animationPath:"..."` is a lottie asset key, not a route -- the
    word boundary plus the case-sensitive key must skip it."""
    tm = _extract('var o={animationPath:"assets/lottie/drone.json"};')

    assert tm.routes == []


def test_worker_onmessage_is_not_a_page_sink() -> None:
    """`self.onmessage=` inside a lottie worker Blob string and a worker
    proxy's `.onmessage=` are worker-internal plumbing, not page-level
    listeners a foreign origin could reach. Ground truth: the live wing
    bundles have ZERO window-level listeners, yet the pre-fix extractor
    recorded two sinks and composed a phantom message-forge chain."""
    tm = _extract(
        'g=new Blob(["var _workerSelf = self; self.onmessage = ",g.toString()]);'
        "var p={};p.onmessage=function(e){r.postMessage(e.data);};"
    )

    assert "sink.postmessage_listener" not in _kinds(tm)


def test_window_onmessage_assignment_is_a_sink() -> None:
    """`window.onmessage = fn` is the assignment form of a page-level
    listener -- the same open-sink class as addEventListener, gated by
    the same origin-check window."""
    tm = _extract("window.onmessage = function (e) { handle(e.data); };")

    rows = [s for s in tm.sinks if s["kind"] == "sink.postmessage_listener"]
    assert rows and rows[0]["detail"]["origin_checked"] is False


def test_window_onmessage_with_origin_check_is_not_a_sink() -> None:
    """The assignment form with an origin comparison is gated, exactly
    like the addEventListener form."""
    tm = _extract(
        "window.onmessage = function (e) {"
        ' if (e.origin === "https://ok.test") { safe(e.data); } };'
    )

    assert "sink.postmessage_listener" not in _kinds(tm)


def test_template_attr_array_is_a_hidden_iframe() -> None:
    """Angular compiles the hidden iframe to an attribute array, not a
    tag: ["name","hiddenFrame","width","0",...,"display","none"]. Field:
    delivery.wing.com has no <iframe> tag in page HTML or bundle, only
    this array, so the tag extractor alone sees nothing."""
    tm = _extract(
        'ra:()=>[["ngForm","ngForm"],["name","hiddenFrame","width","0",'
        '"height","0","border","0",2,"display","none"],[1,"heading"]];'
    )

    templated = [
        s
        for s in tm.sinks
        if s["kind"] == "sink.iframe_hidden" and s["detail"]["via"] == "template-attrs"
    ]
    assert templated and templated[0]["detail"]["iframe_name"] == "hiddenFrame"


def test_template_attr_array_links_to_form_target() -> None:
    """The template-derived name joins the iframe name set, so
    `f.target="hiddenFrame"` links the submit path INTO the hidden frame
    even though no <iframe> tag ever appears."""
    tm = _extract(
        'ra:()=>[["name","hiddenFrame","width","0","height","0",'
        '"border","0",2,"display","none"]];'
        'var f=document.createElement("form");f.target="hiddenFrame";'
    )

    via_target = [
        s
        for s in tm.sinks
        if s["kind"] == "sink.iframe_hidden" and s["detail"]["via"] == "form-target"
    ]
    assert via_target and via_target[0]["detail"]["iframe_name"] == "hiddenFrame"


def test_visible_template_iframe_is_not_a_sink() -> None:
    """A template attribute array with real dimensions is an embed, not a
    hidden sink -- the same false-positive control as the tag form."""
    tm = _extract('ra:()=>[["name","map","width","600","height","400"]];')

    assert "sink.iframe_hidden" not in _kinds(tm)


def test_wing_field_bundle_extracts_the_real_vector() -> None:
    """The live delivery.wing.com bundle shape, verbatim: every primitive
    the composer needs (public route, hidden iframe, PII post, form
    link) with the phantom (worker .onmessage) and the asset-key route
    absent."""
    tm = _extract(WING_FIELD, page_host="delivery.wing.com")

    kinds = _kinds(tm)
    assert "/check" in tm.routes
    assert tm.route_gates["/check"]["public"] is True
    assert "sink.iframe_hidden" in kinds
    assert "sink.post_external" in kinds
    post = [s for s in tm.sinks if s["kind"] == "sink.post_external"][0]
    assert post["detail"]["host"] == "webto.salesforce.com"
    assert "email" in post["detail"]["pii_markers"]
    iframe = [
        s
        for s in tm.sinks
        if s["kind"] == "sink.iframe_hidden" and s["detail"]["via"] == "form-target"
    ]
    assert iframe and iframe[0]["detail"]["iframe_name"] == "hiddenFrame"
    assert "app-address-checker" in tm.companions
    # the phantom: no page-level listener exists in the field bundle
    assert "sink.postmessage_listener" not in kinds
    # the asset key never became a route
    assert "assets/lottie/drone.json" not in tm.routes


def test_wing_field_bundle_composes_clickjacking_not_message_forge() -> None:
    """End contract: the field trust map plus framing absent composes the
    clickjacking-pii chain (public route + hidden/PII sink) and NOT a
    message-forge chain. The live Fase 3 run inverted both pre-fix."""
    tm = _extract(WING_FIELD, page_host="delivery.wing.com")
    chains = compose_chains(tm, [_framing_finding("framing.absent")])

    families = {c["family"] for c in chains}
    assert "chain.clickjacking-pii" in families
    assert "chain.message-forge" not in families
    click = [c for c in chains if c["family"] == "chain.clickjacking-pii"][0]
    assert "/check" in click["routes"]
    assert click["reproduced"] is False


def test_run_field_bundle_composes_clickjacking_only(ctx: ModuleContext) -> None:
    """Plugin level: the live bundle plus a frameaudit finding records the
    clickjacking-pii chain and no message-forge chain -- the exact
    inversion the live run showed before the fixes."""
    ctx.evidence.record_finding(
        Finding(
            module="frameaudit",
            target=PAGE,
            severity="medium",
            title="framing protection absent: page is frameable",
            evidence={
                "family": "framing.absent",
                "xfo": "absent",
                "frame_ancestors": "absent",
            },
        )
    )
    out, _ = _run(
        ctx, pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, WING_FIELD)}
    )

    res = out["results"][0]
    families = {c["family"] for c in res["chains"]}
    assert "chain.clickjacking-pii" in families
    assert "chain.message-forge" not in families
    assert "/check" in res["trust_map"]["routes"]


# ------------------------------------------------- plugin integration (2b)


def test_run_embeds_trust_map_and_records_sink_findings(ctx: ModuleContext) -> None:
    """Extraction adds ZERO requests (the page+bundle GETs are already
    billed in 2a) and every sink becomes a pointer-only intel finding."""
    out, http = _run(
        ctx,
        pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, WING_BUNDLE)},
    )

    res = out["results"][0]
    assert http.gets == [PAGE, BUNDLE_URL]
    assert res["requests"] == 2  # collection only -- extraction is free
    tm = res["trust_map"]
    assert "/check" in tm["routes"]
    assert tm["route_gates"]["/check"]["public"] is True
    assert tm["sinks"]
    assert {s["kind"] for s in tm["sinks"]} >= {
        "sink.iframe_hidden",
        "sink.post_external",
        "sink.postmessage_listener",
    }

    rows = ctx.evidence.findings_for(PAGE)
    sink_rows = [r for r in rows if r["evidence"].get("family") == "trustmap.sink"]
    assert sink_rows
    assert all(r["severity"] == "info" for r in sink_rows)
    assert all(r["module"] == "deepdiver" for r in sink_rows)
    # provenance: every sink points back at the bundle digest
    assert all("bundle" in r["evidence"] for r in sink_rows)


# ------------------------------------------------- chain composition (2c)
#
# The composer names combinations of recorded primitives; the doktrin is
# explicit that it never judges them -- a chain stays `reproduced: False`
# until the CDP reproducer proves the flow (Fase 2d).


def _framing_finding(family: str = "framing.absent") -> dict[str, Any]:
    return {
        "id": 7,
        "module": "frameaudit",
        "target": PAGE,
        "severity": "medium",
        "title": "framing protection absent",
        "evidence": {
            "family": family,
            "xfo": "absent",
            "frame_ancestors": "absent",
        },
    }


def test_compose_clickjacking_pii_chain_from_wing_map() -> None:
    """Framing primitive + public route + hidden/PII sink = the chain class
    that reversed issue 585135317, composed here from evidence alone."""
    tm = _extract(WING_BUNDLE, page_host="delivery.wing.com")
    chains = compose_chains(tm, [_framing_finding()])

    chain = next((c for c in chains if c["family"] == "chain.clickjacking-pii"), None)
    assert chain is not None
    assert chain["reproduced"] is False
    assert chain["framing"] == "framing.absent"
    assert "/check" in chain["routes"]
    assert "route.public:/check" in chain["primitives"]
    assert "framing.absent" in chain["primitives"]
    assert "sink.post_external" in chain["primitives"]
    assert "sink.iframe_hidden" in chain["primitives"]


def test_compose_needs_framing_primitive_for_clickjacking_chain() -> None:
    """Without the framing finding there is no clickjacking chain, however
    many sinks exist -- gate 1's vendor-closed class applies first."""
    tm = _extract(WING_BUNDLE, page_host="delivery.wing.com")
    chains = compose_chains(tm, [])

    assert "chain.clickjacking-pii" not in {c["family"] for c in chains}


def test_compose_degraded_framing_joins_the_class() -> None:
    """ALLOW-FROM is dead in every modern browser: degraded framing is the
    same chain primitive as absent."""
    tm = _extract(WING_BUNDLE, page_host="delivery.wing.com")
    chains = compose_chains(tm, [_framing_finding(family="framing.degraded")])

    chain = next((c for c in chains if c["family"] == "chain.clickjacking-pii"), None)
    assert chain is not None
    assert chain["framing"] == "framing.degraded"


def test_compose_message_forge_chain_from_open_listener() -> None:
    """An open message listener is its own chain: the forged-message defect
    needs no framing primitive at all."""
    tm = _extract(
        'window.addEventListener("message", function (e) {'
        ' if (e.data && e.data.action === "CONSENT_UPDATE")'
        ' { gtag("consent", "update"); } });'
    )

    chains = compose_chains(tm, [])

    assert [c["family"] for c in chains] == ["chain.message-forge"]
    assert chains[0]["reproduced"] is False


def test_compose_no_chains_from_plain_map() -> None:
    tm = _extract("console.log(1); var a = 2;")

    assert compose_chains(tm, []) == []


def test_run_records_chains_when_framing_findings_present(
    ctx: ModuleContext,
) -> None:
    """Frameaudit finding + deepdiver run = composed chains in the store,
    still candidates (G2 unproven) and still zero extra requests."""
    ctx.evidence.record_finding(
        Finding(
            module="frameaudit",
            target=PAGE,
            severity="medium",
            title="framing protection absent: page is frameable",
            evidence={
                "family": "framing.absent",
                "xfo": "absent",
                "frame_ancestors": "absent",
            },
        )
    )
    out, http = _run(
        ctx,
        pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, WING_BUNDLE)},
    )

    res = out["results"][0]
    assert http.gets == [PAGE, BUNDLE_URL]
    assert res["requests"] == 2  # collection only -- composing is free
    families = {c["family"] for c in res["chains"]}
    assert "chain.clickjacking-pii" in families
    assert "chain.message-forge" in families

    chain_rows = [
        r
        for r in ctx.evidence.findings_for(PAGE)
        if r["evidence"].get("family", "").startswith("chain.")
    ]
    assert chain_rows
    assert all(r["module"] == "deepdiver" for r in chain_rows)
    # chain candidates are unproven by construction (G2)
    assert all(r["evidence"]["reproduced"] is False for r in chain_rows)


def test_run_without_framing_findings_records_no_clickjacking_chain(
    ctx: ModuleContext,
) -> None:
    """No frameaudit finding for this target: only the message-forge chain
    (if any) can exist -- the clickjacking chain is not invented."""
    out, _ = _run(
        ctx,
        pages={PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, WING_BUNDLE)},
    )

    families = {c["family"] for c in out["results"][0]["chains"]}
    assert families == {"chain.message-forge"}


# ------------------------------------------------- CDP reproduction (2d)
#
# The G2 proof engine: ONE navigation per chain. Hooks are armed BEFORE
# page scripts run (Page.addScriptToEvaluateOnNewDocument), the public
# route is loaded once, and the verdict is read from what the LIVE page
# actually sent -- never from inference. The wire is injectable, so no
# test ever touches a browser.

_SINK_HOST = "webto.salesforce.com"


class FakeCdpWire:
    """Deterministic CDP stand-in, mirroring test_frameaudit's fake wire:
    answers from canned browser state and records every command."""

    def __init__(
        self,
        resources: tuple[str, ...] = (),
        sink_calls: tuple[dict[str, Any], ...] = (),
        page_text: str = "",
        ready_state: str = "complete",
        nav_error_text: str | None = None,
        fail_on: set[str] | None = None,
    ) -> None:
        self.commands: list[tuple[str, dict[str, Any]]] = []
        self.resources = list(resources)
        self.sink_calls = list(sink_calls)
        self.page_text = page_text
        self.ready_state = ready_state
        self.nav_error_text = nav_error_text
        self.fail_on = set(fail_on or ())

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict:
        self.commands.append((method, dict(params or {})))
        if method in self.fail_on:
            raise RuntimeError(f"CDP command failed: {method}")
        if method == "Page.navigate":
            if self.nav_error_text:
                return {"errorText": self.nav_error_text}
            return {}
        if method == "Runtime.evaluate":
            expr = (params or {}).get("expression", "")
            if "readyState" in expr:
                return {"result": {"value": self.ready_state}}
            return {
                "result": {
                    "value": json.dumps(
                        {
                            "calls": list(self.sink_calls),
                            "resources": list(self.resources),
                            "page_text": self.page_text,
                        }
                    )
                }
            }
        return {}


def _clickjacking_chain(
    sinks: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "family": "chain.clickjacking-pii",
        "title": "clickjacking chain candidate",
        "primitives": ["framing.absent", "route.public:/check"],
        "routes": ["/check"],
        "sinks": sinks
        if sinks is not None
        else [{"kind": "sink.post_external", "host": _SINK_HOST}],
        "framing": "framing.absent",
        "reproduced": False,
    }


def _reproduce(
    chain: dict[str, Any],
    wire: FakeCdpWire,
    **kwargs: Any,
) -> tuple[dict[str, Any], FakeCdpWire]:
    verdict = CdpReproducer(wire=wire, settle_sec=0.0, **kwargs).reproduce(
        chain, "https://in-scope.test"
    )
    return verdict, wire


def _nav_url(wire: FakeCdpWire) -> str:
    for method, params in wire.commands:
        if method == "Page.navigate":
            return str(params.get("url", ""))
    return ""


def test_reproducer_captures_resource_request_to_sink_host() -> None:
    """The browser's own resource log showing a request to the chain's
    third-party sink host is the G2 proof: data left the victim page."""
    wire = FakeCdpWire(resources=(f"https://{_SINK_HOST}/servlet/servlet.WebToLead",))

    verdict, w = _reproduce(_clickjacking_chain(), wire)

    assert verdict["reproduced"] is True
    assert verdict["checked_via"] == "cdp"
    assert verdict["requests"] == 1
    assert _nav_url(w) == "https://in-scope.test/check"
    assert verdict["resource_hits"] == [
        f"https://{_SINK_HOST}/servlet/servlet.WebToLead"
    ]


def test_reproducer_captures_hooked_sink_call() -> None:
    """Hooks armed before page scripts catch the XHR/fetch the live bundle
    issues -- the shape of the hR() submit in the wing research."""
    wire = FakeCdpWire(
        sink_calls=(
            {
                "method": "POST",
                "url": f"https://{_SINK_HOST}/servlet/servlet.WebToLead",
            },
        )
    )

    verdict, w = _reproduce(_clickjacking_chain(), wire)

    assert verdict["reproduced"] is True
    assert verdict["sink_calls"] == [
        {
            "method": "POST",
            "url": f"https://{_SINK_HOST}/servlet/servlet.WebToLead",
        }
    ]
    methods = [m for m, _ in w.commands]
    assert "Page.addScriptToEvaluateOnNewDocument" in methods
    # hooks are armed BEFORE the navigation fires
    assert methods.index("Page.addScriptToEvaluateOnNewDocument") < methods.index(
        "Page.navigate"
    )


def test_reproducer_state_transitions_are_supporting_evidence() -> None:
    """A terminal state seen in the live DOM is recorded, but alone it does
    not prove impact: G2 needs the captured sink request."""
    wire = FakeCdpWire(page_text="Status: CONTACT_FORM_SUBMITTED")

    verdict = CdpReproducer(wire=wire, settle_sec=0.0).reproduce(
        _clickjacking_chain(), "https://in-scope.test", ("CONTACT_FORM_SUBMITTED",)
    )

    assert verdict["reproduced"] is False  # nothing was sent
    assert verdict["state_hits"] == ["CONTACT_FORM_SUBMITTED"]


def test_reproducer_without_sink_request_stays_unproven() -> None:
    """A page that talked only to its own host: unproven, not failed."""
    wire = FakeCdpWire(resources=("https://in-scope.test/api/ping",))

    verdict, _ = _reproduce(_clickjacking_chain(), wire)

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "cdp"
    assert "error" not in verdict


def test_reproducer_wire_failure_is_unproven_never_raised() -> None:
    """A dead transport is a recorded unproven verdict, never a crash --
    frameaudit gate-2 semantics: failure means 'not proven', not 'no bug'."""
    wire = FakeCdpWire(fail_on={"Page.navigate"})

    verdict, _ = _reproduce(_clickjacking_chain(), wire)

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "failed"
    assert "CDP command failed" in verdict["error"]


def test_reproducer_navigation_error_is_unproven() -> None:
    wire = FakeCdpWire(nav_error_text="net::ERR_CONNECTION_REFUSED")

    verdict, _ = _reproduce(_clickjacking_chain(), wire)

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "failed"


def test_reproducer_refuses_out_of_scope_route_before_navigating() -> None:
    """The route comes from extracted page data; it must be gate-checked
    before Page.navigate, not after the browser already fetched it."""
    wire = FakeCdpWire()

    verdict = CdpReproducer(
        wire=wire,
        settle_sec=0.0,
        scope_allows=lambda url: "evil.test" not in url,
    ).reproduce(_clickjacking_chain(), "https://evil.test")

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "scope-refused"
    assert verdict["requests"] == 0
    assert not any(method == "Page.navigate" for method, _ in wire.commands)


def test_reproducer_refuses_redirect_landing_out_of_scope() -> None:
    """If a transport ignores the request guard, the landed URL is still
    checked before any evidence is read out of that page."""

    class RedirectWire(FakeCdpWire):
        def command(self, method, params=None, timeout=10.0):
            if method == "Page.getNavigationHistory":
                self.commands.append((method, dict(params or {})))
                return {
                    "currentIndex": 0,
                    "entries": [{"url": "https://evil.test/landing"}],
                }
            return super().command(method, params, timeout)

    wire = RedirectWire()
    verdict = CdpReproducer(
        wire=wire,
        settle_sec=0.0,
        scope_allows=lambda url: "in-scope.test" in url,
    ).reproduce(_clickjacking_chain(), "https://in-scope.test")

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "scope-refused"
    assert "evil.test" in verdict["reason"]


def test_reproducer_page_never_loading_is_unproven() -> None:
    wire = FakeCdpWire(ready_state="interactive")

    verdict, _ = _reproduce(_clickjacking_chain(), wire, timeout=0.05)

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "failed"
    assert "load-complete" in verdict["error"]


def test_reproducer_chain_without_route_is_skipped() -> None:
    """A chain with no navigable route (message-forge needs an attacker
    page to prove) is recorded as skipped: the browser is never touched."""
    chain = _clickjacking_chain()
    chain["routes"] = []

    verdict, w = _reproduce(chain, FakeCdpWire())

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "skipped"
    assert verdict["requests"] == 0
    assert w.commands == []


def test_reproducer_chain_without_observable_sink_host_is_skipped() -> None:
    """The runtime proof is a captured request to a third-party sink host;
    a hidden-iframe-only chain has no host to watch (documented limit)."""
    chain = _clickjacking_chain(
        sinks=[{"kind": "sink.iframe_hidden", "iframe_name": "hiddenFrame"}]
    )

    verdict, w = _reproduce(chain, FakeCdpWire())

    assert verdict["reproduced"] is False
    assert verdict["checked_via"] == "skipped"
    assert w.commands == []


def _plant_framing(ctx: ModuleContext) -> None:
    ctx.evidence.record_finding(
        Finding(
            module="frameaudit",
            target=PAGE,
            severity="medium",
            title="framing protection absent: page is frameable",
            evidence={
                "family": "framing.absent",
                "xfo": "absent",
                "frame_ancestors": "absent",
            },
        )
    )


def _wing_pages() -> dict[str, tuple[int, str]]:
    return {PAGE: (200, HTML_WITH_BUNDLE), BUNDLE_URL: (200, WING_BUNDLE)}


def test_run_with_reproducer_flips_chain_and_bills_one_navigation(
    ctx: ModuleContext,
) -> None:
    """The wing chain in a live run: collection (2 GETs) + 1 reproduction
    navigation, and the recorded chain finding carries reproduced=True --
    the key triage's policy-class gate reads to keep it ranked."""
    _plant_framing(ctx)
    wire = FakeCdpWire(resources=(f"https://{_SINK_HOST}/servlet/servlet.WebToLead",))
    plugin = DeepdiverPlugin(
        http=FakeHttp(pages=_wing_pages()),
        reproducer=CdpReproducer(wire=wire, settle_sec=0.0),
    )

    out = plugin.run([PAGE], ctx)

    res = out["results"][0]
    chain = next(c for c in res["chains"] if c["family"] == "chain.clickjacking-pii")
    assert chain["reproduced"] is True
    assert res["requests"] == 3  # 2 collection GETs + 1 reproduction navigation
    assert "deepdiver.reproduction" in _audit_actions(ctx)

    rows = [
        r
        for r in ctx.evidence.findings_for(PAGE)
        if r["evidence"].get("family") == "chain.clickjacking-pii"
    ]
    assert rows
    assert rows[0]["evidence"]["reproduced"] is True
    assert rows[0]["evidence"]["reproduction"]["checked_via"] == "cdp"


def test_run_reproducer_off_by_default(ctx: ModuleContext) -> None:
    """deepdiver_reproduce defaults off: chains stay candidates, the
    browser is never touched, no reproduction is audited."""
    _plant_framing(ctx)
    out, _ = _run(ctx, pages=_wing_pages())

    res = out["results"][0]
    assert res["requests"] == 2
    assert all(c["reproduced"] is False for c in res["chains"])
    assert "deepdiver.reproduction" not in _audit_actions(ctx)


def test_reproducer_never_runs_in_dry_run(ctx: ModuleContext) -> None:
    """dry_run plans without navigating: the intent is audited and the
    reproducer is never consulted, even when injected."""
    _plant_framing(ctx)
    wire = FakeCdpWire()
    plugin = DeepdiverPlugin(
        http=FakeHttp(pages=_wing_pages()),
        reproducer=CdpReproducer(wire=wire, settle_sec=0.0),
    )
    ctx.dry_run = True

    out = plugin.run([PAGE], ctx)

    assert out["results"][0]["dry_run"] is True
    assert wire.commands == []


def test_reproducer_resolution_injection_wins_over_config(
    ctx: ModuleContext,
) -> None:
    """Injection wins; the config flag builds from the documented port;
    with neither the reproducer stays off. Resolution never connects."""
    plugin = DeepdiverPlugin(http=FakeHttp())
    assert plugin._reproducer_for(ctx) is None

    cfg = GuardrailConfig(deepdiver_reproduce=True, deepdiver_cdp_port=9224)
    ctx_flagged = ModuleContext(scope=ctx.scope, evidence=ctx.evidence, config=cfg)
    built = plugin._reproducer_for(ctx_flagged)
    assert isinstance(built, CdpReproducer)
    assert built.port == 9224

    injected = CdpReproducer(wire=FakeCdpWire())
    assert (
        DeepdiverPlugin(http=FakeHttp(), reproducer=injected)._reproducer_for(
            ctx_flagged
        )
        is injected
    )


def test_yaml_reproduce_and_cdp_port_map_to_config(tmp_path: Path) -> None:
    """modules.deepdiver.reproduce/cdp_port must actually reach
    GuardrailConfig -- a silently-ignored key is a false contract (the
    ctlogs regression, Pelajaran #148)."""
    from saber.core.config import load_config

    path = tmp_path / "repro.yaml"
    path.write_text(
        "modules:\n  deepdiver:\n    reproduce: true\n    cdp_port: 9224\n",
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.deepdiver_reproduce is True
    assert cfg.deepdiver_cdp_port == 9224

    plain = tmp_path / "plain.yaml"
    plain.write_text("modules: {}\n", encoding="utf-8")
    defaults = load_config(plain)
    assert defaults.deepdiver_reproduce is False
    assert defaults.deepdiver_cdp_port == 9223


# ------------------------------------- reproducer victim step + form hook (Fase 3)
#
# Field reality (delivery.wing.com/check, passive DOM probe 13 Nov): the
# PII POST to Salesforce fires ONLY when the victim interacts -- type the
# address, click Search -- so a bare navigation can never reach the sink.
# The victim step is a CRAFTED interaction: default off, per-route, and
# the audit trail must say it ran. The hR() submit is a DOM form POST,
# not XHR/fetch, so the hook must also patch HTMLFormElement.prototype.
# Live probe selectors (the field widget, verbatim):
#   input#addressInput (placeholder "Enter your delivery address")
#   button[type=submit].check-but (text "Search")
#   iframe[name=hiddenFrame] style="display: none" (0x0)

_VICTIM_JS = "__victim_step_marker__"


class _VictimFakeCdpWire(FakeCdpWire):
    """Fake whose page reacts to the victim step: the widget flow fires
    the hR() form-submit to the sink host. Before the victim step runs,
    no sink call exists -- bare navigation sees nothing."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.victim_ran = False

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict:
        if method == "Runtime.evaluate" and _VICTIM_JS in (params or {}).get(
            "expression", ""
        ):
            self.commands.append((method, dict(params or {})))
            self.victim_ran = True
            # the crafted victim interaction fires the form submit record
            self.sink_calls = list(self.sink_calls) + [
                {
                    "method": "FORM",
                    "url": f"https://{_SINK_HOST}/servlet/servlet.WebToLead",
                }
            ]
            return {"result": {"value": "ok"}}
        return super().command(method, params, timeout)


def test_reproducer_captures_hooked_form_submit() -> None:
    """hR() builds a DOM form and submits it -- not XHR/fetch. A hooked
    HTMLFormElement.prototype.submit records the action URL with method
    FORM, and the verdict accepts it as the same G2 proof class."""
    wire = FakeCdpWire(
        sink_calls=(
            {
                "method": "FORM",
                "url": f"https://{_SINK_HOST}/servlet/servlet.WebToLead",
            },
        )
    )

    verdict, _ = _reproduce(_clickjacking_chain(), wire)

    assert verdict["reproduced"] is True
    assert verdict["sink_calls"][0]["method"] == "FORM"


def test_victim_step_fires_the_sink_bare_navigation_cannot() -> None:
    """The victim step is what separates unproven from reproduced on a
    flow that needs interaction: without the step the same page stays
    unproven; with it the form submit reaches the sink host."""
    bare = _VictimFakeCdpWire()
    verdict_bare, _ = _reproduce(_clickjacking_chain(), bare)
    assert verdict_bare["reproduced"] is False
    assert bare.victim_ran is False

    live = _VictimFakeCdpWire()
    verdict_live, w = _reproduce(
        _clickjacking_chain(), live, victim_js={"/check": _VICTIM_JS}
    )
    assert verdict_live["reproduced"] is True
    assert verdict_live["victim_step"] is True
    assert live.victim_ran is True
    # the victim JS is evaluated AFTER navigation, BEFORE the reader
    exprs = [p.get("expression", "") for m, p in w.commands if m == "Runtime.evaluate"]
    assert any(_VICTIM_JS in e for e in exprs)


def test_victim_step_never_runs_without_the_script() -> None:
    """Default off, no consent: a reproducer without victim_js sends no
    interaction command at all -- the audit contract stays passive."""
    wire = _VictimFakeCdpWire()
    _reproduce(_clickjacking_chain(), wire)

    assert not wire.victim_ran
    exprs = [
        p.get("expression", "") for m, p in wire.commands if m == "Runtime.evaluate"
    ]
    assert not any(_VICTIM_JS in e for e in exprs)


def test_victim_step_only_runs_for_its_route() -> None:
    """The script is per-route: a victim_js keyed to another route must
    not fire on this chain's route."""
    wire = _VictimFakeCdpWire()
    verdict, _ = _reproduce(
        _clickjacking_chain(), wire, victim_js={"/other": _VICTIM_JS}
    )

    assert verdict["reproduced"] is False
    assert wire.victim_ran is False


def test_victim_step_still_bills_one_navigation(ctx: ModuleContext) -> None:
    """One victim interaction is the same single reproduction navigation
    budget: the audit must stay at 1 request per chain, and the
    reproduction audit notes the victim step ran."""
    _plant_framing(ctx)
    wire = _VictimFakeCdpWire()
    plugin = DeepdiverPlugin(
        http=FakeHttp(pages=_wing_pages()),
        reproducer=CdpReproducer(
            wire=wire, settle_sec=0.0, victim_js={"/check": _VICTIM_JS}
        ),
    )

    out = plugin.run([PAGE], ctx)

    res = out["results"][0]
    chain = next(c for c in res["chains"] if c["family"] == "chain.clickjacking-pii")
    assert chain["reproduced"] is True
    assert res["requests"] == 3  # 2 collection GETs + 1 reproduction navigation
    assert "deepdiver.reproduction" in _audit_actions(ctx)


def test_yaml_victim_js_maps_to_config(tmp_path: Path) -> None:
    """modules.deepdiver.victim_js must reach GuardrailConfig as a
    route-keyed map -- a silently-ignored key is a false contract
    (Pelajaran #148), and a consent-gated crafted interaction can never
    be enabled by accident."""
    from saber.core.config import load_config

    path = tmp_path / "victim.yaml"
    path.write_text(
        "modules:\n  deepdiver:\n    reproduce: true\n"
        '    victim_js:\n      "/check": "__victim_marker__"\n',
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.deepdiver_victim_js == {"/check": "__victim_marker__"}

    plain = tmp_path / "plain.yaml"
    plain.write_text("modules: {}\n", encoding="utf-8")
    assert load_config(plain).deepdiver_victim_js == {}


def test_victim_step_builds_from_config(ctx: ModuleContext) -> None:
    """The config-built reproducer carries the victim map; the documented
    route key reaches CdpReproducer without injection."""
    plugin = DeepdiverPlugin(http=FakeHttp())
    cfg = GuardrailConfig(
        deepdiver_reproduce=True,
        deepdiver_cdp_port=9224,
        deepdiver_victim_js={"/check": _VICTIM_JS},
    )
    ctx_flagged = ModuleContext(scope=ctx.scope, evidence=ctx.evidence, config=cfg)

    built = plugin._reproducer_for(ctx_flagged)
    assert isinstance(built, CdpReproducer)
    assert built.victim_js == {"/check": _VICTIM_JS}


# -------------------------------------- reproducer trusted clicks (Fase 3 live)
#
# Field truth from the live reproduction on delivery.wing.com/check
# (2026-11-13): the wing victim flow needs THREE trusted clicks, and
# synthetic JS dispatchEvent cannot do any of them:
#   1. click the first `.pac-item` -- Google Places Autocomplete only
#      completes the selection on a trusted mouse press; a synthetic
#      mousedown left input.value the raw text (no place_changed).
#   2. click `#over18-input` -- the form REQUIRES the age checkbox
#      ("This is required" validation blocks Search without it).
#   3. click Search -- then serviceavability:check answers 200, the UI
#      swaps to the waitlist state, and hR() submits the PII form into
#      hiddenFrame (POST webto.salesforce.com, 200).
# So the victim JS contract grew a return value: {clicks: [selector...],
# waits: [seconds before each click...]} -- the reproducer resolves each
# selector's viewport rect and dispatches Input.dispatchMouseEvent
# (mouseMoved/mousePressed/mouseReleased). Requests stay 1 per chain:
# trusted clicks are the same single reproduction navigation budget.


class _TrustedClickFakeCdpWire(FakeCdpWire):
    """Field-faithful fake: the victim JS returns the clicks contract, the
    page reports viewport rects, and only a TRUSTED mouse press INSIDE the
    submit button's rect fires the hR() form submit -- the exact wing
    flow synthetic events could not drive."""

    RECTS = {
        ".pac-item": [572, 452, 288, 31],
        "#over18-input": [664, 475, 40, 40],
        "app-address-checker button[type=submit]": [888, 419, 100, 40],
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.dispatched: list[tuple[str, float, float]] = []
        self.click_result: Any = {
            "clicks": [
                ".pac-item",
                "#over18-input",
                "app-address-checker button[type=submit]",
            ],
            "waits": [0.0, 0.0, 0.0],
        }

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict:
        p = dict(params or {})
        if method == "Runtime.evaluate":
            expr = p.get("expression", "")
            if _VICTIM_JS in expr:
                self.commands.append((method, p))
                return {"result": {"value": self.click_result}}
            if "getBoundingClientRect" in expr:
                self.commands.append((method, p))
                for sel, rect in self.RECTS.items():
                    if json.dumps(sel) in expr:
                        return {"result": {"value": rect}}
                return {"result": {}}
        if method == "Input.dispatchMouseEvent":
            self.commands.append((method, p))
            self.dispatched.append(
                (str(p.get("type")), float(p.get("x", 0)), float(p.get("y", 0)))
            )
            if p.get("type") == "mousePressed" and self._in_submit(
                float(p.get("x", 0)), float(p.get("y", 0))
            ):
                self.sink_calls = list(self.sink_calls) + [
                    {
                        "method": "FORM",
                        "url": f"https://{_SINK_HOST}/servlet/servlet.WebToLead",
                    }
                ]
            return {}
        return super().command(method, params, timeout)

    @classmethod
    def _in_submit(cls, x: float, y: float) -> bool:
        rx, ry, rw, rh = cls.RECTS["app-address-checker button[type=submit]"]
        return rx <= x <= rx + rw and ry <= y <= ry + rh


def _wire_presses(wire: _TrustedClickFakeCdpWire) -> list[tuple[float, float]]:
    return [(x, y) for _, x, y in wire.dispatched if _ == "mousePressed"]


def test_victim_trusted_clicks_fire_the_sink() -> None:
    """The wing flow end to end in the hermetic mirror: three trusted
    presses at the element rect centers, only the submit one fires the
    hR() form submit, and the verdict reports the victim clicks."""
    wire = _TrustedClickFakeCdpWire()

    verdict, _ = _reproduce(
        _clickjacking_chain(), wire, victim_js={"/check": _VICTIM_JS}
    )

    assert verdict["reproduced"] is True
    assert verdict["sink_calls"][0]["method"] == "FORM"
    assert verdict["victim_step"] is True
    assert verdict["victim_clicks"] == 3
    types = [t for t, _, _ in wire.dispatched]
    assert types == ["mouseMoved", "mousePressed", "mouseReleased"] * 3
    # trusted presses land at rect centers, in flow order
    assert _wire_presses(wire) == [
        (716.0, 467.5),  # .pac-item
        (684.0, 495.0),  # #over18-input
        (938.0, 439.0),  # Search
    ]


def test_victim_clicks_wait_before_each_click(monkeypatch) -> None:
    """The wait list is a delay BEFORE its click -- predictions must
    render before the place can be selected."""
    from saber.plugins import deepdiver as _dd

    sleeps: list[float] = []
    monkeypatch.setattr(_dd.time, "sleep", lambda s: sleeps.append(float(s)))
    wire = _TrustedClickFakeCdpWire()
    wire.click_result = {
        "clicks": [".pac-item", "app-address-checker button[type=submit]"],
        "waits": [2.0, 0.5],
    }

    _reproduce(
        _clickjacking_chain(),
        wire,
        victim_settle_sec=0.0,
        victim_js={"/check": _VICTIM_JS},
    )

    assert sleeps[:2] == [2.0, 0.5]


def test_victim_clicks_skip_unrendered_element() -> None:
    """A selector with no rect (element not rendered) is skipped, never
    invented -- the remaining clicks still run."""
    wire = _TrustedClickFakeCdpWire()
    wire.click_result = {
        "clicks": [
            ".pac-item",
            "#nope-never-rendered",
            "app-address-checker button[type=submit]",
        ],
        "waits": [0.0, 0.0, 0.0],
    }

    verdict, _ = _reproduce(
        _clickjacking_chain(), wire, victim_js={"/check": _VICTIM_JS}
    )

    assert verdict["reproduced"] is True
    assert verdict["victim_clicks"] == 2
    assert len(_wire_presses(wire)) == 2


def test_victim_clicks_accept_json_string_return() -> None:
    """returnByValue delivers the contract as JSON text in some wires --
    a string that parses to the clicks map must work the same."""
    wire = _TrustedClickFakeCdpWire()
    wire.click_result = json.dumps(
        {"clicks": ["app-address-checker button[type=submit]"], "waits": [0.0]}
    )

    verdict, _ = _reproduce(
        _clickjacking_chain(), wire, victim_js={"/check": _VICTIM_JS}
    )

    assert verdict["reproduced"] is True
    assert verdict["victim_clicks"] == 1


def test_victim_legacy_js_without_clicks_contract() -> None:
    """A victim JS that returns plain text (the pre-clicks contract) fires
    NO trusted input at all -- the audit contract stays passive."""
    wire = _TrustedClickFakeCdpWire()
    wire.click_result = "ok"

    verdict, w = _reproduce(_clickjacking_chain(), wire)

    assert verdict["reproduced"] is False
    assert wire.dispatched == []
    assert not any(m == "Input.dispatchMouseEvent" for m, _ in w.commands)


def test_victim_step_brings_page_to_front() -> None:
    """A crafted victim interaction needs a FOREGROUND page: in a
    background tab document.hasFocus() is false, input.focus() is a
    no-op, and the wing autocomplete raises no predictions (field truth
    2026-11-13: pac-count 0 -> 5 after Page.bringToFront). The command
    is issued only when a victim step runs -- a bare passive navigation
    never steals focus."""
    bare = _TrustedClickFakeCdpWire()
    _reproduce(_clickjacking_chain(), bare, victim_js={"/check": _VICTIM_JS})

    methods = [m for m, _ in bare.commands]
    assert "Page.bringToFront" in methods
    front_i = methods.index("Page.bringToFront")
    victim_i = next(
        i
        for i, (m, p) in enumerate(bare.commands)
        if m == "Runtime.evaluate" and _VICTIM_JS in p.get("expression", "")
    )
    assert front_i < victim_i

    quiet = _TrustedClickFakeCdpWire()
    _reproduce(_clickjacking_chain(), quiet)
    assert "Page.bringToFront" not in [m for m, _ in quiet.commands]


def test_victim_js_dict_form_waits_before_evaluation(monkeypatch) -> None:
    """Dict form {"settle": N, "js": ...}: the bootstrap settle sleeps
    BEFORE the victim JS is evaluated -- a too-early evaluation types
    into a widget that has not bootstrapped yet (field truth: the wing
    autocomplete needs ~4s; typing into a bare input raises no
    predictions and the place click finds no .pac-item)."""
    from saber.plugins import deepdiver as _dd

    sleeps: list[float] = []
    evaluated_at: list[float] = []
    t0 = [0.0]

    def fake_sleep(s: float) -> None:
        sleeps.append(float(s))
        t0[0] += float(s)

    monkeypatch.setattr(_dd.time, "sleep", fake_sleep)
    wire = _TrustedClickFakeCdpWire()

    class _TimingWire(_TrustedClickFakeCdpWire):
        def command(self, method, params=None, timeout=10.0):
            if method == "Runtime.evaluate" and _VICTIM_JS in (params or {}).get(
                "expression", ""
            ):
                evaluated_at.append(t0[0])
            return super().command(method, params, timeout)

    tw = _TimingWire()

    _reproduce(
        _clickjacking_chain(),
        tw,
        victim_settle_sec=0.0,
        victim_js={"/check": {"settle": 4.0, "js": _VICTIM_JS}},
    )

    assert sleeps[:1] == [4.0]
    assert evaluated_at and evaluated_at[0] >= 4.0


def test_victim_js_dict_form_still_runs_clicks_contract() -> None:
    """The dict form's js carries the same clicks contract: the whole
    wing flow still fires through it."""
    wire = _TrustedClickFakeCdpWire()

    verdict, _ = _reproduce(
        _clickjacking_chain(),
        wire,
        victim_js={"/check": {"settle": 0.0, "js": _VICTIM_JS}},
    )

    assert verdict["reproduced"] is True
    assert verdict["victim_clicks"] == 3
    assert _wire_presses(wire) == [
        (716.0, 467.5),
        (684.0, 495.0),
        (938.0, 439.0),
    ]


def test_victim_trusted_clicks_still_bills_one_navigation(
    ctx: ModuleContext,
) -> None:
    """Trusted clicks ride the same single reproduction navigation: the
    audit must still read 1 request per chain (2 collection GETs + 1
    reproduction), and the reproduction audit notes the victim step."""
    _plant_framing(ctx)
    wire = _TrustedClickFakeCdpWire()
    plugin = DeepdiverPlugin(
        http=FakeHttp(pages=_wing_pages()),
        reproducer=CdpReproducer(
            wire=wire,
            settle_sec=0.0,
            victim_settle_sec=0.0,
            victim_js={"/check": _VICTIM_JS},
        ),
    )

    out = plugin.run([PAGE], ctx)

    res = out["results"][0]
    chain = next(c for c in res["chains"] if c["family"] == "chain.clickjacking-pii")
    assert chain["reproduced"] is True
    assert res["requests"] == 3  # 2 collection GETs + 1 reproduction navigation
    assert "deepdiver.reproduction" in _audit_actions(ctx)


def test_victim_key_space_dispatches_trusted_key() -> None:
    """KEY_SPACE contract verb: a React/Framer checkbox commits only on a
    TRUSTED Space keydown (mouse clicks and synthetic dispatchEvent are
    ignored -- Pelajaran #183). The verb must send Input.dispatchKeyEvent
    keyDown+keyUp (code Space) instead of a mouse press, and the verdict
    must count it separately from mouse clicks."""
    wire = _TrustedClickFakeCdpWire()
    wire.click_result = {
        "clicks": ["KEY_SPACE", "app-address-checker button[type=submit]"],
        "waits": [0.0, 0.0],
    }

    verdict, _ = _reproduce(
        _clickjacking_chain(), wire, victim_js={"/check": _VICTIM_JS}
    )

    keys = [(m, p) for m, p in wire.commands if m == "Input.dispatchKeyEvent"]
    assert [p.get("type") for _, p in keys] == ["keyDown", "keyUp"]
    assert all(p.get("code") == "Space" for _, p in keys)
    assert keys[0][1].get("key") == " "
    assert keys[0][1].get("windowsVirtualKeyCode") == 32
    assert verdict["victim_step"] is True
    assert verdict["victim_keys"] == 1
    assert verdict["victim_clicks"] == 1
    assert verdict["reproduced"] is True


def test_victim_key_space_with_target_focuses_then_presses() -> None:
    """KEY_SPACE@<selector>: focus the element first (which also blurs the
    address input, closing the Places dropdown that would otherwise cover
    the checkbox), THEN press Space. No rect lookup / mouse press for the
    key entry -- focus is what routes the key."""
    wire = _TrustedClickFakeCdpWire()
    wire.click_result = {
        "clicks": ["KEY_SPACE@#over18-input"],
        "waits": [0.0],
    }

    verdict, _ = _reproduce(
        _clickjacking_chain(), wire, victim_js={"/check": _VICTIM_JS}
    )

    focus_idx = next(
        i
        for i, (m, p) in enumerate(wire.commands)
        if m == "Runtime.evaluate" and "over18-input" in p.get("expression", "")
    )
    key_idx = next(
        i for i, (m, _p) in enumerate(wire.commands) if m == "Input.dispatchKeyEvent"
    )
    assert focus_idx < key_idx
    assert "focus" in wire.commands[focus_idx][1]["expression"]
    assert not any(m == "Input.dispatchMouseEvent" for m, _p in wire.commands)
    assert verdict["victim_keys"] == 1
    assert verdict["victim_clicks"] == 0


def test_victim_unknown_key_verb_is_skipped_never_invented() -> None:
    """An unmapped KEY_* verb is skipped like an unrendered selector: the
    reproducer never invents a key it was not given a contract for."""
    wire = _TrustedClickFakeCdpWire()
    wire.click_result = {
        "clicks": ["KEY_TAB", "app-address-checker button[type=submit]"],
        "waits": [0.0, 0.0],
    }

    verdict, _ = _reproduce(
        _clickjacking_chain(), wire, victim_js={"/check": _VICTIM_JS}
    )

    assert not any(m == "Input.dispatchKeyEvent" for m, _p in wire.commands)
    assert verdict["victim_keys"] == 0
    assert verdict["victim_clicks"] == 1
    assert verdict["reproduced"] is True


# ------------------------------------------------- end-to-end (2e)
#
# The synthetic rehearsal of the Fase 3 hunt: one run moves the whole
# pipeline -- collect, extract, compose, reproduce -- against the literal
# shape of the Issue 585135317 research.


def test_end_to_end_synthetic_wing_vector_reproduced(ctx: ModuleContext) -> None:
    """Plant the frameaudit finding, serve the wing page + bundle, give the
    reproducer a live page that talks to the sink host: the chain must be
    composed AND reproduced, and the evidence store must carry the proof."""
    _plant_framing(ctx)
    wire = FakeCdpWire(
        resources=("https://webto.salesforce.com/servlet/servlet.WebToLead",)
    )
    plugin = DeepdiverPlugin(
        http=FakeHttp(pages=_wing_pages()),
        reproducer=CdpReproducer(wire=wire, settle_sec=0.0),
    )

    out = plugin.run([PAGE], ctx)
    res = out["results"][0]

    # stage 1: collection = the page GET + one in-scope bundle, nothing more
    assert res["requests"] == 3  # 2 GETs + 1 reproduction navigation
    assert [b["url"] for b in res["bundles"]] == [BUNDLE_URL]

    # stage 2: static extraction read the bundle text
    tm = res["trust_map"]
    assert "/check" in tm["routes"]
    assert tm["route_gates"]["/check"]["public"] is True
    assert any(
        s["kind"] == "sink.post_external"
        and s["detail"]["host"] == "webto.salesforce.com"
        for s in tm["sinks"]
    )

    # stage 3: composition from the recorded primitives
    chains = {c["family"]: c for c in res["chains"]}
    assert "chain.clickjacking-pii" in chains
    assert chains["chain.clickjacking-pii"]["framing"] == "framing.absent"

    # stage 4: reproduction -- the live page sent to the sink host
    assert chains["chain.clickjacking-pii"]["reproduced"] is True
    assert chains["chain.message-forge"]["reproduced"] is False  # no route

    # the recorded finding carries the proof triage's gate reads
    chain_row = next(
        r
        for r in ctx.evidence.findings_for(PAGE)
        if r["evidence"].get("family") == "chain.clickjacking-pii"
    )
    assert chain_row["module"] == "deepdiver"
    assert chain_row["evidence"]["reproduced"] is True
    repro = chain_row["evidence"]["reproduction"]
    assert repro["checked_via"] == "cdp"
    assert repro["resource_hits"] == [
        "https://webto.salesforce.com/servlet/servlet.WebToLead"
    ]

    # audit trail
    actions = _audit_actions(ctx)
    assert "deepdiver.start" in actions
    assert "deepdiver.done" in actions
    assert "deepdiver.reproduction" in actions


# ------------------------------------------------- registry


def test_registered_in_registry() -> None:
    """The CLI resolves modules by name: an unregistered plugin is
    unreachable from `saber scan` -- the gap that hid deepdiver until the
    Fase 3 live attempt."""
    from saber.core.registry import registry

    import saber.plugins.deepdiver  # noqa: F401  (import registers)

    assert "deepdiver" in registry.names()
    assert registry.get("deepdiver").risk_level == "passive"


# --------------------------------------- config plumbing: max_bundles / passive
#
# The Meta engagement wrote `deepdiver: {max_bundles: 5, passive: true}` in
# saber.yaml and BOTH keys were silently ignored: the collector kept its
# constructor default (8 bundles were collected under a stated cap of 5) and
# passivity was decided by `reproduce` alone. A key that parses but never
# reaches the object is a false contract — the class already recorded as
# config-yaml-silent-ignore / config-field-cli-hardcode-kontrak-palsu.

FIVE_SCRIPTS_HTML = (
    "<!DOCTYPE html><html><head>"
    + "".join(f'<script src="/s/{i}.js"></script>' for i in range(5))
    + "</head><body></body></html>"
)


def _bundle_pages() -> dict[str, tuple[int, str]]:
    pages: dict[str, tuple[int, str]] = {PAGE: (200, FIVE_SCRIPTS_HTML)}
    for i in range(5):
        pages[f"{BASE}/s/{i}.js"] = (200, f"var i={i};")
    return pages


def test_max_bundles_flows_from_config(ctx: ModuleContext) -> None:
    """saber.yaml's `max_bundles` must actually bound the collector."""
    from dataclasses import replace

    ctx.config = replace(ctx.config, deepdiver_max_bundles=2)
    out, _ = _run(ctx, pages=_bundle_pages())

    assert len(out["results"][0]["bundles"]) == 2


def test_max_bundles_constructor_still_wins_over_config(ctx: ModuleContext) -> None:
    """An explicit constructor arg is a deliberate override, not a default."""
    from dataclasses import replace

    ctx.config = replace(ctx.config, deepdiver_max_bundles=1)
    out, _ = _run(ctx, pages=_bundle_pages(), max_bundles=4)

    assert len(out["results"][0]["bundles"]) == 4


def test_passive_config_forces_the_reproducer_off(ctx: ModuleContext) -> None:
    """`passive: true` is the operator's hard guarantee: no live browser page
    load, even when `reproduce` is switched on."""
    from dataclasses import replace

    plugin = DeepdiverPlugin(http=FakeHttp())
    ctx.config = replace(ctx.config, deepdiver_reproduce=True, deepdiver_passive=True)

    assert plugin._reproducer_for(ctx) is None


def test_load_config_forwards_the_cap_and_passive(tmp_path: Path) -> None:
    """Guard the yaml -> GuardrailConfig step: the keys must survive parsing."""
    from saber.core.config import load_config

    cfg_file = tmp_path / "saber.yaml"
    cfg_file.write_text(
        "modules:\n  deepdiver:\n    max_bundles: 3\n    passive: true\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)

    assert cfg.deepdiver_max_bundles == 3
    assert cfg.deepdiver_passive is True


# ------------------------------------- browser-assisted collection (403 hosts)
#
# Measured on the Meta engagement (16 Nov 2026): meta.ai answers 403 to the
# plain HTTP client, so the passive collector saw zero scripts and the whole
# trust map stayed invisible — while the operator's own browser loaded the
# page (108 scripts) and fetched a chunk from page context (200, 35 463
# chars). Bot detection, not a missing resource. The collector is therefore
# swappable: same pipeline, different wire.


def test_injected_source_supplies_page_and_bodies(ctx: ModuleContext) -> None:
    from saber.plugins.deepdiver import Fetched

    class FakeSource:
        def __init__(self) -> None:
            self.page_calls: list[str] = []
            self.body_calls: list[str] = []

        def page(self, url: str) -> Fetched:
            self.page_calls.append(url)
            return Fetched(
                200, url, "<html><head><script src='/b.js'></script></head></html>"
            )

        def body(self, url: str) -> Fetched:
            self.body_calls.append(url)
            return Fetched(200, url, "var routes = ['/check'];")

    src = FakeSource()
    http = FakeHttp()  # must NOT be touched when a source is injected
    plugin = DeepdiverPlugin(http=http, source=src)
    out = plugin.run([PAGE], ctx)

    res = out["results"][0]
    assert len(res["bundles"]) == 1
    assert http.gets == [], "an injected source replaces the plain HTTP wire"
    assert src.page_calls == [PAGE]
    assert src.body_calls == [f"{BASE}/b.js"]


def test_cdp_collect_flag_selects_the_browser_source(ctx: ModuleContext) -> None:
    from dataclasses import replace

    from saber.plugins.deepdiver import BrowserBundleSource, HttpBundleSource

    plugin = DeepdiverPlugin(http=FakeHttp())
    assert isinstance(plugin._source(ctx), HttpBundleSource)

    ctx.config = replace(ctx.config, deepdiver_cdp_collect=True)
    assert isinstance(plugin._source(ctx), BrowserBundleSource)


def test_passive_blocks_the_browser_collector_too(ctx: ModuleContext) -> None:
    """`passive: true` promises no live browser page load. It must outrank the
    browser COLLECTOR, not just the reproducer."""
    from dataclasses import replace

    from saber.plugins.deepdiver import HttpBundleSource

    plugin = DeepdiverPlugin(http=FakeHttp())
    ctx.config = replace(ctx.config, deepdiver_cdp_collect=True, deepdiver_passive=True)

    assert isinstance(plugin._source(ctx), HttpBundleSource)


def test_browser_source_reads_the_dom_and_fetches_from_the_page() -> None:
    from saber.plugins.deepdiver import BrowserBundleSource

    class FakeWire:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def command(self, method, params=None, timeout=10.0):  # noqa: ANN001
            self.calls.append(method)
            expr = (params or {}).get("expression", "")
            if method == "Page.navigate":
                return {"frameId": "f1"}
            if "outerHTML" in expr:
                return {
                    "result": {
                        "value": {
                            "url": "https://in-scope.test/",
                            "html": "<html><script src='/b.js'></script></html>",
                        }
                    }
                }
            return {"result": {"value": {"status": 200, "text": "var x=1;"}}}

    wire = FakeWire()
    src = BrowserBundleSource(port=9223, wire=wire, settle_sec=0)

    page = src.page("https://in-scope.test/")
    assert page.status == 200
    assert "script" in page.body
    assert "Page.navigate" in wire.calls

    body = src.body("https://in-scope.test/b.js")
    assert (body.status, body.body) == (200, "var x=1;")


def test_browser_source_prefers_http_for_bodies() -> None:
    """A page-context fetch of a CDN script dies on CORS (all 268 of them live)
    while a plain GET of the same URL returns 200, so bodies go HTTP-first and
    the page-context fetch is never reached."""
    from saber.plugins.deepdiver import BrowserBundleSource, Fetched

    class Fallback:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def page(self, url: str) -> Fetched:
            raise AssertionError("the fallback supplies bodies only")

        def body(self, url: str) -> Fetched:
            self.calls.append(url)
            return Fetched(200, url, "var x=1;")

    class ExplodingWire:
        def command(self, method, params=None, timeout=10.0):  # noqa: ANN001
            raise AssertionError("the browser fetch must not run when HTTP works")

    fb = Fallback()
    src = BrowserBundleSource(
        port=9223, wire=ExplodingWire(), settle_sec=0, body_fallback=fb
    )
    got = src.body("https://static.xx.fbcdn.net/x.js")

    assert (got.status, got.body) == (200, "var x=1;")
    assert fb.calls == ["https://static.xx.fbcdn.net/x.js"]


def test_browser_source_falls_back_to_the_page_when_http_fails() -> None:
    """When the plain GET cannot serve the body (403/0), the page-context fetch
    gets its turn instead of the bundle being dropped."""
    from saber.plugins.deepdiver import BrowserBundleSource, Fetched

    class DeniedFallback:
        def page(self, url: str) -> Fetched:
            raise AssertionError("bodies only")

        def body(self, url: str) -> Fetched:
            return Fetched(403, url, "", "HTTP 403")

    class Wire:
        def command(self, method, params=None, timeout=10.0):  # noqa: ANN001
            if method == "Page.navigate":
                return {"frameId": "f1"}
            return {"result": {"value": {"status": 200, "text": "var y=2;"}}}

    src = BrowserBundleSource(
        port=9223, wire=Wire(), settle_sec=0, body_fallback=DeniedFallback()
    )
    got = src.body("https://static.xx.fbcdn.net/x.js")

    assert (got.status, got.body) == (200, "var y=2;")


def test_real_cdp_wire_fails_redirect_hop_before_it_leaves():
    """A redirect to a deny host must be failed at Fetch.requestPaused, i.e.
    before the browser sends the request. Checking the final URL afterwards
    would already have contacted the target."""
    from saber.plugins.deepdiver import _RealCdpWire

    class FakeWs:
        def __init__(self):
            self.sent = []
            self.inbox = []

        def settimeout(self, _timeout):
            pass

        def send(self, raw):
            msg = json.loads(raw)
            self.sent.append(msg)
            if msg["method"] == "Fetch.enable":
                self.inbox.append({"id": msg["id"], "result": {}})
            elif msg["method"] == "Page.navigate":
                # paused requests arrive before the navigation completion
                self.inbox.append({
                    "method": "Fetch.requestPaused",
                    "params": {
                        "requestId": "allow-hop",
                        "request": {"url": "http://in-scope.test/start"},
                    },
                })
                self.inbox.append({
                    "method": "Fetch.requestPaused",
                    "params": {
                        "requestId": "deny-hop",
                        "request": {"url": "http://evil.test/landing"},
                    },
                })
                self.inbox.append({"id": msg["id"], "result": {}})

        def recv(self):
            return json.dumps(self.inbox.pop(0))

    wire = _RealCdpWire(port=9223, timeout=2)
    ws = FakeWs()
    wire._ws = ws
    wire.set_request_guard(lambda url: "evil.test" not in url)

    wire.command(
        "Page.navigate", {"url": "http://in-scope.test/start"}, timeout=2
    )

    continued = [
        m["params"]["requestId"]
        for m in ws.sent
        if m["method"] == "Fetch.continueRequest"
    ]
    failed = [
        m["params"]["requestId"]
        for m in ws.sent
        if m["method"] == "Fetch.failRequest"
    ]
    assert continued == ["allow-hop"]
    assert failed == ["deny-hop"]
    assert wire.blocked_urls == ["http://evil.test/landing"]


def test_browser_source_refuses_out_of_scope_navigation():
    from saber.plugins.deepdiver import BrowserBundleSource

    class GuardedWire:
        def __init__(self):
            self.calls = []

        def command(self, method, params=None, timeout=10.0):
            self.calls.append((method, dict(params or {})))
            return {}

    wire = GuardedWire()
    source = BrowserBundleSource(
        wire=wire, settle_sec=0,
        scope_allows=lambda url: "evil.test" not in url,
    )
    fetched = source.page("https://evil.test/")

    assert fetched.status == 0
    assert "scope" in fetched.error.lower()
    assert wire.calls == []


def test_browser_source_refuses_out_of_scope_redirect_landing():
    """The named URL is in scope but the page redirected out of it: the
    landing HTML must never reach the collector."""
    from saber.plugins.deepdiver import BrowserBundleSource

    class RedirectingWire:
        def __init__(self):
            self.calls = []

        def command(self, method, params=None, timeout=10.0):
            self.calls.append((method, dict(params or {})))
            if method == "Runtime.evaluate":
                return {
                    "result": {
                        "value": {"url": "http://evil.test/landing", "html": "<html>secret</html>"}
                    }
                }
            return {}

    wire = RedirectingWire()
    source = BrowserBundleSource(
        wire=wire, settle_sec=0,
        scope_allows=lambda url: "evil.test" not in url,
    )
    fetched = source.page("https://in-scope.test/")

    assert fetched.status == 0
    assert fetched.body == ""
    assert "scope" in fetched.error.lower()
    methods = [method for method, _ in wire.calls]
    assert methods.count("Page.navigate") == 1


def test_browser_source_reports_a_failed_navigation() -> None:
    from saber.plugins.deepdiver import BrowserBundleSource

    class DeadWire:
        def command(self, method, params=None, timeout=10.0):  # noqa: ANN001
            if method == "Page.navigate":
                return {"errorText": "net::ERR_NAME_NOT_RESOLVED"}
            return {}

    src = BrowserBundleSource(port=9223, wire=DeadWire(), settle_sec=0)
    page = src.page("https://in-scope.test/")

    assert page.status == 0
    assert "ERR_NAME_NOT_RESOLVED" in page.error


def test_browser_source_surfaces_a_fetch_exception() -> None:
    """A failed page-context fetch arrives as CDP exceptionDetails; it must be
    reported as an error, never as a silent empty bundle."""
    from saber.plugins.deepdiver import BrowserBundleSource

    class FailingWire:
        def command(self, method, params=None, timeout=10.0):  # noqa: ANN001
            if method == "Page.navigate":
                return {"frameId": "f1"}
            return {
                "exceptionDetails": {
                    "text": "Uncaught",
                    "exception": {"description": "TypeError: Failed to fetch"},
                }
            }

    src = BrowserBundleSource(port=9223, wire=FailingWire(), settle_sec=0)
    body = src.body("https://in-scope.test/b.js")

    assert body.status == 0
    assert "Failed to fetch" in body.error


# --------------------------------- provenance checks in shapes the field used
#
# Manual review of the five page-level listeners on the Meta engagement
# (16 Nov 2026) found ALL of them gated — three in shapes the extractor could
# not see, which minted phantom `chain.message-forge` candidates. The check is
# deliberately generous: a false "gated" hides a research lead, a false "open"
# wastes triage on a phantom and invites a bogus report.


def _listener_kinds(body: str) -> list[str]:
    return [s["kind"] for s in _extract(body).sinks]


def test_delegated_origin_check_is_recognised() -> None:
    """`addEventListener("message", e => helper(e, expected))` where the helper
    does the checking — the Tealium module on meta.com does exactly this."""
    body = (
        "var m=function(t){return t.replace(/^\\/|\\/$/g,'')},"
        "p=function(t,n){t.origin.match(m(n))!==null&&d(t.data)};"
        'window.addEventListener("message",function(e){return p(e,r)});'
    )

    assert "sink.postmessage_listener" not in _listener_kinds(body)
    mutated = body.replace("t.origin.match(m(n))", "t.origin.value(m(n))")
    assert "sink.postmessage_listener" in _listener_kinds(mutated)


def test_inline_match_form_is_recognised() -> None:
    """`e.origin.match(pattern)` and `RE.test(e.origin)` are real checks; the
    old pattern only knew `!==`/`===`."""
    for body in (
        'window.addEventListener("message",function(e){if(e.origin.match(p))g(e.data)});',
        'window.addEventListener("message",function(e){if(re.test(e.origin))g(e.data)});',
    ):
        assert "sink.postmessage_listener" not in _listener_kinds(body)


def test_named_handler_defined_above_is_recognised() -> None:
    """`addEventListener("message", s)` keeps its code where `s` was defined,
    which can sit far above the registration (live: ~330 chars)."""
    filler = "&" * 400
    body = (
        "var s=function(n){n.origin!==window.location.origin||typeof n.data!="
        '"string"||(go(n))};'
        f"var unrelated='{filler}';"
        'window.addEventListener("message",s);'
    )

    assert "sink.postmessage_listener" not in _listener_kinds(body)
    mutated = body.replace(
        "n.origin!==window.location.origin", "n.data!==window.location.origin"
    )
    assert "sink.postmessage_listener" in _listener_kinds(mutated)


def test_same_window_source_check_is_recognised() -> None:
    """`e.source === window` only passes for messages this window sent itself —
    the Emscripten setImmediate polyfill guards exactly this way."""
    body = (
        'window.addEventListener("message",function(t){t.source===window'
        '&&t.data==="__emcc"&&(t.stopPropagation(),q.shift()())},!0);'
    )

    assert "sink.postmessage_listener" not in _listener_kinds(body)
    mutated = body.replace("t.source===window", "t.source===parent")
    assert "sink.postmessage_listener" in _listener_kinds(mutated)


def test_a_genuinely_open_listener_is_still_a_sink() -> None:
    """The complement: unrelated neighbouring code must not launder an open
    listener into a 'gated' one."""
    body = (
        "function unrelated(a){return a}"
        'window.addEventListener("message",function(e){handle(e.data)});'
    )

    assert "sink.postmessage_listener" in _listener_kinds(body)
