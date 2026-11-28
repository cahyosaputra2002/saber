"""Deepdiver plugin -- JS bundle trust-map extraction (Fase 2a: collector).

The doktrin's winning vector class (Issue 585135317, delivery.wing.com) was
found by reading ONE bundle the page serves anyway: a public route with no
gate (`/check`), a widget state machine, and a hidden PII sink (a 0x0
`name=hiddenFrame` iframe + a silent Salesforce Web-to-Lead POST). That
research is manual and repeatable -- this module automates it in stages.

Stage 2a (this file) collects the material:

- one GET of the page (whichever in-scope URL the operator points at), then
- one GET per in-scope `<script src>` -- the same requests a browser
  visiting the page would issue, nothing more.

Out-of-scope script hosts, inline scripts and non-http srcs (data:/blob:)
are skipped, and every one of those decisions rides the audit log. Every
fetch passes the scope gate first; dry_run audits intent and sends
nothing. Bodies stay in memory for the extraction stages; what lands in
the evidence store are PROVENANCE POINTERS -- url, sha256, size -- not
content. `bundle.collected` is therefore research intel, never a finding:
per docs/DOKTRIN-HUNTING.md the 3-Gate evaluation decides what becomes a
report, and the collector has no opinion on that.
"""

from __future__ import annotations

from functools import partial

import hashlib
import json
import re
import time
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..core.evidence import Finding
from ..core.http import HttpProvider, HttpResponse, RealHttp
from ..core.jsintel import (
    MESSAGE_LISTENER,
    UNAMBIGUOUS_PAGE_RECEIVERS,
    is_page_listener,
)
from ..core.plugin import ModuleContext, SaberPlugin


@dataclass
class Bundle:
    """A collected JS bundle: provenance + content digest.

    The body lives in memory for the extraction stages; persistence and
    evidence carry pointers (url, sha256, size) only. A bundle is a public
    asset, but findings must not duplicate megabytes of minified code."""

    url: str
    status: int
    sha256: str
    size: int
    body: str


# ---------- static trust-map extraction (Fase 2b; zero requests) ----------
#
# Reads minified bundle text WITHOUT a JS parser (no dependency, no AST
# assumption): structural regexes over the whole body. Every match records
# a PROOF POINTER -- kind, bundle digest, offset, line, a short snippet --
# never surrounding values. The shapes mirror the Issue 585135317 research
# (`<iframe name=hiddenFrame display:none>` + `f.target="hiddenFrame"`,
# `f.action="https://webto.salesforce.com/..."` with PII fields beside it,
# an open `message` listener, route literals with a public-vs-gated verdict,
# UPPER_SNAKE state transitions).

# sinks ---------------------------------------------------------------------
_IFRAME_TAG = re.compile(r"<iframe\b[^>]*>", re.IGNORECASE)
# Angular compiles templates to attribute arrays, not tags: the hidden
# iframe of the wing vector is `["name","hiddenFrame","width","0",...,
# "display","none"]` -- no <iframe> tag exists in page HTML or bundle.
_TEMPLATE_IFRAME = re.compile(
    r'\[\s*"name"\s*,\s*"(?P<name>[A-Za-z0-9_\-]{1,60})"\s*,'
    r"(?P<attrs>[^\[\]]{0,300}?)\]"
)
# same hidden markers as the tag form, but comma-separated quoted pairs:
# `"width","0"` / `"display","none"` (the `2` between them is an Angular
# binding marker, not a value).
_TEMPLATE_HIDDEN_ATTRS = re.compile(
    r'"(?:width|height)"\s*,\s*"0"'
    r'|"(?:display)"\s*,\s*"none"'
    r'|"(?:visibility)"\s*,\s*"(?:none|hidden)"',
    re.IGNORECASE,
)
_FORM_TARGET = re.compile(r"\.target\s*=\s*[\"']([A-Za-z0-9_\-]{1,60})[\"']")
# page-level message listeners only. A generic `.onmessage=` catches the
# worker-internal plumbing lottie bundles carry (`self.onmessage=` inside
# a Blob string, a worker proxy's `e.onmessage=`) -- those receive from
# their own worker, never from a foreign origin, so they are not sinks.
# The receiver of `addEventListener("message")` matters too and is checked by
# the shared `core.jsintel.is_page_listener`: field evidence on meta.ai
# (16 Nov 2026) showed `n.addEventListener("message", r)` on a WebSocket
# composing a phantom message-forge chain.
_MESSAGE_LISTENER = MESSAGE_LISTENER
_IS_PAGE_LISTENER = partial(is_page_listener, receivers=UNAMBIGUOUS_PAGE_RECEIVERS)
# Provenance checks that gate message handlers. Besides comparisons, accept
# common matcher forms (`event.origin.match(...)`, `re.test(event.origin)`)
# and the same-window source guard used by Emscripten's setImmediate polyfill.
_ORIGIN_CHECK = re.compile(
    r"[A-Za-z_$][\w$]*\.origin\s*(?:!==?|===?)\s*\S"
    r"|\S\s*(?:!==?|===?)\s*[A-Za-z_$][\w$]*\.origin"
    r"|[A-Za-z_$][\w$]*\.origin\s*\.\s*(?:match|includes|startsWith|endsWith|indexOf)\s*\("
    r"|[A-Za-z_$][\w$]*\s*\.\s*test\s*\(\s*[A-Za-z_$][\w$]*\.origin"
)
_SOURCE_CHECK = re.compile(
    r"[A-Za-z_$][\w$]*\.source\s*(?:!==?|===?)\s*(?:window|self|globalThis|this)\b"
)
_CALL_NAME = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
_NON_HELPER_CALLS = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "new"}
)
# Bounded static lookups: a bundle is megabytes, so a listener is analysed from
# its own call expression plus a neighbourhood, never a whole-body scan.
_LISTENER_EXPRESSION_CAP = 12000
_DEFINITION_SPAN = 3000
_DEFINITION_LIMIT = 1600
_MAX_DELEGATED_HELPERS = 6

# external POST/submit targets: (url group, optional method group)
_POST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\.open\s*\(\s*[\"'](?P<m>post|put|patch|delete)[\"']\s*,"
        r"\s*[\"'](?P<u>[^\"']{1,250})[\"']",
        re.IGNORECASE,
    ),
    re.compile(
        r"fetch\s*\(\s*[\"'](?P<u>[^\"']{1,250})[\"']\s*,"
        r"\s*\{[^{}]{0,300}?method\s*:\s*[\"'](?P<m>post|put|patch|delete)[\"']",
        re.IGNORECASE,
    ),
    re.compile(
        r"\.method\s*=\s*[\"'](?P<m>post|put|patch|delete)[\"'][^;]{0,300}?"
        r"\.action\s*=\s*[\"'](?P<u>https?://[^\"']{1,250})[\"']",
        re.IGNORECASE,
    ),
    re.compile(r"\.action\s*=\s*[\"'](?P<u>https?://[^\"']{1,250})[\"']"),
)
_PII_MARKERS = re.compile(
    r"email|address|first_?name|last_?name|phone|postal|\bdob\b|ssn"
    r"|orgid|webtolead|lead_source",
    re.IGNORECASE,
)
_DYNAMIC_EXEC = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")

# routes/gates --------------------------------------------------------------
_ROUTE_LITERAL = re.compile(r"[\"'](?P<r>/(?:[a-z0-9][a-z0-9_\-./]{0,80}))[\"']")
# Angular route config writes the path value WITHOUT a leading slash
# (`path:"check"`); the word boundary plus the case-sensitive key keep
# asset keys like `animationPath:"..."` from matching.
_ANGULAR_PATH = re.compile(r"\bpath\s*:\s*[\"']([a-z0-9][a-z0-9_\-/]{0,60})[\"']")
_COMPANION = re.compile(r"[\"'](?P<c>app-[a-z0-9][a-z0-9\-]{1,40})[\"']")
_GATE_TOKENS = re.compile(
    r"\b(login|logout|signin|sign-in|sign_in|authorize|authorise|requireauth"
    r"|isauthenticated|unauthenticated|unauthorized|unauthorised|forbidden)\b",
    re.IGNORECASE,
)

# states --------------------------------------------------------------------
_TRANSITION_MAP = re.compile(
    r"[\"'](?P<f>[A-Z][A-Z0-9_]{2,29})[\"']\s*:\s*[\"'](?P<t>[A-Z][A-Z0-9_]{2,29})[\"']"
)
_TRANSITION_CASE = re.compile(
    r"case\s+[\"'](?P<f>[A-Z][A-Z0-9_]{2,29})[\"']\s*:\s*return\s+"
    r"[\"'](?P<t>[A-Z][A-Z0-9_]{2,29})[\"']"
)

# sanity cap: a pathologically noisy bundle must not flood the trust map
_MAX_SINKS_PER_BUNDLE = 96


def _line(body: str, offset: int) -> int:
    return body.count("\n", 0, offset) + 1


def _sref(
    kind: str, body: str, offset: int, bundle_tag: str, detail: dict[str, Any]
) -> dict[str, Any]:
    """A sink/reference record: kind + proof pointer, never values."""
    snippet = re.sub(r"\s+", " ", body[max(0, offset - 24) : offset + 60])[:84]
    return {
        "kind": kind,
        "bundle": bundle_tag,
        "offset": offset,
        "line": _line(body, offset),
        "snippet": snippet,
        "detail": detail,
    }


def _tag_attr(tag: str, name: str) -> str | None:
    m = re.search(rf"\b{name}\s*=\s*[\"']([^\"']{{0,120}})[\"']", tag, re.IGNORECASE)
    return m.group(1) if m else None


@dataclass
class TrustMap:
    """The static trust picture of one target, merged across its bundles.

    Intel, not findings: routes/gates/sinks are building blocks the chain
    composer (Fase 2c) combines with framing evidence; the 3-Gate evaluation
    decides what becomes a report."""

    routes: list[str] = field(default_factory=list)
    companions: list[str] = field(default_factory=list)
    route_gates: dict[str, dict] = field(default_factory=dict)
    state_machines: list[dict] = field(default_factory=list)
    sinks: list[dict] = field(default_factory=list)

    def merge(self, other: "TrustMap") -> None:
        """Fold another target-origin map (multiple bundles) into this one."""
        for r in other.routes:
            if r not in self.routes:
                self.routes.append(r)
        for c in other.companions:
            if c not in self.companions:
                self.companions.append(c)
        for route, gate in other.route_gates.items():
            if route not in self.route_gates:
                self.route_gates[route] = dict(gate)
            else:
                mine = self.route_gates[route]
                mine["gate_markers"] = sorted(
                    set(mine["gate_markers"]) | set(gate["gate_markers"])
                )
                mine["public"] = mine["public"] and gate["public"]
        seen = {(t["from"], t["to"], t.get("via")) for t in self.state_machines}
        for t in other.state_machines:
            key = (t["from"], t["to"], t.get("via"))
            if key not in seen:
                seen.add(key)
                self.state_machines.append(t)
        self.sinks.extend(other.sinks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "routes": list(self.routes),
            "companions": list(self.companions),
            "route_gates": {k: dict(v) for k, v in self.route_gates.items()},
            "state_machines": list(self.state_machines),
            "sinks": list(self.sinks),
        }


def _definition_near(
    body: str,
    name: str,
    anchor: int,
    span: int = _DEFINITION_SPAN,
    limit: int = _DEFINITION_LIMIT,
) -> str:
    """The text of the CLOSEST `name` definition around `anchor`, or "".

    Minified bundles reuse single letters (`_`, `p`, `s`), so a definition has
    to be resolved near the listener that calls it — searching the whole
    multi-megabyte body from byte 0 grabs an unrelated `p=function` thousands
    of bytes away (measured on meta.com's Tealium bundle: the real `_` sits
    852 bytes before the listener, but 38 candidates exist)."""
    escaped = re.escape(name)
    window_start = max(0, anchor - span)
    window = body[window_start : min(len(body), anchor + span)]
    best: tuple[int, int] | None = None  # (distance from anchor, position)
    for pattern in (
        rf"function\s+{escaped}\s*\(",
        rf"\b{escaped}\s*=\s*function\b",
        rf"\b{escaped}\s*=\s*(?:async\s*)?\(",
        rf"\b{escaped}\s*=\s*(?:async\s*)?[A-Za-z_$][\w$]*\s*=>",
    ):
        for found in re.finditer(pattern, window):
            position = window_start + found.start()
            distance = abs(position - anchor)
            if best is None or distance < best[0]:
                best = (distance, position)
    if best is None:
        return ""
    return body[best[1] : best[1] + limit]


def _listener_expression(body: str, match: re.Match[str]) -> str:
    """Return this addEventListener call's arguments using bounded delimiter scanning."""
    depth = 1  # the opening parenthesis of addEventListener precedes the match
    quote = ""
    escaped = False
    index = match.end()
    start = index
    while index < len(body) and index - start < _LISTENER_EXPRESSION_CAP:
        char = body[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif char in "\\\"'`":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return body[start:index]
        index += 1
    return body[start : min(len(body), start + _LISTENER_EXPRESSION_CAP)]


def _listener_is_gated(body: str, match: re.Match[str]) -> bool:
    """Recognize inline, named-handler, and directly delegated provenance checks.

    Only this listener's call expression and a neighbourhood are read, and
    only directly called local helpers are followed; this is a conservative
    static triage heuristic, not a JavaScript parser."""
    anchor = match.start()
    expression = _listener_expression(body, match)
    if _ORIGIN_CHECK.search(expression) or _SOURCE_CHECK.search(expression):
        return True

    # addEventListener(type, handlerRef) — resolve the handler's local body.
    tail = expression.lstrip()
    if tail.startswith(","):
        tail = tail[1:]
    handler = re.match(r"\s*([A-Za-z_$][\w$]*)", tail)
    fragments: list[str] = []
    handler_name = handler.group(1) if handler else ""
    if handler_name and handler_name != "function":
        definition = _definition_near(body, handler_name, anchor)
        if definition:
            fragments.append(definition)

    # addEventListener(type, e => helper(e, expectedOrigin)): inspect a small
    # number of directly-called local helpers in the listener expression.
    seen: set[str] = set()
    for name in _CALL_NAME.findall(expression):
        if name in _NON_HELPER_CALLS or name == handler_name or name in seen:
            continue
        seen.add(name)
        if len(seen) > _MAX_DELEGATED_HELPERS:
            break
        definition = _definition_near(body, name, anchor)
        if definition:
            fragments.append(definition)

    return any(
        _ORIGIN_CHECK.search(fragment) or _SOURCE_CHECK.search(fragment)
        for fragment in fragments
    )


def _collect_sinks(tm: TrustMap, body: str, tag: str, page_host: str) -> None:
    """Hidden iframes, open message listeners, external POSTs, dynamic exec.

    Each family is matched independently so a noisy family cannot mask
    another; everything stays a pointer (no field values are captured)."""
    # hidden 0x0 iframe written into the page
    iframe_names: set[str] = set()
    for m in _IFRAME_TAG.finditer(body):
        html_tag = m.group(0)
        name = _tag_attr(html_tag, "name")
        style = _tag_attr(html_tag, "style") or html_tag
        if name and _HIDDEN_MARKERS_SEARCH(style):
            iframe_names.add(name)
            tm.sinks.append(
                _sref(
                    "sink.iframe_hidden",
                    body,
                    m.start(),
                    tag,
                    {"iframe_name": name, "via": "iframe-tag"},
                )
            )
    # hidden 0x0 iframe as an Angular template attribute array (no tag);
    # the name joins the same set so the form-target link still fires
    for m in _TEMPLATE_IFRAME.finditer(body):
        if not _TEMPLATE_HIDDEN_ATTRS.search(m.group("attrs")):
            continue
        name = m.group("name")
        iframe_names.add(name)
        tm.sinks.append(
            _sref(
                "sink.iframe_hidden",
                body,
                m.start(),
                tag,
                {"iframe_name": name, "via": "template-attrs"},
            )
        )
    # form.target pointing at a hidden iframe = the submit path INTO it
    for m in _FORM_TARGET.finditer(body):
        if m.group(1) in iframe_names:
            tm.sinks.append(
                _sref(
                    "sink.iframe_hidden",
                    body,
                    m.start(),
                    tag,
                    {"iframe_name": m.group(1), "via": "form-target"},
                )
            )
    # open postMessage listener: never compares event.origin
    for m in _MESSAGE_LISTENER.finditer(body):
        if not _IS_PAGE_LISTENER(m):
            continue  # socket/port/worker plumbing, not reachable cross-origin
        if not _listener_is_gated(body, m):
            tm.sinks.append(
                _sref(
                    "sink.postmessage_listener",
                    body,
                    m.start(),
                    tag,
                    {"origin_checked": False, "listener": m.group(0)[:60]},
                )
            )
    # external POST/submit targets
    found: dict[str, tuple[int, str]] = {}
    for rx in _POST_PATTERNS:
        for m in rx.finditer(body):
            url = m.group("u")
            method = (m.groupdict().get("m") or "").upper() or "FORM"
            prev = found.get(url)
            if prev is None or method == "POST":
                found[url] = (m.start(), method)
    for url, (offset, method) in found.items():
        host = urlsplit(url).hostname or ""
        if not host or host.lower() == (page_host or "").lower():
            continue  # same-host POST is app traffic, not a third-party sink
        window = body[max(0, offset - 300) : offset + 300]
        pii = sorted({p.lower() for p in _PII_MARKERS.findall(window)})
        tm.sinks.append(
            _sref(
                "sink.post_external",
                body,
                offset,
                tag,
                {
                    "url": url,
                    "host": host,
                    "method": method,
                    "external": True,
                    "pii_markers": pii,
                },
            )
        )
    # dynamic exec (research intel only)
    for m in _DYNAMIC_EXEC.finditer(body):
        call = "new Function" if "Function" in m.group(0) else "eval"
        tm.sinks.append(
            _sref("sink.dynamic_exec", body, m.start(), tag, {"call": call})
        )
    del tm.sinks[_MAX_SINKS_PER_BUNDLE:]


def _HIDDEN_MARKERS_SEARCH(style: str) -> bool:
    return bool(
        re.search(
            r"display\s*:\s*none|visibility\s*:\s*hidden"
            r"|width\s*:\s*0|height\s*:\s*0",
            style,
            re.IGNORECASE,
        )
    )


def _collect_routes(tm: TrustMap, body: str, tag: str) -> None:
    """Route literals, their app-<name> companions, and a public-vs-gated
    verdict from gate markers in a window around every occurrence."""
    del tag  # route records carry no per-bundle provenance (write once)
    gates: dict[str, set[str]] = {}
    for m in _ROUTE_LITERAL.finditer(body):
        route = m.group("r")
        gates.setdefault(route, set())
        window = body[max(0, m.start() - 400) : m.end() + 400]
        gates[route].update(t.lower() for t in _GATE_TOKENS.findall(window))
    # Angular `path:"check"` is the same route with the slash spelled
    # implicitly; normalize so both spelllands merge into one entry.
    for m in _ANGULAR_PATH.finditer(body):
        route = "/" + m.group(1)
        gates.setdefault(route, set())
        window = body[max(0, m.start() - 400) : m.end() + 400]
        gates[route].update(t.lower() for t in _GATE_TOKENS.findall(window))
    for route, markers in gates.items():
        if route not in tm.routes:
            tm.routes.append(route)
        tm.route_gates[route] = {
            "public": not markers,
            "gate_markers": sorted(markers),
        }
    for m in _COMPANION.finditer(body):
        name = m.group("c")
        if name not in tm.companions:
            tm.companions.append(name)


def _collect_states(tm: TrustMap, body: str, tag: str) -> None:
    """UPPER_SNAKE->UPPER_SNAKE maps and switch-returns are transitions."""
    for pattern, via in ((_TRANSITION_MAP, "map"), (_TRANSITION_CASE, "case")):
        for m in pattern.finditer(body):
            row = {
                "from": m.group("f"),
                "to": m.group("t"),
                "via": via,
                "bundle": tag,
                "line": _line(body, m.start()),
            }
            tm.state_machines.append(row)


def extract_trust_map(bundle: Bundle, page_host: str) -> TrustMap:
    """Build the static trust map of one bundle. Pure text analysis: zero
    requests, zero execution. `page_host` (the page origin the bundle was
    served from) is what separates third-party sinks from app traffic."""
    body = bundle.body or ""
    tm = TrustMap()
    tag = bundle.sha256[:8]
    _collect_sinks(tm, body, tag, page_host)
    _collect_routes(tm, body, tag)
    _collect_states(tm, body, tag)
    return tm


# ---------- chain composition (Fase 2c; zero requests) ----------

_CLICKJACKING_PII = "chain.clickjacking-pii"
_MESSAGE_FORGE = "chain.message-forge"


def _chain_sink_row(sink: dict[str, Any]) -> dict[str, Any]:
    """A chain sink pointer: kind + proof pointer, plus the one
    runtime-observable key the reproducer (Fase 2d) needs: the host for an
    external POST, the iframe name for a hidden submit target."""
    row = {
        "kind": sink["kind"],
        "snippet": sink["snippet"],
        "bundle": sink["bundle"],
        "line": sink["line"],
    }
    detail = sink.get("detail") or {}
    if sink["kind"] == "sink.post_external":
        row["host"] = detail.get("host")
    elif sink["kind"] == "sink.iframe_hidden":
        row["iframe_name"] = detail.get("iframe_name")
    return row


def compose_chains(
    trust_map: TrustMap, framing_findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Combine trust-map primitives with the target's framing findings into
    chain CANDIDATES -- never findings.

    The composer follows the doktrin: it names combinations of recorded
    primitives, it does not judge them. A chain stays `reproduced: False`
    (unproven) until the CDP reproducer (Fase 2d) demonstrates the flow
    end-to-end; an unreproduced chain is research material, and triage's
    policy-class gate downgrades it to a candidate automatically. Without
    a framing primitive there is no clickjacking chain: the gate-1 class
    register says vendor-closed (framing.absent-without-action) already."""
    framing = ""
    for f in framing_findings:
        ev = f.get("evidence") or {}
        if isinstance(ev, dict) and ev.get("family") in (
            "framing.absent",
            "framing.degraded",
        ):
            framing = ev["family"]  # absent wins if both were recorded
            if framing == "framing.absent":
                break
    chains: list[dict[str, Any]] = []

    public = [r for r, gate in trust_map.route_gates.items() if gate.get("public")]
    pii_posts = [
        s
        for s in trust_map.sinks
        if s["kind"] == "sink.post_external" and s.get("detail", {}).get("pii_markers")
    ]
    hidden = [s for s in trust_map.sinks if s["kind"] == "sink.iframe_hidden"]
    open_listeners = [
        s for s in trust_map.sinks if s["kind"] == "sink.postmessage_listener"
    ]

    if framing and public and (pii_posts or hidden):
        primitives = [framing] + [f"route.public:{r}" for r in public]
        primitives += sorted({s["kind"] for s in pii_posts + hidden})
        chains.append(
            {
                "family": _CLICKJACKING_PII,
                "title": (
                    "framing absent on a public route with a hidden/PII sink:"
                    " a decoy click submits the victim's data to a third party"
                    " (clickjacking chain candidate)"
                ),
                "primitives": primitives,
                "routes": list(public),
                "sinks": [_chain_sink_row(s) for s in pii_posts + hidden],
                "framing": framing,
                "reproduced": False,
            }
        )
    if open_listeners:
        chains.append(
            {
                "family": _MESSAGE_FORGE,
                "title": (
                    "open postMessage sink: a message listener with no origin"
                    " check accepts forged messages from any origin"
                ),
                "primitives": ["sink.postmessage_listener"],
                "routes": [],
                "sinks": [_chain_sink_row(s) for s in open_listeners],
                "reproduced": False,
            }
        )
    return chains


# ---------- CDP reproduction (Fase 2d; 1 navigation per chain) ----------
#
# The G2 proof engine. The composer names a chain; the reproducer loads the
# public route ONCE in the operator's dedicated test Chrome with sink hooks
# armed BEFORE page scripts run, then reads what the live page actually
# sent. Verdict rules (frameaudit gate-2 semantics):
#   - a request to a chain sink host captured -> reproduced: True
#   - page quiet / transport dead            -> unproven, never 'no bug'
# The proof is the captured request: DOM state hits ride along as
# supporting evidence only.

_HOOK_JS = (
    "(function(){"
    "window.__deepdiver_sink_calls=[];"
    "var rec=function(m,u){"
    "try{window.__deepdiver_sink_calls.push({method:m,url:String(u)});}"
    "catch(e){}};"
    "try{var o=XMLHttpRequest.prototype.open;"
    "XMLHttpRequest.prototype.open=function(m,u){rec(m,u);"
    "return o.apply(this,arguments);};}catch(e){}"
    "try{var f=window.fetch;"
    "if(typeof f==='function'){window.fetch=function(u,o){"
    "rec((o&&o.method)||'GET',u);return f.apply(this,arguments);};}}"
    "catch(e){}"
    "try{var s=HTMLFormElement.prototype.submit;"
    "HTMLFormElement.prototype.submit=function(){"
    "try{rec('FORM',this.action);}catch(e){}"
    "return s.apply(this,arguments);};}catch(e){}"
    "})();"
)
_READER_JS = (
    "(function(){"
    "var calls=[];"
    "try{calls=(window.__deepdiver_sink_calls||[]).map(function(c){"
    "return{method:c.method,url:String(c.url)};});}catch(e){}"
    "var res=[];"
    "try{res=performance.getEntriesByType('resource').map(function(e){"
    "return e.name;});}catch(e){}"
    "var text='';"
    "try{text=((document.body&&document.body.innerText)||'')"
    ".slice(0,4000);}catch(e){}"
    "return JSON.stringify({calls:calls,resources:res,page_text:text});"
    "})()"
)


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _rect_js(selector: str) -> str:
    """Viewport rect [x, y, w, h] of the first match of `selector`, or
    null -- the coordinate source for trusted mouse clicks."""
    return (
        "(function(){var el=document.querySelector("
        + json.dumps(selector)
        + ");if(!el)return null;var r=el.getBoundingClientRect();"
        "return [r.x,r.y,r.width,r.height];})()"
    )


# Trusted KEYBOARD verbs for the victim step. React/Framer checkboxes commit
# only on a TRUSTED Space keydown -- mouse presses and synthetic
# dispatchEvent are ignored (field truth 2026-11-13, Pelajaran #183). Only
# verbs listed here are ever dispatched; an unmapped KEY_* is skipped rather
# than invented.
_VICTIM_KEY_VERBS: dict[str, tuple[str, str, int]] = {
    "KEY_SPACE": (" ", "Space", 32),
}


def _split_key_verb(entry: str) -> tuple[str, str]:
    """Split one clicks-contract entry into (verb, target).

    `KEY_SPACE` presses into whatever holds focus; `KEY_SPACE@<selector>`
    focuses the element first (focusing also blurs other inputs, which is
    what closes the wing Places dropdown). A plain selector returns no verb.
    """
    if not entry.startswith("KEY_"):
        return "", ""
    verb, _, target = entry.partition("@")
    return verb, target


def _focus_js(selector: str) -> str:
    """Focus the first match of `selector`: the coordinate-free way to route
    a trusted key press to an element."""
    return (
        "(function(){var el=document.querySelector("
        + json.dumps(selector)
        + ");if(!el)return false;el.focus();return true;})()"
    )


class _RealCdpWire:
    """Live Chrome DevTools Protocol session for chain reproduction. A
    deliberate self-contained copy of the frameaudit/cdpcapture transport
    rather than a cross-plugin import: plugins here import only ..core."""

    def __init__(self, port: int, timeout: float) -> None:
        self.port = port
        self.timeout = timeout
        self._ws: Any = None
        self._next_id = 1
        self._responses: dict[int, dict[str, Any]] = {}
        self._request_guard: Any = None
        self._guard_enabled = False
        self.blocked_urls: list[str] = []

    def set_request_guard(self, guard: Any) -> None:
        """Install a URL predicate for every document request, redirect hops
        included. `Page.navigate` alone cannot enforce this: Chrome follows a
        302 before the caller ever sees the final URL, so the guard has to sit
        on the request itself."""
        self._request_guard = guard

    def _send(self, method: str, params: dict | None = None) -> int:
        """Fire a command without waiting for its reply (event responses)."""
        mid = self._next_id
        self._next_id += 1
        self._ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        return mid

    def _enable_request_guard(self) -> None:
        if self._guard_enabled:
            return
        self.command(
            "Fetch.enable",
            {"patterns": [{"resourceType": "Document", "requestStage": "Request"}]},
            timeout=self.timeout,
        )
        self._guard_enabled = True

    def _connect(self) -> None:
        if self._ws is not None:
            return
        try:
            import websocket  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - depends on env
            raise RuntimeError(
                "websocket-client is required for deepdiver chain"
                " reproduction: pip install websocket-client"
            ) from exc
        targets = json.load(
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json", timeout=2)
        )
        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            raise RuntimeError(f"no page target on CDP port {self.port}")
        self._ws = websocket.create_connection(
            pages[0]["webSocketDebuggerUrl"], timeout=self.timeout, suppress_origin=True
        )

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict:
        self._connect()
        if method == "Page.navigate" and self._request_guard is not None:
            self._enable_request_guard()
        mid = self._next_id
        self._next_id += 1
        self._ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if mid in self._responses:
                response = self._responses.pop(mid)
                if "error" in response:
                    raise RuntimeError(f"{method}: {response['error']}")
                return response.get("result", {})
            self._ws.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                msg = json.loads(self._ws.recv())
            except Exception:
                continue
            if "method" in msg and self._request_guard is not None:
                if msg["method"] == "Fetch.requestPaused":
                    pause = msg.get("params") or {}
                    request_id = pause.get("requestId")
                    url = str((pause.get("request") or {}).get("url") or "")
                    if request_id:
                        if self._request_guard(url):
                            self._send("Fetch.continueRequest", {"requestId": request_id})
                        else:
                            # The deny host is never contacted: the browser
                            # asks us before sending, so a redirect hop is
                            # stopped at the wire, not audited afterwards.
                            self.blocked_urls.append(url)
                            self._send(
                                "Fetch.failRequest",
                                {
                                    "requestId": request_id,
                                    "errorReason": "BlockedByClient",
                                },
                            )
            elif msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            elif isinstance(msg.get("id"), int):
                self._responses[msg["id"]] = msg
        raise TimeoutError(f"CDP command timeout: {method}")


class CdpReproducer:
    """Gate-2 proof for composed chains: ONE CDP navigation per chain.

    Loads the chain's first public route in the operator's test Chrome
    (default port 9223) and reads what the live page actually sent to the
    chain's third-party sink hosts -- the impact evidence the doktrin
    demands. `wire` is injectable for hermetic tests; the real transport
    connects lazily on the first reproduce() and never at import time."""

    def __init__(
        self,
        port: int = 9223,
        timeout: float = 10.0,
        settle_sec: float = 1.0,
        wire: Any = None,
        victim_js: dict[str, Any] | None = None,
        victim_settle_sec: float = 5.0,
        scope_allows: Any = None,
    ) -> None:
        self.port = port
        self.timeout = timeout
        self.settle_sec = settle_sec
        self._wire = wire
        # The victim step is a CRAFTED INTERACTION (default off, per-route):
        # the consented simulation of what a tricked user does on the public
        # route -- e.g. type the address and click Search on /check -- so the
        # impact sink that only fires on interaction becomes observable.
        # Entry form: a plain JS string, or {"settle": seconds, "js": ...}
        # when the widget needs a bootstrap wait BEFORE the typing (field
        # truth: the wing autocomplete renders no predictions when the
        # address is typed into a not-yet-bootstrapped input).
        self.victim_js = dict(victim_js or {})
        self.victim_settle_sec = victim_settle_sec
        self._scope_allows = scope_allows

    def _victim_entry(self, route: str) -> tuple[str, float]:
        """Resolve the route's victim step: (JS expression, settle seconds
        before the evaluation). A string entry is legacy (no settle)."""
        entry = self.victim_js.get(route)
        if isinstance(entry, dict):
            expr = entry.get("js") or ""
            try:
                settle = float(entry.get("settle") or 0.0)
            except (TypeError, ValueError):
                settle = 0.0
            return str(expr), max(0.0, settle)
        return str(entry or ""), 0.0

    @staticmethod
    def _victim_clicks(resp: dict | None) -> list[tuple[str, float]]:
        """The victim JS may RETURN a clicks contract to request TRUSTED
        CDP input -- {"clicks": [...], "waits": [seconds before each...]} --
        because synthetic dispatchEvent cannot drive handlers that require
        trusted input (Google Places selection, this-is-required
        checkboxes). Entries are either a selector (trusted mouse press),
        `KEY_SPACE` (trusted key press into the focused element) or
        `KEY_SPACE@<selector>` (focus, then press). Anything else is a
        no-op, so a plain victim JS stays passive-safe."""
        value = ((resp or {}).get("result") or {}).get("value")
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (ValueError, TypeError):
                return []
        if not isinstance(value, dict):
            return []
        raw = value.get("clicks") or []
        waits = value.get("waits") or []
        out: list[tuple[str, float]] = []
        for i, sel in enumerate(raw):
            if not isinstance(sel, str) or not sel:
                continue
            wait = 0.0
            if i < len(waits):
                try:
                    wait = float(waits[i])
                except (TypeError, ValueError):
                    wait = 0.0
            out.append((sel, max(0.0, wait)))
        return out

    @staticmethod
    def _landed_url(wire: Any) -> str:
        """Where the browser actually ended up, redirects included. Empty when
        the transport cannot answer (a fake wire), so callers only enforce the
        check when the fact is available."""
        try:
            history = wire.command("Page.getNavigationHistory", timeout=10.0)
        except Exception:
            return ""
        entries = (history or {}).get("entries") or []
        index = (history or {}).get("currentIndex")
        if isinstance(index, int) and 0 <= index < len(entries):
            return str((entries[index] or {}).get("url") or "")
        return ""

    def reproduce(
        self,
        chain: dict[str, Any],
        base_url: str,
        states: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Reproduce one chain: navigate to its first public route once and
        read the live evidence. Chains without a route or without an
        observable external sink host are skipped, never invented."""
        routes = [r for r in (chain.get("routes") or []) if r]
        hosts = {
            str(s["host"]).lower()
            for s in chain.get("sinks") or []
            if s.get("kind") == "sink.post_external" and s.get("host")
        }
        if not routes:
            return {
                "reproduced": False,
                "checked_via": "skipped",
                "reason": "chain has no navigable public route",
                "requests": 0,
            }
        if not hosts:
            return {
                "reproduced": False,
                "checked_via": "skipped",
                "reason": (
                    "no external sink host to observe: the runtime proof is"
                    " a captured request to a third-party sink"
                ),
                "requests": 0,
            }
        route = routes[0]
        url = urljoin(base_url, route)
        if self._scope_allows is not None and not self._scope_allows(url):
            return {
                "reproduced": False,
                "checked_via": "scope-refused",
                "reason": f"navigation target is out of scope: {url}",
                "route": route,
                "url": url,
                "requests": 0,
            }
        wire = (
            self._wire
            if self._wire is not None
            else _RealCdpWire(self.port, self.timeout)
        )
        if self._scope_allows is not None and hasattr(wire, "set_request_guard"):
            wire.set_request_guard(self._scope_allows)
        try:
            wire.command("Page.enable", timeout=self.timeout)
            # hooks must be armed BEFORE page scripts run, so the page's
            # own XHR/fetch calls are captured rather than missed
            wire.command(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": _HOOK_JS},
                timeout=self.timeout,
            )
            nav = wire.command("Page.navigate", {"url": url}, timeout=self.timeout)
            if nav.get("errorText"):
                raise RuntimeError(f"navigation failed for {url}: {nav['errorText']}")
            landed = self._landed_url(wire)
            if (
                self._scope_allows is not None
                and landed
                and not self._scope_allows(landed)
            ):
                return {
                    "reproduced": False,
                    "checked_via": "scope-refused",
                    "reason": f"redirect left scope: {landed}",
                    "route": route,
                    "url": landed,
                    "requests": 1,
                }
            deadline = time.monotonic() + self.timeout
            while True:
                state = (
                    wire.command(
                        "Runtime.evaluate",
                        {"expression": "document.readyState"},
                        timeout=self.timeout,
                    ).get("result", {})
                ).get("value", "")
                if state == "complete":
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"page never reached load-complete: {url} (state={state})"
                    )
                if self.settle_sec:
                    time.sleep(self.settle_sec)
            if self.settle_sec:
                time.sleep(self.settle_sec)  # let post-load scripts fire
            victim_step = False
            victim_clicks = 0
            victim_keys = 0
            victim, victim_settle = self._victim_entry(route)
            if victim:
                if victim_settle:
                    # widget bootstrap: typing into a not-yet-live input
                    # raises no predictions and the place click finds nothing
                    time.sleep(victim_settle)
                # a crafted interaction needs a FOREGROUND page: in a
                # background tab input.focus() is a no-op and interactive
                # widgets (the wing autocomplete) never activate (field
                # truth 2026-11-13: pac-count 0 -> 5 after bringToFront)
                wire.command("Page.bringToFront", timeout=self.timeout)
                # the consented simulated victim interaction: drives the flow
                # a bare navigation cannot (submit-only-on-interaction sinks)
                vresp = wire.command(
                    "Runtime.evaluate",
                    {"expression": victim, "returnByValue": True},
                    timeout=self.timeout,
                )
                for selector, wait in self._victim_clicks(vresp):
                    if wait:
                        time.sleep(wait)  # let the target render/interact
                    verb, target = _split_key_verb(selector)
                    if verb:
                        key_press = _VICTIM_KEY_VERBS.get(verb)
                        if key_press is None:
                            continue  # unmapped verb: skip, never invent
                        if target:
                            # focus routes the key; it also blurs the
                            # autocomplete input, closing the dropdown that
                            # would otherwise cover the checkbox
                            wire.command(
                                "Runtime.evaluate",
                                {
                                    "expression": _focus_js(target),
                                    "returnByValue": True,
                                },
                                timeout=self.timeout,
                            )
                        key, code, vk = key_press
                        # TRUSTED keyboard input: React/Framer checkboxes
                        # ignore mouse presses and synthetic events, only a
                        # real Space keydown commits (field truth, 2026-11-13)
                        for etype in ("keyDown", "keyUp"):
                            wire.command(
                                "Input.dispatchKeyEvent",
                                {
                                    "type": etype,
                                    "key": key,
                                    "code": code,
                                    "windowsVirtualKeyCode": vk,
                                    "nativeVirtualKeyCode": vk,
                                },
                                timeout=self.timeout,
                            )
                        victim_keys += 1
                        continue
                    rect = (
                        wire.command(
                            "Runtime.evaluate",
                            {"expression": _rect_js(selector), "returnByValue": True},
                            timeout=self.timeout,
                        ).get("result", {})
                    ).get("value")
                    if not (isinstance(rect, (list, tuple)) and len(rect) >= 2):
                        continue  # element not rendered: skip, never invent
                    x = float(rect[0]) + (float(rect[2]) / 2 if len(rect) > 2 else 0)
                    y = float(rect[1]) + (float(rect[3]) / 2 if len(rect) > 3 else 0)
                    # TRUSTED input: synthetic dispatchEvent cannot select a
                    # Google Places suggestion nor satisfy trusted-only
                    # handlers -- Input.dispatchMouseEvent can (field truth,
                    # delivery.wing.com/check 2026-11-13)
                    for etype in ("mouseMoved", "mousePressed", "mouseReleased"):
                        wire.command(
                            "Input.dispatchMouseEvent",
                            {
                                "type": etype,
                                "x": x,
                                "y": y,
                                "button": "left",
                                "buttons": 1 if etype == "mousePressed" else 0,
                                "clickCount": 1,
                            },
                            timeout=self.timeout,
                        )
                    victim_clicks += 1
                if self.victim_settle_sec:
                    time.sleep(self.victim_settle_sec)  # let the flow fire
                victim_step = True
            resp = wire.command(
                "Runtime.evaluate",
                {"expression": _READER_JS, "returnByValue": True},
                timeout=self.timeout,
            )
            if "exceptionDetails" in resp:
                detail = resp["exceptionDetails"]
                raise RuntimeError(
                    "reader probe threw: "
                    + str(
                        detail.get("exception", {}).get(
                            "description", detail.get("text", "unknown error")
                        )
                    )
                )
            value = (resp.get("result") or {}).get("value")
            payload: dict[str, Any] = (
                json.loads(value) if isinstance(value, str) else (value or {})
            )
        except Exception as exc:
            return {
                "reproduced": False,
                "checked_via": "failed",
                "error": str(exc),
                "route": route,
                "url": url,
                "requests": 1,
            }
        calls = payload.get("calls") or []
        resources = payload.get("resources") or []
        page_text = payload.get("page_text") or ""
        sink_calls = [
            c
            for c in calls
            if isinstance(c, dict) and _host_of(str(c.get("url", ""))) in hosts
        ]
        resource_hits = [r for r in resources if _host_of(str(r)) in hosts]
        state_hits = sorted({s for s in states if s and s in page_text})
        return {
            "reproduced": bool(sink_calls or resource_hits),
            "checked_via": "cdp",
            "route": route,
            "url": url,
            "sink_calls": sink_calls,
            "resource_hits": resource_hits,
            "state_hits": state_hits,
            "victim_step": victim_step,
            "victim_clicks": victim_clicks,
            "victim_keys": victim_keys,
            "requests": 1,
        }


class _ScriptCollector(HTMLParser):
    """Collect `<script src=...>` references; inline scripts are ignored."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        for name, value in attrs:
            if name.lower() == "src" and value:
                self.srcs.append(value)


@dataclass
class Fetched:
    """One fetched resource — the page or a bundle body — from any wire."""

    status: int
    url: str
    body: str
    error: str = ""


class HttpBundleSource:
    """Default source: the plugin's injectable HttpProvider, one plain GET."""

    def __init__(self, http: HttpProvider, timeout_sec: float) -> None:
        self.http = http
        self.timeout_sec = timeout_sec

    def page(self, url: str) -> Fetched:
        resp = self.http.get(
            url, timeout=float(self.timeout_sec), follow_redirects=True
        )
        return Fetched(resp.status, resp.url, resp.body or "", resp.error or "")

    def body(self, url: str) -> Fetched:
        resp = self.http.get(
            url, timeout=float(self.timeout_sec), follow_redirects=True
        )
        return Fetched(resp.status, resp.url, resp.body or "", resp.error or "")


_PAGE_DOM_JS = (
    "({url: location.href, html: document.documentElement"
    " ? document.documentElement.outerHTML : ''})"
)


def _body_js(url: str) -> str:
    """Page-context fetch: the request carries the browser's own cookies and
    fingerprint, which is exactly what a bot-checked origin expects.

    No try/catch here on purpose — a failed fetch surfaces as CDP
    `exceptionDetails` and is reported as an honest error. A hand-rolled
    handler is the part that can be malformed (and was: a stray brace made
    every bundle fail with "Missing catch or finally after try")."""
    target = json.dumps(url)
    return (
        "(async()=>{const r=await fetch(" + target + ",{credentials:'include'});"
        "const t=await r.text();return {status:r.status,text:t,url:r.url};})()"
    )


class BrowserBundleSource:
    """Collect through the operator's Chrome session.

    The justification is measured, not assumed (Meta engagement, 16 Nov 2026):
    meta.ai answers 403 to a plain HTTP client while the same origin serves the
    page and its chunks to the operator's browser — 108 scripts in the DOM, and
    a chunk fetched from page context returned 200 / 35 463 chars. Bot
    detection, not a missing resource, had hidden the whole trust map from the
    passive collector.

    Two CDP commands for the page (navigate + read the DOM), then one
    page-context fetch per bundle: the same GETs a browser issues, no payloads,
    no state change. `wire` is injectable so tests stay hermetic; the real
    transport connects lazily on first use.
    """

    def __init__(
        self,
        port: int = 9223,
        timeout: float = 30.0,
        settle_sec: float = 3.0,
        wire: Any = None,
        body_fallback: Any = None,
        scope_allows: Any = None,
    ) -> None:
        """`body_fallback` is where bundle BODIES come from first.

        Measured split (Meta engagement, 16 Nov 2026): the page HTML may need
        the browser (meta.ai answers 403 to a plain client), but a page-context
        `fetch()` of a CDN script is blocked by CORS — "TypeError: Failed to
        fetch" on all 268 of them — while a plain GET of that same CDN URL
        returns 200. So the page comes from the browser and the bodies go
        HTTP-first, page-context second."""
        self.port = port
        self.timeout = timeout
        self.settle_sec = settle_sec
        self._wire = wire
        self._body_fallback = body_fallback
        self._scope_allows = scope_allows

    def _connection(self) -> Any:
        if self._wire is None:
            self._wire = _RealCdpWire(self.port, self.timeout)
        if self._scope_allows is not None and hasattr(self._wire, "set_request_guard"):
            # Redirect hops are documents too: the guard must sit on the
            # transport before the first navigation, not on the URL we named.
            self._wire.set_request_guard(self._scope_allows)
        return self._wire

    def _evaluate(self, wire: Any, expression: str) -> dict[str, Any]:
        res = wire.command(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
            timeout=self.timeout,
        )
        if res.get("exceptionDetails"):
            raise RuntimeError("CDP evaluate: " + str(res["exceptionDetails"])[:300])
        value = (res.get("result") or {}).get("value")
        if isinstance(value, dict):
            return value
        raise RuntimeError(
            "CDP evaluate returned " + type(value).__name__ + ": " + repr(value)[:200]
        )

    def page(self, url: str) -> Fetched:
        wire = self._connection()
        if self._scope_allows is not None and not self._scope_allows(url):
            return Fetched(0, url, "", f"scope refused navigation: {url}")
        try:
            nav = wire.command("Page.navigate", {"url": url}, timeout=self.timeout)
        except Exception as exc:
            return Fetched(0, url, "", str(exc))
        if nav.get("errorText"):
            return Fetched(0, url, "", str(nav["errorText"]))
        if self.settle_sec:
            time.sleep(self.settle_sec)
        try:
            value = self._evaluate(wire, _PAGE_DOM_JS)
        except Exception as exc:
            return Fetched(0, url, "", str(exc))
        if not value:
            return Fetched(0, url, "", "empty DOM read")
        final = str(value.get("url") or url)
        if self._scope_allows is not None and not self._scope_allows(final):
            # Defence in depth: even if a transport ignored the request guard,
            # the body of an out-of-scope landing page is never returned.
            return Fetched(0, url, "", f"scope refused redirect to: {final}")
        return Fetched(200, final, str(value.get("html") or ""))

    def body(self, url: str) -> Fetched:
        """HTTP first (no CORS on a plain GET), page-context fetch second."""
        fallback = self._body_fallback
        if fallback is not None:
            got = fallback.body(url)
            if 200 <= got.status < 300:
                return got
        wire = self._connection()
        try:
            value = self._evaluate(wire, _body_js(url))
        except Exception as exc:
            return Fetched(0, url, "", str(exc))
        if not value:
            return Fetched(0, url, "", "empty fetch result")
        if value.get("error"):
            return Fetched(0, url, "", str(value["error"]))
        return Fetched(
            int(value.get("status") or 0),
            str(value.get("url") or url),
            str(value.get("text") or ""),
        )


class DeepdiverPlugin(SaberPlugin):
    """Collects in-scope JS bundles for trust-map extraction.

    risk_level is `passive`: GETs only. `http` is injected so tests never
    touch the wire; `max_bundles` bounds per-target collection so a
    script-heavy page cannot turn a passive audit into a crawl."""

    name = "deepdiver"
    risk_level = "passive"

    _UNSET = object()

    def __init__(
        self,
        timeout_sec: Any = _UNSET,
        http: HttpProvider | None = None,
        max_bundles: Any = _UNSET,
        reproducer: Any = None,
        source: Any = None,
    ) -> None:
        """`timeout_sec` and `max_bundles` fall back to GuardrailConfig unless
        set here (bundle bodies can be megabytes, hence 30s; the bundle cap is
        what saber.yaml's `max_bundles` writes). `reproducer` (CdpReproducer)
        and `source` (a bundle source) win over config when injected."""
        self._explicit = timeout_sec is not self._UNSET
        self._explicit_max_bundles = max_bundles is not self._UNSET
        self.timeout_sec = 30 if timeout_sec is self._UNSET else int(timeout_sec)
        self.http: HttpProvider = http if http is not None else RealHttp()
        self.max_bundles = 8 if max_bundles is self._UNSET else int(max_bundles)
        self._reproducer = reproducer
        self._source_override = source

    def _source(self, ctx: ModuleContext) -> Any:
        """Where this run gets the page and its bundle bodies. An explicit
        injection wins; otherwise the browser collector applies when the
        engagement opted in — unless it also promised `passive`, which forbids
        a live page load and therefore outranks the collector too."""
        if self._source_override is not None:
            return self._source_override
        if getattr(ctx.config, "deepdiver_cdp_collect", False) and not getattr(
            ctx.config, "deepdiver_passive", False
        ):
            return BrowserBundleSource(
                port=ctx.config.deepdiver_cdp_port,
                timeout=float(self.timeout_sec),
                body_fallback=HttpBundleSource(self.http, self.timeout_sec),
                scope_allows=lambda url: bool(ctx.scope.check(url)),
            )
        return HttpBundleSource(self.http, self.timeout_sec)

    def _reproducer_for(self, ctx: ModuleContext) -> Any | None:
        """Which reproducer applies on this run, if any. Explicit injection
        wins over config, exactly like frameaudit's assessor; with neither
        it stays off -- reproduction drives a live browser page load.

        `deepdiver_passive: true` is an operator guarantee that outranks
        `reproduce`: a run that promised to stay passive never loads a page."""
        if getattr(ctx.config, "deepdiver_passive", False):
            return None
        if self._reproducer is not None:
            return self._reproducer
        if ctx.config.deepdiver_reproduce:
            return CdpReproducer(
                port=ctx.config.deepdiver_cdp_port,
                victim_js=ctx.config.deepdiver_victim_js,
                scope_allows=lambda url: bool(ctx.scope.check(url)),
            )
        return None

    # -- helpers ------------------------------------------------------

    @staticmethod
    def _normalize(target: str) -> str:
        """deepdiver wants page URLs; a bare host gets an https:// prefix."""
        if "://" in target:
            return target
        return f"https://{target}"

    @staticmethod
    def _sha256(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

    @staticmethod
    def _label(url: str) -> str:
        """Short label for finding titles: the bundle file name."""
        tail = urlsplit(url).path.rsplit("/", 1)[-1]
        return tail if tail else url

    def _record(
        self,
        ctx: ModuleContext,
        target: str,
        severity: str,
        title: str,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        ctx.evidence.record_finding(
            Finding(
                module=self.name,
                target=target,
                severity=severity,
                title=title,
                evidence=evidence,
            )
        )
        return evidence

    # -- run ----------------------------------------------------------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.timeout_sec = ctx.config.deepdiver_timeout_sec
        if not self._explicit_max_bundles:
            self.max_bundles = ctx.config.deepdiver_max_bundles
        results: list[dict[str, Any]] = []
        for target in targets:
            res = self._run_one(ctx, target)
            if res is not None:
                results.append(res)
        return {"module": self.name, "results": results}

    def _run_one(self, ctx: ModuleContext, target: str) -> dict[str, Any] | None:
        decision = ctx.scope.check(target)
        if not decision.allowed:
            ctx.evidence.audit(
                actor=self.name,
                action="target.skipped",
                target=target,
                detail={"reason": decision.reason},
            )
            return None

        url = self._normalize(target)
        if ctx.dry_run:
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.dry_run",
                target=target,
                detail={
                    "url": url,
                    "would_send": "GET page + one GET per in-scope script src",
                    "requests": "1 + in-scope scripts",
                    "max_bundles": self.max_bundles,
                    "note": "passive collection: the same GETs a browser issues",
                },
            )
            return {
                "target": target,
                "url": url,
                "bundles": [],
                "bundle_errors": [],
                "findings": [],
                "dry_run": True,
                "requests": 0,
            }

        ctx.evidence.audit(
            actor=self.name,
            action="deepdiver.start",
            target=target,
            detail={
                "url": url,
                "timeout_sec": self.timeout_sec,
                "max_bundles": self.max_bundles,
            },
        )
        try:
            source = self._source(ctx)
            resp = source.page(url)
        except Exception as exc:  # a flaky provider must not kill the run
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.probe_failed",
                target=target,
                detail={"url": url, "error": str(exc)},
            )
            return {
                "target": target,
                "url": url,
                "bundles": [],
                "bundle_errors": [],
                "findings": [],
                "error": str(exc),
                "requests": 0,
            }
        if resp.status == 0:
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.probe_failed",
                target=target,
                detail={"url": url, "error": resp.error},
            )
            return {
                "target": target,
                "url": url,
                "bundles": [],
                "bundle_errors": [],
                "findings": [],
                "error": resp.error or "unreachable",
                "requests": 0,
            }

        # The wire that fetched the page may have landed somewhere else: the
        # browser source navigates a real tab, so redirects are followed where
        # the HTTP guard cannot see them. The landing URL must pass the hard
        # gate before anything is collected FROM it (live: facebook.com landed
        # on www.facebook.com while only the apex was allowlisted).
        landing = ctx.scope.check(resp.url or url)
        if not landing.allowed:
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.redirect_out_of_scope",
                target=target,
                detail={"url": url, "landed_on": resp.url, "reason": landing.reason},
            )
            return {
                "target": target,
                "url": url,
                "bundles": [],
                "bundle_errors": [],
                "findings": [],
                "error": (
                    f"landing outside scope refused: {resp.url} ({landing.reason})"
                ),
                "requests": 1,
            }

        base = resp.url or url
        collector = _ScriptCollector()
        collector.feed(resp.body or "")
        bundles, bundle_errors = self._collect_bundles(
            ctx, target, base, collector.srcs, source
        )

        findings: list[dict[str, Any]] = []
        for bundle in bundles:
            findings.append(
                self._record(
                    ctx,
                    target,
                    "info",
                    f"js bundle collected: {self._label(bundle.url)}",
                    {
                        "family": "bundle.collected",
                        "url": bundle.url,
                        "sha256": bundle.sha256,
                        "size": bundle.size,
                        "status": bundle.status,
                        "note": "provenance pointer; content analysed in-memory",
                    },
                )
            )
        # Fase 2b: static extraction over collected bodies -- zero requests.
        page_host = urlsplit(base).hostname or ""
        trust_map = TrustMap()
        for bundle in bundles:
            trust_map.merge(extract_trust_map(bundle, page_host))
        for sink in trust_map.sinks:
            findings.append(
                self._record(
                    ctx,
                    target,
                    "info",
                    f"trustmap {sink['kind']}",
                    {"family": "trustmap.sink", **sink},
                )
            )
        # Fase 2c: chain composition over the trust map + the target's
        # framing findings (frameaudit, if it ran first). Zero requests;
        # chains are candidates until the reproducer (2d) proves them.
        framing_findings = [
            f
            for f in ctx.evidence.findings_for(target)
            if isinstance(f.get("evidence"), dict)
            and f["evidence"].get("family") in ("framing.absent", "framing.degraded")
        ]
        chains = compose_chains(trust_map, framing_findings)
        # Fase 2d: ONE CDP navigation per chain (opt-in). The verdict flips
        # `reproduced`, so the chain findings are recorded AFTER the attempt
        # -- triage's policy-class gate must read the proven state.
        requests = 1 + len(bundles)
        reproducer = self._reproducer_for(ctx)
        reproductions: list[dict[str, Any]] = []
        if reproducer is not None:
            states = [t["to"] for t in trust_map.state_machines]
            for chain in chains:
                verdict = reproducer.reproduce(chain, base, states)
                chain["reproduced"] = bool(verdict.get("reproduced"))
                chain["reproduction"] = verdict
                requests += int(verdict.get("requests") or 0)
                reproductions.append(verdict)
        for chain in chains:
            findings.append(
                self._record(ctx, target, "info", chain["title"], dict(chain))
            )
        if reproductions:
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.reproduction",
                target=target,
                detail={
                    "attempts": len(reproductions),
                    "reproduced": sum(1 for v in reproductions if v.get("reproduced")),
                    "requests": sum(int(v.get("requests") or 0) for v in reproductions),
                    "note": "one CDP navigation per chain (opt-in)",
                },
            )
        ctx.evidence.audit(
            actor=self.name,
            action="deepdiver.done",
            target=target,
            detail={
                "url": base,
                "status": resp.status,
                "scripts": len(collector.srcs),
                "bundles": len(bundles),
                "routes": len(trust_map.routes),
                "sinks": len(trust_map.sinks),
                "transitions": len(trust_map.state_machines),
                "chains": len(chains),
                "framing_findings": len(framing_findings),
                "reproductions": len(reproductions),
                "requests": requests,
                "note": "extraction adds no requests beyond collection",
            },
        )
        return {
            "target": target,
            "url": base,
            "status": resp.status,
            "bundles": [
                {
                    "url": b.url,
                    "sha256": b.sha256,
                    "size": b.size,
                    "status": b.status,
                }
                for b in bundles
            ],
            "bundle_errors": bundle_errors,
            "findings": findings,
            "trust_map": trust_map.to_dict(),
            "chains": chains,
            "requests": requests,
        }

    def _collect_bundles(
        self,
        ctx: ModuleContext,
        target: str,
        base: str,
        srcs: list[str],
        source: Any = None,
    ) -> tuple[list[Bundle], list[dict[str, Any]]]:
        """Fetch each in-scope, http(s) script src up to the per-target cap.

        Skips are audited individually so the collection is reviewable: an
        operator can see exactly which third-party hosts were left out and
        why. A failed bundle fetch is recorded and does not stop the rest."""
        bundles: list[Bundle] = []
        bundle_errors: list[dict[str, Any]] = []
        for src in srcs:
            abs_url = urljoin(base, src)
            scheme = urlsplit(abs_url).scheme.lower()
            if scheme not in ("http", "https"):
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_unsupported",
                    target=target,
                    detail={"src": src, "scheme": scheme or "relative-unresolvable"},
                )
                continue
            bdecision = ctx.scope.check(abs_url)
            if not bdecision.allowed:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_out_of_scope",
                    target=target,
                    detail={"url": abs_url, "reason": bdecision.reason},
                )
                continue
            if len(bundles) >= self.max_bundles:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_limit",
                    target=target,
                    detail={
                        "max_bundles": self.max_bundles,
                        "reason": "per-target cap; remaining srcs not fetched",
                    },
                )
                break
            try:
                bresp = (
                    source
                    if source is not None
                    else HttpBundleSource(self.http, self.timeout_sec)
                ).body(abs_url)
            except Exception as exc:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_fetch_failed",
                    target=target,
                    detail={"url": abs_url, "error": str(exc)},
                )
                bundle_errors.append({"url": abs_url, "error": str(exc)})
                continue
            if bresp.status == 0:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_fetch_failed",
                    target=target,
                    detail={"url": abs_url, "error": bresp.error},
                )
                bundle_errors.append(
                    {"url": abs_url, "error": bresp.error or "unreachable"}
                )
                continue
            body = bresp.body or ""
            bundles.append(
                Bundle(
                    url=abs_url,
                    status=bresp.status,
                    sha256=self._sha256(body),
                    size=len(body),
                    body=body,
                )
            )
        return bundles, bundle_errors


from ..core.registry import registry  # noqa: E402

registry.register(DeepdiverPlugin())
