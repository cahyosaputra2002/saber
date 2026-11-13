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

import hashlib
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..core.evidence import Finding
from ..core.http import HttpProvider, HttpResponse, RealHttp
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
_FORM_TARGET = re.compile(r"\.target\s*=\s*[\"']([A-Za-z0-9_\-]{1,60})[\"']")
_MESSAGE_LISTENER = re.compile(
    r"addEventListener\s*\(\s*[\"']message[\"']|\.onmessage\s*=", re.IGNORECASE
)
# any comparison against <name>.origin, either side of the operator
_ORIGIN_CHECK = re.compile(
    r"[A-Za-z_$][\w$]*\.origin\s*(?:!==?|===?)\s*\S"
    r"|\S\s*(?:!==?|===?)\s*[A-Za-z_$][\w$]*\.origin"
)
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
        window = body[max(0, m.start() - 200) : m.end() + 600]
        if not _ORIGIN_CHECK.search(window):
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
                "sinks": [
                    {
                        "kind": s["kind"],
                        "snippet": s["snippet"],
                        "bundle": s["bundle"],
                        "line": s["line"],
                    }
                    for s in pii_posts + hidden
                ],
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
                "sinks": [
                    {
                        "kind": s["kind"],
                        "snippet": s["snippet"],
                        "bundle": s["bundle"],
                        "line": s["line"],
                    }
                    for s in open_listeners
                ],
                "reproduced": False,
            }
        )
    return chains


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
        max_bundles: int = 8,
    ) -> None:
        """`timeout_sec` falls back to GuardrailConfig.deepdiver_timeout_sec
        unless set here (bundle bodies can be megabytes, hence 30s)."""
        self._explicit = timeout_sec is not self._UNSET
        self.timeout_sec = 30 if timeout_sec is self._UNSET else int(timeout_sec)
        self.http: HttpProvider = http if http is not None else RealHttp()
        self.max_bundles = max_bundles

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
            resp = self.http.get(
                url, timeout=float(self.timeout_sec), follow_redirects=True
            )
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

        base = resp.url or url
        collector = _ScriptCollector()
        collector.feed(resp.body or "")
        bundles, bundle_errors = self._collect_bundles(
            ctx, target, base, collector.srcs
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
        for chain in chains:
            findings.append(
                self._record(ctx, target, "info", chain["title"], dict(chain))
            )
        requests = 1 + len(bundles)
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
                bresp = self.http.get(
                    abs_url, timeout=float(self.timeout_sec), follow_redirects=True
                )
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
