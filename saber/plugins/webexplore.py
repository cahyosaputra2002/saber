"""WebExplore plugin — pure-python web crawler/spider.

Maps a web application's attack surface from inside the scope gate: discovers
endpoints, forms and their parameters, sensitive query parameters, leaked HTML
comments, robots.txt / sitemap.xml entries, technology fingerprints and
directory listings.

Every fetch goes through the injectable HttpProvider (tests never touch the
wire) and every target goes through ctx.scope.check() first. HTML is parsed
with the stdlib HTMLParser — never regex — so malformed markup is not silently
missed. `delay_sec` paces the crawl between requests (same compliance contract
as probe): a crawl must never hammer a service it does not own.
"""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.net import NetworkProvider, RealNetwork
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (webexplore_*).
_DEFAULT_DELAY_SEC = 1.0

# Query-parameter names that should never ride along in a URL unnoticed.
SENSITIVE_PARAMS = frozenset(
    {
        "token",
        "key",
        "password",
        "secret",
        "session",
        "api_key",
        "passwd",
        "pwd",
    }
)

# Words that make an HTML comment worth a second look.
SENSITIVE_COMMENT_WORDS = frozenset(
    {
        "password",
        "secret",
        "token",
        "key",
        "todo",
        "fixme",
        "debug",
    }
)

# Response headers that fingerprint the stack.
TECH_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version")
# Recon intel hiding in fetched JavaScript bodies (Google VRP 2025-26 bug
# class: $14,337 realtimesupport via a public API key in a chat widget,
# $100k firefly / $148k StubZero via clients6 hosts and google.internal.*
# RPC names — all read from public JS). Harvested from bodies the crawler
# fetches anyway: zero additional requests.
_JS_INTEL_PATTERNS: dict[str, "re.Pattern[str]"] = {
    "google_api_key": re.compile(r"AIzaSy[0-9A-Za-z_-]{33}"),
    "clients6_host": re.compile(r"https?://[a-z0-9-]+\.clients6\.google\.com\b"),
    "googleapis_host": re.compile(r"https?://[a-z0-9-]+\.googleapis\.com\b"),
    "google_internal_rpc": re.compile(r"google\.internal\.[a-z0-9]+(?:\.[a-z0-9]+)*"),
    # Innertube endpoints are served on the app's own host too: an
    # *.youtube.com engagement covers /youtubei/v1/... paths, while
    # youtubei.googleapis.com is out of scope — the path literal is the
    # in-scope pointer to the backend surface.
    "innertube_endpoint": re.compile(r"/youtubei/v[0-9]+/[a-zA-Z0-9_]+"),
    # DOM sink markers — static recon of message/sink plumbing, never a
    # verdict on their own: a marker only says "this code path exists and
    # is worth a look". eval()/Function() are dynamic-execution sinks;
    # location.hash reads are the classic hash→sink delivery path (the
    # same gsessionid-in-URL class the engagement is mapping).
    "dom_eval_sink": re.compile(r"\beval\s*\("),
    "dom_function_sink": re.compile(r"\bFunction\s*\("),
    "location_hash_read": re.compile(r"\blocation\.hash\b"),
}
_JS_INTEL_MAX_VALUES = 20

# The RECEIVER decides whether a message channel is reachable from another
# origin, not the property name. Only the page's own globals are sinks; a
# `.onmessage=` on a WebSocket, a MessageChannel port, a worker or a private
# field receives from its own peer (deepdiver's field lesson: a generic
# `.onmessage=` counted lottie's worker plumbing and invented a chain).
_PAGE_MESSAGE_RECEIVERS = frozenset(
    {"window", "self", "globalThis", "top", "parent", "frames"}
)
# Bound the scan even when nothing classifies as a page listener: a bundle
# full of socket plumbing must not buy unbounded regex work.
_MESSAGE_MAX_SCAN = 120
_PLUMBING_MAX_RECEIVERS = 20
# A dotted member chain ("n.port1", "this.#M"); captured so the receiver is
# available without a second pass over the body.
_MEMBER_CHAIN = (
    r"[A-Za-z_$][\w$]*(?:\s*\??\.\s*(?:[A-Za-z_$][\w$]*|#[A-Za-z_$][\w$]*))*"
)
# postMessage listener plumbing: a listener whose handler never references
# e.origin is a cross-origin message sink candidate (any origin can reach
# it). A compiled bundle can validate in another chunk, so the absence of a
# LOCAL reference is a triage cue, never a verdict — and a present reference
# is recorded as info so the healthy case is visible too. The receiver is
# optional in both halves: a bare global `addEventListener("message")` is a
# page listener, while `ws.addEventListener(...)` is socket plumbing.
_MESSAGE_LISTENER = re.compile(
    r"(?:(?P<recv1>" + _MEMBER_CHAIN + r")\s*\??\.\s*)?"
    r"addEventListener\s*\(\s*['\"]message['\"]"
    r"|(?:(?P<recv2>" + _MEMBER_CHAIN + r")\s*\??)?\.\s*onmessage\s*="
)
_ORIGIN_CHECK = re.compile(r"\.origin\b|\[['\"]origin['\"]\]")
_MESSAGE_LISTENER_WINDOW_LINES = 12
_MESSAGE_LISTENER_WINDOW_CHARS = 800
_MESSAGE_MAX_LISTENERS = 10


def _header(headers: dict[str, str], name: str) -> str:
    """Case-insensitive header lookup — providers do not normalize case."""
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return ""


def _is_javascript(path: str, headers: dict[str, str]) -> bool:
    """True when the fetched page IS JavaScript. Extension alone is not
    enough: Google's biggest bundles live at extension-less paths like
    /s/_/ytmainappweb/_/js/k=.../m=kevlar_base_module and are only
    recognizable by their served Content-Type (found on the production
    www.youtube.com crawl — kevlar_base was fetched as an endpoint and
    silently skipped by the .js gate). A served text/html overrides a
    .js-looking path: the served type is authoritative."""
    ctype = _header(headers, "Content-Type").lower()
    if "javascript" in ctype:
        return True
    if "html" in ctype:
        return False
    return path.endswith(".js")


ROBOTS_PATH = "/robots.txt"
SITEMAP_PATH = "/sitemap.xml"


@dataclass
class Endpoint:
    """One discovered endpoint (path + HTTP method)."""

    path: str
    method: str = "GET"
    params: list[str] = field(default_factory=list)
    depth: int = 0
    status: int = 0
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "method": self.method,
            "params": self.params,
            "depth": self.depth,
            "status": self.status,
            "url": self.url,
        }


@dataclass
class CrawlState:
    """Mutable bookkeeping for one target's BFS."""

    visited: set[str] = field(default_factory=set)
    endpoints: dict[tuple[str, str], Endpoint] = field(default_factory=dict)
    queue: deque[tuple[str, int]] = field(default_factory=deque)
    sensitive_params: set[str] = field(default_factory=set)
    # Distinct forms by signature: an SPA shell served on every path is ONE
    # login form, and a finding per page buries the signal in its own noise.
    login_forms: dict[tuple[Any, ...], dict[str, Any]] = field(default_factory=dict)
    findings: int = 0
    pages_fetched: int = 0


class _PageParser(HTMLParser):
    """Harvest links, forms, scripts, stylesheets and comments from one page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.iframes: list[str] = []
        self.comments: list[str] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "a":
            if a.get("href"):
                self.links.append(a["href"])
        elif tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "params": [],
                "password": False,
                "username": False,
            }
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea"):
            if self._form is None:
                return  # stray field outside any form
            name = a.get("name")
            if name:
                self._form["params"].append(name)
                low = name.lower()
                if "user" in low or "login" in low or "email" in low:
                    self._form["username"] = True
            if (a.get("type") or "").lower() == "password":
                self._form["password"] = True
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
        elif tag == "link":
            if a.get("href"):
                self.styles.append(a["href"])
        elif tag == "iframe":
            if a.get("src"):
                self.iframes.append(a["src"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)


class _LocParser(HTMLParser):
    """Pull <loc> URLs out of a sitemap."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.locs: list[str] = []
        self._buf: list[str] = []
        self._in_loc = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "loc":
            self._in_loc = True
            self._buf = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "loc" and self._in_loc:
            self.locs.append("".join(self._buf).strip())
            self._in_loc = False

    def handle_data(self, data: str) -> None:
        if self._in_loc:
            self._buf.append(data)


def _strip_fragment(url: str) -> str:
    """Normalize a URL for dedupe: drop the fragment, keep the query."""
    return url.split("#", 1)[0].strip()


def _same_host(url: str, base_url: str) -> bool:
    """Hostname comparison (port-insensitive) — the crawler never leaves home."""
    try:
        return (urlsplit(url).hostname or "").lower() == (
            urlsplit(base_url).hostname or ""
        ).lower()
    except ValueError:
        return False


class WebExplorePlugin(SaberPlugin):
    name = "webexplore"
    risk_level = "active"  # sends HTTP requests at the target

    # Sentinel distinguishes "caller passed the default" from "took the
    # default": config only overrides the latter (exploit.py's _explicit idea).
    _UNSET: Any = object()

    def __init__(
        self,
        max_depth: Any = _UNSET,
        max_pages: Any = _UNSET,
        timeout_sec: Any = _UNSET,
        delay_sec: Any = _UNSET,
        http: HttpProvider | None = None,
        net: NetworkProvider | None = None,
    ) -> None:
        """`http`/`net` are injected so tests run without a network. Depth,
        page budget, timeout and inter-request delay fall back to
        GuardrailConfig unless set here."""
        self._explicit = not (
            max_depth is self._UNSET
            and max_pages is self._UNSET
            and timeout_sec is self._UNSET
            and delay_sec is self._UNSET
        )
        self.max_depth = 2 if max_depth is self._UNSET else int(max_depth)
        self.max_pages = 50 if max_pages is self._UNSET else int(max_pages)
        self.timeout_sec = 15 if timeout_sec is self._UNSET else int(timeout_sec)
        self.delay_sec = (
            _DEFAULT_DELAY_SEC if delay_sec is self._UNSET else float(delay_sec)
        )
        self.http: HttpProvider = http if http is not None else RealHttp()
        self.net: NetworkProvider = net if net is not None else RealNetwork()

    # ---------- helpers ----------

    def _record(
        self,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
        severity: str,
        title: str,
        evidence: dict[str, Any],
    ) -> None:
        ctx.evidence.record_finding(
            Finding(
                module=self.name,
                target=target,
                severity=severity,
                title=title,
                evidence=evidence,
            )
        )
        state.findings += 1

    def _probe_scheme(self, host: str, ips: list[str]) -> str:
        """https when 443 speaks TLS, else http when 80 answers, else https as
        one honest best effort at a dark box."""
        for ip in ips:
            if self.net.tls_handshake(host, ip, 443, timeout=3.0):
                return "https"
        for ip in ips:
            if self.net.tcp_connect(ip, 80, timeout=3.0):
                return "http"
        return "https"

    def _enqueue(
        self,
        state: CrawlState,
        base_url: str,
        url: str,
        depth: int,
        ctx: ModuleContext,
        target: str,
    ) -> None:
        url = _strip_fragment(url)
        if not url:
            return
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        if parts.scheme not in ("http", "https"):
            return
        if not _same_host(url, base_url):
            ctx.evidence.audit(
                actor=self.name,
                action="cross_host.skipped",
                target=target,
                detail={"url": url},
            )
            return
        if depth > self.max_depth or url in state.visited:
            return
        state.queue.append((url, depth))

    def _add_endpoint(
        self,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
        url: str,
        path: str,
        method: str,
        params: list[str],
        depth: int,
        status: int,
    ) -> None:
        key = (method.upper(), path)
        if key in state.endpoints:
            return
        endpoint = Endpoint(
            path=path,
            method=method.upper(),
            params=sorted(set(params)),
            depth=depth,
            status=status,
            url=url,
        )
        state.endpoints[key] = endpoint
        self._record(
            ctx,
            target,
            state,
            "info",
            f"endpoint: {path} ({endpoint.method})",
            {
                "url": url,
                "method": endpoint.method,
                "depth": depth,
                "status": status,
                "params": endpoint.params,
            },
        )

    # ---------- per-page harvesting ----------

    def _harvest_links(
        self,
        url: str,
        depth: int,
        base_url: str,
        parser: _PageParser,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
    ) -> None:
        for href in parser.links + parser.scripts + parser.styles:
            self._enqueue(state, base_url, urljoin(url, href), depth + 1, ctx, target)
        for form in parser.forms:
            action = urljoin(url, form["action"] or url)
            if form["action"] and not _same_host(action, base_url):
                ctx.evidence.audit(
                    actor=self.name,
                    action="cross_host.skipped",
                    target=target,
                    detail={"url": action},
                )
                continue
            self._enqueue(state, base_url, action, depth + 1, ctx, target)
            params = list(form["params"])
            self._add_endpoint(
                ctx,
                target,
                state,
                action,
                urlsplit(action).path or "/",
                form["method"],
                params,
                depth,
                0,
            )
            if form["password"] or form["username"]:
                # Collect, do not record: the emitted finding waits until the
                # crawl ends so identical forms collapse (see _flush_login_forms).
                key = (
                    form["method"],
                    tuple(sorted(set(params))),
                    bool(form["password"]),
                    bool(form["username"]),
                    form["action"],  # declared action only — shells collapse
                )
                entry = state.login_forms.get(key)
                if entry is None:
                    state.login_forms[key] = {
                        "action": action,
                        "method": form["method"],
                        "params": sorted(set(params)),
                        "password": form["password"],
                        "pages": [url],
                    }
                elif url not in entry["pages"]:
                    entry["pages"].append(url)

    def _flush_login_forms(
        self, ctx: ModuleContext, target: str, state: CrawlState
    ) -> None:
        """One LOW per distinct form, listing where it was seen. A shell that
        serves the same login markup on every path is one surface, not N —
        minting a row per page turned 1 real form into 21 rows on the Meta
        engagement (16 Nov 2026), most on paths that are not login pages."""
        for entry in state.login_forms.values():
            pages = entry["pages"]
            self._record(
                ctx,
                target,
                state,
                "low",
                f"login form at {entry['action']}",
                {
                    "url": entry["action"],
                    "method": entry["method"],
                    "params": entry["params"],
                    "password_field": entry["password"],
                    "occurrences": len(pages),
                    "pages": pages[:20],
                    "truncated": len(pages) > 20,
                },
            )

    def _harvest_iframes(
        self,
        url: str,
        parser: _PageParser,
        ctx: ModuleContext,
        target: str,
        base_url: str,
    ) -> None:
        """Iframes embed whole applications: never crawl into them, but their
        src is recon intel — Google's support chat widget, for instance, is an
        iframe on clients6.google.com, the surface of a real $14,337 VRP bug.
        Record the resolved src (http/https only) with a cross-host flag."""
        for src in parser.iframes:
            absolute = urljoin(url, src)
            try:
                parts = urlsplit(absolute)
            except ValueError:
                continue
            if parts.scheme not in ("http", "https") or not parts.hostname:
                continue
            ctx.evidence.audit(
                actor=self.name,
                action="webexplore.iframe",
                target=target,
                detail={
                    "url": absolute,
                    "cross_host": not _same_host(absolute, base_url),
                },
            )

    def _harvest_js_intel(
        self,
        url: str,
        body: str,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
    ) -> None:
        """Read a fetched JavaScript body for recon intel: Google API keys,
        clients6 google.com hosts (Google's internal-API alias that accepts
        google.com login cookies), googleapis endpoints,
        google.internal.* RPC names, and DOM sink markers (eval/Function,
        location.hash, postMessage listeners). Zero extra requests — the
        crawler already fetched this body."""
        for kind, pattern in _JS_INTEL_PATTERNS.items():
            values = sorted({m.group(0) for m in pattern.finditer(body)})
            if not values:
                continue
            self._record(
                ctx,
                target,
                state,
                "info",
                f"js intel: {kind}",
                {
                    "url": url,
                    "values": values[:_JS_INTEL_MAX_VALUES],
                    "truncated": len(values) > _JS_INTEL_MAX_VALUES,
                },
            )
        self._harvest_message_listeners(url, body, ctx, target, state)

    def _harvest_message_listeners(
        self,
        url: str,
        body: str,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
    ) -> None:
        """Locate window message listeners and whether the handler window
        references `.origin` at all (minified or not, every form of origin
        validation reads the property). Static analysis of a compiled bundle
        cannot prove validation across chunks, so a missing LOCAL reference
        is a LOW sink candidate and a present one an info note — never a
        verdict on its own.

        Only page-level receivers qualify (see `_PAGE_MESSAGE_RECEIVERS`):
        a listener hanging off a socket, a MessageChannel port, a worker or
        a private field is plumbing that receives from its own peer. It is
        summarised as one info row per body so the intel is not lost."""
        found = 0
        truncated = False
        scanned = 0
        plumbing: set[str] = set()
        for match in _MESSAGE_LISTENER.finditer(body):
            scanned += 1
            if scanned > _MESSAGE_MAX_SCAN:
                break
            receiver = re.sub(
                r"\s+", "", match.group("recv1") or match.group("recv2") or ""
            )
            if receiver and receiver in _PAGE_MESSAGE_RECEIVERS:
                pass  # the page's own message channel — a real sink class
            elif not receiver and "addEventListener" in match.group(0):
                pass  # bare global addEventListener("message") is the page too
            else:
                # Either a known non-page receiver (socket/port/worker/field)
                # or a `.onmessage=` whose receiver cannot be identified
                # (`(ch = new BroadcastChannel(x)).onmessage=`). Neither is
                # evidence of a page sink: positive evidence only, never a
                # silent upgrade of "unknown" into "page".
                plumbing.add(receiver or "(unattributable)")
                continue
            if found >= _MESSAGE_MAX_LISTENERS:
                truncated = True
                break
            found += 1
            line_no = body.count("\n", 0, match.start()) + 1
            tail = body[match.end() :]
            end = len(tail)
            nl = 0
            for i, ch in enumerate(tail):
                if ch == "\n":
                    nl += 1
                    if nl >= _MESSAGE_LISTENER_WINDOW_LINES:
                        end = i
                        break
            window = tail[: min(end, _MESSAGE_LISTENER_WINDOW_CHARS)]
            snippet = (match.group(0) + window).strip().splitlines()[0][:200]
            checked = bool(_ORIGIN_CHECK.search(window))
            self._record(
                ctx,
                target,
                state,
                "info" if checked else "low",
                (
                    "postMessage listener with local .origin reference"
                    if checked
                    else "postMessage listener without local origin"
                    " validation (sink candidate)"
                ),
                {
                    "url": url,
                    "line": line_no,
                    "snippet": snippet,
                    "origin_checked_locally": checked,
                    "receiver": receiver or "(global)",
                    "note": (
                        "static marker: bundle chunks may validate elsewhere;"
                        " the handler needs a manual check before any report"
                    ),
                },
            )
        if plumbing:
            self._record(
                ctx,
                target,
                state,
                "info",
                "message plumbing: listeners not on a page global"
                " (not cross-origin sinks)",
                {
                    "url": url,
                    "receivers": sorted(plumbing)[:_PLUMBING_MAX_RECEIVERS],
                    "truncated": len(plumbing) > _PLUMBING_MAX_RECEIVERS,
                    "note": (
                        "socket/port/broadcast/worker channels receive from"
                        " their own peer, and a receiver that cannot be"
                        " identified is not evidence of a page sink — only"
                        " window/self/globalThis listeners are reachable"
                        " from a foreign origin"
                    ),
                },
            )
        if truncated:
            self._record(
                ctx,
                target,
                state,
                "info",
                "postMessage listeners: more than the recorded cap on this url",
                {"url": url, "cap": _MESSAGE_MAX_LISTENERS},
            )

    def _harvest_comments(
        self,
        url: str,
        parser: _PageParser,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
    ) -> None:
        seen: set[str] = set()
        for comment in parser.comments:
            low = comment.lower()
            if not any(word in low for word in SENSITIVE_COMMENT_WORDS):
                continue
            snippet = comment.strip()[:200]
            if snippet in seen:
                continue
            seen.add(snippet)
            # Only the snippet — a comment can carry live credentials.
            self._record(
                ctx,
                target,
                state,
                "low",
                f"html comment may leak info at {url}",
                {"url": url, "snippet": snippet},
            )

    def _harvest_robots(
        self,
        url: str,
        root: str,
        body: str,
        status: int,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
    ) -> None:
        disallow: list[str] = []
        sitemaps: list[str] = []
        for raw in body.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, _, val = line.partition(":")
            key, val = key.strip().lower(), val.strip()
            if key == "disallow" and val:
                disallow.append(val)
            elif key == "sitemap" and val:
                sitemaps.append(val)
        self._record(
            ctx,
            target,
            state,
            "info",
            "robots.txt present",
            {
                "url": url,
                "status": status,
                "disallow_entries": len(disallow),
                # Paths, not just a count: "do not crawl" marks interesting
                # surface, and the paths seed further recon.
                "disallow_paths": disallow,
                "sitemap_present": bool(sitemaps),
            },
        )
        for path in disallow:
            self._enqueue(state, f"{root}/", urljoin(root, path), 0, ctx, target)
        for sitemap in sitemaps:
            self._enqueue(state, f"{root}/", sitemap, 0, ctx, target)

    def _harvest_sitemap(
        self,
        url: str,
        body: str,
        status: int,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
    ) -> None:
        parser = _LocParser()
        parser.feed(body)
        parser.close()
        self._record(
            ctx,
            target,
            state,
            "info",
            "sitemap.xml present",
            {"url": url, "status": status, "urls": len(parser.locs)},
        )
        for loc in parser.locs:
            self._enqueue(state, url, loc, 0, ctx, target)

    def _process_page(
        self,
        url: str,
        depth: int,
        status: int,
        body: str,
        headers: dict[str, str],
        base_url: str,
        root: str,
        ctx: ModuleContext,
        target: str,
        state: CrawlState,
    ) -> None:
        parts = urlsplit(url)
        path = parts.path or "/"
        params = sorted(parse_qs(parts.query))

        self._add_endpoint(ctx, target, state, url, path, "GET", params, depth, status)

        # A fetched JavaScript file is recon material in itself — public API
        # keys and internal-API hosts live in it (the $14k-$148k clients6
        # bug class was found exactly this way). The body is already in
        # hand: harvest the intel, no extra request.
        if _is_javascript(path, headers):
            self._harvest_js_intel(url, body, ctx, target, state)

        # Sensitive query parameter: record the NAME only — never the value,
        # not even inside the recorded URL — and once per parameter name.
        for name in params:
            if name.lower() not in SENSITIVE_PARAMS or name in state.sensitive_params:
                continue
            state.sensitive_params.add(name)
            self._record(
                ctx,
                target,
                state,
                "medium",
                f"sensitive parameter in URL: {name}",
                {
                    "param": name,
                    "url": f"{parts.scheme}://{parts.netloc}{path}",
                    "depth": depth,
                    "status": status,
                },
            )

        # Technology fingerprint.
        lower = {k.lower(): v for k, v in headers.items()}
        for header in TECH_HEADERS:
            value = lower.get(header.lower())
            if value:
                self._record(
                    ctx,
                    target,
                    state,
                    "info",
                    f"technology fingerprint: {header}: {value}",
                    {"url": url, "header": header, "value": value},
                )

        # Directory listing is a live attack surface, not a curiosity.
        if "Index of /" in body:
            self._record(
                ctx,
                target,
                state,
                "medium",
                f"directory listing at {url}",
                {"url": url, "depth": depth, "status": status},
            )

        if parts.path == ROBOTS_PATH and 200 <= status < 300:
            self._harvest_robots(url, root, body, status, ctx, target, state)
            return
        if parts.path == SITEMAP_PATH and 200 <= status < 300:
            self._harvest_sitemap(url, body, status, ctx, target, state)

        if "<" not in body:
            return  # not markup — nothing structural to extract

        try:
            parser = _PageParser()
            parser.feed(body)
            parser.close()
        except Exception as exc:  # a broken page must not kill the crawl
            ctx.evidence.audit(
                actor=self.name,
                action="parse.error",
                target=target,
                detail={"url": url, "error": str(exc)},
            )
            return

        self._harvest_links(url, depth, base_url, parser, ctx, target, state)
        self._harvest_iframes(url, parser, ctx, target, base_url)
        self._harvest_comments(url, parser, ctx, target, state)

    # ---------- crawl ----------

    def _crawl(self, base_url: str, target: str, ctx: ModuleContext) -> dict[str, Any]:
        state = CrawlState()
        base_parts = urlsplit(base_url)
        root = f"{base_parts.scheme}://{base_parts.netloc}"

        self._enqueue(state, base_url, base_url, 0, ctx, target)
        self._enqueue(state, base_url, f"{root}{ROBOTS_PATH}", 0, ctx, target)
        self._enqueue(state, base_url, f"{root}{SITEMAP_PATH}", 0, ctx, target)

        while state.queue and state.pages_fetched < self.max_pages:
            url, depth = state.queue.popleft()
            if url in state.visited:
                continue
            state.visited.add(url)

            # Rate limit between requests: nothing to be gentle about on the
            # first fetch, every later fetch keeps the delay (probe's contract).
            if self.delay_sec > 0 and state.pages_fetched > 0:
                time.sleep(self.delay_sec)

            try:
                resp = self.http.get(url, timeout=float(self.timeout_sec))
            except Exception as exc:  # a flaky provider must not kill the crawl
                ctx.evidence.audit(
                    actor=self.name,
                    action="webexplore.fetch",
                    target=target,
                    detail={"url": url, "depth": depth, "error": str(exc)},
                )
                state.pages_fetched += 1
                continue

            state.pages_fetched += 1
            ctx.evidence.audit(
                actor=self.name,
                action="webexplore.fetch",
                target=target,
                detail={
                    "url": url,
                    "status": resp.status,
                    "depth": depth,
                    "content_type": _header(resp.headers, "Content-Type"),
                },
            )
            if resp.error:
                continue  # 4xx/5xx/connection failure: skip the page, move on

            self._process_page(
                url,
                depth,
                resp.status,
                resp.body,
                resp.headers,
                base_url,
                root,
                ctx,
                target,
                state,
            )

        self._flush_login_forms(ctx, target, state)

        return {
            "target": target,
            "base_url": base_url,
            "pages_fetched": state.pages_fetched,
            "endpoints": [
                e.to_dict()
                for e in sorted(
                    state.endpoints.values(), key=lambda e: (e.path, e.method)
                )
            ],
            "findings_count": state.findings,
        }

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        # Constructor args win; otherwise saber.yaml does.
        if not self._explicit:
            self.max_depth = ctx.config.webexplore_max_depth
            self.max_pages = ctx.config.webexplore_max_pages
            self.timeout_sec = ctx.config.webexplore_timeout_sec
            self.delay_sec = ctx.config.webexplore_delay_sec

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(
                    actor=self.name,
                    action="target.skipped",
                    target=target,
                    detail={"reason": decision.reason},
                )
                continue

            if "://" in target:
                base_url = _strip_fragment(target)
            else:
                scheme = self._probe_scheme(decision.target, decision.resolved)
                ctx.evidence.audit(
                    actor=self.name,
                    action="scheme.probe",
                    target=target,
                    detail={"scheme": scheme, "resolved": decision.resolved},
                )
                base_url = f"{scheme}://{target.rstrip('/')}"

            if ctx.dry_run:
                ctx.evidence.audit(
                    actor=self.name,
                    action="webexplore.dry_run",
                    target=target,
                    detail={
                        "would_fetch": base_url,
                        "max_depth": self.max_depth,
                        "max_pages": self.max_pages,
                        "delay_sec": self.delay_sec,
                    },
                )
                results.append(
                    {
                        "target": target,
                        "base_url": base_url,
                        "pages_fetched": 0,
                        "endpoints": [],
                        "findings_count": 0,
                        "dry_run": True,
                    }
                )
                continue

            try:
                results.append(self._crawl(base_url, target, ctx))
            except Exception as exc:  # no target error escapes to the caller
                ctx.evidence.audit(
                    actor=self.name,
                    action="webexplore.error",
                    target=target,
                    detail={"error": str(exc)},
                )
                results.append(
                    {
                        "target": target,
                        "base_url": base_url,
                        "pages_fetched": 0,
                        "endpoints": [],
                        "findings_count": 0,
                        "error": str(exc),
                    }
                )

        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(WebExplorePlugin())
