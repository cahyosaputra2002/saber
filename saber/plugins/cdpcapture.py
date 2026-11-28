"""CDP browser capture — authenticated request harvesting from a live
operator session (born from the Google VRP engagement, Fase 7, Tahap 1).

The workflow that produced the engagement's first reportable finding:

  1. the operator browses normally in a dedicated test Chrome (driven by
     this module); ZERO crafted requests are sent — capture is observation
     of traffic the operator's own browsing generates
  2. requests matching the configured host patterns that carry an
     Authorization header on a verb in the configured capture set
     (mutating by default; GET is opt-in for authorization/IDOR hunting)
     over https are REPLAYABLE AUTHENTICATED requests; each becomes one
     cURL capture file
  3. when Network.requestWillBeSentExtraInfo fails to merge (a known CDP
     race that silently dropped the Cookie header from ogads-pa on the
     engagement's first capture run), the Cookie header is SYNTHESIZED
     from Network.getAllCookies with browser cookie-domain matching
  4. the extraInfo cookie always wins over synthesis (no silent overwrite)

Saber contract honored: risk_level active (the browser does send page
requests — exactly like the operator browsing manually), dry_run plans
without connecting, captures are written ONLY to an explicitly configured
outdir (capture files contain live session cookies — never into a
repo/CWD default), every captured URL is scope-gated before it is
written, and a max-captures budget stops collection.

Capture files are consumed by the `sessionrpc` module (single-delta
replay + CORS classification) — see test_cdpcapture for the format
round-trip.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol
from urllib.parse import urlsplit

from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin
from ..core.registry import registry
from ..core.securefile import harden_dir, write_secret_text

DEFAULT_PORT = 9223
DEFAULT_PAGES: list[str] = []
DEFAULT_HOST_PATTERNS: list[str] = ["*.clients6.google.com"]
DEFAULT_LOGIN_COOKIE = "SAPISID"
DEFAULT_LOGIN_DOMAIN = "google.com"
DEFAULT_LOGIN_TIMEOUT = 600  # seconds to wait for the operator to log in
DEFAULT_CAPTURE_TIMEOUT = 40  # drain window per page
DEFAULT_MAX_CAPTURES = 12
DEFAULT_OUTDIR = ""  # fail-closed: captures contain session cookies
# The header(s) that mark a request as authenticated and therefore worth
# replaying. Google RPC carries `Authorization: SAPISIDHASH ...`; Meta web RPC
# (www.facebook.com/api/graphql) carries cookies + fb_dtsg/x-fb-friendly-name
# and NO Authorization header, so the signal is configurable. Multiple names
# are OR-ed; matching is case-insensitive.
DEFAULT_AUTH_HEADERS: tuple[str, ...] = ("authorization",)
# Origin state cleared per page by refresh_storage: service workers and
# cache (cache-first revisits swallow network events), plus page storage
# that can hold one-shot RPC flags. COOKIES ARE NEVER CLEARED — the
# operator must never be silently logged out by a refresh.
REFRESH_STORAGE_TYPES = (
    "service_workers,cache_storage,local_storage,session_storage,indexeddb"
)
REPLAYABLE_VERBS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_UNSAFE_FILENAME_CHARS = __import__("re").compile(r"[^A-Za-z0-9._-]+")


# ---------- pure helpers ----------


def host_matches(host: str, pattern: str) -> bool:
    """Wildcard host matching: `*.wing.com` matches any SUBDOMAIN of
    wing.com (not wing.com itself — wildcard = subdomains only, matching
    certificate-transparency suffix semantics); a bare pattern is exact."""
    h = (host or "").lower().strip(".")
    p = (pattern or "").lower().strip(".")
    if not h or not p:
        return False
    if p.startswith("*."):
        return h.endswith("." + p[2:])
    return h == p


def host_of(url: str) -> str:
    s = (url or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[-1]
    return s.split(":", 1)[0].strip(".")


def is_replayable_auth_request(
    method: str,
    url: str,
    headers: Mapping[str, str],
    auth_headers: Iterable[str] = DEFAULT_AUTH_HEADERS,
    verbs: Iterable[str] = REPLAYABLE_VERBS,
) -> bool:
    """The replayability classifier: an authenticated request is worth a
    capture file only when (a) https — replay of session cookies over http
    is never the browser path, (b) a verb in `verbs` — a GET answer cannot
    be turned into a write, so mutating-only is the default; an engagement
    hunting authorization/IDOR opts GET in (an authenticated GET carrying a
    resource id is exactly what gets replayed to test access control),
    (c) one of `auth_headers` is present — the signal that this endpoint
    speaks authenticated RPC, not public API. Preflight OPTIONS never
    carries credentials and is never captured.

    `auth_headers` defaults to the Google Authorization header; a site whose
    session rides in cookies + a CSRF/anti-forgery header (Meta web RPC)
    passes its own signal (e.g. ["x-fb-friendly-name"]). `verbs` defaults to
    the mutating set; widening it never relaxes the https/auth-header gates."""
    if not (url or "").lower().startswith("https://"):
        return False
    if (method or "").upper() not in {v.upper() for v in verbs}:
        return False
    wanted = {h.lower() for h in auth_headers}
    return any((k or "").lower() in wanted for k in (headers or {}))


def cookie_matches(host: str, cookie: Mapping[str, Any]) -> bool:
    """Browser cookie-domain matching: a dot-prefixed domain (`.wing.com`)
    matches the tree (wing.com and every subdomain); a bare domain is a
    host-only cookie (exact host only)."""
    domain = (cookie.get("domain") or "").lower()
    if not domain:
        return False
    if domain.startswith("."):
        tree = domain[1:]
        return host == tree or host.endswith("." + tree)
    return host == domain


def synthesize_cookie(cookies: list[dict], url: str) -> str:
    """Build the Cookie header the browser would attach to this url, from
    a Network.getAllCookies snapshot. Used when requestWillBeSentExtraInfo
    lost the race (known CDP gap — the engagement's ogads-pa capture was
    silently cookie-less until this synthesis)."""
    host = host_of(url)
    parts = []
    for c in cookies or []:
        if not cookie_matches(host, c) or not c.get("name"):
            continue
        parts.append(f"{c['name']}={c.get('value', '')}")
    return "; ".join(parts)


def capture_key(url: str, method: str = "") -> str:
    """File-stable name for a capture: `<host-label>-<leaf>-<digest6>`.

    The digest covers method + the FULL url (query included). Without it two
    distinct requests to the same path collapsed onto one file name and the
    second silently overwrote the first — the replay library lost a capture
    (field lesson, Ping AIC, 19 Nov 2026: `.../tasks?type=request` was
    overwritten by `...?type=fulfillment`). The digest is DERIVED, never
    random or counter-based, so one request always maps to one file across
    runs and a re-run is comparable to the previous one.
    """
    host = host_of(url)
    label = host.split(".")[0] or "host"
    parts = urlsplit(url)
    segs = [s for s in (parts.path or "").split("/") if s]
    leaf = segs[-1] if segs else "root"
    leaf = leaf.split("?")[0]
    digest = hashlib.sha256(
        f"{(method or '').upper()} {url}".encode("utf-8", "ignore")
    ).hexdigest()[:6]
    name = f"{label}-{leaf}-{digest}"
    return _UNSAFE_FILENAME_CHARS.sub("-", name) or "capture"


def build_curl(rec: dict) -> str:
    """Serialize one captured request as a cURL command (the format
    `sessionrpc.parse_curl` consumes)."""
    parts = [f"curl '{rec['url']}'"]
    method = rec.get("method", "GET")
    if method != "GET":
        parts.append(f"-X {method}")
    for name, value in (rec.get("headers") or {}).items():
        parts.append("-H '{0}: {1}'".format(name, str(value).replace("'", "'\"'\"'")))
    body = rec.get("postData")
    if body:
        parts.append("--data-raw '{0}'".format(str(body).replace("'", "'\"'\"'")))
    parts.append("--compressed")
    return " ".join(parts)


# ---------- CDP transport ----------


class CdpWire(Protocol):
    """The CDP session surface this module needs. `RealCdpWire` drives a
    live Chrome websocket; tests inject FakeWire with canned events."""

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict: ...

    def drain(self, seconds: float) -> list[dict]:
        """CDP events observed during the next `seconds` window."""
        ...


class RealCdpWire:
    """Live Chrome DevTools Protocol session (websocket-client, imported
    lazily so saber's core stays importable without it)."""

    def __init__(self, port: int = DEFAULT_PORT, timeout: float = 5.0) -> None:
        self.port = port
        self.timeout = timeout
        self._ws: Any = None
        self._next_id = 1
        self._buffered: list[dict] = []

    # -- connection ----------------------------------------------------

    def _page_ws_url(self) -> str:
        targets = json.load(
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json", timeout=2)
        )
        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            raise RuntimeError(f"no page target on CDP port {self.port}")
        return pages[0]["webSocketDebuggerUrl"]

    def _connect(self) -> None:
        if self._ws is not None:
            return
        try:
            import websocket  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - depends on env
            raise RuntimeError(
                "websocket-client is required for the cdpcapture module: "
                "pip install websocket-client"
            ) from exc
        self._ws = websocket.create_connection(
            self._page_ws_url(), timeout=self.timeout, suppress_origin=True
        )

    # -- protocol ------------------------------------------------------

    def command(
        self, method: str, params: dict | None = None, timeout: float = 10.0
    ) -> dict:
        self._connect()
        mid = self._next_id
        self._next_id += 1
        self._ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._ws.settimeout(max(0.1, deadline - time.time()))
            try:
                msg = json.loads(self._ws.recv())
            except Exception:
                continue
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            self._buffered.append(msg)  # stray event while waiting
        raise TimeoutError(f"CDP command timeout: {method}")

    def drain(self, seconds: float) -> list[dict]:
        self._connect()
        out, self._buffered = self._buffered, []
        deadline = time.time() + seconds
        while time.time() < deadline:
            self._ws.settimeout(max(0.05, deadline - time.time()))
            try:
                out.append(json.loads(self._ws.recv()))
            except Exception:
                break
        return out


# ---------- capture state machine ----------


@dataclass
class _Rec:
    url: str
    method: str
    headers: dict[str, str] = field(default_factory=dict)
    postData: str | None = None
    status: int | None = None
    extra_cookie: bool = False


class CdpCaptureCore:
    """Event-driven recorder shared by the plugin; separated so the
    collection logic is testable without a plugin context."""

    def __init__(self) -> None:
        self.records: dict[str, _Rec] = {}
        # CDP gives NO ordering guarantee between requestWillBeSent and its
        # requestWillBeSentExtraInfo / responseReceived siblings — measured on
        # the Meta engagement: 14 of 67 extraInfo events arrived FIRST. Dropping
        # those lost the network-stack headers (Cookie, Origin, Sec-Fetch-*,
        # Accept), so every capture replayed as a foreign request (the verbatim
        # replay failed live until the headers were restored by hand). Buffer
        # the early ones and apply them when the request record is created.
        self._pending_extra: dict[str, dict] = {}
        self._pending_status: dict[str, Any] = {}

    def _merge_extra(self, rec: _Rec, headers: Mapping[str, Any]) -> None:
        # extraInfo carries the FINAL headers the network stack sent, and it
        # spells them lower-case while requestWillBeSent uses the renderer's
        # casing. Merge case-insensitively so the extraInfo value wins and the
        # two casings do not both survive into the capture.
        for name, value in headers.items():
            for existing in [
                k for k in rec.headers if k.lower() == (name or "").lower()
            ]:
                del rec.headers[existing]
            rec.headers[name] = value
        if any((k or "").lower() == "cookie" for k in headers):
            rec.extra_cookie = True

    def on_event(self, msg: dict) -> None:
        method = msg.get("method", "")
        params = msg.get("params", {})
        rid = params.get("requestId", "")
        if method == "Network.requestWillBeSent":
            req = params.get("request", {})
            rec = _Rec(
                url=req.get("url", ""),
                method=req.get("method", "GET"),
                headers=dict(req.get("headers", {})),
                postData=req.get("postData"),
            )
            early = self._pending_extra.pop(rid, None)
            if early is not None:
                self._merge_extra(rec, early)
            if rid in self._pending_status:
                rec.status = self._pending_status.pop(rid)
            self.records[rid] = rec
        elif method == "Network.requestWillBeSentExtraInfo":
            headers = params.get("headers", {})
            rec = self.records.get(rid)
            if rec is None:
                self._pending_extra[rid] = headers  # order not guaranteed
                return
            self._merge_extra(rec, headers)
        elif method == "Network.responseReceived":
            status = (params.get("response") or {}).get("status")
            rec = self.records.get(rid)
            if rec is None:
                self._pending_status[rid] = status
                return
            rec.status = status

    def collect(
        self,
        host_patterns: list[str],
        max_captures: int,
        cookies: list[dict],
        auth_headers: Iterable[str] = DEFAULT_AUTH_HEADERS,
        verbs: Iterable[str] = REPLAYABLE_VERBS,
    ) -> list[_Rec]:
        """Apply the replayability classifier, cookie synthesis, and the
        capture budget. Returns records in deterministic order.

        `verbs` is the set of HTTP methods worth capturing; the default is
        the mutating set (write-impact hunting). An engagement testing
        authorization opts GET in — the request is still gated on https +
        an auth header."""
        out: list[_Rec] = []
        wanted_verbs = {v.upper() for v in verbs}
        for rid, rec in sorted(self.records.items()):
            if len(out) >= max_captures:
                break
            if not rec.url:
                continue
            if not any(host_matches(host_of(rec.url), p) for p in host_patterns):
                continue
            if not is_replayable_auth_request(
                rec.method, rec.url, rec.headers, auth_headers, wanted_verbs
            ):
                continue
            if not any((k or "").lower() == "cookie" for k in rec.headers):
                synth = synthesize_cookie(cookies, rec.url)
                if synth:
                    rec.headers["Cookie"] = synth
            out.append(rec)
        return out


# ---------- plugin ----------


class CdpCapturePlugin(SaberPlugin):
    name = "cdpcapture"
    risk_level = "active"  # the browser sends page requests (like manual browsing)

    def __init__(
        self,
        wire: CdpWire | None = None,
        pages: list[str] | None = None,
        host_patterns: list[str] | None = None,
        port: int = DEFAULT_PORT,
        login_cookie: str = DEFAULT_LOGIN_COOKIE,
        login_domain: str = DEFAULT_LOGIN_DOMAIN,
        login_timeout: int = DEFAULT_LOGIN_TIMEOUT,
        capture_timeout: int = DEFAULT_CAPTURE_TIMEOUT,
        max_captures: int = DEFAULT_MAX_CAPTURES,
        outdir: str = DEFAULT_OUTDIR,
        encrypt_captures: bool = False,
        refresh_storage: bool | None = None,
        auth_headers: list[str] | None = None,
        capture_verbs: list[str] | None = None,
    ) -> None:
        """`wire` injects the CDP session so tests never touch a browser.

        Targets are PAGE URLs (bare hosts become https://); when no
        targets are passed, `pages` from config is used.

        `refresh_storage` clears per-page origin state (service workers,
        cache, page storage — never cookies) before navigation, to
        re-trigger first-visit RPCs the one-shot flags of which would
        otherwise swallow on revisits.

        `capture_verbs` decides which HTTP methods are harvested. Default
        is the mutating set (write-impact hunting); an engagement testing
        authorization/IDOR passes ["POST", "PUT", "PATCH", "DELETE", "GET"]
        so an authenticated GET carrying a resource id becomes replayable.
        """
        self._wire = wire
        self.pages = list(pages) if pages is not None else list(DEFAULT_PAGES)
        self._explicit_pages = pages is not None
        self.host_patterns = (
            list(host_patterns)
            if host_patterns is not None
            else list(DEFAULT_HOST_PATTERNS)
        )
        self._explicit_patterns = host_patterns is not None
        self.port = port
        self._explicit_port = port != DEFAULT_PORT
        self.login_cookie = login_cookie
        self._explicit_login_cookie = login_cookie != DEFAULT_LOGIN_COOKIE
        self.login_domain = login_domain
        self._explicit_login_domain = login_domain != DEFAULT_LOGIN_DOMAIN
        self.login_timeout = login_timeout
        self._explicit_login_timeout = login_timeout != DEFAULT_LOGIN_TIMEOUT
        self.capture_timeout = capture_timeout
        self._explicit_capture_timeout = capture_timeout != DEFAULT_CAPTURE_TIMEOUT
        self.max_captures = max_captures
        self._explicit_max = max_captures != DEFAULT_MAX_CAPTURES
        self.outdir = outdir
        self._explicit_outdir = outdir != DEFAULT_OUTDIR
        self.encrypt_captures = encrypt_captures
        self.auth_headers = (
            list(auth_headers)
            if auth_headers is not None
            else list(DEFAULT_AUTH_HEADERS)
        )
        self._explicit_auth_headers = auth_headers is not None
        self.capture_verbs = list(capture_verbs) if capture_verbs is not None else None
        self._explicit_verbs = capture_verbs is not None
        self.refresh_storage = bool(refresh_storage)
        # None-sentinel: explicit False must beat config (bool defaults
        # otherwise make "off" indistinguishable from "unset").
        self._explicit_refresh = refresh_storage is not None

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        cfg = ctx.config
        if not self._explicit_pages and cfg.cdpcapture_pages:
            self.pages = list(cfg.cdpcapture_pages)
        if not self._explicit_patterns and cfg.cdpcapture_host_patterns:
            self.host_patterns = list(cfg.cdpcapture_host_patterns)
        if not self._explicit_port:
            self.port = cfg.cdpcapture_cdp_port
        if not self._explicit_login_cookie:
            self.login_cookie = cfg.cdpcapture_login_cookie
        if not self._explicit_login_domain:
            self.login_domain = cfg.cdpcapture_login_domain
        if not self._explicit_login_timeout:
            self.login_timeout = cfg.cdpcapture_login_timeout
        if not self._explicit_capture_timeout:
            self.capture_timeout = cfg.cdpcapture_capture_timeout
        if not self._explicit_max:
            self.max_captures = cfg.cdpcapture_max_captures
        if not self._explicit_outdir and cfg.cdpcapture_outdir:
            self.outdir = cfg.cdpcapture_outdir
        if not getattr(self, "encrypt_captures", False):  # explicit arg wins
            self.encrypt_captures = bool(
                getattr(cfg, "cdpcapture_encrypt", False))
        if not self._explicit_refresh:
            self.refresh_storage = cfg.cdpcapture_refresh_storage
        if not self._explicit_auth_headers:
            self.auth_headers = list(cfg.cdpcapture_auth_headers)
        if not self._explicit_verbs and cfg.cdpcapture_capture_verbs:
            self.capture_verbs = list(cfg.cdpcapture_capture_verbs)

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        results: list[dict[str, Any]] = []

        pages = [str(t).strip() for t in (targets or []) if str(t).strip()]
        pages = [p if "://" in p else "https://" + p for p in pages]
        if not pages:
            pages = list(self.pages)
        if not pages:
            ctx.evidence.audit(
                actor=self.name,
                action="cdpcapture.no_pages",
                target="<config>",
                detail={
                    "reason": "no page URLs to browse (pass targets or set "
                    "modules.cdpcapture.cdpcapture_pages)"
                },
            )
            return {
                "module": self.name,
                "results": [],
                "error": "no page URLs to browse — pass page targets or configure "
                "modules.cdpcapture.cdpcapture_pages",
            }

        # fail-closed on outdir BEFORE any browsing: capture files contain
        # live session cookies and must never default into a repo/CWD.
        if not self.outdir:
            ctx.evidence.audit(
                actor=self.name,
                action="cdpcapture.outdir_missing",
                target="<config>",
                detail={
                    "reason": "cdpcapture_outdir is not set; refusing to write "
                    "captures with live session cookies to CWD"
                },
            )
            return {
                "module": self.name,
                "results": [],
                "error": "modules.cdpcapture.cdpcapture_outdir is not configured — "
                "captures contain live session cookies and are never "
                "written to a default location",
            }

        if ctx.dry_run:
            for page in pages:
                ctx.evidence.audit(
                    actor=self.name,
                    action="cdpcapture.dry_run",
                    target=page,
                    detail={
                        "host_patterns": list(self.host_patterns),
                        "max_captures": self.max_captures,
                        "would": "navigate + harvest",
                    },
                )
                results.append({"page": page, "dry_run": True})
            return {"module": self.name, "results": results, "error": "", "captures": 0}

        wire = self._wire if self._wire is not None else RealCdpWire(self.port)

        # 1. wait for the operator's login (own dedicated test account)
        if not self._wait_login(wire):
            ctx.evidence.audit(
                actor=self.name,
                action="cdpcapture.login_timeout",
                target="<browser>",
                detail={
                    "login_cookie": self.login_cookie,
                    "login_domain": self.login_domain,
                    "timeout_sec": self.login_timeout,
                },
            )
            return {
                "module": self.name,
                "results": [],
                "error": f"login not detected within {self.login_timeout}s "
                f"(cookie {self.login_cookie} on domain "
                f"{self.login_domain}) — log into the dedicated test "
                "account in the browser, then re-run",
            }

        # 2. browse each page; record what the browser sends
        wire.command("Page.enable")
        wire.command("Network.enable", {"maxPostDataSize": 65536})
        core = CdpCaptureCore()
        for page in pages:
            if self.refresh_storage:
                # Re-trigger first-visit RPCs: one-shot flags live in SW /
                # cache / page storage, and a plain re-navigation swallows
                # the network events (field lesson, VRP widening 13 Nov).
                # COOKIES ARE NEVER CLEARED (no silent re-login loss).
                wire.command(
                    "Storage.clearDataForOrigin",
                    {
                        "origin": _origin_of(page),
                        "storageTypes": REFRESH_STORAGE_TYPES,
                    },
                    timeout=10,
                )
            ctx.evidence.audit(
                actor=self.name,
                action="cdpcapture.navigate",
                target=page,
                detail={
                    "capture_timeout": self.capture_timeout,
                    "refresh_storage": self.refresh_storage,
                },
            )
            self._load_page(wire, page, ctx)
            for ev in wire.drain(float(self.capture_timeout)):
                core.on_event(ev)

        # 3. classify + budget
        cookies = wire.command("Network.getAllCookies", timeout=5).get("cookies", [])
        records = core.collect(
            self.host_patterns,
            self.max_captures,
            cookies,
            auth_headers=self.auth_headers,
            verbs=self.capture_verbs or list(REPLAYABLE_VERBS),
        )
        budget_reached = len(core.records) > 0 and len(records) >= self.max_captures

        # Capture files carry live session cookies: directory 0700, files
        # 0600, optionally encrypted (modules.cdpcapture.encrypt).
        outdir = harden_dir(self.outdir)
        written = 0
        for rec in records:
            key = capture_key(rec.url, rec.method)
            out_path = outdir / f"{key}.sh"
            decision = ctx.scope.check(rec.url)
            if not decision:
                ctx.evidence.audit(
                    actor=self.name,
                    action="target.skipped",
                    target=rec.url,
                    detail={"reason": f"out of scope: {decision.reason}"},
                )
                continue
            # fetch post data when the event stream omitted it. The body can be
            # gone by the time we ask (the renderer already dropped it) — CDP
            # answers "No post data available for the request". That must NOT
            # abort the run: the headers + URL are what sessionrpc replays, so
            # the capture is written body-less and the budget continues.
            # Field lesson (Ping AIC, 19 Nov 2026): raising here killed every
            # capture queued after the offending POST.
            if rec.postData is None and rec.method != "GET":
                try:
                    got = wire.command(
                        "Network.getRequestPostData",
                        {"requestId": _rid_for(core, rec)},
                        timeout=5,
                    ).get("postData")
                except Exception as exc:  # noqa: BLE001
                    ctx.evidence.audit(
                        actor=self.name,
                        action="cdpcapture.post_data_unavailable",
                        target=rec.url,
                        detail={"reason": str(exc)[:200]},
                    )
                    got = None
                if got:
                    rec.postData = got
            wrote = write_secret_text(
                outdir / f"{key}.sh",
                build_curl(vars_like(rec)),
                encrypt=bool(getattr(self, "encrypt_captures", False)),
            )
            out_path = Path(str(wrote["path"]))
            written += 1
            ctx.evidence.audit(
                actor=self.name,
                action="cdpcapture.capture",
                target=rec.url,
                detail={
                    "file": str(out_path),
                    "encrypted": bool(wrote.get("encrypted")),
                    "private": bool(wrote.get("private")),
                    "cookie_source": "extra_info"
                    if rec.extra_cookie
                    else "synthesized",
                    "status": rec.status,
                },
            )
            parts = urlsplit(rec.url)
            ctx.evidence.record_finding(
                Finding(
                    module=self.name,
                    target=parts.netloc or rec.url,
                    severity="info",
                    title=f"capture: {parts.netloc} {_rpc_leaf(parts.path)} "
                    f"({rec.status if rec.status else '?'})",
                    evidence={
                        "url": rec.url,
                        "method": rec.method,
                        "status": rec.status,
                        "cookie_source": "extra_info"
                        if rec.extra_cookie
                        else "synthesized",
                        "replayable": True,
                        "note": "header values redacted; capture file holds the session",
                    },
                )
            )
            results.append(
                {
                    "capture": key,
                    "url": rec.url,
                    "method": rec.method,
                    "status": rec.status,
                    "cookie_source": "extra_info"
                    if rec.extra_cookie
                    else "synthesized",
                    "file": str(out_path),
                }
            )
        if budget_reached:
            ctx.evidence.audit(
                actor=self.name,
                action="cdpcapture.budget_reached",
                target="<captures>",
                detail={"max_captures": self.max_captures},
            )
        return {
            "module": self.name,
            "results": results,
            "error": "",
            "captures": written,
        }

    # ---------- helpers ----------

    def _load_page(self, wire: CdpWire, page: str, ctx: ModuleContext) -> None:
        """Load `page` so the app actually re-runs its data loads.

        ``Page.navigate`` to the URL the tab ALREADY shows is a same-document
        no-op: the SPA re-renders from in-memory state, sends no requests, and
        the run reports success with ZERO captures (field lesson, Ping AIC
        19 Nov 2026 — a silent empty harvest until the operator hand-nudged
        the URL with a junk query param). Reload instead when the target is
        the loaded page.
        """
        current = self._current_url(wire)
        if current and current == page:
            ctx.evidence.audit(
                actor=self.name,
                action="cdpcapture.reload",
                target=page,
                detail={
                    "reason": "target already loaded; a same-document navigate "
                    "would not re-run the app's data loads"
                },
            )
            wire.command("Page.reload", {"ignoreCache": False})
            return
        wire.command("Page.navigate", {"url": page})

    def _current_url(self, wire: CdpWire) -> str:
        """The page's live URL, or "" when it cannot be read. The caller then
        falls back to a plain navigate — fail-open to the safe behaviour."""
        try:
            res = wire.command(
                "Runtime.evaluate",
                {"expression": "location.href", "returnByValue": True},
                timeout=5,
            )
        except Exception:  # noqa: BLE001
            return ""
        return str((res.get("result") or {}).get("value") or "")

    def _wait_login(self, wire: CdpWire) -> bool:
        deadline = time.time() + max(0, self.login_timeout)
        while True:
            cookies = wire.command("Network.getAllCookies", timeout=5).get(
                "cookies", []
            )
            for c in cookies:
                if c.get("name") == self.login_cookie and self.login_domain in (
                    c.get("domain") or ""
                ):
                    return True
            if time.time() >= deadline:
                return False
            wire.drain(2.0)


def _rpc_leaf(path: str) -> str:
    segs = [s for s in (path or "").split("/") if s]
    return segs[-1] if segs else "root"


def _origin_of(page_url: str) -> str:
    """`Storage.clearDataForOrigin` takes a web origin: scheme://host
    (no path, no port beyond what the host carries)."""
    parts = urlsplit(page_url)
    return f"{parts.scheme}://{parts.netloc}"


def _rid_for(core: CdpCaptureCore, rec: _Rec) -> str:
    for rid, r in core.records.items():
        if r is rec:
            return rid
    return ""


def vars_like(rec: _Rec) -> dict:
    return {
        "url": rec.url,
        "method": rec.method,
        "headers": rec.headers,
        "postData": rec.postData,
    }


registry.register(CdpCapturePlugin())
