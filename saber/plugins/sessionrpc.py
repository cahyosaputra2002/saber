"""Session RPC replay — authenticated request replay with single-delta
classification.

Born from the Google VRP engagement (Fase 7, Tahap 3, Nov 2026). Passive
enumeration had converged on 400+ canary hosts with zero findings; the
decisive surface turned out to be authenticated internal RPC endpoints
that only answer a logged-in browser. The workflow that produced the
first reportable finding (CORS misconfig on clients6 grpc-web hosts):

  1. capture one authenticated request as cURL (DevTools or a CDP driver)
  2. replay it with exactly ONE delta per run (swap Origin, strip the
     auth header, simulate an attacker, fire a preflight, go form-simple)
  3. classify the response from status + access-control-* headers alone

Each replay is one crafted request against a target the operator already
owns a session on — so this module is exploit-risk (confirmation gate,
honors dry_run) and scope-gated on the CAPTURE'S OWN URL: a capture from
another engagement can never fly against this scope's rules. Response
bodies are never classified or recorded: they may carry the operator's
private data, and every verdict this module emits is derivable from
status + CORS headers. ONE controlled exception exists: the `tokenleak`
mode (Fase 9), which scans the operator's OWN session body for live
session-token patterns and reports only the matched pattern NAMES —
never values, offsets, or body excerpts. Which endpoint carries a
gsessionid in its body is the question that mode answers; whether a
cross-origin page may READ that body is answered separately by the
origin/attacker deltas (one delta per run stays the module contract).
"""

from __future__ import annotations

import json
import re
import shlex
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin
from ..core.securefile import read_secret_text
from ..core.registry import registry

MODES = (
    "origin",
    "authstrip",
    "attacker",
    "preflight",
    "simple",
    "orignull",
    "tokenleak",
)
DEFAULT_EVIL_ORIGIN = "https://evil.example"  # RFC 2606 reserved TLD
DEFAULT_TIMEOUT_SEC = 30
DEFAULT_DELAY_SEC = 1.0
DEFAULT_MAX_REQUESTS = 12
DEFAULT_MODES = ["origin", "authstrip", "attacker"]
DEFAULT_CAPTURES_DIR = ""
# The auth surface a capture may carry. Google RPC uses an Authorization
# header (SAPISIDHASH); Meta web RPC uses cookies + fb_dtsg (body) and
# x-csrftoken/x-fb-lsd (headers) with NO Authorization header. Which headers
# and urlencoded body fields the attacker-shaped deltas strip is configurable;
# the defaults keep the Google chain byte-for-byte.
DEFAULT_AUTH_HEADERS: tuple[str, ...] = ("authorization",)
DEFAULT_AUTH_BODY_FIELDS: tuple[str, ...] = ()

# Request headers a browser may send cross-site WITHOUT triggering a
# preflight (the fetch CORS-safelist). Everything else is "non-simple"
# and must be preflight-approved before a cross-site fetch can carry it.
_CORS_SAFELIST_HEADERS = frozenset(
    {"accept", "accept-language", "content-language", "range"}
)
_CORS_SAFELIST_CONTENT_TYPES = frozenset(
    {
        "application/x-www-form-urlencoded",
        "multipart/form-data",
        "text/plain",
    }
)
# Headers that must never be replayed verbatim: hop-by-hop / HTTP/2
# pseudo-headers leak CDP merges, host+content-length are recomputed by
# the transport layer.
_DROP_REQUEST_HEADERS = frozenset({"host", "content-length"})
# Preflight permission beyond the read+POST surface of an API endpoint.
_MUTATING_METHODS = frozenset({"delete", "put", "patch"})
# Headers a cross-site fetch() never puts in Access-Control-Request-Headers:
# the browser manages cookie/origin/referer itself, and Authorization is
# omitted because an attacker cannot mint an origin-bound hash (that
# omission is precisely what the authstrip/attacker deltas test server-side).
_ATTACKER_OMITTED = frozenset({"cookie", "origin", "referer", "authorization"})

# Session-token names Google authenticated bodies may carry (the Fase 9
# gsessionid hunt). tokenleak answers ONE question — does this body expose
# a live session identifier? — so only NAMES ever leave the scanner: no
# values, no offsets, no excerpts. JSON object, grpc-web nested-array, and
# query-string shapes all place a separator (':', '=', ',') between the
# name and its value; the {min,} floor rejects bare keys with empty values.
_TOKEN_PATTERN_NAMES = ("gsessionid", "SAPISID", "APISID", "HSID", "SSID", "MSSID")
_TOKEN_VALUE_MIN_LEN = 6
_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (
        name,
        re.compile(
            rf"\b{re.escape(name)}\b[\"']?\s*[:=,]\s*[\"']?"
            rf"[A-Za-z0-9_\-]{{{_TOKEN_VALUE_MIN_LEN},}}",
            re.IGNORECASE,
        ),
    )
    for name in _TOKEN_PATTERN_NAMES
)


def scan_token_patterns(body: str) -> list[str]:
    """Matched session-token NAMES in a response body (values never
    extracted). \"gsessionid\" in an object, nested array, or query
    string all count; an empty or absent value does not. A BARE 43-char
    mixed-case base64url leaf in a protojson array is reported as
    \"gsessionid-candidate\": chooseServer-style clients6 answers carry
    the channel sid that way (no key name anywhere), and only a channel
    replay with it can turn the candidate into a confirmed sid."""

    if not body:
        return []
    found = [name for name, pattern in _TOKEN_PATTERNS if pattern.search(body)]
    if _protojson_sid_candidate(body):
        found.append("gsessionid-candidate")
    return found


_PROTOJSON_SID_LEN = 43
_BASE64URL_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
)


def _protojson_sid_candidate(body: str) -> bool:
    """True when the parsed body carries an anonymous 43-char base64url
    string leaf that mixes cases (a random 32-byte base64url encoding —
    the chooseServer channel-sid shape). Lowercase-only or wrong-length
    leaves do not qualify (mutation-guarded in tests)."""

    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return False

    def leaves(node: Any):
        if isinstance(node, dict):
            for v in node.values():
                yield from leaves(v)
        elif isinstance(node, list):
            for v in node:
                yield from leaves(v)
        elif isinstance(node, str):
            yield node

    for s in leaves(parsed):
        if len(s) != _PROTOJSON_SID_LEN or not set(s) <= _BASE64URL_CHARS:
            continue
        if s.lower() != s and s.upper() != s and any(c.isdigit() for c in s):
            return True
    return False


# ---------- capture parsing ----------


@dataclass
class Capture:
    """One authenticated request, as exported by DevTools/CDP."""

    url: str
    method: str
    headers: dict[str, str]
    body: str
    source: str = ""


def _host_of(target: str) -> str:
    """Bare host from a target or URL string: strip scheme, userinfo,
    port, and path."""
    s = (target or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[-1]
    return s.split(":", 1)[0].strip(".")


def parse_curl(text: str) -> Capture | None:
    """Parse a DevTools 'Copy as cURL' command (POSIX quoting).

    Returns None when the text carries no URL — that is not a capture.
    """
    tokens = shlex.split(text, posix=True)
    url = ""
    headers: dict[str, str] = {}
    body = ""
    method = "GET"
    explicit_method = False  # -X/--request wins over the --data POST default
    i = 1  # lewati token 'curl' pertama
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-H", "--header") and i + 1 < len(tokens):
            raw = tokens[i + 1]
            if ":" in raw:
                name, _, value = raw.partition(":")
                headers[name.strip()] = value.strip()
            i += 2
            continue
        if tok in ("--data-raw", "--data", "-d", "--data-binary") and i + 1 < len(
            tokens
        ):
            body = tokens[i + 1]
            if not explicit_method:
                method = "POST"
            i += 2
            continue
        if tok in ("--compressed", "--insecure", "-k", "-s", "--silent"):
            i += 1
            continue
        if tok in ("-X", "--request") and i + 1 < len(tokens):
            method = tokens[i + 1]
            explicit_method = True
            i += 2
            continue
        if not tok.startswith("-") and not url:
            url = tok
        i += 1
    if not url:
        return None
    return Capture(url=url, method=method, headers=headers, body=body)


def normalize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Replay-safe header set: drop HTTP/2 pseudo-headers (CDP merge
    artifacts like ':scheme'), empty names, host/content-length (the
    transport recomputes them); dedup case-insensitively, first wins."""
    out: dict[str, str] = {}
    seen: set[str] = set()
    for name, value in headers.items():
        n = (name or "").strip()
        if not n or n.startswith(":"):
            continue
        lk = n.lower()
        if lk in _DROP_REQUEST_HEADERS or lk in seen:
            continue
        seen.add(lk)
        out[n] = value
    return out


def non_simple_headers(headers: Mapping[str, str]) -> list[str]:
    """Lowercase, sorted names of request headers outside the CORS
    safelist — the headers a browser cannot send cross-site without
    preflight approval."""
    out: list[str] = []
    for name, value in headers.items():
        lk = (name or "").lower().strip()
        if lk in _CORS_SAFELIST_HEADERS:
            continue
        if lk == "content-type":
            mime = (value or "").split(";")[0].strip().lower()
            if mime in _CORS_SAFELIST_CONTENT_TYPES:
                continue
        out.append(lk)
    return sorted(out)


def preflight_requested_headers(headers: Mapping[str, str]) -> list[str]:
    """The Access-Control-Request-Headers a cross-site fetch() would
    actually send: non-simple author-set headers, minus the ones the
    browser manages itself (cookie/origin/referer) and minus
    Authorization (an attacker cannot mint an origin-bound hash — that
    omission is precisely what the authstrip/attacker deltas probe
    server-side)."""
    return [h for h in non_simple_headers(headers) if h not in _ATTACKER_OMITTED]


def _looks_like_capture_path(target: str) -> bool:
    """A '.sh' string without a scheme is treated as a capture FILE intent
    so a missing file reports 'capture file not found' (not silently
    misrouted as a hostname). A real host under the .sh TLD also lands
    here — the audit entry names it explicitly, so the confusion is
    visible instead of silent."""
    t = (target or "").strip().lower()
    return bool(t) and "://" not in t and (t.endswith(".sh") or t.endswith(".sh.enc"))


def _capture_files(root: Path) -> list[Path]:
    """Return supported plaintext and encrypted capture artifacts."""
    return sorted([*root.glob("*.sh"), *root.glob("*.sh.enc")])


# ---------- the five deltas ----------


@dataclass
class PreparedRequest:
    method: str
    url: str
    headers: dict[str, str]
    body: str


def _strip_body_fields(body: str, fields: Sequence[str]) -> str:
    """Drop configured keys from an urlencoded body, preserving order.

    Meta web RPC passes its anti-forgery token (`fb_dtsg`) in the BODY, so an
    attacker-shaped delta must omit it the way a cross-site page cannot know
    it. A non-urlencoded body (JSON, protobuf) has no `k=v&` structure and is
    returned unchanged — this never rewrites a body it does not understand."""
    if not body or not fields:
        return body
    wanted = {f.lower() for f in fields}
    kept = [
        pair for pair in body.split("&") if pair.split("=", 1)[0].lower() not in wanted
    ]
    return "&".join(kept)


def build_request(
    capture: Capture,
    mode: str,
    evil_origin: str,
    auth_headers: Sequence[str] = DEFAULT_AUTH_HEADERS,
    auth_body_fields: Sequence[str] = DEFAULT_AUTH_BODY_FIELDS,
) -> PreparedRequest:
    """Apply exactly ONE delta class to a capture.

    `auth_headers`/`auth_body_fields` name the auth surface the
    authstrip/attacker/orignull/simple deltas strip (default: the
    Authorization header of the Google chain; Meta would pass
    ["x-csrftoken"] and ["fb_dtsg"]). origin/tokenleak/preflight never touch
    it — they either test reflection or replay verbatim.

    origin     - swap Origin for the test origin: does the server REFLECT
                 an arbitrary origin in ACAO? (the auth header stays, so a
                 mismatch rejects the request — reflection is still
                 visible on the error response)
    authstrip  - drop Authorization, keep cookie: is the signed hash
                 actually ENFORCED, or is cookie alone authenticated?
    attacker   - the full attacker fetch: evil Origin + evil Referer +
                 no auth header, cookie attached (what a SameSite=None
                 browser sends cross-site). 2xx = the request was
                 processed for the attacker origin.
    preflight  - the OPTIONS preflight a credentialed fetch needs: can
                 the attacker's browser send the custom headers at all?
    simple     - form-POST shape (no custom headers, text/plain): the one
                 path with NO preflight — if this executes, CSRF needs no
                 CORS cooperation whatsoever.
    orignull   - the sandboxed-iframe vector: Origin: null, no Referer,
                 no auth hash, cookie kept. An <iframe sandbox> without
                 allow-same-origin is an opaque origin; SameSite=None
                 cookies still attach. 2xx = the RPC was executed for
                 an opaque origin; ACAO echoing "null" + Allow-Credentials
                 = credentialed read from a sandboxed iframe.
    tokenleak  - NO delta: the capture replays verbatim on the operator's
                 own session (Origin/Authorization untouched) so the
                 operator's OWN response body can be scanned for live
                 session-token patterns. One question: does this endpoint
                 return a gsessionid-class identifier in its body?
                 Cross-origin readability is a separate delta's job.
    """
    if mode not in MODES:
        raise ValueError(f"unknown sessionrpc mode: {mode}")
    headers = normalize_headers(capture.headers)
    drop_auth = {h.lower() for h in auth_headers}

    def without_auth(hs: Mapping[str, str]) -> dict[str, str]:
        return {k: v for k, v in hs.items() if k.lower() not in drop_auth}

    if mode == "tokenleak":
        return PreparedRequest(capture.method, capture.url, dict(headers), capture.body)

    if mode == "origin":
        h = {k: v for k, v in headers.items() if k.lower() != "origin"}
        h["Origin"] = evil_origin
        return PreparedRequest(capture.method, capture.url, h, capture.body)
    if mode == "authstrip":
        return PreparedRequest(
            capture.method,
            capture.url,
            without_auth(headers),
            _strip_body_fields(capture.body, auth_body_fields),
        )
    if mode == "attacker":
        h = {
            k: v
            for k, v in headers.items()
            if k.lower() not in ("origin", "referer") and k.lower() not in drop_auth
        }
        h["Origin"] = evil_origin
        h["Referer"] = evil_origin + "/"
        return PreparedRequest(
            capture.method,
            capture.url,
            h,
            _strip_body_fields(capture.body, auth_body_fields),
        )
    if mode == "orignull":
        # Sandboxed-iframe vector: an <iframe sandbox> without
        # allow-same-origin is an OPAQUE origin, so the browser sends
        # `Origin: null` and no Referer; SameSite=None cookies still
        # attach (cross-site context). An attacker cannot mint an
        # origin-bound hash (or know the body's anti-forgery token), so
        # drop both like the attacker delta.
        h = {
            k: v
            for k, v in headers.items()
            if k.lower() not in ("origin", "referer") and k.lower() not in drop_auth
        }
        h["Origin"] = "null"
        return PreparedRequest(
            capture.method,
            capture.url,
            h,
            _strip_body_fields(capture.body, auth_body_fields),
        )
    if mode == "preflight":
        return PreparedRequest(
            "OPTIONS",
            capture.url,
            {
                "Origin": evil_origin,
                "Access-Control-Request-Method": capture.method,
                "Access-Control-Request-Headers": ",".join(
                    preflight_requested_headers(headers)
                ),
            },
            "",
        )
    # simple: a bare form POST — the one path with NO preflight. An attacker
    # cannot attach the anti-forgery token either, so strip it too.
    keep: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in ("cookie", "user-agent", "accept", "accept-language"):
            keep[k] = v
    keep["Origin"] = evil_origin
    keep["Referer"] = evil_origin + "/"
    keep["Content-Type"] = "text/plain"
    return PreparedRequest(
        capture.method,
        capture.url,
        keep,
        _strip_body_fields(capture.body, auth_body_fields),
    )


# ---------- classification (status + CORS headers only, never bodies) ----------


def cors_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """access-control-* response headers, names lowercased."""
    return {
        k.lower(): v
        for k, v in (headers or {}).items()
        if (k or "").lower().startswith("access-control")
    }


def _looks_binary(body: str) -> bool:
    """A body that is not text: compression the transport did not decode
    (Meta answers /api/graphql with zstd; stdlib cannot inflate it), or any
    other binary payload. Sharing a readable answer requires a readable body,
    so the caller must treat this as "verdict unknown", never as execution."""
    if "\ufffd" in body:
        return True
    sample = body[:512]
    if not sample:
        return False
    printable = sum(1 for c in sample if c.isprintable() or c in "\r\n\t")
    return printable / len(sample) < 0.9


def body_execution_proof(body: str) -> bool | None:
    """Did the response definitely EXECUTE? Read the body to a tri-state only:

    True  - a success payload carries `"data"` (partial success counts)
    False - an error envelope: an `error`/`errors`/`errorSummary` key with no
            `"data"` (field: Meta rejects the CSRF-stripped replay with
            `errorSummary` while still answering HTTP 200)
    None  - cannot tell: empty, non-JSON, or a COMPRESSED/binary body

    The body is never recorded — only this boolean leaves the function. A
    `None` (unknown) must NOT read as execution; a GraphQL endpoint answers
    200 for errors, so status alone is not proof.
    """
    if not body or _looks_binary(body):
        return None
    has_error = bool(re.search(r'"\s*(?:errors?|errorSummary)\s*"\s*:', body))
    has_data = bool(re.search(r'"\s*data\s*"\s*:', body))
    if has_error and not has_data:
        return False
    if has_data:
        return True
    return None


@dataclass
class Classification:
    origin_reflected: bool = False
    credentials_allowed: bool = False
    auth_enforced: bool = False
    cookie_only_auth: bool = False
    preflight_approved: bool = False
    methods_unrestricted: bool = False
    misconfig_chain: bool = False
    csrf_executable: bool = False
    error_envelope: bool = False
    execution_unconfirmed: bool = False
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify(
    mode: str,
    status: int,
    cors: Mapping[str, str],
    evil_origin: str,
    capture_method: str,
    requested_headers: list[str],
    body_proof: bool | None = None,
    require_proof: bool = False,
) -> Classification:
    """Verdict engine. Pure: status + CORS headers in, flags out.

    The decisive combinations learned on clients6:
    - reflected ACAO + Allow-Credentials: true = classic credentialed
      cross-origin read (any site reads authenticated responses).
    - attacker-mode 2xx = the RPC was EXECUTED for the attacker origin
      (cross-site execution; the read side stays blocked while ACAC is
      withheld — incidental protection, not a guaranteed one).
    - preflight approving the attacker origin + every non-simple header
      = the browser gate is open; only ACAC withholding stands behind it.
    - orignull 2xx = executed for an opaque origin (sandboxed iframe);
      ACAO echoing "null" + ACAC = the full credentialed chain.
    """
    cors = cors_headers(cors)
    allow_origin = cors.get("access-control-allow-origin", "")
    allow_methods = cors.get("access-control-allow-methods", "")
    allow_headers = cors.get("access-control-allow-headers", "")
    allow_credentials = cors.get("access-control-allow-credentials", "")

    c = Classification()
    if mode == "orignull":
        # ACAO echoing the literal "null" means the sandboxed-iframe vector
        # is reflected; evil_origin is irrelevant for this comparison.
        c.origin_reflected = allow_origin.strip().lower() == "null"
    else:
        c.origin_reflected = bool(allow_origin) and allow_origin == evil_origin
    c.credentials_allowed = allow_credentials.lower() == "true"

    # `require_proof` (opt-in, sessionrpc_detect_error_envelope) makes a 2xx
    # count as accepted ONLY when the body proves success; an error envelope
    # is read as rejection and an unreadable body leaves the verdict
    # UNCONFIRMED rather than fabricated. Without it the verdict is status-only
    # (the Google chain).
    two_xx = 200 <= status < 300
    if require_proof:
        accepted = two_xx and body_proof is True
        rejected = two_xx and body_proof is False
        unconfirmed = two_xx and body_proof is None
    else:
        accepted = two_xx
        rejected = False
        unconfirmed = False
    c.error_envelope = rejected
    c.execution_unconfirmed = unconfirmed
    if mode in ("authstrip", "attacker", "orignull"):
        c.cookie_only_auth = accepted
        c.auth_enforced = status in (401, 403) or rejected
    if mode in ("attacker", "orignull"):
        c.csrf_executable = accepted

    if mode == "preflight":
        methods = {m.strip().lower() for m in allow_methods.split(",") if m.strip()}
        if allow_headers.strip() == "*":
            headers_ok = True
        else:
            allowed = {h.strip().lower() for h in allow_headers.split(",") if h.strip()}
            headers_ok = all(h in allowed for h in requested_headers)
        c.preflight_approved = (
            c.origin_reflected and capture_method.lower() in methods and headers_ok
        )
        c.methods_unrestricted = bool(_MUTATING_METHODS & methods)

    c.misconfig_chain = c.origin_reflected and c.credentials_allowed

    parts: list[str] = []
    if c.misconfig_chain:
        parts.append(
            "ACAO echoes Origin: null + Allow-Credentials: credentialed "
            "read from a sandboxed (opaque-origin) iframe"
            if mode == "orignull"
            else "reflected ACAO + Allow-Credentials: credentialed cross-origin read"
        )
    elif c.origin_reflected:
        parts.append(
            "ACAO reflects Origin: null"
            if mode == "orignull"
            else "ACAO reflects arbitrary origin"
        )
    if c.csrf_executable:
        parts.append(
            "authenticated request executed for opaque origin"
            if mode == "orignull"
            else "authenticated request executed for attacker origin"
        )
    if c.cookie_only_auth:
        parts.append("cookie-only auth accepted (auth header not enforced)")
    if c.auth_enforced:
        parts.append("auth enforced")
    if c.error_envelope:
        parts.append("response is a JSON error envelope (200 != executed)")
    if c.execution_unconfirmed:
        parts.append("execution NOT confirmed (body unreadable/unknown)")
    if c.preflight_approved:
        parts.append("preflight approves attacker origin")
    if c.methods_unrestricted:
        parts.append("preflight allows unrestricted methods")
    c.summary = "; ".join(parts)
    return c


# ---------- result + plugin ----------


@dataclass
class SessionRpcResult:
    capture: str
    mode: str
    url: str
    method: str
    status: int | str = 0
    cors: dict[str, str] = field(default_factory=dict)
    classification: dict[str, Any] = field(default_factory=dict)
    dry_run: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SessionRpcPlugin(SaberPlugin):
    name = "sessionrpc"
    risk_level = (
        "exploit"  # replays captured authenticated traffic: gated like hydra/mimikatz
    )
    # Targets may be capture files / a directory of *.sh: the CLI must hand
    # them over instead of treating them as hosts (each capture's URL is
    # scope-gated in _load, which is the boundary that actually matters).
    accepts_capture_paths = True

    def __init__(
        self,
        http: HttpProvider | None = None,
        timeout_sec: int = DEFAULT_TIMEOUT_SEC,
        delay_sec: float = DEFAULT_DELAY_SEC,
        evil_origin: str = DEFAULT_EVIL_ORIGIN,
        modes: list[str] | None = None,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        captures_dir: str = DEFAULT_CAPTURES_DIR,
        auth_headers: list[str] | None = None,
        auth_body_fields: list[str] | None = None,
        detect_error_envelope: bool = False,
    ) -> None:
        """`http` injects the HTTP layer so tests never touch the network.

        Targets are capture file paths (or a directory of *.sh) in library
        mode; a NETWORK host target (what the CLI passes) instead selects
        matching captures from `captures_dir`. `auth_headers`/
        `auth_body_fields` name the auth surface the deltas strip (see
        build_request); the defaults are the Google Authorization shape.
        """
        self._http = http or RealHttp()
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != DEFAULT_TIMEOUT_SEC
        self.delay_sec = delay_sec
        self._explicit_delay = delay_sec != DEFAULT_DELAY_SEC
        self.evil_origin = evil_origin
        self._explicit_evil_origin = evil_origin != DEFAULT_EVIL_ORIGIN
        self.modes = list(modes) if modes is not None else list(DEFAULT_MODES)
        self._explicit_modes = modes is not None
        self.max_requests = max_requests
        self._explicit_max = max_requests != DEFAULT_MAX_REQUESTS
        self.captures_dir = captures_dir
        self._explicit_captures_dir = captures_dir != DEFAULT_CAPTURES_DIR
        self.auth_headers = (
            list(auth_headers)
            if auth_headers is not None
            else list(DEFAULT_AUTH_HEADERS)
        )
        self._explicit_auth_headers = auth_headers is not None
        self.auth_body_fields = (
            list(auth_body_fields)
            if auth_body_fields is not None
            else list(DEFAULT_AUTH_BODY_FIELDS)
        )
        self._explicit_auth_body_fields = auth_body_fields is not None
        self.detect_error_envelope = detect_error_envelope
        self._explicit_detect_error_envelope = detect_error_envelope is not False

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see probe.py)."""
        cfg = ctx.config
        if not self._explicit_timeout:
            self.timeout_sec = cfg.sessionrpc_timeout_sec
        if not self._explicit_delay:
            self.delay_sec = cfg.sessionrpc_delay_sec
        if not self._explicit_evil_origin:
            self.evil_origin = cfg.sessionrpc_evil_origin
        if not self._explicit_modes:
            self.modes = list(cfg.sessionrpc_modes)
        if not self._explicit_max:
            self.max_requests = cfg.sessionrpc_max_requests
        if not self._explicit_captures_dir:
            self.captures_dir = cfg.sessionrpc_captures_dir
        if not self._explicit_auth_headers:
            self.auth_headers = list(cfg.sessionrpc_auth_headers)
        if not self._explicit_auth_body_fields:
            self.auth_body_fields = list(cfg.sessionrpc_auth_body_fields)
        if not self._explicit_detect_error_envelope:
            self.detect_error_envelope = cfg.sessionrpc_detect_error_envelope

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        """`targets` are capture file paths (or a directory of *.sh captures),
        or — what the CLI passes — network hosts, in which case the module
        pulls the captures that belong to each host from `captures_dir`.

        Contract honored per SaberPlugin: the capture's own URL must pass
        the scope gate before any replay; dry_run reports the plan and
        sends nothing; the budget guardrail fails closed (a planned run
        over sessionrpc_max_requests is refused outright, not truncated).
        """
        self._apply_config(ctx)
        results: list[dict[str, Any]] = []

        captures: list[tuple[str, Capture]] = []
        for target in targets:
            p = Path(target)
            if p.is_dir():
                for f in _capture_files(p):
                    cap = self._load(f, ctx)
                    if cap is not None:
                        captures.append((str(f), cap))
            elif p.is_file() or _looks_like_capture_path(target):
                cap = self._load(p, ctx)
                if cap is not None:
                    captures.append((str(p), cap))
            else:
                captures.extend(self._captures_for_host(target, ctx))

        planned = len(captures) * len(self.modes)
        if planned > self.max_requests:
            ctx.evidence.audit(
                actor=self.name,
                action="sessionrpc.budget_refused",
                target=",".join(sorted({c.url for _, c in captures}))
                or "<no captures>",
                detail={
                    "planned": planned,
                    "max_requests": self.max_requests,
                    "modes": list(self.modes),
                    "captures": len(captures),
                },
            )
            return {
                "module": self.name,
                "results": [],
                "error": (
                    f"budget refused: planned {planned} requests exceed "
                    f"sessionrpc_max_requests={self.max_requests}; "
                    "reduce modes or captures"
                ),
            }

        sent = 0
        seen_findings: set[tuple[str, str]] = set()
        for name, cap in captures:
            for mode in self.modes:
                prepared = build_request(
                    cap,
                    mode,
                    self.evil_origin,
                    self.auth_headers,
                    self.auth_body_fields,
                )
                if ctx.dry_run:
                    ctx.evidence.audit(
                        actor=self.name,
                        action="sessionrpc.dry_run",
                        target=cap.url,
                        detail={
                            "mode": mode,
                            "would_send": f"{prepared.method} {prepared.url}",
                        },
                    )
                    results.append(
                        SessionRpcResult(
                            capture=cap.source,
                            mode=mode,
                            url=cap.url,
                            method=prepared.method,
                            status="dry-run",
                            dry_run=True,
                        ).to_dict()
                    )
                    continue
                if sent > 0:
                    time.sleep(self.delay_sec)
                if self.detect_error_envelope:
                    # Meta answers /api/graphql with zstd, which the stdlib
                    # cannot inflate: ask for an uncompressed body so the
                    # proof is readable (transport-level; no effect on auth).
                    prepared.headers = {
                        k: v
                        for k, v in prepared.headers.items()
                        if k.lower() != "accept-encoding"
                    }
                    prepared.headers["Accept-Encoding"] = "identity"
                resp = self._http.request(
                    prepared.method,
                    prepared.url,
                    prepared.body or None,
                    prepared.headers,
                    self.timeout_sec,
                )
                sent += 1
                cors = cors_headers(resp.headers or {})
                # opt-in: read the body ONLY to a tri-state (executed?), so a
                # 200-with-errors is not misread as execution nor an unreadable
                # body fabricated into one
                proof = (
                    body_execution_proof(resp.body)
                    if self.detect_error_envelope
                    else None
                )
                verdict = classify(
                    mode,
                    resp.status,
                    cors,
                    self.evil_origin,
                    cap.method,
                    preflight_requested_headers(cap.headers),
                    proof,
                    self.detect_error_envelope,
                )
                ctx.evidence.audit(
                    actor=self.name,
                    action="sessionrpc.request",
                    target=cap.url,
                    detail={
                        "mode": mode,
                        "method": prepared.method,
                        "status": resp.status,
                    },
                )
                # tokenleak reads the operator's OWN body; only matched
                # pattern names are kept — never values or excerpts.
                tokens = scan_token_patterns(resp.body) if mode == "tokenleak" else []
                results.append(
                    SessionRpcResult(
                        capture=cap.source,
                        mode=mode,
                        url=cap.url,
                        method=prepared.method,
                        status=resp.status,
                        cors=cors,
                        classification=verdict.to_dict(),
                        error=resp.error,
                    ).to_dict()
                )
                self._record_findings(
                    cap.url,
                    verdict,
                    mode,
                    resp.status,
                    cors,
                    ctx,
                    seen_findings,
                    tokens,
                )

        return {"module": self.name, "results": results, "requests_sent": sent}

    # ---------- helpers ----------

    def _captures_for_host(
        self, target: str, ctx: ModuleContext
    ) -> list[tuple[str, Capture]]:
        """CLI mode: a network host target selects the captures that
        belong to it from the configured captures dir. The capture's URL
        is still scope-gated inside _load — the module never trusts the
        CLI-side filter alone."""
        root = Path(self.captures_dir or "")
        if not self.captures_dir:
            ctx.evidence.audit(
                actor=self.name,
                action="sessionrpc.no_captures_dir",
                target=target,
                detail={
                    "reason": "host target given but "
                    "modules.sessionrpc.sessionrpc_captures_dir is not set"
                },
            )
            return []
        if not root.is_dir():
            ctx.evidence.audit(
                actor=self.name,
                action="sessionrpc.no_captures_dir",
                target=target,
                detail={"reason": f"captures dir does not exist: {root}"},
            )
            return []
        host = _host_of(target)
        if not host:
            return []
        matched: list[tuple[str, Capture]] = []
        for f in _capture_files(root):
            cap = self._load(f, ctx)
            if cap is not None and _host_of(cap.url) == host:
                matched.append((str(f), cap))
        if not matched:
            ctx.evidence.audit(
                actor=self.name,
                action="sessionrpc.no_matching_captures",
                target=target,
                detail={"host": host, "captures_dir": str(root)},
            )
        return matched

    def _load(self, path: Path, ctx: ModuleContext) -> Capture | None:
        if not path.is_file():
            ctx.evidence.audit(
                actor=self.name,
                action="target.skipped",
                target=str(path),
                detail={"reason": "capture file not found"},
            )
            return None
        try:
            text = read_secret_text(path).strip()
        except (OSError, RuntimeError, ValueError) as exc:
            ctx.evidence.audit(
                actor=self.name,
                action="target.skipped",
                target=str(path),
                detail={"reason": f"cannot read/decrypt capture: {exc}"},
            )
            return None
        cap = parse_curl(text)
        if cap is None or not cap.url.lower().startswith("https://"):
            ctx.evidence.audit(
                actor=self.name,
                action="target.skipped",
                target=str(path),
                detail={
                    "reason": "no https URL in capture (sessionrpc speaks https only)"
                },
            )
            return None
        cap.source = path.name
        decision = ctx.scope.check(cap.url)
        if not decision:
            ctx.evidence.audit(
                actor=self.name,
                action="target.skipped",
                target=str(path),
                detail={"reason": f"out of scope: {decision.reason}", "url": cap.url},
            )
            return None
        return cap

    def _record_findings(
        self,
        url: str,
        verdict: Classification,
        mode: str,
        status: int,
        cors: dict[str, str],
        ctx: ModuleContext,
        seen: set[tuple[str, str]],
        tokens: list[str] | None = None,
    ) -> None:
        signals: list[tuple[str, str]] = []
        if tokens:
            # A live session identifier rides the authenticated body —
            # the Fase 9 gsessionid hunt. Pattern NAMES only: the value
            # stays in the response (never in evidence). Readability by
            # a cross-origin page is proven separately (origin/attacker).
            if tokens == ["gsessionid-candidate"]:
                # Anonymous protojson sid shape (chooseServer-style):
                # only a channel replay with it can confirm the sid.
                signals.append(
                    (
                        "low",
                        "Candidate session token in response body: anonymous "
                        "43-char base64url identifier (protojson array — confirm "
                        "via channel replay)",
                    )
                )
            else:
                signals.append(
                    (
                        "low",
                        "Session token in response body: authenticated endpoint "
                        "returns a live session identifier ("
                        + ", ".join(tokens)
                        + ") — cross-origin readability is a separate test",
                    )
                )
        if verdict.misconfig_chain:
            signals.append(
                (
                    "medium",
                    "CORS misconfig: Origin reflection with Allow-Credentials "
                    "(cross-origin read of authenticated responses)",
                )
            )
        if verdict.csrf_executable:
            signals.append(
                (
                    "medium",
                    "Cross-site execution: authenticated request processed "
                    "for arbitrary Origin",
                )
            )
        if verdict.cookie_only_auth:
            signals.append(
                (
                    "low",
                    "Auth header not enforced: cookie-only request accepted "
                    "(2xx without Authorization)",
                )
            )
        if verdict.origin_reflected:
            signals.append(
                (
                    "low",
                    "CORS: arbitrary Origin reflected in Access-Control-Allow-Origin",
                )
            )
        if verdict.preflight_approved:
            signals.append(
                ("low", "CORS: preflight approves arbitrary Origin (methods + headers)")
            )
        for severity, title in signals:
            key = (url, title)
            if key in seen:
                continue
            seen.add(key)
            ctx.evidence.record_finding(
                Finding(
                    module=self.name,
                    target=url,
                    severity=severity,
                    title=title,
                    evidence={
                        "url": url,
                        "mode": mode,
                        "status": status,
                        "cors": cors,
                        "classification": verdict.to_dict(),
                        "token_patterns": list(tokens) if tokens else [],
                        "requests_sent": 1,
                    },
                )
            )


registry.register(SessionRpcPlugin())
