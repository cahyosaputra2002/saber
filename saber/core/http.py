"""HTTP client layer — injectable, so URL-fetching plugins stay hermetic.

Sister to core/net.py: raw urllib calls live in one object, plugins code
against the HttpProvider protocol, and tests inject a fake. No third-party
HTTP dependency by design (saber stays stdlib-only apart from typer/yaml/
pymetasploit3).
"""

from __future__ import annotations

import json as _json
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, urlopen
from urllib.request import HTTPRedirectHandler

DEFAULT_TIMEOUT = 15.0


@dataclass
class HttpResponse:
    """A single fetched page. `final_url` follows redirects.

    `raw_headers` keeps every header line as received, duplicates included
    (multiple Set-Cookie or Content-Security-Policy lines), in arrival order.
    The `headers` dict collapses duplicates to the last value, so
    multi-value-aware callers read `raw_headers` when the provider fills it.
    """

    status: int
    url: str
    body: str
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""
    raw_headers: list[tuple[str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class HttpProvider(Protocol):
    """Minimal GET/POST surface used by web-facing plugins."""

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        follow_redirects: bool = True,
    ) -> HttpResponse: ...

    def post(
        self,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        follow_redirects: bool = True,
    ) -> HttpResponse: ...

    def request(
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        follow_redirects: bool = True,
    ) -> HttpResponse: ...


class _NoRedirectHandler(HTTPRedirectHandler):
    """Stops redirect following; urllib then raises HTTPError 3xx carrying the
    original headers (Location) — exactly what open-redirect probes need."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class _ScopeGuardedRedirectHandler(HTTPRedirectHandler):
    """Refuse a redirect hop whose target the engagement scope does not allow.

    The hard gate is evaluated per target at the call site, but a redirect is
    a hop the caller never named. Without this, a 302 walks the toolkit to any
    host — observed live on the Meta engagement (16 Nov 2026): freebasics.com
    redirected to 0.freebasics.com and getsupernatural.com to
    www.getsupernatural.com, and both were fetched while neither host was in
    the allowlist. Returning None stops the chain, so urllib surfaces the 3xx
    and the caller records where it was sent instead of silently landing
    there (fail-closed, and visible in `final_url`/`error`)."""

    def __init__(self, allows: "Any") -> None:
        super().__init__()
        self._allows = allows

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if not self._allows(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class RealHttp:
    """Production provider: real urllib. Redirects are followed by default;
    pass follow_redirects=False to inspect the 3xx itself (Location header).

    `scope_allows` is an optional callable(url) -> bool. When set, every
    redirect hop is checked against the engagement scope before it is
    followed: a hop the caller never named still has to be in scope. The
    registry wires it from the live ModuleContext; tests and alternate
    providers are left untouched."""

    user_agent: str = "saber/1.0 (+https://github.com/local)"
    scope_allows: Any = None

    def _open(
        self,
        method: str,
        url: str,
        body: Any,
        headers: dict[str, str] | None,
        timeout: float,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        hdrs = {"User-Agent": self.user_agent}
        if headers:
            hdrs.update(headers)
        data = None
        if body is not None:
            if isinstance(body, (dict, list)):
                hdrs.setdefault("Content-Type", "application/json")
                data = _json.dumps(body).encode("utf-8")
            elif isinstance(body, bytes):
                data = body
            else:
                data = str(body).encode("utf-8")
        req = Request(url, data=data, headers=hdrs, method=method)
        try:
            if follow_redirects:
                if self.scope_allows is None:
                    ctx = urlopen(req, timeout=timeout)  # nosec - trusted operator URL
                else:
                    # Every hop is a fresh target: re-check it against scope.
                    opener = build_opener(
                        _ScopeGuardedRedirectHandler(self.scope_allows)
                    )
                    ctx = opener.open(req, timeout=timeout)  # nosec - trusted operator URL
            else:
                opener = build_opener(_NoRedirectHandler)
                ctx = opener.open(req, timeout=timeout)  # nosec - trusted operator URL
            with ctx as resp:
                payload = resp.read()
                raw = [(k, v) for k, v in resp.headers.items()]
                return HttpResponse(
                    status=resp.status,
                    url=resp.url,
                    body=payload.decode("utf-8", errors="replace"),
                    headers={k: v for k, v in raw},
                    raw_headers=raw,
                )
        except HTTPError as exc:
            # 404/403 are results, not crashes — return the body the server sent.
            payload = exc.read() if hasattr(exc, "read") else b""
            raw = [(k, v) for k, v in (exc.headers or {}).items()]
            return HttpResponse(
                status=exc.code,
                url=url,
                body=payload.decode("utf-8", errors="replace"),
                headers=dict(exc.headers or {}),
                raw_headers=raw,
                error=f"HTTP {exc.code}",
            )
        except (URLError, TimeoutError, OSError) as exc:
            return HttpResponse(status=0, url=url, body="", error=str(exc))

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        return self._open("GET", url, None, headers, timeout, follow_redirects)

    def post(
        self,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        return self._open("POST", url, body, headers, timeout, follow_redirects)

    def request(
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        """Arbitrary method + raw body — the surface sessionrpc needs to
        replay captures (OPTIONS preflight, PUT/DELETE RPCs). get/post
        above are the common cases of this same primitive."""
        return self._open(method, url, body, headers, timeout, follow_redirects)
