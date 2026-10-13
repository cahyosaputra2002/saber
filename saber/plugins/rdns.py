"""RDNS plugin — passive reverse-DNS enrichment via ip.thc.org.

The Hacker's Choice hosts a reverse-DNS index covering ~6 billion domains.
Given an IP (or a CIDR, or a hostname that resolves) it answers with the
hostnames pointing back at that address, plus ASN/org/geography metadata. The
endpoint is plain text, not JSON:

    ;ASN: 13335
    ;Org: Cloudflare, Inc.
    ;City: San Francisco
    ;Country: United States
    ;GPS: 37.7757,-122.393
    ;IP: 1.1.1.1
    ;;Entries: 3/6130749
    ;;Rate Limit: You can make 250 requests (Replenishes at 0.50/sec)
    ;;Next Page: https://ip.thc.org/1.1.1.1?p=<token>
    one.one.one.one
    cloudflare-dns.com

This module is risk_level passive: it never sends a packet at the engagement
target, every request goes to ip.thc.org. But a lookup DOES disclose the
investigated address to a third party, so the run opens with an explicit
`thirdparty.disclosure` audit entry.

The service allows a 250-request burst replenishing at 0.50/s — a sustained
maximum of one request per two seconds. A token bucket enforces that, and every
throttling sleep is audited (`rate.limit.wait`). The HTTP layer, the clock and
the sleeper are all injectable, so the test suite is hermetic: no request, no
DNS lookup and no real sleep ever happens.
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..core.evidence import Finding
from ..core.http import HttpProvider, HttpResponse, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin
from ..core.scope import ScopeGate

# Constructor defaults mirrored by GuardrailConfig (rdns_*). An argument equal
# to these means "not pinned by the caller" -> config wins.
_DEFAULT_BASE_URL = "https://ip.thc.org"
_DEFAULT_MAX_RESULTS = 100        # the `l` parameter, capped at 100 by the API
_DEFAULT_MAX_PAGES = 5
_DEFAULT_RATE_PER_SEC = 0.5        # token refill rate
_DEFAULT_BURST = 250               # token bucket size
_DEFAULT_TIMEOUT_SEC = 30
_DEFAULT_USER_AGENT = "saber-rdns/1.0 (+authorized-use)"

_MAX_HOSTNAME_LEN = 253

# A hostname entry: letters/digits with hyphens and dots, no whitespace.
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")

# "You can make 250 requests (Replenishes at 0.50/sec)"
_RATE_LIMIT_RE = re.compile(
    r"make\s+(\d+)\s+requests.*?Replenishes\s+at\s+([0-9]+(?:\.[0-9]+)?)\s*/sec",
    re.IGNORECASE | re.DOTALL,
)


def _to_int(text: str) -> int | None:
    """Parse a decimal int, tolerating whitespace. None when malformed."""
    try:
        return int(text.strip())
    except (TypeError, ValueError):
        return None


@dataclass
class RdnsPage:
    """One parsed response page from ip.thc.org."""

    hostnames: list[str] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)
    next_url: str | None = None
    entries: int | None = None          # "12/6130749" -> 12
    entries_total: int | None = None    # "12/6130749" -> 6130749
    rate_remaining: int | None = None   # "250 requests"
    rate_per_sec: str | None = None     # "0.50"


def parse_rdns(body: str | None) -> RdnsPage:
    """Parse the ip.thc.org text format into an RdnsPage.

    Robust by contract: blank lines and stray whitespace are dropped, `;`
    headers are separated from hostname entries, and a malformed body never
    raises — it simply yields fewer hostnames.
    """
    page = RdnsPage()
    for raw in (body or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith(";"):
            payload = line.lstrip(";").strip()
            if not payload:
                continue
            key, sep, value = payload.partition(":")
            if not sep:
                # A header line without a colon is decoration, not data.
                continue
            key, value = key.strip(), value.strip()
            page.meta[key] = value
            if key == "Next Page" and value:
                page.next_url = value
            elif key == "Entries":
                current, _, total = value.partition("/")
                page.entries = _to_int(current)
                page.entries_total = _to_int(total)
            elif key == "Rate Limit":
                match = _RATE_LIMIT_RE.search(value)
                if match:
                    page.rate_remaining = _to_int(match.group(1))
                    page.rate_per_sec = match.group(2)
            continue
        # Non-header line: a hostname entry. Filter out anything that cannot
        # be a DNS name so a broken/garbage response cannot poison evidence.
        if len(line) <= _MAX_HOSTNAME_LEN and _HOSTNAME_RE.fullmatch(line):
            page.hostnames.append(line)
    return page


class TokenBucket:
    """Minimal token-bucket limiter.

    `burst` tokens are available immediately; afterwards tokens refill at
    `rate_per_sec` and `acquire()` sleeps for the exact deficit. The clock and
    the sleeper are injectable so tests never wait in real time.
    """

    def __init__(self, rate_per_sec: float, burst: int,
                 clock: Callable[[], float] | None = None,
                 sleeper: Callable[[float], None] | None = None) -> None:
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be positive")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        self.rate_per_sec = rate_per_sec
        self.burst = burst
        self._clock = clock or time.monotonic
        self._sleep = sleeper or time.sleep
        self._tokens = float(burst)
        self._last = self._clock()
        self.wait_count = 0
        self.wait_total = 0.0

    def acquire(self) -> float:
        """Consume one token. Returns the number of seconds slept (0 if none)."""
        now = self._clock()
        self._tokens = min(self.burst, self._tokens
                           + (now - self._last) * self.rate_per_sec)
        self._last = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return 0.0
        wait = (1.0 - self._tokens) / self.rate_per_sec
        self._sleep(wait)
        # The sleep itself cost no tokens; the refill clock restarts now.
        self._last = self._clock()
        self._tokens = 0.0
        self.wait_count += 1
        self.wait_total += wait
        return wait


class RdnsPlugin(SaberPlugin):
    name = "rdns"
    risk_level = "passive"

    def __init__(self, base_url: str = _DEFAULT_BASE_URL,
                 max_results: int = _DEFAULT_MAX_RESULTS,
                 max_pages: int = _DEFAULT_MAX_PAGES,
                 rate_per_sec: float = _DEFAULT_RATE_PER_SEC,
                 burst: int = _DEFAULT_BURST,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 user_agent: str = _DEFAULT_USER_AGENT,
                 http: HttpProvider | None = None,
                 clock: Callable[[], float] | None = None,
                 sleeper: Callable[[float], None] | None = None) -> None:
        """`http`, `clock` and `sleeper` inject the IO/time layers so tests
        never touch the network or the wall clock."""
        self.base_url = base_url
        self._explicit_base_url = base_url != _DEFAULT_BASE_URL
        self.max_results = max_results
        self._explicit_max_results = max_results != _DEFAULT_MAX_RESULTS
        self.max_pages = max_pages
        self._explicit_max_pages = max_pages != _DEFAULT_MAX_PAGES
        self.rate_per_sec = rate_per_sec
        self._explicit_rate = rate_per_sec != _DEFAULT_RATE_PER_SEC
        self.burst = burst
        self._explicit_burst = burst != _DEFAULT_BURST
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self.user_agent = user_agent
        self._explicit_user_agent = user_agent != _DEFAULT_USER_AGENT
        self._http = http or RealHttp()
        self._clock = clock or time.monotonic
        self._sleeper = sleeper or time.sleep
        self._bucket = TokenBucket(_DEFAULT_RATE_PER_SEC, _DEFAULT_BURST,
                                   clock=self._clock, sleeper=self._sleeper)

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see ghrecon.py).

        The rdns_* fields are read with getattr() defaults, so the plugin keeps
        working before the keys are formally registered in GuardrailConfig.
        """
        cfg = ctx.config
        if not self._explicit_base_url:
            self.base_url = getattr(cfg, "rdns_base_url", _DEFAULT_BASE_URL)
        if not self._explicit_max_results:
            self.max_results = getattr(cfg, "rdns_max_results",
                                       _DEFAULT_MAX_RESULTS)
        if not self._explicit_max_pages:
            self.max_pages = getattr(cfg, "rdns_max_pages", _DEFAULT_MAX_PAGES)
        if not self._explicit_rate:
            self.rate_per_sec = getattr(cfg, "rdns_rate_per_sec",
                                        _DEFAULT_RATE_PER_SEC)
        if not self._explicit_burst:
            self.burst = getattr(cfg, "rdns_burst", _DEFAULT_BURST)
        if not self._explicit_timeout:
            self.timeout_sec = getattr(cfg, "rdns_timeout_sec",
                                       _DEFAULT_TIMEOUT_SEC)
        if not self._explicit_user_agent:
            self.user_agent = getattr(cfg, "rdns_user_agent",
                                      _DEFAULT_USER_AGENT)
        # Rebuild the limiter with the effective settings.
        self._bucket = TokenBucket(self.rate_per_sec, self.burst,
                                   clock=self._clock, sleeper=self._sleeper)

    # ---------- target handling ----------

    @staticmethod
    def _resolve_ips(host: str, ctx: ModuleContext) -> tuple[list[str], str | None]:
        """Turn one target into a list of IP addresses.

        Returns (ips, None) or ([], reason) where reason explains the skip.
        Bare IPs pass through; hostnames are resolved through the scope gate's
        resolver when one is available (no second DNS lookup, no raw sockets).
        Anything that cannot be turned into an IP safely is skipped.
        """
        name = ScopeGate._normalize(host)
        if not name:
            return [], "empty target"
        try:
            ipaddress.ip_address(name)
            return [name], None
        except ValueError:
            pass
        resolver = getattr(ctx.scope, "_resolver", None)
        if resolver is None:
            return [], "not an IP"
        try:
            resolved = resolver(name)
        except Exception:
            return [], "not an IP"
        ips: list[str] = []
        for item in resolved or []:
            try:
                ipaddress.ip_address(item)
            except ValueError:
                continue
            if str(item) not in ips:
                ips.append(str(item))
        if not ips:
            return [], "not an IP"
        return ips, None

    def _plan(self, targets: list[str], ctx: ModuleContext) -> list[tuple[str, str]]:
        """Expand CIDRs, resolve hostnames and scope-check every address.

        Returns (source_target, ip) jobs. Duplicate addresses are collapsed —
        at one request per two seconds, querying the same IP twice is a waste
        of quota. Out-of-scope and unresolvable targets are audited and dropped.
        """
        jobs: list[tuple[str, str]] = []
        seen: set[str] = set()
        for target in targets:
            for host in ScopeGate.expand_targets([target]):
                ips, reason = self._resolve_ips(host, ctx)
                if reason is not None:
                    ctx.evidence.audit(
                        actor=self.name, action="target.skipped", target=host,
                        detail={"reason": reason},
                    )
                    continue
                for ip in ips:
                    if ip in seen:
                        continue
                    seen.add(ip)
                    decision = ctx.scope.check(ip)
                    if not decision.allowed:
                        ctx.evidence.audit(
                            actor=self.name, action="scope.refused",
                            target=host, detail={"ip": ip,
                                                 "reason": decision.reason},
                        )
                        continue
                    jobs.append((host, ip))
        return jobs

    # ---------- query ----------

    def _query_ip(self, ip: str, ctx: ModuleContext) -> dict[str, Any]:
        """Page through ip.thc.org for one address."""
        base = self.base_url.rstrip("/")
        url = f"{base}/{ip}?l={self.max_results}"
        hostnames: list[str] = []
        meta: dict[str, str] = {}
        pages = 0
        entries_total: int | None = None
        rate_remaining: int | None = None
        status = "empty"

        while pages < self.max_pages:
            wait = self._bucket.acquire()
            if wait > 0:
                ctx.evidence.audit(
                    actor=self.name, action="rate.limit.wait", target=ip,
                    detail={"wait_sec": round(wait, 3),
                            "rate_per_sec": self.rate_per_sec,
                            "burst": self.burst},
                )
            resp = self._http.get(url, headers={"User-Agent": self.user_agent},
                                  timeout=self.timeout_sec)
            pages += 1
            ctx.evidence.audit(
                actor=self.name, action="rdns.page", target=ip,
                detail={"page": pages, "url": url, "status": resp.status},
            )

            if resp.status == 0 or resp.error:
                ctx.evidence.audit(
                    actor=self.name, action="rdns.error", target=ip,
                    detail={"page": pages, "status": resp.status,
                            "error": resp.error or "transport error"},
                )
                status = "error"
                break

            if resp.status == 429:
                ctx.evidence.audit(
                    actor=self.name, action="rdns.ratelimited", target=ip,
                    detail={"page": pages, "status": 429,
                            "reason": "ip.thc.org rate limit reached"},
                )
                status = "ratelimited"
                break

            if resp.status == 404:
                # Address unknown to the database — a result, not a failure.
                status = "empty"
                break

            if not resp.ok:
                ctx.evidence.audit(
                    actor=self.name, action="rdns.error", target=ip,
                    detail={"page": pages, "status": resp.status,
                            "reason": "unexpected http status"},
                )
                status = "error"
                break

            page = parse_rdns(resp.body)
            hostnames.extend(page.hostnames)
            meta.update(page.meta)
            if page.entries_total is not None:
                entries_total = page.entries_total
            if page.rate_remaining is not None:
                rate_remaining = page.rate_remaining

            if page.entries is not None and page.entries != len(page.hostnames):
                ctx.evidence.audit(
                    actor=self.name, action="rdns.entrymismatch", target=ip,
                    detail={"page": pages, "declared": page.entries,
                            "parsed": len(page.hostnames)},
                )

            if page.next_url and page.next_url != url:
                url = page.next_url
                continue
            status = "ok" if hostnames else "empty"
            break

        if hostnames:
            status = "ok"
        return {
            "ip": ip,
            "hostnames": hostnames,
            "asn": meta.get("ASN"),
            "org": meta.get("Org"),
            "city": meta.get("City"),
            "country": meta.get("Country"),
            "gps": meta.get("GPS"),
            "pages": pages,
            "entries_total": entries_total,
            "rate_limit_remaining": rate_remaining,
            "status": status,
        }

    def _record(self, source: str, res: dict[str, Any],
                ctx: ModuleContext) -> None:
        """Always record an info finding — an empty result tells the operator
        the address is quiet, which is itself intelligence."""
        ip = res["ip"]
        hostnames: list[str] = res["hostnames"]
        title = (f"rdns {ip}: {len(hostnames)} hostname(s)"
                 if hostnames else f"rdns {ip}: no hostnames in database")
        ctx.evidence.record_finding(Finding(
            module=self.name, target=source, severity="info",
            title=title,
            evidence={
                "ip": ip,
                "hostnames": hostnames,
                "asn": res["asn"],
                "org": res["org"],
                "city": res["city"],
                "country": res["country"],
                "gps": res["gps"],
                "pages": res["pages"],
                "entries_total": res["entries_total"],
                "rate_limit_remaining": res["rate_limit_remaining"],
                "status": res["status"],
                "source": "ip.thc.org",
            },
        ))

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        ctx.evidence.audit(
            actor=self.name, action="thirdparty.disclosure",
            target="all targets",
            detail={"provider": "ip.thc.org", "endpoint": self.base_url,
                    "disclosed": "investigated IP addresses",
                    "dry_run": ctx.dry_run},
        )

        jobs = self._plan(targets, ctx)
        results: list[dict[str, Any]] = []
        errors: list[str] = []

        if ctx.dry_run:
            # Worst case: every address paginates to the cap.
            est_requests = len(jobs) * self.max_pages
            est_sec = max(0.0, est_requests - self.burst) / self.rate_per_sec
            ctx.evidence.audit(
                actor=self.name, action="dry.run", target="all targets",
                detail={"ips": len(jobs), "pages_per_ip": self.max_pages,
                        "estimated_requests": est_requests,
                        "estimated_duration_sec": round(est_sec, 1),
                        "rate_per_sec": self.rate_per_sec,
                        "endpoint": self.base_url},
            )
            for source, ip in jobs:
                results.append({
                    "target": source, "ip": ip, "dry_run": True,
                    "would_query": f"{self.base_url.rstrip('/')}/{ip}"
                                   f"?l={self.max_results}",
                })
            return {"module": self.name, "results": results}

        for source, ip in jobs:
            try:
                res = self._query_ip(ip, ctx)
            except Exception as exc:  # one bad address must not kill the run
                ctx.evidence.audit(
                    actor=self.name, action="rdns.error", target=ip,
                    detail={"error": str(exc)},
                )
                errors.append(f"{ip}: {exc}")
                continue
            if res["status"] in ("ok", "empty"):
                self._record(source, res, ctx)
                res["findings"] = 1
            else:
                res["findings"] = 0
                errors.append(f"{ip}: status {res['status']}")
            res["target"] = source
            results.append(res)
            ctx.evidence.audit(
                actor=self.name, action="rdns.done", target=ip,
                detail={"hostnames": len(res["hostnames"]),
                        "pages": res["pages"], "status": res["status"]},
            )

        out: dict[str, Any] = {"module": self.name, "results": results}
        if errors:
            out["error"] = "; ".join(errors)
        return out


from ..core.registry import registry  # noqa: E402

registry.register(RdnsPlugin())
