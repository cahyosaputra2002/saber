"""CtLogs plugin — Certificate Transparency subdomain discovery (passive).

Queries crt.sh, a public CT log search service, for certificates issued under
an in-scope base domain. Every discovered hostname must ALSO pass the scope
gate, and only names that end with "." + a queried domain count: a CT search
for %.wing.com also returns typosquat certificates like "angel--wing.com",
which the suffix check rejects — lookalikes never become reported targets.

Zero traffic to the engagement target: requests go to crt.sh only. DNS
resolution of discovered hosts (opt-in via ctlogs_resolve) is resolver
traffic, not target traffic.

Like ghrecon, the HTTP layer is injectable (HttpProvider) so tests are
hermetic, and in dry_run mode the plugin reports what it WOULD query and
sends nothing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.net import NetworkProvider, RealNetwork
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (ctlogs_*). An argument
# equal to these means "not pinned by the caller" → config wins.
_DEFAULT_BASE_URL = "https://crt.sh"
_DEFAULT_TIMEOUT_SEC = 60
_DEFAULT_MAX_HOSTS = 2000

# Hostname label sanity: letters, digits, hyphen per label. Underscores come
# from email SANs in certificates, not hostnames — keep them out.
_LABEL_RE = re.compile(r"^[a-z0-9-]+$")


@dataclass
class CtResult:
    target: str
    domain: str = ""
    hosts: list[str] = field(default_factory=list)
    resolvable: int = 0
    status: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "domain": self.domain,
            "ct_hosts": len(self.hosts),
            "hosts": self.hosts,
            "resolvable": self.resolvable,
            "status": self.status,
            "error": self.error,
        }


def _base_domain(target: str) -> str:
    """Reduce a target string to its bare host: strip scheme, userinfo, port,
    path and query. "https://www.wing.com:443/x" → "www.wing.com"."""
    s = (target or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[-1]
    s = s.split(":", 1)[0].strip(".")
    return s


def ct_query_domains(target: str) -> list[str]:
    """Domains to query for a target host: itself, plus its parent when the
    host has 3+ labels.

    Passive recon wants siblings, not only children: a target of
    www.wing.com queries %.www.wing.com AND %.wing.com. Targets without an
    alphabetic TLD (IPs, bare hostnames) return nothing — certificate
    transparency is domain-only.
    """
    base = _base_domain(target)
    if not base:
        return []
    labels = base.split(".")
    if len(labels) < 2 or not labels[-1].isalpha():
        return []
    if len(labels) == 2:
        return [base]
    return [base, ".".join(labels[1:])]


def _parse_ct(body: str, domains: list[str]) -> list[str]:
    """Extract unique hostnames under `domains` from a crt.sh JSON response.

    The suffix filter is the typosquat guard: the CT query %.wing.com matches
    "angel--wing.com" (the % matches "angel--"), but that name does not end
    with ".wing.com", so it is dropped. Names like "wing.com.evil.com" fail
    the same way.
    """
    try:
        rows = json.loads(body)
    except (ValueError, TypeError):
        return []
    if not isinstance(rows, list):
        return []
    hosts: dict[str, None] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        raw = str(row.get("name_value") or row.get("common_name") or "")
        for name in raw.split("\n"):
            n = name.strip().lower().lstrip("*.").rstrip(".")
            if not n:
                continue
            if not all(_LABEL_RE.match(lbl) for lbl in n.split(".")):
                continue  # underscore SAN / IDN noise
            if any(n == d or n.endswith("." + d) for d in domains):
                hosts.setdefault(n, None)
    return sorted(hosts)


class CtLogsPlugin(SaberPlugin):
    name = "ctlogs"
    risk_level = "passive"

    def __init__(
        self,
        http: HttpProvider | None = None,
        net: NetworkProvider | None = None,
        base_url: str = _DEFAULT_BASE_URL,
        timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
        max_hosts: int = _DEFAULT_MAX_HOSTS,
        resolve: bool = True,
    ) -> None:
        """`http`/`net` inject the layers so tests never touch the network."""
        self._http = http or RealHttp()
        self._net = net or RealNetwork()
        self.base_url = base_url
        self._explicit_base_url = base_url != _DEFAULT_BASE_URL
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self.max_hosts = max_hosts
        self._explicit_max_hosts = max_hosts != _DEFAULT_MAX_HOSTS
        self.resolve = resolve
        self._explicit_resolve = resolve is not True

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see ghrecon.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_base_url:
            self.base_url = cfg.ctlogs_base_url
        if not self._explicit_timeout:
            self.timeout_sec = cfg.ctlogs_timeout_sec
        if not self._explicit_max_hosts:
            self.max_hosts = cfg.ctlogs_max_hosts
        if not self._explicit_resolve:
            self.resolve = cfg.ctlogs_resolve

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        results: list[dict[str, Any]] = []
        errors: list[str] = []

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

            domains = ct_query_domains(target)
            if not domains:
                ctx.evidence.audit(
                    actor=self.name,
                    action="target.skipped",
                    target=target,
                    detail={"reason": "not a domain target"},
                )
                continue

            res = CtResult(target=target, domain=domains[-1])

            if ctx.dry_run:
                ctx.evidence.audit(
                    actor=self.name,
                    action="ctlogs.dry_run",
                    target=target,
                    detail={"would_query": [f"%.{d}" for d in domains]},
                )
                res.status = "dry-run"
                results.append(res.to_dict())
                continue

            hosts: list[str] = []
            queries_ok = 0
            last_error = ""
            for d in domains:
                url = f"{self.base_url}/?q=%25.{d}&output=json"
                resp = self._http.get(url, timeout=self.timeout_sec)
                ctx.evidence.audit(
                    actor=self.name,
                    action="ctlogs.query",
                    target=target,
                    detail={"query": f"%.{d}", "status": resp.status},
                )
                if resp.status == 0 or resp.error:
                    last_error = (
                        f"crt.sh unreachable for %.{d}: {resp.error or resp.status}"
                    )
                    continue
                if resp.status != 200:
                    last_error = f"crt.sh returned HTTP {resp.status} for %.{d}"
                    continue
                queries_ok += 1
                hosts.extend(_parse_ct(resp.body, domains))

            hosts = sorted(set(hosts))
            if queries_ok == 0:
                res.status = "error"
                res.error = last_error or "no crt.sh query succeeded"
                errors.append(f"{res.domain}: {res.error}")
            elif queries_ok < len(domains):
                res.status = "partial"
                res.error = last_error  # informational; partial surface kept
            else:
                res.status = "ok"

            # Only names that ALSO pass the scope gate are recorded —
            # recon.py applies the same rule to its discovered hosts.
            scoped: list[str] = []
            for h in hosts[: self.max_hosts]:
                if ctx.scope.check(h):
                    scoped.append(h)
                else:
                    ctx.evidence.audit(
                        actor=self.name,
                        action="host.out_of_scope",
                        target=h,
                        detail={"reason": "discovered host failed scope gate"},
                    )
            res.hosts = scoped

            if self.resolve:
                alive: dict[str, list[str]] = {}
                for h in res.hosts:
                    addrs = self._net.resolve(h)
                    if addrs:
                        alive[h] = addrs
                res.hosts = sorted(alive)
                res.resolvable = len(alive)
                ctx.evidence.audit(
                    actor=self.name,
                    action="ctlogs.resolve",
                    target=target,
                    detail={"resolvable": res.resolvable, "of": len(scoped)},
                )

            if res.hosts:
                ctx.evidence.record_finding(
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        title=f"CT attack surface: {len(res.hosts)} host(s)"
                        f" under {res.domain}",
                        evidence={
                            "source": "Certificate Transparency via crt.sh",
                            "target_traffic": "none",
                            "domains_queried": domains,
                            "hosts": res.hosts,
                            "resolvable": res.resolvable,
                            "status": res.status,
                            **({"error": res.error} if res.error else {}),
                        },
                    )
                )
            ctx.evidence.audit(
                actor=self.name,
                action="ctlogs.done",
                target=target,
                detail={
                    "discovered": len(hosts),
                    "recorded": len(res.hosts),
                    "resolvable": res.resolvable,
                    "status": res.status,
                },
            )
            results.append(res.to_dict())

        out: dict[str, Any] = {"module": self.name, "results": results}
        if errors:
            out["error"] = "; ".join(errors)
        return out


from ..core.registry import registry  # noqa: E402

registry.register(CtLogsPlugin())
