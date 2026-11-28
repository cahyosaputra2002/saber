"""Scope enforcement engine.

Every active operation in Saber MUST pass through ScopeGate before touching a
target. The gate resolves the target to concrete network addresses and checks
them against the engagement scope (allowlist/denylist).

Note on guardrails: blast-radius restrictions and audit logging are SOFT by the
operator's explicit decision — they warn but do not block, and can be disabled
in config. The scope gate itself stays hard: running an active test outside
scope is never a config option.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

SCOPE_FILE_TEMPLATE = """\
# Saber engagement scope — targets you are AUTHORIZED to test.
# Any resolved address outside `allow` or inside `deny` is refused.

allow:
  - example.com
  - 10.10.14.0/24
deny:
  - 10.10.14.5     # e.g. out-of-scope box in the same range
"""


class ScopeExpansionError(ValueError):
    """A CIDR would expand into more targets than the run is allowed to hold."""


@dataclass
class ScopeDecision:
    """Result of a scope check. `allowed` is the ONLY field that gates action."""

    target: str
    resolved: list[str] = field(default_factory=list)
    allowed: bool = False
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed


@dataclass
class Scope:
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"scope file not found: {p}")
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError(f"scope file must be a mapping, got {type(data).__name__}")
        return cls(
            allow=list(data.get("allow") or []),
            deny=list(data.get("deny") or []),
        )

    def as_template(self) -> str:
        return SCOPE_FILE_TEMPLATE


class ScopeGate:
    """Hard gate: refuse any target whose resolved addresses are out of scope.

    `resolver` is injectable so tests run without live DNS and deployments can
    swap in a custom resolver (e.g. DoH). Defaults to system getaddrinfo.
    """

    def __init__(self, scope: Scope, resolver=None) -> None:
        self.scope = scope
        self._resolver = resolver or self._resolve

    # ---------- matching primitives ----------

    @staticmethod
    def _is_ip_or_cidr(entry: str) -> bool:
        try:
            ipaddress.ip_network(entry, strict=False)
            return True
        except ValueError:
            return False

    @classmethod
    def _ip_in_entries(cls, ip: str, entries: list[str]) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for e in entries:
            try:
                if addr in ipaddress.ip_network(e, strict=False):
                    return True
            except ValueError:
                continue
        return False

    @staticmethod
    def _host_matches_domain(host: str, pattern: str) -> bool:
        """Exact match or trailing wildcard: *.example.com matches a.b.example.com."""
        host = host.lower().rstrip(".")
        pattern = pattern.lower().rstrip(".")
        if pattern.startswith("*."):
            suffix = pattern[2:]
            return host == suffix or host.endswith("." + suffix)
        return host == pattern

    # ---------- resolution ----------

    @staticmethod
    def _resolve(host: str) -> list[str]:
        """Resolve hostname to IPv4/IPv6 addresses. Raw IPs pass through.

        Returns [] on resolution failure — the caller treats an unresolvable
        hostname as out of scope, never as allowed.
        """
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return []
        seen: dict[str, None] = {}
        for info in infos:
            ip = info[4][0]
            seen.setdefault(ip, None)
        return list(seen.keys())

    # ---------- gate ----------

    @staticmethod
    def _normalize(target: str) -> str:
        """Extract the bare host from a target string: strip scheme, userinfo,
        port, path and query. Hostile input must not smuggle a host past this.

        IPv6 literals need their brackets removed *before* the port is split
        off: `[2001:db8::5]:443` split naively on ':' yields '[', which is
        unresolvable and therefore denied — fail-closed, but it made every
        IPv6 engagement impossible. `urlsplit().hostname` does the bracketed
        parse correctly, and a bare `2001:db8::5` (no scheme, no brackets) is
        recognised before any URL parsing touches it.
        """
        s = target.strip()
        if not s:
            return ""
        try:                                   # bare IP, incl. bare IPv6
            return str(ipaddress.ip_address(s))
        except ValueError:
            pass
        if "://" not in s:
            s = "//" + s
        try:
            parts = urlsplit(s)
            host = parts.hostname                 # strips [] and the port
        except ValueError:
            return ""                             # malformed brackets etc.
        if not host:
            netloc = parts.netloc or parts.path
            if "@" in netloc:
                netloc = netloc.rsplit("@", 1)[1]
            host = netloc.strip("[]").split(":", 1)[0]
        return host.strip().strip(".").lower()

    def check(self, target: str) -> ScopeDecision:
        """Evaluate `target` against scope. This function MUST be safe to call
        with hostile input: attacker-controlled hostnames must not bypass it."""
        if not target or not isinstance(target, str):
            return ScopeDecision(target=str(target), allowed=False, reason="empty/invalid target")

        host = self._normalize(target)
        if not host:
            return ScopeDecision(target=target, allowed=False, reason="empty host after normalization")

        try:
            addresses = self._resolver(host)
        except Exception:
            # A resolver failure must never look like an allowance. Default-deny.
            return ScopeDecision(target=target, allowed=False, reason=f"resolution failed: {host}")
        if not addresses:
            return ScopeDecision(target=target, allowed=False, reason=f"unresolvable host: {host}")

        # denylist wins over allowlist
        for ip in addresses:
            if self._ip_in_entries(ip, self.scope.deny):
                return ScopeDecision(
                    target=target, resolved=addresses, allowed=False,
                    reason=f"{ip} is in deny list",
                )
        if self._host_matches_any(host, self.scope.deny):
            return ScopeDecision(
                target=target, resolved=addresses, allowed=False,
                reason=f"{host} is in deny list",
            )

        allowed_by_ip = any(self._ip_in_entries(ip, self.scope.allow) for ip in addresses)
        allowed_by_name = self._host_matches_any(host, self.scope.allow)
        if not (allowed_by_ip or allowed_by_name):
            return ScopeDecision(
                target=target, resolved=addresses, allowed=False,
                reason=f"{host} ({', '.join(addresses)}) not in allow list",
            )
        return ScopeDecision(target=target, resolved=addresses, allowed=True, reason="in scope")

    def _host_matches_any(self, host: str, entries: list[str]) -> bool:
        return any(self._host_matches_domain(host, e) for e in entries
                   if not self._is_ip_or_cidr(e))

    # ---------- expansion ----------

    @staticmethod
    def expand_targets(targets: list[str], max_hosts: int | None = None) -> list[str]:
        """Expand CIDR entries into their individual host addresses.

        A bare CIDR like 10.10.14.0/24 is only a scope *pattern*: `check()`
        resolves its network address and would scan 10.10.14.0 alone. Callers
        that want every host in the range must expand first. Anything that is
        not a real network (URLs, hostnames, bare IPs, malformed prefixes such
        as 10.10.14.0/999) passes through unchanged and is left for the
        scope gate to judge.
        """
        expanded: list[str] = []
        for t in targets:
            s = t.strip()
            if ScopeGate._looks_like_cidr(s):
                try:
                    net = ipaddress.ip_network(s, strict=False)
                except ValueError:
                    continue
                # Bound the work *before* materialising it: a mistyped /8 is
                # 16.7 million host strings, 16.7M scope checks and 16.7M audit
                # rows. Refuse it and make the operator decide explicitly.
                if max_hosts is not None:
                    count = net.num_addresses - (2 if net.version == 4
                                                 and net.num_addresses > 2 else 0)
                    if len(expanded) + count > max_hosts:
                        raise ScopeExpansionError(
                            f"{s} expands to {count:,} hosts, which would put "
                            f"{len(expanded) + count:,} targets in this run "
                            f"(limit {max_hosts:,}). Narrow the CIDR, or raise "
                            f"guardrails.scan.max_expand_hosts / --max-hosts "
                            f"deliberately."
                        )
                # net.hosts() excludes network and broadcast on IPv4.
                expanded.extend(str(h) for h in net.hosts())
            else:
                expanded.append(s)
        return expanded

    @staticmethod
    def _looks_like_cidr(target: str) -> bool:
        """True only for a real CIDR (IP/prefix). Rejects URLs like
        http://x.test:8080, which contain a slash but is not a network, and
        bare IPs, which need no expansion."""
        if "/" not in target:
            return False
        host, _, prefix = target.rpartition("/")
        # A valid CIDR has an all-digit prefix of sane size. This keeps
        # "host/path" and "1.2.3.4/abc" out while accepting "1.2.3.0/24".
        if not prefix.isdigit():
            return False
        try:
            ipaddress.ip_network(target, strict=False)
            return True
        except ValueError:
            return False
