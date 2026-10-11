"""Recon plugin: passive-leaning active discovery.

- subdomain enumeration via DNS wordlist (pure resolution, no brute-force HTTP)
- TCP connect port scan (threaded)
- service detection via TLS probe + banner grab + basic HTTP fingerprint

Every network action resolves through ScopeGate first. In dry_run mode, the
plugin reports what it WOULD do and sends nothing.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from ..core.evidence import Finding
from ..core.net import NetworkProvider, RealNetwork
from ..core.plugin import ModuleContext, SaberPlugin

# Small curated wordlist. Saber is not a mass-scanner; operators extend scope in
# the scope file rather than brute-forcing thousands of names.
COMMON_SUBDOMAINS = [
    "www", "mail", "ns1", "ns2", "api", "dev", "staging", "test", "vpn",
    "git", "ci", "jenkins", "admin", "portal", "app", "static", "cdn",
    "shop", "shop-api", "blog", "docs", "status", "grafana", "monitor",
]

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 1521,
    3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
]

# Cheap first-line guesses from port + banner; not authoritative.
SERVICE_HINTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}


@dataclass
class ReconResult:
    target: str
    addresses: list[str] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    services: dict[int, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "addresses": self.addresses,
            "subdomains": self.subdomains,
            "open_ports": self.open_ports,
            "services": self.services,
        }


class ReconPlugin(SaberPlugin):
    name = "recon"
    risk_level = "active"

    def __init__(self, net: NetworkProvider | None = None,
                 subdomains: list[str] | None = None,
                 ports: list[int] | None = None,
                 workers: int = 32) -> None:
        self.net = net or RealNetwork()
        self.subdomains = subdomains if subdomains is not None else COMMON_SUBDOMAINS
        self.ports = ports if ports is not None else COMMON_PORTS
        self.workers = workers

    # ---------- subdomains ----------

    def _enum_subdomains(self, base_host: str, ctx: ModuleContext) -> list[str]:
        found: list[str] = []
        for candidate in self.subdomains:
            name = f"{candidate}.{base_host}"
            # resolve via the provider; scope is checked against the base target
            addrs = self.net.resolve(name)
            if not addrs:
                continue
            # discovered hostnames must ALSO pass the scope gate
            decision = ctx.scope.check(name)
            if not decision:
                continue
            found.append(name)
            ctx.evidence.audit(actor="recon", action="subdomain.found",
                               target=name, detail={"addresses": addrs})
        return sorted(found)

    # ---------- ports ----------

    def _scan_ports(self, ip: str, ctx: ModuleContext, dry_run: bool) -> list[int]:
        if dry_run:
            return []  # caller reports intent instead
        open_ports: list[int] = []

        def probe(port: int) -> None:
            if self.net.tcp_connect(ip, port, timeout=2.0):
                open_ports.append(port)

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(probe, self.ports))
        return sorted(set(open_ports))

    def _detect_services(self, host: str, ip: str, open_ports: list[int]) -> dict[int, str]:
        services: dict[int, str] = {}
        tls_ports = {443, 8443}

        def grab(port: int) -> None:
            # TLS ports: probe the handshake first so we never mislabel a TLS
            # service as plain HTTP (the fase-1 443 false positive).
            if port in tls_ports:
                version = self.net.tls_handshake(host, ip, port, timeout=3.0)
                if version is not None:
                    services[port] = f"https ({version})"
                    return
                services[port] = SERVICE_HINTS.get(port, "unknown") + " (no TLS)"
                return

            payload = b""
            if port in (80, 8080):
                payload = b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n"
            banner = self.net.banner_grab(ip, port, timeout=3.0, payload=payload)
            hint = SERVICE_HINTS.get(port, "unknown")
            if banner:
                text = banner.decode("utf-8", errors="replace")[:120]
                if text.startswith("HTTP/") and "server:" in text.lower():
                    for line in text.splitlines():
                        if line.lower().startswith("server:"):
                            hint = f"http ({line.split(':', 1)[1].strip()})"
                            break
                elif banner[:4] == b"SSH-":
                    hint = f"ssh ({banner.split(b'\n')[0].decode(errors='replace').strip()})"
                elif hint == "unknown":
                    hint = f"unknown ({banner[:24].decode(errors='replace').strip()!r})"
            services[port] = hint

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(grab, open_ports))
        return dict(sorted(services.items()))

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor="recon", action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            base_host = target.split("//")[-1].split(":")[0].split("/")[0]
            res = ReconResult(target=target, addresses=decision.resolved)

            if ctx.dry_run:
                ctx.evidence.audit(actor="recon", action="recon.dry_run",
                                   target=target,
                                   detail={"would_resolve": self.subdomains[:5],
                                           "would_scan_ports": self.ports})
                res.subdomains = ["(dry-run: not resolved)"]
                res.open_ports = []
                results.append(res.to_dict())
                continue

            res.subdomains = self._enum_subdomains(base_host, ctx)
            for ip in decision.resolved:
                open_ports = self._scan_ports(ip, ctx, dry_run=False)
                res.open_ports.extend(open_ports)
                ctx.evidence.audit(actor="recon", action="portscan.done",
                                   target=ip, detail={"open": open_ports})
                res.services.update(self._detect_services(base_host, ip, open_ports))
            res.open_ports = sorted(set(res.open_ports))

            if res.open_ports:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="info",
                    title=f"{len(res.open_ports)} open port(s) on {target}",
                    evidence=res.to_dict(),
                ))
            results.append(res.to_dict())
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(ReconPlugin())
