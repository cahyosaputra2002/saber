"""Recon plugin tests — fully hermetic via a stub NetworkProvider.

No real connections are made. The stub answers resolve/tcp_connect/banner_grab
deterministically so behavior is asserted, not observed.
"""

from __future__ import annotations

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.recon import ReconPlugin


class StubNet:
    """Deterministic network stand-in."""

    def __init__(self) -> None:
        self.dns: dict[str, list[str]] = {
            "in-scope.test": ["10.10.14.10"],
            "www.in-scope.test": ["10.10.14.10"],
            "mail.in-scope.test": ["10.10.14.11"],
            "admin.in-scope.test": ["10.10.14.12"],
            "secret.in-scope.test": ["8.8.8.8"],   # resolves OUT of allow CIDR
        }
        self.open_ports: dict[str, list[int]] = {
            "10.10.14.10": [22, 80, 443],
            "10.10.14.11": [25],
        }
        self.banners: dict[tuple[str, int], bytes] = {
            ("10.10.14.10", 22): b"SSH-2.0-OpenSSH_8.9\r\n",
            ("10.10.14.10", 80): b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n",
            ("10.10.14.10", 443): b"",
            ("10.10.14.11", 25): b"220 mail ESMTP\r\n",
        }
        self.connects: list[tuple[str, int]] = []
        self.banner_calls: list[tuple[str, int]] = []
        self.tls_ports: set[int] = {443}

    def resolve(self, host: str) -> list[str]:
        import ipaddress
        try:
            ipaddress.ip_address(host)   # IP literals pass through, no DNS
            return [host]
        except ValueError:
            pass
        return list(self.dns.get(host, []))

    def tcp_connect(self, ip: str, port: int, timeout: float) -> bool:
        self.connects.append((ip, port))
        return port in self.open_ports.get(ip, [])

    def banner_grab(self, ip: str, port: int, timeout: float, payload: bytes) -> bytes:
        self.banner_calls.append((ip, port))
        return self.banners.get((ip, port), b"")

    def tls_handshake(self, host: str, ip: str, port: int, timeout: float) -> str | None:
        if port in self.tls_ports:
            return "TLSv1.3"
        return None


@pytest.fixture
def net() -> StubNet:
    return StubNet()


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
                  deny=["10.10.14.12"])
    gate = ScopeGate(scope, resolver=lambda h: StubNet().resolve(h))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def test_recon_labels_non_tls_443(ctx: ModuleContext, net: StubNet) -> None:
    """Port 443 open but no TLS handshake → labelled, not silently misdetected."""
    net.tls_ports = set()  # 443 no longer speaks TLS
    net.open_ports["10.10.14.10"] = [443]
    plugin = ReconPlugin(net=net)
    out = plugin.run(["10.10.14.10"], ctx)
    assert out["results"][0]["services"][443] == "https (no TLS)"


def test_recon_finds_open_ports(ctx: ModuleContext, net: StubNet) -> None:
    plugin = ReconPlugin(net=net)
    out = plugin.run(["10.10.14.10"], ctx)
    assert out["module"] == "recon"
    res = out["results"][0]
    assert res["open_ports"] == [22, 80, 443]


def test_recon_detects_services(ctx: ModuleContext, net: StubNet) -> None:
    plugin = ReconPlugin(net=net)
    out = plugin.run(["10.10.14.10"], ctx)
    services = out["results"][0]["services"]
    assert services[22].startswith("ssh (SSH-2.0-OpenSSH")
    assert "nginx" in services[80]
    assert services[443] == "https (TLSv1.3)"


def test_recon_records_finding_on_open_ports(ctx: ModuleContext, net: StubNet) -> None:
    plugin = ReconPlugin(net=net)
    plugin.run(["10.10.14.10"], ctx)
    rows = ctx.evidence.findings_for("10.10.14.10")
    assert len(rows) == 1
    assert "open port" in rows[0]["title"]


def test_recon_no_open_ports_no_finding(ctx: ModuleContext, net: StubNet) -> None:
    plugin = ReconPlugin(net=net)
    out = plugin.run(["10.10.14.13"], ctx)  # not in StubNet.open_ports
    assert out["results"][0]["open_ports"] == []
    assert ctx.evidence.findings_for("10.10.14.13") == []


def test_recon_dry_run_sends_nothing(ctx: ModuleContext, net: StubNet) -> None:
    plugin = ReconPlugin(net=net)
    ctx.dry_run = True
    out = plugin.run(["10.10.14.10"], ctx)
    assert net.connects == []       # zero TCP attempts
    assert net.banner_calls == []
    assert out["results"][0]["open_ports"] == []
    # intent is still audited
    audit = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    assert any(r[0] == "recon.dry_run" for r in audit)


def test_recon_skips_out_of_scope_target(ctx: ModuleContext, net: StubNet) -> None:
    plugin = ReconPlugin(net=net)
    out = plugin.run(["8.8.8.8"], ctx)  # not in allow
    assert out["results"] == []
    audit = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    assert any(r[0] == "target.skipped" for r in audit)


def test_recon_subdomain_enum_ip_scope(ctx: ModuleContext, net: StubNet) -> None:
    """Discovered hostnames must pass the scope gate themselves. Here scope is
    IP-based only (no name wildcard), so a subdomain resolving outside the
    allow CIDR is filtered even though its parent is in scope."""
    gate = ScopeGate(Scope(allow=["10.10.14.0/24"], deny=[]), resolver=net.resolve)
    ctx.scope = gate
    plugin = ReconPlugin(net=net, subdomains=["www", "mail", "secret"])
    out = plugin.run(["in-scope.test"], ctx)
    res = out["results"][0]
    assert "www.in-scope.test" in res["subdomains"]    # 10.10.14.10 in CIDR
    assert "mail.in-scope.test" in res["subdomains"]   # 10.10.14.11 in CIDR
    # secret.in-scope.test resolves to 8.8.8.8 — outside allow CIDR → filtered
    assert "secret.in-scope.test" not in res["subdomains"]


def test_recon_subdomain_name_wildcard_allows(ctx: ModuleContext, net: StubNet) -> None:
    """Name-based allow (`*.in-scope.test`) matches regardless of resolved IP —
    documented scope semantics. Contrast with the IP-only test above."""
    gate = ScopeGate(Scope(allow=["*.in-scope.test"], deny=[]), resolver=net.resolve)
    ctx.scope = gate
    plugin = ReconPlugin(net=net, subdomains=["www", "secret"])
    out = plugin.run(["in-scope.test"], ctx)
    res = out["results"][0]
    assert "www.in-scope.test" in res["subdomains"]
    assert "secret.in-scope.test" in res["subdomains"]


def test_recon_skips_denied_subdomain(ctx: ModuleContext, net: StubNet) -> None:
    net.dns["admin.in-scope.test"] = ["10.10.14.12"]  # in deny list
    gate = ScopeGate(Scope(allow=["10.10.14.0/24"], deny=["10.10.14.12"]),
                     resolver=net.resolve)
    ctx.scope = gate
    plugin = ReconPlugin(net=net, subdomains=["admin"])
    out = plugin.run(["in-scope.test"], ctx)
    assert "admin.in-scope.test" not in out["results"][0]["subdomains"]


def test_recon_respects_custom_ports(ctx: ModuleContext, net: StubNet) -> None:
    net.open_ports["10.10.14.10"] = [8080]
    plugin = ReconPlugin(net=net, ports=[8080])
    out = plugin.run(["10.10.14.10"], ctx)
    assert out["results"][0]["open_ports"] == [8080]
