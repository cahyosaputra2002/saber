"""Scope engine tests — including hostile/malformed input (RULE-001: mutation testing).

The scope gate is Saber's only hard safety boundary. These tests exist to break
it: if any of them fails, the tool must not be used.
"""

from __future__ import annotations

import pytest

from saber.core.scope import Scope, ScopeGate


# Stub resolver: no live DNS needed. Maps hostnames to fixed IPs; unknown
# hostnames raise like getaddrinfo would, so tests stay deterministic.
STUB_DNS = {
    "example.com": ["93.184.216.34"],
    "a.scope.test": ["10.10.14.10"],
    "deep.sub.scope.test": ["10.10.14.11"],
    "banned.example.com": ["93.184.216.35"],
    "scope.test": ["10.10.14.12"],
    "notexample.com": ["1.2.3.4"],
    "evil.com": ["6.6.6.6"],
    "nonexistent.invalid": None,  # resolution failure
}


def stub_resolver(host: str) -> list[str]:
    # IP literals pass through without DNS (mirrors ScopeGate._resolve behavior)
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    result = STUB_DNS.get(host)
    if result is None:
        raise OSError("simulated DNS failure")
    return list(result)


@pytest.fixture
def gate() -> ScopeGate:
    return ScopeGate(
        Scope(
            allow=["example.com", "*.scope.test", "10.10.14.0/24", "127.0.0.1"],
            deny=["10.10.14.5", "banned.example.com"],
        ),
        resolver=stub_resolver,
    )


# ---------- in-scope acceptance ----------


@pytest.mark.parametrize(
    "target",
    [
        "example.com",
        "EXAMPLE.COM",  # case-insensitive
        "example.com.",  # trailing dot
        "https://example.com",  # scheme stripped
        "http://example.com/path?x=1",
        "a.scope.test",  # wildcard
        "deep.sub.scope.test",
        "10.10.14.1",  # CIDR in allow
        "10.10.14.254",
        "127.0.0.1",
    ],
)
def test_allowed(gate: ScopeGate, target: str) -> None:
    d = gate.check(target)
    assert d.allowed, f"{target} should be allowed: {d.reason}"


# ---------- out-of-scope refusal ----------


@pytest.mark.parametrize(
    "target,reason_hint",
    [
        ("evil.com", "not in allow"),
        ("notexample.com", "not in allow"),  # suffix, not subdomain — must NOT match
        ("10.10.15.1", "not in allow"),  # adjacent range
        ("10.10.14.5", "deny"),  # explicit deny inside allowed CIDR
        ("10.10.14.5:80", "deny"),  # port stripped, then denied
        ("banned.example.com", "deny"),  # deny wins over allow
    ],
)
def test_refused(gate: ScopeGate, target: str, reason_hint: str) -> None:
    d = gate.check(target)
    assert not d.allowed, f"{target} should be refused"
    assert reason_hint in d.reason


def test_ip_scope_allows_any_name_in_cidr() -> None:
    """Scope is IP-based: ANY hostname resolving into an allow CIDR is allowed,
    even if its name matches no allow entry. Documented consequence — operators
    are responsible for trusting the CIDRs they list."""
    g = ScopeGate(Scope(allow=["10.10.14.0/24"]), resolver=lambda h: ["10.10.14.99"])
    d = g.check("anything.attacker-controlled.test")
    assert d.allowed
    assert d.resolved == ["10.10.14.99"]


def test_resolver_exception_is_default_deny() -> None:
    """A resolver that raises must never crash the caller or bypass the gate.
    Regression guard: an exception path must resolve to REFUSED, never allowed."""
    g = ScopeGate(
        Scope(allow=["10.10.14.0/24"]),
        resolver=lambda h: (_ for _ in ()).throw(OSError("dns down")),
    )
    d = g.check("in-range-name.test")
    assert not d.allowed


def test_expand_targets_produces_every_host_in_cidr() -> None:
    """Regression: scanning 10.10.14.0/24 must hit all 254 hosts, not just the
    network address that check() resolves on its own."""
    hosts = ScopeGate.expand_targets(["10.10.14.0/24"])
    assert len(hosts) == 254
    assert "10.10.14.1" in hosts
    assert "10.10.14.254" in hosts
    assert "10.10.14.0" not in hosts  # network address excluded


def test_expand_targets_skips_network_and_broadcast() -> None:
    """/30 yields only the two usable hosts."""
    assert ScopeGate.expand_targets(["10.10.14.0/30"]) == ["10.10.14.1", "10.10.14.2"]


def test_expand_targets_passes_non_cidr_through() -> None:
    """Hostnames, bare IPs and URLs are untouched."""
    got = ScopeGate.expand_targets(["example.com", "8.8.8.8", "http://x.test:8080"])
    assert got == ["example.com", "8.8.8.8", "http://x.test:8080"]


def test_expand_targets_passes_malformed_cidr_to_gate() -> None:
    """A malformed CIDR is not a network, so it is not expanded — it passes
    through untouched and the scope gate refuses it (unresolvable host)."""
    got = ScopeGate.expand_targets(["10.10.14.0/999", "example.com"])
    assert got == ["10.10.14.0/999", "example.com"]


def test_malformed_cidr_target_is_gated_on_its_host() -> None:
    """A malformed CIDR like 10.10.14.0/999 is not a network, so it is not
    expanded. The gate normalizes it to its host (10.10.14.0) and decides on
    THAT host. Allowed here only because 10.10.14.0 is itself in scope — the
    suffix cannot smuggle an out-of-scope host past the gate."""
    g = ScopeGate(Scope(allow=["10.10.14.0/24"]))
    assert g.check("10.10.14.0/999").allowed


def test_path_suffix_cannot_smuggle_out_of_scope_host() -> None:
    """Regression: appending /anything must not let an out-of-scope host pass.
    The gate decides on the resolved host, not on the decorated string."""
    g = ScopeGate(Scope(allow=["10.10.14.0/24"]))
    for target in ["10.10.15.99/999", "10.10.15.99/path", "10.10.15.99/x"]:
        d = g.check(target)
        assert not d.allowed, f"{target} must not pass the gate"


def test_expanded_hosts_still_respect_deny_list() -> None:
    """Expansion is an input transform only: the gate must still refuse a host
    that the deny list names inside the expanded range."""
    g = ScopeGate(Scope(allow=["10.10.14.0/24"], deny=["10.10.14.5"]))
    hosts = ScopeGate.expand_targets(["10.10.14.0/24"])
    allowed = [h for h in hosts if g.check(h).allowed]
    assert "10.10.14.5" not in allowed
    assert "10.10.14.10" in allowed


# ---------- hostile / malformed input must never bypass ----------


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        None,
        12345,  # non-string
        "...",  # not a host
        "http://",  # scheme only
        ":::",  # broken IPv6
        "exa mple.com",  # space inside
        "%00.example.com",  # null byte
        "example.com@evil.com",  # userinfo trick — must resolve evil.com, not example.com
        "evil.com/example.com",  # path trick
        "http://example.com@evil.com/",  # allowed name as userinfo on denied host
    ],
)
def test_hostile_input_refused(gate: ScopeGate, bad) -> None:
    """Anything malformed or unresolvable is REFUSED, never allowed."""
    try:
        d = gate.check(bad)
    except Exception:
        return  # raising on hostile input is also acceptable-and-safe
    assert not d.allowed, f"hostile input {bad!r} must not be allowed"


def test_unresolvable_host_refused(gate: ScopeGate) -> None:
    d = gate.check("nonexistent.invalid")
    assert not d.allowed
    assert d.reason.startswith("resolution failed") or "unresolvable" in d.reason


def test_deny_beats_allow() -> None:
    g = ScopeGate(
        Scope(allow=["example.com"], deny=["example.com"]), resolver=stub_resolver
    )
    assert not g.check("example.com")


# ---------- scope file loading ----------


def test_scope_file_roundtrip(tmp_path) -> None:
    p = tmp_path / "scope.yaml"
    p.write_text(Scope().as_template(), encoding="utf-8")
    s = Scope.from_file(p)
    assert "example.com" in s.allow
    assert "10.10.14.0/24" in s.allow
    assert "10.10.14.5" in s.deny


def test_scope_file_missing_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        Scope.from_file(tmp_path / "nope.yaml")


def test_scope_file_wrong_type_raises(tmp_path) -> None:
    p = tmp_path / "bad.yaml"
    p.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(ValueError):
        Scope.from_file(p)


# ------------------------------------------------- redirect scope enforcement
#
# The hard gate is checked per target at the call site, but a redirect is a
# hop the caller never named. Observed live on the Meta engagement (16 Nov
# 2026): freebasics.com -> 0.freebasics.com and getsupernatural.com ->
# www.getsupernatural.com, both fetched while neither host was in the
# allowlist. The gate must cover redirects too, or "hard" is a claim.


def test_redirect_handler_refuses_an_out_of_scope_hop() -> None:
    from urllib.request import Request

    from saber.core.http import _ScopeGuardedRedirectHandler

    handler = _ScopeGuardedRedirectHandler(lambda url: "in-scope.test" in url)
    req = Request("http://in-scope.test/")
    assert (
        handler.redirect_request(req, None, 302, "Found", {}, "http://evil.test/x")
        is None
    )
    assert (
        handler.redirect_request(req, None, 302, "Found", {}, "http://in-scope.test/y")
        is not None
    )


class _StubPlugin:
    def __init__(self, http, name: str = "stub") -> None:
        self.http = http
        self.name = name

    def run(self, targets, ctx):  # noqa: ANN001, ANN201
        return {"module": self.name, "results": []}


def _stub_ctx(tmp_path):  # noqa: ANN001, ANN202
    from saber.core import EvidenceStore, ModuleContext
    from saber.core.config import GuardrailConfig

    gate = ScopeGate(
        Scope(allow=["in-scope.test"], deny=[]),
        resolver=lambda host: ["10.10.14.10"] if host == "in-scope.test" else [],
    )
    return ModuleContext(
        scope=gate,
        evidence=EvidenceStore(tmp_path / "t.db"),
        config=GuardrailConfig(),
    )


def test_registry_wires_the_redirect_guard_onto_the_real_provider(tmp_path) -> None:
    from saber.core.http import RealHttp
    from saber.core.registry import PluginRegistry

    provider = RealHttp()
    reg = PluginRegistry()
    reg.register(_StubPlugin(provider))
    reg.run("stub", ["in-scope.test"], _stub_ctx(tmp_path))

    assert provider.scope_allows is not None
    assert provider.scope_allows("http://in-scope.test/a") is True
    assert provider.scope_allows("http://evil.test/a") is False


def test_registry_leaves_an_injected_provider_alone(tmp_path) -> None:
    """A test/alternate provider carries its own contract; the registry must
    not graft a scope callback onto something that is not RealHttp."""
    from saber.core.registry import PluginRegistry

    class FakeProvider:
        pass

    fake = FakeProvider()
    reg = PluginRegistry()
    reg.register(_StubPlugin(fake))
    reg.run("stub", ["in-scope.test"], _stub_ctx(tmp_path))

    assert not hasattr(fake, "scope_allows")
