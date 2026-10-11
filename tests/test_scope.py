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

@pytest.mark.parametrize("target", [
    "example.com",
    "EXAMPLE.COM",        # case-insensitive
    "example.com.",       # trailing dot
    "https://example.com",  # scheme stripped
    "http://example.com/path?x=1",
    "a.scope.test",       # wildcard
    "deep.sub.scope.test",
    "10.10.14.1",         # CIDR in allow
    "10.10.14.254",
    "127.0.0.1",
])
def test_allowed(gate: ScopeGate, target: str) -> None:
    d = gate.check(target)
    assert d.allowed, f"{target} should be allowed: {d.reason}"


# ---------- out-of-scope refusal ----------

@pytest.mark.parametrize("target,reason_hint", [
    ("evil.com", "not in allow"),
    ("notexample.com", "not in allow"),       # suffix, not subdomain — must NOT match
    ("10.10.15.1", "not in allow"),           # adjacent range
    ("10.10.14.5", "deny"),                   # explicit deny inside allowed CIDR
    ("10.10.14.5:80", "deny"),                # port stripped, then denied
    ("banned.example.com", "deny"),           # deny wins over allow
])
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
    g = ScopeGate(Scope(allow=["10.10.14.0/24"]), resolver=lambda h: (_ for _ in ()).throw(OSError("dns down")))
    d = g.check("in-range-name.test")
    assert not d.allowed
    assert "resolution failed" in d.reason


# ---------- hostile / malformed input must never bypass ----------

@pytest.mark.parametrize("bad", [
    "",
    "   ",
    None,
    12345,                  # non-string
    "...",                  # not a host
    "http://",              # scheme only
    ":::",                  # broken IPv6
    "exa mple.com",         # space inside
    "%00.example.com",      # null byte
    "example.com@evil.com", # userinfo trick — must resolve evil.com, not example.com
    "evil.com/example.com", # path trick
    "http://example.com@evil.com/",  # allowed name as userinfo on denied host
])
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
    g = ScopeGate(Scope(allow=["example.com"], deny=["example.com"]), resolver=stub_resolver)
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
