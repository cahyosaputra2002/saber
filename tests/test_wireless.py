"""Wireless plugin tests — fully hermetic: netsh is never spawned.

A stub runner answers each `netsh wlan show ...` subcommand with canned
English netsh output, and the platform predicate (`is_windows`) is injected
so the Windows guard is exercised on any host. No subprocess ever runs.
"""

from __future__ import annotations

import json
import platform
import subprocess
from typing import Any

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.wireless import WirelessPlugin

# Real `netsh wlan show interfaces` shape: a control line first, then the
# whitelisted fields indented. The parser must keep "Name" and drop the
# "There is 1 interface on the system:" line.
INTERFACES_OUT = """\
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wireless-AC 9560 160MHz
    GUID                   : 12345678-1234-5678-1234-567812345678
    Physical address       : aa:bb:cc:dd:ee:ff
    State                  : connected
    SSID                   : HomeNet
    BSSID                  : aa:bb:cc:dd:ee:ff
    Network type           : Infrastructure
    Authentication         : WPA2-Personal
    Encryption             : CCMP
    Connection mode        : Profile
    Channel                : 6
    Receive rate (Mbps)    : 866.7
    Transmit rate (Mbps)   : 866.7
    Signal                 : 72%
    Radio type             : 802.11ac
    Hosted network status  : Not available
"""

# `mode=bssid` output: an open network with two BSSIDs (first wins for
# signal/channel/radio), a WEP network, a clean WPA2-Personal one, and a
# hidden SSID with no BSSID at all.
NETWORKS_OUT = """\
Interface name : Wi-Fi
There are 4 networks currently visible.

SSID 1 : CoffeeSpot
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 00:11:22:33:44:55
         Signal             : 58%
         Radio type         : 802.11n
         Channel            : 11
    BSSID 2                 : 00:11:22:33:44:56
         Signal             : 34%
         Radio type         : 802.11n
         Channel            : 11

SSID 2 : LegacyOffice
    Network type            : Infrastructure
    Authentication          : WEP
    Encryption              : WEP
    BSSID 1                 : 00:11:22:33:44:66
         Signal             : 74%
         Radio type         : 802.11g
         Channel            : 3

SSID 3 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 72%
         Radio type         : 802.11ac
         Channel            : 6

SSID 4 :
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : GCMP
"""

PROFILES_OUT = """\
Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : CoffeeSpot
    All User Profile     : HomeNet
    Current User Profile : SecretCorp
"""


class StubRunner:
    """Records argv + timeouts and answers each subcommand with canned
    output. `argv[3]` selects the subcommand, so no string matching on the
    full argv is needed."""

    def __init__(self, interfaces: str = INTERFACES_OUT,
                 networks: str = NETWORKS_OUT,
                 profiles: str = PROFILES_OUT,
                 returncode: int = 0, stderr: str = "") -> None:
        self.text = {"interfaces": interfaces, "networks": networks,
                     "profiles": profiles}
        self.returncode = returncode
        self.stderr = stderr
        self.calls: list[list[str]] = []
        self.timeouts: list[int] = []

    def __call__(self, argv: list[str],
                 timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        text = self.text.get(argv[3], "")
        return subprocess.CompletedProcess(argv, self.returncode, text,
                                           self.stderr)


class ExplodingRunner:
    """Fails the test the moment netsh is invoked (dry run / non-Windows)."""

    def __call__(self, argv: list[str],
                 timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError("netsh must not run in this test")


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"],
                  deny=["10.10.14.5"])
    dns = {"in-scope.test": ["10.10.14.10"]}

    def resolver(host: str) -> list[str]:
        return dns.get(host, [host])

    gate = ScopeGate(scope, resolver=resolver)
    store = EvidenceStore(tmp_path / "t.db")
    yield ModuleContext(scope=gate, evidence=store,
                        config=GuardrailConfig())
    store.close()  # release the sqlite handle so Windows can clean tmp_path


def _plugin(**kwargs: Any) -> WirelessPlugin:
    """A wireless plugin that believes it is on Windows."""
    return WirelessPlugin(is_windows=lambda: True, **kwargs)


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _audit_detail(ctx: ModuleContext, action: str) -> dict:
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action = ?", (action,)
    ).fetchall()
    assert rows, f"no audit row for action {action!r}"
    return json.loads(rows[0][0])


# ---------------------------------------------------------------- dry run

def test_dry_run_never_invokes_netsh(ctx: ModuleContext) -> None:
    """dry_run reports intent only — zero subprocess calls."""
    ctx.dry_run = True
    plugin = _plugin(runner=ExplodingRunner())
    out = plugin.run(["in-scope.test"], ctx)

    result = out["results"][0]
    assert result["dry_run"] is True
    assert result["networks"] == []
    assert result["interfaces"] is None
    assert result["profiles"] == []
    assert ctx.evidence.findings_for("localhost") == []
    assert "wireless.dry_run" in _audit_actions(ctx)


def test_dry_run_audits_the_exact_netsh_argv(ctx: ModuleContext) -> None:
    ctx.dry_run = True
    plugin = _plugin(runner=ExplodingRunner())
    plugin.run(["in-scope.test"], ctx)

    would_run = _audit_detail(ctx, "wireless.dry_run")["would_run"]
    assert would_run == [
        ["netsh", "wlan", "show", "interfaces"],
        ["netsh", "wlan", "show", "networks", "mode=bssid"],
        ["netsh", "wlan", "show", "profiles"],
    ]


# ------------------------------------------------------------- windows guard

def test_non_windows_host_reports_unsupported(ctx: ModuleContext) -> None:
    plugin = WirelessPlugin(is_windows=lambda: False,
                            runner=ExplodingRunner())
    out = plugin.run(["in-scope.test"], ctx)

    assert out["results"] == []
    assert "requires Windows" in out["error"]
    assert "wireless.unsupported" in _audit_actions(ctx)


def test_default_platform_predicate_is_wired(ctx: ModuleContext) -> None:
    plugin = WirelessPlugin()
    assert plugin._is_windows() == platform.system().lower().startswith("win")


# -------------------------------------------------------------- full survey

def test_full_survey_reports_adapter_networks_profiles(
        ctx: ModuleContext) -> None:
    runner = StubRunner()
    plugin = _plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)

    result = out["results"][0]
    assert result["target"] == "localhost"
    assert result["interfaces"]["name"] == "Wi-Fi"
    assert result["interfaces"]["state"] == "connected"
    assert result["interfaces"]["authentication"] == "WPA2-Personal"
    assert [n["ssid"] for n in result["networks"]] == [
        "CoffeeSpot", "LegacyOffice", "HomeNet", "(hidden SSID)"]
    assert result["profiles"] == ["CoffeeSpot", "HomeNet", "SecretCorp"]
    assert "wireless.start" in _audit_actions(ctx)
    assert "wireless.done" in _audit_actions(ctx)
    assert "wireless.dry_run" not in _audit_actions(ctx)


def test_netsh_is_invoked_as_an_argv_list(ctx: ModuleContext) -> None:
    """The survey runs exactly three argv lists — never a shell string, so
    a hostile SSID/profile name cannot inject shell syntax."""
    runner = StubRunner()
    _plugin(runner=runner).run(["in-scope.test"], ctx)

    assert runner.calls == [
        ["netsh", "wlan", "show", "interfaces"],
        ["netsh", "wlan", "show", "networks", "mode=bssid"],
        ["netsh", "wlan", "show", "profiles"],
    ]
    for argv in runner.calls:
        assert all(isinstance(part, str) for part in argv)
        assert "" not in argv


def test_targets_are_unused_survey_runs_once(ctx: ModuleContext) -> None:
    """Local adapter audit: no target count multiplies the netsh calls."""
    runner = StubRunner()
    out = _plugin(runner=runner).run([], ctx)

    assert len(out["results"]) == 1
    assert len(runner.calls) == 3


# --------------------------------------------------------------- findings

def test_open_and_wep_networks_are_high_findings(ctx: ModuleContext) -> None:
    plugin = _plugin(runner=StubRunner())
    out = plugin.run(["in-scope.test"], ctx)

    rows = ctx.evidence.findings_for("localhost")
    titles = [f["title"] for f in rows]
    assert "wireless: open (unencrypted) network - CoffeeSpot" in titles
    assert any("WEP network" in t for t in titles)
    assert {f["module"] for f in rows} == {"wireless"}
    assert {f["severity"] for f in rows} == {"high", "low"}
    # The clean WPA2-Personal network never becomes a finding.
    assert not any("HomeNet" in t for t in titles)
    assert len(out["results"][0]["findings"]) == 3


def test_open_network_evidence_carries_survey_fields(
        ctx: ModuleContext) -> None:
    _plugin(runner=StubRunner()).run(["in-scope.test"], ctx)

    rows = ctx.evidence.findings_for("localhost")
    open_ev = next(f for f in rows if f["severity"] == "high"
                   and "CoffeeSpot" in f["title"])
    assert open_ev["evidence"]["surface"] == "wlan.network.open"
    assert open_ev["evidence"]["auth"] == "Open"
    assert open_ev["evidence"]["encryption"] == "None"
    assert open_ev["evidence"]["signal"] == "58%"
    assert open_ev["evidence"]["channel"] == "11"
    assert "00:11:22:33:44:55" in open_ev["evidence"]["bssid"]


def test_clean_network_gets_notes_not_findings(ctx: ModuleContext) -> None:
    out = _plugin(runner=StubRunner()).run(["in-scope.test"], ctx)

    by_ssid = {n["ssid"]: n for n in out["results"][0]["networks"]}
    assert by_ssid["HomeNet"]["notes"] == [
        "WPA2/3-Personal: safe from passive sniffing"]
    assert any("open / unencrypted" in n
               for n in by_ssid["CoffeeSpot"]["notes"])
    assert any("WEP" in n for n in by_ssid["LegacyOffice"]["notes"])


def test_hidden_ssid_without_bssid_is_low_finding(ctx: ModuleContext) -> None:
    out = _plugin(runner=StubRunner()).run(["in-scope.test"], ctx)

    by_ssid = {n["ssid"]: n for n in out["results"][0]["networks"]}
    hidden = by_ssid["(hidden SSID)"]
    assert hidden["bssid"] == []
    assert "no BSSID visible (hidden network or weak signal)" in hidden["notes"]

    rows = ctx.evidence.findings_for("localhost")
    low = [f for f in rows if f["severity"] == "low"]
    assert len(low) == 1
    assert low[0]["evidence"]["surface"] == "wlan.network.no_bssid"


def test_recommendations_cover_open_and_wep(ctx: ModuleContext) -> None:
    out = _plugin(runner=StubRunner()).run(["in-scope.test"], ctx)

    recs = out["results"][0]["recommendations"]
    assert len(recs) == 2
    assert any("CoffeeSpot" in r and "WPA2/WPA3" in r for r in recs)
    assert any("LegacyOffice" in r for r in recs)


def test_result_is_json_serializable(ctx: ModuleContext) -> None:
    out = _plugin(runner=StubRunner()).run(["in-scope.test"], ctx)
    assert out["module"] == "wireless"
    assert json.loads(json.dumps(out)) == out


# ------------------------------------------------------------- parsers

def test_parse_networks_multiple_bssid_first_wins() -> None:
    nets = WirelessPlugin._parse_networks(NETWORKS_OUT)
    by_ssid = {n["ssid"]: n for n in nets}

    coffee = by_ssid["CoffeeSpot"]
    assert coffee["bssid"] == ["00:11:22:33:44:55", "00:11:22:33:44:56"]
    assert coffee["auth"] == "Open"
    assert coffee["encryption"] == "None"
    assert coffee["signal"] == "58%"   # BSSID 1's values win
    assert coffee["channel"] == "11"
    assert coffee["radio"] == "802.11n"
    assert by_ssid["LegacyOffice"]["channel"] == "3"
    assert "(hidden SSID)" in by_ssid


def test_parse_interfaces_filters_to_whitelisted_keys() -> None:
    fields = WirelessPlugin._parse_interfaces(INTERFACES_OUT)

    assert fields["name"] == "Wi-Fi"
    assert fields["signal"] == "72%"
    assert fields["receive rate (mbps)"] == "866.7"
    assert fields["transmit rate (mbps)"] == "866.7"
    assert fields["hosted network status"] == "Not available"
    # The "There is 1 interface on the system:" control line is dropped.
    assert "there is 1 interface on the system" not in fields
    assert len(fields) == 17


def test_parse_empty_output_yields_empty_structures() -> None:
    assert WirelessPlugin._parse_interfaces("") == {}
    assert WirelessPlugin._parse_networks("") == []
    assert WirelessPlugin._parse_profile_names("") == []


def test_parse_profile_names_all_and_current_user() -> None:
    names = WirelessPlugin._parse_profile_names(PROFILES_OUT)
    assert names == ["CoffeeSpot", "HomeNet", "SecretCorp"]
    # The "<None>" group-policy placeholder is not a profile.
    assert "<None>" not in names


def test_audit_network_notes_per_category() -> None:
    def net(auth: str, encryption: str,
            bssid: list[str] | None = None) -> dict[str, Any]:
        return {"ssid": "x", "bssid": bssid or [], "auth": auth,
                "encryption": encryption, "signal": "50%", "channel": "1",
                "radio": "802.11n"}

    assert WirelessPlugin._audit_network(
        net("Open", "None", ["aa:bb:cc:dd:ee:ff"])) == [
        "open / unencrypted network (high risk)"]
    assert WirelessPlugin._audit_network(
        net("WEP", "WEP", ["aa:bb:cc:dd:ee:ff"])) == [
        "WEP is obsolete and crackable within minutes"]
    assert WirelessPlugin._audit_network(
        net("WPA2-Enterprise", "CCMP", ["aa:bb:cc:dd:ee:ff"])) == [
        "Enterprise/802.1X: corporate credentials required"]
    # No BSSID at all: weak signal or a hidden network.
    assert WirelessPlugin._audit_network(
        net("WPA3-Personal", "GCMP")) == [
        "WPA2/3-Personal: safe from passive sniffing",
        "no BSSID visible (hidden network or weak signal)"]


# ------------------------------------------------------------ guardrails

def test_never_requests_stored_wifi_keys(ctx: ModuleContext) -> None:
    """`key=clear` must never appear in an argv, a finding, or the audit
    log — reading stored keys is local-secret extraction, out of scope."""
    runner = StubRunner()
    _plugin(runner=runner).run(["in-scope.test"], ctx)

    for argv in runner.calls:
        assert "key=clear" not in argv
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log UNION SELECT evidence FROM findings"
    ).fetchall()
    blobs = " ".join(r[0] for r in rows)
    assert "key=clear" not in blobs
    assert "Key Content" not in blobs


# ----------------------------------------------------------- failure modes

def test_netsh_timeout_is_handled(ctx: ModuleContext) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    out = _plugin(runner=boom).run(["in-scope.test"], ctx)

    assert "timed out" in out["results"][0]["error"]
    assert "wireless.timeout" in _audit_actions(ctx)
    assert ctx.evidence.findings_for("localhost") == []


def test_netsh_os_error_is_handled(ctx: ModuleContext) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise OSError("No such file or directory")

    out = _plugin(runner=boom).run(["in-scope.test"], ctx)

    assert "No such file or directory" in out["results"][0]["error"]
    assert "wireless.error" in _audit_actions(ctx)


def test_netsh_nonzero_returncode_is_handled(ctx: ModuleContext) -> None:
    plugin = _plugin(runner=StubRunner(
        returncode=1,
        stderr="The Wireless AutoConfig Service (wlansvc) is not running.\r\n"))
    out = plugin.run(["in-scope.test"], ctx)

    assert "exited with 1" in out["results"][0]["error"]
    detail = _audit_detail(ctx, "wireless.error")
    assert detail["returncode"] == 1
    assert "wlansvc" in detail["stderr"]


def test_unexpected_exception_is_contained(ctx: ModuleContext) -> None:
    """Any failure inside the survey becomes a per-run error entry and an
    audit row; nothing escapes run()."""
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise RuntimeError("netsh exploded")

    out = _plugin(runner=boom).run(["in-scope.test"], ctx)

    assert "netsh exploded" in out["results"][0]["error"]
    assert "wireless.error" in _audit_actions(ctx)
    assert out["module"] == "wireless"


# ---------------------------------------------------------------- config

def test_config_timeout_used_when_ctor_args_absent(ctx: ModuleContext) -> None:
    ctx.config.wireless_timeout_sec = 11
    runner = StubRunner()
    plugin = _plugin(runner=runner)
    plugin.run(["in-scope.test"], ctx)

    assert plugin.timeout_sec == 11
    assert runner.timeouts == [11, 11, 11]


def test_ctor_timeout_wins_over_config(ctx: ModuleContext) -> None:
    ctx.config.wireless_timeout_sec = 11
    runner = StubRunner()
    plugin = _plugin(runner=runner, timeout_sec=3)
    plugin.run(["in-scope.test"], ctx)

    assert plugin.timeout_sec == 3
    assert runner.timeouts == [3, 3, 3]


# ---------------------------------------------------------------- identity

def test_plugin_identity() -> None:
    plugin = WirelessPlugin()
    assert plugin.name == "wireless"
    assert plugin.risk_level == "passive"


def test_wireless_is_registered() -> None:
    from saber.core.registry import registry
    assert "wireless" in registry.names()
    assert registry.get("wireless").name == "wireless"
