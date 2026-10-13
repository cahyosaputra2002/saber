"""Nmap plugin tests — hermetic: nmap is never spawned.

A stub runner answers subprocess calls with canned nmap XML output, so XML
parsing, scope handling, argv construction, and evidence recording are asserted
deterministically. No packet ever leaves the process.
"""

from __future__ import annotations

import subprocess

import pytest

import saber.plugins.nmap as nmap_mod
from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.nmap import NmapPlugin

# Real nmap -oX - shape: two hosts (one with service versions, one without),
# a closed port, a hostname, and an OS match. Down hosts / malformed documents
# are covered by separate samples below.
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - -Pn -sT -F -T4 10.10.14.10" start="1700000000" version="7.94" xmloutputversion="1.05">
  <scaninfo type="connect" protocol="tcp" numservices="100"/>
  <verbose level="0"/>
  <host starttime="1700000000" endtime="1700000010">
    <status state="up" reason="user-set" reason_ttl="0"/>
    <address addr="10.10.14.10" addrtype="ipv4"/>
    <address addr="fe80::250:56ff:fe99:abcd" addrtype="ipv6"/>
    <hostnames>
      <hostname name="srv.in-scope.test" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack" reason_ttl="0"/>
        <service name="http" method="probed" conf="10" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack" reason_ttl="0"/>
        <service name="ssh" method="probed" conf="10" product="OpenSSH" version="8.2p1" extrainfo="Ubuntu Linux; protocol 2.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed" reason="conn-refused" reason_ttl="0"/>
        <service name="https" method="table" conf="3"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 3.2 - 4.9" accuracy="100" line="63050">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="3.X" accuracy="100"/>
      </osmatch>
    </os>
  </host>
  <host starttime="1700000000" endtime="1700000010">
    <status state="up" reason="user-set" reason_ttl="0"/>
    <address addr="10.10.14.11" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open" reason="syn-ack" reason_ttl="0"/>
        <service name="http-proxy" method="table" conf="3"/>
      </port>
    </ports>
  </host>
  <runstats><finished time="1700000010" timestr="..." elapsed="10.00" exit="success"/><hosts up="2" down="0" total="2"/></runstats>
</nmaprun>
"""

# No product/version anywhere → info severity only.
NMAP_XML_NO_VERSION = """<?xml version="1.0"?>
<nmaprun version="7.94">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="10.10.14.12" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="53">
        <state state="open" reason="syn-ack"/>
        <service name="domain" method="table" conf="3"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

# A host with no open ports at all → no finding, but still reported as a host.
NMAP_XML_ALL_CLOSED = """<?xml version="1.0"?>
<nmaprun version="7.94">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="10.10.14.13" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="filtered" reason="no-response"/></port>
    </ports>
  </host>
</nmaprun>
"""


class StubRunner:
    """Records argv and returns canned stdout. Raises if never expected."""

    def __init__(self, stdout: str = NMAP_XML, returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []
        self.timeouts: list[int] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        self.timeouts.append(timeout)
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, "")


class ExplodingRunner:
    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError("runner must not be called in this test")


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def fake_bin(tmp_path) -> str:
    """A real path on disk — find_binary only trusts explicit paths that exist."""
    exe = tmp_path / "nmap.exe"
    exe.write_bytes(b"fake")
    return str(exe)


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


# ---------- parsing ----------

def test_nmap_parses_open_ports_and_services(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=StubRunner())
    out = plugin.run(["in-scope.test"], ctx)
    assert out["module"] == "nmap"

    hosts = out["results"][0]["hosts"]
    assert len(hosts) == 2
    open_ports = hosts[0]["open_ports"]
    assert [p["port"] for p in open_ports] == [22, 80]  # sorted, 443 closed
    ssh = next(p for p in open_ports if p["port"] == 22)
    assert ssh["service"] == "ssh"
    assert ssh["product"] == "OpenSSH"
    assert ssh["version"] == "8.2p1"
    # full port list (all states) is kept in evidence
    assert [p["port"] for p in hosts[0]["ports"]] == [22, 80, 443]
    assert hosts[0]["ports"][2]["state"] == "closed"


def test_nmap_records_hostname_and_os(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=StubRunner())
    out = plugin.run(["in-scope.test"], ctx)
    host = out["results"][0]["hosts"][0]
    assert host["hostnames"] == ["srv.in-scope.test"]
    assert host["os"] == "Linux 3.2 - 4.9"
    assert host["address"] == "10.10.14.10"  # IPv4 preferred over IPv6


def test_nmap_version_detected_is_medium_severity(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=StubRunner())
    out = plugin.run(["in-scope.test"], ctx)
    sev = {f["address"]: f["severity"] for f in out["results"][0]["findings"]}
    assert sev["10.10.14.10"] == "medium"   # nginx/OpenSSH versions present
    assert sev["10.10.14.11"] == "info"     # service name only, no version


def test_nmap_no_version_is_info_severity(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=StubRunner(NMAP_XML_NO_VERSION))
    out = plugin.run(["in-scope.test"], ctx)
    findings = out["results"][0]["findings"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "info"
    assert findings[0]["open_ports"][0]["service"] == "domain"


def test_nmap_no_open_ports_records_no_finding(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=StubRunner(NMAP_XML_ALL_CLOSED))
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []
    assert len(out["results"][0]["hosts"]) == 1  # host still reported


def test_nmap_malformed_xml_is_skipped_gracefully(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=StubRunner("<nmaprun><host>"))
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []
    assert out["results"][0]["hosts"] == []
    assert "nmap.done" in _audit_actions(ctx)


# ---------- evidence ----------

def test_nmap_records_findings_in_evidence(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=StubRunner())
    plugin.run(["in-scope.test"], ctx)
    rows = ctx.evidence.findings_for("in-scope.test")
    assert len(rows) == 2  # one per responsive host
    assert all(r["module"] == "nmap" for r in rows)
    titles = " ".join(r["title"] for r in rows)
    assert "open port(s) on 10.10.14.10" in titles
    # evidence blob carries the full port list
    ev = next(r for r in rows if r["severity"] == "medium")
    assert ev["evidence"]["open_ports"][0]["port"] in (22, 80)


# ---------- guardrails ----------

def test_nmap_dry_run_never_invokes_binary(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=ExplodingRunner())
    ctx.dry_run = True
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert "nmap.dry_run" in _audit_actions(ctx)


def test_nmap_skips_out_of_scope(ctx: ModuleContext, fake_bin: str) -> None:
    plugin = NmapPlugin(binary=fake_bin, runner=ExplodingRunner())
    out = plugin.run(["evil.test"], ctx)  # not in allow list, unresolvable
    assert out["results"] == []
    assert "target.skipped" in _audit_actions(ctx)


def test_nmap_missing_binary_reports_error(ctx: ModuleContext) -> None:
    plugin = NmapPlugin(binary=None, runner=ExplodingRunner())
    orig = nmap_mod.find_binary
    nmap_mod.find_binary = lambda name, binary=None, bundled=(): None
    try:
        out = plugin.run(["in-scope.test"], ctx)
    finally:
        nmap_mod.find_binary = orig
    assert out["error"] == "nmap binary not found"
    assert out["results"] == []
    assert "binary.missing" in _audit_actions(ctx)


# ---------- argv ----------

def test_nmap_default_argv_shape(ctx: ModuleContext, fake_bin: str) -> None:
    runner = StubRunner()
    plugin = NmapPlugin(binary=fake_bin, runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[0] == fake_bin
    assert "-oX" in argv and "-" in argv      # XML to stdout
    assert "-Pn" in argv and "-sT" in argv and "-T4" in argv
    assert "-F" in argv                        # top-100 port spec
    assert argv[-1] == "in-scope.test"         # RHOSTS from scope decision
    assert "--max-rate" not in argv            # rate 0 → omitted


def test_nmap_extra_args_and_rate_in_argv(ctx: ModuleContext, fake_bin: str) -> None:
    runner = StubRunner()
    plugin = NmapPlugin(binary=fake_bin, extra_args=["--script", "banner"],
                        rate=1200, runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert "--max-rate" in argv
    assert argv[argv.index("--max-rate") + 1] == "1200"
    assert "--script" in argv and argv[argv.index("--script") + 1] == "banner"


def test_nmap_reads_config_when_not_explicit(ctx: ModuleContext, fake_bin: str) -> None:
    ctx.config.nmap_rate = 250
    ctx.config.nmap_extra_args = ["--top-ports", "1000"]
    ctx.config.nmap_timeout_sec = 45
    runner = StubRunner()
    plugin = NmapPlugin(binary=fake_bin, runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert "--max-rate" in argv and argv[argv.index("--max-rate") + 1] == "250"
    assert "--top-ports" in argv and argv[argv.index("--top-ports") + 1] == "1000"
    assert runner.timeouts[0] == 45   # nmap_timeout_sec applied when not explicit


def test_nmap_explicit_args_win_over_config(ctx: ModuleContext, fake_bin: str) -> None:
    ctx.config.nmap_rate = 250
    ctx.config.nmap_extra_args = ["--top-ports", "1000"]
    runner = StubRunner()
    plugin = NmapPlugin(binary=fake_bin, extra_args=["-A"], rate=500, runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--max-rate") + 1] == "500"
    assert "--top-ports" not in argv
    assert "-A" in argv


def test_nmap_explicit_timeout_wins_over_config(ctx: ModuleContext, fake_bin: str) -> None:
    ctx.config.nmap_timeout_sec = 45
    runner = StubRunner()
    plugin = NmapPlugin(binary=fake_bin, timeout_sec=180, runner=runner)
    plugin.run(["in-scope.test"], ctx)
    assert runner.timeouts[0] == 180


# ---------- failure modes ----------

def test_nmap_timeout_is_handled(ctx: ModuleContext, fake_bin: str) -> None:
    def boom(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    plugin = NmapPlugin(binary=fake_bin, runner=boom)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["error"] == "timeout"
    assert out["results"][0]["findings"] == []
    assert "nmap.timeout" in _audit_actions(ctx)


def test_nmap_os_error_is_handled(ctx: ModuleContext, fake_bin: str) -> None:
    def boom(argv, timeout):
        raise OSError("binary vanished")

    plugin = NmapPlugin(binary=fake_bin, runner=boom)
    out = plugin.run(["in-scope.test"], ctx)
    assert "binary vanished" in out["results"][0]["error"]
    assert "nmap.error" in _audit_actions(ctx)


def test_nmap_nonzero_returncode_still_parsed(ctx: ModuleContext, fake_bin: str) -> None:
    # nmap exits non-zero when some ports are filtered but XML is still valid.
    plugin = NmapPlugin(binary=fake_bin,
                        runner=StubRunner(NMAP_XML_NO_VERSION, returncode=1))
    out = plugin.run(["in-scope.test"], ctx)
    assert len(out["results"][0]["findings"]) == 1


# ---------- registration ----------

def test_nmap_is_registered() -> None:
    from saber.core.registry import registry
    assert "nmap" in registry.names()
    assert registry.get("nmap").name == "nmap"
