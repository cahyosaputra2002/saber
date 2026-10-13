"""Capture plugin tests — hermetic: tshark is never spawned.

A stub runner answers the `tshark -D` interface listing with a canned sample and
writes a dummy pcap for the capture call, so interface selection, BPF filter
construction, argv shape, and evidence recording are asserted deterministically.
No packet ever leaves the process.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.capture import CapturePlugin
import saber.plugins.capture as capture_mod

# Real `tshark -D` shape on Windows: loopback first, then the physical NICs,
# then the dial-up/VMware adapters. The plugin must pick index 2 (the first
# real card), not the loopback and not a virtual one.
TSHARK_D = """\
tshark: The Npcap driver was loaded successfully.
1. \\Device\\NPF_Loopback (Loopback: Localhost)
2. \\Device\\NPF_{8C5C7B2A-3F1E-4D21} (Ethernet: Wi-Fi)
3. \\Device\\NPF_GenericDialupAdapter (Adapter for dial-up and VPN capture)
4. \\Device\\NPF_{B7E2F3A0-9C44-4A11} (Ethernet: Local Area Connection 2)
5. \\Device\\NPF_{A1B2C3D4} (VMware Virtual Ethernet Adapter)
"""

# Minimal `tshark -D` output: no usable interface at all.
TSHARK_D_EMPTY = """\
tshark: The Npcap driver was not found.
"""

DUMMY_PCAP = b"\xd4\xc3\xb2\xa1fake packet payload\n"


class StubRunner:
    """Records argv/timeouts. `-D` gets the canned interface list; a capture
    (`-w`) writes a dummy pcap so the evidence path is actually exercised.

    `payload=None` writes no file at all (binary vanished); `payload=b""`
    writes a zero-byte file (capture produced nothing).
    """

    def __init__(self, interfaces: str = TSHARK_D,
                 payload: bytes | None = DUMMY_PCAP,
                 returncode: int = 0, stderr: str = "") -> None:
        self.interfaces = interfaces
        self.payload = payload
        self.returncode = returncode
        self.stderr = stderr
        self.calls: list[list[str]] = []
        self.timeouts: list[int] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        if "-D" in argv:
            return subprocess.CompletedProcess(argv, 0, self.interfaces, "")
        if "-w" in argv and self.payload is not None:
            Path(argv[argv.index("-w") + 1]).write_bytes(self.payload)
        return subprocess.CompletedProcess(argv, self.returncode, "", self.stderr)


class NoCaptureRunner:
    """Tolerates `tshark -D` (interface probing happens before scope checks) but
    explodes on a real capture — for tests where nothing may be captured."""

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        if "-w" in argv:
            raise AssertionError("capture must not run in this test")
        return subprocess.CompletedProcess(argv, 0, TSHARK_D, "")


class ExplodingRunner:
    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError("runner must not be called in this test")


@pytest.fixture
def ctx(tmp_path):
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=["10.10.14.5"])
    dns = {"in-scope.test": ["10.10.14.10"]}

    def resolver(host: str) -> list[str]:
        # Known hostnames map to IPs; bare IPs and unknown hosts pass through
        # unchanged, exactly like ScopeGate._resolve. Scope still gates them.
        return dns.get(host, [host])

    gate = ScopeGate(scope, resolver=resolver)
    store = EvidenceStore(tmp_path / "t.db")
    yield ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())
    store.close()  # release the sqlite handle so Windows can clean tmp_path


@pytest.fixture
def fake_bin(tmp_path) -> str:
    """A real path on disk — find_binary only trusts explicit paths that exist."""
    exe = tmp_path / "tshark.exe"
    exe.write_bytes(b"fake")
    return str(exe)


@pytest.fixture
def outdir(tmp_path) -> str:
    return str(tmp_path / "captures")


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _audit_detail(ctx: ModuleContext, action: str) -> dict:
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action = ?", (action,)
    ).fetchall()
    assert rows, f"no audit row for action {action!r}"
    return json.loads(rows[0][0])


def _capture_call(runner: StubRunner) -> list[str]:
    """The argv of the actual capture (the call with -w), not `tshark -D`."""
    for argv in runner.calls:
        if "-w" in argv:
            return argv
    raise AssertionError("no capture call was made")


# ---------- interface selection ----------

def test_capture_parses_interfaces_picks_first_real_nic() -> None:
    assert CapturePlugin._parse_interfaces(TSHARK_D) == "2"


def test_capture_parses_interfaces_unparseable_output_is_none() -> None:
    assert CapturePlugin._parse_interfaces(TSHARK_D_EMPTY) is None


def test_capture_parses_interfaces_prefers_real_over_virtual() -> None:
    # Loopback and the VPN adapter come first; the single Ethernet card wins.
    sample = ("1. \\Device\\NPF_Loopback (Loopback: Localhost)\n"
              "2. \\Device\\NPF_TAP (VPN adapter)\n"
              "3. \\Device\\NPF_ETH (Ethernet)\n")
    assert CapturePlugin._parse_interfaces(sample) == "3"


def test_capture_interface_auto_selected_from_dash_d(ctx: ModuleContext, fake_bin: str,
                                                    outdir: str) -> None:
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    argv = _capture_call(runner)
    assert argv[argv.index("-i") + 1] == "2"  # first real NIC, not loopback
    assert "-D" in runner.calls[0]            # interface was probed
    assert _audit_detail(ctx, "interface.selected")["interface"] == "2"


def test_capture_explicit_interface_is_used(ctx: ModuleContext, fake_bin: str,
                                            outdir: str) -> None:
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, interface="eth0",
                           outdir=outdir, runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    argv = _capture_call(runner)
    assert argv[argv.index("-i") + 1] == "eth0"
    assert not any("-D" in call for call in runner.calls)  # no probe needed


def test_capture_interface_falls_back_when_dash_d_fails(ctx: ModuleContext, fake_bin: str,
                                                        outdir: str) -> None:
    # -D yields nothing usable: the fallback is tshark's first interface index.
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir,
                           runner=StubRunner(interfaces=TSHARK_D_EMPTY))
    out = plugin.run(["10.10.14.10"], ctx)

    assert out["results"][0]["pcap"] is not None
    assert _audit_detail(ctx, "interface.selected")["interface"] == "1"


# ---------- BPF filter ----------

def test_capture_builds_host_bpf_filter_from_resolved_ip(ctx: ModuleContext, fake_bin: str,
                                                         outdir: str) -> None:
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=runner)
    plugin.run(["in-scope.test"], ctx)  # resolves to 10.10.14.10

    argv = _capture_call(runner)
    assert argv[argv.index("-f") + 1] == "host 10.10.14.10"


def test_capture_filter_override_replaces_bpf(ctx: ModuleContext, fake_bin: str,
                                              outdir: str) -> None:
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, capture_filter="port 443",
                           outdir=outdir, runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    argv = _capture_call(runner)
    assert argv[argv.index("-f") + 1] == "port 443"


def test_capture_config_filter_used_when_not_explicit(ctx: ModuleContext, fake_bin: str,
                                                      outdir: str) -> None:
    ctx.config.capture_filter = "port 80"
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    argv = _capture_call(runner)
    assert argv[argv.index("-f") + 1] == "port 80"


def test_capture_explicit_filter_wins_over_config(ctx: ModuleContext, fake_bin: str,
                                                  outdir: str) -> None:
    ctx.config.capture_filter = "port 80"
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, capture_filter="port 443",
                           outdir=outdir, runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    argv = _capture_call(runner)
    assert argv[argv.index("-f") + 1] == "port 443"


# ---------- argv ----------

def test_capture_argv_has_duration_stop_condition(ctx: ModuleContext, fake_bin: str,
                                                  outdir: str) -> None:
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, duration_sec=10,
                           outdir=outdir, runner=runner)
    out = plugin.run(["10.10.14.10"], ctx)

    argv = _capture_call(runner)
    assert argv[argv.index("-a") + 1] == "duration:10"
    assert argv[argv.index("-w") + 1].endswith(".pcap")
    # tshark exits on its own after the duration; the timeout carries a margin.
    assert runner.timeouts[-1] == 10 + 30
    assert out["module"] == "capture"
    assert "capture.start" in _audit_actions(ctx)


def test_capture_duration_from_config_when_not_explicit(ctx: ModuleContext, fake_bin: str,
                                                        outdir: str) -> None:
    ctx.config.capture_duration_sec = 5
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    argv = _capture_call(runner)
    assert argv[argv.index("-a") + 1] == "duration:5"
    assert runner.timeouts[-1] == 5 + 30


# ---------- evidence ----------

def test_capture_records_finding_with_sha256(ctx: ModuleContext, fake_bin: str,
                                             outdir: str) -> None:
    runner = StubRunner()
    plugin = CapturePlugin(binary=fake_bin, duration_sec=10,
                           outdir=outdir, runner=runner)
    out = plugin.run(["10.10.14.10"], ctx)

    findings = ctx.evidence.findings_for("10.10.14.10")
    assert len(findings) == 1
    ev = findings[0]
    assert ev["module"] == "capture"
    assert ev["severity"] == "info"
    assert ev["title"].startswith("packet capture: 10.10.14.10-")
    assert ev["title"].endswith(".pcap")
    # sha256 of the pcap on disk, computed in chunks
    assert ev["evidence"]["sha256"] == hashlib.sha256(DUMMY_PCAP).hexdigest()
    assert ev["evidence"]["size_bytes"] == len(DUMMY_PCAP)
    assert ev["evidence"]["duration_sec"] == 10
    assert ev["evidence"]["filter"] == "host 10.10.14.10"
    # evidence is metadata only — packet contents never enter the store
    assert "payload" not in ev["evidence"]

    result = out["results"][0]
    assert result["sha256"] == hashlib.sha256(DUMMY_PCAP).hexdigest()
    assert Path(result["pcap"]).exists()
    assert "capture.done" in _audit_actions(ctx)


def test_capture_writes_pcap_under_relative_outdir(ctx: ModuleContext, fake_bin: str,
                                                   tmp_path, monkeypatch) -> None:
    # A relative outdir resolves against cwd (the project root in a real run).
    monkeypatch.chdir(tmp_path)
    plugin = CapturePlugin(binary=fake_bin, outdir="captures", runner=StubRunner())
    plugin.run(["10.10.14.10"], ctx)

    pcaps = list((tmp_path / "captures").glob("*.pcap"))
    assert len(pcaps) == 1
    assert pcaps[0].stat().st_size == len(DUMMY_PCAP)


def test_capture_empty_pcap_records_no_finding(ctx: ModuleContext, fake_bin: str,
                                               outdir: str) -> None:
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir,
                           runner=StubRunner(payload=b""))
    out = plugin.run(["10.10.14.10"], ctx)

    assert ctx.evidence.findings_for("10.10.14.10") == []
    assert out["results"][0]["error"] == "no packets captured"
    assert "capture.empty" in _audit_actions(ctx)


def test_capture_missing_pcap_records_no_finding(ctx: ModuleContext, fake_bin: str,
                                                 outdir: str) -> None:
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir,
                           runner=StubRunner(payload=None))
    out = plugin.run(["10.10.14.10"], ctx)

    assert ctx.evidence.findings_for("10.10.14.10") == []
    assert out["results"][0]["error"] == "no packets captured"


# ---------- guardrails ----------

def test_capture_dry_run_never_invokes_binary(ctx: ModuleContext, fake_bin: str,
                                              outdir: str) -> None:
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=ExplodingRunner())
    ctx.dry_run = True
    out = plugin.run(["10.10.14.10"], ctx)

    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["pcap"] is None
    assert ctx.evidence.findings_for("10.10.14.10") == []
    assert "capture.dry_run" in _audit_actions(ctx)


def test_capture_dry_run_reports_argv(ctx: ModuleContext, fake_bin: str,
                                      outdir: str) -> None:
    plugin = CapturePlugin(binary=fake_bin, interface="2", duration_sec=5,
                           outdir=outdir, runner=ExplodingRunner())
    ctx.dry_run = True
    plugin.run(["10.10.14.10"], ctx)

    argv = _audit_detail(ctx, "capture.dry_run")["would_run"]
    assert argv[0] == fake_bin
    assert argv[argv.index("-i") + 1] == "2"
    assert argv[argv.index("-a") + 1] == "duration:5"
    assert argv[argv.index("-f") + 1] == "host 10.10.14.10"


def test_capture_skips_out_of_scope(ctx: ModuleContext, fake_bin: str, outdir: str) -> None:
    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=NoCaptureRunner())
    out = plugin.run(["10.10.14.5"], ctx)  # denied host in an allowed range

    assert out["results"] == []
    assert "target.skipped" in _audit_actions(ctx)


def test_capture_missing_binary_reports_error(ctx: ModuleContext, monkeypatch) -> None:
    # Force resolution failure regardless of what this machine has on PATH.
    monkeypatch.setattr(capture_mod, "find_binary",
                        lambda name, binary=None, bundled=(): None)
    plugin = CapturePlugin(binary=None, runner=ExplodingRunner())
    out = plugin.run(["10.10.14.10"], ctx)

    assert out["error"] == "tshark binary not found"
    assert out["results"] == []
    assert "binary.missing" in _audit_actions(ctx)


# ---------- failure modes ----------

def test_capture_permission_error_is_actionable(ctx: ModuleContext, fake_bin: str,
                                                outdir: str) -> None:
    def boom(argv, timeout):
        raise PermissionError(13, "Access is denied")

    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=boom)
    out = plugin.run(["10.10.14.10"], ctx)

    err = out["results"][0]["error"]
    assert "capture requires administrator privileges" in err
    assert "capture.permission" in _audit_actions(ctx)


def test_capture_timeout_is_handled(ctx: ModuleContext, fake_bin: str, outdir: str) -> None:
    def boom(argv, timeout):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=boom)
    out = plugin.run(["10.10.14.10"], ctx)

    assert out["results"][0]["error"] == "timeout"
    assert "capture.timeout" in _audit_actions(ctx)


def test_capture_os_error_is_handled(ctx: ModuleContext, fake_bin: str, outdir: str) -> None:
    def boom(argv, timeout):
        raise OSError("No such file or directory")

    plugin = CapturePlugin(binary=fake_bin, outdir=outdir, runner=boom)
    out = plugin.run(["10.10.14.10"], ctx)

    assert "No such file or directory" in out["results"][0]["error"]
    assert "capture.error" in _audit_actions(ctx)


# ---------- registration ----------

def test_capture_is_registered() -> None:
    from saber.core.registry import registry
    assert "capture" in registry.names()
    assert registry.get("capture").name == "capture"
