"""Nikto plugin tests — hermetic: nikto is never spawned, no socket is opened.

A stub runner answers subprocess calls with canned nikto JSON output, so
parsing, scope handling, scheme probing, and evidence recording are asserted
deterministically. Binary resolution is pinned to fake files under tmp_path
and the scheme probe is injected, so no real tool, Perl interpreter, or
network connection is ever involved.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins import nikto as nikto_module
from saber.plugins.nikto import NiktoPlugin

# One host, four items — mirrors upstream nikto's JSON report shape:
# {"host", "ip", "port", "banner", "vulnerabilities": [...]}.
# Severities cover every extraction path: itemseverity (high/medium), a label
# embedded in msg ([low]), and no severity at all (-> info).
NIKTO_OUTPUT = json.dumps({
    "host": "in-scope.test",
    "ip": "10.10.14.10",
    "port": "80",
    "banner": "Apache/2.4.41 (Unix) OpenSSL/1.1.1c PHP/7.4.0",
    "vulnerabilities": [
        {"id": "000001", "references": "CVE-2021-41773,OSVDB-383",
         "method": "GET", "url": "/icons/",
         "msg": "/icons/: Directory indexing found."},
        {"id": "000002", "itemseverity": "high",
         "msg": "Server may leak inodes via ETags, header found with file /, "
                "inode: 1234, size: 5678"},
        {"id": "000003", "itemseverity": "medium",
         "msg": "/admin/: Administration interface found, maybe credentials."},
        {"id": "000004",
         "msg": "[low] /config.php.bak: Sensitive backup file found."},
    ],
}, indent=2)

# Newer nikto prints an ARRAY of host objects rather than one bare object.
NIKTO_ARRAY_OUTPUT = json.dumps([
    {"host": "in-scope.test", "ip": "10.10.14.10", "port": "80",
     "banner": "Apache/2.4.41",
     "vulnerabilities": [{"id": "000010", "itemseverity": "high",
                          "msg": "/icons/: Directory indexing found."}]},
    {"host": "in-scope.test", "ip": "10.10.14.10", "port": "443",
     "server_banner": "Apache/2.4.41 (TLS)",
     "vulnerabilities": [{"id": "000011", "itemseverity": "low",
                          "msg": "Server may leak inodes via ETags."},
                         {"id": "000012",
                          "msg": "Retrieved x-powered-by header: PHP/7.4.0"}]},
])

# Nikto progress/banner lines contain no JSON at all.
NIKTO_BANNER = "\n".join([
    "- Nikto v2.5.0",
    "+ Target IP:          10.10.14.10",
    "+ Target Hostname:    in-scope.test",
    "+ Target Port:        80",
    "+ Start Time:         2026-10-12 22:00:00 (GMT0)",
    "+ Server:             Apache/2.4.41 (Unix)",
    "+ End Time:           2026-10-12 22:01:00 (GMT0) (60 seconds)",
    "",
])


class StubRunner:
    def __init__(self, stdout: str = NIKTO_OUTPUT, returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        return subprocess.CompletedProcess(
            argv, self.returncode, self.stdout, "")


def _explode(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
    raise AssertionError("runner must not be invoked in this test")


def _fake_binary(tmp_path, name: str = "nikto.exe") -> str:
    fake = tmp_path / name
    fake.write_bytes(b"fake")
    return str(fake)


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def make_plugin(tmp_path):
    """Build a NiktoPlugin pinned to a fake binary and a hermetic scheme probe.

    Tests override either when they assert on it; the defaults keep the rest
    of the suite off the network and away from any real binary.
    """
    def _make(**kwargs):
        kwargs.setdefault("binary", _fake_binary(tmp_path))
        kwargs.setdefault("scheme_probe", lambda host, ips: "https")
        return NiktoPlugin(**kwargs)
    return _make


# ---------- parsing ----------

def test_nikto_parses_findings(ctx: ModuleContext, make_plugin) -> None:
    runner = StubRunner()
    plugin = make_plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    res = out["results"][0]
    assert len(res["findings"]) == 4
    assert res["findings"][0]["msg"] == "/icons/: Directory indexing found."
    assert res["findings"][0]["url"] == "/icons/"
    assert res["findings"][0]["method"] == "GET"
    # host-level metadata rides along in each finding
    assert res["findings"][0]["host"] == "in-scope.test"
    assert res["findings"][0]["ip"] == "10.10.14.10"
    assert res["banner"] == "Apache/2.4.41 (Unix) OpenSSL/1.1.1c PHP/7.4.0"


def test_nikto_maps_severity(ctx: ModuleContext, make_plugin) -> None:
    runner = StubRunner()
    plugin = make_plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    severities = [f["severity"] for f in out["results"][0]["findings"]]
    # info (no severity) | high (itemseverity) | medium (itemseverity) | low (msg)
    assert severities == ["info", "high", "medium", "low"]


def test_nikto_parses_array_of_hosts(ctx: ModuleContext, make_plugin) -> None:
    """Newer nikto emits an array of host objects; every host's items count."""
    runner = StubRunner(stdout=NIKTO_ARRAY_OUTPUT)
    plugin = make_plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    findings = out["results"][0]["findings"]
    assert len(findings) == 3
    assert [f["id"] for f in findings] == ["000010", "000011", "000012"]
    assert findings[0]["port"] == "80"
    assert findings[1]["port"] == "443"


def test_nikto_parses_json_after_banner(ctx: ModuleContext, make_plugin) -> None:
    """Banner/log lines printed before the JSON document are skipped."""
    runner = StubRunner(stdout=NIKTO_BANNER + "\n" + NIKTO_OUTPUT)
    plugin = make_plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    assert len(out["results"][0]["findings"]) == 4


def test_nikto_banner_only_yields_no_findings(ctx: ModuleContext, make_plugin) -> None:
    """Non-JSON output is tolerated, not fatal: 0 findings, no crash."""
    runner = StubRunner(stdout=NIKTO_BANNER)
    plugin = make_plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []
    assert "error" not in out
    assert "nikto.done" in _audit_actions(ctx)


def test_nikto_empty_output_yields_no_findings(ctx: ModuleContext, make_plugin) -> None:
    runner = StubRunner(stdout="")
    plugin = make_plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []


# ---------- evidence ----------

def test_nikto_records_findings_in_evidence(ctx: ModuleContext, make_plugin) -> None:
    runner = StubRunner()
    plugin = make_plugin(runner=runner)
    plugin.run(["in-scope.test"], ctx)
    rows = ctx.evidence.findings_for("in-scope.test")
    assert len(rows) == 4
    assert all(r["module"] == "nikto" for r in rows)
    assert any(r["severity"] == "high" for r in rows)
    # each evidence blob carries the raw nikto item for chain of custody
    assert rows[0]["evidence"]["raw"]["id"] == "000001"


# ---------- argv / binary resolution ----------

def test_nikto_native_executable_runs_directly(ctx: ModuleContext, tmp_path,
                                              make_plugin) -> None:
    runner = StubRunner()
    plugin = make_plugin(binary=_fake_binary(tmp_path, "nikto.exe"), runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[0].endswith("nikto.exe")
    assert "perl" not in argv
    assert "-nointeractive" in argv
    assert argv[argv.index("-Format") + 1] == "json"


def test_nikto_pl_runs_via_perl(ctx: ModuleContext, tmp_path, monkeypatch,
                               make_plugin) -> None:
    """A resolved .pl script is executed through the Perl interpreter."""
    monkeypatch.setattr(nikto_module.shutil, "which",
                        lambda name: "/usr/bin/perl")
    runner = StubRunner()
    plugin = make_plugin(binary=_fake_binary(tmp_path, "nikto.pl"), runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[0] == "/usr/bin/perl"
    assert any(a.endswith("nikto.pl") for a in argv)
    assert argv[argv.index("-h") + 1] == "in-scope.test"


def test_nikto_pl_requires_perl(ctx: ModuleContext, tmp_path, monkeypatch) -> None:
    """A .pl nikto with no Perl on the box fails fast and actionably."""
    monkeypatch.setattr(nikto_module.shutil, "which", lambda name: None)
    plugin = NiktoPlugin(binary=_fake_binary(tmp_path, "nikto.pl"),
                         scheme_probe=lambda host, ips: "https",
                         runner=_explode)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["error"] == "perl interpreter required to run nikto"
    assert out["results"] == []
    assert "perl.missing" in _audit_actions(ctx)


def test_nikto_missing_binary_reports_error(ctx: ModuleContext, monkeypatch) -> None:
    monkeypatch.setattr(nikto_module, "find_binary", lambda *a, **k: None)
    plugin = NiktoPlugin(binary=None, runner=StubRunner())
    out = plugin.run(["in-scope.test"], ctx)
    assert out["error"] == "nikto binary not found"
    assert out["results"] == []
    assert "binary.missing" in _audit_actions(ctx)


# ---------- scope / dry run ----------

def test_nikto_skips_out_of_scope(ctx: ModuleContext, make_plugin) -> None:
    runner = StubRunner()
    plugin = make_plugin(runner=runner)
    out = plugin.run(["out-of-scope.test"], ctx)
    assert runner.calls == []
    assert out["results"] == []
    assert "target.skipped" in _audit_actions(ctx)


def test_nikto_dry_run_never_invokes_binary(ctx: ModuleContext, make_plugin) -> None:
    ctx.dry_run = True
    plugin = make_plugin(runner=_explode)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    actions = _audit_actions(ctx)
    assert "nikto.dry_run" in actions
    detail = json.loads(ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='nikto.dry_run'"
    ).fetchone()[0])
    assert detail["would_run"][0].endswith("nikto.exe")


# ---------- target endpoint selection ----------

def test_nikto_probes_scheme_https_for_bare_host(ctx: ModuleContext, make_plugin) -> None:
    """A bare host whose 443 speaks TLS is scanned over https (port 443)."""
    runner = StubRunner()
    plugin = make_plugin(runner=runner, scheme_probe=lambda host, ips: "https")
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-h") + 1] == "in-scope.test"
    assert argv[argv.index("-p") + 1] == "443"
    assert "scheme.probe" in _audit_actions(ctx)


def test_nikto_probes_scheme_http_for_bare_host(ctx: ModuleContext, make_plugin) -> None:
    """A bare host with no TLS but an open 80 is scanned over http (port 80)."""
    runner = StubRunner()
    plugin = make_plugin(runner=runner, scheme_probe=lambda host, ips: "http")
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-p") + 1] == "80"


def test_nikto_keeps_existing_scheme_and_port(ctx: ModuleContext, make_plugin) -> None:
    """A target that already names a scheme/port is used verbatim — no probe."""
    runner = StubRunner()
    plugin = make_plugin(runner=runner, scheme_probe=lambda host, ips: "https")
    plugin.run(["http://in-scope.test:8080"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-h") + 1] == "in-scope.test"
    assert argv[argv.index("-p") + 1] == "8080"
    assert "scheme.probe" not in _audit_actions(ctx)


def test_nikto_honours_explicit_port_on_bare_host(ctx: ModuleContext, make_plugin) -> None:
    """in-scope.test:8443 has an explicit port — it is used as-is (no probe)."""
    runner = StubRunner()
    plugin = make_plugin(runner=runner, scheme_probe=lambda host, ips: "http")
    plugin.run(["in-scope.test:8443"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-p") + 1] == "8443"
    assert "scheme.probe" not in _audit_actions(ctx)


# ---------- config ----------

def test_nikto_reads_config_when_not_explicit(ctx: ModuleContext, make_plugin) -> None:
    ctx.config.nikto_tuning = "123"
    ctx.config.nikto_timeout_sec = 45
    runner = StubRunner()
    plugin = make_plugin(runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-Tuning") + 1] == "123"
    assert argv[argv.index("-maxtime") + 1] == "45"


def test_nikto_explicit_args_win_over_config(ctx: ModuleContext, make_plugin) -> None:
    ctx.config.nikto_tuning = "123"
    runner = StubRunner()
    plugin = make_plugin(tuning="9", runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-Tuning") + 1] == "9"


# ---------- error handling ----------

def test_nikto_timeout_is_handled(ctx: ModuleContext, make_plugin) -> None:
    def boom(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    plugin = make_plugin(runner=boom)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["error"] == "timeout"
    assert out["results"][0]["findings"] == []
    assert "nikto.timeout" in _audit_actions(ctx)


def test_nikto_os_error_is_handled(ctx: ModuleContext, make_plugin) -> None:
    def boom(argv, timeout):
        raise OSError("binary vanished")

    plugin = make_plugin(runner=boom)
    out = plugin.run(["in-scope.test"], ctx)
    assert "binary vanished" in out["results"][0]["error"]
    assert out["results"][0]["findings"] == []
    assert "nikto.error" in _audit_actions(ctx)


def test_nikto_nonzero_returncode_still_parses(ctx: ModuleContext, make_plugin) -> None:
    """Nikto exits non-zero when it finds problems; the JSON is still valid."""
    runner = StubRunner(returncode=1)
    plugin = make_plugin(runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    assert len(out["results"][0]["findings"]) == 4
    assert out["results"][0]["returncode"] == 1
