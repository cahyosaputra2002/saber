"""Xray plugin tests — hermetic: xray is never spawned.

A stub runner answers subprocess calls with canned xray JSONL output, so
parsing, scope handling, and evidence recording are asserted deterministically.
No real binary runs and no packet leaves the process.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.binary import find_binary
from saber.core.config import GuardrailConfig
from saber.plugins.xray import XrayPlugin

# --- sample xray output ---------------------------------------------------

# Modern (nested) xray JSONL: two findings — a SQL injection and a baseline
# crawl entry. This is the shape current xray emits with --json-output -.
XRAY_MODERN = "\n".join([
    json.dumps({
        "create_time": "2026-10-12T10:00:00.5792143+08:00",
        "detail": {
            "addr": "http://in-scope.test/?id=1%27",
            "payload": "1'",
        },
        "plugin": "sqldet",
        "target": {
            "url": "http://in-scope.test/?id=1",
            "http_method": "GET",
            "param": {"key": "id", "position": "query", "value": "1"},
            "headers": {},
        },
        "finding": {
            "name": "SQL Injection (error based)",
            "desc": "SQL injection detected via an error-based technique.",
            "type": "default",
        },
    }),
    json.dumps({
        "create_time": "2026-10-12T10:00:01.5792143+08:00",
        "detail": {"addr": "http://in-scope.test/", "payload": ""},
        "plugin": "phantom",
        "target": {
            "url": "http://in-scope.test/",
            "http_method": "GET",
            "param": {},
            "headers": {},
        },
        "finding": {
            "name": "Crawl Baseline",
            "desc": "Baseline crawl record.",
            "type": "default",
        },
    }),
    "",  # trailing blank line must be tolerated
])

# Legacy (flat) xray 1.x JSONL: severity/url/affects live at the top level.
XRAY_LEGACY = "\n".join([
    json.dumps({
        "affects": "http://in-scope.test/login.php",
        "detail": {"addr": "http://in-scope.test/login.php",
                   "payload": "admin' OR 1=1--"},
        "plugin": "sqldet",
        "url": "http://in-scope.test/login.php",
        "severity": "high",
    }),
])

# A realistic stdout: xray prints an ASCII banner before the JSONL.
XRAY_WITH_BANNER = "\n".join([
    "___ ___  _  _  ___  ___    ___ ___ ",
    "| _ \\ _ \\| \\| |/ _ \\/ __|  / __| _ \\",
    "| \\_/ / (_) | .` | (_) \\__ \\ | (__|   /",
    "|_|_\\\\_\\\\___/|_|\\_\\\\___/|___/  \\___|_|_\\",
    "",
    XRAY_MODERN.splitlines()[0],
    "garbage that is not json at all",
    "[INFO] some progress line",
])


class StubRunner:
    def __init__(self, stdout: str = "", returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []
        self.timeouts: list[int] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        self.timeouts.append(timeout)
        return subprocess.CompletedProcess(
            argv, self.returncode, self.stdout, "")


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def fake_bin(monkeypatch) -> str:
    """Force binary resolution to a sentinel so no real xray is needed.
    tools/ ships no xray, so find_binary() would otherwise return None."""
    import saber.plugins.xray as xray_mod
    monkeypatch.setattr(xray_mod, "find_binary",
                        lambda *a, **k: "fake-xray")
    return "fake-xray"


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


# --- parsing ---------------------------------------------------------------

def test_xray_parses_modern_findings(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    res = out["results"][0]
    assert len(res["findings"]) == 2
    assert res["findings"][0]["plugin"] == "sqldet"
    assert res["findings"][0]["name"] == "SQL Injection (error based)"
    assert res["findings"][0]["url"] == "http://in-scope.test/?id=1"
    assert res["findings"][0]["method"] == "GET"
    assert res["findings"][0]["payload"] == "1'"


def test_xray_parses_legacy_findings(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_LEGACY)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    f = out["results"][0]["findings"][0]
    assert f["plugin"] == "sqldet"
    assert f["severity"] == "high"
    assert f["url"] == "http://in-scope.test/login.php"
    assert f["affects"] == "http://in-scope.test/login.php"
    assert f["payload"] == "admin' OR 1=1--"


def test_xray_maps_severity() -> None:
    def severity_of(raw_sev: str) -> str:
        return XrayPlugin._normalize({"plugin": "p", "name": "n",
                                      "severity": raw_sev})["severity"]

    assert severity_of("high") == "high"
    assert severity_of("medium") == "medium"
    assert severity_of("low") == "low"
    assert severity_of("info") == "info"
    assert severity_of("fatal") == "info"  # unknown level → info
    assert severity_of(None) == "info"     # missing level → info


def test_xray_skips_non_json_lines(ctx: ModuleContext, fake_bin) -> None:
    """The ASCII banner and stray progress lines must not corrupt parsing."""
    runner = StubRunner(XRAY_WITH_BANNER)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    findings = out["results"][0]["findings"]
    assert len(findings) == 1  # only the embedded JSONL line survived
    assert findings[0]["plugin"] == "sqldet"


def test_xray_empty_output_reports_zero_findings(ctx: ModuleContext,
                                                 fake_bin) -> None:
    runner = StubRunner("")  # clean target, nothing found
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []
    assert "xray.done" in _audit_actions(ctx)


def test_xray_records_findings_in_evidence(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    plugin.run(["in-scope.test"], ctx)
    stored = ctx.evidence.findings_for("in-scope.test")
    assert len(stored) == 2
    titles = [s["title"] for s in stored]
    assert "sqldet: SQL Injection (error based)" in titles
    assert "phantom: Crawl Baseline" in titles
    # severity lands in the store too, and the raw xray record is preserved
    assert stored[0]["severity"] == "info"  # modern xray carries no severity
    assert stored[0]["evidence"]["raw"]["plugin"] == "sqldet"


# --- argv / scheme ----------------------------------------------------------

def test_xray_keeps_existing_scheme(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    plugin.run(["http://in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[1:5] == ["webscan", "--url", "http://in-scope.test",
                         "--json-output"]


def test_xray_probes_scheme_for_bare_host(ctx: ModuleContext, fake_bin) -> None:
    """A bare host gets a scheme from the (injected) probe, never the wire."""
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", runner=runner,
                        scheme_probe=lambda host, ips: "http")
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--url") + 1] == "http://in-scope.test"
    assert "scheme.probe" in _audit_actions(ctx)


def test_xray_omits_plugins_flag_when_empty(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)  # default plugins
    plugin.run(["in-scope.test"], ctx)
    assert "--plugins" not in runner.calls[0]


def test_xray_passes_plugins_flag_when_set(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", plugins="sqldet,phantom",
                        runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--plugins") + 1] == "sqldet,phantom"


# --- guardrails ------------------------------------------------------------

def test_xray_dry_run_never_invokes_runner(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    ctx.dry_run = True
    out = plugin.run(["in-scope.test"], ctx)
    assert runner.calls == []  # zero subprocess invocations
    assert out["results"][0]["findings"] == []
    assert out["results"][0]["dry_run"] is True
    assert "xray.dry_run" in _audit_actions(ctx)


def test_xray_skips_out_of_scope(ctx: ModuleContext, fake_bin) -> None:
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", runner=runner)
    out = plugin.run(["evil.test"], ctx)  # not in allow list, unresolvable
    assert out["results"] == []
    assert runner.calls == []
    assert "target.skipped" in _audit_actions(ctx)


def test_xray_missing_binary_reports_error(ctx: ModuleContext,
                                           monkeypatch) -> None:
    import saber.plugins.xray as xray_mod
    monkeypatch.setattr(xray_mod, "find_binary", lambda *a, **k: None)
    plugin = XrayPlugin(binary=None)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["error"] == "xray binary not found"
    assert out["results"] == []
    assert "binary.missing" in _audit_actions(ctx)


def test_xray_timeout_is_handled(ctx: ModuleContext, fake_bin) -> None:
    def boom(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    plugin = XrayPlugin(binary="fake-xray", runner=boom)
    out = plugin.run(["in-scope.test"], ctx)
    assert out["results"][0]["error"] == "timeout"
    assert out["results"][0]["findings"] == []
    assert "xray.timeout" in _audit_actions(ctx)


def test_xray_os_error_is_handled(ctx: ModuleContext, fake_bin) -> None:
    def boom(argv, timeout):
        raise OSError("binary vanished")

    plugin = XrayPlugin(binary="fake-xray", runner=boom)
    out = plugin.run(["in-scope.test"], ctx)
    assert "binary vanished" in out["results"][0]["error"]
    assert "xray.error" in _audit_actions(ctx)


# --- config ----------------------------------------------------------------

def test_xray_applies_config(ctx: ModuleContext, fake_bin) -> None:
    """Unpinned parameters come from saber.yaml at run time."""
    ctx.config = GuardrailConfig(xray_binary="cfg-xray",
                                 xray_plugins="sqldet,phantom",
                                 xray_timeout_sec=99)
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(runner=runner)  # all defaults → config wins
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--plugins") + 1] == "sqldet,phantom"
    assert runner.timeouts[0] == 99


def test_xray_applies_config_binary(ctx: ModuleContext, monkeypatch) -> None:
    """xray_binary from saber.yaml reaches argv[0] — checked apart from the
    rest because the fake_bin fixture hides the resolved path."""
    import saber.plugins.xray as xray_mod
    monkeypatch.setattr(xray_mod, "find_binary",
                        lambda name, binary=None, bundled=(): binary)
    ctx.config = GuardrailConfig(xray_binary="cfg-xray")
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(runner=runner)  # default binary → config wins
    plugin.run(["in-scope.test"], ctx)
    assert runner.calls[0][0] == "cfg-xray"


def test_xray_explicit_args_win_over_config(ctx: ModuleContext, fake_bin) -> None:
    ctx.config = GuardrailConfig(xray_plugins="from-config",
                                 xray_timeout_sec=99)
    runner = StubRunner(XRAY_MODERN)
    plugin = XrayPlugin(binary="fake-xray", plugins="explicit",
                        timeout_sec=5, runner=runner)
    plugin.run(["in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--plugins") + 1] == "explicit"
    assert runner.timeouts[0] == 5


# --- binary resolution ------------------------------------------------------

def test_find_xray_explicit_path(tmp_path) -> None:
    fake = tmp_path / "xray.exe"
    fake.write_bytes(b"fake")
    assert find_binary("xray", str(fake)) == str(fake)


def test_find_xray_returns_none_when_missing(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("XRAY_BINARY", str(tmp_path / "nope.exe"))
    monkeypatch.setattr("shutil.which", lambda _: None)
    assert find_binary("xray", None,
                       bundled=("xray_windows_amd64.exe",)) is None
