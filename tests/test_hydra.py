"""Hydra plugin tests — hermetic: hydra is never spawned.

A stub runner answers subprocess calls with canned hydra stdout, so hit
parsing, scope handling, argv construction (the -e nsr / -f safety flags),
wordlist truncation and evidence redaction are asserted deterministically.
No packet ever leaves the process.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.hydra import HydraPlugin

# Real hydra output shape. The second line is a *failed* guess: hydra prints
# the login:/password: shape for attempts too, and marks them so we must not
# treat them as credentials.
HYDRA_HITS = """Hydra v9.5 (c) 2025 by van Hauser/THC & David Maciejak
[DATA] max 3 tasks per 1 server
[ATTEMPT] target 10.10.14.10 - login root - pass [AUTHENTICATION FAILED]
[22][ssh] host: 10.10.14.10 login: root password: hunter2
[STATUS] 3.00 tries/min
[22][ssh] host: 10.10.14.10 login: admin password: [AUTHENTICATION FAILED]
"""

HYDRA_EMPTY = """Hydra v9.5 (c) 2025 by van Hauser/THC & David Maciejak
[ERROR] could not connect to target 10.10.14.10:22
"""

HYDRA_TWO_HITS = """[22][ssh] host: 10.10.14.10 login: root password: hunter2
[22][ssh] host: 10.10.14.10 login: admin password: admin123
"""


class StubRunner:
    """Records argv and returns canned stdout."""

    def __init__(self, stdout: str = HYDRA_HITS, returncode: int = 0):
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
    dns = {"in-scope.test": ["10.10.14.10"]}
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def fake_bin(tmp_path) -> str:
    """A real path on disk — find_binary only trusts explicit paths that exist."""
    exe = tmp_path / "hydra.exe"
    exe.write_bytes(b"fake")
    return str(exe)

@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}

    def resolve(host: str) -> list[str]:
        # a literal in-scope IP resolves to itself
        if dns.get(host):
            return dns[host]
        return [host] if host.count(".") == 3 and host.replace(".", "").isdigit() else []

    gate = ScopeGate(scope, resolver=resolve)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def _audit(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _findings(ctx: ModuleContext) -> list:
    return ctx.evidence._conn.execute("SELECT title, evidence FROM findings").fetchall()


# ---------- parsing ----------

def test_hits_parsed_and_password_redacted(ctx, fake_bin) -> None:
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", runner=StubRunner())
    out = plugin.run(["10.10.14.10"], ctx)

    hits = out["results"][0]["findings"]
    assert len(hits) == 1
    hit = hits[0]
    assert hit["login"] == "root"
    assert hit["service"] == "ssh"
    assert hit["redacted"] is True
    # plaintext never lands in evidence or results
    assert "hunter2" not in str(hit)
    assert "hunter2" not in str(_findings(ctx))
    assert hit["password_sha256"] and hit["password_sha256"] != "hunter2"


def test_authentication_failed_lines_are_not_credentials(ctx, fake_bin) -> None:
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", runner=StubRunner())
    out = plugin.run(["10.10.14.10"], ctx)
    # two [AUTHENTICATION FAILED] lines in the sample, one real hit
    assert len(out["results"][0]["findings"]) == 1


def test_no_hits_returns_no_findings(ctx, fake_bin) -> None:
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root",
                         runner=StubRunner(stdout=HYDRA_EMPTY, returncode=1))
    out = plugin.run(["10.10.14.10"], ctx)
    assert out["results"][0]["findings"] == []
    assert out["results"][0]["error"]


# ---------- argv safety flags ----------

def test_argv_has_nsr_and_stop_on_first(ctx, fake_bin) -> None:
    runner = StubRunner()
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    assert runner.calls, "hydra must be invoked once for the nsr stage"
    argv = runner.calls[0]
    assert "-e" in argv and argv[argv.index("-e") + 1] == "nsr"
    assert "-f" in argv          # stop on first valid credential
    assert "-l" in argv          # a login is mandatory with -e nsr
    assert "10.10.14.10" in argv
    assert "ssh" in argv or argv[1] == "10.10.14.10"


def test_service_and_port_parsed_from_url(ctx, fake_bin) -> None:
    runner = StubRunner()
    plugin = HydraPlugin(binary=fake_bin, runner=runner)
    plugin.run(["hydra://ssh:22@10.10.14.10"], ctx)

    argv = runner.calls[0]
    assert "ssh" in argv
    assert "10.10.14.10:22" in argv


def test_dry_run_never_spawns_hydra(ctx, fake_bin) -> None:
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root",
                         runner=ExplodingRunner())
    ctx.dry_run = True
    out = plugin.run(["10.10.14.10"], ctx)

    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert "hydra.dry_run" in _audit(ctx)


def test_dry_run_reports_budget(ctx, fake_bin, tmp_path) -> None:
    wl = tmp_path / "pw.txt"
    wl.write_text("a\nb\nc\n")
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", wordlist=str(wl),
                         runner=ExplodingRunner())
    ctx.dry_run = True
    out = plugin.run(["10.10.14.10"], ctx)

    res = out["results"][0]
    # 3 (nsr) + 1 user * 3 wordlist entries
    assert res["max_attempts"] == 3 + 3
    assert res["stage"] == "wordlist"


# ---------- scope + safety ----------

def test_out_of_scope_target_skipped(ctx, fake_bin) -> None:
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root",
                         runner=ExplodingRunner())
    out = plugin.run(["evil.test"], ctx)

    assert out["results"] == []
    assert "target.skipped" in _audit(ctx)


def test_missing_binary_is_reported(ctx, tmp_path, monkeypatch) -> None:
    # The bundled WSL bridge exists on disk, so "cannot resolve" must be
    # forced — the same trick the sqlmap tests use for their binary.
    monkeypatch.setattr("saber.plugins.hydra.find_binary",
                        lambda *a, **k: None)
    plugin = HydraPlugin(binary=str(tmp_path / "nope.exe"),
                         runner=ExplodingRunner())
    out = plugin.run(["10.10.14.10"], ctx)

    assert out["error"] == "hydra binary not found"
    assert "binary.missing" in _audit(ctx)


def test_wordlist_truncated_to_max_attempts(ctx, fake_bin, tmp_path) -> None:
    wl = tmp_path / "pw.txt"
    wl.write_text("\n".join(f"pw{i}" for i in range(10)) + "\n")
    runner = StubRunner(stdout=HYDRA_EMPTY, returncode=1)
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", wordlist=str(wl),
                         max_attempts=4, runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    # stage 1 (nsr) then stage 2 (wordlist): the wordlist stage reads a
    # truncated file, so only 4 guesses are possible there.
    import os
    wl_args = [a for a in runner.calls[1]
               if os.path.basename(a).startswith("saber-hydra-wl-")]
    assert wl_args, "stage 2 must point at the truncated wordlist"
    with open(wl_args[0], encoding="utf-8") as fh:
        assert sum(1 for _ in fh) == 4


def test_wordlist_stage_skipped_after_hit(ctx, fake_bin, tmp_path) -> None:
    wl = tmp_path / "pw.txt"
    wl.write_text("a\nb\n")
    runner = StubRunner(stdout=HYDRA_HITS)   # stage 1 already finds a credential
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", wordlist=str(wl),
                         runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    assert len(runner.calls) == 1, "no wordlist stage once -e nsr succeeds"


def test_lockout_ports_skip_wordlist_stage(ctx, fake_bin, tmp_path) -> None:
    wl = tmp_path / "pw.txt"
    wl.write_text("a\nb\n")
    runner = StubRunner(stdout=HYDRA_EMPTY, returncode=1)
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", wordlist=str(wl),
                         runner=runner)
    plugin.run(["hydra://smb:445@10.10.14.10"], ctx)

    assert len(runner.calls) == 1, "wordlist stage must not run on 445"
    assert "hydra.lockout_skip" in _audit(ctx)


def test_timeout_is_recorded(ctx, fake_bin) -> None:
    class TimeoutRunner:
        def __call__(self, argv, timeout):
            raise subprocess.TimeoutExpired(argv, timeout)

    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", runner=TimeoutRunner())
    out = plugin.run(["10.10.14.10"], ctx)

    assert out["results"][0]["error"] == "timeout"
    assert "hydra.timeout" in _audit(ctx)


def test_severity_is_critical(ctx, fake_bin) -> None:
    plugin = HydraPlugin(binary=fake_bin, service="ssh", login="root", runner=StubRunner())
    plugin.run(["10.10.14.10"], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT severity, title FROM findings").fetchall()
    assert rows
    assert all(r[0] == "critical" for r in rows)


# ---------- WSL bridge (Windows story for hydra) ----------

@pytest.fixture
def wsl_bin(tmp_path) -> str:
    """A hydra_wsl.py stand-in on disk — the plugin must run it via python."""
    exe = tmp_path / "hydra_wsl.py"
    exe.write_text("# fake bridge, never executed\n", encoding="utf-8")
    return str(exe)


WSL_BRIDGE = Path(__file__).resolve().parents[1] / "tools" / "hydra" / "hydra_wsl.py"


def test_wsl_bridge_runs_via_interpreter(ctx, wsl_bin) -> None:
    """A `*_wsl.py` binary is executed with the current interpreter —
    sqlmap.py gets the same treatment in its plugin."""
    runner = StubRunner()
    plugin = HydraPlugin(binary=wsl_bin, service="ssh", login="root", runner=runner)
    plugin.run(["10.10.14.10"], ctx)

    argv = runner.calls[0]
    assert argv[0] == sys.executable
    assert argv[1] == wsl_bin
    # everything behind the bridge is ordinary hydra argv, unchanged
    assert argv[argv.index("-e") + 1] == "nsr"
    assert "10.10.14.10" in argv


def test_committed_wsl_bridge_translates_paths() -> None:
    """The shipped bridge exists and maps Windows paths to their /mnt form.

    If this fails, tools/hydra/hydra_wsl.py was deleted or the path mapping
    changed shape — hydra in WSL would then read wordlists that do not exist.
    """
    assert WSL_BRIDGE.exists(), "tools/hydra/hydra_wsl.py is missing"
    spec = importlib.util.spec_from_file_location("hydra_wsl", WSL_BRIDGE)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    assert mod.to_wsl_path("C:\\Users\\x\\wl.txt") == "/mnt/c/Users/x/wl.txt"
    assert mod.to_wsl_path("C:/Users/x/wl.txt") == "/mnt/c/Users/x/wl.txt"
    assert mod.to_wsl_path("/usr/share/wordlists/x") == "/usr/share/wordlists/x"
    assert mod.to_wsl_path("ssh") == "ssh"
