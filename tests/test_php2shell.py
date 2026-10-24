"""Php2shell plugin tests — hermetic: php2shell is never spawned.

A stub runner answers subprocess calls the way the real toolkit does: it writes
the --json report to the path requested in argv and returns the summary stdout,
so report parsing, refusal handling, argv building, and evidence recording are
asserted deterministically. No binary runs and no traffic leaves the process.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.php2shell import Php2shellPlugin

IN_SCOPE = "http://in-scope.test/index.php"

# One successful chain: detection sees a vulnerable 8.4.26, preflight is READY,
# and the proof command returned process identity.
SUCCESS_STDOUT = """\
URL      : http://in-scope.test/index.php
verdict  : vulnerable — 8.4.26 < fix-floor 8.4.27
skor     : 82/90  (READY)

akan jalan: php2shell exploit chain -u http://in-scope.test/index.php -c 'id'

  -> http://in-scope.test/index.php  cmd='id'
     [*] field 'big' = 16 MB
     stage 1: heap leak (percobaan 1/3)
     chunk base = 0x7f8a2c000b10
     stage 2: libphp leak (percobaan 1/3)
     libphp base = 0x7f8a28000000
     stage 3: HTDATA=0x... ZIF=0x...
     PROOF (24.5s): uid=33(www-data) gid=33(www-data) groups=33(www-data)

proof : uid=33(www-data) gid=33(www-data) groups=33(www-data)
error : -
json: /tmp/saber-php2shell-xyz/report.json
"""

# Preflight refused the target (no --force): the tool exits 1 BEFORE writing
# the JSON report, so the only signal is the stdout summary.
REFUSED_STDOUT = """\
URL      : http://in-scope.test/index.php
verdict  : patched — 8.4.27 >= fix-floor 8.4.27
skor     : 21/90  (TIDAK SIAP)

DITOLAK — target tidak memenuhi pra-syarat; pakai --force untuk memaksa
batal    : tidak ada yang dikirim ke http://in-scope.test/index.php
kurang   : upload_progress mati, worker reuse tidak terlihat
"""

# Chain fired but never got a proof channel: report IS written, success false.
BLIND_STDOUT = """\
URL      : http://in-scope.test/index.php
verdict  : vulnerable — 8.4.26 < fix-floor 8.4.27
skor     : 82/90  (READY)

akan jalan: php2shell exploit chain -u http://in-scope.test/index.php -c 'id'

  -> http://in-scope.test/index.php  cmd='id'
proof : -
error : BLIND — perintah terkirim, tapi tidak ada kanal bukti
"""


def _record(success: bool = True, error: str = "", php_version: str = "8.4.26",
            verdict: str = "vulnerable", ready: bool = True,
            score: int = 82) -> dict:
    return {
        "url": IN_SCOPE,
        "detect": {
            "url": IN_SCOPE, "reachable": True, "status": 200,
            "server": "Apache/2.4.62 (Debian)", "php_version": php_version,
            "branch": "8.4", "verdict": verdict, "fix_floor": "8.4.27",
            "reason": "8.4.26 < fix-floor 8.4.27",
            "upload_progress": "on", "display_errors": "off",
            "patched_but_bypassable": False,
            "signals": ["x-powered-by: PHP/8.4.26"], "error": "",
        },
        "preflight": {
            "url": IN_SCOPE, "score": score, "max_score": 90, "ready": ready,
            "support": {"level": "rce", "text": "chain proven on this build"},
            "checks": {}, "blockers": [], "notes": [],
        },
        "exploit": {
            "url": IN_SCOPE, "cmd": "id", "returncode": 0 if success else 1,
            "success": success,
            "proof": "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
                     if success else "",
            "error": error, "argv": ["CVE-2026-109619", "bookworm"],
            "duration": 24.5,
            "stdout_tail": "uid=33(www-data)", "stderr_tail": "",
        },
    }


class StubRunner:
    """Mimic `php2shell exploit --json P` -- write the report, echo stdout."""

    def __init__(self, record: dict | None = _record(),
                 stdout: str = SUCCESS_STDOUT, returncode: int = 0):
        self.record = record
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        # The real tool writes the report at the --json path before exiting;
        # record=None models the refusal path where no report is written.
        if self.record is not None:
            idx = argv.index("--json")
            Path(argv[idx + 1]).write_text(
                json.dumps({"meta": {"mode": "exploit"}, "count": 1,
                            "results": [self.record]}),
                encoding="utf-8")
        return subprocess.CompletedProcess(argv, self.returncode,
                                           self.stdout, "")


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def script_path(tmp_path) -> str:
    """A fake php2shell.py that exists on disk so find_binary resolves it."""
    path = tmp_path / "php2shell.py"
    path.write_text("#!/usr/bin/env python\n# fake php2shell, never executed\n",
                    encoding="utf-8")
    return str(path)


def audit_rows(ctx: ModuleContext) -> list[tuple[str, str]]:
    return ctx.evidence._conn.execute(
        "SELECT action, detail FROM audit_log").fetchall()


def _flag_value(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


# ---------- parsing / findings ----------

def test_php2shell_success_records_critical_and_info_findings(
        ctx: ModuleContext, script_path: str) -> None:
    out = Php2shellPlugin(binary=script_path, runner=StubRunner()).run([IN_SCOPE], ctx)
    res = out["results"][0]
    assert res["findings"]
    proof_ev = res["findings"][0]
    assert proof_ev["proof"] == "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
    assert proof_ev["cmd"] == "id"
    assert proof_ev["cve"] == "CVE-2026-109619"
    assert proof_ev["php_version"] == "8.4.26"
    assert "error" not in res
    assert len(res["info"]) == 1
    assert res["info"][0]["title"] == "php2shell: PHP 8.4.26 (vulnerable)"
    rows = ctx.evidence.findings_for(IN_SCOPE)
    assert sorted(r["severity"] for r in rows) == ["critical", "info"]
    assert any(r["module"] == "php2shell" for r in rows)


def test_php2shell_chain_failure_reports_error_but_keeps_intel(
        ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner(record=_record(success=False,
                                       error="HEAP_LEAK_FAILED"),
                        stdout=BLIND_STDOUT, returncode=1)
    out = Php2shellPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    res = out["results"][0]
    assert res["findings"] == []
    assert res["error"] == "HEAP_LEAK_FAILED"
    # Detection stays useful even when the chain did not fire.
    assert len(res["info"]) == 1
    assert ctx.evidence.findings_for(IN_SCOPE)[0]["severity"] == "info"


def test_php2shell_refusal_names_blockers_without_report(
        ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner(record=None, stdout=REFUSED_STDOUT, returncode=1)
    out = Php2shellPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    res = out["results"][0]
    assert res["findings"] == []
    assert "not ready" in res["error"]
    assert "upload_progress mati" in res["error"]
    details = {a: json.loads(d) for a, d in audit_rows(ctx)}
    assert "php2shell.refused" in details
    assert details["php2shell.refused"]["blockers"] == [
        "upload_progress mati", "worker reuse tidak terlihat"]


def test_php2shell_unparsable_output_is_not_a_crash(
        ctx: ModuleContext, script_path: str) -> None:
    """Garbage stdout and no report must degrade to zero findings, never raise."""
    out = Php2shellPlugin(binary=script_path,
                          runner=StubRunner(record=None, stdout="",
                                            returncode=1)
                          ).run([IN_SCOPE], ctx)
    res = out["results"][0]
    assert res["findings"] == []
    assert "exit" in res["error"]


def test_php2shell_garbage_json_report_is_ignored(
        ctx: ModuleContext, script_path: str) -> None:
    """A corrupt --json file (tool crashed mid-write) falls back to stdout."""

    class GarbageRunner(StubRunner):
        def __call__(self, argv, timeout):
            self.calls.append(argv)
            idx = argv.index("--json")
            Path(argv[idx + 1]).write_text("{corrupt", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 1, REFUSED_STDOUT, "")

    out = Php2shellPlugin(binary=script_path,
                          runner=GarbageRunner()).run([IN_SCOPE], ctx)
    assert "not ready" in out["results"][0]["error"]


def test_php2shell_empty_results_report_is_ignored(
        ctx: ModuleContext, script_path: str) -> None:
    """`results: []` (should not happen for exploit) yields no findings."""

    class EmptyRunner(StubRunner):
        def __call__(self, argv, timeout):
            self.calls.append(argv)
            idx = argv.index("--json")
            Path(argv[idx + 1]).write_text(
                json.dumps({"meta": {}, "count": 0, "results": []}),
                encoding="utf-8")
            return subprocess.CompletedProcess(argv, 1, "", "")

    out = Php2shellPlugin(binary=script_path,
                          runner=EmptyRunner()).run([IN_SCOPE], ctx)
    assert out["results"][0]["findings"] == []
    assert "without a report" in out["results"][0]["error"]


# ---------- argv ----------

def test_php2shell_script_runs_via_python_interpreter(
        ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner()
    Php2shellPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[0] == sys.executable
    assert argv[1] == script_path
    assert argv[2] == "exploit"
    assert _flag_value(argv, "-u") == IN_SCOPE


def test_php2shell_standalone_exe_runs_directly(ctx: ModuleContext,
                                                tmp_path) -> None:
    exe = tmp_path / "php2shell.exe"
    exe.write_bytes(b"PE\x00\x00 fake")
    runner = StubRunner()
    Php2shellPlugin(binary=str(exe), runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[0] == str(exe)
    assert sys.executable not in argv


def test_php2shell_never_prompts_and_quotes_timeout(ctx: ModuleContext,
                                                    script_path: str) -> None:
    """--yes is mandatory (no tty under Saber) and the timeout bounds the
    tool's own stage deadline as well as the subprocess run."""
    runner = StubRunner()
    Php2shellPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert "--yes" in argv
    assert "--force" not in argv      # guardrail default: refusal is evidence
    assert _flag_value(argv, "--cmd") == "id"
    assert _flag_value(argv, "--exploit-timeout") == "600"
    assert "--json" in argv


def test_php2shell_optional_flags_reach_argv(ctx: ModuleContext,
                                             script_path: str) -> None:
    runner = StubRunner()
    Php2shellPlugin(binary=script_path, cmd="whoami",
                    allow_cmd=["uname", "hostname"], force=True,
                    offsets_file="C:/engagement/offsets.env",
                    profile="lab", proxy="http://127.0.0.1:8080",
                    runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert _flag_value(argv, "--cmd") == "whoami"
    assert _flag_value(argv, "--offsets-file") == "C:/engagement/offsets.env"
    assert _flag_value(argv, "--exploit-profile") == "lab"
    assert _flag_value(argv, "--proxy") == "http://127.0.0.1:8080"
    assert "--force" in argv
    # --allow-cmd repeats once per extra command, in the order given.
    allowed = [argv[i + 1] for i, a in enumerate(argv) if a == "--allow-cmd"]
    assert allowed == ["uname", "hostname"]


def test_php2shell_no_optional_flags_by_default(ctx: ModuleContext,
                                                script_path: str) -> None:
    runner = StubRunner()
    Php2shellPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    for flag in ("--allow-cmd", "--force", "--offsets-file",
                 "--exploit-profile", "--proxy"):
        assert flag not in argv


def test_php2shell_keeps_existing_scheme(ctx: ModuleContext,
                                         script_path: str) -> None:
    runner = StubRunner()
    Php2shellPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    assert _flag_value(runner.calls[0], "-u") == IN_SCOPE
    assert "scheme.probe" not in {a for a, _ in audit_rows(ctx)}


def test_php2shell_probes_scheme_for_bare_host(ctx: ModuleContext,
                                               script_path: str) -> None:
    """A bare host gets a scheme from the probe, using the scope-resolved IPs."""
    seen: list[tuple[str, list[str]]] = []

    def probe(host: str, ips: list[str]) -> str:
        seen.append((host, ips))
        return "http"

    runner = StubRunner()
    Php2shellPlugin(binary=script_path, runner=runner,
                    scheme_probe=probe).run(["in-scope.test"], ctx)
    assert _flag_value(runner.calls[0], "-u") == "http://in-scope.test"
    assert seen == [("in-scope.test", ["10.10.14.10"])]
    assert "scheme.probe" in {a for a, _ in audit_rows(ctx)}


# ---------- config plumbing ----------

def test_php2shell_config_supplies_unset_parameters(
        ctx: ModuleContext, script_path: str, monkeypatch) -> None:
    """saber.yaml wins for arguments the constructor left at defaults."""
    monkeypatch.setattr(ctx.config, "php2shell_cmd", "whoami")
    monkeypatch.setattr(ctx.config, "php2shell_force", True)
    monkeypatch.setattr(ctx.config, "php2shell_allow_cmd", ["uname"])
    monkeypatch.setattr(ctx.config, "php2shell_offsets_file", "off.env")
    monkeypatch.setattr(ctx.config, "php2shell_profile", "lab")
    monkeypatch.setattr(ctx.config, "php2shell_proxy", "http://127.0.0.1:8080")
    monkeypatch.setattr(ctx.config, "php2shell_timeout_sec", 900)
    runner = StubRunner()
    Php2shellPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert _flag_value(argv, "--cmd") == "whoami"
    assert "--force" in argv
    assert argv[argv.index("--allow-cmd") + 1] == "uname"
    assert _flag_value(argv, "--offsets-file") == "off.env"
    assert _flag_value(argv, "--exploit-profile") == "lab"
    assert _flag_value(argv, "--proxy") == "http://127.0.0.1:8080"
    assert _flag_value(argv, "--exploit-timeout") == "900"


def test_php2shell_explicit_ctor_beats_config(ctx: ModuleContext,
                                              script_path: str,
                                              monkeypatch) -> None:
    monkeypatch.setattr(ctx.config, "php2shell_cmd", "from=config")
    monkeypatch.setattr(ctx.config, "php2shell_force", True)
    runner = StubRunner()
    Php2shellPlugin(binary=script_path, cmd="from=ctor", force=False,
                    runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert _flag_value(argv, "--cmd") == "from=ctor"
    assert "--force" not in argv


# ---------- guardrails ----------

def test_php2shell_dry_run_never_invokes_runner(ctx: ModuleContext,
                                                script_path: str) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError("runner must not be called in dry_run")

    ctx.dry_run = True
    out = Php2shellPlugin(binary=script_path, runner=boom).run([IN_SCOPE], ctx)
    res = out["results"][0]
    assert res["dry_run"] is True
    assert res["findings"] == []
    assert ctx.evidence.all_findings() == []
    details = {a: json.loads(d) for a, d in audit_rows(ctx)}
    assert details["php2shell.dry_run"]["would_run"][0] == sys.executable
    assert details["php2shell.dry_run"]["would_run"][2] == "exploit"


def test_php2shell_skips_out_of_scope(ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner()
    out = Php2shellPlugin(binary=script_path, runner=runner).run(["evil.test"], ctx)
    assert out["results"] == []
    assert runner.calls == []
    assert any(a == "target.skipped" for a, _ in audit_rows(ctx))


def test_php2shell_missing_binary_reports_error(ctx: ModuleContext,
                                                monkeypatch) -> None:
    monkeypatch.setattr("saber.plugins.php2shell.find_binary",
                        lambda *a, **k: None)
    out = Php2shellPlugin(binary=None).run([IN_SCOPE], ctx)
    assert out["error"] == "php2shell toolkit not found"
    assert out["results"] == []
    assert any(a == "binary.missing" for a, _ in audit_rows(ctx))


def test_php2shell_timeout_is_handled(ctx: ModuleContext, script_path: str) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(argv, timeout)

    out = Php2shellPlugin(binary=script_path, runner=boom).run([IN_SCOPE], ctx)
    assert out["results"][0]["error"] == "timeout"
    assert out["results"][0]["findings"] == []
    assert any(a == "php2shell.timeout" for a, _ in audit_rows(ctx))


def test_php2shell_os_error_is_handled(ctx: ModuleContext, script_path: str) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise OSError("binary vanished")

    out = Php2shellPlugin(binary=script_path, runner=boom).run([IN_SCOPE], ctx)
    assert "binary vanished" in out["results"][0]["error"]
    assert any(a == "php2shell.error" for a, _ in audit_rows(ctx))


# ---------- audit trail ----------

def test_php2shell_done_audit_has_verdict_and_readiness(
        ctx: ModuleContext, script_path: str) -> None:
    Php2shellPlugin(binary=script_path, runner=StubRunner()).run([IN_SCOPE], ctx)
    details = {a: json.loads(d) for a, d in audit_rows(ctx)}
    done = details["php2shell.done"]
    assert done["success"] is True
    assert done["verdict"] == "vulnerable"
    assert done["ready"] is True
    assert done["returncode"] == 0
    assert details["php2shell.start"]["argv"][0] == sys.executable
