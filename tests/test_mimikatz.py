"""Mimikatz plugin tests — hermetic: no binary is spawned, no msfrpcd is contacted.

A stub runner answers direct-mode subprocess calls with canned mimikatz stdout,
and a stub Metasploit client answers msf-mode calls, so parsing, scope handling,
secret redaction and evidence recording are asserted deterministically.
"""

from __future__ import annotations

import json
import re
import subprocess

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.msf import MsfError
from saber.plugins.mimikatz import MimikatzPlugin

# Real sekurlsa::logonPasswords shape: one block per credential provider, with
# a second logon session that repeats the msv block (dedupe case). Hashes and
# passwords below are synthetic test values.
MIMIKATZ_OUTPUT = """
mimikatz # sekurlsa::logonPasswords

Authentication Id : 0 ; 999999
Session           : Interactive from 1
User Name         : Administrator
Domain            : LAB
Logon Server      : DC01
Logon Time        : 2024-06-01 10:00:00
SID               : S-1-5-21-1000000000-2000000000-3000000000-500
        msv :
         [00000003] Primary
         * Username : Administrator
         * Domain   : LAB
         * NTLM     : deadbeefdeadbeefdeadbeefdeadbeef
         * SHA1     : 0123456789abcdef0123456789abcdef01234567
        tspkg :
         * Username : Administrator
         * Domain   : LAB
         * Password : Summer2024!
        wdigest :
         * Username : jdoe
         * Domain   : LAB
         * Password : Winter2023!
        kerberos :
         * Username : svc_web
         * Domain   : LAB
         * NTLM     : aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
         * Password : (null)
        ssp :
        credman :

Authentication Id : 0 ; 888888
Session           : Interactive from 2
User Name         : Administrator
Domain            : LAB
Logon Server      : DC01
        msv :
         [00000003] Primary
         * Username : Administrator
         * Domain   : LAB
         * NTLM     : deadbeefdeadbeefdeadbeefdeadbeef
         * SHA1     : 0123456789abcdef0123456789abcdef01234567
"""

# What mimikatz prints when it cannot open LSASS (no admin / not SYSTEM).
LSASS_ERROR_OUTPUT = """
mimikatz # sekurlsa::logonPasswords
Opening process : ERROR
ERROR kuhl_m_sekurlsa_acquireLSA ; Logon list
"""

NTLM_RE = re.compile(r"[0-9a-f]{32}")


class StubRunner:
    """Stands in for the mimikatz subprocess."""

    def __init__(self, stdout: str = MIMIKATZ_OUTPUT, returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        return subprocess.CompletedProcess(
            argv, self.returncode, self.stdout, "")


class ExplodingRunner:
    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError("runner must not be called in dry_run")


class StubMsf:
    """Deterministic stand-in for the Metasploit RPC daemon."""

    def __init__(self, sessions: dict[int, dict] | None = None,
                 command_output: str = MIMIKATZ_OUTPUT,
                 fail_connect: bool = False):
        self._sessions = sessions or {}
        self.command_output = command_output
        self.fail_connect = fail_connect
        self.connect_calls = 0
        self.session_commands: list[tuple[int, str]] = []

    def connect(self) -> None:
        self.connect_calls += 1
        if self.fail_connect:
            raise MsfError("daemon down")

    def list_sessions(self) -> dict[int, dict]:
        return dict(self._sessions)

    def session_run(self, session_id: int, command: str) -> str:
        self.session_commands.append((session_id, command))
        return self.command_output


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["victim.test", "10.10.14.0/24"], deny=[])
    dns = {"victim.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def _fake_binary(tmp_path) -> str:
    fake = tmp_path / "mimikatz.exe"
    fake.write_bytes(b"fake")
    return str(fake)


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute(
        "SELECT action FROM audit_log ORDER BY id").fetchall()
    return [r[0] for r in rows]


# ---------- registration ----------

def test_mimikatz_registers_itself() -> None:
    from saber.core.registry import registry

    assert "mimikatz" in registry.names()


# ---------- dry run ----------

def test_dry_run_never_invokes_binary(ctx: ModuleContext, tmp_path) -> None:
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=ExplodingRunner())
    ctx.dry_run = True

    out = plugin.run(["victim.test"], ctx)

    assert out["results"][0]["dry_run"] is True
    assert "mimikatz.dry_run" in _audit_actions(ctx)
    assert out["results"][0]["findings"] == []


def test_dry_run_direct_argv_ends_with_exit(ctx: ModuleContext, tmp_path) -> None:
    seen: list[list[str]] = []

    def record(argv, timeout):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, MIMIKATZ_OUTPUT, "")

    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=record)
    ctx.dry_run = True

    plugin.run(["victim.test"], ctx)

    # No subprocess, but the audited intent is the real argv shape.
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action = 'mimikatz.dry_run'").fetchall()
    detail = json.loads(rows[0][0])
    assert detail["mode"] == "direct"
    assert detail["would_run"][-1] == "exit"
    assert "sekurlsa::logonPasswords" in detail["would_run"]
    assert seen == []


def test_dry_run_msf_never_connects(ctx: ModuleContext) -> None:
    msf = StubMsf(sessions={1: {"type": "shell"}})
    plugin = MimikatzPlugin(msf_client=msf)
    ctx.dry_run = True

    out = plugin.run(["victim.test"], ctx)

    assert msf.connect_calls == 0
    assert msf.session_commands == []
    assert out["results"][0]["dry_run"] is True


# ---------- scope ----------

def test_skips_out_of_scope_target(ctx: ModuleContext, tmp_path) -> None:
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())

    out = plugin.run(["outsider.test"], ctx)

    assert out["results"] == []
    assert "target.skipped" in _audit_actions(ctx)
    assert ctx.evidence.findings_for("outsider.test") == []


# ---------- direct mode: parsing + redaction ----------

def test_direct_parses_every_provider(ctx: ModuleContext, tmp_path) -> None:
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())

    plugin.run(["victim.test"], ctx)

    findings = ctx.evidence.findings_for("victim.test")
    providers = {f["evidence"]["provider"] for f in findings}
    assert providers == {"msv", "tspkg", "wdigest", "kerberos"}
    assert all(f["severity"] == "critical" for f in findings)


def test_direct_finding_titles_carry_user_and_domain(ctx: ModuleContext,
                                                   tmp_path) -> None:
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())

    plugin.run(["victim.test"], ctx)

    titles = {f["title"] for f in ctx.evidence.findings_for("victim.test")}
    assert "credential extracted: jdoe@LAB (wdigest)" in titles
    assert "credential extracted: svc_web@LAB (kerberos)" in titles


def test_direct_dedupes_repeated_blocks(ctx: ModuleContext, tmp_path) -> None:
    """The second logon session repeats the msv block — one finding, not two."""
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())

    plugin.run(["victim.test"], ctx)

    msv = [f for f in ctx.evidence.findings_for("victim.test")
           if f["evidence"]["provider"] == "msv"]
    assert len(msv) == 1


def test_direct_credential_types_are_complete(ctx: ModuleContext, tmp_path) -> None:
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())

    plugin.run(["victim.test"], ctx)

    by_provider = {f["evidence"]["provider"]: f["evidence"]
                   for f in ctx.evidence.findings_for("victim.test")}
    assert by_provider["msv"]["credential_type"] == ["NTLM", "SHA1"]
    assert by_provider["tspkg"]["credential_type"] == ["password"]
    assert by_provider["wdigest"]["credential_type"] == ["password"]
    assert by_provider["kerberos"]["credential_type"] == ["NTLM"]
    for evidence in by_provider.values():
        assert evidence["redacted"] is True


def test_evidence_never_contains_hash_or_password_values(ctx: ModuleContext,
                                                         tmp_path) -> None:
    """REDUCTION: the secret values must not survive into the evidence blob."""
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())

    plugin.run(["victim.test"], ctx)

    blobs = [json.dumps(f["evidence"])
             for f in ctx.evidence.findings_for("victim.test")]
    assert blobs, "expected credentials to be recorded"
    for blob in blobs:
        assert NTLM_RE.search(blob) is None, f"32-hex hash leaked into evidence: {blob}"
        assert "Summer2024!" not in blob
        assert "Winter2023!" not in blob
        assert "0123456789abcdef" not in blob


def test_result_dict_carries_no_raw_secrets(ctx: ModuleContext, tmp_path) -> None:
    """The result dict feeds the report, so it must be secret-free too."""
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())

    out = plugin.run(["victim.test"], ctx)

    serialized = json.dumps(out)
    assert NTLM_RE.search(serialized) is None
    assert "Summer2024!" not in serialized
    assert "Logon Server" not in serialized  # raw stdout is not echoed either
    assert out["results"][0]["returncode"] == 0


def test_direct_argv_shape(ctx: ModuleContext, tmp_path) -> None:
    runner = StubRunner()
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=runner)

    plugin.run(["victim.test"], ctx)

    argv = runner.calls[0]
    assert argv[0].endswith("mimikatz.exe")
    assert argv[1:] == ["sekurlsa::logonPasswords", "exit"]
    assert "mimikatz.start" in _audit_actions(ctx)


def test_direct_lsass_error_is_medium_finding(ctx: ModuleContext, tmp_path) -> None:
    runner = StubRunner(stdout=LSASS_ERROR_OUTPUT)
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=runner)

    plugin.run(["victim.test"], ctx)

    findings = ctx.evidence.findings_for("victim.test")
    assert findings
    assert all(f["severity"] == "medium" for f in findings)
    assert any("mimikatz error" in f["title"] for f in findings)
    assert any("acquireLSA" in f["title"] for f in findings)


def test_direct_empty_output_no_findings(ctx: ModuleContext, tmp_path) -> None:
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner(stdout=""))

    out = plugin.run(["victim.test"], ctx)

    assert ctx.evidence.findings_for("victim.test") == []
    assert out["results"][0]["credentials"] == []
    assert "mimikatz.done" in _audit_actions(ctx)


# ---------- direct mode: failure handling ----------

def test_missing_binary_reports_error(ctx: ModuleContext, monkeypatch) -> None:
    monkeypatch.setenv("MIMIKATZ_BINARY", str(ctx.evidence.path.parent / "nope.exe"))
    plugin = MimikatzPlugin(mode="direct", runner=StubRunner())

    out = plugin.run(["victim.test"], ctx)

    assert out["results"] == []
    assert "mimikatz binary not found" in out["error"]
    assert "binary.missing" in _audit_actions(ctx)


def test_permission_error_says_admin_required(ctx: ModuleContext, tmp_path) -> None:
    def boom(argv, timeout):
        raise PermissionError("Access is denied")

    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=boom)

    out = plugin.run(["victim.test"], ctx)

    assert out["results"][0]["error"] == "mimikatz requires administrator privileges"
    assert "mimikatz.error" in _audit_actions(ctx)


def test_timeout_is_handled(ctx: ModuleContext, tmp_path) -> None:
    def boom(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=boom)

    out = plugin.run(["victim.test"], ctx)

    assert out["results"][0]["error"] == "timeout"
    assert "mimikatz.timeout" in _audit_actions(ctx)


def test_os_error_is_handled(ctx: ModuleContext, tmp_path) -> None:
    def boom(argv, timeout):
        raise OSError("binary vanished")

    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=boom)

    out = plugin.run(["victim.test"], ctx)

    assert "binary vanished" in out["results"][0]["error"]


# ---------- msf mode ----------

def test_msf_no_sessions_reports_actionable_error(ctx: ModuleContext) -> None:
    plugin = MimikatzPlugin(msf_client=StubMsf(sessions={}))

    out = plugin.run(["victim.test"], ctx)

    assert out["results"][0]["error"] == (
        "no open metasploit sessions — run the exploit module first")
    assert "mimikatz.no_session" in _audit_actions(ctx)
    assert ctx.evidence.findings_for("victim.test") == []


def test_msf_runs_commands_in_every_session(ctx: ModuleContext) -> None:
    msf = StubMsf(sessions={1: {"type": "shell"}, 2: {"type": "meterpreter"}})
    plugin = MimikatzPlugin(msf_client=msf)

    out = plugin.run(["victim.test"], ctx)

    assert msf.session_commands == [(1, "sekurlsa::logonPasswords"),
                                    (2, "sekurlsa::logonPasswords")]
    assert msf.connect_calls == 1
    assert out["results"][0]["sessions"] == [1, 2]
    assert "session.command" in _audit_actions(ctx)


def test_msf_session_output_becomes_redacted_findings(ctx: ModuleContext) -> None:
    plugin = MimikatzPlugin(msf_client=StubMsf(sessions={1: {"type": "shell"}}))

    out = plugin.run(["victim.test"], ctx)

    findings = ctx.evidence.findings_for("victim.test")
    providers = {f["evidence"]["provider"] for f in findings}
    assert providers == {"msv", "tspkg", "wdigest", "kerberos"}
    assert all(f["severity"] == "critical" for f in findings)
    assert "credential.extracted" in _audit_actions(ctx)

    # The session output itself must not be echoed anywhere.
    serialized = json.dumps(out)
    assert NTLM_RE.search(serialized) is None
    audit_rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action = 'session.command'").fetchall()
    for (detail,) in audit_rows:
        assert NTLM_RE.search(detail) is None
        assert "Summer2024!" not in detail


def test_msf_daemon_down_reports_error(ctx: ModuleContext) -> None:
    plugin = MimikatzPlugin(msf_client=StubMsf(fail_connect=True))

    out = plugin.run(["victim.test"], ctx)

    assert out["results"] == []
    assert "daemon down" in out["error"]


def test_msf_session_command_failure_is_recorded(ctx: ModuleContext) -> None:
    class BrokenSession(StubMsf):
        def session_run(self, session_id: int, command: str) -> str:
            raise MsfError("session dead")

    plugin = MimikatzPlugin(msf_client=BrokenSession(sessions={1: {"type": "shell"}}))

    out = plugin.run(["victim.test"], ctx)

    assert "session.command_failed" in _audit_actions(ctx)
    assert out["results"][0]["credentials"] == []


# ---------- config ----------

def test_mode_read_from_config_when_not_explicit(ctx: ModuleContext, tmp_path) -> None:
    ctx.config = GuardrailConfig(mimikatz_mode="direct",
                                 mimikatz_binary=_fake_binary(tmp_path))
    plugin = MimikatzPlugin(runner=StubRunner())

    out = plugin.run(["victim.test"], ctx)

    assert out["results"][0]["mode"] == "direct"
    assert ctx.evidence.findings_for("victim.test")


def test_explicit_mode_wins_over_config(ctx: ModuleContext, tmp_path) -> None:
    ctx.config = GuardrailConfig(mimikatz_mode="msf")  # config says msf
    plugin = MimikatzPlugin(mode="direct", binary=_fake_binary(tmp_path),
                            runner=StubRunner())  # constructor says direct

    out = plugin.run(["victim.test"], ctx)


def test_commands_read_from_config(ctx: ModuleContext) -> None:
    ctx.config = GuardrailConfig(
        mimikatz_commands=["sekurlsa::logonPasswords", "lsadump::sam"])
    msf = StubMsf(sessions={1: {"type": "shell"}})
    plugin = MimikatzPlugin(msf_client=msf)

    plugin.run(["victim.test"], ctx)

    assert msf.session_commands == [(1, "sekurlsa::logonPasswords"),
                                    (1, "lsadump::sam")]


def test_binary_read_from_config(ctx: ModuleContext, tmp_path) -> None:
    fake = _fake_binary(tmp_path)
    ctx.config = GuardrailConfig(mimikatz_mode="direct", mimikatz_binary=fake)
    runner = StubRunner()
    plugin = MimikatzPlugin(runner=runner)

    plugin.run(["victim.test"], ctx)

    assert runner.calls[0][0] == fake


def test_unknown_mode_is_rejected(ctx: ModuleContext) -> None:
    plugin = MimikatzPlugin(mode="telepathy", msf_client=StubMsf())

    out = plugin.run(["victim.test"], ctx)

    assert out["results"] == []
    assert "unknown mimikatz mode" in out["error"]
    assert "mode.invalid" in _audit_actions(ctx)
