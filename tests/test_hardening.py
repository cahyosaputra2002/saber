"""Hardening regression tests (November hardening pass).

Each block pins one behaviour that was either broken or absent:

* scope gate: IPv6 literals used to normalize to ``'['`` and be denied
* scope expansion: a mistyped /8 used to materialize 16.7M hosts
* redaction: prompts to a non-loopback endpoint used to leave verbatim
* securefile: captures used to inherit the umask (typically 0644)
* tools lock: bundled binaries used to run with no integrity check
* plugin discovery: a plugin missing from a hand-written list was unavailable
"""

from __future__ import annotations

import json
import os
import sys

import pytest

from saber.core import tools_lock as tl
from saber.core.config import load_config
from saber.core.llm import HttpLlmClient, LlmError
from saber.core.redact import Redactor, is_local_endpoint
from saber.core.scope import Scope, ScopeExpansionError, ScopeGate
from saber.core.securefile import (
    file_is_private,
    harden_dir,
    write_secret_text,
)

POSIX = os.name == "posix"


# --------------------------------------------------------------- scope: IPv6 --
@pytest.mark.parametrize(
    "target,expected",
    [
        ("[::1]:8080", "::1"),
        ("::1", "::1"),
        ("http://[2001:db8::5]/x", "2001:db8::5"),
        ("https://user@[2001:db8::5]:443/x?y=1", "2001:db8::5"),
        ("[::1]", "::1"),
        ("10.1.2.3", "10.1.2.3"),
        ("http://user@10.1.2.3:80/x", "10.1.2.3"),
    ],
)
def test_normalize_handles_ipv6_and_tricks(target, expected):
    assert ScopeGate._normalize(target) == expected


def test_ipv6_target_is_in_scope_when_allowed():
    gate = ScopeGate(Scope(allow=["::1/128"], deny=[]))
    decision = gate.check("[::1]:8080")
    assert decision, decision.reason
    assert decision.resolved == ["::1"]


def test_ipv6_deny_list_still_wins():
    gate = ScopeGate(Scope(allow=["::/0"], deny=["::1"]))
    assert not gate.check("[::1]:8080")


def test_unresolvable_host_stays_denied():
    gate = ScopeGate(Scope(allow=["10.0.0.0/8"], deny=[]))
    assert not gate.check("no-such-host.invalid")


# --------------------------------------------------------- scope: expansion ---
def test_expansion_refuses_oversized_cidr():
    with pytest.raises(ScopeExpansionError) as exc:
        ScopeGate.expand_targets(["10.1.0.0/16"], max_hosts=1000)
    assert "65,534" in str(exc.value)
    assert "max_expand_hosts" in str(exc.value)


def test_expansion_allows_what_fits_the_cap():
    hosts = ScopeGate.expand_targets(["10.1.2.0/24"], max_hosts=1000)
    assert len(hosts) == 254
    assert hosts[0] == "10.1.2.1"


def test_expansion_cap_counts_the_whole_run():
    with pytest.raises(ScopeExpansionError):
        ScopeGate.expand_targets(["10.1.2.0/24", "10.1.3.0/24"], max_hosts=300)


def test_expansion_keeps_non_cidr_targets():
    assert ScopeGate.expand_targets(["example.com", "https://x.test:8080/a"],
                                    max_hosts=10) == [
        "example.com", "https://x.test:8080/a"]


def test_no_cap_means_old_behaviour():
    assert len(ScopeGate.expand_targets(["10.1.2.0/24"])) == 254


# ---------------------------------------------------------------- redaction ---
def test_loopback_detection():
    assert is_local_endpoint("http://127.0.0.1:8642/v1")
    assert is_local_endpoint("http://localhost:1234/v1")
    assert is_local_endpoint("http://[::1]:1234/v1")
    assert not is_local_endpoint("https://api.example.com/v1")


def test_redactor_scrubs_ip_host_and_token():
    r = Redactor()
    out = r.redact("host 10.1.2.3 admin.internal token "
                   "sk-abcdefghij0123456789ABCDEFGHIJ")
    assert "10.1.2.3" not in out
    assert "admin.internal" not in out
    assert "sk-abcdefghij0123456789ABCDEFGHIJ" not in out
    assert "<ip:1>" in out and "<host:1>" in out and "<token:1>" in out
    assert r.summary["ip"] == 1
    # round-trip: the operator can map the model's answer back locally
    assert r.restore(out).startswith("host 10.1.2.3")


def test_redactor_keeps_explicit_literals():
    r = Redactor(keep=["acme.example.com"])
    out = r.redact("program acme.example.com, target 10.9.9.9")
    assert "acme.example.com" in out
    assert "10.9.9.9" not in out


def test_redactor_does_not_scrub_versions():
    r = Redactor()
    assert "3.10" in r.redact("python 3.10")


def _client(**kw):
    sent: dict[str, str] = {}

    def transport(url, headers, body):
        sent["prompt"] = json.loads(body)["messages"][1]["content"]
        sent["system"] = json.loads(body)["messages"][0]["content"]
        return json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()

    return HttpLlmClient(transport=transport, **kw), sent


def test_remote_llm_without_opt_in_is_refused():
    client, _ = _client(base_url="https://api.example.com/v1")
    with pytest.raises(LlmError) as exc:
        client.complete("target 10.1.2.3")
    assert "loopback" in str(exc.value)


def test_remote_llm_with_opt_in_redacts_everything_sent():
    client, sent = _client(base_url="https://api.example.com/v1",
                           allow_remote=True)
    assert client.complete("scan 10.1.2.3 on admin.internal") == "ok"
    assert "10.1.2.3" not in sent["prompt"]
    assert "admin.internal" not in sent["prompt"]
    assert client.last_redaction == {"ip": 1, "host": 1}
    assert client.last_mapping["<ip:1>"] == "10.1.2.3"


def test_local_llm_sends_findings_unredacted():
    client, sent = _client(base_url="http://127.0.0.1:8642/v1")
    client.complete("scan 10.1.2.3 on admin.internal")
    assert "10.1.2.3" in sent["prompt"]
    assert client.last_redaction is None


# --------------------------------------------------------------- securefile ---
@pytest.mark.skipif(not POSIX, reason="POSIX permission bits only")
def test_secret_file_is_written_owner_only(tmp_path):
    result = write_secret_text(tmp_path / "cap" / "a.sh", "curl -H 'Cookie: x'\n")
    assert result["private"] is True
    assert file_is_private(result["path"])
    assert oct(os.stat(result["path"]).st_mode & 0o777) == "0o600"


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits only")
def test_secret_dir_is_owner_only(tmp_path):
    d = harden_dir(tmp_path / "captures")
    assert oct(os.stat(d).st_mode & 0o777) == "0o700"


@pytest.mark.skipif(not POSIX, reason="POSIX symlink semantics only")
def test_secret_write_replaces_symlink_without_touching_target(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    capture_dir = tmp_path / "captures"
    capture_dir.mkdir()
    link = capture_dir / "capture.sh"
    link.symlink_to(outside)

    write_secret_text(link, "overwrite")

    assert outside.read_text(encoding="utf-8") == "keep me"
    assert not link.is_symlink()
    assert link.read_text(encoding="utf-8") == "overwrite"


def test_encryption_without_key_is_a_loud_error(tmp_path, monkeypatch):
    monkeypatch.delenv("SABER_CAPTURE_KEY", raising=False)
    with pytest.raises(RuntimeError) as exc:
        write_secret_text(tmp_path / "a.sh", "data", encrypt=True)
    message = str(exc.value)
    # Either the optional library is missing or the key is - both are explicit.
    assert "cryptography" in message or "SABER_CAPTURE_KEY" in message
    assert not (tmp_path / "a.sh").exists()


def test_plain_write_reports_bytes(tmp_path):
    result = write_secret_text(tmp_path / "b.sh", "abc")
    assert result["bytes"] == 3
    assert result["encrypted"] is False


# ---------------------------------------------------------------- tools lock --
def test_lock_roundtrip(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    binary = tools / "nmap.exe"
    binary.write_bytes(os.urandom(8192))
    entries = tl.scan_tools(tools)
    assert list(entries) == ["nmap.exe"]
    path = tl.write_lock(entries, tmp_path / tl.LOCK_FILENAME, tools)
    assert tl.load_lock(path, tools) == entries


def test_verify_detects_tampering(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    binary = tools / "sqlmap.exe"
    binary.write_bytes(b"a" * 8192)
    lock = {"sqlmap.exe": tl.sha256_file(binary)}
    assert tl.verify_binary(str(binary), tools, lock, "require") == (True, "")

    binary.write_bytes(b"b" * 8192)          # someone swapped the binary
    ok, msg = tl.verify_binary(str(binary), tools, lock, "require")
    assert ok is False
    assert "MISMATCH" in msg


def test_unlocked_binary_only_fails_in_require_mode(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    binary = tools / "nikto.exe"
    binary.write_bytes(b"x" * 8192)
    warn_ok, warn_msg = tl.verify_binary(str(binary), tools, {}, "warn")
    assert warn_ok is True and "not in" in warn_msg
    req_ok, _ = tl.verify_binary(str(binary), tools, {}, "require")
    assert req_ok is False


def test_binaries_outside_tools_are_not_policed(tmp_path):
    outside = tmp_path / "elsewhere" / "sh"
    outside.parent.mkdir()
    outside.write_bytes(b"#!/bin/sh\n")
    assert tl.verify_binary(str(outside), tmp_path / "tools", {}, "require") == (
        True, "")


def test_verify_off_short_circuits(tmp_path):
    assert tl.verify_binary("/nope/x", tmp_path, {}, "off") == (True, "")


def test_invalid_verification_mode_fails_closed(tmp_path):
    with pytest.raises(ValueError, match="off\\|warn\\|require"):
        tl.verify_binary("/nope/x", tmp_path, {}, "requrie")
    with pytest.raises(ValueError, match="off\\|warn\\|require"):
        tl.enforce("/nope/x", tmp_path, None, "requrie")


def test_scan_tools_includes_small_python_scripts(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "helper.py"
    script.write_text("print('ok')\\n", encoding="utf-8")

    entries = tl.scan_tools(tools)
    assert entries == {"helper.py": tl.sha256_file(script)}


def test_run_binary_verifies_bundled_python_script(tmp_path, monkeypatch):
    from saber.core import binary as binary_mod

    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "sqlmap.py"
    script.write_bytes(b"print('trusted')\\n")
    lock = tmp_path / "tools.lock.json"
    tl.write_lock({"sqlmap.py": tl.sha256_file(script)}, lock, tools)

    class Done:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(binary_mod, "TOOLS_DIR", tools)
    monkeypatch.delenv("SABER_TOOLS_VERIFY", raising=False)
    monkeypatch.setattr(binary_mod, "_TOOLS_POLICY",
                        {"verify": "require", "lock_path": str(lock)})
    monkeypatch.setattr(binary_mod.subprocess, "run", lambda *a, **k: Done())

    binary_mod.run_binary([sys.executable, str(script), "--version"], 5)
    script.write_bytes(b"print('tampered')\\n")
    with pytest.raises(RuntimeError, match="MISMATCH"):
        binary_mod.run_binary([sys.executable, str(script), "--version"], 5)


def test_run_binary_rejects_unlocked_bundled_python_script(tmp_path, monkeypatch):
    from saber.core import binary as binary_mod

    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "helper.py"
    script.write_text("print('ok')\\n", encoding="utf-8")

    monkeypatch.setattr(binary_mod, "TOOLS_DIR", tools)
    monkeypatch.delenv("SABER_TOOLS_VERIFY", raising=False)
    monkeypatch.setattr(binary_mod, "_TOOLS_POLICY",
                        {"verify": "require", "lock_path": None})
    with pytest.raises(RuntimeError, match="unverified bundled binary"):
        binary_mod.run_binary([sys.executable, str(script)], 5)


# ----------------------------------------------------------------- discovery --
def test_plugin_discovery_is_automatic():
    from saber.cli.app import _MODULES

    modules = {m.split(".")[-1] for m in _MODULES}
    # both were in the repo but missing from the old hand-written list (the
    # module file is php2shell_defend.py, the plugin name has a dash)
    assert {"php2shell", "php2shell_defend"} <= modules
    assert len(_MODULES) >= 30
    # discovery must not import private helper modules
    assert all(not m.startswith("_") for m in modules)


def test_previously_unreachable_plugins_now_register():
    import saber.plugins.php2shell          # noqa: F401
    import saber.plugins.php2shell_defend   # noqa: F401

    from saber.core.registry import registry

    assert "php2shell" in registry.names()
    assert "php2shell-defend" in registry.names()


def test_double_registration_of_the_same_class_is_a_no_op():
    from saber.core.registry import PluginRegistry

    class Stub:
        name = "stub"

        def run(self, targets, ctx):
            return {}

    reg = PluginRegistry()
    plugin = Stub()
    reg.register(plugin)
    reg.register(Stub())          # second import path, same plugin class
    assert reg.names() == ["stub"]


def test_name_conflict_between_different_plugins_still_raises():
    import pytest as _pytest

    from saber.core.registry import PluginRegistry

    class A:
        name = "clash"

    class B:
        name = "clash"

    reg = PluginRegistry()
    reg.register(A())
    with _pytest.raises(ValueError) as exc:
        reg.register(B())
    assert "conflict" in str(exc.value)


# -------------------------------------------------------------------- config --
def test_new_knobs_have_safe_defaults():
    cfg = load_config()
    assert cfg.max_expand_hosts >= 1
    assert cfg.tools_verify in {"off", "warn", "require"}
    assert cfg.llm_allow_remote is False
    assert cfg.llm_redact_remote is True


def test_invalid_tools_verify_is_rejected(tmp_path):
    cfg_path = tmp_path / "saber.yaml"
    cfg_path.write_text("guardrails:\n  tools:\n    verify: paranoid\n",
                        encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        load_config(cfg_path)
    assert "off|warn|require" in str(exc.value)


def test_knobs_are_read_from_yaml(tmp_path):
    cfg_path = tmp_path / "saber.yaml"
    cfg_path.write_text(
        "guardrails:\n"
        "  scan:\n    max_expand_hosts: 12\n"
        "  tools:\n    verify: require\n"
        "  llm:\n    allow_remote: true\n    redact_remote: false\n"
        "modules:\n  cdpcapture:\n    encrypt: true\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.max_expand_hosts == 12
    assert cfg.tools_verify == "require"
    assert cfg.llm_allow_remote is True
    assert cfg.llm_redact_remote is False
    assert cfg.cdpcapture_encrypt is True
    # turning both off must show up in the startup warnings
    assert any("redaction OFF" in w for w in cfg.warnings())


# ------------------------------- tools lock: config reaches the spawn point --
def test_config_require_reaches_run_binary(tmp_path, monkeypatch):
    """`guardrails.tools.verify: require` used to be read and then ignored:
    the only live path was the SABER_TOOLS_VERIFY env var. The config value
    must reach the one choke point every shell-out plugin passes through."""
    from saber.core import binary as binary_mod

    tools = tmp_path / "tools"
    tools.mkdir()
    exe = tools / "nmap.exe"
    exe.write_bytes(b"x" * 8192)
    cfg_path = tmp_path / "saber.yaml"
    cfg_path.write_text("guardrails:\n  tools:\n    verify: require\n",
                        encoding="utf-8")

    monkeypatch.setattr(binary_mod, "TOOLS_DIR", tools)
    monkeypatch.delenv("SABER_TOOLS_VERIFY", raising=False)
    monkeypatch.setattr(binary_mod, "_TOOLS_POLICY",
                        {"verify": None, "lock_path": None})

    binary_mod.configure_tools_policy(verify=load_config(cfg_path).tools_verify)

    with pytest.raises(RuntimeError, match="unverified bundled binary"):
        binary_mod.run_binary([str(exe)], 5)


def test_environment_override_wins_over_configured_policy(tmp_path, monkeypatch):
    from saber.core import binary as binary_mod

    tools = tmp_path / "tools"
    tools.mkdir()
    exe = tools / "unlocked.exe"
    exe.write_bytes(b"x" * 8192)

    class Done:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(binary_mod, "TOOLS_DIR", tools)
    monkeypatch.setattr(binary_mod.subprocess, "run", lambda *a, **k: Done())
    monkeypatch.setenv("SABER_TOOLS_VERIFY", "off")
    monkeypatch.setattr(binary_mod, "_TOOLS_POLICY",
                        {"verify": "require", "lock_path": None})

    binary_mod.run_binary([str(exe)], 5)  # environment override is documented


def test_vulnscan_default_runner_enforces_bundled_nuclei_lock(tmp_path, monkeypatch):
    from saber.core import binary as binary_mod
    from saber.plugins.vulnscan import VulnScanPlugin

    tools = tmp_path / "tools"
    tools.mkdir()
    nuclei = tools / "nuclei.exe"
    nuclei.write_bytes(b"trusted nuclei fixture")
    lock = tmp_path / "tools.lock.json"
    tl.write_lock({"nuclei.exe": tl.sha256_file(nuclei)}, lock, tools)

    spawned = []

    def fake_subprocess_run(argv, **kwargs):
        spawned.append(argv)
        return type("Done", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(binary_mod, "TOOLS_DIR", tools)
    monkeypatch.setattr(binary_mod, "_TOOLS_POLICY",
                        {"verify": "require", "lock_path": str(lock)})
    monkeypatch.setattr(binary_mod.subprocess, "run", fake_subprocess_run)
    monkeypatch.setenv("NUCLEI_BINARY", str(nuclei))
    plugin = VulnScanPlugin()

    # Matching lock permits the default runner.
    plugin._default_runner([str(nuclei), "-version"], 5)
    nuclei.write_bytes(b"tampered nuclei fixture")

    with pytest.raises(RuntimeError, match="MISMATCH"):
        plugin._default_runner([str(nuclei), "-version"], 5)
    assert len(spawned) == 1


def test_configured_lock_path_is_honoured(tmp_path, monkeypatch):
    from saber.core import binary as binary_mod

    tools = tmp_path / "tools"
    tools.mkdir()
    exe = tools / "nmap.exe"
    exe.write_bytes(b"x" * 8192)
    lock = tmp_path / "custom" / "tools.lock.json"
    lock.parent.mkdir()
    tl.write_lock({"nmap.exe": tl.sha256_file(exe)}, lock, tools)

    class Done:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(binary_mod, "TOOLS_DIR", tools)
    monkeypatch.delenv("SABER_TOOLS_VERIFY", raising=False)
    monkeypatch.setattr(binary_mod, "_TOOLS_POLICY",
                        {"verify": None, "lock_path": None})
    monkeypatch.setattr(binary_mod.subprocess, "run", lambda *a, **k: Done())

    binary_mod.configure_tools_policy(
        verify="require", lock_path=str(lock))
    binary_mod.run_binary([str(exe)], 5)          # hash matches: allowed

    lock.write_text(
        lock.read_text(encoding="utf-8").replace(
            tl.sha256_file(exe), "0" * 64),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="MISMATCH"):
        binary_mod.run_binary([str(exe)], 5)


def test_configure_tools_policy_rejects_an_unknown_mode():
    from saber.core import binary as binary_mod

    with pytest.raises(ValueError, match="off\\|warn\\|require"):
        binary_mod.configure_tools_policy(verify="paranoid")


def test_scan_wires_config_policy_once(tmp_path, monkeypatch):
    """The CLI must hand the loaded config to the runner policy — reading
    the knob without wiring it is exactly the bug being fixed."""
    import sys as _sys

    from typer.testing import CliRunner

    from saber.cli.app import app

    cli = _sys.modules["saber.cli.app"]

    class FakePlugin:
        name = "fake"
        risk_level = "passive"

        def run(self, targets, ctx):
            return {"module": self.name, "results": []}

    scope = tmp_path / "scope.yaml"
    scope.write_text("allow:\n  - 127.0.0.1\ndenied: []\n", encoding="utf-8")
    cfg_path = tmp_path / "saber.yaml"
    cfg_path.write_text(
        "guardrails:\n"
        "  tools:\n"
        "    verify: require\n"
        "    lock_path: locks/tools.lock.json\n",
        encoding="utf-8",
    )

    recorded = []
    monkeypatch.setattr(
        cli, "_apply_tool_policy",
        lambda cfg: recorded.append((cfg.tools_verify, cfg.tools_lock_path)),
    )
    monkeypatch.setattr(cli, "_load_modules", lambda: None)
    monkeypatch.setitem(cli.registry._plugins, "fake", FakePlugin())

    result = CliRunner().invoke(app, [
        "scan", "127.0.0.1", "--modules", "fake", "--dry-run",
        "--scope-file", str(scope), "--config-file", str(cfg_path),
        "--db", str(tmp_path / "e.db"),
    ])
    assert result.exit_code == 0, result.output
    assert recorded == [("require", "locks/tools.lock.json")]
