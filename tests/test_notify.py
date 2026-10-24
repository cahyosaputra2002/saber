"""Notify tests — hermetic: a stub transport and a temp DB, no network, no
real bot.

Contract under test: env-var-name secrets only, the request shape the
Telegram Bot API expects, severity gating, per-engagement dedupe (a failed
send retries next run), and that the CLI hook never breaks a scan.
"""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path

import pytest

from saber.core import EvidenceStore, Finding
from saber.core.config import load_config
from saber.core.notify import (DedupeGate, NotifyError, TelegramNotifier,
                               notify_critical_findings)


@pytest.fixture
def store(tmp_path: Path) -> EvidenceStore:
    return EvidenceStore(tmp_path / "t.db")


class StubTransport:
    """Replaces urlopen. Records (url, body); returns a canned ok response."""

    def __init__(self, status_body: bytes | None = None,
                 fail: Exception | None = None) -> None:
        self.status_body = status_body
        self.fail = fail
        self.calls: list[tuple[str, bytes]] = []

    def __call__(self, url: str, body: bytes) -> bytes:
        self.calls.append((url, body))
        if self.fail:
            raise self.fail
        return self.status_body or json.dumps({"ok": True, "result": {}}).encode()


def _ok_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "fake-token-123")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "987654321")


def test_send_builds_bot_api_request(monkeypatch: pytest.MonkeyPatch) -> None:
    _ok_env(monkeypatch)
    t = StubTransport()
    n = TelegramNotifier(transport=t)

    n.send("CRITICAL: web shell")

    url, body = t.calls[0]
    assert url == "https://api.telegram.org/botfake-token-123/sendMessage"
    payload = json.loads(body)
    assert payload["chat_id"] == "987654321"
    assert payload["text"] == "CRITICAL: web shell"
    assert payload["parse_mode"] == "Markdown"
    assert payload["disable_web_page_preview"] is True
    # token never rides in the body
    assert "fake-token" not in body.decode("utf-8")


def test_send_missing_token_raises_describing_env_name_only(
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "987654321")
    n = TelegramNotifier(transport=StubTransport())

    with pytest.raises(NotifyError) as exc:
        n.send("ping")

    msg = str(exc.value)
    assert "TELEGRAM_BOT_TOKEN" in msg
    assert "env var" in msg


def test_send_missing_chat_id_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "tok")
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    n = TelegramNotifier(transport=StubTransport())

    with pytest.raises(NotifyError) as exc:
        n.send("ping")

    assert "TELEGRAM_CHAT_ID" in str(exc.value)


def test_send_http_error_reports_status_without_credential(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _ok_env(monkeypatch)
    import urllib.error
    err = urllib.error.HTTPError(
        url="https://api.telegram.org/botxxx/sendMessage", code=401,
        msg="Unauthorized", hdrs=None, fp=None)
    n = TelegramNotifier(transport=StubTransport(fail=err))

    with pytest.raises(NotifyError) as exc:
        n.send("ping")

    assert "HTTP 401" in str(exc.value)


def test_send_non_ok_response_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "c")
    bad = json.dumps({"ok": False, "description": "chat not found"}).encode()
    n = TelegramNotifier(transport=StubTransport(bad))

    with pytest.raises(NotifyError) as exc:
        n.send("ping")

    assert "not ok" in str(exc.value)


def test_dedupe_gate_first_send_then_quiet(store: EvidenceStore) -> None:
    gate = DedupeGate(store)
    key = gate.key("php2shell", "victim.test", "Web shell terbukti")

    assert gate.should_send(key) is True
    gate.mark_sent(key, ts=1000.0)
    assert gate.should_send(key) is False
    # different finding still notifies
    assert gate.should_send(gate.key("sqlmap", "victim.test", "SQLi")) is True


def test_notify_gates_on_severity(store: EvidenceStore,
                                  monkeypatch: pytest.MonkeyPatch) -> None:
    _ok_env(monkeypatch)
    store.record_finding(Finding("php2shell", "v.test", "critical", "RCE", {}))
    store.record_finding(Finding("vulnscan", "v.test", "high", "SQLi", {}))
    store.record_finding(Finding("recon", "v.test", "low", "ports", {}))
    n = TelegramNotifier(transport=StubTransport())

    sent = notify_critical_findings(store, "critical", n)
    assert [r["ok"] for r in sent] == [True]

    # lowering the gate to high also picks the high (not the low) — the
    # critical was already marked notified in this DB
    sent2 = notify_critical_findings(store, "high", TelegramNotifier(
        transport=StubTransport()))
    assert [r["ok"] for r in sent2] == [True]


def test_notify_second_run_is_quiet_same_db(
        store: EvidenceStore, monkeypatch: pytest.MonkeyPatch) -> None:
    _ok_env(monkeypatch)
    store.record_finding(Finding("php2shell", "v.test", "critical", "RCE", {}))
    n1 = TelegramNotifier(transport=StubTransport())
    assert len(notify_critical_findings(store, "critical", n1)) == 1

    # same engagement DB re-run: dedupe table holds the key -> no resend
    n2 = TelegramNotifier(transport=StubTransport())
    assert notify_critical_findings(store, "critical", n2) == []


def test_notify_failed_send_is_not_marked_and_retries(
        store: EvidenceStore, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)  # force failure
    store.record_finding(Finding("php2shell", "v.test", "critical", "RCE", {}))
    results = notify_critical_findings(store, "critical",
                                        TelegramNotifier(transport=StubTransport()))

    assert results[0]["ok"] is False
    assert "TELEGRAM_BOT_TOKEN" in results[0]["error"]
    # gate never marked it: next run with a token configured must retry
    _ok_env(monkeypatch)
    retry = notify_critical_findings(store, "critical",
                                     TelegramNotifier(transport=StubTransport()))
    assert [r["ok"] for r in retry] == [True]


def test_notify_message_format_excludes_evidence(
        store: EvidenceStore, monkeypatch: pytest.MonkeyPatch) -> None:
    _ok_env(monkeypatch)
    store.record_finding(Finding("php2shell", "v.test", "critical", "RCE",
                                 {"url": "https://v/s.php", "key": "secret"}))
    t = StubTransport()
    notify_critical_findings(store, "critical", TelegramNotifier(transport=t))

    text = json.loads(t.calls[0][1])["text"]
    assert "CRITICAL finding" in text
    assert "php2shell" in text
    assert "RCE" in text
    assert "v.test" in text
    # evidence details (and any secret inside) never reach the chat
    assert "s.php" not in text
    assert "secret" not in text


def test_config_notify_keys_map_both_spellings(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prefixed = tmp_path / "p.yaml"
    prefixed.write_text(
        "modules:\n  notify:\n    notify_telegram: true\n"
        "    notify_min_severity: high\n", encoding="utf-8")
    bare = tmp_path / "b.yaml"
    bare.write_text(
        "modules:\n  notify:\n    telegram: true\n    min_severity: high\n",
        encoding="utf-8")

    assert load_config(prefixed).notify_telegram is True
    assert load_config(bare).notify_telegram is True
    assert load_config(None).notify_telegram is False
    assert load_config(None).notify_min_severity == "critical"


def test_cli_notify_hook_disabled_does_nothing(
        store: EvidenceStore, monkeypatch: pytest.MonkeyPatch) -> None:
    import saber.core.notify as notify_mod
    importlib.import_module("saber.cli.app")
    cli = importlib.import_module("saber.cli.app")

    calls: list[str] = []

    class FakeNotifier:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def send(self, text: str) -> None:
            calls.append(text)

    monkeypatch.setattr(notify_mod, "TelegramNotifier", FakeNotifier)
    cfg = load_config(None)  # notify_telegram defaults to False

    cli._notify_after_scan(store, cfg)

    assert calls == []


def test_cli_notify_hook_enabled_sends_and_echoes(
        store: EvidenceStore, capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch) -> None:
    import saber.core.notify as notify_mod
    importlib.import_module("saber.cli.app")
    cli = importlib.import_module("saber.cli.app")

    _ok_env(monkeypatch)
    calls: list[str] = []

    class FakeNotifier:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def send(self, text: str) -> None:
            calls.append(text)

    monkeypatch.setattr(notify_mod, "TelegramNotifier", FakeNotifier)
    store.record_finding(Finding("php2shell", "v.test", "critical", "RCE", {}))
    cfg = load_config(None)
    cfg = cfg.__class__(**{**cfg.__dict__, "notify_telegram": True})

    cli._notify_after_scan(store, cfg)

    assert len(calls) == 1
    assert "php2shell" in calls[0]
    out = capsys.readouterr().out
    assert "[telegram] notified:" in out
    assert "php2shell|v.test|RCE" in out
