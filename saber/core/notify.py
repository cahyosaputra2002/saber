"""Telegram notifications for time-critical findings.

Engineering pattern lifted from the Mata Elang alert bridge (which has run
daily against BMKG/CCTV/FIRMS feeds since Oct 2026): the bot token and chat
id come from environment variables (only the NAMES are configured — values
never enter config, code, or git), the call is a plain stdlib urllib POST
to api.telegram.org, and a dedupe gate stops the same event notifying
twice.

Dedupe state lives INSIDE the engagement database (a `notified` table),
so a re-run of the same engagement stays quiet while a fresh engagement
database starts clean — matching how the bridge's seen.json scoped state
per feed. This is plumbing the CLI calls after a run, not a plugin: the
transport is injectable so tests never touch the network or a real bot.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .evidence import EvidenceStore
from .report import SEVERITY_ORDER

# Dedupe key: findings are identified by module+target+title (the same
# identity contract the FlowAudit rerun diff uses — DB row ids are not
# stable across engagement databases).


class NotifyError(RuntimeError):
    """A notification could not be sent. Describes the failure, never the
    credential: error messages carry env var names and status codes only."""


def _env(name: str) -> str | None:
    """Read a value from the process environment (name only, never echoed)."""
    value = os.environ.get(name)
    return value if value else None


@dataclass
class TelegramNotifier:
    """Posts a message to one Telegram chat via the Bot API.

    Constructor takes env var NAMES; secrets are read at send time from the
    environment, so nothing sensitive is stored in config or the object.
    """

    bot_token_env: str = "TELEGRAM_BOT_TOKEN"
    chat_id_env: str = "TELEGRAM_CHAT_ID"
    api_base: str = "https://api.telegram.org"
    timeout_sec: int = 15
    # injectable urlopen replacement: (url, body) -> bytes, raises on error.
    # Tests inject a stub; production goes through urllib.
    transport: Callable[[str, bytes], bytes] | None = None
    _calls: list[tuple[str, bytes]] = field(default_factory=list, repr=False)

    # ---------- transport ----------

    def _post(self, url: str, body: bytes) -> dict[str, Any]:
        import urllib.error
        import urllib.request
        try:
            if self.transport is not None:
                raw = self.transport(url, body)
            else:
                req = urllib.request.Request(
                    url, data=body,
                    headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as r:
                    raw = r.read()
        except urllib.error.HTTPError as exc:
            # Telegram returns 401 for a bad token, 400 for a bad chat id,
            # 429 when rate limited. Read the body for why; the token never
            # appears in anything we keep.
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "ignore")[:200]
            except Exception:
                pass
            raise NotifyError(
                f"Telegram API returned HTTP {exc.code} — {detail}") from exc
        except NotifyError:
            raise
        except Exception as exc:
            raise NotifyError(
                f"cannot reach Telegram API ({type(exc).__name__})") from exc
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise NotifyError("Telegram API returned non-JSON response") from exc
        if not isinstance(data, dict) or not data.get("ok"):
            raise NotifyError(
                f"Telegram API call was not ok — got: {str(data)[:200]}")
        return data

    # ---------- main ----------

    def send(self, text: str) -> dict[str, Any]:
        """Post `text` to the configured chat. Raises NotifyError."""
        token = _env(self.bot_token_env)
        if not token:
            raise NotifyError(
                f"env var {self.bot_token_env} is not set — cannot authenticate;"
                " notification skipped (set the token in the environment,"
                " never in the config file)")
        chat_id = _env(self.chat_id_env)
        if not chat_id:
            raise NotifyError(
                f"env var {self.chat_id_env} is not set — no chat to notify;"
                " notification skipped")

        url = f"{self.api_base.rstrip('/')}/bot{token}/sendMessage"
        body = json.dumps({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "Markdown",
            "disable_web_page_preview": True,
        }).encode("utf-8")
        self._calls.append((url, body))
        return self._post(url, body)


def _message_for(f: dict[str, Any]) -> str:
    """Format one finding as a short Telegram message.

    Markdown-safe enough for a title; evidence is NOT included — findings
    may carry redacted hashes, but a notification is the trigger to open the
    report, not a channel for detail. Never include secrets: plugins store
    sha256-16 only, and that stays out of chat too.
    """
    return (f"*CRITICAL finding* `{f['module']}`\n"
            f"{f['title']}\n"
            f"Target: `{f['target']}`\n"
            f"Laporan: `saber report --style flowaudit`")


@dataclass
class DedupeGate:
    """Per-engagement 'already notified' gate backed by the evidence DB.

    A fresh engagement database starts with an empty gate, so a recurring
    finding in a NEW engagement notifies again; a re-run of the SAME one
    does not spam the operator.
    """

    store: EvidenceStore

    def _ensure(self) -> None:
        assert self.store._conn is not None
        self.store._conn.execute(
            "CREATE TABLE IF NOT EXISTS notified ("
            "  key TEXT PRIMARY KEY,"
            "  ts REAL NOT NULL)")

    def key(self, module: str, target: str, title: str) -> str:
        return f"{module}|{target}|{title}"

    def should_send(self, key: str) -> bool:
        if not self.store.enabled:
            return True
        self._ensure()
        assert self.store._conn is not None
        row = self.store._conn.execute(
            "SELECT 1 FROM notified WHERE key = ?", (key,)).fetchone()
        return row is None

    def mark_sent(self, key: str, ts: float | None = None) -> None:
        if not self.store.enabled:
            return
        self._ensure()
        assert self.store._conn is not None
        self.store._conn.execute(
            "INSERT OR REPLACE INTO notified (key, ts) VALUES (?, ?)",
            (key, ts if ts is not None else time.time()))
        self.store._conn.commit()


def notify_critical_findings(store: EvidenceStore, min_severity: str,
                             notifier: TelegramNotifier,
                             clock: Callable[[], float] = time.time
                             ) -> list[dict[str, Any]]:
    """Notify on findings at or above `min_severity`, dedupe-gated.

    Returns one result dict per send attempt (sent or failed) so the CLI can
    report honestly. Never raises: a notification problem must not fail the
    scan that produced the findings.
    """
    threshold = (SEVERITY_ORDER.index(min_severity)
                 if min_severity in SEVERITY_ORDER else 0)
    gate = DedupeGate(store)
    results: list[dict[str, Any]] = []

    for f in store.all_findings():
        sev = f.get("severity", "info")
        if sev not in SEVERITY_ORDER:
            continue
        if SEVERITY_ORDER.index(sev) > threshold:
            continue
        key = gate.key(f["module"], f["target"], f["title"])
        if not gate.should_send(key):
            continue
        try:
            notifier.send(_message_for(f))
            gate.mark_sent(key, clock())
            results.append({"key": key, "ok": True})
        except NotifyError as exc:
            # Do not mark as sent: a retry next run should try again.
            results.append({"key": key, "ok": False, "error": str(exc)})
    return results


__all__ = ["TelegramNotifier", "DedupeGate", "NotifyError",
           "notify_critical_findings"]
