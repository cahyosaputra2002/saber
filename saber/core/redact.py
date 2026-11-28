"""Data-egress redaction for anything that leaves the operator's machine.

Why this exists: triage sends recorded findings to an LLM. If that endpoint is
loopback, the data never leaves the box and redaction only hurts the model's
reasoning. If the endpoint is remote, the same payload carries client IPs,
internal hostnames, path segments and tokens to a third party — the one failure
mode that can end a client relationship rather than merely embarrass.

So redaction is *endpoint-aware*: applied only for non-loopback targets, with
stable placeholders (`<ip:1>`, `<host:2>`, …) so the model still sees structure
and the operator can map the answer back on this side.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# A placeholder keeps the token shape the model expects but removes the value.
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[\w.-]+)?\b")
_HOSTNAME = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:[a-zA-Z]{2,24}|internal|local|lan|corp)\b"
)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
# Bearer/basic credentials and long opaque tokens (hashes, cookies, API keys).
_AUTH = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_TOKEN = re.compile(r"\b[A-Za-z0-9_\-]{32,}\b")
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "0.0.0.0", "host.docker.internal"}


def is_local_endpoint(url: str) -> bool:
    """True when `url` points at this machine (no data leaves the box)."""
    try:
        from urllib.parse import urlsplit

        host = urlsplit(url if "://" in url else "//" + url).hostname or ""
    except ValueError:
        return False
    host = host.strip().strip("[]").lower()
    if host in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass
class Redactor:
    """Replace identifying values with stable placeholders.

    `keep` lists strings that must never be redacted (for example a public
    program's own domain, which the model needs to reason about). Matching is
    case-insensitive on the exact value.
    """

    keep: list[str] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict, repr=False)
    counts: dict[str, int] = field(default_factory=dict)

    def redact(self, text: str) -> str:
        if not text:
            return text
        protected: dict[str, str] = {}
        for i, value in enumerate(self.keep):
            if not value:
                continue
            token = f"\x00keep{i}\x00"
            protected[token] = value
            text = re.sub(re.escape(value), token, text, flags=re.IGNORECASE)

        text = self._sub("email", _EMAIL, text)
        text = self._sub("auth", _AUTH, text)
        text = self._sub("uuid", _UUID, text)
        text = self._sub("ip", _IPV4, text, validator=self._valid_ip)
        text = self._sub("ip", _IPV6, text, validator=self._valid_ip)
        text = self._sub("host", _HOSTNAME, text)
        text = self._sub("token", _TOKEN, text)

        for token, value in protected.items():
            text = text.replace(token, value)
        return text

    # ---------- internals ----------

    def _sub(self, kind: str, pattern: re.Pattern[str], text: str,
             validator=None) -> str:
        def repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if validator is not None and not validator(value):
                return value
            if value in self.mapping.values():
                return next(k for k, v in self.mapping.items() if v == value)
            idx = self.counts.get(kind, 0) + 1
            self.counts[kind] = idx
            placeholder = f"<{kind}:{idx}>"
            self.mapping[placeholder] = value
            return placeholder

        return pattern.sub(repl, text)

    @staticmethod
    def _valid_ip(value: str) -> bool:
        try:
            ipaddress.ip_address(value.split("%")[0])
            return True
        except ValueError:
            return False

    def restore(self, text: str) -> str:
        """Put the real values back (used on text we keep locally)."""
        for placeholder, value in self.mapping.items():
            text = text.replace(placeholder, value)
        return text

    @property
    def summary(self) -> dict[str, int]:
        return dict(self.counts)


__all__ = ["Redactor", "is_local_endpoint", "LOOPBACK_HOSTS"]
