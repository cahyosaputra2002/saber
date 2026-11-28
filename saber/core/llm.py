"""LLM client — OpenAI-compatible chat completions over stdlib urllib.

No dependency, no daemon. The provider surface is injectable so the triage
plugin never knows it is talking to HTTP, and tests are hermetic (a stub stands
in for the model; no network call is ever made).

The API key is read from an environment variable (configurable name, default
SABER_LLM_API_KEY). It is never logged, never echoed into errors verbatim —
LlmError messages describe the failure, not the credential.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Protocol

from .redact import Redactor, is_local_endpoint


class LlmProvider(Protocol):
    """Injectable model surface. Triage uses this, never raw HTTP."""

    def complete(self, prompt: str, system: str = "") -> str:
        """Generate a completion for `prompt`. Raises LlmError on failure."""
        ...


class LlmError(RuntimeError):
    """The model endpoint is unreachable, unauthenticated, or returned garbage.

    Distinguished from a *parse* failure: an unparseable-but-successful response
    is still an error the caller should see, but the triage plugin treats both
    the same way — fall back to deterministic ranking.
    """


@dataclass
class HttpLlmClient:
    """Production client. Talks to any OpenAI-compatible /chat/completions API.

    Defaults assume a local server (the muskun gateway on 8642 on this host)
    so a fully offline engagement works out of the box; point base_url at a
    hosted endpoint only when the operator accepts that finding data leaves
    the box. When the endpoint is down, callers fall back to deterministic
    ranking — see the triage plugin.
    """

    base_url: str = "http://127.0.0.1:8642/v1"
    model: str = "hermes-agent"
    api_key_env: str = "API_SERVER_KEY"
    timeout_sec: int = 60
    max_tokens: int = 2048
    temperature: float = 0.2
    transport: Any = None          # injectable urllib.open - tests never hit network
    # Egress policy. A loopback endpoint keeps everything on this machine, so
    # redaction would only cost the model context. A remote endpoint means
    # client IPs, hostnames and tokens go to a third party: that requires an
    # explicit opt-in and is redacted by default.
    allow_remote: bool = False
    redact_remote: bool = True
    keep_literals: list[str] = field(default_factory=list)
    _calls: list[dict[str, Any]] = field(default_factory=list, repr=False)
    last_redaction: dict[str, int] | None = field(default=None, repr=False)
    last_mapping: dict[str, str] | None = field(default=None, repr=False)

    # ---------- key handling ----------

    def _api_key(self) -> str | None:
        return os.environ.get(self.api_key_env)

    # ---------- transport ----------

    def _post(self, url: str, headers: dict[str, str], body: bytes) -> bytes:
        if self.transport is not None:
            return self.transport(url, headers, body)
        import urllib.request
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            return resp.read()

    # ---------- main ----------

    def _apply_egress_policy(self, prompt: str, system: str) -> tuple[str, str]:
        """Refuse or scrub payload before it leaves the machine."""
        if is_local_endpoint(self.base_url):
            self.last_redaction = None
            return prompt, system
        if not self.allow_remote:
            raise LlmError(
                f"LLM endpoint {self.base_url} is not loopback: findings would "
                f"leave this machine. Set modules.triage.llm_allow_remote: true "
                f"(and check the provider's data policy) to allow that, or point "
                f"llm_base_url at a local server."
            )
        if not self.redact_remote:
            self.last_redaction = {"redaction": 0}
            return prompt, system
        redactor = Redactor(keep=list(self.keep_literals))
        clean_prompt = redactor.redact(prompt)
        clean_system = redactor.redact(system)
        self.last_redaction = redactor.summary
        self.last_mapping = dict(redactor.mapping)
        return clean_prompt, clean_system

    def complete(self, prompt: str, system: str = "") -> str:
        prompt, system = self._apply_egress_policy(prompt, system)
        url = f"{self.base_url.rstrip('/')}/chat/completions"
        key = self._api_key()
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        # Prompts are recorded *after* the egress policy, so an audit trail of
        # this process never contains more than what was actually transmitted.
        self._calls.append({
            "url": url, "model": self.model, "prompt": prompt,
            "redaction": self.last_redaction,
        })

        try:
            raw = self._post(url, headers, json.dumps(payload).encode("utf-8"))
        except Exception as exc:
            raise LlmError(
                f"cannot reach LLM endpoint at {self.base_url} — "
                f"is the model server running? ({type(exc).__name__})"
            ) from exc

        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise LlmError("LLM endpoint returned non-JSON response") from exc

        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LlmError(
                f"LLM response missing choices[0].message.content — "
                f"got: {str(data)[:200]}"
            ) from exc


@dataclass
class StaticLlmClient:
    """Deterministic stand-in. Returns a canned response for every prompt.

    Used as the default in dry-run mode and as a probe: if the operator points
    triage at a model that is down, this is what the tests look like.
    """

    response: str = ""

    def complete(self, prompt: str, system: str = "") -> str:
        return self.response


__all__ = ["LlmProvider", "LlmError", "HttpLlmClient", "StaticLlmClient"]
