"""LLM client tests — hermetic: no HTTP call is ever made.

A stub transport stands in for urllib, so error handling, auth header wiring,
and response parsing are asserted without touching any model endpoint.
"""

from __future__ import annotations

import json

import pytest

from saber.core.config import load_config
from saber.core.llm import HttpLlmClient, LlmError, StaticLlmClient


def _resp(content: str = "ok") -> bytes:
    return json.dumps({
        "choices": [{"message": {"role": "assistant", "content": content}}]
    }).encode("utf-8")


class StubTransport:
    """Records what the client sent and returns a canned response."""

    def __init__(self, content: str = "ok", fail: bool = False,
                 raw: bytes | None = None) -> None:
        self.content = content
        self.fail = fail
        self.raw = raw
        self.sent: list[tuple[str, dict, bytes]] = []

    def __call__(self, url: str, headers: dict, body: bytes) -> bytes:
        self.sent.append((url, headers, body))
        if self.fail:
            raise ConnectionError("connection refused")
        if self.raw is not None:
            return self.raw
        return _resp(self.content)


def test_http_client_sends_chat_completion_request() -> None:
    t = StubTransport("ranked")
    c = HttpLlmClient(transport=t)
    out = c.complete("triage me", system="be brief")

    assert out == "ranked"
    url, headers, body = t.sent[0]
    assert url == "http://127.0.0.1:8642/v1/chat/completions"
    sent = json.loads(body)
    assert sent["model"] == "hermes-agent"
    assert sent["messages"][0] == {"role": "system", "content": "be brief"}
    assert sent["messages"][1] == {"role": "user", "content": "triage me"}
    assert headers["Content-Type"] == "application/json"


def test_http_client_attaches_bearer_key_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_SERVER_KEY", "«redacted:sk-…»")
    t = StubTransport()
    c = HttpLlmClient(transport=t)
    c.complete("ping")

    assert t.sent[0][1]["Authorization"] == "Bearer «redacted:sk-…»"


def test_http_client_no_key_sends_no_auth_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("API_SERVER_KEY", raising=False)
    t = StubTransport()
    c = HttpLlmClient(transport=t)
    c.complete("ping")

    assert "Authorization" not in t.sent[0][1]


def test_http_client_custom_key_env_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OTHER_KEY", "key-2")
    t = StubTransport()
    c = HttpLlmClient(api_key_env="OTHER_KEY", transport=t)
    c.complete("ping")

    assert t.sent[0][1]["Authorization"] == "Bearer key-2"


def test_http_client_unreachable_raises_llm_error() -> None:
    c = HttpLlmClient(transport=StubTransport(fail=True))
    with pytest.raises(LlmError) as exc:
        c.complete("ping")
    # error describes the failure, never the credential
    assert "cannot reach LLM endpoint" in str(exc.value)


def test_http_client_non_json_response_raises() -> None:
    c = HttpLlmClient(transport=StubTransport(raw=b"<html>nope</html>"))
    with pytest.raises(LlmError):
        c.complete("ping")


def test_http_client_missing_choices_raises() -> None:
    bad = json.dumps({"error": "model not loaded"}).encode("utf-8")
    c = HttpLlmClient(transport=StubTransport(raw=bad))
    with pytest.raises(LlmError):
        c.complete("ping")


def test_static_client_returns_canned_response() -> None:
    c = StaticLlmClient("canned")
    assert c.complete("anything") == "canned"


def test_load_config_defaults_target_muskun_gateway() -> None:
    """The LLM default must stay the muskun API on this host.

    Saber shipped pointing at LM Studio (:1234), which is down more often
    than up here — triage silently fell back to deterministic ranking on
    every run. Assert the load_config() default so config drift is caught.
    """
    cfg = load_config(None)

    assert cfg.llm_base_url == "http://127.0.0.1:8642/v1"
    assert cfg.llm_model == "hermes-agent"
    assert cfg.llm_api_key_env == "API_SERVER_KEY"
