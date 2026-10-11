"""Metasploit RPC client wrapper.

Wraps pymetasploit3's MsfRpcClient behind a small injectable surface so that:
  - tests are hermetic (a stub stands in for the real daemon; we never
    actually connect to msfrpcd or launch an exploit during tests)
  - every daemon interaction has one choke point with consistent error
    handling, so a plugin cannot crash the whole run if msfrpcd is down

The real daemon (msfrpcd) runs in WSL2. This client is the Windows side.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class MsfProvider(Protocol):
    """Injectable Metasploit RPC surface. Modules use this, never the raw
    pymetasploit3 client, so nothing outside this file knows msgpack/HTTP."""

    def connect(self) -> None:
        """Establish and authenticate the daemon connection. Raises if down."""

    def list_modules(self, module_type: str) -> list[str]: ...

    def module_info(self, module_type: str, name: str) -> dict[str, Any]: ...

    def execute(self, module_type: str, name: str, options: dict[str, Any],
                payload: str | None = None) -> dict[str, Any]:
        """Run a module with the given options. Returns a job/console handle
        plus whatever metadata the daemon reported."""

    def list_sessions(self) -> dict[int, dict[str, Any]]: ...

    def session_info(self, session_id: int) -> dict[str, Any]: ...

    def session_run(self, session_id: int, command: str) -> str: ...

    def kill_session(self, session_id: int) -> None: ...


class MsfError(RuntimeError):
    """msfrpcd is unreachable, unauthenticated, or returned an error."""


@dataclass
class MsfClient:
    """Production client. Lazily connects on first use."""

    uri: str = "http://127.0.0.1:55552"
    password: str = "msf"
    ssl: bool = False
    _client: Any = field(default=None, repr=False)
    _connected: bool = field(default=False, repr=False)

    def connect(self) -> None:
        if self._connected:
            return
        try:
            from pymetasploit3.msfrpc import MsfRpcClient
        except ImportError as exc:  # pragma: no cover - env guard
            raise MsfError("pymetasploit3 is not installed") from exc
        try:
            self._client = MsfRpcClient(self.password, uri=self.uri, ssl=self.ssl)
        except Exception as exc:
            raise MsfError(
                f"cannot reach msfrpcd at {self.uri} — is the daemon running? "
                f"(in WSL2: msfrpcd -P {self.password} -a 0.0.0.0 -p 55552)"
            ) from exc
        self._connected = True

    def _modules(self) -> Any:
        self.connect()
        return self._client.modules

    def list_modules(self, module_type: str) -> list[str]:
        try:
            return list(self._modules().list(module_type))
        except Exception as exc:
            raise MsfError(f"list_modules({module_type!r}) failed") from exc

    def module_info(self, module_type: str, name: str) -> dict[str, Any]:
        try:
            return self._modules().info(module_type, name)
        except Exception as exc:
            raise MsfError(f"module_info({module_type!r}, {name!r}) failed") from exc

    def execute(self, module_type: str, name: str, options: dict[str, Any],
                payload: str | None = None) -> dict[str, Any]:
        try:
            mod = self._modules().use(module_type, name)
            for key, value in options.items():
                mod[key] = value
            if payload:
                mod.execute(payload=payload)
            else:
                mod.execute()
            return {"module": name, "job_id": getattr(mod, "job_id", None),
                    "options": dict(options), "payload": payload}
        except Exception as exc:
            raise MsfError(f"execute({module_type!r}, {name!r}) failed") from exc

    def list_sessions(self) -> dict[int, dict[str, Any]]:
        try:
            self.connect()
            raw = self._client.sessions
            return {int(k): dict(v) for k, v in raw.items()}
        except Exception as exc:
            raise MsfError("list_sessions failed") from exc

    def session_info(self, session_id: int) -> dict[str, Any]:
        try:
            self.connect()
            return dict(self._client.sessions.session_info(session_id))
        except Exception as exc:
            raise MsfError(f"session_info({session_id}) failed") from exc

    def session_run(self, session_id: int, command: str) -> str:
        try:
            self.connect()
            session = self._client.sessions.session(session_id)
            return session.run_with_output(command)
        except Exception as exc:
            raise MsfError(f"session_run({session_id}, ...) failed") from exc

    def kill_session(self, session_id: int) -> None:
        try:
            self.connect()
            self._client.sessions.session(session_id).stop()
        except Exception as exc:
            raise MsfError(f"kill_session({session_id}) failed") from exc
