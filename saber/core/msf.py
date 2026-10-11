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

    server: str = "127.0.0.1"
    port: int = 55552
    password: str = "msf"
    ssl: bool = True                 # msfrpcd enables SSL by default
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
            self._client = MsfRpcClient(
                self.password, server=self.server, port=self.port, ssl=self.ssl)
        except Exception as exc:
            raise MsfError(
                f"cannot reach msfrpcd at {self.server}:{self.port} "
                f"({'ssl' if self.ssl else 'plain'}) — is the daemon running? "
                f"(in WSL2: msfrpcd -P {self.password} -a 0.0.0.0 -p {self.port})"
            ) from exc
        self._connected = True

    def _modules(self) -> Any:
        self.connect()
        return self._client.modules

    def list_modules(self, module_type: str) -> list[str]:
        # pymetasploit3 exposes module lists as properties per type
        _by_type = {"exploit": "exploits", "auxiliary": "auxiliary",
                    "post": "post", "payload": "payloads",
                    "encoder": "encoders", "nop": "nops", "evasion": "evasion"}
        attr = _by_type.get(module_type, module_type)
        if not hasattr(self._modules(), attr):
            raise MsfError(f"list_modules({module_type!r}) failed: "
                           f"no such module type on the daemon")
        try:
            return list(getattr(self._modules(), attr))
        except Exception as exc:
            raise MsfError(f"list_modules({module_type!r}) failed") from exc

    def module_info(self, module_type: str, name: str) -> dict[str, Any]:
        try:
            mod = self._modules().use(module_type, name)
            return dict(mod.info)
        except Exception as exc:
            raise MsfError(f"module_info({module_type!r}, {name!r}) failed") from exc

    def execute(self, module_type: str, name: str, options: dict[str, Any],
                payload: str | None = None) -> dict[str, Any]:
        try:
            mod = self._modules().use(module_type, name)
            for key, value in options.items():
                mod[key] = value
            if payload:
                ran = mod.execute(payload=payload)
            else:
                ran = mod.execute()
            # pymetasploit3 returns {'job_id', 'uuid'} from execute() itself;
            # the module object carries no job id afterwards.
            job_id = ran.get("job_id") if isinstance(ran, dict) else None
            return {"module": name, "job_id": job_id,
                    "options": dict(options), "payload": payload}
        except Exception as exc:
            raise MsfError(f"execute({module_type!r}, {name!r}) failed") from exc

    def list_sessions(self) -> dict[int, dict[str, Any]]:
        try:
            self.connect()
            return {int(k): dict(v)
                    for k, v in self._client.sessions.list.items()}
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
