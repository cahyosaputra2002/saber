"""MsfClient tests — hermetic: we stub pymetasploit3's client, never the daemon.

These tests pin the pymetasploit3 API surface MsfClient depends on. That
surface is version-sensitive — the library exposes module lists as *properties*
(.exploits, .auxiliary) rather than a .list(type) method, and session lists as
a .list property rather than a callable — so a silent API drift upstream would
break real runs. The tests catch that here instead of at engagement time.
"""

from __future__ import annotations

from typing import Any

import pytest

from saber.core.msf import MsfClient, MsfError


class FakeModules:
    """Mirrors pymetasploit3's ModuleManager: per-type *properties*."""

    def __init__(self) -> None:
        self._mods = {
            "exploits": ["aix/local/x", "unix/ssh/sshexec"],
            "auxiliary": ["scanner/portscan/tcp"],
            "post": ["multi/manage/shell_to_meterpreter"],
            "payloads": ["cmd/unix/reverse_python"],
            "encoders": ["x86/shikata_ga_nai"],
        }
        self.used: list[tuple[str, str]] = []

    @property
    def exploits(self) -> list[str]:
        return self._mods["exploits"]

    @property
    def auxiliary(self) -> list[str]:
        return self._mods["auxiliary"]

    @property
    def post(self) -> list[str]:
        return self._mods["post"]

    @property
    def payloads(self) -> list[str]:
        return self._mods["payloads"]

    @property
    def encoders(self) -> list[str]:
        return self._mods["encoders"]

    def use(self, module_type: str, name: str) -> "FakeModule":
        self.used.append((module_type, name))
        return FakeModule(name, module_type)


class FakeModule:
    def __init__(self, name: str, module_type: str) -> None:
        self.name = name
        self.module_type = module_type
        self.options: dict[str, Any] = {}
        self.info = {"name": "Generic Payload Handler",
                     "fullname": name, "rank": "manual"}
        self.executed_with: dict[str, Any] | None = None

    def __setitem__(self, key: str, value: Any) -> None:
        self.options[key] = value

    def execute(self, **kwargs: Any) -> dict[str, Any]:
        self.executed_with = kwargs
        return {"job_id": 7, "uuid": "abc-123"}


class FakeSessions:
    """pymetasploit3 exposes .list as a *property*, not a method."""

    def __init__(self, sessions: dict[int, dict[str, Any]] | None = None) -> None:
        self._list = sessions or {}
        self.stopped: list[int] = []
        self.commands: list[tuple[int, str]] = []

    @property
    def list(self) -> dict[int, dict[str, Any]]:
        return self._list

    def session(self, session_id: int) -> "FakeSession":
        if session_id not in self._list:
            raise KeyError(session_id)
        return FakeSession(session_id, self.commands, self.stopped)


class FakeSession:
    def __init__(self, session_id: int,
                 commands: list[tuple[int, str]],
                 stopped: list[int]) -> None:
        self._id = session_id
        self._commands = commands
        self._stopped = stopped

    def run_with_output(self, command: str) -> str:
        self._commands.append((self._id, command))
        return f"output of: {command}"

    def stop(self) -> None:
        self._stopped.append(self._id)


class FakeRpc:
    def __init__(self, sessions: dict[int, dict[str, Any]] | None = None) -> None:
        self.modules = FakeModules()
        self.sessions = FakeSessions(sessions)
        self.connected = False


@pytest.fixture
def msf() -> MsfClient:
    """A MsfClient pre-wired to a fake daemon, so connect() is a no-op."""
    rpc = FakeRpc()
    client = MsfClient(server="127.0.0.1", port=55552, ssl=True, password="msf")
    client._client = rpc
    client._connected = True
    return client


def test_connect_rejects_unreachable_daemon() -> None:
    """A dead daemon must raise MsfError, not leak the library exception."""
    client = MsfClient(server="127.0.0.1", port=55599, ssl=True, password="msf")
    with pytest.raises(MsfError) as exc:
        client.connect()
    assert "cannot reach msfrpcd" in str(exc.value)
    assert "55599" in str(exc.value)


def test_connect_is_lazy_and_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    """connect() must build the client from server/port/ssl, and only once."""
    client = MsfClient(server="10.10.14.20", port=55553, ssl=False,
                       password="hunter2")
    assert client._connected is False

    created: dict[str, Any] = {}
    rpc = FakeRpc()

    class Stub:
        def __init__(self, password: str, **kw: Any) -> None:
            created["password"] = password
            created["kwargs"] = kw

        @property
        def modules(self) -> FakeModules:
            return rpc.modules

        @property
        def sessions(self) -> FakeSessions:
            return rpc.sessions

    monkeypatch.setattr("pymetasploit3.msfrpc.MsfRpcClient", Stub)
    client.connect()
    assert client._connected is True
    # server/port/ssl are forwarded, not a URI string
    assert created["kwargs"] == {"server": "10.10.14.20", "port": 55553,
                                 "ssl": False}
    assert created["password"] == "hunter2"
    # second connect() is a no-op — no re-auth
    created.clear()
    client.connect()
    assert created == {}
def test_list_modules_uses_property_api(msf: MsfClient) -> None:
    """pymetasploit3 exposes module lists as properties, not .list(type)."""
    assert msf.list_modules("exploit") == ["aix/local/x", "unix/ssh/sshexec"]
    assert msf.list_modules("auxiliary") == ["scanner/portscan/tcp"]
    assert msf.list_modules("payload") == ["cmd/unix/reverse_python"]


def test_list_modules_rejects_unknown_type(msf: MsfClient) -> None:
    with pytest.raises(MsfError) as exc:
        msf.list_modules("nonexistent")
    assert "no such module type" in str(exc.value)


def test_module_info_uses_module_object(msf: MsfClient) -> None:
    """module_info must read the module object's .info, not a modules.info()."""
    info = msf.module_info("exploit", "exploit/multi/handler")
    assert info["name"] == "Generic Payload Handler"
    assert msf._client.modules.used[-1] == ("exploit", "exploit/multi/handler")


def test_execute_returns_job_id_from_result(msf: MsfClient) -> None:
    """The job id comes back from execute()'s return value, not the object."""
    res = msf.execute("auxiliary", "scanner/portscan/tcp",
                      {"RHOSTS": "10.10.14.5", "PORTS": "22"})
    assert res["job_id"] == 7
    assert res["module"] == "scanner/portscan/tcp"
    assert res["options"]["RHOSTS"] == "10.10.14.5"


def test_execute_carries_payload(msf: MsfClient) -> None:
    res = msf.execute("exploit", "unix/ssh/sshexec",
                      {"RHOSTS": "10.10.14.5"}, payload="cmd/unix/reverse_python")
    assert res["payload"] == "cmd/unix/reverse_python"


def test_list_sessions_reads_list_property(msf: MsfClient) -> None:
    """pymetasploit3's sessions.list is a property dict, not a method."""
    msf._client.sessions._list = {1: {"type": "shell"}, 3: {"type": "meterpreter"}}
    got = msf.list_sessions()
    assert sorted(got) == [1, 3]
    assert got[1]["type"] == "shell"


def test_session_run_uses_session_factory(msf: MsfClient) -> None:
    msf._client.sessions._list = {1: {"type": "shell"}}
    out = msf.session_run(1, "id")
    assert out == "output of: id"
    assert msf._client.sessions.commands == [(1, "id")]


def test_kill_session_stops_session(msf: MsfClient) -> None:
    msf._client.sessions._list = {1: {"type": "shell"}}
    msf.kill_session(1)
    assert msf._client.sessions.stopped == [1]


def test_errors_are_wrapped_as_msferror(msf: MsfClient) -> None:
    """Any library failure surfaces as MsfError with the call site in it."""
    msf._client.sessions._list = {}
    with pytest.raises(MsfError) as exc:
        msf.session_run(99, "id")
    assert "session_run(99, ...) failed" in str(exc.value)
