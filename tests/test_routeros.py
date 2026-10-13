"""RouterOS plugin tests - hermetic: no socket is ever opened.

A fake RouterOS answers /login and /<menu>/print sentences from an in-memory
config table, so the word-level protocol, the sara checks, scope handling,
dry-run, the failure modes and evidence recording are all asserted
deterministically. The fake socket is injected the same way nmap's stub runner
is, so nothing here touches the network.
"""

from __future__ import annotations

import binascii
import hashlib
import json

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.routeros import (
    RouterOSApi,
    RouterOSLoginError,
    RouterOSProtocolError,
    RouterOSPlugin,
    _WordReader,
    encode_length,
    decode_length_prefix,
    encode_word,
)

IN_SCOPE = "10.10.14.10"
OUT_OF_SCOPE = "10.10.14.5"          # denied inside an allowed /24, on purpose

# 16-byte RouterOS login challenge, hex-encoded as the protocol sends it.
CHALLENGE = "0123456789abcdef0123456789abcdef"


def _login_response(password: str, challenge: str = CHALLENGE) -> str:
    """What RouterOS expects: 00 + md5(0x00 + password + raw challenge)."""
    salt = binascii.unhexlify(challenge)
    return "00" + hashlib.md5(b"\x00" + password.encode() + salt).hexdigest()


# ---------------------------------------------------------------------------
# Canned router configurations
# ---------------------------------------------------------------------------

# Every check finds something here. Values are what the router would send;
# booleans and ints are rendered to their wire form by the fake router.
BAD_MENUS = {
    "ip/service": [
        {"name": "telnet", "port": 23, "address": "", "disabled": False, "dynamic": False},
        {"name": "ftp", "port": 21, "address": "", "disabled": False, "dynamic": False},
        {"name": "www", "port": 80, "address": "10.10.14.0/24", "disabled": False, "dynamic": False},
        {"name": "api", "port": 8728, "address": "10.10.14.0/24", "disabled": True, "dynamic": False},
        {"name": "ssh", "port": 22, "address": "10.10.14.0/24", "disabled": False, "dynamic": False},
        {"name": "api-ssl", "port": 8729, "address": "10.10.14.0/24", "disabled": False, "dynamic": True},
    ],
    "user": [
        {"name": "admin", "group": "full", "address": "", "disabled": False},
        {"name": "auditor", "group": "read", "address": "10.10.14.0/24", "disabled": False},
    ],
    "tool/mac-server/mac-winbox": {"allowed-interface-list": "all"},
    "ip/neighbor/discovery-settings": {"discover-interface-list": "all", "protocol": "mndp,lldp"},
    "ip/ssh": {"strong-crypto": False},
    "ip/smb": {"enabled": True, "interfaces": "all"},
    "ip/upnp": {"enabled": True},
    "snmp": {"enabled": True},
    "snmp/community": [
        {"name": "public", "addresses": "", "write-access": True, "disabled": False},
        {"name": "nms-ro", "addresses": "10.10.14.5", "write-access": False, "disabled": False},
        {"name": "private", "addresses": "", "write-access": False, "disabled": True},
    ],
    "ip/dns": {"allow-remote-requests": True, "servers": "8.8.8.8"},
    "user/settings": {"minimum-password-length": 0},
}

# Hardened router: every check passes.
CLEAN_MENUS = {
    "ip/service": [
        {"name": "telnet", "port": 23, "address": "10.10.14.0/24", "disabled": True, "dynamic": False},
        {"name": "ftp", "port": 21, "address": "10.10.14.0/24", "disabled": True, "dynamic": False},
        {"name": "www", "port": 80, "address": "10.10.14.0/24", "disabled": True, "dynamic": False},
        {"name": "api", "port": 8728, "address": "10.10.14.0/24", "disabled": True, "dynamic": False},
        {"name": "ssh", "port": 22, "address": "10.10.14.0/24", "disabled": False, "dynamic": False},
        {"name": "api-ssl", "port": 8729, "address": "10.10.14.0/24", "disabled": False, "dynamic": False},
    ],
    "user": [
        {"name": "auditor", "group": "read", "address": "10.10.14.0/24", "disabled": False},
        {"name": "admin", "group": "full", "address": "10.10.14.0/24", "disabled": True},
    ],
    "tool/mac-server/mac-winbox": {"allowed-interface-list": "mgmt"},
    "ip/neighbor/discovery-settings": {"discover-interface-list": "lan", "protocol": "mndp"},
    "ip/ssh": {"strong-crypto": True},
    "ip/smb": {"enabled": False, "interfaces": "all"},
    "ip/upnp": {"enabled": False},
    "snmp": {"enabled": False},
    "snmp/community": [
        {"name": "nms-ro", "addresses": "10.10.14.5", "write-access": False, "disabled": False},
    ],
    "ip/dns": {"allow-remote-requests": False, "servers": "8.8.8.8"},
    "user/settings": {"minimum-password-length": 12},
}

# RouterOS 6 shape: no /user/settings, no mac-winbox menu, SMB absent.
V6_MENUS = {
    "ip/service": [
        {"name": "ssh", "port": 22, "address": "10.10.14.0/24", "disabled": False, "dynamic": False},
        {"name": "api-ssl", "port": 8729, "address": "10.10.14.0/24", "disabled": False, "dynamic": False},
    ],
    "user": [{"name": "auditor", "group": "read", "address": "10.10.14.0/24", "disabled": False}],
    "ip/neighbor/discovery-settings": {"discover-interface-list": "lan"},
    "ip/ssh": {"strong-crypto": True},
    "ip/upnp": {"enabled": False},
    "snmp": {"enabled": False},
    "snmp/community": [],
    "ip/dns": {"allow-remote-requests": False, "servers": "8.8.8.8"},
}


# ---------------------------------------------------------------------------
# Fake RouterOS + injectable sockets
# ---------------------------------------------------------------------------


class _ChunkedReader:
    """Feeds a byte buffer to a recv-like callable, honoring the size asked for."""

    def __init__(self, data: bytes, per_call: int | None = None) -> None:
        self._data = data
        self._per_call = per_call

    def __call__(self, count: int) -> bytes:
        if self._per_call is not None:
            count = self._per_call
        chunk, self._data = self._data[:count], self._data[count:]
        return chunk


def _decode_sentences(payload: bytes) -> list[list[str]]:
    """Split a buffer into sentences. Independent of the plugin's reader, so
    the words the plugin writes are checked instead of echoed back at it."""
    sentences: list[list[str]] = []
    current: list[str] = []
    i, n = 0, len(payload)
    while i < n:
        first = payload[i]
        i += 1
        if first == 0x00:                        # zero-length word ends a sentence
            sentences.append(current)
            current = []
            continue
        value, extra = decode_length_prefix(first)
        length = value
        for _ in range(extra):
            length = (length << 8) + payload[i]
            i += 1
        if i + length > n:
            raise AssertionError(f"truncated word in sentence {current!r}")
        current.append(payload[i:i + length].decode())
        i += length
    if current:
        raise AssertionError(f"sentence missing its terminator: {current!r}")
    return sentences


class FakeRouter:
    """Answers RouterOS API sentences from an in-memory menu table.

    A list menu answers with one !re per entry, a settings menu answers with
    attributes on !done, and an unregistered menu answers with !trap, the way
    a real router says "no such command". Every sentence received is decoded
    and recorded, so the tests assert exactly which menus were queried - and
    that no write command was ever sent.
    """

    def __init__(self, menus: dict | None = None, *,
                 challenge: str = CHALLENGE,
                 login_message: str = "",
                 bool_style: str = "v6",
                 reject_plain: bool = False) -> None:
        self.menus = dict(menus or {})
        self.challenge = challenge
        self.login_message = login_message      # non-empty -> login is rejected
        # RouterOS before 6.43 accepts only the MD5 response.
        self.reject_plain = reject_plain
        self.sentences: list[list[str]] = []
        self.logins: list[dict[str, str]] = []
        # RouterOS 6 wires booleans as yes/no; 7.x uses true/false.
        self._bool = {"v6": ("yes", "no"), "v7": ("true", "false")}[bool_style]

    # -- protocol --------------------------------------------------------

    @staticmethod
    def _sentence(*words: str) -> bytes:
        return b"".join(encode_word(w.encode()) for w in words) + b"\x00"

    def _wire(self, value: object) -> str:
        if value is True:
            return self._bool[0]
        if value is False:
            return self._bool[1]
        return str(value)

    def _attrs(self, attrs: dict) -> list[str]:
        return [f"={key}={self._wire(value)}" for key, value in attrs.items()]

    def _answer(self, words: list[str]) -> bytes:
        command = words[0]
        if command == "/login":
            attrs = dict(w.split("=", 2)[1:] for w in words[1:] if w.startswith("="))
            self.logins.append(attrs)
            if "name" not in attrs:
                # None = RouterOS 6.43+, which answers without a challenge.
                if self.challenge is None:
                    return self._sentence("!done")
                return self._sentence("!done", f"=ret={self.challenge}")
            if "password" in attrs and self.reject_plain:
                return (self._sentence("!trap",
                                      "=message=invalid user name or password (6)")
                        + self._sentence("!done"))
            if self.login_message:
                # A rejected login ends with !trap followed by a second
                # !done; leaving that !done in the buffer used to mask the
                # failure of the retry that followed.
                return (self._sentence("!trap", f"=message={self.login_message}")
                        + self._sentence("!done"))
            return self._sentence("!done")
        if command.endswith("/print"):
            path = command[1:-len("/print")]
            if path not in self.menus:
                return (self._sentence("!trap", "=message=no such command or directory")
                        + self._sentence("!done"))
            entries = self.menus[path]
            if isinstance(entries, dict):            # settings menu
                return self._sentence("!done", *self._attrs(entries))
            out = b"".join(self._sentence("!re", *self._attrs(entry))
                           for entry in entries)
            return out + self._sentence("!done")

        raise AssertionError(f"audit sent something other than /login or /print: {words}")
    # -- socket plumbing --------------------------------------------------

    def receive(self, payload: bytes) -> bytes:
        out = b""
        for sentence in _decode_sentences(payload):
            self.sentences.append(sentence)
            out += self._answer(sentence)
        return out


class FakeSocket:
    """Socket whose writes the fake router answers synchronously."""

    def __init__(self, router: FakeRouter) -> None:
        self.router = router
        self._out = b""
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self._out += self.router.receive(data)

    def recv(self, count: int) -> bytes:
        if not self._out:
            raise AssertionError("router has nothing more to send; the plugin read past a reply")
        chunk, self._out = self._out[:count], self._out[count:]
        return chunk

    def close(self) -> None:
        self.closed = True


class FakeSocketFactory:
    """Injectable socket factory: hands out fake sockets and records the calls."""

    def __init__(self, router: FakeRouter) -> None:
        self.router = router
        self.sockets: list[FakeSocket] = []
        self.calls: list[tuple[str, int, float]] = []

    def __call__(self, host: str, port: int, timeout: float) -> FakeSocket:
        self.calls.append((host, int(port), timeout))
        sock = FakeSocket(self.router)
        self.sockets.append(sock)
        return sock


class ExplodingSocketFactory:
    def __call__(self, host: str, port: int, timeout: float) -> object:
        raise AssertionError("plugin must not open a socket in this test")


class RefusedSocketFactory:
    def __call__(self, host: str, port: int, timeout: float) -> object:
        raise ConnectionRefusedError(111, "Connection refused")


class RecordingSslWrapper:
    """Stands in for the TLS handshake: records, does not encrypt."""

    def __init__(self) -> None:
        self.wrapped: list[tuple[str, int]] = []

    def __call__(self, sock: object, host: str) -> object:
        self.wrapped.append((host, sock.port if hasattr(sock, "port") else 8729))
        return sock


class ExplodingSslWrapper:
    def __call__(self, sock: object, host: str) -> object:
        raise AssertionError("plugin must not wrap TLS in this test")


class GarbageSocket:
    """A live socket that answers with undecodable bytes."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.closed = False

    def sendall(self, data: bytes) -> None:
        pass

    def recv(self, count: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""

    def close(self) -> None:
        self.closed = True


class GarbageSocketFactory:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.sockets: list[GarbageSocket] = []

    def __call__(self, host: str, port: int, timeout: float) -> GarbageSocket:
        sock = GarbageSocket(self._chunks)
        self.sockets.append(sock)
        return sock


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["10.10.14.0/24"], deny=[OUT_OF_SCOPE])
    gate = ScopeGate(scope)
    store = EvidenceStore(tmp_path / "saber.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _findings(ctx: ModuleContext) -> list[tuple[str, str, str]]:
    rows = ctx.evidence._conn.execute(
        "SELECT module, severity, title FROM findings").fetchall()
    return rows


def _audit_detail(ctx: ModuleContext) -> str:
    rows = ctx.evidence._conn.execute("SELECT detail FROM audit_log").fetchall()
    return json.dumps([r[0] for r in rows])


def _run(ctx: ModuleContext, router: FakeRouter, targets=None, **kwargs):
    factory = FakeSocketFactory(router)
    plugin = RouterOSPlugin(socket_factory=factory,
                            ssl_wrapper=RecordingSslWrapper(), **kwargs)
    return plugin.run(targets if targets is not None else [IN_SCOPE], ctx), factory


# ---------------------------------------------------------------------------
# word encoding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("length,expected", [
    (0x00, b"\x00"),
    (0x01, b"\x01"),
    (0x7F, b"\x7f"),
    (0x80, b"\x80\x80"),
    (0x3FFF, b"\xbf\xff"),
    (0x4000, b"\xc0\x40\x00"),
    (0x1FFFFF, b"\xdf\xff\xff"),
    (0x200000, b"\xe0\x20\x00\x00"),
    (0xFFFFFFF, b"\xef\xff\xff\xff"),
    (0x10000000, b"\xf0\x10\x00\x00\x00"),
])
def test_routeros_encode_length_matches_spec(length: int, expected: bytes) -> None:
    assert encode_length(length) == expected


def test_routeros_reader_decodes_every_prefix_form() -> None:
    blob = (b"\x06/login"                 # 1-byte prefix
            b"\x0b=name=admin"            # 1-byte prefix
            b"\x80\x02ab"                 # 2-byte prefix
            b"\xc0\x00\x02cd"             # 3-byte prefix
            b"\x00")                      # end of sentence
    reader = _WordReader(_ChunkedReader(blob))
    assert reader.word() == b"/login"
    assert reader.word() == b"=name=admin"
    assert reader.word() == b"ab"
    assert reader.word() == b"cd"
    assert reader.word() == b""


def test_routeros_reader_tolerates_one_byte_recvs() -> None:
    blob = b"\x80\x0a0123456789" + b"\x00"
    reader = _WordReader(_ChunkedReader(blob, per_call=1))
    assert reader.word() == b"0123456789"
    assert reader.word() == b""


def test_routeros_reader_rejects_reserved_control_byte() -> None:
    reader = _WordReader(_ChunkedReader(b"\xff\x00"))
    with pytest.raises(RouterOSProtocolError, match="control byte"):
        reader.word()


def test_routeros_reader_rejects_truncated_word() -> None:
    reader = _WordReader(_ChunkedReader(b"\x05ab"))
    with pytest.raises(RouterOSProtocolError, match="closed mid-sentence"):
        reader.word()


# ---------------------------------------------------------------------------
# login
# ---------------------------------------------------------------------------


def test_routeros_login_sends_md5_challenge_response(ctx: ModuleContext) -> None:
    # Pre-6.43 firmware answers the cleartext attempt with !trap, so the MD5
    # response is the sentence that logs in.
    router = FakeRouter(CLEAN_MENUS, reject_plain=True)
    _run(ctx, router, password="hunter2")
    assert router.logins[1] == {"name": "admin", "password": "hunter2"}
    assert router.logins[2]["name"] == "admin"
    assert router.logins[2]["response"] == _login_response("hunter2")
    # The cleartext password never reaches the wire in the challenge flow.
    assert "password" not in router.logins[2]


def test_routeros_login_falls_back_to_plain_credentials(ctx: ModuleContext) -> None:
    router = FakeRouter(CLEAN_MENUS, challenge=None)   # 6.43+: no =ret=
    _run(ctx, router, username="ops", password="hunter2")
    assert router.logins[1] == {"name": "ops", "password": "hunter2"}


def test_routeros_login_challenge_is_validated(ctx: ModuleContext) -> None:
    # Only the MD5 fallback ever sees the challenge, so a non-hex =ret=
    # surfaces from there.
    router = FakeRouter(CLEAN_MENUS, challenge="no-hex-chars-here",
                        reject_plain=True)
    _, factory = _run(ctx, router, password="hunter2")
    assert factory.sockets[0].closed is True
    assert "routeros.protocol_error" in _audit_actions(ctx)


def test_routeros_login_rejection_is_reported(ctx: ModuleContext) -> None:
    router = FakeRouter(CLEAN_MENUS,
                        login_message="invalid user name or password (6)")
    out, _ = _run(ctx, router)
    assert out["results"][0]["error"] == "login failed: invalid user name or password (6)"
    assert "routeros.login_failed" in _audit_actions(ctx)


def test_routeros_password_is_never_logged(ctx: ModuleContext) -> None:
    router = FakeRouter(CLEAN_MENUS)
    out, _ = _run(ctx, router, password="super-secret")
    assert "super-secret" not in _audit_detail(ctx)
    assert "super-secret" not in json.dumps(out)


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------


def test_routeros_finds_every_weak_setting(ctx: ModuleContext) -> None:
    out, _ = _run(ctx, FakeRouter(BAD_MENUS))
    found = {f["check_id"]: f for f in out["results"][0]["findings"]}
    assert set(found) == {
        "MGMT-001", "MGMT-002", "MGMT-003", "MGMT-004",
        "PROTO-001", "PROTO-004", "PROTO-006", "PROTO-007", "PROTO-008",
        "PROTO-011", "PROTO-012", "PROTO-013", "USER-002",
    }
    assert found["MGMT-001"]["severity"] == "critical"
    assert found["PROTO-007"]["severity"] == "high"
    assert found["PROTO-011"]["severity"] == "high"
    assert found["PROTO-012"]["severity"] == "high"
    assert found["PROTO-006"]["severity"] == "medium"
    assert found["USER-002"]["severity"] == "medium"
    # Evidence strings carry the values read from the router.
    assert "telnet: enabled, port 23" in found["MGMT-001"]["evidence"]
    assert "ftp: enabled, port 21" in found["MGMT-001"]["evidence"]
    assert "public: write-access yes, addresses " in found["PROTO-012"]["evidence"]
    # Dynamic services and disabled users / communities are skipped.
    assert "api-ssl" not in json.dumps(found["MGMT-001"])
    assert "private" not in json.dumps(found["PROTO-011"])


def test_routeros_reports_transport_and_target(ctx: ModuleContext) -> None:
    out, _ = _run(ctx, FakeRouter(CLEAN_MENUS))
    assert out["module"] == "routeros"
    assert out["results"][0]["target"] == IN_SCOPE
    assert out["results"][0]["transport"] == "api-ssl"


def test_routeros_clean_router_records_no_findings(ctx: ModuleContext) -> None:
    out, _ = _run(ctx, FakeRouter(CLEAN_MENUS))
    assert out["results"][0]["findings"] == []
    assert "routeros.done" in _audit_actions(ctx)


def test_routeros_v7_booleans_are_parsed_not_left_as_strings(ctx: ModuleContext) -> None:
    # RouterOS 7.x wires booleans as true/false, not yes/no. "false" used to
    # stay a truthy string, so a hardened router looked like it ran UPnP,
    # open DNS and cleartext services.
    out, _ = _run(ctx, FakeRouter(CLEAN_MENUS, bool_style="v7"))
    assert out["results"][0]["findings"] == []


def test_routeros_v7_smb_auto_but_disabled_is_not_a_server(ctx: ModuleContext) -> None:
    # enabled=auto only listens when the router resolves it to enabled, and
    # RouterOS 7 reports the outcome in `status`.
    menus = dict(CLEAN_MENUS)
    menus["ip/smb"] = {"enabled": "auto", "status": "disabled",
                       "interfaces": "all"}
    out, _ = _run(ctx, FakeRouter(menus, bool_style="v7"))
    found = {f["check_id"] for f in out["results"][0]["findings"]}
    assert not (found & {"PROTO-007", "PROTO-008", "PROTO-013"})

def test_routeros_snmp_off_skips_community_checks(ctx: ModuleContext) -> None:
    menus = dict(BAD_MENUS)
    menus["snmp"] = {"enabled": False}
    out, _ = _run(ctx, FakeRouter(menus))
    found = {f["check_id"] for f in out["results"][0]["findings"]}
    assert "PROTO-011" not in found
    assert "PROTO-012" not in found


def test_routeros_skips_menus_absent_on_the_device(ctx: ModuleContext) -> None:
    # RouterOS 6: !trap for /user/settings and /tool/mac-server/mac-winbox.
    out, _ = _run(ctx, FakeRouter(V6_MENUS))
    assert out["results"][0]["findings"] == []
    assert "routeros.done" in _audit_actions(ctx)


def test_routeros_records_findings_in_evidence(ctx: ModuleContext) -> None:
    _run(ctx, FakeRouter(BAD_MENUS))
    rows = _findings(ctx)
    assert ("routeros", "critical", "[MGMT-001] Cleartext management services enabled") in rows
    assert ("routeros", "high", "[PROTO-008] UPnP enabled") in rows
    assert len(rows) == 13


def test_routeros_audit_is_read_only(ctx: ModuleContext) -> None:
    router = FakeRouter(BAD_MENUS)
    _run(ctx, router)
    commands = [words[0] for words in router.sentences]
    assert all(cmd == "/login" or cmd.endswith("/print") for cmd in commands)
    assert len(router.logins) == 2          # challenge, then response


def test_routeros_queries_every_menu_once_per_check(ctx: ModuleContext) -> None:
    router = FakeRouter(BAD_MENUS)          # snmp on: every menu is queried
    _run(ctx, router)
    prints = [c[1:-len("/print")] for c in (w[0] for w in router.sentences)
              if c.endswith("/print")]
    assert prints.count("ip/service") == 2          # MGMT-001 + MGMT-002
    assert prints.count("user") == 2                # MGMT-003 + MGMT-004
    assert prints.count("snmp") == 2                # PROTO-011 + PROTO-012
    assert prints.count("snmp/community") == 2
    assert set(prints) == {
        "ip/service", "user", "tool/mac-server/mac-winbox",
        "ip/neighbor/discovery-settings", "ip/ssh", "ip/smb", "ip/upnp",
        "snmp", "snmp/community", "ip/dns", "user/settings",
    }

    # SNMP disabled: PROTO-011 returns before the community menu is read.
    hardened = FakeRouter(CLEAN_MENUS)
    _run(ctx, hardened)
    prints = [c[1:-len("/print")] for c in (w[0] for w in hardened.sentences)
              if c.endswith("/print")]
    assert prints.count("snmp") == 2          # both snmp checks read the menu
    assert "snmp/community" not in prints


# ---------------------------------------------------------------------------
# guardrails
# ---------------------------------------------------------------------------


def test_routeros_dry_run_never_connects(ctx: ModuleContext) -> None:
    ctx.dry_run = True
    plugin = RouterOSPlugin(socket_factory=ExplodingSocketFactory(),
                            ssl_wrapper=ExplodingSslWrapper())
    out = plugin.run([IN_SCOPE], ctx)
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert "routeros.dry_run" in _audit_actions(ctx)
    detail = json.loads([r[0] for r in ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='routeros.dry_run'").fetchall()][0])
    assert detail["host"] == IN_SCOPE
    assert detail["port"] == 8729
    assert detail["transport"] == "api-ssl"
    assert detail["username"] == "admin"
    assert detail["password"] == "withheld"
    assert "/login" in detail["would_send"]
    assert "/ip/service/print" in detail["would_send"]
    assert len(detail["checks"]) == 13


def test_routeros_skips_out_of_scope(ctx: ModuleContext) -> None:
    plugin = RouterOSPlugin(socket_factory=ExplodingSocketFactory(),
                            ssl_wrapper=ExplodingSslWrapper())
    out = plugin.run([OUT_OF_SCOPE], ctx)
    assert out["results"] == []
    assert "target.skipped" in _audit_actions(ctx)


def test_routeros_closed_port_is_reported_not_raised(ctx: ModuleContext) -> None:
    plugin = RouterOSPlugin(socket_factory=RefusedSocketFactory(),
                            ssl_wrapper=ExplodingSslWrapper())
    out = plugin.run([IN_SCOPE], ctx)
    assert "connection failed" in out["results"][0]["error"]
    assert "routeros.connect_failed" in _audit_actions(ctx)


def test_routeros_unreachable_host_is_reported(ctx: ModuleContext) -> None:
    class Unreachable:
        def __call__(self, host, port, timeout):
            raise TimeoutError(110, "timed out")

    plugin = RouterOSPlugin(socket_factory=Unreachable(),
                            ssl_wrapper=ExplodingSslWrapper())
    out = plugin.run([IN_SCOPE], ctx)
    assert "connection failed" in out["results"][0]["error"]


def test_routeros_tls_handshake_failure_is_reported(ctx: ModuleContext) -> None:
    import ssl as ssl_mod

    class BadTls:
        def __call__(self, sock, host):
            raise ssl_mod.SSLError("unsupported protocol")

    plugin = RouterOSPlugin(socket_factory=FakeSocketFactory(FakeRouter(CLEAN_MENUS)),
                            ssl_wrapper=BadTls())
    out = plugin.run([IN_SCOPE], ctx)
    assert "connection failed" in out["results"][0]["error"]
    assert "routeros.connect_failed" in _audit_actions(ctx)


def test_routeros_malformed_reply_is_reported(ctx: ModuleContext) -> None:
    # 0xFF is a reserved control byte: the length is not decodable.
    factory = GarbageSocketFactory([b"\xff"])
    plugin = RouterOSPlugin(socket_factory=factory, ssl_wrapper=RecordingSslWrapper())
    out = plugin.run([IN_SCOPE], ctx)
    assert "protocol error" in out["results"][0]["error"]
    assert "routeros.protocol_error" in _audit_actions(ctx)


def test_routeros_truncated_reply_is_reported(ctx: ModuleContext) -> None:
    # Word claims 5 bytes, the socket closes after 2.
    factory = GarbageSocketFactory([b"\x05ab"])
    plugin = RouterOSPlugin(socket_factory=factory, ssl_wrapper=RecordingSslWrapper())
    out = plugin.run([IN_SCOPE], ctx)
    assert "protocol error" in out["results"][0]["error"]


def test_routeros_unexpected_reply_word_is_reported(ctx: ModuleContext) -> None:
    class WeirdRouter(FakeRouter):
        def _answer(self, words):
            return self._sentence("!bogus")

    factory = FakeSocketFactory(WeirdRouter(CLEAN_MENUS))
    plugin = RouterOSPlugin(socket_factory=factory, ssl_wrapper=RecordingSslWrapper())
    out = plugin.run([IN_SCOPE], ctx)
    assert "protocol error" in out["results"][0]["error"]


# ---------------------------------------------------------------------------
# transport / target handling
# ---------------------------------------------------------------------------


def test_routeros_wraps_tls_on_the_default_port(ctx: ModuleContext) -> None:
    router = FakeRouter(CLEAN_MENUS)
    factory = FakeSocketFactory(router)
    wrapper = RecordingSslWrapper()
    plugin = RouterOSPlugin(socket_factory=factory, ssl_wrapper=wrapper)
    plugin.run([IN_SCOPE], ctx)
    assert factory.calls == [(IN_SCOPE, 8729, 15.0)]
    assert wrapper.wrapped == [(IN_SCOPE, 8729)]
    assert factory.sockets[0].closed is True


def test_routeros_plaintext_port_skips_tls(ctx: ModuleContext) -> None:
    factory = FakeSocketFactory(FakeRouter(CLEAN_MENUS))
    plugin = RouterOSPlugin(socket_factory=factory, ssl_wrapper=ExplodingSslWrapper())
    out = plugin.run([f"{IN_SCOPE}:8728"], ctx)
    assert out["results"][0]["transport"] == "plaintext"
    assert factory.calls[0][1] == 8728


def test_routeros_plaintext_flag_skips_tls(ctx: ModuleContext) -> None:
    factory = FakeSocketFactory(FakeRouter(CLEAN_MENUS))
    plugin = RouterOSPlugin(plaintext=True, socket_factory=factory,
                            ssl_wrapper=ExplodingSslWrapper())
    plugin.run([IN_SCOPE], ctx)
    assert factory.calls[0][1] == 8729


def test_routeros_parses_url_targets(ctx: ModuleContext) -> None:
    factory = FakeSocketFactory(FakeRouter(CLEAN_MENUS))
    plugin = RouterOSPlugin(socket_factory=factory, ssl_wrapper=ExplodingSslWrapper())
    plugin.run(["routeros://10.10.14.10:8728"], ctx)
    assert factory.calls == [("10.10.14.10", 8728, 15.0)]


def test_routeros_affects_multiple_targets(ctx: ModuleContext) -> None:
    router = FakeRouter(BAD_MENUS)
    out, factory = _run(ctx, router, targets=[IN_SCOPE, "10.10.14.11"])
    assert [r["target"] for r in out["results"]] == [IN_SCOPE, "10.10.14.11"]
    assert len(out["results"][0]["findings"]) == 13
    assert len(out["results"][1]["findings"]) == 13
    assert len(factory.sockets) == 2          # one connection per target


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------


def test_routeros_reads_config_when_not_explicit(ctx: ModuleContext) -> None:
    ctx.config.routeros_username = "auditor"
    ctx.config.routeros_password = "cfg-secret"
    ctx.config.routeros_port = 8728
    ctx.config.routeros_plaintext = True
    ctx.config.routeros_timeout_sec = 5
    router = FakeRouter(CLEAN_MENUS)
    factory = FakeSocketFactory(router)
    plugin = RouterOSPlugin(socket_factory=factory, ssl_wrapper=ExplodingSslWrapper())
    plugin.run([IN_SCOPE], ctx)
    assert factory.calls == [(IN_SCOPE, 8728, 5.0)]
    assert router.logins[1]["name"] == "auditor"
    assert router.logins[1]["password"] == "cfg-secret"


def test_routeros_explicit_args_win_over_config(ctx: ModuleContext) -> None:
    ctx.config.routeros_username = "auditor"
    ctx.config.routeros_port = 8728
    ctx.config.routeros_plaintext = True
    factory = FakeSocketFactory(FakeRouter(CLEAN_MENUS))
    plugin = RouterOSPlugin(username="ops", port=8729, socket_factory=factory,
                            ssl_wrapper=RecordingSslWrapper())
    plugin.run([IN_SCOPE], ctx)
    assert factory.calls[0][1] == 8729          # explicit port, so TLS stays on


def test_routeros_config_defaults_are_sane() -> None:
    cfg = GuardrailConfig()
    assert cfg.routeros_username == "admin"
    assert cfg.routeros_password == ""
    assert cfg.routeros_port == 8729
    assert cfg.routeros_plaintext is False
    assert cfg.routeros_timeout_sec == 15


# ---------------------------------------------------------------------------
# client unit tests
# ---------------------------------------------------------------------------


def test_routeros_missing_menu_is_not_fatal_offline() -> None:
    router = FakeRouter({"ip/service": []})
    api = RouterOSApi("10.10.14.10", socket_factory=FakeSocketFactory(router),
                      use_tls=False, password="x")
    with api:
        assert api.query("ip/service") == []
        assert api.query("ip/neighbor/discovery-settings") == []
        assert api.settings("ip/ssh") == {}


def test_routeros_client_parses_records_and_settings() -> None:
    router = FakeRouter(CLEAN_MENUS)
    api = RouterOSApi("10.10.14.10", socket_factory=FakeSocketFactory(router),
                      use_tls=False, password="x")
    with api:
        services = api.query("ip/service")
        assert len(services) == 6
        assert services[0]["name"] == "telnet"
        assert services[0]["port"] == 23
        assert services[0]["disabled"] is True
        ssh = api.settings("ip/ssh")
        assert ssh == {"strong-crypto": True}
        dns = api.settings("ip/dns")
        assert dns["allow-remote-requests"] is False
        assert dns["servers"] == "8.8.8.8"


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def test_routeros_is_registered() -> None:
    from saber.core.registry import registry
    assert "routeros" in registry.names()
    plugin = registry.get("routeros")
    assert plugin is not None
    assert plugin.name == "routeros"
    assert plugin.risk_level == "active"
