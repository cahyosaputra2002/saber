"""RouterOS plugin — read-only MikroTik configuration audit.

Ports the configuration checks of Sara (https://github.com/ifritnoises/sara,
MIT) onto the Saber plugin contract. The plugin speaks the RouterOS API
protocol itself over TCP 8728 (plaintext `api`) or TLS 8729 (`api-ssl`), so no
external library is needed.

**The audit is strictly read-only.** It sends `/login` and `/<menu>/print`
sentences only, and needs nothing more than `read` + `api` policy on the
router. There is deliberately no code path in this module that issues a write
command (`set`, `add`, `remove`, `disable`, ...), and every check here is a
query followed by a local judgement. Nothing is ever changed on the device.

Credentials come from `saber.yaml` (`routeros_username` / `routeros_password`)
or the constructor. The password is held in memory for the login handshake
only and is never written to the audit log or the evidence store — dry-run
output reports `password: withheld`.

Like nmap's `runner`, the socket and TLS factories are injectable so the test
suite never opens a real socket or performs a real handshake.
"""

from __future__ import annotations

import binascii
import hashlib
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any, Callable

from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# RouterOS API service ports.
API_PORT_PLAINTEXT = 8728   # /ip service api   — credentials in clear text
API_PORT_TLS = 8729        # /ip service api-ssl — same protocol inside TLS

_DEFAULT_TIMEOUT_SEC = 15
_DEFAULT_USERNAME = "admin"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class RouterOSError(Exception):
    """Base class for RouterOS API failures."""


class RouterOSProtocolError(RouterOSError):
    """Malformed wire data: bad length prefix, truncated word, bad reply."""


class RouterOSTrapError(RouterOSError):
    """The router rejected a sentence (!trap), e.g. an unknown menu.
    For an audit this is a soft failure — the menu is skipped, not fatal."""


class RouterOSLoginError(RouterOSError):
    """The router rejected the credentials."""


# ---------------------------------------------------------------------------
# Word encoding — the RouterOS API length-prefix scheme
# ---------------------------------------------------------------------------
# Straight from the MikroTik API spec:
#   0 <= len <= 0x7F          1 byte   len
#   0x80   <= len <= 0x3FFF    2 bytes  len | 0x8000
#   0x4000 <= len <= 0x1FFFFF  3 bytes  len | 0xC00000
#   0x200000 <= len <= 0xFFFFFFF  4 bytes  len | 0xE0000000
#   len >= 0x10000000         5 bytes  0xF0 followed by len as 4 bytes
# A first byte >= 0xF8 is a reserved control byte: after one, the length is
# no longer decodable, so the reader stops with an error. 0x00 is the
# zero-length word, which terminates a sentence.

_LENGTH_MATRIX = (
    (0x80, 0x00),
    (0x40, 0x80),
    (0x20, 0xC0),
    (0x10, 0xE0),
    (0x01, 0xF0),
)
_RESERVED_MASK = 0xF8


def encode_length(length: int) -> bytes:
    """Encode a word length into its 1-5 byte prefix."""
    if length < 0:
        raise RouterOSProtocolError(f"negative word length: {length}")
    for nbytes, (limit, mask) in enumerate(_LENGTH_MATRIX):
        if length < (limit << (8 * nbytes)):
            return (length | (mask << (8 * nbytes))).to_bytes(nbytes + 1, "big")
    raise RouterOSProtocolError(f"word too long to encode: {length}")


def decode_length_prefix(first: int) -> tuple[int, int]:
    """Decode a length-prefix start byte into (value bits, extra length bytes).

    Raises RouterOSProtocolError on a reserved control byte (>= 0xF8).
    """
    masks = tuple(mask for _, mask in _LENGTH_MATRIX) + (_RESERVED_MASK,)
    for nbytes, (_, mask) in enumerate(_LENGTH_MATRIX):
        if first & masks[nbytes + 1] == mask:
            return first & ~masks[nbytes + 1], nbytes
    raise RouterOSProtocolError(f"reserved control byte: 0x{first:02x}")


def encode_word(data: bytes) -> bytes:
    return encode_length(len(data)) + data


class _WordReader:
    """Reads length-prefixed words from a recv() callable, buffering bytes.

    recv() may return fewer bytes than asked (as a real socket does); the
    reader blocks on it until a whole word is available.
    """

    def __init__(self, recv: Callable[[int], bytes]) -> None:
        self._recv = recv
        self._buffer = b""

    def _exactly(self, count: int) -> bytes:
        while len(self._buffer) < count:
            chunk = self._recv(65536)
            if not chunk:
                raise RouterOSProtocolError("connection closed mid-sentence")
            self._buffer += chunk
        out, self._buffer = self._buffer[:count], self._buffer[count:]
        return out

    def word(self) -> bytes:
        """Read one word. b"" is the zero-length word that ends a sentence."""
        value = self._exactly(1)[0]
        if value == 0x00:
            return b""
        extra = 0
        value, extra = decode_length_prefix(value)
        length = value
        for _ in range(extra):
            length = (length << 8) + self._exactly(1)[0]
        return self._exactly(length)


def _convert(value: str) -> Any:
    """Type a value the way RouterOS sent it: booleans are yes/no on RouterOS 6
    and true/false on RouterOS 7, digits are int."""
    if value in ("yes", "true"):
        return True
    if value in ("no", "false"):
        return False
    if value and (value.isdigit() or (value.startswith("-") and value[1:].isdigit())):
        return int(value)
    return value


def _parse_attributes(words: list[str]) -> dict[str, Any]:
    """Turn `=key=value` words into a typed dict. Other words (`.tag=...`) are ignored."""
    attrs: dict[str, Any] = {}
    for word in words:
        if word.startswith("="):
            key, _, value = word[1:].partition("=")
            attrs[key] = _convert(value)
    return attrs


# ---------------------------------------------------------------------------
# Minimal RouterOS API client
# ---------------------------------------------------------------------------


def _default_socket_factory(host: str, port: int, timeout: float) -> Any:
    return socket.create_connection((host, port), timeout=timeout)


def _default_ssl_wrapper(sock: Any, host: str) -> Any:
    """Wrap a socket for api-ssl.

    Routers usually carry a self-signed certificate (or none at all), so the
    host identity is not verified — the channel is still encrypted. This
    mirrors sara, whose disclaimer we inherit: assert the channel is encrypted
    out-of-band before relying on it.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(sock, server_hostname=host)


class RouterOSApi:
    """Minimal RouterOS API client: /login plus read-only /print queries.

    Speaks the word/sentence protocol directly so Saber needs no external
    library. Only the commands the audit needs exist here; there is no method
    that sends a write command, on purpose.
    """

    def __init__(self, host: str, port: int = API_PORT_TLS, *,
                 username: str = _DEFAULT_USERNAME,
                 password: str = "",
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 use_tls: bool | None = None,
                 socket_factory: Callable[..., Any] | None = None,
                 ssl_wrapper: Callable[[Any, str], Any] | None = None) -> None:
        self.host = host
        self.port = port
        self.username = username
        self._password = password
        self.timeout_sec = timeout_sec
        # None = auto: TLS unless the caller pinned the plaintext API port.
        self.use_tls = (port != API_PORT_PLAINTEXT) if use_tls is None else use_tls
        self._socket_factory = socket_factory or _default_socket_factory
        self._ssl_wrapper = ssl_wrapper or _default_ssl_wrapper
        self._sock: Any = None
        self._reader: _WordReader | None = None

    # -- connection ------------------------------------------------------

    def connect(self) -> None:
        """Open the socket (and TLS), then log in."""
        try:
            sock = self._socket_factory(self.host, self.port, float(self.timeout_sec))
            if self.use_tls:
                sock = self._ssl_wrapper(sock, self.host)
            self._sock = sock
            self._reader = _WordReader(sock.recv)
            self._login()
        except BaseException:
            # __exit__ is not called when __enter__ raises, so a socket opened
            # before the failure is released here.
            self.close()
            raise

    def close(self) -> None:
        sock, self._sock = self._sock, None
        self._reader = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self) -> "RouterOSApi":
        self.connect()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- wire ------------------------------------------------------------

    def _write_sentence(self, words: list[str]) -> None:
        """Send a sentence: each word length-prefixed, then a zero-length word."""
        assert self._sock is not None
        payload = b"".join(encode_word(w.encode("utf-8")) for w in words) + b"\x00"
        self._sock.sendall(payload)

    def _read_sentence(self) -> list[str]:
        assert self._reader is not None
        words: list[str] = []
        while True:
            word = self._reader.word()
            if not word:
                return words
            words.append(word.decode("utf-8", errors="replace"))

    def _read_reply(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Read sentences until !done. Returns (!done attrs, [!re records])."""
        records: list[dict[str, Any]] = []
        while True:
            sentence = self._read_sentence()
            if not sentence:
                continue                      # empty sentences are ignored
            kind = sentence[0]
            attrs = _parse_attributes(sentence[1:])
            if kind == "!re":
                records.append(attrs)
            elif kind == "!done":
                return attrs, records
            elif kind == "!empty":           # 7.18+: command had no data
                continue
            elif kind == "!trap":
                # RouterOS ends the reply with a second !trap + !done sentence
                # pair. If the !done is left in the buffer, the next command
                # reads it as its own success — a failed login would then
                # look successful. Drain it before raising.
                while True:
                    tail = self._read_sentence()
                    if not tail:
                        continue
                    if tail[0] == "!done":
                        break
                    if tail[0] == "!fatal":
                        raise RouterOSProtocolError(
                            str(_parse_attributes(tail[1:]).get("message")
                                or "fatal"))
                raise RouterOSTrapError(str(attrs.get("message") or "trap"))
            elif kind == "!fatal":
                raise RouterOSProtocolError(str(attrs.get("message") or "fatal"))
            else:
                raise RouterOSProtocolError(f"unexpected reply word: {kind!r}")

    # -- login -----------------------------------------------------------

    def _login(self) -> None:
        """Log in.

        RouterOS 6.43+ (July 2018) accepts the password in the clear, and
        RouterOS 7 rejects the old MD5 challenge outright — even though it
        still returns ``=ret=`` in the /login reply, so the presence of a
        challenge is no longer a signal. Older firmware only understands the
        MD5 response.

        Try plain first (every supported device accepts it); fall back to the
        challenge response only if the plain sentence is trapped and the
        router actually offered a challenge.
        """
        self._write_sentence(["/login"])
        done, _ = self._read_reply()

        try:
            self._write_sentence(["/login", f"=name={self.username}",
                                  f"=password={self._password}"])
            self._read_reply()
            return
        except RouterOSTrapError as exc:
            if "ret" not in done:
                raise RouterOSLoginError(str(exc) or "login rejected") from exc

        try:
            salt = binascii.unhexlify(str(done["ret"]))
        except (ValueError, binascii.Error) as exc:
            raise RouterOSProtocolError(f"malformed login challenge: {exc}") from exc
        # "00" + md5(0x00 + password + challenge).hexdigest()
        digest = hashlib.md5(
            b"\x00" + self._password.encode("utf-8") + salt
        ).hexdigest()
        self._write_sentence(["/login", f"=name={self.username}",
                              f"=response=00{digest}"])
        try:
            self._read_reply()
        except RouterOSTrapError as exc:
            raise RouterOSLoginError(str(exc) or "login rejected") from exc

    # -- read-only queries ----------------------------------------------

    def query(self, path: str) -> list[dict[str, Any]]:
        """Every entry of a menu, via `/<path>/print`. [] if the menu is
        absent on this device (a trap is a soft failure for an audit)."""
        self._write_sentence([f"/{path}/print"])
        try:
            _, records = self._read_reply()
        except RouterOSTrapError:
            return []
        return records

    def settings(self, path: str) -> dict[str, Any]:
        """The single settings record of a menu, via `/<path>/print`.

        Settings menus answer with attributes directly on !done; list menus
        answer with one !re. Both shapes are covered. {} if the menu is absent.
        """
        self._write_sentence([f"/{path}/print"])
        try:
            done, records = self._read_reply()
        except RouterOSTrapError:
            return {}
        return records[0] if records else done


# ---------------------------------------------------------------------------
# Audit checks — straight from sara's check table (IDs and severities match)
# ---------------------------------------------------------------------------


_CLEARTEXT_SERVICES = frozenset({"telnet", "ftp", "www", "api"})
_DEFAULT_USERS = frozenset({"admin", "user", "test", "root", "mikrotik",
                            "routeros", "engineer"})
_DEFAULT_SNMP_COMMUNITIES = frozenset({"public", "private", "admin",
                                       "mikrotik", "snmp"})


@dataclass(frozen=True)
class AuditFinding:
    """One failed configuration check, with the sara check id and severity."""

    check_id: str
    severity: str
    title: str
    evidence: list[str] = field(default_factory=list)
    impact: str = ""
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "severity": self.severity,
            "title": self.title,
            "evidence": list(self.evidence),
            "impact": self.impact,
            "fix": self.fix,
        }


def _active_services(api: RouterOSApi) -> list[dict[str, Any]]:
    """Enabled, non-dynamic /ip service entries."""
    services = []
    for service in api.query("ip/service"):
        if service.get("disabled"):
            continue
        if service.get("dynamic"):
            continue
        services.append(service)
    return services


def check_cleartext_services(api: RouterOSApi) -> AuditFinding | None:
    """MGMT-001 / critical: telnet, ftp, www or api enabled."""
    found = [s for s in _active_services(api) if s.get("name") in _CLEARTEXT_SERVICES]
    if not found:
        return None
    return AuditFinding(
        "MGMT-001", "critical", "Cleartext management services enabled",
        evidence=[f"{s.get('name')}: enabled, port {s.get('port')}" for s in found],
        impact="Credentials can be intercepted by anyone on the network path",
        fix="/ip service disable " + ",".join(str(s.get("name")) for s in found),
    )


def check_service_restrictions(api: RouterOSApi) -> AuditFinding | None:
    """MGMT-002 / critical: a service with no source address restriction."""
    found = [s for s in _active_services(api) if not s.get("address")]
    if not found:
        return None
    return AuditFinding(
        "MGMT-002", "critical", "Management services accept connections from any address",
        evidence=[f"{s.get('name')}: address=\"\"" for s in found],
        impact="Services are exposed to brute-force and exploitation from any network",
        fix="/ip service set <name> address=<management-subnet>",
    )


def check_user_restrictions(api: RouterOSApi) -> AuditFinding | None:
    """MGMT-003 / medium: an enabled user with no source address restriction."""
    found = []
    for user in api.query("user"):
        if user.get("disabled"):
            continue
        if not user.get("address"):
            found.append(user)
    if not found:
        return None
    return AuditFinding(
        "MGMT-003", "medium", "User accounts accept logins from any address",
        evidence=[f"{u.get('name')}: group {u.get('group')}, address=\"\"" for u in found],
        impact="A stolen or guessed password works from any network",
        fix="/user set <name> address=<management-subnet>",
    )


def check_default_users(api: RouterOSApi) -> AuditFinding | None:
    """MGMT-004 / medium: a factory-default username still enabled."""
    found = []
    for user in api.query("user"):
        if user.get("disabled"):
            continue
        if user.get("name") in _DEFAULT_USERS:
            found.append(user)
    if not found:
        return None
    return AuditFinding(
        "MGMT-004", "medium", "Default usernames present",
        evidence=[f"{u.get('name')}: group {u.get('group')}" for u in found],
        impact="Attackers only need to guess the password, the username is already known",
        fix="/user set [find name=<name>] name=<unique-name>",
    )


def check_mac_winbox(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-001 / medium: MAC-Winbox reachable on every interface."""
    settings = api.settings("tool/mac-server/mac-winbox")
    if settings.get("allowed-interface-list") != "all":
        return None
    return AuditFinding(
        "PROTO-001", "medium", "MAC-Winbox allowed on all interfaces",
        evidence=[f"allowed-interface-list: {settings.get('allowed-interface-list')}"],
        impact="Anyone on any connected L2 segment can reach the Winbox login without an IP address",
        fix="/tool mac-server mac-winbox set allowed-interface-list=<mgmt-list>",
    )


def check_neighbor_discovery(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-004 / medium: neighbor discovery announces on every interface."""
    settings = api.settings("ip/neighbor/discovery-settings")
    if settings.get("discover-interface-list") != "all":
        return None
    evidence = [f"discover-interface-list: {settings.get('discover-interface-list')}"]
    if settings.get("protocol"):
        evidence.append(f"protocol: {settings.get('protocol')}")
    return AuditFinding(
        "PROTO-004", "medium", "Neighbor discovery enabled on all interfaces",
        evidence=evidence,
        impact="The router announces its identity, version and addresses to every connected segment",
        fix="/ip neighbor discovery-settings set discover-interface-list=<lan-list>",
    )


def check_ssh_crypto(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-006 / medium: SSH strong crypto explicitly disabled."""
    settings = api.settings("ip/ssh")
    # A missing menu or a missing key is not "disabled"; compare to False.
    if settings.get("strong-crypto") is not False:
        return None
    return AuditFinding(
        "PROTO-006", "medium", "SSH strong crypto disabled",
        evidence=["strong-crypto: no"],
        impact="SSH accepts weaker ciphers, sha1 MACs and small DH groups",
        fix="/ip ssh set strong-crypto=yes",
    )


def check_smb(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-007 / high: the SMB server exposed."""
    settings = api.settings("ip/smb")
    enabled = settings.get("enabled")
    if not enabled:
        return None
    # RouterOS 7 adds `status`: enabled=auto only listens when the router
    # resolves it to enabled, and reports disabled otherwise.
    if settings.get("status") == "disabled":
        return None
    if enabled is True:
        enabled = "yes"          # "auto" stays a string, as on the router
    return AuditFinding(
        "PROTO-007", "high", "SMB server enabled",
        evidence=[f"enabled: {enabled}", f"interfaces: {settings.get('interfaces')}"],
        impact="RouterOS SMB has a history of remote code execution bugs and exposes router storage to the network",
        fix="/ip smb set enabled=no",
    )


def check_upnp(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-008 / high: UPnP lets any LAN host open inbound port forwards."""
    settings = api.settings("ip/upnp")
    if not settings.get("enabled"):
        return None
    return AuditFinding(
        "PROTO-008", "high", "UPnP enabled",
        evidence=["enabled: yes"],
        impact="Any LAN host, including malware, can open inbound port forwards without authentication",
        fix="/ip upnp set enabled=no",
    )


def _snmp_communities(api: RouterOSApi) -> list[dict[str, Any]]:
    """Communities that matter: SNMP is on and the community is enabled."""
    if not api.settings("snmp").get("enabled"):
        return []
    return [c for c in api.query("snmp/community") if not c.get("disabled")]


def check_snmp_community(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-011 / high: SNMP on with a default community string."""
    found = [c for c in _snmp_communities(api) if c.get("name") in _DEFAULT_SNMP_COMMUNITIES]
    if not found:
        return None
    return AuditFinding(
        "PROTO-011", "high", "SNMP enabled with default community",
        evidence=[f"{c.get('name')}: addresses {c.get('addresses')}" for c in found],
        impact="Anyone who reaches UDP 161 can read interfaces, routes, ARP table and device details",
        fix="/snmp community set [find name=<name>] name=<random> addresses=<nms>",
    )


def check_snmp_write(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-012 / high: a community with write access."""
    found = [c for c in _snmp_communities(api) if c.get("write-access")]
    if not found:
        return None
    return AuditFinding(
        "PROTO-012", "high", "SNMP community with write access",
        evidence=[f"{c.get('name')}: write-access yes, addresses {c.get('addresses')}"
                  for c in found],
        impact="Anyone who knows the community string can change router settings over SNMP",
        fix="/snmp community set [find name=<name>] write-access=no",
    )


def check_dns_remote(api: RouterOSApi) -> AuditFinding | None:
    """PROTO-013 / medium: the router answers DNS requests from anywhere."""
    settings = api.settings("ip/dns")
    if not settings.get("allow-remote-requests"):
        return None
    return AuditFinding(
        "PROTO-013", "medium", "Router answers remote DNS requests",
        evidence=["allow-remote-requests: yes", f"servers: {settings.get('servers')}"],
        impact="If port 53 is reachable from WAN, the router becomes an open resolver for DNS amplification",
        fix="Block 53/udp and 53/tcp on input from WAN",
    )


def check_password_length(api: RouterOSApi) -> AuditFinding | None:
    """USER-002 / medium: no minimum password length (RouterOS 7 only)."""
    settings = api.settings("user/settings")
    length = settings.get("minimum-password-length")
    # A missing menu (v6) or an explicit setting is not a finding.
    if length is None or length != 0:
        return None
    return AuditFinding(
        "USER-002", "medium", "No minimum password length",
        evidence=[f"minimum-password-length: {length}"],
        impact="Users can set short or empty passwords that fall to brute-force in minutes",
        fix="/user settings set minimum-password-length=N",
    )


# Ordered like sara's run(): id, check.
_CHECKS: tuple[tuple[str, Callable[[RouterOSApi], AuditFinding | None]], ...] = (
    ("MGMT-001", check_cleartext_services),
    ("MGMT-002", check_service_restrictions),
    ("MGMT-003", check_user_restrictions),
    ("MGMT-004", check_default_users),
    ("PROTO-001", check_mac_winbox),
    ("PROTO-004", check_neighbor_discovery),
    ("PROTO-006", check_ssh_crypto),
    ("PROTO-007", check_smb),
    ("PROTO-008", check_upnp),
    ("PROTO-011", check_snmp_community),
    ("PROTO-012", check_snmp_write),
    ("PROTO-013", check_dns_remote),
    ("USER-002", check_password_length),
)

# Menus the audit reads. Reported in dry-run so an operator knows exactly what
# would be queried before authorizing the run.
_AUDIT_PATHS = (
    "ip/service", "user",
    "tool/mac-server/mac-winbox", "ip/neighbor/discovery-settings",
    "ip/ssh", "ip/smb", "ip/upnp",
    "snmp", "snmp/community", "ip/dns", "user/settings",
)


# ---------------------------------------------------------------------------
# Plugin
# ---------------------------------------------------------------------------


class RouterOSPlugin(SaberPlugin):
    """Read-only configuration audit of a MikroTik router over the RouterOS API.

    risk_level is 'active': the plugin opens a connection to the target and
    authenticates, so it respects the scope gate and dry_run like every other
    active module. It never writes to the router — see the module docstring.
    """

    name = "routeros"
    risk_level = "active"

    def __init__(self,
                 username: str = _DEFAULT_USERNAME,
                 password: str = "",
                 port: int | None = None,
                 plaintext: bool = False,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 socket_factory: Any = None,
                 ssl_wrapper: Any = None) -> None:
        """Credentials and transport come from saber.yaml unless pinned here.

        `socket_factory(host, port, timeout)` and `ssl_wrapper(sock, host)` are
        injectable so tests never open a real socket or TLS handshake.
        """
        self.username = username
        self._explicit_username = username != _DEFAULT_USERNAME
        self.password = password
        self._explicit_password = password != ""
        self.port = port
        self._explicit_port = port is not None
        self.plaintext = plaintext
        self._explicit_plaintext = plaintext
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self._socket_factory = socket_factory
        self._ssl_wrapper = ssl_wrapper

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml, as the other tools do.

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_username and cfg.routeros_username:
            self.username = cfg.routeros_username
        if not self._explicit_password and cfg.routeros_password:
            self.password = cfg.routeros_password
        if not self._explicit_port and cfg.routeros_port:
            self.port = cfg.routeros_port
        if not self._explicit_plaintext:
            self.plaintext = cfg.routeros_plaintext
        if not self._explicit_timeout:
            self.timeout_sec = cfg.routeros_timeout_sec

    # ---------- target ----------

    @staticmethod
    def _split_target(target: str) -> tuple[str, int | None]:
        """Pull the host and optional port out of a bare host, host:port or URL."""
        raw = target.strip()
        if "://" in raw:
            from urllib.parse import urlparse
            parsed = urlparse(raw)
            return parsed.hostname or raw, parsed.port
        if raw.count(":") == 1 and not raw.startswith("["):
            host, _, port_str = raw.rpartition(":")
            try:
                return host, int(port_str)
            except ValueError:
                return raw, None
        return raw, None

    def _endpoint(self, target: str) -> tuple[str, int]:
        host, port = self._split_target(target)
        return host, port or self.port or API_PORT_TLS

    def _transport(self, port: int) -> str:
        return "plaintext" if (self.plaintext or port == API_PORT_PLAINTEXT) else "api-ssl"

    # ---------- audit ----------

    def _audit(self, host: str, port: int) -> list[AuditFinding]:
        use_tls = self._transport(port) == "api-ssl"
        api = RouterOSApi(host, port=port, username=self.username,
                          password=self.password, timeout_sec=self.timeout_sec,
                          use_tls=use_tls,
                          socket_factory=self._socket_factory,
                          ssl_wrapper=self._ssl_wrapper)
        findings: list[AuditFinding] = []
        # Every query below is a /print; a missing menu is a soft failure.
        with api:
            for _check_id, check in _CHECKS:
                result = check(api)
                if result is not None:
                    findings.append(result)
        return findings

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            host, port = self._endpoint(decision.target)
            transport = self._transport(port)

            if ctx.dry_run:
                detail = {
                    "host": host,
                    "port": port,
                    "transport": transport,
                    "username": self.username,
                    "password": "withheld",
                    "would_send": ["/login"] + [f"/{path}/print" for path in _AUDIT_PATHS],
                    "checks": [check_id for check_id, _ in _CHECKS],
                }
                ctx.evidence.audit(actor=self.name, action="routeros.dry_run",
                                   target=target, detail=detail)
                results.append({"target": target, "findings": [],
                                "transport": transport, "dry_run": True})
                continue

            ctx.evidence.audit(actor=self.name, action="routeros.start",
                               target=target,
                               detail={"host": host, "port": port,
                                       "transport": transport,
                                       "username": self.username,
                                       "checks": len(_CHECKS)})
            try:
                findings = self._audit(host, port)
            except RouterOSLoginError as exc:
                ctx.evidence.audit(actor=self.name, action="routeros.login_failed",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [],
                                "error": f"login failed: {exc}"})
                continue
            except RouterOSProtocolError as exc:
                ctx.evidence.audit(actor=self.name, action="routeros.protocol_error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [],
                                "error": f"protocol error: {exc}"})
                continue
            except OSError as exc:
                # Refused, unreachable, TLS handshake failure, timeout.
                ctx.evidence.audit(actor=self.name, action="routeros.connect_failed",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [],
                                "error": f"connection failed: {exc}"})
                continue

            for audit in findings:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity=audit.severity,
                    title=f"[{audit.check_id}] {audit.title}",
                    evidence=audit.to_dict(),
                ))
            ctx.evidence.audit(actor=self.name, action="routeros.done",
                               target=target,
                               detail={"findings": len(findings),
                                       "checks": len(_CHECKS)})
            results.append({"target": target, "transport": transport,
                            "findings": [f.to_dict() for f in findings]})

        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(RouterOSPlugin())
