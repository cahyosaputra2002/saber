"""Network provider layer — all raw network access goes through here.

Keeping socket calls in one injectable object means tests are hermetic (no real
connections) and modules never touch sockets directly.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Protocol


class NetworkProvider(Protocol):
    """Injectable network primitives. Modules must use these, never raw sockets."""

    def resolve(self, host: str) -> list[str]: ...

    def tcp_connect(self, ip: str, port: int, timeout: float) -> bool: ...

    def banner_grab(self, ip: str, port: int, timeout: float, payload: bytes) -> bytes: ...


@dataclass
class RealNetwork:
    """Production provider: real DNS + real TCP. No mocking, no caching."""

    def resolve(self, host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return []
        seen: dict[str, None] = {}
        for info in infos:
            seen.setdefault(info[4][0], None)
        return list(seen.keys())

    def tcp_connect(self, ip: str, port: int, timeout: float) -> bool:
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            return True
        except OSError:
            return False
        finally:
            s.close()

    def banner_grab(self, ip: str, port: int, timeout: float, payload: bytes) -> bytes:
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            if payload:
                s.sendall(payload)
            return s.recv(4096)
        except OSError:
            return b""
        finally:
            s.close()
