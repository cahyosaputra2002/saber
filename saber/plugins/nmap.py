"""Nmap plugin — TCP connect scan wrapper.

Runs the external `nmap` binary against in-scope targets, parses its XML
output (`-oX -`), and records one finding per responsive host. In dry_run mode
nmap is not invoked at all.

The scan stays deliberately portable: `-sT` (TCP connect) needs no raw sockets
or admin rights, and `-Pn` skips host discovery because the scope gate already
resolved the target. Port spec is `-F` (top 100 ports); widen with
`extra_args` or `--top-ports` via saber.yaml.

Binary resolution, scope checks, and evidence recording follow the same rules
as vulnscan: `find_binary` resolves the executable, `ctx.scope.check()` gates
every target, and tests inject a fake `runner` so no real nmap ever runs.
"""

from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from ..core.binary import find_binary, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (nmap_timeout_sec / nmap_rate).
# An argument equal to these means "not pinned by the caller" → config wins.
_DEFAULT_TIMEOUT_SEC = 900
_DEFAULT_RATE = 0

# tools/ candidates, Windows archives unpack into subfolders.
_BUNDLED = ("nmap.exe", "nmap/nmap.exe", "nmap/bin/nmap.exe")


class NmapPlugin(SaberPlugin):
    name = "nmap"
    risk_level = "active"

    def __init__(self, binary: str | None = None,
                 extra_args: list[str] | None = None,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 rate: int = _DEFAULT_RATE,
                 runner: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn nmap."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.extra_args = list(extra_args) if extra_args is not None else []
        self._explicit_extra_args = extra_args is not None
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self.rate = rate
        self._explicit_rate = rate != _DEFAULT_RATE
        self._runner = runner or run_binary

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see exploit.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_binary and cfg.nmap_binary:
            self._binary = cfg.nmap_binary
        if not self._explicit_extra_args:
            self.extra_args = list(cfg.nmap_extra_args or [])
        if not self._explicit_timeout:
            self.timeout_sec = cfg.nmap_timeout_sec
        if not self._explicit_rate:
            self.rate = cfg.nmap_rate

    # ---------- argv ----------

    @staticmethod
    def _split_target(target: str) -> tuple[str, int | None]:
        """Nmap refuses URLs and ``host:port`` expressions. Pull out the host
        and optional port so ``scan http://1.2.3.4:8099`` still works."""
        raw = target.strip()
        if "://" in raw:
            from urllib.parse import urlparse
            parsed = urlparse(raw)
            host = parsed.hostname or raw
            return host, parsed.port
        if raw.count(":") == 1 and not raw.startswith("["):
            host, _, port_str = raw.rpartition(":")
            try:
                return host, int(port_str)
            except ValueError:
                return raw, None
        return raw, None

    def _build_argv(self, exe: str, rhost: str) -> list[str]:
        host, port = self._split_target(rhost)
        argv = [exe, "-oX", "-", "-Pn", "-sT", "-T4"]
        if port is not None:
            argv += ["-p", str(port)]
        else:
            argv.append("-F")
        if self.rate > 0:
            argv += ["--max-rate", str(self.rate)]
        argv += list(self.extra_args)
        argv.append(host)
        return argv

    # ---------- parsing ----------

    @staticmethod
    def _parse_hosts(stdout: str) -> list[dict[str, Any]]:
        """Turn nmap XML into one dict per host. Malformed XML yields []."""
        try:
            root = ET.fromstring(stdout)
        except ET.ParseError:
            return []

        hosts: list[dict[str, Any]] = []
        for host in root.iter("host"):
            addresses = [a.get("addr", "") for a in host.iter("address")]
            hostnames = [h.get("name", "") for h in host.iter("hostname")
                         if h.get("name")]

            ports: list[dict[str, Any]] = []
            for p in host.iter("port"):
                port = {
                    "port": int(p.get("portid", 0)),
                    "protocol": p.get("protocol", ""),
                    "state": "",
                    "service": "",
                    "product": "",
                    "version": "",
                    "extra": "",
                }
                state = p.find("state")
                if state is not None:
                    port["state"] = state.get("state", "")
                svc = p.find("service")
                if svc is not None:
                    port["service"] = svc.get("name", "")
                    port["product"] = svc.get("product", "")
                    port["version"] = svc.get("version", "")
                    port["extra"] = svc.get("extrainfo", "")
                ports.append(port)
            ports.sort(key=lambda x: x["port"])

            open_ports = [p for p in ports if p["state"] == "open"]

            os_name = ""
            osmatch = host.find("os")
            if osmatch is not None:
                first = osmatch.find("osmatch")
                if first is not None:
                    os_name = first.get("name", "")

            hosts.append({
                "address": next((a for a in addresses if ":" not in a),
                                addresses[0] if addresses else ""),
                "addresses": addresses,
                "hostnames": hostnames,
                "os": os_name,
                "ports": ports,          # every probed port, all states
                "open_ports": open_ports,
            })
        return hosts

    @staticmethod
    def _to_finding(host: dict[str, Any]) -> dict[str, Any]:
        """Normalize one host into a result entry + evidence payload."""
        leaked = any(p["product"] or p["version"] for p in host["open_ports"])
        addr = host["address"]
        n = len(host["open_ports"])
        return {
            "address": addr,
            "hostnames": host["hostnames"],
            "os": host["os"],
            "severity": "medium" if leaked else "info",
            "title": (f"nmap: {n} open port(s) on {addr}"
                      + (" — service versions detected" if leaked else "")),
            "open_ports": host["open_ports"],
            "ports": host["ports"],
        }

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        exe = find_binary("nmap", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(actor="nmap", action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "nmap binary not found"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor="nmap", action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            argv = self._build_argv(exe, decision.target)

            if ctx.dry_run:
                ctx.evidence.audit(actor="nmap", action="nmap.dry_run",
                                   target=target, detail={"would_run": argv})
                results.append({"target": target, "hosts": [], "findings": [],
                                "dry_run": True})
                continue

            ctx.evidence.audit(actor="nmap", action="nmap.start",
                               target=target, detail={"argv": argv})
            try:
                proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor="nmap", action="nmap.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec})
                results.append({"target": target, "hosts": [], "findings": [],
                                "error": "timeout"})
                continue
            except OSError as exc:
                ctx.evidence.audit(actor="nmap", action="nmap.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "hosts": [], "findings": [],
                                "error": str(exc)})
                continue

            hosts = self._parse_hosts(proc.stdout or "")
            live = [h for h in hosts if h["open_ports"]]
            findings = [self._to_finding(h) for h in live]
            for f in findings:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity=f["severity"],
                    title=f["title"], evidence=f,
                ))
            ctx.evidence.audit(actor="nmap", action="nmap.done",
                               target=target,
                               detail={"findings": len(findings),
                                       "hosts": len(hosts),
                                       "returncode": proc.returncode})
            results.append({"target": target, "hosts": hosts,
                            "findings": findings})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(NmapPlugin())
