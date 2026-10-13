"""Capture plugin — tshark packet capture wrapper.

Runs the external `tshark` binary (Wireshark CLI) against in-scope targets and
keeps the resulting pcap as evidence. Capture is `active` risk: it opens a
capture interface, which needs the Npcap driver and administrator rights on
Windows, so a missing-privilege failure is reported as an actionable error
rather than an empty result.

The capture is scoped to the target through a BPF filter (`host <ip>`) so the
pcap holds only target traffic, and the recorded evidence is metadata only —
path, sha256, size — never packet contents. Secrets on the wire must never
reach the evidence database.

In dry_run mode tshark is not invoked at all, not even to list interfaces: the
plugin reports the exact argv it would run.

Binary resolution, scope checks, and evidence recording follow the same rules
as nmap/vulnscan: `find_binary` resolves the executable, `ctx.scope.check()`
gates every target, and tests inject a fake `runner` so no real tshark ever
runs and no packet ever leaves the process.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from ..core.binary import find_binary, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin
from ..core.scope import ScopeDecision

# Constructor defaults mirrored by GuardrailConfig (capture_* fields). An
# argument equal to these means "not pinned by the caller" → config wins.
_DEFAULT_DURATION_SEC = 60
_DEFAULT_OUTDIR = "captures"

# tools/ candidates, Windows archives unpack into subfolders.
_BUNDLED = ("tshark.exe", "wireshark/tshark.exe", "Wireshark/tshark.exe",
            "wireshark/App/Wireshark/tshark.exe")

# tshark -D prints one line per interface, e.g.
#   1. \Device\NPF_Loopback (Loopback: Localhost)
#   2. \Device\NPF_{GUID} (Ethernet: Wi-Fi)
# The description may be absent on some builds, so it is optional here.
_INTERFACE_LINE = re.compile(r"^\s*(\d+)\.\s+(\S+)\s*(?:\(([^)]*)\))?\s*$")

# Adapter descriptions that mark an interface as software/virtual. A host with
# VMware/WSL/Hyper-V installed still picks the physical NIC first.
_VIRTUAL_HINTS = ("virtual", "vmware", "virtualbox", "vbox", "hyper-v", "tap",
                  "tunnel", "vpn", "wsl", "docker", "pseudo")

# Characters that are unsafe in a filename (Windows forbids ":"). Targets may
# be URLs ("http://host:8080/"), so the host is reduced to a path-safe slug.
_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")

_READ_CHUNK = 65536


def _sha256(path: Path) -> str:
    """Chunked sha256 — pcap files can be large, never read one whole."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_READ_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_filename(target: str) -> str:
    """Reduce a target (host, URL, or IP) to a path-safe slug for the pcap."""
    host = target.strip()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0]        # drop path
    if "@" in host:
        host = host.rsplit("@", 1)[1]   # drop userinfo
    host = host.split(":", 1)[0]        # drop port
    host = host.strip().strip(".")
    slug = _UNSAFE_FILENAME_CHARS.sub("-", host).strip("-")
    return slug or "target"


class CapturePlugin(SaberPlugin):
    name = "capture"
    risk_level = "active"

    def __init__(self, binary: str | None = None,
                 interface: str = "",
                 duration_sec: int = _DEFAULT_DURATION_SEC,
                 capture_filter: str = "",
                 outdir: str = _DEFAULT_OUTDIR,
                 runner: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn tshark."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self._interface = interface
        self._explicit_interface = bool(interface)
        self.duration_sec = duration_sec
        self._explicit_duration = duration_sec != _DEFAULT_DURATION_SEC
        self.capture_filter = capture_filter
        self._explicit_filter = bool(capture_filter)
        self.outdir = outdir
        self._explicit_outdir = outdir != _DEFAULT_OUTDIR
        self._runner = runner or run_binary
        # tshark exits on its own after `-a duration:N`; the margin covers
        # startup/drain time so a clean capture is never reaped as a timeout.
        self.timeout_sec = duration_sec + 30

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see exploit.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_binary and cfg.capture_binary:
            self._binary = cfg.capture_binary
        if not self._explicit_interface and cfg.capture_interface:
            self._interface = cfg.capture_interface
        if not self._explicit_duration:
            self.duration_sec = cfg.capture_duration_sec
        if not self._explicit_filter and cfg.capture_filter:
            self.capture_filter = cfg.capture_filter
        if not self._explicit_outdir:
            self.outdir = cfg.capture_outdir
        self.timeout_sec = self.duration_sec + 30

    # ---------- interface ----------

    @staticmethod
    def _parse_interfaces(stdout: str) -> str | None:
        """Parse `tshark -D` output into the index of the best interface.

        Returns the index (as a string, tshark accepts it for `-i`) of the
        first real NIC, deferring virtual adapters and skipping loopback.
        None when the output has no usable line — the caller falls back to "1".
        """
        real: list[str] = []
        virtual: list[str] = []
        for line in stdout.splitlines():
            m = _INTERFACE_LINE.match(line)
            if not m:
                continue
            idx, dev, desc = m.group(1), m.group(2), m.group(3) or ""
            blob = f"{dev} {desc}".lower()
            if "loopback" in blob or dev.lower() in ("lo", "lo0"):
                continue
            if any(h in blob for h in _VIRTUAL_HINTS):
                virtual.append(idx)
            else:
                real.append(idx)
        for pool in (real, virtual):
            if pool:
                return pool[0]
        return None

    def _select_interface(self, exe: str) -> str:
        """Pick the capture interface: explicit, else the first real NIC from
        `tshark -D`, else "1" when listing is unavailable/unparseable."""
        if self._interface:
            return self._interface
        try:
            proc = self._runner([exe, "-D"], 10)
        except (subprocess.TimeoutExpired, OSError, PermissionError):
            return "1"
        return self._parse_interfaces(proc.stdout or "") or "1"

    # ---------- argv ----------

    def _build_filter(self, decision: ScopeDecision) -> str:
        """BPF capture filter focusing the capture on the target.

        An operator-supplied `capture_filter` overrides the generated one. The
        scope gate already resolved the target, so `resolved` always holds at
        least one IP here; prefer IPv4 because a capture interface without IPv6
        would otherwise filter everything out.
        """
        if self.capture_filter:
            return self.capture_filter
        ipv4 = [a for a in decision.resolved if ":" not in a]
        if ipv4:
            return f"host {ipv4[0]}"
        return f"host {decision.resolved[0]}"

    def _pcap_path(self, target: str) -> Path:
        """outdir/<target>-<timestamp>.pcap, creating outdir if needed.

        A relative outdir resolves against the process cwd, which is the
        project root for a normal saber run.
        """
        out = Path(self.outdir)
        out.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        return out / f"{_safe_filename(target)}-{stamp}.pcap"

    def _build_argv(self, exe: str, interface: str, bpf: str,
                    pcap_path: Path) -> list[str]:
        argv = [exe, "-i", interface]
        if bpf:
            argv += ["-f", bpf]
        # `-a duration:N` is a stop condition: tshark exits on its own after N
        # seconds, so the process never needs to be killed mid-write.
        argv += ["-a", f"duration:{self.duration_sec}", "-w", str(pcap_path)]
        return argv

    # ---------- evidence ----------

    def _record(self, ctx: ModuleContext, target: str, pcap_path: Path,
                interface: str, bpf: str,
                proc: subprocess.CompletedProcess) -> dict[str, Any]:
        """Record the pcap as an info finding. Metadata only — the pcap itself
        stays on disk and out of the evidence database."""
        exists = pcap_path.exists() and pcap_path.stat().st_size > 0
        if not exists:
            ctx.evidence.audit(
                actor=self.name, action="capture.empty", target=target,
                detail={"pcap": str(pcap_path), "packets": 0,
                        "returncode": proc.returncode,
                        "stderr": (proc.stderr or "")[:500]})
            return {"target": target, "pcap": str(pcap_path), "packets": 0,
                    "returncode": proc.returncode,
                    "error": "no packets captured"}

        size = pcap_path.stat().st_size
        digest = _sha256(pcap_path)
        ctx.evidence.record_finding(Finding(
            module=self.name, target=target, severity="info",
            title=f"packet capture: {pcap_path.name}",
            evidence={
                "pcap": str(pcap_path),
                "sha256": digest,
                "size_bytes": size,
                "duration_sec": self.duration_sec,
                "interface": interface,
                "filter": bpf,
            },
        ))
        ctx.evidence.audit(
            actor=self.name, action="capture.done", target=target,
            detail={"pcap": str(pcap_path), "sha256": digest,
                    "size_bytes": size, "packets": None,
                    "returncode": proc.returncode})
        return {"target": target, "pcap": str(pcap_path), "sha256": digest,
                "size_bytes": size, "packets": None,
                "returncode": proc.returncode}

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        exe = find_binary("tshark", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(actor=self.name, action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "tshark binary not found"}

        # One interface serves the whole run. In dry_run the binary is never
        # touched, so the fallback index is reported without probing it.
        if self._interface:
            interface, source = self._interface, "explicit"
        elif ctx.dry_run:
            interface, source = "1", "default"
        else:
            interface = self._select_interface(exe)
            source = "auto"
        ctx.evidence.audit(actor=self.name, action="interface.selected",
                           target="*",
                           detail={"interface": interface, "source": source})

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target,
                                   detail={"reason": decision.reason})
                continue

            bpf = self._build_filter(decision)
            pcap_path = self._pcap_path(target)
            argv = self._build_argv(exe, interface, bpf, pcap_path)

            if ctx.dry_run:
                ctx.evidence.audit(actor=self.name, action="capture.dry_run",
                                   target=target, detail={"would_run": argv})
                results.append({"target": target, "pcap": None,
                                "dry_run": True})
                continue

            ctx.evidence.audit(actor=self.name, action="capture.start",
                               target=target,
                               detail={"argv": argv, "interface": interface,
                                       "filter": bpf})
            try:
                proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor=self.name, action="capture.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec})
                results.append({"target": target, "pcap": str(pcap_path),
                                "error": "timeout"})
                continue
            except PermissionError as exc:
                # Windows: capturing needs the Npcap driver and admin rights.
                msg = "capture requires administrator privileges: " + str(exc)
                ctx.evidence.audit(actor=self.name, action="capture.permission",
                                   target=target, detail={"error": msg})
                results.append({"target": target, "pcap": None, "error": msg})
                continue
            except OSError as exc:
                ctx.evidence.audit(actor=self.name, action="capture.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "pcap": None,
                                "error": str(exc)})
                continue

            results.append(self._record(ctx, target, pcap_path, interface,
                                        bpf, proc))
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(CapturePlugin())
