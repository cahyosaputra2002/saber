"""Wireless plugin — read-only WiFi site survey via netsh (Windows only).

Ported to the saber contract from tooltest/modules/wireless.py (the operator's
own toolkit). The survey asks the operator's OWN wireless adapter what it
sees; nothing is transmitted and no remote host is ever touched:

- `netsh wlan show interfaces` — the adapter itself (name, state, current
  SSID/BSSID, authentication, encryption, signal, channel).
- `netsh wlan show networks mode=bssid` — every visible network with its
  authentication, encryption, signal, channel and BSSID list, each one
  security-audited: open and WEP networks become high findings, and a
  network with no visible BSSID becomes a low one.
- `netsh wlan show profiles` — the NAMES of the profiles saved on this
  machine (SSIDs the operator already joined), nothing more.

risk_level is "passive" because the module only reads local adapter state:
it runs freely, and dry_run still reports the exact argv it would run.

What this module deliberately does NOT do: no deauth, no monitor mode, no
handshake capture (those need a monitor-capable adapter plus a separate
tool), and no `netsh wlan show profile ... key=clear`. Reading stored WiFi
keys is local-secret extraction, so it is out of scope by design: saved
profiles are listed by name only, and keys are never requested, parsed, or
recorded anywhere. The parsers target English netsh output, like the
original tooltest module.

`targets` is accepted and unused — the survey audits the local adapter, so
there is no remote action for the scope gate to judge; findings are filed
under the target name "localhost". Every netsh call is an argv list (never
an interpolated shell string), so a hostile SSID cannot inject shell
syntax, and every call goes through the injectable `runner` so tests never
spawn a real netsh.
"""

from __future__ import annotations

import platform
import re
import subprocess
from typing import Any, Callable

from ..core.binary import Runner, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# The survey audits the operator's own adapter, so there is no remote target
# to scope-check; findings are filed under this conventional local name.
LOCAL_TARGET = "localhost"

_INTERFACES_ARGV = ["netsh", "wlan", "show", "interfaces"]
_NETWORKS_ARGV = ["netsh", "wlan", "show", "networks", "mode=bssid"]
_PROFILES_ARGV = ["netsh", "wlan", "show", "profiles"]

# netsh field lines look like "    Name                   : value". Only these
# keys survive parsing, so a control line can never pose as adapter data.
_INTERFACE_LINE = re.compile(r"^\s*([^:]+?)\s*:\s*(.*?)\s*$")
_INTERFACE_KEYS = frozenset((
    "name", "description", "guid", "physical address", "state", "ssid",
    "bssid", "network type", "authentication", "encryption",
    "connection mode", "channel", "receive rate (mbps)",
    "transmit rate (mbps)", "signal", "radio type", "hosted network status",
))

# `show networks mode=bssid` prints one SSID block, then one BSSID block per
# radio; Signal/Channel/Radio type sit under each BSSID and the first value
# wins, exactly like the original tooltest parser.
_SSID_LINE = re.compile(r"^\s*SSID\s+\d+\s*:\s*(.*)$")
_BSSID_LINE = re.compile(r"^\s*BSSID\s+\d+\s*:\s*(.+)$")
_NET_FIELD = re.compile(
    r"^\s*(Authentication|Encryption|Signal|Channel|Radio type)\s*:\s*(.+)$")
_NET_FIELD_KEY = {
    "Authentication": "auth", "Encryption": "encryption", "Signal": "signal",
    "Channel": "channel", "Radio type": "radio",
}

# "    All User Profile     : name" / "    Current User Profile : name".
_PROFILE_LINE = re.compile(
    r"^\s*(?:All User|Current User)\s+Profile\s*:\s*(.+)$", re.MULTILINE)

HIDDEN_SSID = "(hidden SSID)"


def _real_is_windows() -> bool:
    """Default platform predicate: netsh wlan exists only on Windows."""
    return platform.system().lower().startswith("win")


class WirelessPlugin(SaberPlugin):
    name = "wireless"
    risk_level = "passive"   # reads local adapter state, never transmits

    _UNSET: Any = object()

    def __init__(self, timeout_sec: Any = _UNSET,
                 runner: Runner | None = None,
                 is_windows: Callable[[], bool] | None = None) -> None:
        """`runner` and `is_windows` are injected so tests run without netsh
        on any host. `timeout_sec` falls back to GuardrailConfig unless set
        here (wireless_timeout_sec)."""
        self._explicit = timeout_sec is not self._UNSET
        self.timeout_sec = (25 if timeout_sec is self._UNSET
                            else int(timeout_sec))
        self._runner: Runner = runner if runner is not None else run_binary
        self._is_windows: Callable[[], bool] = (
            is_windows if is_windows is not None else _real_is_windows)

    # ---------- parsing (pure, so tests can hit them directly) ----------

    @staticmethod
    def _parse_interfaces(stdout: str) -> dict[str, str]:
        """Reduce `netsh wlan show interfaces` to the whitelisted fields."""
        fields: dict[str, str] = {}
        for line in stdout.splitlines():
            m = _INTERFACE_LINE.match(line)
            if not m:
                continue
            key = m.group(1).strip().lower()
            if key in _INTERFACE_KEYS:
                fields[key] = m.group(2).strip()
        return fields

    @staticmethod
    def _parse_networks(stdout: str) -> list[dict[str, Any]]:
        """Reduce `show networks mode=bssid` to one dict per SSID."""
        networks: list[dict[str, Any]] = []
        cur: dict[str, Any] | None = None
        for line in stdout.splitlines():
            m = _SSID_LINE.match(line)
            if m:
                cur = {"ssid": m.group(1).strip() or HIDDEN_SSID,
                       "bssid": [], "auth": "", "encryption": "",
                       "signal": "", "channel": "", "radio": ""}
                networks.append(cur)
                continue
            if cur is None:
                continue
            m = _BSSID_LINE.match(line)
            if m:
                cur["bssid"].append(m.group(1).strip())
                continue
            m = _NET_FIELD.match(line)
            if m and not cur[_NET_FIELD_KEY[m.group(1)]]:
                cur[_NET_FIELD_KEY[m.group(1)]] = m.group(2).strip()
        return networks

    @staticmethod
    def _parse_profile_names(stdout: str) -> list[str]:
        """Saved profile NAMES only — never their keys (see module docstring)."""
        return [m.group(1).strip() for m in _PROFILE_LINE.finditer(stdout)]

    # ---------- per-network audit ----------

    @staticmethod
    def _net_flags(net: dict[str, Any]) -> tuple[bool, bool]:
        """(is_open, is_wep) — the two conditions that earn a high finding."""
        auth = net["auth"].lower()
        enc = net["encryption"].lower()
        return ("open" in auth or "none" in enc or not enc,
                "wep" in auth or "wep" in enc)

    @staticmethod
    def _audit_network(net: dict[str, Any]) -> list[str]:
        """Plain-English security notes for one visible network."""
        is_open, is_wep = WirelessPlugin._net_flags(net)
        auth = net["auth"].lower()
        notes: list[str] = []
        if is_open:
            notes.append("open / unencrypted network (high risk)")
        if is_wep:
            notes.append("WEP is obsolete and crackable within minutes")
        if "wpa2-personal" in auth or "wpa3-personal" in auth:
            notes.append("WPA2/3-Personal: safe from passive sniffing")
        if "802.1x" in auth or "enterprise" in auth:
            notes.append("Enterprise/802.1X: corporate credentials required")
        if not net["bssid"]:
            notes.append("no BSSID visible (hidden network or weak signal)")
        return notes

    def _network_findings(self, ctx: ModuleContext, net: dict[str, Any]
                          ) -> list[dict[str, Any]]:
        """Record findings for the problems on one network. A clean network
        produces nothing — it only carries notes in the result dict."""
        is_open, is_wep = self._net_flags(net)
        problems: list[tuple[str, str, str]] = []
        if is_open:
            problems.append((
                "wlan.network.open", "high",
                f"wireless: open (unencrypted) network - {net['ssid']}"))
        if is_wep:
            problems.append((
                "wlan.network.wep", "high",
                f"wireless: WEP network (obsolete, crackable in minutes) - "
                f"{net['ssid']}"))
        if not net["bssid"]:
            problems.append((
                "wlan.network.no_bssid", "low",
                f"wireless: no BSSID visible - {net['ssid']} "
                f"(hidden network or weak signal)"))
        base = {"ssid": net["ssid"], "bssid": "; ".join(net["bssid"]),
                "auth": net["auth"], "encryption": net["encryption"],
                "signal": net["signal"], "channel": net["channel"]}
        findings: list[dict[str, Any]] = []
        for surface, severity, title in problems:
            evidence = dict(base, surface=surface)
            ctx.evidence.record_finding(Finding(
                module=self.name, target=LOCAL_TARGET, severity=severity,
                title=title, evidence=evidence,
            ))
            findings.append(evidence)
        return findings

    @staticmethod
    def _recommendations(findings: list[dict[str, Any]]) -> list[str]:
        surfaces = {f["surface"] for f in findings}
        recs: list[str] = []
        for surface, advice in (
                ("wlan.network.open",
                 "Enable WPA2/WPA3-Personal (CCMP) on the open network(s)"),
                ("wlan.network.wep",
                 "Replace WEP with WPA2/WPA3 (WEP is crackable in minutes)")):
            if surface in surfaces:
                ssids = ", ".join(f["ssid"] for f in findings
                                  if f["surface"] == surface)
                recs.append(f"{advice}: {ssids}")
        return recs

    # ---------- netsh ----------

    def _survey(self, argv: list[str], ctx: ModuleContext
                ) -> tuple[str, str]:
        """Run one read-only netsh command.

        Returns (merged_text, ""). On failure the text is "" and the second
        element is a one-line reason; the failure is always audited here so
        the caller only has to report it.
        """
        label = " ".join(argv)
        try:
            proc = self._runner(list(argv), self.timeout_sec)
        except subprocess.TimeoutExpired:
            ctx.evidence.audit(actor=self.name, action="wireless.timeout",
                               target=LOCAL_TARGET,
                               detail={"argv": list(argv),
                                       "timeout_sec": self.timeout_sec})
            return "", f"{label} timed out after {self.timeout_sec}s"
        except (OSError, PermissionError) as exc:
            ctx.evidence.audit(actor=self.name, action="wireless.error",
                               target=LOCAL_TARGET,
                               detail={"argv": list(argv), "error": str(exc)})
            return "", f"{label} failed: {exc}"
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            ctx.evidence.audit(actor=self.name, action="wireless.error",
                               target=LOCAL_TARGET,
                               detail={"argv": list(argv),
                                       "returncode": proc.returncode,
                                       "stderr": stderr[:300]})
            return "", f"{label} exited with {proc.returncode}"
        # netsh may emit diagnostics on stderr even on success; the original
        # tooltest runner merged the streams, and the parsers are tolerant.
        return (proc.stdout or "") + (proc.stderr or ""), ""

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.timeout_sec = ctx.config.wireless_timeout_sec

        if not self._is_windows():
            ctx.evidence.audit(actor=self.name, action="wireless.unsupported",
                               target=LOCAL_TARGET,
                               detail={"reason":
                                       "netsh wlan exists only on Windows"})
            return {"module": self.name, "results": [],
                    "error": "wireless survey requires Windows (netsh wlan)"}

        commands = (_INTERFACES_ARGV, _NETWORKS_ARGV, _PROFILES_ARGV)

        if ctx.dry_run:
            ctx.evidence.audit(actor=self.name, action="wireless.dry_run",
                               target=LOCAL_TARGET,
                               detail={"would_run": [list(c) for c in commands],
                                       "timeout_sec": self.timeout_sec})
            return {"module": self.name, "results": [{
                "target": LOCAL_TARGET, "interfaces": None, "networks": [],
                "profiles": [], "findings": [], "recommendations": [],
                "dry_run": True}]}

        ctx.evidence.audit(actor=self.name, action="wireless.start",
                           target=LOCAL_TARGET,
                           detail={"commands": [list(c) for c in commands],
                                   "timeout_sec": self.timeout_sec,
                                   "targets_ignored": len(targets)})
        try:
            texts = [self._survey(argv, ctx) for argv in commands]
        except Exception as exc:  # no failure may escape run()
            ctx.evidence.audit(actor=self.name, action="wireless.error",
                               target=LOCAL_TARGET, detail={"error": str(exc)})
            return {"module": self.name, "results": [{
                "target": LOCAL_TARGET, "interfaces": None, "networks": [],
                "profiles": [], "findings": [], "recommendations": [],
                "error": str(exc)}]}

        errors = [err for _, err in texts if err]
        interfaces = self._parse_interfaces(texts[0][0])
        networks = self._parse_networks(texts[1][0])
        profiles = self._parse_profile_names(texts[2][0])

        findings: list[dict[str, Any]] = []
        for net in networks:
            net["notes"] = self._audit_network(net)
            findings += self._network_findings(ctx, net)
        recs = self._recommendations(findings)

        ctx.evidence.audit(actor=self.name, action="wireless.done",
                           target=LOCAL_TARGET,
                           detail={"interfaces": bool(interfaces),
                                   "networks": len(networks),
                                   "profiles": len(profiles),
                                   "findings": len(findings),
                                   "errors": errors})
        result: dict[str, Any] = {
            "target": LOCAL_TARGET,
            "interfaces": interfaces or None,
            "networks": networks,
            "profiles": profiles,
            "findings": findings,
            "recommendations": recs,
        }
        if errors:
            result["error"] = "; ".join(errors)
        return {"module": self.name, "results": [result]}


from ..core.registry import registry  # noqa: E402

registry.register(WirelessPlugin())
