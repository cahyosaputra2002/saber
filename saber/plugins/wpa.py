"""Wpa plugin - offline WPA/WPA2-PSK handshake cracker.

Ported to the saber contract from tooltest/modules/wpa.py (the operator's
own toolkit). The operator supplies a capture (a .cap/.pcap of 802.11
frames or a .hccapx); every wordlist candidate is then verified purely
offline with stdlib crypto:

  PMK  = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)
  PTK  = PRF-512 over the sorted (ap, sta, anonce, snonce) tuple
  MIC  = HMAC-MD5 (WPA, keyver 1) or HMAC-SHA1 truncated to 128 bits
         (WPA2, keyver 2), over the EAPOL-Key frame with the MIC field
         zeroed - the same construction aircrack-ng verifies.

There is no monitor mode, no deauth and no frame injection: the module
never touches a network, so the scope gate does not apply (each target is
audited as `wpa.local_artifact` instead of being refused or passed through
`scope.check`). risk_level is still "active" because this is an attack step
against captured key material: --dry-run is honored and the PBKDF2 loop
never spins in dry-run.

Only keyver 1/2 (WPA/WPA2-PSK) can be verified; anything else appears in
the results as unsupported. A recovered PSK is never written to the
evidence store or the result dict in plaintext - only psk_sha256_16, the
same treatment the hydra plugin gives recovered credentials. A handshake
that survives the whole wordlist is recorded as low-severity residual
risk, and every handshake is emitted as a hashcat mode-22000 line so the
operator can hand it to a GPU rig.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# pcap DLT values we know how to strip down to an 802.11 frame.
LT_80211 = 105        # DLT_IEEE802_11
LT_RADIOTAP = 127     # DLT_IEEE802_11_RADIO
LT_PRISM = 119        # DLT_PRISM_HEADER

HCCAPX_MAGIC = 0x58504348   # "HCPX"
HCCAPX_RECORD = 393

LABEL = b"Pairwise key expansion\x00"

# WPA/WPA2-PSK constant: PBKDF2 iterations between passphrase and PMK.
PBKDF2_ROUNDS = 4096

# Key descriptor types the EAPOL-Key parser accepts.
KEYDESC_RSN = 0xFE    # WPA2
KEYDESC_WPA = 0x02    # WPA


# ------------------------------------------------------------------ crypto

def derive_pmk(ssid: str | bytes, password: str | bytes) -> bytes:
    """PMK = PBKDF2-HMAC-SHA1(password, ssid, 4096, 32).

    hashlib's C implementation releases the GIL, which is what makes the
    threaded cracker below real parallelism instead of a lock dance.
    """
    if isinstance(ssid, str):
        ssid = ssid.encode("utf-8")
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha1", password, ssid, PBKDF2_ROUNDS, dklen=32)


def derive_ptk(pmk: bytes, ap: bytes, sta: bytes, anonce: bytes,
               snonce: bytes) -> bytes:
    """PRF-512 over the sorted MAC/nonce tuple: 64-byte PTK (KCK|KEK|TK...)."""
    b = (min(ap, sta) + max(ap, sta)
         + min(anonce, snonce) + max(anonce, snonce))
    out = b""
    i = 0
    while len(out) < 64:
        out += hmac.new(pmk, LABEL + b + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:64]


def mic_for_keyver(keyver: int, kck: bytes, eapol: bytes) -> bytes | None:
    """keyver 1 = WPA (HMAC-MD5), 2 = WPA2 (HMAC-SHA1-128).

    Anything else (3 = AES-CMAC / WPA3) cannot be verified with the
    stdlib, so it is reported as unsupported instead of guessed at.
    """
    if keyver == 1:
        return hmac.new(kck, eapol, hashlib.md5).digest()
    if keyver == 2:
        return hmac.new(kck, eapol, hashlib.sha1).digest()[:16]
    return None


def check_password(hs: dict[str, Any], password: str) -> bool:
    """Verify one candidate passphrase against one handshake."""
    pmk = derive_pmk(hs["ssid"], password)
    ptk = derive_ptk(pmk, hs["ap"], hs["sta"], hs["anonce"], hs["snonce"])
    calc = mic_for_keyver(hs["keyver"], ptk[:16], hs["eapol"])
    if calc is None:
        return False
    return hmac.compare_digest(calc, hs["mic"])


# --------------------------------------------------- parsing: pcap 802.11

def _parse_pcap_header(b: bytes) -> tuple[str, int] | None:
    """Return (endian, linktype) or None when b is not a pcap file."""
    if len(b) < 24:
        return None
    magic = struct.unpack("<I", b[:4])[0]
    if magic in (0xa1b2c3d4, 0xa1b23c4d):
        return "<", struct.unpack("<I", b[20:24])[0]
    if magic in (0xd4c3b2a1, 0x4d3cb2a1):
        return ">", struct.unpack(">I", b[20:24])[0]
    return None


def _iter_packets(b: bytes, endian: str,
                  linktype: int) -> Iterator[bytes]:
    """Yield one 802.11 frame per packet record, link headers stripped."""
    pos = 24
    while pos + 16 <= len(b):
        caplen = struct.unpack(endian + "I", b[pos + 8:pos + 12])[0]
        p = b[pos + 16:pos + 16 + caplen]
        if linktype == LT_RADIOTAP:
            if 4 <= len(p):
                n = struct.unpack("<H", p[2:4])[0]
                p = p[n:] if 0 < n <= len(p) else b""
        elif linktype == LT_PRISM:
            if 8 <= len(p):
                n = struct.unpack("<I", p[4:8])[0]
                p = p[n:] if 0 < n <= len(p) else b""
        elif linktype != LT_80211:
            p = b""
        yield p
        pos += 16 + caplen


def _parse_eapol_frame(p: bytes, ssid_by_ap: dict[bytes, bytes],
                       ap_frames: list[tuple[str, dict[str, Any]]],
                       sta_frames: list[tuple[str, dict[str, Any]]]) -> None:
    """Classify one 802.11 frame; collect EAPOL-Key handshake material.

    Key Information bit conventions follow aircrack-ng (aircrack-ng.c) so
    parsed captures match the industry-standard tool byte for byte.
    """
    if not p or len(p) < 24:
        return
    f0, fc1 = p[0], p[1]
    ftype = (f0 >> 2) & 3
    sub = (f0 >> 4) & 0xF
    tods, fromds = fc1 & 1, (fc1 >> 1) & 1
    a1, a2 = p[4:10], p[10:16]

    # Beacon: map BSSID -> SSID so cracked handshakes carry the network name.
    if ftype == 0 and sub == 8 and len(p) >= 36:
        pos = 36
        while pos + 2 <= len(p):
            tid, tl = p[pos], p[pos + 1]
            if tid == 0 and 0 < tl and pos + 2 + tl <= len(p):
                ssid_by_ap[a2] = p[pos + 2:pos + 2 + tl]
                break
            pos += 2 + tl
        return

    if ftype != 2 or (tods and fromds):
        return
    hdr = 26 if (sub & 8) else 24     # QoS data carries 2 extra bytes
    if len(p) < hdr + 10:
        return
    llc = p[hdr:hdr + 8]
    if llc[:6] != b"\xaa\xaa\x03\x00\x00\x00" or llc[6:8] != b"\x88\x8e":
        return
    e = p[hdr + 8:]
    if len(e) < 99 or e[1] != 3 or (e[4] != KEYDESC_RSN and e[4] != KEYDESC_WPA):
        return

    # byte 1 of Key Information (e[5]): bit0 = MIC present
    # byte 2 (e[6]): bit0-2 = key version, bit3 = pairwise, bit6 = install,
    # bit7 = ack
    ki0, ki1 = e[5], e[6]
    keyver = ki1 & 7
    pairwise = (ki1 & 0x08) != 0
    install = (ki1 & 0x40) != 0
    ack = (ki1 & 0x80) != 0
    mic = (ki0 & 0x01) != 0
    if not pairwise:
        return

    replay = int.from_bytes(e[9:17], "big")
    nonce = e[17:49]
    micv = e[81:97]
    eapol_size = 4 + (e[2] << 8) + e[3]
    if eapol_size < 99 or eapol_size > len(e):
        eapol_size = 99
    ez = bytearray(e[:eapol_size])
    ez[81:97] = b"\x00" * 16     # the MIC is verified, never part of the input
    ap, sta = (a2, a1) if fromds else (a1, a2)
    fr = dict(ap=ap, sta=sta, replay=replay, nonce=nonce, mic=micv,
              eapol=bytes(ez), eapol_size=eapol_size, keyver=keyver)

    if ack and not mic and not install:
        ap_frames.append(("M1", fr))
    elif mic and not install and not ack:
        sta_frames.append(("M2", fr))
    elif mic and install and ack:
        ap_frames.append(("M3", fr))


def parse_pcap_handshakes(b: bytes) -> list[dict[str, Any]] | None:
    """Every complete handshake in a pcap, as dicts with bytes fields:

    {ssid, ap, sta, anonce, snonce, keyver, eapol, eapol_size, mic, mp}
    None when b is not a pcap file at all.
    """
    hdr = _parse_pcap_header(b)
    if hdr is None:
        return None
    endian, linktype = hdr
    ssid_by_ap: dict[bytes, bytes] = {}
    ap_frames: list[tuple[str, dict[str, Any]]] = []
    sta_frames: list[tuple[str, dict[str, Any]]] = []
    for p in _iter_packets(b, endian, linktype):
        _parse_eapol_frame(p, ssid_by_ap, ap_frames, sta_frames)

    out: list[dict[str, Any]] = []
    seen: set[tuple[bytes, ...]] = set()
    for _, s in sta_frames:
        anonce: bytes | None = None
        mp = ""
        for mt, m in ap_frames:
            if m["ap"] != s["ap"] or m["sta"] != s["sta"]:
                continue
            if mt == "M1" and m["replay"] == s["replay"]:
                anonce = m["nonce"]
                mp = "00"     # anonce from M1, EAPOL from M2
                break
            if mt == "M3" and m["replay"] == s["replay"] + 1:
                anonce = m["nonce"]
                mp = "02"     # anonce from M3, EAPOL from M2
                break
        if anonce is None:
            continue
        key = (s["ap"], s["sta"], anonce, s["nonce"], s["mic"])
        if key in seen:
            continue
        seen.add(key)
        out.append(dict(ssid=ssid_by_ap.get(s["ap"]), ap=s["ap"], sta=s["sta"],
                        anonce=anonce, snonce=s["nonce"], keyver=s["keyver"],
                        eapol=s["eapol"], eapol_size=s["eapol_size"],
                        mic=s["mic"], mp=mp))
    return out


# --------------------------------------------------- parsing: hccapx

def parse_hccapx(b: bytes) -> list[dict[str, Any]] | None:
    """hccapx v4: flat 393-byte records (hcxtools format)."""
    if len(b) < HCCAPX_RECORD or struct.unpack("<I", b[:4])[0] != HCCAPX_MAGIC:
        return None
    out: list[dict[str, Any]] = []
    pos = 0
    while pos + HCCAPX_RECORD <= len(b):
        r = b[pos:pos + HCCAPX_RECORD]
        sig, ver = struct.unpack("<II", r[:8])
        if sig != HCCAPX_MAGIC or ver != 4:
            break
        essid_len = r[9]
        out.append(dict(
            ssid=r[10:10 + essid_len],
            keyver=r[42],
            mic=r[43:59],
            ap=r[59:65],
            anonce=r[65:97],
            sta=r[97:103],
            snonce=r[103:135],
            eapol=r[137:137 + struct.unpack("<H", r[135:137])[0]],
            mp="%02x" % r[8],
        ))
        pos += HCCAPX_RECORD
    return out


def load_handshakes(path: str) -> tuple[list[dict[str, Any]] | None, str]:
    """Auto-detect hccapx / pcap. Returns (handshakes, description), or
    (None, reason) when the file cannot be read or is not a capture."""
    try:
        with open(path, "rb") as fh:
            b = fh.read()
    except OSError as exc:
        return None, f"cannot read capture: {exc}"
    hs = parse_hccapx(b)
    if hs is not None:
        return hs, f"hccapx v4 ({len(hs)} record{'' if len(hs) == 1 else 's'})"
    hs = parse_pcap_handshakes(b)
    if hs is None:
        return None, "unrecognized format (not pcap 802.11/hccapx)"
    return hs, f"pcap 802.11 ({len(hs)} handshake{'' if len(hs) == 1 else 's'})"


# --------------------------------------------------------- hashcat export

def to_hc22000(hs: dict[str, Any]) -> str:
    """One handshake as a hashcat mode-22000 line (WPA*02*<mic>*<mac_ap>*
    <mac_sta>*<essid>*<anonce>*<eapol>*<mp>); eapol carries the MIC zeroed
    and <mp> is the message-pair byte (hashcat module_22000 / hcxtools)."""
    mp = hs.get("mp") or "00"
    return "*".join([
        "WPA", "02",
        hs["mic"].hex(),
        hs["ap"].hex(), hs["sta"].hex(),
        (hs["ssid"] or b"").hex(),
        hs["anonce"].hex(),
        hs["eapol"].hex(),
        mp,
    ])


# ------------------------------------------------------------ crack engine

def crack_handshakes(hs_list: list[dict[str, Any]], words: list[str],
                     threads: int = 0, timeout_sec: int = 0,
                     clock: Callable[[], float] = time.monotonic
                     ) -> tuple[dict[int, str], int, bool]:
    """Try every candidate against every handshake.

    threads 0 -> auto (cpu_count - 2, minimum 2, clamped to the wordlist);
    timeout_sec 0 -> no wall-clock budget. Returns (found, attempts,
    timed_out) where `found` maps an index into hs_list to the recovered
    passphrase. PBKDF2-HMAC-SHA1 releases the GIL, so the worker threads
    are real parallelism, not a lock dance.
    """
    if not hs_list or not words:
        return {}, 0, False
    n_threads = threads or max(2, (os.cpu_count() or 4) - 2)
    n_threads = max(1, min(n_threads, len(words)))
    deadline = clock() + timeout_sec if timeout_sec > 0 else None

    found: dict[int, str] = {}
    attempts = 0
    timed_out = False
    lock = threading.Lock()

    def worker(chunk: list[str]) -> None:
        nonlocal attempts, timed_out
        for word in chunk:
            if deadline is not None and clock() > deadline:
                with lock:
                    timed_out = True
                return
            for i, hs in enumerate(hs_list):
                try:
                    if check_password(hs, word):
                        with lock:
                            found[i] = word
                except Exception:
                    pass
            with lock:
                attempts += 1
            if len(found) >= len(hs_list):
                return

    step = max(1, (len(words) + n_threads - 1) // n_threads)
    jobs = [threading.Thread(target=worker, args=(words[i:i + step],))
            for i in range(0, len(words), step)]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join()
    return found, attempts, timed_out


# --------------------------------------------------------------- plugin

def _ssid_text(hs: dict[str, Any]) -> str:
    """SSID for titles and results; unknown stays empty, never crashes."""
    return (hs.get("ssid") or b"").decode("utf-8", "replace")


class WpaPlugin(SaberPlugin):
    name = "wpa"
    risk_level = "active"   # offline attack on captured key material

    _UNSET: Any = object()

    def __init__(self, wordlist: Any = _UNSET, max_attempts: Any = _UNSET,
                 threads: Any = _UNSET, timeout_sec: Any = _UNSET,
                 clock: Callable[[], float] | None = None) -> None:
        """`clock` is injectable so tests can drive the wall-clock deadline
        deterministically. wordlist, max_attempts, threads and timeout_sec
        fall back to GuardrailConfig unless set here (ctor wins, config
        only fills what the caller left unset)."""
        self._explicit = not (wordlist is self._UNSET
                              and max_attempts is self._UNSET
                              and threads is self._UNSET
                              and timeout_sec is self._UNSET)
        self.wordlist = "" if wordlist is self._UNSET else str(wordlist)
        self.max_attempts = (0 if max_attempts is self._UNSET
                             else int(max_attempts))
        self.threads = 0 if threads is self._UNSET else int(threads)
        self.timeout_sec = (3600 if timeout_sec is self._UNSET
                            else int(timeout_sec))
        self._clock: Callable[[], float] = clock or time.monotonic

    # ---------- wordlist ----------

    def _load_words(self) -> tuple[list[str], str | None]:
        """The wordlist (comments/blank lines dropped, max_attempts
        applied), or (empty, reason) when the crack cannot run at all."""
        if not self.wordlist:
            return [], "no wordlist configured (modules.wpa.wpa_wordlist)"
        path = Path(self.wordlist).expanduser()
        if not path.is_file():
            return [], f"wordlist not found: {self.wordlist}"
        words: list[str] = []
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    word = line.strip()
                    if word and not word.startswith("#"):
                        words.append(word)
        except OSError as exc:
            return [], f"wordlist unreadable: {exc}"
        if not words:
            return [], f"wordlist is empty: {self.wordlist}"
        if self.max_attempts and len(words) > self.max_attempts:
            words = words[:self.max_attempts]
        return words, None

    def _count_words(self) -> int:
        """Wordlist size for the dry-run budget - streamed, never stored."""
        if not self.wordlist:
            return 0
        path = Path(self.wordlist).expanduser()
        if not path.is_file():
            return 0
        try:
            count = 0
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    word = line.strip()
                    if word and not word.startswith("#"):
                        count += 1
                        if self.max_attempts and count >= self.max_attempts:
                            return count
            return count
        except OSError:
            return 0

    def _effective_threads(self) -> int:
        if self.threads > 0:
            return self.threads
        return max(2, (os.cpu_count() or 4) - 2)

    # ---------- evidence ----------

    def _record(self, ctx: ModuleContext, capture: str, severity: str,
                title: str, evidence: dict[str, Any]) -> dict[str, Any]:
        ctx.evidence.record_finding(Finding(module=self.name, target=capture,
                                            severity=severity, title=title,
                                            evidence=evidence))
        return evidence

    @staticmethod
    def _handshake_entry(hs: dict[str, Any], status: str,
                         **extra: Any) -> dict[str, Any]:
        """One handshake as a JSON-serializable result entry."""
        entry: dict[str, Any] = {
            "ssid": _ssid_text(hs),
            "ap": hs["ap"].hex(),
            "sta": hs["sta"].hex(),
            "keyver": hs["keyver"],
            "status": status,
            "hc22000": to_hc22000(hs),
        }
        entry.update(extra)
        return entry

    # ---------- one capture ----------

    def _run_one(self, capture: str, ctx: ModuleContext) -> dict[str, Any]:
        hs_list, fmt = load_handshakes(capture)
        if hs_list is None:
            ctx.evidence.audit(actor=self.name, action="wpa.error",
                               target=capture, detail={"reason": fmt})
            return {"target": capture, "format": None, "handshake_count": 0,
                    "attempts": 0, "handshakes": [], "findings": [],
                    "error": fmt}
        if not hs_list:
            ctx.evidence.audit(actor=self.name, action="wpa.no_handshake",
                               target=capture, detail={"format": fmt})
            return {"target": capture, "format": fmt, "handshake_count": 0,
                    "attempts": 0, "handshakes": [], "findings": [],
                    "error": "no complete WPA/WPA2-PSK handshake in capture"}

        threads = self._effective_threads()

        if ctx.dry_run:
            crackable = sum(1 for h in hs_list if h["keyver"] in (1, 2))
            detail: dict[str, Any] = {
                "capture": capture, "format": fmt,
                "handshakes": len(hs_list), "crackable": crackable,
                "wordlist": self.wordlist or None,
                "words": self._count_words(),
                "max_attempts": self.max_attempts or None,
                "threads": threads,
                "timeout_sec": self.timeout_sec,
            }
            ctx.evidence.audit(actor=self.name, action="wpa.dry_run",
                               target=capture, detail=detail)
            return {"target": capture, "format": fmt,
                    "handshake_count": len(hs_list), "words": detail["words"],
                    "threads": threads, "handshakes": [], "findings": [],
                    "dry_run": True}

        words, wl_error = self._load_words()
        if wl_error is not None:
            ctx.evidence.audit(actor=self.name, action="wpa.refused",
                               target=capture,
                               detail={"reason": wl_error,
                                       "handshakes": len(hs_list)})
            return {"target": capture, "format": fmt,
                    "handshake_count": len(hs_list), "attempts": 0,
                    "handshakes": [], "findings": [], "error": wl_error}

        supported = [i for i, h in enumerate(hs_list)
                     if h["keyver"] in (1, 2)]
        if not supported:
            ctx.evidence.audit(actor=self.name, action="wpa.no_handshake",
                               target=capture,
                               detail={"format": fmt,
                                       "handshakes": len(hs_list),
                                       "reason": "no keyver 1/2 "
                                                 "(WPA/WPA2-PSK) handshake"})
            entries = [self._handshake_entry(h, "unsupported")
                       for h in hs_list]
            return {"target": capture, "format": fmt,
                    "handshake_count": len(hs_list), "attempts": 0,
                    "handshakes": entries, "findings": [],
                    "error": "no supported WPA/WPA2-PSK handshake "
                             "(keyver 1/2) in capture"}

        ctx.evidence.audit(actor=self.name, action="wpa.start",
                           target=capture,
                           detail={"format": fmt,
                                   "handshakes": len(supported),
                                   "words": len(words), "threads": threads,
                                   "timeout_sec": self.timeout_sec})
        t0 = self._clock()
        found, attempts, timed_out = crack_handshakes(
            [hs_list[i] for i in supported], words,
            threads=threads, timeout_sec=self.timeout_sec,
            clock=self._clock)
        elapsed = self._clock() - t0
        if timed_out:
            ctx.evidence.audit(actor=self.name, action="wpa.timeout",
                               target=capture,
                               detail={"attempts": attempts,
                                       "words": len(words),
                                       "timeout_sec": self.timeout_sec})

        recovered = {supported[j]: pw for j, pw in found.items()}
        findings: list[dict[str, Any]] = []
        entries: list[dict[str, Any]] = []
        for i, hs in enumerate(hs_list):
            kv = hs["keyver"]
            if kv not in (1, 2):
                entries.append(self._handshake_entry(hs, "unsupported"))
                continue
            if i in recovered:
                # The PSK itself never reaches evidence or results: only a
                # truncated sha256, exactly like the hydra plugin.
                digest = hashlib.sha256(
                    recovered[i].encode("utf-8", "replace")).hexdigest()[:16]
                evidence = self._record(
                    ctx, capture, "critical",
                    f"wpa: PSK recovered for SSID '{_ssid_text(hs)}'",
                    {"ssid": _ssid_text(hs), "keyver": kv,
                     "ap": hs["ap"].hex(), "sta": hs["sta"].hex(),
                     "psk_sha256_16": digest, "redacted": True,
                     "attempts": attempts, "hc22000": to_hc22000(hs)})
                findings.append(evidence)
                entries.append(self._handshake_entry(
                    hs, "recovered", psk_sha256_16=digest))
            elif timed_out:
                entries.append(self._handshake_entry(hs, "timeout"))
            else:
                evidence = self._record(
                    ctx, capture, "low",
                    f"wpa: handshake resisted wordlist "
                    f"(SSID '{_ssid_text(hs)}')",
                    {"ssid": _ssid_text(hs), "keyver": kv,
                     "ap": hs["ap"].hex(), "sta": hs["sta"].hex(),
                     "attempts": attempts, "words": len(words),
                     "hc22000": to_hc22000(hs)})
                findings.append(evidence)
                entries.append(self._handshake_entry(hs, "exhausted"))

        ctx.evidence.audit(actor=self.name, action="wpa.done",
                           target=capture,
                           detail={"attempts": attempts,
                                   "recovered": len(recovered),
                                   "handshakes": len(hs_list),
                                   "elapsed_sec": round(elapsed, 3),
                                   "timed_out": timed_out})
        return {"target": capture, "format": fmt,
                "handshake_count": len(hs_list), "attempts": attempts,
                "threads": threads, "elapsed_sec": round(elapsed, 3),
                "handshakes": entries, "findings": findings}

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.wordlist = ctx.config.wpa_wordlist
            self.max_attempts = ctx.config.wpa_max_attempts
            self.threads = ctx.config.wpa_threads
            self.timeout_sec = ctx.config.wpa_timeout_sec

        results: list[dict[str, Any]] = []
        for target in targets:
            capture = target.strip().strip('"').strip("'")
            # The target is a local capture file, not a host: there is no
            # network action to scope-gate, so the audit trail records it
            # as a local artifact instead of consulting ctx.scope.
            ctx.evidence.audit(actor=self.name, action="wpa.local_artifact",
                               target=capture, detail={"path": capture})
            try:
                results.append(self._run_one(capture, ctx))
            except Exception as exc:  # no target error escapes to the caller
                ctx.evidence.audit(actor=self.name, action="wpa.error",
                                   target=capture,
                                   detail={"error": str(exc)})
                results.append({"target": capture, "format": None,
                                "handshake_count": 0, "attempts": 0,
                                "handshakes": [], "findings": [],
                                "error": str(exc)})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(WpaPlugin())
