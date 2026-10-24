"""Wpa plugin tests - fully hermetic.

Captures are synthesized byte-for-byte (an hccapx v4 record; pcap 802.11
files with beacon + M1/M2 data frames, including radiotap and prism wrapped
variants), and MICs are computed with the plugin's own crypto. One
known-answer test pins PMK/PTK/MIC to a real published handshake
(aircrack-ng's wpa2.eapol.cap, SSID "Harkonen", PSK "12345678") whose
constants were verified against that capture during the port. No network,
no subprocess, and the wall-clock deadline is driven by an injected clock
rather than a real sleep.
"""

from __future__ import annotations

import hashlib
import json
import struct
from typing import Any

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig, load_config
from saber.plugins.wpa import (
    HCCAPX_RECORD,
    WpaPlugin,
    check_password,
    derive_pmk,
    derive_ptk,
    mic_for_keyver,
)

# Real published handshake (aircrack-ng's test capture wpa2.eapol.cap):
# SSID "Harkonen", PSK "12345678". PMK/PTK/MIC were derived from that
# capture's frames and verified to reproduce its MIC during the port.
SSID = "Harkonen"
PSK = "12345678"
AP = bytes.fromhex("00146c7e4080")
STA = bytes.fromhex("001346fe320c")
ANONCE = bytes.fromhex(
    "225854b0444de3af06d1492b852984f04cf6274c0e3218b8681756864db7a055")
SNONCE = bytes.fromhex(
    "59168bc3a5df18d71efb6423f340088dab9e1ba2bbc58659e07b3764b0de8570")
EAPOL = bytes.fromhex(
    "0103007502010a0010000000000000000159168bc3a5df18d71efb6423f3"
    "40088dab9e1ba2bbc58659e07b3764b0de85700000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000"
    "00000000000000001630140100000fac040100000fac040100000fac0201"
    "00")
MIC = bytes.fromhex("d5355382b8a9b806dcaf99cdaf564eb6")
PMK = bytes.fromhex(
    "ee51883793a6f68e9615fe73c80a3aa6f2dd0ea537bce627b929183cc6e57925")
PTK = bytes.fromhex(
    "ea0e404633c802450302868ccaa749de5cba5abcb267e2de1d5e21e57accd5079b"
    "31e9ff220e132ae4f6ed9ef1acc88545825fc32ee55961395ae43734d6c107")
KCK = PTK[:16]

WORDS = ["password", "letmein", PSK, "qwerty", "trustno1"]

# Synthetic pcap fixture values (cracked by the plugin's own crypto chain).
P_SSID = b"JUnit-5G"
P_PSK = "s3cret-psk"
P_AP = bytes.fromhex("020102030405")
P_STA = bytes.fromhex("0a0b0c0d0e0f")
P_ANONCE = bytes.fromhex("11" * 32)
P_SNONCE = bytes.fromhex("22" * 32)

LLC_SNAP = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


# ------------------------------------------------------------- fixtures

def hccapx_record(ssid: bytes, ap: bytes, sta: bytes, anonce: bytes,
                  snonce: bytes, eapol: bytes, mic: bytes,
                  keyver: int = 2, msg_pair: int = 0) -> bytes:
    """One flat 393-byte hccapx v4 record."""
    r = bytearray(HCCAPX_RECORD)
    r[0:4] = b"HCPX"
    r[4:8] = struct.pack("<I", 4)
    r[8] = msg_pair
    r[9] = len(ssid)
    r[10:10 + len(ssid)] = ssid
    r[42] = keyver
    r[43:59] = mic
    r[59:65] = ap
    r[65:97] = anonce
    r[97:103] = sta
    r[103:135] = snonce
    r[135:137] = struct.pack("<H", len(eapol))
    r[137:137 + len(eapol)] = eapol
    return bytes(r)


def pcap_header(linktype: int, endian: str = "<") -> bytes:
    return struct.pack(endian + "IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0,
                       0xFFFF, linktype)


def pcap_packet(frame: bytes, endian: str = "<") -> bytes:
    return struct.pack(endian + "IIII", 0, 0, len(frame), len(frame)) + frame


def beacon(bssid: bytes, ssid: bytes) -> bytes:
    fixed = b"\x00" * 8 + struct.pack("<HH", 0x0064, 0x0001)
    tag = bytes([0x00, len(ssid)]) + ssid
    return (bytes([0x80, 0x00]) + b"\x00\x00" + b"\xff" * 6
            + bssid + bssid + b"\x00\x00" + fixed + tag)


def eapol_key_body(ki0: int, ki1: int, replay: int, nonce: bytes,
                   mic: bytes, keydesc: int = 0xFE) -> bytes:
    """99-byte EAPOL-Key body, MIC field included (zeroed by the parser)."""
    body = bytearray(99)
    body[0] = 0x02                 # 802.1X version
    body[1] = 3                    # EAPOL-Key
    body[2:4] = struct.pack(">H", 95)   # body length: frame is 99 bytes
    body[4] = keydesc              # 0xFE RSN (WPA2) | 0x02 WPA
    body[5] = ki0                  # Key Information byte 1 (bit0 = MIC)
    body[6] = ki1                  # byte 2: keyver | pairwise | install | ack
    body[7:9] = struct.pack(">H", 16)
    body[9:17] = replay.to_bytes(8, "big")
    body[17:49] = nonce
    body[81:97] = mic
    return bytes(body)


def data_frame(fc1: int, addr1: bytes, addr2: bytes, eapol: bytes) -> bytes:
    return (bytes([0x08, fc1]) + b"\x00\x00" + addr1 + addr2 + addr1
            + b"\x00\x00" + LLC_SNAP + eapol)


def build_handshake_pcap(linktype: int = 105,
                         wrap: Any = None, endian: str = "<") -> bytes:
    """Beacon + M1 + M2; M2's MIC is computed the way the real supplicant
    would, over the MIC-zeroed EAPOL-Key body."""
    body = eapol_key_body(0x01, 0x0A, 1, P_SNONCE, b"\x00" * 16)
    pmk = derive_pmk(P_SSID, P_PSK)
    kck = derive_ptk(pmk, P_AP, P_STA, P_ANONCE, P_SNONCE)[:16]
    mic = mic_for_keyver(2, kck, body)
    assert mic is not None
    m2 = eapol_key_body(0x01, 0x0A, 1, P_SNONCE, mic)
    m1 = eapol_key_body(0x00, 0x88, 1, P_ANONCE, b"\x00" * 16)
    frames = [
        beacon(P_AP, P_SSID),
        data_frame(0x02, P_STA, P_AP, m1),   # M1: AP -> STA (fromds)
        data_frame(0x01, P_AP, P_STA, m2),   # M2: STA -> AP (tods)
    ]
    wrap = wrap or (lambda f: f)
    return (pcap_header(linktype, endian)
            + b"".join(pcap_packet(wrap(f), endian) for f in frames))


def _radiotap(frame: bytes) -> bytes:
    return struct.pack("<BBHI", 0, 0, 8, 0) + frame


def _prism(frame: bytes) -> bytes:
    return struct.pack("<II", 0x41, 8) + frame


def _RESOLVE(host: str) -> list[str]:
    return ["10.10.14.10"] if host == "in-scope.test" else []


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
                  deny=["10.10.14.12"])
    gate = ScopeGate(scope, resolver=_RESOLVE)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def wordlist(tmp_path) -> str:
    p = tmp_path / "words.txt"
    p.write_text("\n".join(WORDS) + "\n", encoding="utf-8")
    return str(p)


@pytest.fixture
def pcap_wordlist(tmp_path) -> str:
    p = tmp_path / "pcap_words.txt"
    p.write_text("\n".join(["wrong-one", P_PSK, "wrong-two"]) + "\n",
                 encoding="utf-8")
    return str(p)


@pytest.fixture
def hccapx_cap(tmp_path) -> str:
    p = tmp_path / "handshake.hccapx"
    p.write_bytes(hccapx_record(SSID.encode(), AP, STA, ANONCE, SNONCE,
                                EAPOL, MIC, keyver=2, msg_pair=0))
    return str(p)


@pytest.fixture
def pcap_cap(tmp_path) -> str:
    p = tmp_path / "handshake.cap"
    p.write_bytes(build_handshake_pcap())
    return str(p)


# ------------------------------------------------------------- helpers

def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _audit_detail(ctx: ModuleContext, action: str) -> list[dict[str, Any]]:
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action = ?", (action,)).fetchall()
    return [json.loads(r[0]) for r in rows]


def _titles(ctx: ModuleContext, target: str) -> list[str]:
    return [f["title"] for f in ctx.evidence.findings_for(target)]


def _severities(ctx: ModuleContext, target: str) -> list[str]:
    return [f["severity"] for f in ctx.evidence.findings_for(target)]


def _db_text(ctx: ModuleContext) -> str:
    """Every finding blob + audit detail, for leak checks."""
    blobs = ctx.evidence._conn.execute(
        "SELECT evidence FROM findings").fetchall()
    audit = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log").fetchall()
    return " ".join(r[0] for r in blobs) + " " + " ".join(r[0] for r in audit)


# ------------------------------------------------- known-answer crypto

def test_known_answer_vector_from_published_capture() -> None:
    """PMK/PTK/MIC reproduce aircrack-ng's wpa2.eapol.cap (SSID Harkonen,
    PSK 12345678) exactly - a real handshake, not a self-made vector."""
    pmk = derive_pmk(SSID, PSK)
    assert pmk == PMK
    ptk = derive_ptk(pmk, AP, STA, ANONCE, SNONCE)
    assert ptk == PTK
    assert ptk[:16] == KCK
    assert mic_for_keyver(2, KCK, EAPOL) == MIC
    assert mic_for_keyver(3, KCK, EAPOL) is None
    hs = {"ssid": SSID.encode(), "ap": AP, "sta": STA, "anonce": ANONCE,
          "snonce": SNONCE, "keyver": 2, "eapol": EAPOL, "mic": MIC}
    assert check_password(hs, PSK)
    assert not check_password(hs, "wrong-password")


# ------------------------------------------------------------- hccapx

def test_hccapx_real_handshake_recovers_hashed_psk(ctx: ModuleContext,
                                                   hccapx_cap: str,
                                                   wordlist: str) -> None:
    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([hccapx_cap], ctx)

    res = out["results"][0]
    assert out["module"] == "wpa"
    assert res["handshake_count"] == 1
    assert res["attempts"] == 3          # PSK is the third word
    hs = res["handshakes"][0]
    assert hs["status"] == "recovered"
    assert hs["ssid"] == SSID
    assert hs["keyver"] == 2
    assert hs["psk_sha256_16"] == hashlib.sha256(
        PSK.encode()).hexdigest()[:16]
    assert hs["hc22000"].startswith("WPA*02*")
    assert MIC.hex() in hs["hc22000"]
    assert hs["hc22000"].endswith("*00")     # message pair from M1+M2

    actions = _audit_actions(ctx)
    assert "wpa.local_artifact" in actions
    assert "wpa.start" in actions
    assert "wpa.done" in actions
    assert _titles(ctx, hccapx_cap) == [
        f"wpa: PSK recovered for SSID '{SSID}'"]
    assert _severities(ctx, hccapx_cap) == ["critical"]

    json.dumps(out)                        # fully JSON-serializable
    assert PSK not in json.dumps(out)      # the secret never rides along
    assert PSK not in _db_text(ctx)
    assert "password" not in json.dumps(res["handshakes"])


def test_wpa1_keyver1_md5_mic_recovered(ctx: ModuleContext, tmp_path,
                                        wordlist: str) -> None:
    body = eapol_key_body(0x01, 0x09, 1, SNONCE, b"\x00" * 16, keydesc=0x02)
    pmk = derive_pmk(SSID, PSK)
    kck = derive_ptk(pmk, AP, STA, ANONCE, SNONCE)[:16]
    mic = mic_for_keyver(1, kck, body)
    assert mic is not None
    cap = tmp_path / "wpa1.hccapx"
    cap.write_bytes(hccapx_record(SSID.encode(), AP, STA, ANONCE, SNONCE,
                                  body, mic, keyver=1))

    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([str(cap)], ctx)

    hs = out["results"][0]["handshakes"][0]
    assert hs["keyver"] == 1
    assert hs["status"] == "recovered"
    assert hs["psk_sha256_16"] == hashlib.sha256(
        PSK.encode()).hexdigest()[:16]
    assert _titles(ctx, str(cap)) == [
        f"wpa: PSK recovered for SSID '{SSID}'"]


def test_unsupported_keyver_reported_not_cracked(ctx: ModuleContext,
                                                 tmp_path,
                                                 wordlist: str) -> None:
    cap = tmp_path / "wpa3.hccapx"
    cap.write_bytes(hccapx_record(SSID.encode(), AP, STA, ANONCE, SNONCE,
                                  EAPOL, MIC, keyver=3))
    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([str(cap)], ctx)

    res = out["results"][0]
    assert res["handshakes"][0]["status"] == "unsupported"
    assert res["handshakes"][0]["keyver"] == 3
    assert res["attempts"] == 0
    assert "keyver 1/2" in res["error"]
    actions = _audit_actions(ctx)
    assert "wpa.no_handshake" in actions
    assert "wpa.start" not in actions
    assert _titles(ctx, str(cap)) == []
    assert PSK not in json.dumps(out)


# ------------------------------------------------------------- pcap

def test_pcap_80211_handshake_recovers(ctx: ModuleContext, pcap_cap: str,
                                       pcap_wordlist: str) -> None:
    plugin = WpaPlugin(wordlist=pcap_wordlist, threads=1)
    out = plugin.run([pcap_cap], ctx)

    res = out["results"][0]
    assert res["format"].startswith("pcap 802.11")
    assert res["attempts"] == 2
    hs = res["handshakes"][0]
    assert hs["ssid"] == P_SSID.decode()
    assert hs["status"] == "recovered"
    assert hs["keyver"] == 2
    assert hs["psk_sha256_16"] == hashlib.sha256(
        P_PSK.encode()).hexdigest()[:16]
    assert "wpa.start" in _audit_actions(ctx)
    assert _severities(ctx, pcap_cap) == ["critical"]


def test_pcap_radiotap_header_is_stripped(ctx: ModuleContext, tmp_path,
                                          pcap_wordlist: str) -> None:
    cap = tmp_path / "radiotap.cap"
    cap.write_bytes(build_handshake_pcap(linktype=127, wrap=_radiotap))

    plugin = WpaPlugin(wordlist=pcap_wordlist, threads=1)
    out = plugin.run([str(cap)], ctx)

    hs = out["results"][0]["handshakes"][0]
    assert hs["status"] == "recovered"
    assert hs["ssid"] == P_SSID.decode()


def test_pcap_prism_header_is_stripped(ctx: ModuleContext, tmp_path,
                                       pcap_wordlist: str) -> None:
    cap = tmp_path / "prism.cap"
    cap.write_bytes(build_handshake_pcap(linktype=119, wrap=_prism))

    plugin = WpaPlugin(wordlist=pcap_wordlist, threads=1)
    out = plugin.run([str(cap)], ctx)

    hs = out["results"][0]["handshakes"][0]
    assert hs["status"] == "recovered"
    assert hs["ssid"] == P_SSID.decode()


def test_big_endian_pcap_recovers(ctx: ModuleContext, tmp_path,
                                  pcap_wordlist: str) -> None:
    cap = tmp_path / "be.cap"
    cap.write_bytes(build_handshake_pcap(endian=">"))

    plugin = WpaPlugin(wordlist=pcap_wordlist, threads=1)
    out = plugin.run([str(cap)], ctx)

    assert out["results"][0]["handshakes"][0]["status"] == "recovered"


def test_pcap_without_handshake_reports_no_handshake(ctx: ModuleContext,
                                                     tmp_path,
                                                     wordlist: str) -> None:
    cap = tmp_path / "beacon-only.cap"
    cap.write_bytes(pcap_header(105) + pcap_packet(beacon(P_AP, P_SSID)))

    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([str(cap)], ctx)

    assert "no complete WPA/WPA2-PSK handshake" in out["results"][0]["error"]
    actions = _audit_actions(ctx)
    assert "wpa.no_handshake" in actions
    assert "wpa.start" not in actions


# ------------------------------------------------------------- outcomes

def test_exhausted_wordlist_records_residual_risk(ctx: ModuleContext,
                                                  hccapx_cap: str,
                                                  tmp_path) -> None:
    wl = tmp_path / "no-hit.txt"
    wl.write_text("alpha\nbravo\ncharlie\n", encoding="utf-8")

    plugin = WpaPlugin(wordlist=str(wl), threads=1)
    out = plugin.run([hccapx_cap], ctx)

    res = out["results"][0]
    assert res["handshakes"][0]["status"] == "exhausted"
    assert res["attempts"] == 3           # the whole list was actually tried
    assert "psk_sha256_16" not in res["handshakes"][0]
    assert _titles(ctx, hccapx_cap) == [
        f"wpa: handshake resisted wordlist (SSID '{SSID}')"]
    assert _severities(ctx, hccapx_cap) == ["low"]
    assert "wpa.done" in _audit_actions(ctx)


def test_max_attempts_cap_hides_the_psk(ctx: ModuleContext, hccapx_cap: str,
                                        tmp_path) -> None:
    full = tmp_path / "full.txt"
    full.write_text("\n".join(WORDS) + "\n", encoding="utf-8")

    capped = WpaPlugin(wordlist=str(full), max_attempts=2, threads=1)
    out = capped.run([hccapx_cap], ctx)
    res = out["results"][0]
    assert res["handshakes"][0]["status"] == "exhausted"
    assert res["attempts"] == 2           # the cap is what really ran

    uncapped = WpaPlugin(wordlist=str(full), threads=1)
    out2 = uncapped.run([hccapx_cap], ctx)
    assert out2["results"][0]["handshakes"][0]["status"] == "recovered"


def test_timeout_stops_and_audits(ctx: ModuleContext, hccapx_cap: str,
                                  wordlist: str) -> None:
    class FastClock:
        """Advances 10s per call - any deadline is spent immediately."""

        def __init__(self) -> None:
            self.t = 0.0

        def __call__(self) -> float:
            self.t += 10_000.0
            return self.t

    plugin = WpaPlugin(wordlist=wordlist, threads=1, timeout_sec=3600,
                       clock=FastClock())
    out = plugin.run([hccapx_cap], ctx)

    res = out["results"][0]
    assert res["handshakes"][0]["status"] == "timeout"
    assert res["attempts"] == 0
    assert "wpa.timeout" in _audit_actions(ctx)
    assert _audit_detail(ctx, "wpa.done")[0]["timed_out"] is True
    assert _titles(ctx, hccapx_cap) == []


# --------------------------------------------------------- error paths

def test_unrecognized_capture_is_contained(ctx: ModuleContext, tmp_path,
                                           wordlist: str) -> None:
    cap = tmp_path / "junk.bin"
    cap.write_bytes(b"\x00" * 64)

    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([str(cap)], ctx)

    res = out["results"][0]
    assert "unrecognized format" in res["error"]
    assert "wpa.error" in _audit_actions(ctx)
    assert res["findings"] == []


def test_missing_capture_file_is_contained(ctx: ModuleContext, tmp_path,
                                           wordlist: str) -> None:
    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([str(tmp_path / "nope.cap")], ctx)

    assert "cannot read capture" in out["results"][0]["error"]
    assert "wpa.error" in _audit_actions(ctx)


def test_missing_wordlist_is_refused(ctx: ModuleContext, hccapx_cap: str,
                                     tmp_path) -> None:
    unconfigured = WpaPlugin(threads=1)
    out = unconfigured.run([hccapx_cap], ctx)
    assert "no wordlist configured" in out["results"][0]["error"]
    assert "wpa.refused" in _audit_actions(ctx)

    missing = WpaPlugin(wordlist=str(tmp_path / "nope.txt"), threads=1)
    out2 = missing.run([hccapx_cap], ctx)
    assert "wordlist not found" in out2["results"][0]["error"]
    assert _audit_actions(ctx).count("wpa.refused") == 2
    # The capture was still parsed and reported before the refusal.
    assert out2["results"][0]["handshake_count"] == 1
    assert "wpa.start" not in _audit_actions(ctx)


def test_exception_during_run_is_contained(ctx: ModuleContext, hccapx_cap: str,
                                           wordlist: str,
                                           monkeypatch) -> None:
    import saber.plugins.wpa as wpa_mod

    def boom(path: str) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(wpa_mod, "load_handshakes", boom)
    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([hccapx_cap], ctx)

    res = out["results"][0]
    assert "boom" in res["error"]
    assert res["findings"] == []
    assert "wpa.error" in _audit_actions(ctx)


def test_offline_capture_skips_scope_gate(tmp_path, hccapx_cap: str,
                                          wordlist: str) -> None:
    """The target is a local file with no network action - the scope gate
    must never be consulted, or the audit trail would be lying."""

    class NoScope:
        def __init__(self) -> None:
            self.calls = 0

        def check(self, target: str) -> Any:
            self.calls += 1
            raise AssertionError(
                "scope.check must not gate an offline capture")

    gate = NoScope()
    ctx = ModuleContext(scope=gate,     # type: ignore[arg-type]
                        evidence=EvidenceStore(tmp_path / "spy.db"),
                        config=GuardrailConfig())
    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([hccapx_cap], ctx)

    assert out["results"][0]["handshakes"][0]["status"] == "recovered"
    assert gate.calls == 0


# ------------------------------------------------------------ dry run

def test_dry_run_reports_intent_and_cracks_nothing(ctx: ModuleContext,
                                                   hccapx_cap: str,
                                                   wordlist: str) -> None:
    ctx.dry_run = True
    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([hccapx_cap], ctx)

    res = out["results"][0]
    assert res["dry_run"] is True
    assert res["handshakes"] == []
    assert res["findings"] == []
    assert _titles(ctx, hccapx_cap) == []
    actions = _audit_actions(ctx)
    assert "wpa.dry_run" in actions
    assert "wpa.start" not in actions
    assert "wpa.done" not in actions

    detail = _audit_detail(ctx, "wpa.dry_run")[0]
    assert detail["handshakes"] == 1
    assert detail["crackable"] == 1
    assert detail["wordlist"] == wordlist
    assert detail["words"] == len(WORDS)
    assert detail["threads"] == 1


# ------------------------------------------------------------- config

def test_config_applies_when_ctor_args_absent(ctx: ModuleContext,
                                              hccapx_cap: str,
                                              wordlist: str) -> None:
    cfg = GuardrailConfig()
    cfg.wpa_wordlist = wordlist
    cfg.wpa_threads = 1
    ctx.config = cfg

    plugin = WpaPlugin()
    out = plugin.run([hccapx_cap], ctx)

    assert plugin.wordlist == wordlist
    assert plugin.threads == 1
    assert out["results"][0]["handshakes"][0]["status"] == "recovered"


def test_ctor_args_win_over_config(ctx: ModuleContext, hccapx_cap: str,
                                   wordlist: str, tmp_path) -> None:
    wrong = tmp_path / "wrong.txt"
    wrong.write_text("nope1\nnope2\n", encoding="utf-8")
    cfg = GuardrailConfig()
    cfg.wpa_wordlist = str(wrong)
    ctx.config = cfg

    plugin = WpaPlugin(wordlist=wordlist, threads=1)
    out = plugin.run([hccapx_cap], ctx)

    assert plugin.wordlist == wordlist
    assert out["results"][0]["handshakes"][0]["status"] == "recovered"


def test_prefixed_yaml_keys_documented_in_example_map(tmp_path) -> None:
    prefixed = tmp_path / "prefixed.yaml"
    prefixed.write_text(
        "modules:\n"
        "  wpa:\n"
        "    wpa_wordlist: /tmp/wl.txt\n"
        "    wpa_max_attempts: 5\n"
        "    wpa_threads: 3\n"
        "    wpa_timeout_sec: 9\n", encoding="utf-8")
    cfg = load_config(prefixed)
    assert cfg.wpa_wordlist == "/tmp/wl.txt"
    assert cfg.wpa_max_attempts == 5
    assert cfg.wpa_threads == 3
    assert cfg.wpa_timeout_sec == 9

    bare = tmp_path / "bare.yaml"
    bare.write_text(
        "modules:\n"
        "  wpa:\n"
        "    wordlist: /tmp/other.txt\n"
        "    timeout_sec: 4\n", encoding="utf-8")
    cfg = load_config(bare)
    assert cfg.wpa_wordlist == "/tmp/other.txt"
    assert cfg.wpa_timeout_sec == 4

    both = tmp_path / "both.yaml"
    both.write_text(
        "modules:\n"
        "  wpa:\n"
        "    timeout_sec: 3\n"
        "    wpa_timeout_sec: 9\n", encoding="utf-8")
    assert load_config(both).wpa_timeout_sec == 3


# ------------------------------------------------------------ identity

def test_plugin_identity() -> None:
    plugin = WpaPlugin()
    assert plugin.name == "wpa"
    assert plugin.risk_level == "active"
    assert plugin.wordlist == ""
    assert plugin.max_attempts == 0
    assert plugin.threads == 0
    assert plugin.timeout_sec == 3600
