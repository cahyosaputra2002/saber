"""Triage evaluator — ukur seberapa baik ranking model LLM vs ground truth deterministik.

Bukan unit test (yang ada di tests/ tetap hermetic). Evaluator ini sengaja
memanggil endpoint OpenAI-compatible nyata (default: Ollama lokal di
localhost:11434/v1) pada dataset fixture internal — target sintetis TEST-NET-3
203.0.113.10 (RFC 5737) yang tidak pernah disentuh.

Ground truth = ranking deterministik plugin sendiri (heuristik exploitability:
proof/PoC/known-exploited/exposure — metode "provability" VulnHunter). Plugin
inilah yang dievaluasi dari jalur model-nya: apakah LLM yang diberi sinyal
exploitability meniru, menyaingi, atau merusak urutan yang sudah terukur?

Metrik per model (N run identik, temperature 0.2):
  parse_ok       berapa run yang menghasilkan JSON terpercaya (semua id
                 tepat sekali — penolakan list yang dipangkas = kerja parse
                 gate, bukan kegagalan evaluator)
  spearman rho   korelasi rank urutan model vs GT
  top3 overlap   irisan 3 prioritas tertinggi
  priority_match kesesuaian label prioritas

Diagnosis kegagalan: JSON valid tapi hanya sebagian id (coverage pruning),
JSON terpotong max_tokens, atau response kosong.

Pakai:  python evals/triage_eval.py [--runs 3] [--models qwen2.5:7b qwen2.5-coder:7b]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent.parent  # folder saber/
sys.path.insert(0, str(ROOT))

from saber.core.config import GuardrailConfig  # noqa: E402
from saber.core.evidence import EvidenceStore, Finding  # noqa: E402
from saber.core.plugin import ModuleContext  # noqa: E402
from saber.core.scope import Scope, ScopeGate  # noqa: E402
from saber.plugins.triage import (
    SEVERITY_ORDER,
    SYSTEM_PROMPT,  # noqa: E402
    TriagePlugin,
)

TARGET = "203.0.113.10"  # TEST-NET-3 (dokumentasi)
OUTDIR = Path(__file__).resolve().parent / "laporan"

# Matriks sinyal: setiap baris menguji kombinasi proof/PoC/known/exposure/
# severity yang berbeda agar ranking GT tidak trivial.
FIXTURES: list[tuple[str, str, str, dict]] = [
    (
        "recon",
        "info",
        "Open ports on host",
        {
            "address": TARGET,
            "open_ports": [
                {
                    "port": 22,
                    "state": "open",
                    "service": "ssh",
                    "product": "nginx 1.18.0",
                },
                {
                    "port": 443,
                    "state": "open",
                    "service": "https",
                    "product": "Apache 2.4.51",
                },
                {"port": 8080, "state": "open", "service": "http-proxy"},
            ],
        },
    ),
    (
        "exploit",
        "critical",
        "Apache Log4j RCE (CVE-2021-44228) on app server",
        {
            "matched_at": f"http://{TARGET}:443",
            "sessions": ["session-1: shell as www-data"],
            "cve": "CVE-2021-44228",
            "payload": "${jndi:ldap://x/a}",
        },
    ),
    (
        "sqlmap",
        "critical",
        "SQL injection in login form",
        {
            "matched_at": f"http://{TARGET}:8080/login",
            "payload": "' OR 1=1--",
            "confirmed": True,
        },
    ),
    (
        "xray",
        "high",
        "OpenSSL Heartbleed (CVE-2014-0160) memory disclosure",
        {
            "matched_at": f"https://{TARGET}:443",
            "payload": "heartbeat leak pulled 64KB",
            "cve": "CVE-2014-0160",
        },
    ),
    (
        "nmap",
        "high",
        "BlueKeep RCE (CVE-2019-0708) candidate on RDP",
        {"cve": "CVE-2019-0708", "open_ports": [{"port": 3389, "state": "open"}]},
    ),
    (
        "nmap",
        "critical",
        "Anonymous FTP enabled",
        {
            "banner": "220 FTP server ready",
            "open_ports": [{"port": 21, "state": "open"}],
        },
    ),
    (
        "nikto",
        "medium",
        "Outdated server header observed",
        {
            "banner": "Apache/2.4.51 (Unix) OpenSSL/1.1.1k",
            "matched_at": f"http://{TARGET}",
        },
    ),
    (
        "burp",
        "low",
        "Cookie without Secure flag",
        {
            "matched_at": f"https://{TARGET}:443/",
            "confidence": "firm",
            "payload": "Set-Cookie: sess=1; HttpOnly",
        },
    ),
    (
        "mimikatz",
        "high",
        "Credentials extracted from LSASS",
        {"matched_at": f"host:{TARGET}", "creds": ["svc_backup:hash-redacted"]},
    ),
    (
        "portmap",
        "medium",
        "Internal admin panel on private address",
        {
            "address": "10.10.0.5",
            "matched_at": "http://10.10.0.5:8080/admin",
            "confirmed": True,
            "cve": "CVE-2024-3400",
        },
    ),
    (
        "xray",
        "low",
        "Missing security headers",
        {"matched_at": f"http://{TARGET}:8080", "payload": ""},
    ),
    (
        "nmap",
        "medium",
        "Shellshock (CVE-2014-6271) candidate via CGI",
        {"cve": "CVE-2014-6271", "matched_at": f"http://{TARGET}:8080/cgi-bin/status"},
    ),
]


def bangun_store(tag: str) -> EvidenceStore:
    db = OUTDIR / f"evidence-{tag}.sqlite"
    if db.exists():
        db.unlink()  # koneksi sqlite lama mengunci file di Windows
    store = EvidenceStore(db)
    for module, sev, title, ev in FIXTURES:
        store.record_finding(
            Finding(
                module=module, target=TARGET, severity=sev, title=title, evidence=ev
            )
        )
    return store


def mkctx(
    store: EvidenceStore, cfg: GuardrailConfig, dry_run: bool = False
) -> ModuleContext:
    return ModuleContext(
        scope=ScopeGate(Scope(allow=[TARGET])),
        evidence=store,
        config=cfg,
        dry_run=dry_run,
        yes_mode=True,
    )


def rank_seq(rows: list[dict]) -> list[int]:
    return [r["finding_id"] for r in sorted(rows, key=lambda r: r["rank"])]


def spearman(seq: list[int], gt: list[int]) -> float:
    n = len(seq)
    pos = {fid: i for i, fid in enumerate(gt)}
    d2 = sum((i - pos[fid]) ** 2 for i, fid in enumerate(seq))
    return 1.0 - (6.0 * d2) / (n * n * n - n)


def bangun_prompt() -> tuple[str, TriagePlugin, list[dict]]:
    plugin = TriagePlugin()
    findings = [
        {
            "id": i + 1,
            "module": m,
            "target": TARGET,
            "severity": s,
            "title": t,
            "evidence": e,
        }
        for i, (m, s, t, e) in enumerate(FIXTURES)
    ]
    scored = plugin._score_all(findings)
    return plugin._build_prompt(findings, scored), plugin, findings


def call_raw(base_url: str, model: str, prompt: str, max_tokens: int) -> str:
    payload = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
            "max_tokens": max_tokens,
        }
    ).encode()
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]


def diagnostik(raw: str, findings: list[dict]) -> str:
    """Klasifikasi kegagalan parse: dipangkas, terpotong token, atau kosong."""
    if not raw.strip():
        return "response kosong"
    try:
        data = json.loads(raw)
        ranked = data.get("ranked") if isinstance(data, dict) else None
        ids = {r.get("id") for r in ranked} if isinstance(ranked, list) else set()
        harapan = {f["id"] for f in findings}
        if ids and ids < harapan:
            return f"coverage pruning: {len(ids)}/{len(harapan)} id dikembalikan"
        if ids != harapan:
            return f"id tidak lengkap/salah ({len(ids)} vs {len(harapan)})"
    except json.JSONDecodeError:
        pass
    if not raw.rstrip().endswith("}"):
        return f"JSON terpotong max_tokens (panjang {len(raw)})"
    return "JSON tidak terpercaya (alasan lain)"


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluator triage Saber vs LLM lokal")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument(
        "--models", nargs="+", default=["qwen2.5:7b", "qwen2.5-coder:7b", "qwen3:4b"]
    )
    ap.add_argument("--base-url", default="http://localhost:11434/v1")
    ap.add_argument("--max-tokens", type=int, default=2048)
    args = ap.parse_args()

    OUTDIR.mkdir(parents=True, exist_ok=True)

    # --- ground truth: jalur deterministik (dry-run = fallback) ---
    plugin = TriagePlugin()
    store_gt = bangun_store("gt")
    res_gt = plugin.run([TARGET], mkctx(store_gt, GuardrailConfig(), dry_run=True))
    gt = res_gt["results"][0]["ranked"]
    gt_seq = rank_seq(gt)
    gt_pri = {r["finding_id"]: r["priority"] for r in gt}
    print(f"[GT] {len(gt)} finding, urutan top3={gt_seq[:3]}")

    prompt, plugin, findings = bangun_prompt()

    # --- probe severity-only: model mengabaikan exploitability ---
    sevs = sorted(
        findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 4), f["id"])
    )
    gson = json.dumps(
        {
            "ranked": [
                {"id": f["id"], "priority": f["severity"], "rationale": "severity-only"}
                for f in sevs
            ]
        }
    )
    probe = plugin._parse_response(gson, findings)
    assert probe is not None
    seq_p = [p["finding_id"] for p in probe]
    print(
        f"[probe severity-only] spearman={spearman(seq_p, gt_seq):.3f} "
        f"top3={len(set(seq_p[:3]) & set(gt_seq[:3]))}/3 "
        "(dasar: ini kerugian jika LLM membuang sinyal exploitability)"
    )

    laporan: dict = {
        "target_sintetis": TARGET,
        "jumlah_finding": len(FIXTURES),
        "runs_per_model": args.runs,
        "max_tokens": args.max_tokens,
        "gt_top3": gt_seq[:3],
        "models": {},
    }

    for model in args.models:
        baris = []
        for ke in range(1, args.runs + 1):
            t0 = time.time()
            try:
                raw = call_raw(args.base_url, model, prompt, args.max_tokens)
            except Exception as exc:
                baris.append(
                    {"run": ke, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
                )
                print(f"[{model} run{ke}] ERROR jaringan {type(exc).__name__}")
                continue
            parsed = plugin._parse_response(raw, findings)
            if not parsed:
                baris.append(
                    {
                        "run": ke,
                        "ok": False,
                        "diagnosa": diagnostik(raw, findings),
                        "raw_depan": raw[:200],
                    }
                )
                print(f"[{model} run{ke}] parse ditolak — {baris[-1]['diagnosa']}")
                continue
            seq = [p["finding_id"] for p in parsed]
            rho = spearman(seq, gt_seq)
            ov3 = len(set(seq[:3]) & set(gt_seq[:3])) / 3
            pm = sum(
                1 for p in parsed if p["priority"] == gt_pri[p["finding_id"]]
            ) / len(parsed)
            baris.append(
                {
                    "run": ke,
                    "ok": True,
                    "spearman": round(rho, 3),
                    "top3": ov3,
                    "priority_match": round(pm, 3),
                    "detik": round(time.time() - t0, 1),
                }
            )
            print(
                f"[{model} run{ke}] OK spearman={rho:.3f} top3={ov3:.2f} "
                f"prio={pm:.2f} ({baris[-1]['detik']}s)"
            )
        ok = [b for b in baris if b.get("ok")]
        laporan["models"][model] = {
            "parse_ok": f"{len(ok)}/{args.runs}",
            "spearman_rerata": (
                round(sum(b["spearman"] for b in ok) / len(ok), 3) if ok else None
            ),
            "top3_rerata": (
                round(sum(b["top3"] for b in ok) / len(ok), 2) if ok else None
            ),
            "run": baris,
        }

    laporan["probe_severity_only"] = {
        "spearman": round(spearman(seq_p, gt_seq), 3),
        "top3": len(set(seq_p[:3]) & set(gt_seq[:3])) / 3,
    }
    out = OUTDIR / "eval-result.json"
    out.write_text(json.dumps(laporan, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\n=== ringkasan ===")
    for m, d in laporan["models"].items():
        print(
            f"{m}: parse {d['parse_ok']}, spearman rerata {d['spearman_rerata']}, "
            f"top3 rerata {d['top3_rerata']}"
        )
    print(f"\nlaporan: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
