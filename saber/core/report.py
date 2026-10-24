"""Engagement report builder — Markdown + JSON from the evidence store.

The report is a derived artifact: every line is traceable to a row in saber.db.
Findings carry their sha256 evidence hash so a reader can verify a printed
finding matches the recorded one (chain of custody).

Two pure functions over a data structure:
  - build_report(): assemble the engagement summary from the evidence store
  - render_markdown() / render_json(): serialize it

No I/O of its own; the CLI decides where files land.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .evidence import EvidenceStore
from .scope import Scope

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_report(store: EvidenceStore, scope: Scope | None = None,
                 meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Assemble the full engagement report from recorded evidence.

    Reads findings and triage for every target that has either. Targets that
    were scanned but produced nothing still appear (with empty sections) so the
    report reflects the engagement as-run, not just the noisy hosts.
    """
    findings = store.all_findings()
    targets: dict[str, Any] = {}

    for f in findings:
        t = targets.setdefault(f["target"], {"findings": []})
        t["findings"].append(f)

    # triage rows attach to targets that have findings
    for target in list(targets):
        rows = store.triage_for(target)
        if rows:
            targets[target]["triage"] = rows

    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "title": "Saber Engagement Report",
        "generated_at": _iso(time.time()),
        "meta": meta or {},
        "modules_run": store.modules_run(),
        "scope": {"allow": list(scope.allow) if scope else [], "deny": list(scope.deny) if scope else []},
        "summary": {
            "targets": len(targets),
            "findings": len(findings),
            "by_severity": counts,
        },
        "targets": targets,
    }


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=False, default=str)


def render_markdown(report: dict[str, Any]) -> str:
    """Human-readable engagement report.

    Ordering is deliberate: executive summary first (counts), then per-target
    detail with triage rank ahead of raw findings — an operator reading top-down
    hits the model's prioritization before the scanner's raw severity list.
    """
    s = report["summary"]
    out: list[str] = [
        f"# {report['title']}",
        "",
        f"Generated: `{report['generated_at']}`",
        "",
        "## Summary",
        "",
        f"- Targets with results: **{s['targets']}**",
        f"- Total findings: **{s['findings']}**",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in SEVERITY_ORDER:
        n = s["by_severity"].get(sev, 0)
        if n:
            out.append(f"| {sev.upper()} | {n} |")
    if s["findings"] == 0:
        out.append("| — | 0 |")

    scope = report.get("scope") or {}
    if scope.get("allow") or scope.get("deny"):
        out += ["", "## Engagement scope", ""]
        if scope.get("allow"):
            out.append("**Allowed:** " + ", ".join(f"`{a}`" for a in scope["allow"]))
        if scope.get("deny"):
            out.append("**Denied:** " + ", ".join(f"`{d}`" for d in scope["deny"]))
        out.append("")

    for target, body in sorted((report.get("targets") or {}).items()):
        findings = body.get("findings") or []
        triage = body.get("triage") or []
        out += ["", f"## Target: `{target}`", "", f"**{len(findings)} finding(s)**", ""]

        if triage:
            out += ["### Triage ranking", "",
                    "| Rank | Severity | Title | Priority | Rationale |",
                    "|---|---|---|---|---|"]
            by_fid = {f["id"]: f for f in findings}
            for row in triage:
                f = by_fid.get(row["finding_id"], {})
                out.append(
                    f"| {row['rank']} | {str(f.get('severity', '')).upper()} "
                    f"| {f.get('title', '(missing finding)')} "
                    f"| **{row['priority'].upper()}** | {row['rationale']} |"
                )
            out.append("")

        if findings:
            out += ["### Findings", "",
                    "| Severity | Module | Title | Evidence hash |",
                    "|---|---|---|---|"]
            for f in findings:
                out.append(
                    f"| {f['severity'].upper()} | `{f['module']}` | {f['title']} "
                    f"| `{str(f.get('hash', ''))[:16]}…` |"
                )
            out += [""]

    out += ["", "## Evidence integrity", "",
            "Every finding above is recorded in `saber.db` with a sha256 hash of its",
            "evidence blob. Verify a printed finding against the store before acting",
            "on it; a mismatch means this report was edited after generation.",
            ""]
    return "\n".join(out)


def write_report(report: dict[str, Any], outdir: str | Path,
                 name: str = "report") -> dict[str, str]:
    """Render both formats into `outdir`. Returns the paths written."""
    d = Path(outdir)
    d.mkdir(parents=True, exist_ok=True)
    md = d / f"{name}.md"
    js = d / f"{name}.json"
    md.write_text(render_markdown(report), encoding="utf-8")
    js.write_text(render_json(report), encoding="utf-8")
    return {"markdown": str(md), "json": str(js)}


# ---------------------------------------------------------------------------
# FlowAudit — client-facing audit format
#
# Ported from pentest-audit/templates/audit-report.md: verdict -> anchored
# outcome -> satu fix P0 -> backlog P0/P1/P2 -> remediasi siap tempel ->
# yang sudah benar -> rerun diff -> health score. Saber adds the health
# score and a deterministic rerun diff; the anchored outcome stays a
# fill-in because saber does not model business flows (inventing one would
# be fabrication in a document a client pays for).
# ---------------------------------------------------------------------------

FLOW_PRIORITY: dict[str, str] = {
    "critical": "P0", "high": "P1", "medium": "P2", "low": "P2", "info": "P2",
}

HEALTH_POINTS: dict[str, int] = {
    "critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0,
}

# Copy-paste starting points per finding class. These are GENERIC guidance
# for the class of finding, not bespoke instructions for the specific
# instance — the report says so, so the operator edits before handing it
# to a client. Looked up by module, then a per-priority fallback.
_FLOW_REMEDIATION: dict[str, str] = {
    "php2shell": (
        "1. Anggap kompromi: asumsikan penyerang punya akses — rotasi semua\n"
        "   kredensial yang menyentuh host ini, periksa persistence (cron,\n"
        "   service, user baru).\n"
        "2. Hapus file shell yang teridentifikasi dari webroot.\n"
        "3. Patch jalur upload yang menjadi vektor (validasi tipe + nama file,\n"
        "   simpan upload di luar webroot, atau nonaktifkan bila tidak dipakai).\n"
        "4. Bangun ulang dari sumber terpercaya bila indikasi root ditemukan."
    ),
    "sqlmap": (
        "1. Pindah ke prepared statements / parameterized query (atau ORM)\n"
        "   untuk SEMUA input yang masuk query.\n"
        "2. Akun DB aplikasi hanya boleh SELECT/INSERT/UPDATE yang dibutuhkan\n"
        "   — tidak ada DBA/sa.\n"
        "3. Rotasi kredensial DB: data ini dieksfiltrasi dalam audit."
    ),
    "webverify": (
        "1. Output encoding sesuai konteks (HTML/attribute/JS) untuk semua\n"
        "   data yang direfleksikan — bukan blacklist filter.\n"
        "2. Tambah CSP (default-src 'self') dan cookie HttpOnly+SameSite.\n"
        "3. Untuk LFI/redirect/CMDi: allowlist eksplisit (path, host, command)\n"
        "   — input pengguna tidak pernah masuk path/argumen."
    ),
    "wpauth": (
        "1. Nonaktifkan XML-RPC atau batasi method-nya (moderasi\n"
        "   system.multicall). Plugins keamanan WP bisa membatasi ini.\n"
        "2. Kebijakan password kuat + 2FA untuk semua user termasuk subscriber.\n"
        "3. Rate-limit wp-login.php (fail2ban/plugins), sembunyikan enum user\n"
        "   (REST /wp-json/wp/v2/users, ?author=N).\n"
        "4. Basic Auth via REST hanya untuk API machine-to-machine dengan TLS\n"
        "   — bukan untuk user."
    ),
    "wpa": (
        "1. Rotasi PSK sekarang (PSK yang di-crack = semua sesi sebelumnya\n"
        "   terbuka).\n"
        "2. Naik ke WPA3 atau PSK 16+ karakter acak (bukan kata-kata).\n"
        "3. Matikan WPS; pisahkan jaringan tamu."
    ),
    "hashcrack": (
        "1. Password yang ter-identifikasi wajib diganti segera.\n"
        "2. Kebijakan panjang minimum 12+ karakter (panjang menang dari\n"
        "   kompleksitas kosmetik)."
    ),
    "vulnscan": (
        "1. Upgrade komponen ke versi non-rawan yang teridentifikasi.\n"
        "2. Header hardening: HSTS, X-Content-Type-Options, CSP."
    ),
}

_FLOW_FALLBACK_FIX = {
    "P0": (
        "1. Anggap kompromi: rotasi kredensial, periksa persistence.\n"
        "2. Patch root cause (lihat advisory vendor untuk komponen ini).\n"
        "3. Verifikasi ulang setelah patch dengan scan yang sama."
    ),
    "P1": (
        "1. Jadwalkan fix pada siklus rilis berikutnya.\n"
        "2. Tutup dengan patch komponen atau mitigasi kontrol (WAF/filter).\n"
        "3. Verifikasi ulang setelah patch."
    ),
    "P2": (
        "1. Masukkan backlog — tidak menghalangi rilis.\n"
        "2. Bersihkan saat ada kontak teknis berikutnya."
    ),
}

_FLOW_FALLBACK_WHY = {
    "critical": "Eksploitasi langsung, tidak butuh prasyarat; dampak = akses penuh.",
    "high": "Eksploitasi tetap mungkin dengan sedikit prasyarat.",
    "medium": "Masih butuh prasyarat atau akses terbatas.",
    "low": "Informasi yang membantu rantai serangan berikutnya.",
    "info": "Catatan konfigurasi, bukan kerentanan.",
}


def flow_health_score(by_severity: dict[str, int]) -> int:
    """100 minus weighted deductions, floored at 0.

    Deductions per finding: critical 25, high 10, medium 4, low 1, info 0 —
    so 4 critical alone cost the whole score but info-only runs stay 100.
    Deliberately blunt: it is a trend indicator, not an audit verdict.
    """
    points = sum(HEALTH_POINTS.get(sev, 0) * n for sev, n in by_severity.items())
    return max(0, 100 - points)


def flow_remediation(module: str, severity: str) -> str:
    """Copy-paste remediation text for one finding class."""
    return _FLOW_REMEDIATION.get(module) or _FLOW_FALLBACK_FIX.get(
        FLOW_PRIORITY.get(severity, "P2"), _FLOW_FALLBACK_FIX["P2"])


def _flow_verdict(counts: dict[str, int], total: int) -> str:
    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    if crit:
        return (f"**Belum layak rilis.** {crit} temuan critical pada lingkup ini"
                f" — eksposisi langsung; P0 wajib ditutup sebelum rilis, dan"
                f" credentials yang menyentuh host harus dirotasi.")
    if high:
        return (f"**Rilis tertahan.** Tidak ada critical, tetapi {high} temuan high"
                f" — tutup semua P1 atau lampirkan Risiko-Diterima yang disetujui.")
    if total:
        return ("**Layak dirilis setelah verifikasi.** Tidak ada critical/high pada"
                " lingkup ini; P2 tetap wajib dijadwalkan.")
    return ("**Bersih pada lingkup ini.** 0 temuan dari modul yang dijalankan"
            " — bukan jaminan; verifikasi manual tetap wajib sebelum rilis.")


def render_flowaudit(report: dict[str, Any],
                     prev: dict[str, Any] | None = None) -> str:
    """Client-facing FlowAudit report from a build_report() dict.

    `prev` is a previous run's report JSON (same shape) used for the
    rerun-diff and health trend sections — the closing evidence a client
    pays for. Findings are identified across runs by (module, target,
    title): DB row ids are not stable across engagement databases.
    """
    s = report["summary"]
    counts = s["by_severity"]

    # (module, target, severity, title, hash, id) flattened + ordered:
    # severity, then triage rank, then title.
    fid_rank: dict[int, int] = {}
    for body in (report.get("targets") or {}).values():
        for row in (body.get("triage") or []):
            fid_rank[row["finding_id"]] = int(row["rank"])
    flat: list[tuple[str, str, str, str, str, int]] = []
    for body in (report.get("targets") or {}).values():
        for f in (body.get("findings") or []):
            flat.append((f["module"], f["target"], f["severity"], f["title"],
                         str(f.get("hash", ""))[:16], f.get("id", 0)))
    flat.sort(key=lambda r: (SEVERITY_ORDER.index(r[2]) if r[2] in SEVERITY_ORDER else 9,
                             fid_rank.get(r[5], 99), r[3]))

    modules_clean = [
        m for m in (report.get("modules_run") or [])
        if m not in {f[0] for f in flat}
    ]

    out: list[str] = [
        "# LAPORAN AUDIT KEAMANAN — FlowAudit",
        "",
        "> Format: verdict -> anchor -> satu fix P0 -> backlog P0/P1/P2 ->",
        "> remediasi siap tempel -> yang sudah benar -> rerun diff -> health score.",
        "",
        "## 1. Metadata",
        "",
        f"- Dibuat: `{report.get('generated_at', '')}`",
        f"- Tool: saber — meta: {report.get('meta') or {}}",
    ]
    scope = report.get("scope") or {}
    if scope.get("allow"):
        out.append("- Scope allow: " + ", ".join(f"`{a}`" for a in scope["allow"]))
    if scope.get("deny"):
        out.append("- Scope deny: " + ", ".join(f"`{d}`" for d in scope["deny"]))
    out += ["", "## 2. Verdict", "", _flow_verdict(counts, s["findings"]), ""]

    out += ["## 3. Anchored outcome", "",
            "_Isi manual — saber belum memodelkan alur bisnis: satu outcome yang_",
            "_menjadi patokan semua finding, mis. \"login + checkout selesai tanpa_",
            "_error\". Setiap finding ditertibkan terhadap outcome ini._", ""]

    top_prio = FLOW_PRIORITY.get(flat[0][2], "P2") if flat else "P0"
    out += [f"## 4. SATU fix utama ({top_prio} — temuan tertinggi)", ""]
    if flat:
        top = flat[0]
        rem = flow_remediation(top[0], top[2])
        out += [
            f"- **Finding:** `{top[0]}` — {top[3]}",
            f"- **Target:** `{top[1]}` | **Severity:** {top[2].upper()}"
            f" | **Evidence hash:** `{top[4]}…`",
            f"- **Kenapa penting:** {_FLOW_FALLBACK_WHY.get(top[2], '')}",
            "- **Fix (siap tempel, mulai dari ini — sesuaikan dengan konteks):",
            "",
        ]
        out += ["    " + line for line in rem.splitlines()]
        out.append("")
    else:
        out += ["Tidak ada finding — tidak ada fix utama untuk ditampilkan.", ""]

    out += ["## 5. Backlog P0/P1/P2", "",
            "| Prioritas | Target | Module | Finding | Evidence hash |",
            "|---|---|---|---|---|"]
    if flat:
        for module, target, sev, title, h, _fid in flat:
            p = FLOW_PRIORITY.get(sev, "P2")
            out.append(f"| {p} | `{target}` | `{module}` | {title} | `{h}…` |")
    else:
        out.append("| — | — | — | tidak ada finding | — |")
    out.append("")

    out += ["## 6. Remediasi snippet (copy-paste)", ""]
    if flat:
        rem = flow_remediation(flat[0][0], flat[0][2])
        out.append(f"Kelas temuan P0: `{flat[0][0]}` — mulai dari blok ini:")
        out.append("")
        out.append("```")
        out += rem.splitlines()
        out.append("```")
    else:
        out.append("—")
    out += ["",
            "_Snippet di atas adalah panduan GENERIK untuk kelas temuan ini, bukan_",
            "_instruksi khusus instance. Edit dan verifikasi sebelum menyerahkan ke_",
            "_klien._", ""]

    out += ["## 7. Yang sudah benar (jangan dihapus saat redesign)", ""]
    if modules_clean:
        for m in modules_clean:
            out.append(f"- `{m}` berjalan, 0 finding")
    else:
        out.append("- (semua modul yang dijalankan menghasilkan minimal satu finding)")
    out.append("")

    score = flow_health_score(counts)
    prev_score = flow_health_score(
        prev.get("summary", {}).get("by_severity", {})) if prev else 0
    out += ["## 8. Rerun & diff (bukti penutupan)", ""]
    if prev:
        now_keys = {(f[0], f[1], f[3]) for f in flat}
        prev_flat = [
            (f["module"], f["target"], f["severity"], f["title"])
            for body in (prev.get("targets") or {}).values()
            for f in (body.get("findings") or [])
        ]
        prev_keys = {(f[0], f[1], f[3]) for f in prev_flat}
        closed = sorted(prev_keys - now_keys)
        opened = sorted(now_keys - prev_keys)
        still = sorted(prev_keys & now_keys)
        out += [
            f"- Closed (sebelumnya ada, sekarang hilang): **{len(closed)}**",
            f"- New (sekarang ada, sebelumnya tidak): **{len(opened)}**",
            f"- Still open: **{len(still)}**",
            "",
            "| Metrik | Run sebelumnya | Run ini |",
            "|---|---|---|",
            f"| Total findings | {len(prev_flat)} | {s['findings']} |",
            f"| Critical | {prev.get('summary', {}).get('by_severity', {}).get('critical', 0)}"
            f" | {counts.get('critical', 0)} |",
            f"| Health score | {prev_score} / 100 | {score} / 100 |",
            "",
        ]
        if closed:
            out.append("Closed:")
            for k in closed:
                out.append(f"- [x] `{k[0]}` {k[2]} (`{k[1]}`)")
            out.append("")
        if opened:
            out.append("New:")
            for k in opened:
                out.append(f"- [+] `{k[0]}` {k[2]} (`{k[1]}`)")
            out.append("")
    else:
        out += [
            "Laporan ini adalah run pertama — tidak ada pembanding. Bukti",
            "penutupan dihasilkan dengan:",
            "```",
            "# setelah klien fix, jalankan ulang scan dengan modul yang sama, lalu:",
            "python -m saber report --style flowaudit"
            " --prev <reports-lama>/report.json --outdir reports-ulang",
            "```",
            "Diff menampilkan: temuan yang closed, temuan baru, dan tren health",
            "score. Temuan diidentifikasi via (module, target, title), bukan DB id.",
            "",
        ]

    if prev:
        trend = f"**Tren:** {prev_score} -> {score} / 100"
    else:
        trend = f"**Skor:** {score} / 100"
    out += ["## 9. Health score trend", "",
            trend,
            "",
            "Skor = 100 - (critical 25 / high 10 / medium 4 / low 1 / info 0 per",
            "temuan). Indikator tren, bukan verdict audit — lihat §2 untuk verdict.",
            ""]

    out += ["## 10. Diagram (Mermaid)", ""]
    if s["findings"]:
        out.append("```mermaid")
        out.append("pie showData")
        out.append("    title Distribusi severity")
        for sev in SEVERITY_ORDER:
            n = counts.get(sev, 0)
            if n:
                out.append(f'    "{sev.capitalize()}" : {n}')
        out.append("```")
    else:
        out.append("Tidak ada temuan — tidak ada distribusi untuk digambar.")
    out.append("")

    out += ["## Evidence integrity", "",
            "Setiap finding di atas terekam di `saber.db` dengan hash sha256",
            "evidence-nya. Verifikasi finding tercetak terhadap store sebelum",
            "bertindak; perbedaan berarti laporan ini diedit setelah dibuat.",
            ""]
    return "\n".join(out)


__all__ = ["build_report", "render_markdown", "render_json", "write_report",
           "render_flowaudit", "flow_health_score", "flow_remediation"]
