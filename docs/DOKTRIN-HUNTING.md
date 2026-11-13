# Doktrin Hunting — 3-Gate (ketetapan 13 Nov 2026)

> Ketetapan Tuan: hanya melaporkan temuan yang **benar-benar bernilai** —
> meskipun kecil, asalkan **belum diketahui** dan **dampaknya buruk jika tidak
> segera diperbaiki**. Pengamatan Tuan: pihak vendor (Google) sudah tahu
> temuan-temuan kecil; yang mereka inginkan adalah **pembahasan yang lebih
> mendalam**. Dokumen ini adalah formalisasi doktrin itu untuk SABER.

## Premis (dari data engagement, bukan asumsi)

1. **1779 vs 1**: scanner otomatis melahirkan 1779 findings (semua info/low,
   nol submission diterima); sebaliknya reverse-engineering satu aplikasi
   (delivery.wing.com, 1 bundle JS) menghasilkan 1 vektor yang membalikkan
   vonis **Closed** (Issue 585135317, reply terkirim 13 Nov). Kedalaman
   adalah modal utama, bukan kerugian.
2. **Vendor sudah tahu kelas kecil** — dua vonis kita berdiri di atas kalimat
   ini: "we understand the technical details" (Infeasible, #165) dan
   "attack scenario unrealistic" (Closed, #166). Yang menggugurkan vonis
   kedua adalah **vektor demonstrable**, bukan argumen teknis.
3. **Modal review vendor lebih akurat dari dugaan kita** — Google memprayatirin
   "common invalid report types" dan "verify the output of tools" *sebelum*
   submit, 2x berturut-turut (#165/#166). false positive punya biaya nyata:
   laporan ditutup cepat + reputasi reporter.

## Tiga Gate — temuan hanya dilaporkan jika lulus SEMUA

| Gate | Pertanyaan putusan | Bukti yang disyaratkan |
|---|---|---|
| **G1 Orisinalitas-policy** | Apakah kelas bug ini belum ditetapkan vendor sebagai *received-as-intended* / *working as intended*? | Checklist kelas-invalid (register di bawah). Bisa diotomasi ~80%; sisa judgement professor. |
| **G2 Impact demonstrable** | Adakah exploit primitive + skenario korban yang bisa didemokan end-to-end (klik pasif → request tertangkap → state/UI berubah)? | Network capture / screenshot / state transition objektif. **Klaim inferensial ditolak** sampai dibuktikan. |
| **G3 Urgensi** | Dieksploitasi *sekarang* tanpa pre-existing compromise atau syarat yang tidak realistis (link privat, akun interior, kondisi corner)? | Analisis prasyarat tertulis. Rantai yang butuh vektor lain = bahan riset, bukan laporan. |

Temuan yang gagal salah satu gate = **kandidat internal** (data riset), bukan
temuan yang dilaporkan. Kandidat tetap dicatat di evidence store — sebagai
bahan riset yang mungkin matang nanti, bukan sebagai finding.

## Register kelas-invalid (diterima vendor sebagai working-as-intended)

Register ini **wajib** diperluas setiap kali sebuah vonis menutup kelas baru.
Sumber saat ini: pengalaman engagement Google VRP 10–13 Nov.

- **CORS dekoratif saat auth di-enforce** — ACAO reflected + ACAC true di
  endpoint yang menolak request tanpa hash auth (SAPISIDHASH origin-bound).
  *Bukti wajib: uji authstrip (Origin asli + cookie saja) → 401 = tak terbaca.*
  (Pelajaran #171)
- **Framing absent tanpa aksi 1-klik security-relevant** — XFO/CSP
  frame-ancestors absent pada halaman yang UI-nya ber-gate (login/link/token)
  → attack scenario "unrealistic". Hanya menjadi temuan jika halaman publik
  mengekspos aksi security-relevant 1-klik. (Pelajaran #166)
- **Token di query string tanpa kebocoran cross-origin** — gsessionid di URL
  channel long-poll, nol request membawanya di Referer ke pihak ketiga =
  perilaku yang sudah diketahui. (Pelajaran #165)
- **Header absent yang optimal tapi bukan eksploitasi**: report-only CSP,
  Permissions-Policy kosong pada halaman non-aksi, cookie SameSite default
  pada GET-only — vendors secara konsisten menerima sebagai intended.
- **Regex/pattern scan tanfa PoC** — "SQLi/CSRF/CORS/clickjacking yang
  ternyata working as intended" (modal heuristic Google: "verify the output
  of your tools").

## Alur SABER di bawah doktrin

```
recon (webexplore/gobuster/probe/ctlogs/frameaudit)
        │  ── default: CANDIDATES, bukan findings
        ▼
3-Gate evaluator (G1 kelas-invalid filter → G2 bukti objektif → G3 prasyarat)
        │  ── LLM hanya composer yang membantu manusia, TIDAK PERNA hakim akhir
        ▼
   findings (hanya yang lulus) ──→ laporan
   candidates (gagal gate)      ──→ evidence store sebagai bahan riset
```

## Peran LLM: composer, bukan hakim

Roadmap Gelombang 4 ("AI menyarankan, manusia menembak") diteruskan dengan
satu pelurusuran: **gate objektif (G1/G2/G3) ditempatkan SEBELUM model**.
Model boleh menyarankan kandidat rantai dan menulis narasi, tapi kelayakan
temuan ditentukan oleh bukti yang bisa diverifikasi ulang (capture, state,
request) — bukan keyakinan model. Alasannya: false positive memiliki biaya
nyata; modal review vendor 2x memprediksi kedua vonis kita — keyakinan tanpa
bukti adalah tepat mesin false positive.

## Aturan operasional

- **Balas triage HANYA dengan vektor baru yang lulus G2** (argumen teknis
  tidak pernah membuka kembali issue tertutup — Pelajaran #165/#166).
- **Anggarangka 1 crafted request per uji** (kontrak engagement) dipertahankan;
  reproduksi pakai akun uji sendiri + data dummy (bukan PII nyata).
- **Bukti wajib per temuan** (Pelajaran #63: klaim "terbukti" = output nyata).
- Sebelum submit: self-review dengan pertanyaan modal vendor — "apakah laporan
  ini cocok salah satu invalid report type kita?" Jika ragu, jangan kirim.
