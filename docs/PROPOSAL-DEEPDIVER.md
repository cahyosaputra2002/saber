# Proposal modul `deepdiver` — Fase 2 (disusun 13 Nov 2026)

> Keputusan Tuan 13 Nov: pendekatan **statis dulu, runtime verifikasi**;
> target Fase 3 = **Google VRP wing family**. Dokumen ini blueprint komitmen
> sebelum TDD Fase 2a dimulai.

## Tujuan — mengotomasi riset "professor" yang membalikkan vonis Closed

Vektor pemenang Issue 585135317 lahir dari riset manual tiga jam yang
ketika digeneralisasi memiliki pola berulang persis:

1. GET HTML target → temukan `bundle.js?version=...` (1 request)
2. GET bundle (1 request) → **analisis teks lokal, nol request tambahan**:
   - **Route table**: route `/check` (`app-address-checker`) yang **publik,
     tanpa auth, tanpa link/token** — bandingkan dengan route `/` yang
     ber-gate (perlu akun partner).
   - **State machine**: transisi `ENTER_ADDRESS → IN_PROGRESS →
     NO_SERVICE → CONTACT_FORM_SUBMITTED` (fungsi `gR` di bundle).
   - **Sink inventory**: fungsi `hR()` POST ke `webto.salesforce.com`
     (orgId `00D0b...`) dengan target `iframe name=hiddenFrame`
     (`width=0 height=0 display:none`) — POST PII tersembunyi.
3. **Chain composer**: framing absent (frameaudit) + route publik + sink
   PII → chain "1-klik submit PII ke pihak ketiga via hiddenFrame".
4. **Auto-reproducer CDP**: muat route publik di Chrome uji operator,
   observasi performance entries + transisi state → **bukti G2** (request
   sink tertangkap, state UI berubah).

Riset ini diulang manual pada setiap aplikasi. `deepdiver` menjadikannya
modul: **trust-map extractor → gate discovery → chain composer →
auto-reproducer**, sesuai doktrin 3-Gate (`DOKTRIN-HUNTING.md`).

## Cek tumpang tindih (sebelum modul baru — peraturan program peningkatan)

| Moduliritas | Cakupan | Pemisahan dengan deepdiver |
|---|---|---|
| `webexplore` | Crawler HTTP (HTMLParser) + endpoint discovery + pola intel JS (`AIzaSy…`, `google.internal.*`) | Menemukan **keberadaan** bundle; deepdiver membaca **isi** |
| `probe` | Header+CORS state | Bukan analisis JS |
| `frameaudit` | Framing header + aksi 1-klik (CDP) | Deepdiver **membaca** frameaudit findings dari evidence store untuk chain composer |
| `sessionrpc` | Klasifikasi auth chain | Sumber register candidate bersama triage |

**Tidak ada modul yang menganalisis isi bundle minified** — deepdiver
mengisi celah itu. Deepdiver **standar mandiri** (fetch sendiri HTML+bundle
via HttpProvider) agar tidak punya dependensi plugin lintas.

## Kontrak plugin

```python
name = "deepdiver"          # risk_level "passive": GET publik saja
run(targets, ctx) -> {"module": "deepdiver", "results": [ per-target ]}
```

Per-target result: `{"target", "bundles": [...sha256+url...], "trust_map":
{"routes", "state_machines", "sinks"}, "chains": [...], "requests": N}`.
Mode **reproduce** (CDP) adalah opt-in terpisah seperti `frameaudit_action_check`
(`deepdiver_reproduce`, default off; port `deepdiver_cdp_port=9223`).
Semua fetch via scope gate; dry_run = niat teraudit, nol request.

## Pipeline — 4 tahap, anggaran request konsisten dengan engagement

**Tahap 1 — BundleCollector** (request = jumlah script in-scope, semua GET
pasif yang browserpun lakukan): GET HTML → ekstrak `<script src>` yang
host-nya in-scope (bukan `unsafe` third-party penuh tanpa kepentingan—
eksternal sink disimpan hanya sebagai pointer) → GET → simpan ke artifact
dir + sha256. Web tidak pernah dijalankan/di-parse dengan regex sembarangan:
script src via HTMLParser (webexplore gaya), isi bundle = teks.

**Tahap 2 — StaticTrustMapExtractor** (nol request): operasi murni teks
atas bundle tersimpan. Keluaran dataclass `TrustMap`:

- `routes`: literal string yang berbentuk path (`/check`), companion marker
  (`app-address-checker` gaya penamaan Google), pemanggilan
  `history.pushState`/`<Router>` hasil parse kasar (token-aware splitter
  minified: pecah pada `,` `;` `{` `}` `(` `)` tanpa mencoba AST penuh).
- `route_gates`: per route, tanda gate — `link`/`token`/`auth predicate`/
  redirect-to-login literal — vs **publik murni** (kelas vektor pemenang).
- `state_machines`: kumpulan transisi `A→B` (konstanta huruf besar/enum+
  nama fungsi transisi) + state terminal yang menyiratkan aksi.
- `sinks`: inventori terklasifikasi:
  - `sink.iframe_hidden`: `iframe` dengan `name=`+`display:none`/`0x0`
    yang menjadi **target submit form**.
  - `sink.postmessage_listener`: listener `message` dengan argumen kedua
    `'*'` (no origin check) atau **tanpa** pembandingan `e.origin`.
  - `sink.post_external`: POST/fetch ke URL host eksternal literal
    (`webto.salesforce.com`) dengan field PII berdekatan.
  - `sink.dynamic_exec`: `eval`/`Function(` (overlap webexplore intel
    hanya sebagai catatan; bukan fokus).

Ekstraktor **mengekstrak pointer bukti** (offset baris, snippet pendek
sekitar sink) — bukan body intermediasi. Bundle = aset publik, tetapi
hanya pointer yang disimpan sebagai evidence.

**Tahap 3 — ChainComposer** (nol request): baca `TrustMap` + framing
findings dari `ctx.evidence.findings_for(target)` (frameaudit
`framing.absent`/`degraded`) + route publik + sink PII → rangkaian chain
kandidat berskor:

- primitives: `framing.absent`, `route.public`, `sink.post_pii`,
  `sink.postmessage_open`, `sink.iframe_hidden`.
- rule composer: chain = framing.absent AND route.public AND
  (sink.post_pii OR sink.iframe_hidden OR sink.postmessage_open)
  → judul: "1-klik/PAKSA submit PII ke pihak ketiga dari origin penyerang".
- Chain = **CANDIDATE** sampai direproduksi (Doktrin: LLM bukan hakim,
  scanner → candidates → gate; deepdiver konsisten dengan flow itu).
  Triage `policy_class` memperlakukan chain yang belum terbukti sebagai
  candidate (konsisten dengan `framing.absent-without-action`).

**Tahap 4 — CdpReproducer** (opt-in, budget 1 crafted request per chain):
`Page.navigate` ke route publik di Chrome uji 9223 → tunggu load →
`Runtime.evaluate` script driver *)(* observer:
`PerformanceObserver` resource entries + `window.__sink_calls` hook
install) → baca:
- request ke host sink aktual tertangkap (`webto.salesforce.com`),
- transisi state DOM teramati,
- verdict `reproduced: true/false` + capture sebagai evidence chain.
Reproduksi gagal = tetap candidate (doktrin: kegagalan = belum terbukti,
bukan "tidak ada bug"), sama persis semantik `frameaudit` gate-2 failure.

## Bukti vs klaim (G2) — kriteria penerimaan modul

| Kondisi | Status | Keterangan |
|---|---|---|
| Chain terkomposisi + direproduksi (sink request tertangkap + state berubah) | chain.reproduced | Bahan laporan; G2 = hijau |
| Chain terkomposisi, reproduksi off/gagal | chain.candidate | Riset internal |
| Trust-map tanpa chain | intel | Dicatat, bukan temuan |

Tes hermetic pertama harus menampilkan kembali **vektor 13 Nov secara
harfiah**: bundle `bundle.js?version=20221107` sintetis berisi route
`/check` publik + state `gR` + `hR()` POST Salesforce + `hiddenFrame` →
chain terdeteksi. Itu adalah uji regresi keberatan terbesar.

## Urutan TDD (inkremental, tiap tahap commit terpisah)

- **2a**: plugin skeleton + kontrak + BundleCollector (scope gate,
  dry_run, hermetic) → RED.
- **2b**: StaticTrustMapExtractor (sinks dulu — jantung G2; lalu routes,
  gates, state machines).
- **2c**: ChainComposer + integrasi frameaudit evidence + triage
  policy-class candidate.
- **2d**: CdpReproducer (wire self-contained seperti frameaudit v2) +
  config wiring + mode reproduce.
- **2e**: dokumen `docs/reference.md` + laporan pengujian ulang vektor
  wing family dengan data sintetis.

## Catatan implementasi (dari Pelajaran #97 + Fase 1)

- File baru → sudah kanonik pasca-formatter; TDD langsung tanpa isolasi
  commit style (beda dari file warisan pra-formatter).
- CDP transport: self-contained copy pola `cdpcapture`/`_RealCdpWire`
  (plugin hanya impor `..core`).
- Tes dibangun dengan `HttpProvider` palsu + `FakeWire` CDP — nol browser,
  nol jaringan.
