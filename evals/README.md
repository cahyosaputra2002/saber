# Triage Evaluator (`evals/triage_eval.py`)

Mengukur seberapa baik **jalur LLM** plugin `triage` meniru / menyaingi /
merusak ranking deterministik plugin sendiri (heuristik exploitability gaya
VulnHunter "provability": proof / PoC / known-exploited / exposure).

Bukan unit test — `tests/` tetap hermetic (tidak menyentuh endpoint model).
Evaluator ini sengaja memanggil endpoint OpenAI-compatible **nyata** (default
Ollama lokal `http://localhost:11434/v1`) pada dataset **fixture internal**:
target sintetis `203.0.113.10` (TEST-NET-3 RFC 5737, dokumentasi), 12 finding
dengan matriks sinyal berbeda. Tidak ada target nyata yang disentuh, tidak ada
data eksternal (KEV opt-in tetap off; seed list saja).

## Pakai

```
python evals/triage_eval.py                      # 3x tiap model, Ollama default
python evals/triage_eval.py --models qwen2.5:7b  # model tertentu
python evals/triage_eval.py --runs 5 --max-tokens 4096
```

Metrik per model (N run identik, temperature 0.2):

- `parse_ok` — berapa run menghasilkan JSON terpercaya **semua id tepat
  sekali**. Penolakan list yang dipangkas/dirusak adalah kerja parse gate
  plugin — bukan kegagalan evaluator.
- `spearman rho` — korelasi rank urutan model vs ground truth.
- `top3 overlap` — irisan 3 prioritas tertinggi.
- `priority_match` — kesesuaian label prioritas.

Probe `severity-only` memberi dasar pembanding: konsekuensi jika LLM membuang
sinyal exploitability dan mengurutkan severity murni.

## Hasil pengukuran (10 Nov 2026, Ollama lokal, 12 finding, 3 run/model)

| Model | parse_ok | spearman rata-rata | top3 rata-rata |
|---|---|---|---|
| qwen2.5-coder:7b | 3/3 | 0,65 | 1,00 |
| qwen2.5:7b | 2/3 | 0,64 | 1,00 |
| qwen3:4b | 0/3 | (fallback) | (fallback) |
| probe severity-only (tanpa exploitability) | — | 0,55 | 0,67 |

Agregat 2 sesi pengukuran (~10 run/model): `qwen2.5-coder:7b` parse ≈ 5/6,
`qwen2.5:7b` ≈ 4/6, spearman 0,59–0,79 (bervariasi antar run — temperature 0,2
tidak menentukan output 7B), top3 selalu 1,00 saat parse diterima.

Mode kegagalan parse yang teramati (semua diterjemahkan ke fallback oleh
plugin — tidak ada crash, tidak ada ranking yang hilang):

1. **Coverage pruning** (dominan, qwen2.5:7b): JSON valid tetapi hanya 5 dari
   12 id dikembalikan. Parse gate menolak — kalau longgar, 7 finding diam-diam
   kehilangan prioritas.
2. **qwen3:4b**: response kosong 3/3 lewat endpoint `/v1/chat/completions`
   (model thinking hybrid; content kosong saat budget reasoning habis).
3. Trailing/pemotongan max_tokens 2048 (jarang; 4096 tidak mengubah pola
   utama).

## Vonis

- **Ranking deterministik tetap satu-satunya yang dipercaya**; LLM lokal
  menambahkan narasi (attack path) — di 7B, stabilitasnya tidak menjamin.
  Kerangka plugin sudah benar: parse ketat + fallback otomatis.
- Jangan naikkan `llm_max_tokens` mengharapkan perbaikan — kegagalan utama
  adalah perilaku pemangkasan list, bukan panjang output.
- Sebagai acuan config: `qwen2.5-coder:7b` memimpin (ρ 0,78), tetapi 1 dari 3
  run masih ditolak. Anggap parse_ok ≈ ⅔ sebagai *expected* — bukan bug.

Artikel evaluator ini: `evals/triage_eval.py`; laporan JSON: `evals/laporan/`
(gitignore — regenerable). Riwayat pengukuran lengkap + diagnosa:
`INDEKS-PELAJARAN` entri "evaluator-triage".
