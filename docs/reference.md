# Saber — Command & module reference

Quickstart ada di README. Halaman ini adalah referensi lengkap: setiap command
CLI, setiap opsi, dan setiap modul — kegunaannya, level risikonya, dan
dependency-nya.

Semua command adalah `python -m saber <command>`. Setiap command menerima
`--help` untuk opsi terbaru (dokumen ini mungkin tertinggal).

## Command

### `init` — tulis template scope

```bash
python -m saber init --scope-file scope.yaml
```

Menulis template scope dengan contoh komentar. Tidak mengirim apa pun. Aman
dijalankan ulang — menolak overwrite file yang sudah ada (harus hapus manual).

Scope gate adalah **hard guardrail**: target di luar `allow` atau di dalam
`deny` ditolak sebelum traffic apa pun dikirim. Tidak bisa dimatikan dari
config. `allow` menerima hostname, IP tunggal, atau CIDR; `deny` menang.

### `check` — evaluasi scope tanpa traffic

```bash
python -m saber check 10.10.14.1 --scope-file scope.yaml
```

Resolve target, bandingkan dengan scope, cetak `[ALLOWED]`/`[REFUSED]` plus
alasannya. **Tidak mengirim paket** — ini cara aman memverifikasi scope sebelum
scan.

### `guardrail-report` — lihat state guardrail

```bash
python -m saber guardrail-report
```

Cetak guardrail aktif + warning. Jalan saat startup, tapi command ini berguna
untuk audit cepat tanpa menjalankan scan.

### `scan` — jalankan modul (scope-gated)

```bash
python -m saber scan 10.10.14.1 --scope-file scope.yaml [opsi]
```

| Opsi | Default | Kegunaan |
|---|---|---|
| `--scope-file` | `scope.yaml` | File scope |
| `--config-file` | `saber.yaml` | Config (lihat `config/saber.yaml.example`); tidak ada file = pakai default |
| `--modules` | `recon` | Daftar modul dipisah koma |
| `--dry-run` / `--no-dry-run` | `no-dry-run` | Catat intent tanpa kirim traffic |
| `--yes` / `--no-yes` | `no-yes` | Auto-confirm setiap exploit (guardrail SOFT) |

Setiap modul punya `risk_level`: `passive` (recon, triage), `active` (vulnscan),
`exploit`. Hasil direkam ke `saber.db` (audit log append-only + sha256 hash).

### `report` — hasilkan laporan engagement

```bash
python -m saber report --scope-file scope.yaml --outdir reports
```

Tulis `reports/report.md` (summary → triage ranking → raw findings) dan
`reports/report.json` (struktur sama, machine-readable). Setiap finding membawa
sha256 evidence hash untuk chain of custody. **Exit 2** kalau `saber.db` tidak
ada — jalankan `scan` dulu.

## Modul

| Modul | Risk | Kegunaan | Dependency |
|---|---|---|---|
| `recon` | passive | DNS resolve, port scan, service detect, subdomain enum | tidak ada |
| `vulnscan` | active | Scan vulnerability lewat template nuclei | binary `nuclei` (lihat README) |
| `triage` | passive | Ranking findings via LLM berdasar exploitability nyata | optional: LLM endpoint |
| `exploit` | exploit | Orkestrasi Metasploit: launch module, collect session, post-ex | `msfrpcd` di WSL2 |

### `recon`

Paling aman untuk mulai. Baca `open_ports`, `services`, `subdomains`.

```bash
python -m saber scan 10.10.14.0/24 --modules recon
```

### `vulnscan`

Butuh binary `nuclei` (download lihat README "Nuclei binary"). Tanpa binary,
modul jalan tapi return kosong. Hasil jadi finding di evidence store.

```bash
python -m saber scan 10.10.14.1 --modules vulnscan
```

### `triage`

Passive — tidak ada traffic ke target. Baca findings yang **sudah ada** di
`saber.db`, minta model ranking, tulis rank + rationale. Fallback deterministik
kalau model unreachable atau outputnya tidak valid.

```bash
python -m saber scan 10.10.14.1 --modules vulnscan,triage
```

Tanpa LLM endpoint, ranking jatuh ke urutan severity (info pengguna:
`severity-based ranking (model unavailable)`).

### `exploit`

Level risiko tertinggi. Butuh daemon msfrpcd di WSL2 (install lihat README
"Metasploit / msfrpcd"). Spec modul dikonfigurasi di `saber.yaml` (
`modules.exploit.exploit_specs`) — bukan di command line.

```bash
# selalu cek dulu tanpa traffic
python -m saber scan 10.10.14.1 --modules exploit --dry-run
# baru yang nyata
python -m saber scan 10.10.14.1 --modules exploit
```

Plugin fail-fast: kalau daemon mati, return `{"error": "..."}` — bukan hang.
`RHOSTS` diisi per-target dari scope gate; jangan hardcode di spec.

## Urutan pemakaian yang disarankan

```bash
python -m saber init --scope-file scope.yaml     # 1. tulis scope
python -m saber check 10.10.14.1                 # 2. verifikasi scope (no traffic)
python -m saber scan 10.10.14.1 --dry-run        # 3. lihat apa yang akan dilakukan
python -m saber scan 10.10.14.1 --modules recon  # 4. passive dulu
python -m saber scan 10.10.14.1 --modules vulnscan  # 5. cari vulnerability
python -m saber scan 10.10.14.1 --modules vulnscan,triage  # 6. ranking
python -m saber report --outdir reports          # 7. laporan
```
