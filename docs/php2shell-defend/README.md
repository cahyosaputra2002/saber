# php2shell-defend — paket defensif CVE-2026-109618 / CVE-2026-109619

Disusun 24 Okt 2026 — pendamping modul `php2shell` (exploit, proof-of-access)
dengan modul `php2shell-defend` (passive audit, murni Python). Versi exploit
`tools/php2shell` = salinan php2shell 1.3.0; **repo asli aarsaputra/php2shell
kini 404** — salinan lokal ini satu-satunya sisa, jangan dihapus tanpa backup.

## Dua celah (advisory 21 Okt 2026)

- **CVE-2026-109618** — memory corruption saat out-of-memory handling; request
  dinilai valid padahal baru sebagian terinisialisasi.
- **CVE-2026-109619** — use-after-free state session.upload_progress; state
  request bekas dipakai request berikutnya di worker yang sama.
- Rantai tanpa otentikasi → RCE. Semua SAPI berisiko (php-fpm, mod_php,
  php-cgi, FrankenPHP, LiteSpeed).
- **Versi tertambal**: 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35. Cabang 8.1 ke bawah
  EOL — tidak akan pernah ada patch.
- Cabang 109619 (UAF) dieksploitasi paling siap pada mod_php + Apache prefork;
  109618 menyerang jalur FPM/OOM.

## Modul `php2shell-defend` (passive)

GET biasa (1 request, per scheme) → baca `X-Powered-By`/`Server` → versi PHP
+SAPI → verdict vs tabel di atas. Tidak ada payload, tidak ada POST; `dry_run`
 honored (catat intent tanpa request). Versi yang tersembunyi TIDAK dinyatakan
aman: menjadi finding `info` + checklist verifikasi internal.

```bash
python -m saber scan http://target.test --modules php2shell-defend
python -m saber scan 10.10.14.1 --modules php2shell-defend --dry-run
```

```yaml
modules:
  php2shell-defend:
    timeout_sec: 15
```

## Deteksi & mitigasi yang terstaging (`tools/php2shell-detect`)

Dari ikow/php2shell-poc (17rb★, MIT) — 16 file:

- `php2shell.rules` — Suricata IDS; `php2shell.lua` — detector Lua
- `modsecurity.conf` — ModSecurity / WAF
- `php2shell.sigma.yaml` — Sigma / SIEM
- `scanner-check.py` — scanner upstream (self-host)
- `ANALYSIS.md` / `PATCH_ANALYSIS.md` — analisis rantai + tambalan
- `lab-docker-compose.yml` + `lab-php-apache.ini` + `lab-setup.sh` — lab
  repro (Docker)
- `poc-verify_*.py` — verifier per komponen (fpm stale state, session
  injection, OOM trigger) — jalankan HANYA di lab sendiri

Dari NCSC-NL/php2shell (CSIRT Belanda) — `docs/php2shell-defend/`:

- `ncsc-README.md` + `ncsc-mitigation-README.md` — panduan operasional
- `ncsc-cpanel-mitigate.sh` — script mitigasi untuk hosting cPanel
- `ncsc-software_list.md` — **inventaris software downstream yang membawa
  PHP** (a-z) — bahan utama audit vendor disclosure klien: klien tidak tahu
  mereka menjalankan PHP di dalam produk lain.

## Etika & scope

Modul defend = read-only terhadap target milik klien terdaftar di scope.yaml;
bertujuan memberi klien jawaban "apakah saya terpajan", bukan menyerang.
Untuk PoC/exploit: preseden dsh-purge berlaku — lab sendiri + scope tertulis,
tidak untuk pihak ketiga tanpa izin, tidak didistribusikan.
