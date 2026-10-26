# Cara Pakai Saber — Versi Singkat

Panduan cepat. Untuk referensi lengkap: `docs/reference.md`.

## Persiapan (sekali saja)

Buka terminal (PowerShell/CMD/Git Bash), lalu:

```powershell
cd C:\Users\cayos\Documents\project\saber
.venv\Scripts\python.exe --version
```

Harus keluar `Python 3.14.3`. Kalau error, folder salah.

**Data engagement terpisah dari kode.** Scope, config, database, dan laporan ada di `C:\Users\cayos\Documents\project\saber-engagements\<nama-engagement>\` (bukan di folder `saber` lagi). Semua command jalan dari folder repo `saber`, dengan path ke folder engagement disebut eksplisit. Engagement sekarang: `default`, `jobjepang`, `tukang`, `bali`. Engagement baru = bikin folder baru di `saber-engagements\`, lalu arahkan `--scope-file` / `--db` / `--outdir` ke sana.

Semua command di bawah ditulis lengkap dengan `.venv\Scripts\python.exe -m saber`.

## 5 Command

| Command | Ngapain | Kirim traffic?
|---|---|---|
| `init` | Bikin `scope.yaml` (daftar target sah) | Tidak
| `check <target>` | Cek apakah target boleh diserang | Tidak
| `guardrail-report` | Lihat pengaturan pengaman | Tidak
| `scan <target>` | Jalankan modul (recon, vulnscan, triage, exploit + 21 modul tool, lihat bawah) | **Ya** |
| `report` | Bikin laporan Markdown + JSON | Tidak |
| `report --style flowaudit` | Laporan klien format audit (verdict, backlog P0/P1/P2, rerun diff, health score) | Tidak |
| `notify` (config) | Ping Telegram untuk finding critical (opt-in, token dari env) | Ya (env) |

## Urutan pakai

```powershell
# 1. Bikin scope (sekali per engagement)
.venv\Scripts\python.exe -m saber init --scope-file ..\saber-engagements\<nama-baru>\scope.yaml

# 2. Edit scope.yaml di folder engagement — isi allow dengan target milik sendiri

# 3. Verifikasi target (TANPA traffic)
.venv\Scripts\python.exe -m saber check 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml

# 4. Lihat apa yang akan dilakukan (TANPA traffic)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --db ..\saber-engagements\default\saber.db --modules recon --dry-run

# 5. Recon — paling aman (passive)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --db ..\saber-engagements\default\saber.db --modules recon --no-dry-run

# 6. Vulnscan — cari celah (active, butuh nuclei)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --db ..\saber-engagements\default\saber.db --modules vulnscan --no-dry-run

# 7. Ranking findings (passive, pakai LLM kalau ada)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --db ..\saber-engagements\default\saber.db --modules vulnscan,triage

# 8. Laporan
.venv\Scripts\python.exe -m saber report --scope-file ..\saber-engagements\default\scope.yaml --db ..\saber-engagements\default\saber.db --outdir ..\saber-engagements\default\reports

# 8b. Laporan klien format FlowAudit (verdict, backlog P0/P1/P2, rerun diff):
.venv\Scripts\python.exe -m saber report --db ..\saber-engagements\default\saber.db --outdir ..\saber-engagements\default\reports --style flowaudit
# Bukti penutupan setelah klien fix — bandingkan dengan run sebelumnya:
.venv\Scripts\python.exe -m saber report --db ..\saber-engagements\default\saber.db --outdir ..\saber-engagements\default\reports_v2 --style flowaudit --prev ..\saber-engagements\default\reports\report.json
```

Ganti `192.168.100.1` dengan target Tuan.

## 25 Modul

| Modul | Risk | Kegunaan | Butuh
|---|---|---|---|
| `recon` | passive | Port + service + subdomain | -
| `vulnscan` | active | Scan celah via nuclei (11rb+ template) | `tools/nuclei.exe` (sudah ada)
| `triage` | passive | Ranking findings (LLM opsional, fallback severity) | LLM endpoint (opsional)
| `exploit` | exploit | Metasploit via msfrpcd | msfrpcd di WSL2
| `nmap` | active | Port scan + service detection + OS guess | `tools/nmap` (`fetch_tools`)
| `nikto` | active | Web server scanner: header hilang, software outdated, misconfig | `perl` + `tools/nikto` + `tools/perl-lib` (auto)
| `gobuster` | active | Brute-force direktori/subdomain/vhost | wordlist wajib (lihat bawah)
| `webexplore` | active | Crawl: endpoint, form, parameter, komentar HTML, fingerprint tech | -
| `xray` | active | Webscan chaitin/xray: 819 PoC (XSS, SQLi, SSRF, XXE, path traversal) | `tools/xray`
| `ghrecon` | passive | OSINT repo GitHub org: repo publik, org metadata, code search secret | `SABER_GITHUB_TOKEN` (opsional, anon juga jalan)
| `sqlmap` | exploit | Deteksi + eksploitasi SQL injection | `tools/sqlmap` |
| `php2shell` | exploit | RCE chain CVE-2026-109619, proof-of-access (`id`/`whoami` saja) | `tools/php2shell` |
| `php2shell-defend` | passive | Audit versi PHP + SAPI vs advisory 21 Okt 2026 (8.5.12/8.4.27/8.3.36/8.2.35); EOL → high | - (pure Python) |
| `wpauth` | active | Audit permukaan otentikasi WordPress: REST user enum, XML-RPC multicall, Basic Auth, proteksi wp-login (1 request per surface) | - |
| `wpa` | active | Crack offline handshake WPA/WPA2-PSK dari file capture (.cap/.pcap/.hccapx) + export hc22000 | wordlist |
| `hashcrack` | active | Identifikasi + crack hash offline (md5/sha1/sha2/ntlm), password ZIP, bridge hashcat GPU (opsional) | wordlist |
| `webverify` | active | Verifikasi PoC non-destruktif: SQLi (error/boolean/time), XSS refleksi, CMDi, LFI, open redirect | URL dengan placeholder `PAYLOAD` |
| `wireless` | passive | Survei WiFi read-only (netsh): interface, jaringan sekitar (OPEN/WEP ditandai), profil tersimpan | Windows |
| `accesscontrol` | active | Audit broken access control & IDOR: akses resource tanpa session, tamper referensi objek (id±1/uuid), probe admin path (filter soft-404) | URL penuh dgn referensi objek + `SABER_SESSION_COOKIE` (env) |
| `hydra` | exploit | Brute-force kredensial online (SSH, FTP, HTTP, dst.) | WSL2: `sudo apt install -y hydra` + jembatan `tools/hydra/hydra_wsl.py` |
| `capture` | active | Rekam pcap (tshark) | Npcap + admin |
| `mimikatz` | exploit | Ekstrak kredensial LSASS | `mimikatz.exe` (manual) + msfrpcd
| `burp` | active | Burp Pro REST API scan | Burp Pro + `SABER_BURP_API_KEY`
| `routeros` | active | Audit read-only konfigurasi MikroTik: login + `/print` saja via RouterOS API (TCP 8728 / TLS 8729), port dari tool Sara; password tidak pernah ditulis ke evidence | creds di `saber.yaml` (`routeros_username`/`routeros_password`)
| `rdns` | passive | Enrichment rDNS: hostname per IP/CIDR via ip.thc.org (throttled) | -

Gabungkan dengan koma: `--modules recon,vulnscan,triage`.

**Catatan:** contoh `scan` di bawah menyingkat `--db` — tanpa opsi itu, `scan` menulis `saber.db` di folder tempat kamu menjalankannya. Tambah `--db ..\saber-engagements\<nama-engagement>\saber.db` supaya data tersimpan di folder engagement (lihat Urutan pakai untuk bentuk lengkap).

Unduh binary semua tool sekaligus (sekali saja):

```powershell
.venv\Scripts\python.exe tools\fetch_tools.py
```

Hasil: nmap, nikto, gobuster, xray, sqlmap, tshark (wireshark) siap pakai.
`fetch_tools` juga vendoring `tools/perl-lib/XML/Writer.pm` untuk nikto
(perl bawaan Git for Windows tidak punya modul itu).

**Peringatan Defender (Windows):** `nikto.pl` dan archive mimikatz
**langsung dikarantina** Windows Defender. Sebelum fetch, tambah exclusion:

```powershell
Add-MpPreference -ExclusionPath C:\Users\cayos\Documents\project\saber\tools
```

`mimikatz` **tidak bisa di-download otomatis** — kalau butuh, undah sendiri
lalu set `mimikatz_binary` di `saber.yaml`. `burp` butuh Burp Pro yang sudah
running dengan REST API.

### Wordlist gobuster

`gobuster` butuh wordlist (daftar kata untuk di-brute-force). Set lewat
`saber.yaml`:

```yaml
modules:
  gobuster:
    wordlist: "wordlists/raft-small-words.txt"
    modes: ["dir"]           # dir | dns | vhost (bisa banyak)
    threads: 10
```

Buat wordlist kecil sendiri (satu kata per baris) atau pakai SecLists.
`dir` mode akan keluarkan semua path yang ada (200/301/403), path sensitif
(`admin`, `backup`, `config`, `.git`, `.env`, dll) yang return 200
digolongkan `low` severity.

## Contoh per modul

### recon — discovery

```powershell
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --db ..\saber-engagements\default\saber.db --modules recon --no-dry-run
```
Hasil: port terbuka + service banner + subdomain (kalau domain).
Contoh: `ports=[22, 445] services={22: 'ssh (OpenSSH)', 445: 'smb'}`.

### nmap — port scan presisi

```powershell
.venv\Scripts\python.exe -m saber scan http://192.168.100.1:8080 --scope-file ..\saber-engagements\default\scope.yaml --modules nmap --no-dry-run
```
Target boleh URL atau `host:port`; port diambil dari URL kalau ada.
Contoh: `1 open port(s) on 192.168.100.1`.

### vulnscan — cari celah

```powershell
.venv\Scripts\python.exe -m saber scan http://192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --modules vulnscan --no-dry-run
```
Hasil: missing security headers, tech detection, CVE (kalau ada).
Scan penuh 10-20 menit (11rb+ template).

### nikto — web server audit

```powershell
.venv\Scripts\python.exe -m saber scan http://192.168.100.1:8080 --scope-file ..\saber-engagements\default\scope.yaml --modules nikto --no-dry-run
```
Hasil: missing security headers, software outdated (Server banner), misconfig.
Jalan dari `tools/nikto/program` (butuh `nikto.conf` — auto-dibuat dari default).

### gobuster — brute-force direktori

```powershell
.venv\Scripts\python.exe -m saber scan http://192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --config-file ..\saber-engagements\default\saber.yaml --modules gobuster --no-dry-run
```
Hasil: path yang ada beserta status code. Path sensitif yang 200 = `low`.

### webexplore — crawl aplikasi

```powershell
.venv\Scripts\python.exe -m saber scan http://192.168.100.1:8080 --scope-file ..\saber-engagements\default\scope.yaml --modules webexplore --no-dry-run
```
Hasil: endpoint inventory, form + parameter (nama field), komentar HTML
(bocor `api_key=...`), fingerprint teknologi (`Server:` header).

### xray — webscan PoC

```powershell
.venv\Scripts\python.exe -m saber scan http://192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --modules xray --no-dry-run
```
819 PoC: XSS, SQLi, SSRF, XXE, path traversal, CRLF, upload, cmd injection.
Config auto-di-generate di `tools/xray/` pada run pertama.

### sqlmap — SQL injection

```powershell
.venv\Scripts\python.exe -m saber scan "http://192.168.100.1/page?id=1" --scope-file ..\saber-engagements\default\scope.yaml --modules sqlmap --no-dry-run
```
Hasil: `injectable: true/false` + DBMS + dump kalau injektable.
Berikan URL + parameter (`?id=1`) biar sqlmap tahu apa yang di-test.

Form POST (mis. login): isi `modules.sqlmap.data` di `saber.yaml` dengan body
form (`log=user&pwd=pass`), lalu jalan terhadap URL halaman form — sqlmap
beralih ke POST dan menguji parameter body.

### wpauth — audit permukaan otentikasi WordPress

```powershell
.venv\Scripts\python.exe -m saber scan "http://target.test" --scope-file ..\saber-engagements\default\scope.yaml --modules wpauth --no-dry-run
```

Port modul `wpauth` dari tooltest ke kontrak saber. Empat permukaan diperiksa,
**masing-masing tepat satu request**: enumerasi user via `/wp-json/wp/v2/users/`
(satu finding `low` per user), XML-RPC `system.multicall` (`medium` — amplifier
brute-force ratusan tebakan per request), Basic Auth di REST API (`medium` kalau
diterima), dan proteksi brute-force `wp-login.php` (`medium` kalau absen).

Check login mengirim **satu** kredensial dummy yang pasti salah, lalu hanya
mencari penanda penolakan (limit-login, captcha, rate-limit) — ini bukan
brute-force, dan password dummy tidak pernah ditulis ke evidence. Tetap
`active` karena ada POST ke target; set `wpauth_login_probe: false` untuk
mode read-only (GET `wp-login.php` saja). Setiap finding disertai rekomendasi
remediasi yang relevan di hasil modul.

### wpa — crack offline handshake WPA/WPA2

```powershell
.venv\Scripts\python.exe -m saber scan "C:\captures\handshake.cap" --scope-file ..\saber-engagements\default\scope.yaml --modules wpa --no-dry-run
```

Cracker offline murni Python (PBKDF2-HMAC-SHA1 → PRF-512 → MIC check,
kompatibel dengan konvensi aircrack-ng) untuk handshake WPA/WPA2-PSK dari
file capture `.cap`/`.pcap` (linktype 802.11/radiotap/prism, parser bawaan)
atau `.hccapx` v4. **Tidak** melakukan monitor mode, deauth, atau injeksi
frame — file capture disediakan operator. Target modul = path file capture,
bukan host: tidak ada aksi jaringan, jadi scope gate tidak berlaku (diaudit
sebagai `wpa.local_artifact`).

Hanya keyver 1 (WPA-HMAC-MD5) dan 2 (WPA2-HMAC-SHA1) yang bisa diverifikasi;
keyver lain (mis. WPA3) dilaporkan di hasil sebagai tidak didukung. Wordlist
wajib via `modules.wpa.wordlist` (cap `wpa_max_attempts`, threads
`wpa_threads`, anggaran waktu `wpa_timeout_sec`). PSK yang ditemukan hanya
disimpan sebagai sha256-16 (`psk_sha256_16`) — tidak pernah plaintext.
Handshake yang **tidak** pecah dengan wordlist tetap dilaporkan sebagai
finding `low` (residual risk untuk laporan). Hasil selalu menyertakan baris
`hc22000` per handshake untuk lanjutan GPU di hashcat.

### hashcrack — crack hash & password ZIP offline

```powershell
.venv\Scripts\python.exe -m saber scan "5f4dcc3b5aa765d61d8327deb882cf99" --scope-file ..\saber-engagements\default\scope.yaml --modules hashcrack --no-dry-run
.venv\Scripts\python.exe -m saber scan "C:\loot\hashes.txt" --modules hashcrack --no-dry-run
.venv\Scripts\python.exe -m saber scan "C:\loot\arsip.zip" --modules hashcrack --no-dry-run
```

Tiga mode per target: (1) **hash string** hex tunggal, (2) **file hash**
(satu hash per baris), (3) **file .zip** terenkripsi. Algoritma dikenali dari
panjang hex (md5/sha1/sha224/sha256/sha384/sha512; 32-hex berarti md5 **dan**
ntlm — keduanya diuji, NTLM via implementasi MD4 murni karena OpenSSL 3
mencabut MD4). ZIP via stdlib `zipfile`; zip AES (WinZip modern)
jujur dilaporkan tidak didukung. Brute-force **online** sengaja tidak
di-port — itu ranah hydra di saber.

Wordlist wajib via `modules.hashcrack.wordlist`. Bridge GPU opsional:
`hashcrack_binary` terresolve via `find_binary` (config → env `HASHCAT_BINARY`
→ PATH); jika ada, hash jalan di hashcat (mode sesuai algoritma) dan
hasilnya dipetakan balik. Tanpa hashcat, tetap jalan di CPU. Plaintext yang
ditemukan hanya disimpan sebagai sha256-16.

### webverify — PoC non-destruktif (SQLi/XSS/CMDi/LFI/redirect)

```powershell
.venv\Scripts\python.exe -m saber scan "http://target.test/search?q=PAYLOAD" --scope-file ..\saber-engagements\default\scope.yaml --modules webverify --no-dry-run
```

Beda dengan vulnscan/xray yang menebalk ribuan signature: webverify
**memverifikasi** satu parameter dengan payload terbatas yang tidak merusak —
pencarian error SQL, refleksi teks, echo marker shell, delay waktu, dan
pembacaan file konfigurasi standar. Target HARUS memuat literal `PAYLOAD` di
nilai parameter; setiap permintaan menggantikan placeholder itu dengan satu
payload aktual.

 Lima keluarga diuji berurutan: SQLi (error-based, boolean via perubahan
ukuran respons vs baseline, time-based via `webverify_sleep_sec` +
`webverify_time_threshold`), XSS refleksi (baseline harus merefleksikan
marker; hanya payload dengan metakarakter HTML yang count), CMDi (marker
`ptk${IFS}probe` hanya dianggap eksekusi **setelah** ekspansi shell —
refleksi mentah eksplisit ditolak), LFI (marka `/etc/passwd`/`win.ini` +
jalur `php://filter` base64), dan open redirect (header Location dengan
`follow_redirects=False`). `webverify_max_requests` membatasi anggaran permintaan.

### accesscontrol — broken access control & IDOR

```powershell
$env:SABER_SESSION_COOKIE = "sess=abc123..."   # nilai hanya di shell, bukan di config
.venv\Scripts\python.exe -m saber scan "https://app.target.test/api/users/1234/profile" --scope-file ..\saber-engagements\default\scope.yaml --modules accesscontrol --no-dry-run
```

Tiga pemeriksaan berurutan per target:

1. **unauthenticated_access** — resource difetch TANPA cookie session. Bila
   data identik kembali (JSON/HTML node nyata) = **critical**: gerbang
   otentikasi hilang. 401/403/halaman login = `enforced` (baik).
2. **idor_tamper** — referensi objek di URL (path `/1234`, query `?doc_id=456`,
   UUID) ditukar dengan id±1..±N atau UUID acak, MEMBAWA cookie session.
   Respons 200 + key-set JSON identik + konten berbeda = eskalasi horizontal
   (**high**). 403/404/bentuk JSON berbeda = `no-idor`. Evidence hanya
   menyimpan key JSON terurut + sha256-16 konten — data pengguna lain tidak
   pernah disalin.
3. **vertical_probe** — `accesscontrol_admin_paths` diprobe dengan dan tanpa
   cookie; path acak difetch lebih dulu sebagai kontrol soft-404 (status sama
   + panjang within 40 byte = catch-all SPA, finding ditolak). Body bercirikan
   admin atau panjang signifikan di path terlindungi = **high**.

Cookie session hanya lewat env var (`SABER_SESSION_COOKIE`; nama variabelnya
bisa diganti di config). Anggaran permintaan diatur
`accesscontrol_max_requests`; saat habis semua probe berhenti dan dicatat
sebagai `budget`, bukan error. Target tanpa referensi objek melewatkan cek
IDOR (`no-references`); host tanpa path dilaporkan `needs a full URL with
object references` dan tidak disentuh.

### wireless — survei WiFi read-only (netsh)

```powershell
.venv\Scripts\python.exe -m saber scan local --scope-file ..\saber-engagements\default\scope.yaml --modules wireless --no-dry-run
```

Hanya Windows (netsh), dan hanya perintah read-only: interface aktif,
jaringan di sekitar (`netsh wlan show networks mode=bssid`), dan profil
tersimpan. Pembacaan kunci tersimpan (`key=clear`) sengaja **tidak**
diikutsertakan — itu ekstraksi rahasia lokal, dilakukan operator secara
manual bila diperlukan. Target tidak digunakan sebagai tujuan jaringan:
modul ini mengaudit adapter operator sendiri (diaudit sebagai
`wireless.start`).

Jaringan terbuka (OPEN) jadi finding `medium`, WEP jadi `high` (enkripsi
usang), WPA2/3-Personal muncul di hasil tanpa finding. Bila adapter WiFi
mati/tidak ada, hasil kosong dengan audit — bukan error.

### php2shell — RCE PHP (CVE-2026-109619)

```powershell
.venv\Scripts\python.exe -m saber scan "http://192.168.100.1/index.php" --scope-file ..\saber-engagements\default\scope.yaml --modules php2shell --no-dry-run
```

Rantai RCE tanpa otentikasi untuk PHP `session.upload_progress`
(stale-global-state UAF) di mod_php + Apache prefork — target cukup halaman
PHP biasa, tidak butuh fitur upload atau sesi. Tool-nya **proof-of-access**:
perintah bukti dibatasi 14 byte dan hanya perintah identitas (`id`/`whoami`,
bisa ditambah via `php2shell_allow_cmd`), `sh`/`bash`/`nc`/`curl` diblokir
permanen. Hasil sukses → finding `critical` berisi output `uid=...`; versi PHP +
verdict → finding `info`.

Host biasa (tanpa skema) otomatis diprobe http/https; berikan URL + path untuk
halaman spesifik. `force: false` default: target yang gagal preflight ditolak
dan errornya menyebut pra-syarat yang kurang — gol terakhir adalah bukti bahwa
rantai tidak meledak, bukan klaim target aman. Set `php2shell_force: true`
kalau kamu menerima risikonya.

Offset biner PHP berubah setiap ganti image: buat ulang dengan
`python docker/offsets.py` di repo php2shell, lalu arahkan
`modules.php2shell.offsets_file` ke `out/offsets.env`. Tanpa `curl_cffi`
tool tetap jalan (turun ke urllib) tapi kehilangan sidik jari TLS JA3.

### hydra — brute-force kredensial

```powershell
.venv\Scripts\python.exe -m saber scan "hydra://ssh:22@192.168.100.1" --scope-file ..\saber-engagements\default\scope.yaml --modules hydra --no-dry-run
```

Dua tahap: `-e nsr` (password kosong/sama-login/login-terbalik), baru wordlist
dari config kalau itu gagal. Port lockout-prone (445/3389/389) melewatkan tahap
wordlist. Password yang ditemukan **tidak pernah dicetak** — evidence hanya
menyimpan hash sha256-16.

Di Windows, hydra berjalan di WSL2 lewat jembatan `tools/hydra/hydra_wsl.py`;
pasang sekali di WSL: `sudo apt install -y hydra`. Wordlist path Windows di
config diterjemahkan otomatis ke `/mnt/c/...`.

### ghrecon — OSINT GitHub

```powershell
.venv\Scripts\python.exe -m saber scan github.com/octocat --scope-file ..\saber-engagements\default\scope.yaml --modules ghrecon --no-dry-run
```
**Targetnya `github.com/<owner>`, bukan hostname biasa.** Scope gate tetap
cek `github.com` resolve ke IP GitHub — masukkan `github.com` ke `allow`.
Hasil: daftar repo publik + metadata org. Code search cari secret
(`password`, `api_key`) butuh `SABER_GITHUB_TOKEN`; tanpa token jalan anon
(rate-limited, code search di-skip dengan audit entry).

### capture — rekam traffic

```powershell
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --modules capture --no-dry-run
```
Hasil: file `.pcap` di `captures/`. Butuh Npcap + terminal admin.
Kalau Npcap belum ada: `no packets captured` (audit entry, bukan crash).

### exploit + mimikatz — butuh msfrpcd

```powershell
# Di WSL2 (sekali saja):
msfrpcd -P msf -a 0.0.0.0 -p 55552

# Di saber:
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --modules exploit --no-dry-run
```
`mimikatz` juga lewat msfrpcd (mode `msf` default). Tanpa daemon:
`cannot reach msfrpcd` — audit entry, bukan crash.

### burp — Burp Pro

```powershell
$env:SABER_BURP_API_KEY = "key-dari-burp"
.venv\Scripts\python.exe -m saber scan http://192.168.100.1 --scope-file ..\saber-engagements\default\scope.yaml --modules burp --no-dry-run
```
Burp Pro harus running dengan REST API (`http://127.0.0.1:1337`).
Tanpa Burp: `burp REST API unreachable` — audit entry, bukan crash.

## Target yang diterima

Saber dan nuclei menerima beberapa bentuk target:

| Bentuk | Contoh | Keterangan
|---|---|---|
| **IP** | `192.168.100.1` | Mesin tunggal
| **IP + port** | `192.168.100.1:8080` | Hanya port tertentu
| **URL** | `http://192.168.100.1` | Pakai scheme (`http`/`https`) eksplisit
| **Domain** | `example.com` | Nama domain, resolve ke IP
| **Subdomain** | `mail.example.com` | Domain turunan
| **URL + path** | `https://example.com/admin` | Halaman spesifik
| **IPv6** | `[2001:db8::1]` | Wajib di kurung siku
| **CIDR** | `192.168.100.0/24` | Rentang IP — di-expand otomatis jadi semua host (lihat catatan di bawah)

```powershell
192.168.100.1          # IP
http://192.168.100.1   # URL
example.com            # domain
mail.example.com       # subdomain
192.168.100.1:8080     # IP + port
[2001:db8::1]          # IPv6
192.168.100.0/24       # CIDR
```

**Catatan CIDR:** `saber scan 192.168.100.0/24` otomatis di-expand jadi **254 host individual** (network address `.0` dan broadcast `.255` di-skip). Setiap host tetap melalui scope gate, jadi host yang ada di `deny` list tetap ditolak. **Berhati-hati:** scan /24 ke jaringan asli = banyak traffic. Selalu pakai `--dry-run` dulu.

**Yang TIDAK bisa jadi target:** email (`nama@email.com`), nomor telepon, nama komputer tanpa domain (`DESKTOP-ABC` pakai `.local` baru bisa), atau alamat fisik. Target harus berupa alamat jaringan.

## Aturan hukum — WAJIB dibaca

Saber adalah **alat ofensif**. Hanya boleh dipakai untuk:

- Mesin milik sendiri
- Mesin dengan **izin tertulis** dari pemilik
- Program bug bounty yang resmi

Scan server orang lain tanpa izin = **pidana** (UU ITE Pasal 30/33). Scope gate (hard, tidak bisa dimatikan) adalah satu-satunya pengaman — isi `scope.yaml` dengan benar.


## Pakai nuclei.exe langsung (tanpa Saber)

nuclei ada di `tools\nuclei.exe`. **Paling disarankan lewat Saber** (ada scope gate + hasil tersimpan), tapi bisa juga dipakai langsung.

### Hal pertama yang harus tahu

nuclei.exe adalah **program console**. Diklik dua kali dari Explorer = jendela terbuka, nuclei jalan ~4 detik tanpa target, selesai, **jendela tutup otomatis**. Kelihatannya seperti "ditolak", padahal normal. **Selalu jalankan dari terminal yang sudah terbuka**, dan selalu beri target (`-u`).

### Contoh pemakaian

```powershell
cd C:\Users\cayos\Documents\project\saber\tools

# Satu target
.\nuclei.exe -u http://192.168.100.1

# Banyak target sekaligus
.\nuclei.exe -u http://192.168.100.1 -u http://192.168.100.2 -u https://domain-saya.com

# Domain langsung (nuclei pilih scheme sendiri)
.\nuclei.exe -u domain-saya.com

# Baca daftar dari file (satu target per baris)
.\nuclei.exe -l targets.txt

# Simpan hasil ke file
.\nuclei.exe -u http://192.168.100.1 -o hasil.txt

# Format JSONL (untuk diproses program lain)
.\nuclei.exe -u http://192.168.100.1 -jle hasil.jsonl

# Hanya template tertentu (lebih cepat)
.\nuclei.exe -u http://192.168.100.1 -t http/cves/
```

### Flag penting

| Flag | Kegunaan
|---|---|
| `-u <target>` | Target (boleh diulang untuk banyak target)
| `-l <file>` | Daftar target dari file
| `-o <file>` | Simpan hasil ke file
| `-jle <file>` | Simpan ke JSONL
| `-t <template>` | Batasi template (`-t http/cves/`), lebih cepat
| `-silent` | Hanya tampilkan findings, sembunyikan banner
| `-nc` | Matikan warna (berguna kalau output ke file)
| `-rl <n>` | Batasi request per detik (default 150)
| `-timeout <n>` | Timeout per request dalam detik
| `-stats` | Tampilkan statistik scan
| `-v` | Verbose — lihat apa yang sedang dikerjakan

### Kenapa terkadang terlihat "stuck"

nuclei memuat **11.000+ template** dan menjalankannya satu per satu. Default-nya **diam total** sampai ketemu hasil. Scan penuh bisa **10-20 menit**. Ini normal, bukan macet. Untuk melihat progres:

```powershell
.\nuclei.exe -u http://192.168.100.1 -stats
.\nuclei.exe -u http://192.168.100.1 -v
```

### nuclei vs Saber — kapan pakai yang mana?

| | nuclei langsung | Lewat Saber
|---|---|---|
| Scope gate (pengaman hukum) | **Tidak ada** — scan apapun | **Ada** — tolak target di luar scope
| Simpan hasil | Manual (`-o`) | Otomatis ke `saber.db`
| Audit log | Tidak ada | Ada (sha256 evidence hash)
| Ranking + laporan | Tidak ada | Modul `triage` + `report`
| Kecepatan | Lebih cepat untuk cek cepat | Lebih lambat (overhead)

**Pakai nuclei langsung** kalau sudah sangat paham risikonya dan cuma butuh cek cepat ke satu target yang sudah pasti sah. **Pakai Saber** untuk engagement serius — apapun yang Tuan ingin pertanggungjawabkan nanti.

## Pemecahan masalah

| Gejala | Penyebab | Solusi
|---|---|---|
| `[REFUSED]` | Target di luar scope | Tambah ke `allow` di `scope.yaml`
| `no targets in scope` | Semua target ditolak | Cek `check` dulu
| vulnscan `0 finding(s)` | Target tidak bisa dijangkau / scheme salah | Sejak perbaikan 2026-10-11, scheme dideteksi otomatis (lihat audit log `scheme.probe`)
| `exit code 2` di `report` | `saber.db` belum ada | Jalankan `scan --db ..\saber-engagements\<nama>\saber.db` dulu
| Test gagal `PermissionError` | tmpdir Windows diproteksi | `--basetemp=.pytest_tmp`

## Cek kesehatan tool

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q --basetemp=.pytest_tmp
```

Harus 760 passed. Kalau ada yang gagal, **jangan pakai Saber** — baca `tests/` dulu.
