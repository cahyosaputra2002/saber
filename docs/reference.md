# Saber — Command & module reference

Quickstart ada di README. Halaman ini adalah referensi lengkap: setiap command
CLI, setiap opsi, dan setiap modul — kegunaannya, level risikonya, dan
dependency-nya.

Semua command adalah `python -m saber <command>`. Setiap command menerima
`--help` untuk opsi terbaru (dokumen ini mungkin tertinggal).

## Command

### `init` — tulis template scope

```bash
python -m saber init --scope-file ../saber-engagements/myclient/scope.yaml
```

Menulis template scope dengan contoh komentar. Tidak mengirim apa pun. Aman
dijalankan ulang — menolak overwrite file yang sudah ada (harus hapus manual).

Scope gate adalah **hard guardrail**: target di luar `allow` atau di dalam
`deny` ditolak sebelum traffic apa pun dikirim. Tidak bisa dimatikan dari
config. `allow` menerima hostname, IP tunggal, atau CIDR; `deny` menang.

### `check` — evaluasi scope tanpa traffic

```bash
python -m saber check 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml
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
python -m saber scan 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml [opsi]
```

| Opsi | Default | Kegunaan |
|---|---|---|
| `--scope-file` | `scope.yaml` | File scope |
| `--config-file` | `saber.yaml` | Config (lihat `config/saber.yaml.example`); tidak ada file = pakai default |
| `--db` | `saber.db` | Lokasi evidence database (findings + audit log) |
| `--modules` | `recon` | Daftar modul dipisah koma |
| `--dry-run` / `--no-dry-run` | config `dry_run_default` (bawaan: `dry-run`) | Catat intent tanpa kirim traffic; flag eksplisit menimpa config |
| `--yes` / `--no-yes` | `no-yes` | Auto-confirm setiap exploit (guardrail SOFT) |

Setiap modul punya `risk_level`: `passive` (recon, triage, ghrecon, rdns), `active`
(vulnscan, nmap, nikto, gobuster, webexplore, xray, capture, cdpcapture, burp, routeros), `exploit`
(exploit, sqlmap, hydra, mimikatz, sessionrpc). Hasil direkam ke evidence database (`--db`, default `saber.db` di CWD — audit log append-only
+ sha256 hash).

Modul `exploit` meminta konfirmasi interaktif sebelum jalan ("Run X against N
in-scope target(s)?"), kecuali kalau `--yes`, `--dry-run`, atau `yes_mode` di
config aktif. Jawab `n` untuk skip modul itu tanpa menghentikan scan.

### `report` — hasilkan laporan engagement

```bash
python -m saber report --scope-file ../saber-engagements/myclient/scope.yaml --db ../saber-engagements/myclient/saber.db --outdir ../saber-engagements/myclient/reports
```

Tulis `reports/report.md` (summary → triage ranking → raw findings) dan
`reports/report.json` (struktur sama, machine-readable). Setiap finding membawa
sha256 evidence hash untuk chain of custody. **Exit 2** kalau `saber.db` tidak
ada — jalankan `scan` (dengan `--db`) dulu.

### `report --style flowaudit` — laporan klien (format audit)

```bash
.venv\Scripts\python.exe -m saber report --outdir ../saber-engagements/myclient/reports --style flowaudit
# Bukti penutupan: bandingkan dengan run sebelumnya:
.venv\Scripts\python.exe -m saber report --outdir ../saber-engagements/myclient/reports_v2 --style flowaudit \
    --prev ../saber-engagements/myclient/reports/report.json
```

Tulis `reports/report_flowaudit.md` dengan format audit yang klien bayar:
verdict (layak rilis / belum / tertahan) → **satu** fix utama (temuan
tertinggi) → backlog tabel P0/P1/P2 (critical→P0, high→P1, medium/low/info→P2)
→ remediasi siap tempel per kelas temuan → "yang sudah benar" (modul yang
berjalan 0 finding) → **rerun diff** (closed/new/still-open, identifikasi via
module+target+title — DB id tidak stabil antar engagement) → health score
trend (100 − critical 25 / high 10 / medium 4 / low 1 / info 0).

Catatan jujur: bagian "Anchored outcome" sengaja dibiarkan isian manual —
saber tidak memodelkan alur bisnis, dan mengarang outcome di laporan berbayar
adalah pemalsuan. Remediasi snippet adalah panduan **generik** per kelas
temuan; edit sesuai konteks sebelum dikirim. `report.json` tetap ditulis
karena menjadi `--prev` untuk run berikutnya. **Exit 2** untuk style salah
atau file `--prev` tidak ada.

### Notifikasi Telegram (opt-in, di `modules.notify`)

```yaml
modules:
  notify:
    notify_telegram: true
    notify_min_severity: critical
    notify_bot_token_env: TELEGRAM_BOT_TOKEN
    notify_chat_id_env: TELEGRAM_CHAT_ID
```

Di akhir setiap `scan`, finding dengan severity >= `notify_min_severity`
diping ke chat. Token + chat id dibaca dari env var saat mengirim — config
hanya menampung NAMA env var, nilai tidak pernah masuk config/kode/git.
Dedupe per engagement DB (`tabel notified` di `saber.db`): re-run
engagement yang sama diam, engagement baru (DB baru) mulai bersih. Kirim
gagal tidak ditandai sudah-dikirim → run berikutnya mencoba lagi; error
notifikasi tidak pernah mematikan scan. Pesan hanya berisi module, title,
target, dan perintah laporan — evidence/secret tidak pernah masuk chat.

## Modul

| Modul | Risk | Kegunaan | Dependency |
|---|---|---|---|
| `recon` | passive | DNS resolve, port scan, service detect, subdomain enum | tidak ada |
| `vulnscan` | active | Scan vulnerability lewat template nuclei | binary `nuclei` (lihat README) |
| `triage` | passive | Ranking findings via LLM berdasar exploitability nyata | optional: LLM endpoint |
| `exploit` | exploit | Orkestrasi Metasploit: launch module, collect session, post-ex | `msfrpcd` di WSL2 |
| `nmap` | active | Port scan TCP + service detection, parse XML output | `nmap` (`tools/fetch_tools.py`) |
| `nikto` | active | Web server vulnerability scanner (Perl) | `perl` + `tools/nikto` |
| `gobuster` | active | Brute-force direktori/file/dns/vhost | `gobuster` + wordlist |
| `webexplore` | active | Crawl site: endpoint, form, parameter sensitif, fingerprint | tidak ada |
| `xray` | active | Passive-active webscan chaitin/xray | `tools/xray/xray_windows_amd64.exe` |
| `ghrecon` | passive | OSINT repo GitHub org target (leak, repo sensitif) | optional: `SABER_GITHUB_TOKEN` |
| `sqlmap` | exploit | Deteksi + eksploitasi SQL injection | `tools/sqlmap/sqlmap.py` |
| `php2shell` | exploit | RCE chain CVE-2026-109619, proof-of-access (mod_php + prefork) | `tools/php2shell/php2shell.py` |
| `php2shell-defend` | passive | Audit pasif: versi PHP + SAPI vs advisory 21 Okt 2026 (8.5.12/8.4.27/8.3.36/8.2.35); EOL → high; menuju rules deteksi di `tools/php2shell-detect` | - (pure Python) |
| `wpauth` | active | Audit permukaan otentikasi WordPress: REST user enum, XML-RPC multicall, Basic Auth, proteksi wp-login — 1 request per surface | - (pure Python) |
| `wpa` | active | Crack offline handshake WPA/WPA2-PSK (PBKDF2/PRF/MIC, pcap 802.11 + hccapx) + export hc22000 | wordlist (config) |
| `hashcrack` | active | Identifikasi + crack hash offline (md5/sha1/sha2/ntlm), ZIP, bridge hashcat GPU opsional | wordlist (config) |
| `webverify` | active | PoC non-destruktif: SQLi (error/boolean/time), XSS refleksi, CMDi, LFI, open redirect | URL dgn placeholder `PAYLOAD` |
| `accesscontrol` | active | Broken access control & IDOR: fetch resource tanpa session, tamper referensi objek (id±1/uuid swap), probe admin path dgn kontrol soft-404 | URL penuh + env `SABER_SESSION_COOKIE` |
| `programheader` | active | Kepatuhan program: header identitas wajib di setiap request (fail-closed), pacing, hard budget, capture request+response sebagai bukti | header program + env `SABER_PROGRAM_IDENTITY` |
| `crossaccount` | active | IDOR horizontal dgn DUA akun milik operator: A membaca objeknya sendiri, lalu URL yang sama diminta B; sesi dibuktikan via control URL dulu, verdict berlapis bukti | 2 credential + `control_url` + header program |
| `wireless` | passive | Survei WiFi read-only netsh (interface, jaringan sekitar, profil) | Windows (netsh) |
| `capture` | active | Rekam pcap per target (tshark) + sha256 chain of custody | `tshark` + Npcap + admin |
| `mimikatz` | exploit | Post-ex: ekstrak kredensial LSASS (direct atau via session MSF) | `mimikatz.exe` (manual) |
| `burp` | active | Scan via Burp Suite Pro REST API (launch + poll + issues) | Burp Pro berjalan + API key |
| `routeros` | active | Audit konfigurasi MikroTik RouterOS (read-only, sara-style) | akun RouterOS + `ip service` api-ssl |
| `rdns` | passive | Reverse-DNS enrichment: hostname per IP/CIDR via ip.thc.org | tidak ada (query ke ip.thc.org) |
| `ctlogs` | passive | Enumerasi subdomain dari Certificate Transparency (crt.sh) + suffix-filter anti-typosquat | tidak ada (query ke crt.sh) |
| `probe` | active | First touch HTTP: **tepat 1 GET per target** — status, redirect, server tech, cookie flags, security headers, body error non-2xx (excerpt) | tidak ada |
| `sessionrpc` | exploit | Replay terotentikasi delta-tunggal dari capture cURL: 1 modifikasi per mode (origin/authstrip/attacker/preflight/simple/orignull/tokenleak), klasifikasi CORS dari status + header saja, budget keras fail-closed; `tokenleak` = delta-nol: replay verbatim sesi sendiri, body sendiri dipindai pola token sesi (nama pola saja, nilai tak pernah keluar) | capture cURL (berisi sesi) |
| `cdpcapture` | active | Panen request terotentikasi dari sesi browser operator via CDP: navigasi halaman (0 crafted request — observasi browsing biasa), capture RPC yang replayable sebagai file cURL, sintesis Cookie dari getAllCookies saat race extraInfo | `websocket-client` + Chrome dgn `--remote-debugging-port` |
| `frameaudit` | passive | Audit framing/isolation: 1 GET per target, verdict dari header saja (XFO/CSP frame-ancestors/COOP/CORP/cookie flags); **v2 opt-in action check** — muat halaman di Chrome CDP operator untuk mencatat aksi security-relevant 1-klik dari DOM (Doktrin 3-Gate G2) | `websocket-client` (hanya action check) |
| `deepdiver` | passive | Trust-map dari isi bundle JS: koleksi pasif (1 GET halaman + 1 GET/script in-scope) → ekstraksi statis (route/gate/state machine/4 keluarga sink, nol request) → komposisi chain candidate → **reproduksi CDP opt-in** (1 navigasi per chain, bukti = request ke host sink tertangkap) | `websocket-client` (hanya reproduksi) |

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
`saber.db`, skor exploitability tiap finding (deterministik, offline), minta
model ranking, tulis rank + rationale. Fallback deterministik kalau model
unreachable atau outputnya tidak valid.

Skor exploitability membaca evidence yang ada: bukti terkonfirmasi (PoC/exploit
yang berjalan, nuclei match live response) bobot tertinggi, lalu artefak PoC di
evidence, match CVE known-exploited, dan exposure publik. Finding tanpa bukti
dicap "inferred, not proven" (maks 0.60) — sesuai prinsip "PoC or it didn't
happen". Untuk finding critical/high, rationale juga membawa attack-path
narrative ("attacker does X → gets Y → reaches Z") yang hanya dirangkai dari
fakta terekam; kalau <2 langkah jujur tersedia, tidak ada narrative.

```bash
python -m saber scan 10.10.14.1 --modules vulnscan,triage
```

Tanpa LLM endpoint, ranking pakai urutan exploitability dulu, lalu severity
(info pengguna: `deterministic ranking (model unavailable)`).

**CISA KEV catalog (opsional).** Daftar known-exploited bisa diperluas dengan
feed resmi CISA. Scoring tetap offline: refresh adalah langkah eksplisit yang
harus di-enable (`modules.triage.kev_refresh_enabled`, default `false`) dan
menulis cache lokal (`data/kev_cves.json`); scoring hanya membaca cache. Refresh
gagal → scoring tetap jalan dengan seed bawaan. Aktifkan sekali:

```yaml
modules:
  triage:
    kev_refresh_enabled: true   # fetch sekali saat triage berikutnya, lalu false lagi
```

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

### `nmap`

Port scan cepat (`-F` top ports, `-sT -Pn`) dengan output XML di-parse jadi
finding per host. Severity `medium` kalau service version terdeteksi (info
leakage), `info` kalau hanya port terbuka.

Target boleh URL atau `host:port`; plugin mengekstrak host + port (URL
`http://h:8080` → `-p 8080`; bare host → `-F` top ports).

```bash
python -m saber scan 10.10.14.1 --modules nmap
```

### `nikto`

Web server scanner: missing security headers, software outdated (dari Server
banner), misconfiguration. Tuning default `x` (semua kategori), output JSON
di-parse jadi finding.

Butuh `perl` di PATH. Perl bawaan Git for Windows tidak punya `XML::Writer`
(nikto butuh untuk semua format output) dan CPAN client-nya rusak, jadi
`fetch_tools.py` mem-vendoring `tools/perl-lib/XML/Writer.pm` dan plugin
menambahkannya ke `@INC` otomatis.

Plugin juga menjalankan nikto dari `tools/nikto/program` (satu-satunya cara
config discovery bekerja tanpa env var) dan materialisasi `nikto.conf` dari
`nikto.conf.default` pada run pertama.

```bash
python -m saber scan 10.10.14.1 --modules nikto
```

### `gobuster`

Brute-force direktori. **Wordlist wajib** — set `modules.gobuster.wordlist`;
tanpa itu modul return error, bukan jalan kosong. Mode: `dir` (default),
`dns`, `vhost` — bisa kombinasi via `modules.gobuster.modes`.

Setiap path yang ketemu jadi finding (`info`); path sensitif (`admin`,
`backup`, `config`, `.git`, `.env`, `password`, `secret`, ...) yang return
200 jadi `low`. gobuster >= 3.8 mencetak path tanpa leading slash; plugin
menormalisasi.

gobuster 3.8.2 (urfave/cli v2) merubah flag dns `-d` jadi `--domain` (modul
memakai `--domain`, valid di build lama maupun baru). Saat gobuster menolak
flag ia mencetak "Incorrect Usage" + halaman help dan exit 1 — output itu
dibuang menyeluruh oleh parser, dan rc != 0 dengan hasil kosong muncul
sebagai `error` plus audit `gobuster.nonzero`, bukan 0 finding yang
seolah-olah sukses.

```bash
python -m saber scan http://10.10.14.1 --modules gobuster
```

### `webexplore`

Crawler pure-python: BFS link, form, parameter sensitif, komentar HTML,
robots/sitemap, fingerprint header, directory listing. Tidak butuh binary.
Batasi dengan `webexplore_max_depth` / `webexplore_max_pages`. Setiap request
dijeda `webexplore_delay_sec` (default 1.0 detik — maksimum ~60 request per
menit; 0 = tanpa jeda) sesuai kontrak compliance `probe`: crawl tidak boleh
membebani layanan yang bukan milik kita.

`<iframe src>` **tidak pernah di-crawl** (iframe = aplikasi terpisah), tetapi
URL-nya **direkam di audit log** (`webexplore.iframe`, dengan flag
`cross_host`) — iframe adalah tempat widget pihak ketiga/host API internal
sering bersembunyi (mis. widget chat support Google di
`realtimesupport.clients6.google.com` — permukaan bug VRP $14.337); link
cross-host juga di-skip namun tercatat (`cross_host.skipped`). Tambahan ini
laik di-panen pasif: rekaman referensi eksternal tanpa pernah mengambilnya.

**JS intel harvesting**: body JavaScript se-host yang sudah di-fetch crawl
dibaca untuk intel recon — kunci API Google (`AIzaSy…`, finding
`js intel: google_api_key`), host `*.clients6.google.com` (alias API
internal Google yang menerima cookie login google.com — kelas bug VRP
$14.337–$148.000: realtimesupport, firefly, StubZero, eldar), host
`*.googleapis.com`, nama RPC `google.internal.*` (pola proto-leak
Brutecat), dan **path endpoint innertube `/youtubei/vN/…`** — backend
innertube YouTube juga dilayankan di host app-nya sendiri, jadi path
itu permukaan dalam-scope (beda dari `youtubei.googleapis.com` yang
out of scope). Tidak ada request tambahan — body sudah ada di tangan
crawler; robots.txt finding juga menyimpan path disallow
(`disallow_paths`), bukan hanya jumlahnya. Deteksi JS tidak hanya dari
ekstensi `.js` — Content-Type `javascript` juga dikenali (bundle
Google terbesar seperti kevlar_base YouTube hidup di path tanpa
ekstensi `/s/_/ytmainappweb/_/js/k=…/m=…`; audit `webexplore.fetch`
mencatat `content_type` setiap halaman).

```bash
python -m saber scan 10.10.14.1 --modules webexplore
```

### `xray`

chaitin/xray webscan: 819 PoC (XSS, SQLi, SSRF, XXE, path traversal, CRLF,
upload, cmd injection, brute-force, dirscan). Output JSONL di-parse;
severity xray dipetakan langsung. Kosongkan `xray_plugins` untuk pakai
plugin default xray.

xray butuh config di samping binary-nya; plugin menjalankannya dari
`tools/xray/` (config di-generate otomatis pada run pertama — tidak
mengotori cwd).

```bash
python -m saber scan 10.10.14.1 --modules xray
```

### `ghrecon`

Passive OSINT — baca GitHub API untuk org target: daftar repo, repo dengan nama
sensitif, kemungkinan referensi credential di kode, kontak publik org. Target
harus berupa **owner GitHub** (`github.com/acme` atau `acme`), bukan hostname.
Tanpa `SABER_GITHUB_TOKEN` modul jalan anonim (rate limit 60/jam) dan code
search di-skip.

```bash
python -m saber scan github.com/acme --modules ghrecon
```

### `sqlmap`

Exploit: konfirmasi + eksploitasi SQL injection (`--batch`, jadi tidak pernah
prompt). Injection point jadi finding `critical` dengan payload + DBMS;
fingerprint DBMS jadi finding `info`. Bisa dump data — tetap pakai
`require_confirm`.

```bash
python -m saber scan 10.10.14.1 --modules sqlmap --dry-run  # lihat dulu
python -m saber scan 10.10.14.1 --modules sqlmap
```

Default: hanya parameter query string URL yang diuji (GET). Untuk form POST
(mis. halaman login), isi `modules.sqlmap.data` di `saber.yaml` — sqlmap lalu
beralih ke POST dan menguji parameter body:

```yaml
modules:
  sqlmap:
    data: "log=munpw&pwd=123456"
```

```bash
python -m saber scan https://target.test/wp-login.php --modules sqlmap --dry-run
```

### `php2shell`

Exploit: rantai RCE tanpa otentikasi untuk CVE-2026-109619 (PHP
`session.upload_progress` stale-global-state UAF) pada mod_php + Apache
prefork. Tool-nya proof-of-access by design — perintah bukti dibatasi 14 byte
dan hanya perintah identitas (`id`/`whoami`, plus `php2shell_allow_cmd`);
`sh`/`bash`/`nc`/`curl` diblokir permanen di dalam tool sendiri. Chain sukses
jadi finding `critical` dengan output `uid=...` sebagai bukti; deteksi versi
PHP + verdict jadi finding `info`. Target ditolak preflight (tanpa
`php2shell_force`) tercatat sebagai `php2shell.refused` lengkap dengan
pra-syarat yang kurang — evidence yang jujur, bukan klaim "target aman".

```bash
python -m saber scan http://target.test/index.php --modules php2shell --dry-run
python -m saber scan http://target.test/index.php --modules php2shell --yes
python -m saber scan 10.10.14.1 --modules php2shell --yes   # scheme diprobe
```

Modul selalu menambah `--yes` ke tool: di bawah Saber tool berjalan tanpa tty,
jadi prompt interaktifnya tidak bisa dijawab dan rantai tidak akan pernah
jalan — gerbang konfirmasi Saber (`--yes` / `require_confirm`) yang menjadi
otoritatif. Offset biner PHP bergantung build target: setelah ganti image lab,
buat ulang dengan `python docker/offsets.py` di repo php2shell dan arahkan
`modules.php2shell.offsets_file` ke `out/offsets.env`. Tanpa `curl_cffi`
terpasang tool turun ke urllib (tetap jalan, minus sidik jari TLS JA3).

```yaml
modules:
  php2shell:
    php2shell_cmd: "id"        # maks 14 byte, tanpa operator shell
    php2shell_allow_cmd: []    # uname, hostname, pwd, ls, cat, df, uptime, who, w, env
    php2shell_force: false     # true → paksa walau preflight TIDAK siap
    php2shell_profile: ""      # "" (tool default: bookworm) | lab
    php2shell_proxy: ""        # mis. http://127.0.0.1:8080
```

### `wpauth`

Active: audit permukaan otentikasi WordPress, masing-masing permukaan tepat
satu request — port modul `wpauth` dari tooltest ke kontrak saber. Empat
permukaan: enumerasi user REST `/wp-json/wp/v2/users/` (satu finding `low`
per user — bahan tebakan wp-login), XML-RPC `system.multicall` (`medium`,
amplifier brute-force ratusan tebakan per request), Basic Auth di REST API
(`medium` kalau header dummy validasi sebagai kredensial), dan proteksi
brute-force `wp-login.php` (`medium` kalau absen).

Check login mengirim satu kredensial dummy yang pasti salah dan hanya mencari
penanda penolakan (limit-login/captcha/rate-limit) — bukan brute-force, dan
password dummy tidak pernah ditulis ke evidence. Tetap `active` karena ada
POST; `wpauth_login_probe: false` menjadikannya read-only murni. `--dry-run`
mencatat keempat URL tanpa trafik.

```bash
python -m saber scan http://target.test --modules wpauth --dry-run
python -m saber scan http://target.test --modules wpauth --yes
python -m saber scan target.test --modules wpauth --yes   # scheme diprobe
```

```yaml
modules:
  wpauth:
    wpauth_timeout_sec: 15    # per-request timeout
    wpauth_login_probe: true  # false → read-only, tanpa POST ke wp-login
```

### `wpa`

Active (offline): crack handshake WPA/WPA2-PSK dari file capture. Murni
stdlib: PMK = PBKDF2-HMAC-SHA1 (4096 putaran), PTK = PRF-512, MIC check
(konvensi Key Information mengikuti aircrack-ng). Parser bawaan untuk pcap
802.11 (linktype 105/127/119 — radiotap & prism header dilepas), dan hccapx
v4 (record datar 393 byte, format hcxtools). Tidak ada monitor mode, deauth,
atau injeksi frame — operator menyediakan capture.

Target = **path file** `.cap`/`.pcap`/`.hccapx`. Karena tidak ada aksi
jaringan, scope gate tidak berlaku (diaudit `wpa.local_artifact`). keyver 1
(WPA-HMAC-MD5) dan 2 (WPA2-HMAC-SHA1) diverifikasi; keyver lain masuk hasil
sebagai tidak didukung. Hasil: handshake → PSK (`critical`, PSK hanya
sha256-16), handshake tidak pecah setelah wordlist penuh (`low`, bukti
residual risk), dan baris `hc22000` per handshake untuk lanjutan hashcat.

```bash
python -m saber scan ./handshake.cap --modules wpa --dry-run
python -m saber scan ./handshake.cap --modules wpa --yes
```

```yaml
modules:
  wpa:
    wpa_wordlist: ""        # path wordlist (wajib)
    wpa_max_attempts: 0     # 0 = tanpa cap
    wpa_threads: 0          # 0 = auto (cpu_count - 2, min 2)
    wpa_timeout_sec: 3600   # anggaran wall-clock; deadline diaudit
```

### `hashcrack`

Active (offline): identifikasi + dictionary attack hash, recovery password
ZIP, dan bridge hashcat GPU opsional. Target bisa berupa hash hex tunggal,
file hash (satu per baris), atau file `.zip`. Identifikasi via panjang hex:
32 → md5/ntlm (dua-duanya diuji — NTLM melalui MD4 murni Python karena
OpenSSL 3 mencabut MD4), 40 → sha1, 56 → sha224, 64 → sha256, 96 → sha384,
128 → sha512. Zip via stdlib `zipfile`; zip AES dilaporkan jujur tidak
didukung. Brute-force online tidak di-port — ranah `hydra`.

Bridge GPU: `hashcrack_binary` terresolve via `find_binary("hashcat", …)`
(config → env `HASHCAT_BINARY` → PATH). Bila ada, hash mode (-m sesuai
algoritma: md5 0, ntlm 1000, sha1 100, sha2 1300/1400/10800/1700) jalan di
hashcat dan hasilnya dipetakan balik (`audit hashcrack.gpu`, finding
menyimpan `"via": "hashcat"`). Bila bridge resolve, hash mode jalan
eksklusif di sana (tidak ada fallback CPU diam-diam di belakangnya); tanpa
hashcat → CPU murni (audit `hashcrack.no_gpu`).

```bash
python -m saber scan 5f4dcc3b5aa765d61d8327deb882cf99 --modules hashcrack --dry-run
python -m saber scan ./hashes.txt --modules hashcrack --yes
python -m saber scan ./arsip.zip --modules hashcrack --yes
```

```yaml
modules:
  hashcrack:
    hashcrack_wordlist: ""   # wajib
    hashcrack_max_attempts: 0
    hashcrack_threads: 0     # 0 = auto
    hashcrack_binary: null   # null → HASHCAT_BINARY env / PATH
    hashcrack_timeout_sec: 3600
```

### `webverify`

Active: verifikasi PoC non-destruktif pada **satu** parameter. Target harus
memuat literal `PAYLOAD` di nilai parameter (`http://t/search?q=PAYLOAD`);
setiap permintaan menggantikan placeholder dengan satu payload. Lima
keluarga berurutan dengan baseline GET (marker `ptkprobe`):

- SQLi: error-based (marka error DB di body), boolean (status sama + delta
  ukuran > 50 byte vs baseline), time-based (elapsed ≥ threshold via clock
  yang di-inject — `webverify_sleep_sec` pada payload SLEEP/WAITFOR/pg_sleep)
- XSS refleksi: baseline harus refleksikan marker; payload dengan
  metakarakter HTML yang direfleksikan mentah = confirmed; yang ter-encode =
  low (perlu cek konteks manual)
- CMDi: marker `ptk${IFS}probe` hanya dianggap tereksekusi **setelah**
  ekspansi shell (`ptk probe`) muncul tanpa payload mentah — refleksi
  literal eksplisit ditolak
- LFI: marka `/etc/passwd`/`win.ini` di body; jalur `php://filter` di-decode
  base64 sebelum dicek
- Open redirect: `Location` pada respons 3xx (via `follow_redirects=False`),
  domain acuan `evil.example.com`

`webverify_max_requests` (>0) menghentikan semuanya saat anggaran habis
(audit `webverify.budget_exceeded`). `webverify_families` memilih family
mana yang dijalankan (list nama: `sqli`, `xss`, `cmdi`, `lfi`, `redirect`;
kosong = semua 5). `["redirect"]` = tepat 4 request — uji open redirect
tunggal tanpa membayar 38 request SQLi/XSS/CMDi/LFI lebih dulu; nama tak
dikenal jadi error yang diaudit tanpa traffic.

```bash
python -m saber scan "http://target.test/search?q=PAYLOAD" --modules webverify --dry-run
python -m saber scan "http://target.test/search?q=PAYLOAD" --modules webverify --yes
```

```yaml
modules:
  webverify:
    webverify_timeout_sec: 15
    webverify_sleep_sec: 5       # durasi sleep payload time-based
    webverify_time_threshold: 4.0
    webverify_max_requests: 0    # 0 = tanpa anggaran
    webverify_families: []       # kosong = semua; ["redirect"] = 4 request
```

### `accesscontrol`

Active: broken access control / IDOR audit. The target MUST be a full URL
carrying object references (`/api/users/1234`, `?doc_id=456`, a UUID). The
session cookie is read from an env var (name configured via
`accesscontrol_session_cookie_env`, default `SABER_SESSION_COOKIE`); its
value never enters config, findings, or evidence.

Three checks per target:

- `unauthenticated_access`: the URL is fetched WITHOUT the session cookie.
  Same data back (JSON or a document with real nodes) = critical — the
  authentication gate is missing. 401/403 or a login page = `enforced`;
  a refused probe = `failed` (audit `accesscontrol.probe_failed`).
- `idor_tamper`: object references are swapped for neighbours id+-N
  (`accesscontrol_tamper_neighbors`) or a random UUID, WITH the cookie. A 200
  whose JSON key-set matches the baseline but whose content differs = a
  horizontal IDOR (high). A non-200, a different shape, or identical content
  = `no-idor`. Evidence stores the sorted JSON keys plus a content sha256-16
  only — another user's data is never copied.
- `vertical_probe`: `accesscontrol_admin_paths` are probed with and without
  the cookie. A random path is fetched first as a soft-404 control: same
  status and length within 40 bytes means a catch-all SPA, and the finding is
  suppressed. Admin markers or a long body on a gated path = high.

`accesscontrol_max_requests` (>0) stops every probe when the budget is spent
(reported as `budget` in the check result, never an exception). `--dry-run`
audits the plan without a single request (audit `accesscontrol.dry_run`).
Targets without references skip the IDOR check (`no-references`); bare hosts
are reported as `needs a full URL with object references` and never touched
(audit `accesscontrol.no_url`).

```bash
python -m saber scan "https://app.t/api/users/1234" --modules accesscontrol --dry-run
SABER_SESSION_COOKIE="sess=…" python -m saber scan "https://app.t/api/users/1234" --modules accesscontrol --yes
```

```yaml
modules:
  accesscontrol:
    session_cookie_env: SABER_SESSION_COOKIE
    max_requests: 60
    tamper_neighbors: 2
    timeout_sec: 20
```

### `programheader`

Active: program-compliant GET runner. Saber's other guardrails protect the
TARGET; this module protects the ENGAGEMENT. Use it for bug-bounty programs
and any authorized test that imposes rules a request can break without
damaging anything.

Three rules, each fail-closed:

- **Identity header is mandatory.** Every request carries
  `programheader_header_name` (the name differs per program:
  `X-HackerOne-Research`, `X-Bug-Bounty`, `X-HackerOne-Researcher`, ...).
  A configured-but-empty value **refuses the whole run** (`refused` in the
  result, audit `programheader.refused`) instead of sending bare traffic.
  The value may live in `header_value` or in the env var named by
  `header_value_env` (default `SABER_PROGRAM_IDENTITY`); the env var wins,
  so a handle never has to be committed to git.
- **Pacing + hard budget.** `programheader_delay_sec` sleeps between
  requests (never before the first). `programheader_max_requests` is a
  ceiling checked BEFORE each request, so it can never be exceeded by one;
  hitting it raises `BudgetExhausted` and stops the run (audit
  `programheader.budget_exhausted`).
- **Evidence gate.** Each row stores the captured exchange — request method,
  URL, whether the identity header rode along, and the response status,
  redirect target, body length, plus a whitelisted header slice
  (`x-cache`, `server`, `location`, ...). No narrative-only findings.

Redirects are **not** followed: the 3xx and its `Location` are evidence, and
following it would silently touch a second URL. Non-https targets and empty
targets are refused before any request.

```bash
SABER_PROGRAM_IDENTITY=cahyosaputra2002 \
  python -m saber scan example.com --modules programheader --dry-run
```

```yaml
modules:
  programheader:
    header_name: X-HackerOne-Research
    header_value: ""                 # kosongkan; pakai env var di bawah
    header_value_env: SABER_PROGRAM_IDENTITY
    user_agent: "saber/1.0 (+authorized-testing)"
    delay_sec: 1.0                   # jeda antar request
    max_requests: 50                 # plafon keras per run
    timeout_sec: 20
```

### `crossaccount`

Active: object-level authorization (horizontal IDOR) test using **two accounts
the operator owns**. `accesscontrol` guesses neighbors (id+1, id-1) from a
single session; this module needs no guessing — account A reads its own
object, then account B asks for the exact same URL. Two requests per object.

Every guardrail here exists to prevent a FALSE finding, because that is the
failure mode of this test class:

- **Credentials are fail-closed.** Both account secrets come from the env vars
  NAMED in config (`crossaccount_account_a_env`, default
  `SABER_ACCOUNT_A_AUTH`; `..._b_env`, default `SABER_ACCOUNT_B_AUTH`) or are
  passed straight to the constructor. A credential string becomes
  `Authorization` (`Bearer ...`), a named header (`X-Api-Key: v`) or `Cookie`
  (anything else) verbatim. Missing either one raises `MissingCredential`
  **before any traffic** (audit `crossaccount.refused`).
- **Program identity header is inherited** from the `programheader` block —
  it belongs to the engagement, not to one plugin — so a run can never be
  half-compliant. Empty name/value also refuses.
- **Sessions are proven first.** `crossaccount_control_url` (an endpoint that
  echoes the caller's identity, e.g. `GET /v1/me`) is fetched with A, then B.
  A non-2xx stops the run immediately with `session-invalid` (audit
  `crossaccount.session_invalid`): an expired token must never be reported as
  "authorization works".
- **Same identity is refused.** Identical control bodies mean the two
  credentials are one account, which cannot prove separation
  (`shared-identity`, audit `crossaccount.shared_identity`).
- **Verdicts**: `protected` (B denied 401/403/404 — boundary working, no
  finding), `different-object` (B got 200 but the server substituted another
  object), `identical-body` (same bytes, payload has no identifier to compare
  → `medium` with an explicit "confirm manually" note), `idor-same-object`
  (B got 200 carrying A's identifier → `high`), `baseline-unavailable` (A
  could not read it either, nothing judged). An anonymous 200 carrying the
  same object is recorded separately as `critical`
  (`crossaccount_check_unauthenticated`, default on).
- **Evidence keeps no payload and no credential**: URL, both statuses,
  matched FIELD NAMES, id prefix + length, body lengths, sha256 digests.
- **Traffic discipline**: GET only, redirects not followed, pacing between
  requests, hard budget checked before each request
  (`crossaccount_max_requests`, default 40 → `BudgetExhausted`).

```bash
SABER_ACCOUNT_A_AUTH="session=..." SABER_ACCOUNT_B_AUTH="session=..." \
  python -m saber scan https://api.example.com/v1/orders/9001 \
  --modules crossaccount --dry-run
```

```yaml
modules:
  programheader:                     # identity header is shared, set it once
    header_name: X-HackerOne-Research
    header_value_env: SABER_PROGRAM_IDENTITY
  crossaccount:
    account_a_env: SABER_ACCOUNT_A_AUTH   # nama env, bukan nilai
    account_b_env: SABER_ACCOUNT_B_AUTH
    control_url: https://api.example.com/v1/me   # wajib; kosong = refused
    delay_sec: 1.0
    max_requests: 40                 # plafon keras per run
    timeout_sec: 20
    check_unauthenticated: true      # cek juga akses tanpa login (critical)
```

### `wireless`

Passive: survei WiFi read-only via `netsh` (Windows saja). Tiga perintah
list-argv (tidak pernah shell string): `wlan show interfaces`,
`wlan show networks mode=bssid`, `wlan show profiles`. Jaringan terbuka →
`medium`, WEP → `high` (enkripsi usang), WPA2/3-Personal muncul di hasil
tanpa finding. Target tidak digunakan sebagai tujuan jaringan — modul
mengaudit adapter lokal operator (audit `wireless.start`).

Pembacaan kunci tersimpan (`key=clear`) **sengaja tidak diikutsertakan**:
ekstraksi rahasia lokal di luar lingkup; operator menjalankannya manual.
Bukan Windows → hasil error bersih dengan audit (`wireless.not_windows`),
bukan pengecualian.

```bash
python -m saber scan local --modules wireless --dry-run
python -m saber scan local --modules wireless --yes
```

```yaml
modules:
  wireless:
    wireless_timeout_sec: 25
```

### `hydra`

Exploit: brute force credential online via binary THC-Hydra. Dua tahap:
`-e nsr` dulu (password kosong / sama dengan login / login terbalik — tiga
tebakan cepat), baru wordlist kalau itu gagal. `-f` berhenti di kredensial
pertama yang valid. `hydra_max_attempts` memotong wordlist di disk jadi cap-nya
benar-benar dienforce, dan port lockout-prone (445/3389/389) melewatkan tahap
wordlist sama sekali. Password yang ditemukan tidak pernah dicetak — evidence
hanya menyimpan hash sha256-16.

Target: `hydra://<service>:<port>@<host>` (mis. `hydra://ssh:22@10.10.14.1`),
atau host biasa dengan `service` dari config.

```bash
python -m saber scan hydra://ssh:22@10.10.14.1 --modules hydra --dry-run
python -m saber scan hydra://ssh:22@10.10.14.1 --modules hydra --yes
```

**Windows:** THC-Hydra tidak menerbitkan binary Windows (build resmi hanya
Cygwin). Modul ini resolve `tools/hydra/hydra_wsl.py` — jembatan yang
menjalankan hydra di dalam WSL2. Pasang sekali di WSL:

```bash
sudo apt install -y hydra
```

Wordlist dari config (`hydra_wordlist`) boleh path Windows (`C:/...`) —
jembatan menerjemahkannya ke `/mnt/c/...` otomatis.

### `capture`

Rekam pcap per target selama `capture_duration_sec` detik, hash sha256 untuk
chain of custody. Hanya metadata (path + hash + size) yang masuk evidence —
isi paket tidak pernah masuk DB. Butuh Npcap + admin di Windows.

```bash
python -m saber scan 10.10.14.1 --modules capture
```

### `mimikatz`

Exploit: post-exploitation credential extraction dari LSASS. Dua mode:
`mimikatz_mode: msf` (jalankan `sekurlsa::logonPasswords` di session MSF yang
sudah terbuka) atau `direct` (jalankan binary lokal, butuh admin). **Semua
nilai secret di-redact** — evidence hanya mencatat jenis kredensial.
Binary tidak otomatis di-download (Defender mengkarantina archivenya); taruh
sendiri dan set `mimikatz_binary`.

```bash
python -m saber scan 10.10.14.1 --modules mimikatz --dry-run
```

### `burp`

Drive Burp Suite Professional REST API: health-check dulu (fail-fast kalau
daemon mati atau key ditolak), launch scan, poll status, tarik issues. Deteksi
versi API otomatis (v0.1 atau v2). Scan timeout menghasilkan partial result.
Token dari `SABER_BURP_API_KEY`.

```bash
python -m saber scan 10.10.14.1 --modules burp
```

### `routeros`

Audit konfigurasi MikroTik RouterOS lewat RouterOS API — port 8729 (api-ssl)
default, atau 8728 plaintext kalau port itu diberi eksplisit di target
(`10.10.14.1:8728`). **Read-only**: hanya `/login` dan `/<menu>/print` yang
dikirim — tidak ada command write, tidak ada reboot. 13 check gaya sara:
service cleartext (telnet/ftp/www/api), service tanpa address restriction,
user tanpa restriction / nama default, mac-winbox `all`, neighbor discovery
`all`, SSH strong-crypto off, SMB, UPnP, SNMP community `public` /
write-access, DNS allow-remote-requests, minimum password length.

Kredensial dari section `modules.routeros` di config (`username`, `password`,
`port`, `plaintext`, `timeout_sec`). Password cuma dipakai untuk handshake
login (MD5 challenge-response di 6.x, plain di 6.43+) dan **tidak pernah**
di-log atau direkam ke evidence store — audit log cuma menulis `"withheld"`.
Login gagal, koneksi ditolak, TLS handshake gagal, dan reply malform semuanya
jadi audit-log entry (`routeros.login_failed` / `routeros.connect_failed` /
`routeros.protocol_error`), bukan exception yang mematikan run.

```bash
python -m saber scan 10.10.14.1 --modules routeros --dry-run   # lihat menu yang dibaca
python -m saber scan 10.10.14.1 --modules routeros
```

### `rdns`

Reverse-DNS enrichment: untuk setiap IP (atau CIDR yang di-expand), tanya
database domain publik ip.thc.org (6+ miliar domain) dan rekam hostname yang
terkait. **Passif terhadap target** — tidak ada packet yang pernah dikirim ke
sistem yang diaudit; semua query ke ip.thc.org.

**Tradeoff privasi yang wajib diketahui:** query ini mengungkapkan alamat IP
yang Tuan selidiki ke pihak ketiga (ip.thc.org). Itu dicatat di audit log
sebagai `thirdparty.disclosure` di awal setiap run. Untuk engagement yang
harus benar-benar stealth, jangan pakai modul ini.

Rate limit layanan: 250 request burst, 0.5/detik sustained — modul men-throttle
sendiri (audit `rate.limit.wait`). CIDR `/24` = ~256 query = **~9 menit**
minimum pada sustained rate. Pagination via `?p=<token>` di-cap oleh
`modules.rdns.max_pages`.

```bash
python -m saber scan 10.10.14.1 --modules rdns --dry-run    # lihat rencana query
python -m saber scan 10.10.14.0/24 --modules rdns
```

Hasil: finding severity `info` per IP berisi daftar hostname + metadata
ASN/Org. IP tanpa hostname tetap direkam (supaya operator tahu IP itu sepi),
kecuali response error/rate-limit — itu jadi result dengan field `error`,
bukan finding.

### `ctlogs`

Enumerasi subdomain dari Certificate Transparency: untuk setiap target
domain, query `crt.sh/?q=%.domain&output=json`. Target multi-label
(`www.wing.com`) juga menanyakan parent-nya (`%.wing.com`) — recon pasif
ingin saudara, bukan cuma anak. **Pasif terhadap target**: semua request ke
crt.sh, nol paket ke sistem yang diaudit.

**Filter suffix adalah penjaga typosquat:** query `%.wing.com` di log CT
juga cocok dengan sertifikat lookalike seperti `angel--wing.com`. Nama itu
tidak berakhir dengan `.wing.com` → ditolak, tidak pernah jadi target
terlapor. Host yang ditemukan juga harus lolos scope gate
(audit `host.out_of_scope` kalau tidak).

Config: `modules.ctlogs` — `ctlogs_timeout_sec` (60), `ctlogs_max_hosts`
(2000, cap recorded hosts), `ctlogs_resolve` (true, resolve DNS tiap host —
traffic resolver, bukan traffic target), `ctlogs_base_url`, `ctlogs_user_agent`.

```bash
python -m saber scan wing.com --modules ctlogs --dry-run    # lihat rencana query
python -m saber scan wing.com --modules ctlogs              # pasif, nol traffic ke target
```

Hasil: finding severity `info` per target berisi daftar host + jumlah yang
resolvable. crt.sh error/timeout → result `status=error`, run tetap jalan.

### `probe`

Sentuhan pertama yang sengaja: **tepat satu GET per target** (https only),
delay `probe_delay_sec` antar host. Lebih ringan dari `webexplore` (crawl)
dan jauh lebih ringan dari `nikto`/`xray` (full scanner suite) — footprint-nya
lebih kecil dari satu page load browser. Catat: status, redirect destination,
header `Server`, teknologi (hints murah dari header, bukan otoritatif), nama
cookie + flag Secure/HttpOnly/SameSite (**nilai cookie tidak pernah direkam**),
dan peta security header. Sejak 11 Nov 2026, **host yang down (gagal di
transport — refused/timeout/TLS abort) juga direkam sebagai finding**
(`HTTP down: <host>`, verdict `down`, audit `probe.down` tetap), karena
tanpa baris itu evidence store tidak bisa membedakan "sudah diuji, down"
dengan "belum pernah disentuh" — gelombang DNS 240 host membuktikan
gap ini saat 15 host down tanpa jejak.

**Body error non-2xx direkam sebagai `body_excerpt`** (kap 400 karakter,
whitespace dikolaps): format error mengidentifikasi kelas service —
clients6 API root menjawab 404 dengan JSON error yang khas, frontend
HTML dengan halaman branded — perbedaan itu menentukan langkah
berikutnya di host yang belum dikenal. Body 2xx tidak pernah disimpan:
page content adalah domain webexplore. Probe juga mencatat
`content_type` respons dan blok **CORS** (`cors`): MIME
`application/json+protobuf` menandai permukaan RPC hidup vs halaman error
HTML generik, dan kebijakan CORS yang dilayankan (origin ter-refleksi +
`Access-Control-Allow-Credentials: true` = kelas miskonfigurasi
cross-origin read) — semuanya dari GET tunggal yang sudah dikirim.

**Target berupa URL https penuh dihormati path-nya**: target
`https://api.wing.com/$rpc/...` di-GET persis di path itu (tetap satu
GET — canary pada endpoint internal), sedangkan bare host tetap
di-probe di root host-nya. Skema non-https (http/ftp/file) ditolak dengan
audit `target.skipped` — probe tidak pernah melebar jadi fetcher skema
arbiter.

Delay antar host adalah **fitur compliance, bukan keterbatasan**: sebuah run
tidak boleh men-degrade layanan yang bukan miliknya. Saat scope file cuma
mencantumkan domain in-scope beserta rate-limit yang disiplin, modul ini adalah
cara paling jujur membuktikan "aku sudah perhatikan beban yang aku kasih".

Config: `modules.probe` — `probe_timeout_sec` (15), `probe_delay_sec` (2.0).

```bash
python -m saber scan www.wing.com --modules probe --dry-run   # lihat rencana request
python -m saber scan www.wing.com,api.wing.com --modules probe
```

### `sessionrpc`

Replay terotentikasi **delta-tunggal**: mengulang satu request hasil
tangkapan (capture cURL dari DevTools/CDP — berisi sesi operator) dengan
**tepat satu modifikasi per mode**, lalu mengklasifikasi respons **hanya
dari status + header `access-control-*`** — body respons tidak pernah
direkam (berisi data pribadi operator; setiap vonis terbit tanpa
membacanya).

Lahir dari engagement Google VRP (Fase 7, Tahap 3, Nov 2026): enumerasi
pasif konvergen tanpa temuan, dan permukaan yang menentukan ternyata
RPC internal yang hanya menjawab saat login. Alur kerja
capture → satu delta → klasifikasi inilah yang menghasilkan temuan
pertama yang bisa dilaporkan (miskonfigurasi CORS pada host clients6:
ACAO memantulkan origin arbitrary, preflight permisif, otentikasi
cookie-only, cookie SameSite=None — 8 crafted request pada akun sendiri).

**Mode (satu delta per replay, masing-masing = 1 request):**

| Mode | Delta | Pertanyaan yang dijawab |
|---|---|---|
| `origin` | Origin ditukar origin uji (RFC 2606) | apakah ACAO memantulkan origin arbitrary? |
| `authstrip` | `Authorization` dihapus, cookie tetap | apakah hash dituntus, atau cookie saja sudah otentik? |
| `attacker` | Origin+Referer jahat konsisten, tanpa hash, cookie tetap | apakah request terotentikasi dieksekusi untuk origin penyerang? |
| `preflight` | OPTIONS murni header CORS | apakah gerbang preflight mengizinkan fetch penyerang (method + header kustom)? |
| `simple` | form-POST (tanpa header kustom, `text/plain`) | apakah CSRF bisa terjadi tanpa bantuan CORS sama sekali? |
| `orignull` | `Origin: null`, tanpa Referer, tanpa hash, cookie tetap | apakah RPC dieksekusi untuk origin opaque (iframe bersandbox)? Ada ACAO yang memantulkan `null` + Allow-Credentials? (opt-in; tidak ada di default modes) |
| `tokenleak` | tidak ada delta — replay verbatim sesi sendiri | apakah endpoint terotentikasi mengembalikan identifier sesi (`gsessionid`/SAPISID-class) di body? Nama pola saja yang dilaporkan; keterbacaan cross-origin adalah pekerjaan mode origin/attacker terpisah (opt-in; Fase 9) |

**Pengaman yang melekat:** URL di dalam capture sendiri harus lolos
scope gate — capture dari engagement lain tidak akan diterbangkan ke
scope ini. `sessionrpc_max_requests` adalah budget keras (captures ×
modes): run yang akan melebihinya **ditolak utuh** (fail-closed), bukan
dipotong diam-diam. Modul ini `exploit` risk — konfirmasi interaktif
atau `--yes` — dan default suite adalah `--dry-run` (`dry_run_default`),
yang mencetak rencana tanpa mengirim apa pun.

Sinyal yang menjadi finding: ACAO memantulkan origin arbitrary (low),
preflight mengizinkan origin penyerang (low), cookie-only auth diterima
(low), rantai refleksi ACAO + `Allow-Credentials` = cross-origin read
terotentikasi (medium), request terotentikasi dieksekusi untuk origin
penyerang (medium).

**Cara pakai:** lewat CLI target adalah **host** — modul mengambil capture
yang cocok dari `sessionrpc_captures_dir` dan tetap men-scope-gate URL
di dalamnya. Pemakaian programatik (atau dari tool lain) menerima path
file capture atau folder berisi `*.sh` sebagai target.

Config: `modules.sessionrpc` — `sessionrpc_modes` (default
`origin,authstrip,attacker`), `sessionrpc_evil_origin`
(`https://evil.example`), `sessionrpc_timeout_sec` (30),
`sessionrpc_delay_sec` (1.0), `sessionrpc_max_requests` (12),
`sessionrpc_captures_dir` (`""` — wajib diisi untuk pemakaian CLI
berbasis host; simpan capture di luar repo karena berisi sesi),
`sessionrpc_auth_headers` (`["authorization"]` — header yang dianggap
permukaan auth, ditanggalkan delta attacker-shaped) dan
`sessionrpc_auth_body_fields` (`[]` — field urlencoded yang ditanggalkan,
mis. `["fb_dtsg"]` untuk Meta yang menaruh token anti-forgery di body).
`sessionrpc_detect_error_envelope` (`false`) — opt-in: baca body HANYA jadi
tri-state (`data`→eksekusi; `error`/`errors`/`errorSummary` tanpa `data`→
ditolak; kosong/biner/terkompresi→tak diketahui) agar endpoint GraphQL yang
membalas HTTP 200 tanpa eksekusi tidak dibaca sebagai eksekusi. Saat opsi ini
menyala, replay memaksa `Accept-Encoding: identity` (Meta membalas zstd yang
tak bisa di-inflate stdlib). Isi body tidak pernah direkam; body tak terbaca
= vonis "belum terkonfirmasi", **bukan** eksekusi.

```bash
python -m saber scan www.wing.com --modules sessionrpc --dry-run   # lihat rencana replay
python -m saber scan www.wing.com --modules sessionrpc --yes        # jalankan replay
```

### `cdpcapture`

Panen request terotentikasi dari **sesi browser operator sendiri** lewat
Chrome DevTools Protocol. Lahir dari engagement Google VRP (Fase 7, Tahap 1):
permukaan yang menentukan (RPC internal terotentikasi) tidak terlihat oleh
recon manapun karena hanya menjawab saat login — modul ini mengubah browsing
biasa operator menjadi capture yang bisa diuji oleh `sessionrpc`.

**Alur kerja (0 crafted request — murni observasi):**

1. Operator meluncurkan Chrome profil dedicated test dengan
   `--remote-debugging-port=9223` dan login ke akun sendiri (modul menunggu
   deteksi cookie `login_cookie` di `login_domain`; timeout `login_timeout`).
2. Modul menavigasi `pages` (URL halaman; host telanjang jadi `https://host`)
   dengan traffic yang **sama persis dengan browsing manual** — tidak ada
   request tambahan yang diciptakan modul ini.
3. Setiap request yang (a) https, (b) mutating verb (POST/PUT/PATCH/DELETE),
   (c) membawa header `Authorization` = **replayable authenticated request**;
   ditangkap sebagai satu file cURL. Preflight OPTIONS dan GET tidak pernah
   ditangkap.
4. Saat event `requestWillBeSentExtraInfo` kalah race (bug CDP dikenal yang
   pernah menghilangkan header Cookie dari capture ogads-pa di engagement),
   Cookie **disintesis** dari `Network.getAllCookies` dengan aturan domain
   cookie browser (domain-tree untuk cookie berawalan titik, host-only untuk
   domain telanjang). Cookie dari extraInfo selalu menang atas sintesis —
   tidak ada overwrite diam-diam.

**Pengaman yang melekat:** `cdpcapture_outdir` wajib diisi — capture berisi
**cookie sesi hidup** dan tidak pernah ditulis ke default repo/CWD
(fail-closed: run ditolak sebelum browsing dimulai). Setiap URL yang ditangkap
di-scope-gate **setelah** filter `host_patterns` — scope gate adalah batas
akhir, pola tangkap bukan batas keamanan. `max_captures` menghentikan
koleksi (run berhenti, bukan dipotong diam-diam). Setiap capture dicatat ke
audit log + evidence (severity info, **tanpa nilai header** — file capture
yang memegang sesi). Modul `active` risk: browser mengirim request halaman
seperti browsing manual, jadi tetap butuh engagement scope.

**Dua jalur kehilangan capture yang sudah ditutup (19 Nov 2026):** (1) nama
file capture membawa digest pendek dari metode+URL lengkap, jadi dua request
berbeda ke path yang sama tidak lagi saling menimpa; (2) bila halaman tujuan
**sudah** termuat di tab, modul memuat ulang (`cdpcapture.reload`) alih-alih
`Page.navigate` — navigasi same-document tidak menjalankan ulang pemuatan data
aplikasi dan dulu menghasilkan panen kosong tanpa error.

Config: `modules.cdpcapture` — `pages` (daftar URL halaman; host telanjang
jadi `https://host`), `host_patterns` (`*.clients6.google.com` — pola
tangkap, bukan scope gate), `cdp_port` (9223), `login_cookie` (SAPISID),
`login_domain` (google.com), `login_timeout` (600s), `capture_timeout` (40s
window per halaman), `max_captures` (12), `outdir` (`""` — wajib diisi,
simpan di luar repo), `refresh_storage` (false), `auth_headers`
(`["authorization"]` — header yang menandai request terotentikasi/replayable;
OR, case-insensitive. Situs yang sesinya di cookie + header CSRF tanpa
`Authorization` — mis. Meta web RPC — memakai `["x-fb-friendly-name"]`),
`capture_verbs` (`["POST","PUT","PATCH","DELETE"]` — metode yang layak
dipanen. Default = set mutasi, karena jawaban GET tidak bisa diubah jadi
tulisan. Engagement yang menguji **otorisasi/IDOR** menambahkan `"GET"`:
GET terotentikasi yang membawa id sumber daya justru yang direplay untuk
menguji kontrol akses. Gerbang https + header-auth tidak pernah dilonggarkan
oleh pelebaran ini).

**`refresh_storage` (field lesson VRP widening):** RPC terotentikasi pada
permukaan internal sering bersifat **one-shot per state profil** — kunjungan
ulang halaman yang sama menghasilkan **nol capture** karena service worker /
cache / page storage menelan network event dan flag one-shot. Opsi ini
membersihkan state origin per halaman (SW, cache, page storage) sebelum
navigasi. **Cookie TIDAK PERNAH dibersihkan** — operator tidak pernah
silently di-logout; yang dibersihkan hanyalah state non-kredensial.

```bash
# Chrome profil dedicated test (sekali per sesi):
#   chrome --remote-debugging-port=9223 --user-data-dir=<profile dedicated test>
python -m saber scan www.wing.com --modules cdpcapture --dry-run   # lihat rencana
python -m saber scan www.wing.com --modules cdpcapture              # panen capture
python -m saber scan www.wing.com --modules sessionrpc              # uji capture
```

Dependency: `websocket-client` (lihat README; di-import lazily sehingga
core saber tetap berjalan tanpa dependency ini — hanya modul cdpcapture
yang membutuhkannya).

### `frameaudit`

Audit framing/isolation untuk kelas clickjacking, lahir dari dua vonis
Google VRP yang dibalikkan oleh **vektor demonstrable** (Issue 585135317,
Pelajaran #165/#166/#171). Satu plain GET per target; verdict dibaca murni
dari **header respons** (body tak pernah diperiksa/direkam): X-Frame-Options,
CSP `frame-ancestors` (termasuk skema/wildcard yang tak dihormati browser
modern = `degraded`), COOP/COEP/CORP, SameSit+Secure cookie flags.

**v2 action check (opt-in, Doktrin 3-Gate G2):** verdict header-only tak
cukup — vendor menutup kelas "attack scenario unrealistic" kecuali halaman
memang memiliki aksi security-relevant. `frameaudit_action_check` memuat
halaman sekali di Chrome CDP operator (port `frameaudit_cdp_port`, default
9223) dan mencatat **aksi 1-klik** dari DOM: POST form, field PII **berdasar
tipe** (email/tel/password atau pattern name/id), dan jumlah form. Asesor
adalah **fact provider**, bukan hakim: nilai field TIDAK PERNAH dibaca.
Hasilnya menunggangi finding framing sebagai `security_action` — key yang
dibaca gate policy-class triage (`framing.absent-without-action`: framing
absent tanpa aksi terbukti = kelas vendor-closed → downgrade ke candidate).
Kegagalan check = verdict unproven (`checked_via: failed`), tak pernah
raise: doktrin menyatakan kegagalan = belum terbukti, bukan "tidak ada bug".

Config: `modules.frameaudit` — `timeout_sec` (15), `action_check` (false),
`cdp_port` (9223). Tak pernah menjalankan action check di dry_run maupun di
halaman protected.

```bash
python -m saber scan www.wing.com --modules frameaudit --dry-run
python -m saber scan www.wing.com --modules frameaudit   # header audit
# action check: tulis modules.frameaudit.action_check: true di saber.yaml,
# lalu jalankan scan (operator wajib punya Chrome test di 9223)
```

### `deepdiver`

Analisis **isi** bundle JS — celah yang tak diisi modul manapun
(webexplore=crawler, probe=header, frameaudit=framing/aksi). Empat tahap,
anggaran request konsisten dengan engagement:

1. **Koleksi (pasif):** 1 GET halaman + 1 GET per `<script src>` yang
   host-nya in-scope (HTMLParser, bukan regex). Third-party/inline/skema
   non-http di-skip dan diaudit. Evidence = pointer provenans
   (url/sha256/size), bukan konten MB.
2. **Ekstraksi statis (nol request):** teks bundle dibaca tanpa JS parser:
   route literal, companion `app-<name>`, verdict publik-vs-ber-gate per
   route (gate markers dalam window ±400 char), state machine
   `UPPER_SNAKE→UPPER_SNAKE`, dan 4 keluarga sink — `sink.iframe_hidden`
   (iframe hidden + submit path `f.target`), `sink.postmessage_listener`
   (listener tanpa `e.origin` check), `sink.post_external` (POST ke host
   eksternal + marker PII), `sink.dynamic_exec`. Semua record = proof
   pointer (kind + sha[:8] + offset + line + snippet), tak pernah nilai.
3. **Komposisi chain (nol request):** `chain.clickjacking-pii` (framing
   absent/degraded AND route publik AND sink PII/hidden) dan
   `chain.message-forge` (open listener). Sang composer **mencatat**
   kombinasi primitif tererekam, tak pernah menghakimi (Doktrin: LLM/composer
   bukan hakim). Chain = **CANDIDATE** sampai dibuktikan.
4. **Reproduksi CDP (opt-in, 1 navigasi per chain):** `deepdiver_reproduce`
   memuat route publik chain di Chrome CDP operator, hook XHR/fetch
   dipasang **sebelum** skrip halaman jalan, lalu dibaca apa yang **halaman
   hidup benar-benar kirim**. `reproduced: True` = ada request ke host sink
   chain yang tertangkap (hooked call atau performance resource entry).
   State DOM = evidence pendukung saja. Kegagalan = unproven, tak pernah
   raise. Gate policy-class triage: chain tak terbukti =
   `chain.composed-unreproduced` → candidate; chain terbukti tetap diranked.

Config: `modules.deepdiver` — `timeout_sec` (30), `reproduce` (false),
`cdp_port` (9223). Dependency `websocket-client` hanya untuk reproduksi
(lazy import).

```bash
python -m saber scan www.wing.com --modules deepdiver --dry-run
python -m saber scan www.wing.com --modules deepdiver   # trust map + chains
# reproduksi: tulis modules.deepdiver.reproduce: true di saber.yaml,
# lalu jalankan scan (operator wajib punya Chrome test di 9223)
```

Alur doktrin: `frameaudit` → `deepdiver` → `triage` (scanner → candidates →
gate; lihat `docs/DOKTRIN-HUNTING.md`).

## Bentuk target yang diterima

Scope gate (dan semua modul) menerima bentuk berikut:

| Bentuk | Contoh | Catatan |
|---|---|---|
| IP | `10.10.14.1` | mesin tunggal |
| IP + port | `10.10.14.1:8080` | hanya port itu (nmap, nikto, webexplore, xray) |
| URL | `http://10.10.14.1` | scheme eksplisit; bare host di-probe (lihat bawah) |
| URL + path | `https://acme.com/admin` | halaman spesifik (sqlmap butuh parameter: `?id=1`) |
| Domain | `acme.com` | resolve ke IP dulu, lalu di-scope-gate |
| Subdomain | `mail.acme.com` | sama dengan domain |
| IPv6 | `[2001:db8::1]` | wajib kurung siku |
| CIDR | `10.10.14.0/24` | auto-expand jadi 254 host (skip `.0`/`.255`) |
| GitHub owner | `github.com/acme` | **hanya ghrecon** — bukan hostname |
| File capture | `C:\captures\rpc.sh` | **hanya sessionrpc** — path ke capture cURL (folder = semua `*.sh`); diterima langsung oleh CLI sejak 19 Nov 2026 (modul menandai `accepts_capture_paths`, jadi path file/folder dilewatkan tanpa cek host — URL di dalam capture yang di-scope-gate per capture); target host tetap sah dan capture dicari di `sessionrpc_captures_dir` |
| Halaman browser | `www.wing.com` / `https://www.wing.com/` | **cdpcapture** — host telanjang jadi `https://host`; navigasi + panen request terotentikasi dari sesi Chrome operator |

**Bare host (tanpa scheme):** modul web (vulnscan, nikto, xray, webexplore)
mem-probe wire dulu — https kalau 443 menerima TLS, else http kalau 80
menerima connect, else fallback https. Tercatat di audit log sebagai
`scheme.probe`.

**Yang TIDAK diterima:** email, nomor telepon, nama komputer tanpa domain
(`DESKTOP-ABC` — pakai `.local`), alamat fisik. Target harus alamat jaringan.

## Urutan pemakaian yang disarankan

```bash
python -m saber init --scope-file ../saber-engagements/myclient/scope.yaml     # 1. tulis scope
python -m saber check 10.10.14.1                 # 2. verifikasi scope (no traffic)
python -m saber scan 10.10.14.1 --dry-run        # 3. lihat apa yang akan dilakukan
python -m saber scan 10.10.14.1 --modules recon  # 4. passive dulu
python -m saber scan 10.10.14.1 --modules vulnscan  # 5. cari vulnerability
python -m saber scan 10.10.14.1 --modules vulnscan,triage  # 6. ranking
python -m saber report --outdir ../saber-engagements/myclient/reports          # 7. laporan
```
