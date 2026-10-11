# Cara Pakai Saber — Versi Singkat

Panduan cepat. Untuk referensi lengkap: `docs/reference.md`.

## Persiapan (sekali saja)

Buka terminal (PowerShell/CMD/Git Bash), lalu:

```powershell
cd C:\Users\cayos\Documents\project\saber
.venv\Scripts\python.exe --version
```

Harus keluar `Python 3.14.3`. Kalau error, folder salah.

Semua command di bawah ditulis lengkap dengan `.venv\Scripts\python.exe -m saber`.

## 5 Command

| Command | Ngapain | Kirim traffic?
|---|---|---|
| `init` | Bikin `scope.yaml` (daftar target sah) | Tidak
| `check <target>` | Cek apakah target boleh diserang | Tidak
| `guardrail-report` | Lihat pengaturan pengaman | Tidak
| `scan <target>` | Jalankan modul (recon/vulnscan/triage/exploit) | **Ya**
| `report` | Bikin laporan Markdown + JSON | Tidak

## Urutan pakai

```powershell
# 1. Bikin scope (sekali per engagement)
.venv\Scripts\python.exe -m saber init --scope-file scope.yaml

# 2. Edit scope.yaml — isi allow dengan target milik sendiri

# 3. Verifikasi target (TANPA traffic)
.venv\Scripts\python.exe -m saber check 192.168.100.1 --scope-file scope.yaml

# 4. Lihat apa yang akan dilakukan (TANPA traffic)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file scope.yaml --modules recon --dry-run

# 5. Recon — paling aman (passive)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file scope.yaml --modules recon --no-dry-run

# 6. Vulnscan — cari celah (active, butuh nuclei)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file scope.yaml --modules vulnscan --no-dry-run

# 7. Ranking findings (passive, pakai LLM kalau ada)
.venv\Scripts\python.exe -m saber scan 192.168.100.1 --scope-file scope.yaml --modules triage

# 8. Laporan
.venv\Scripts\python.exe -m saber report --scope-file scope.yaml --outdir reports
```

Ganti `192.168.100.1` dengan target Tuan.

## 4 Modul

| Modul | Risk | Kegunaan | Butuh
|---|---|---|---|
| `recon` | passive | Port + service + subdomain | -
| `vulnscan` | active | Scan celah via nuclei | `tools/nuclei.exe` (sudah ada)
| `triage` | passive | Ranking findings | LLM endpoint (opsional)
| `exploit` | exploit | Metasploit via msfrpcd | msfrpcd di WSL2

Gabungkan dengan koma: `--modules recon,vulnscan,triage`.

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
| `exit code 2` di `report` | `saber.db` belum ada | Jalankan `scan` dulu
| Test gagal `PermissionError` | tmpdir Windows diproteksi | `--basetemp=.pytest_tmp`

## Cek kesehatan tool

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q --basetemp=.pytest_tmp
```

Harus 112 passed. Kalau ada yang gagal, **jangan pakai Saber** — baca `tests/` dulu.
