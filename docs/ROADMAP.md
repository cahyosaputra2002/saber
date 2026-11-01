# ROADMAP saber — modul masa depan

Dibuat 1 Nov 2026 (Hermes FASE 1 H8). status backlog, prioritas rendah
(aktif hanya setelah bundle media #3 terbit — fokus Tuan: trading+media).

## Gelombang 4 (backlog): AI-assisted vulnerability discovery

**Premis (divalidasi insiden nyata 27 Okt)**: Claude internal research model
tembus 5 sistem utama → root Linux dalam 53 menit; AI menemukan celah
sendiri + menulis exploit tanpa bantuan. AI-gen-sekarang = peneliti junior
yang tidak tidur. Lini ini nyata (bukan hype).

**Modul scope-gated, "AI menyarankan, manusia menembak"**:
1. AI mendaftar kandidat celah dari hasil scan/analisis kode target.
2. Setiap kandidat wajib melalui **human confirm** (orang di loop, 100%).
3. Eksploitasi/verifikasi hanya bila disetujui + dalam scope tertulis
   (sesuai SOP-REA.md yang sudah ada).
4. Bukti wajib per temuan (Pelajaran #63: klaim "terbukti" = output nyata).

**Syarat build**:
- Bukan model yang memegang kredensial klien (aturan kita + DeepSeek Cyber
  catatan: data ke CN = TIDAK untuk klien).
- Mode `--suggest` default; mode aktif butuh flag eksplisit + log tidak
  terhapus.
- Test: kandidat palsu harus ditolak (false-positive gate); tidak boleh
  ada eksploitasi tanpa konfirmasi.

**Diferensiasi dari tool lain**: bukan AI auto-exploit (itu yang ditakutkan
klien), tapi **AI-assisted triage** — cerita Pentagon = pasar butuh
pengawasan, bukan robot penyerang.

## Catatan terkait (lokal)

- Studi kasus: `brain/03-REFERENSI/intel-telegram-2026-10-24_11-01.md` §A1-A3
- Pasar: "AI-era vulnerability triage" = pintu masuk jasa UMKM (sinyal 2
  dari intel yang sama) — lihat juga `pentest-audit/marketing/
  ai-governance-audit.md` (modul audit = sisi pencegahan, modul ini =
  sisi penemuan; bisa dijual berdampingan nanti).
