# AGENTS.md: Evofast Tunnel wiki schema

Schema ini mendefinisikan struktur dokumentasi Evofast Tunnel dan cara agent memelihara wiki. Mengikuti pola LLM-wiki: raw sources (immutable) + wiki (dipelihara agent) + schema (file ini).

## Raw sources (jangan diubah tanpa keputusan eksplisit)

Keputusan produk dan engineering ada di tiga spec di root repo. Perlakukan sebagai source of truth; wiki merangkum dan menautkan, bukan menggantikan.

- `system.md`: strategi produk, persona, scope v1, model bisnis, platform, roadmap, biaya.
- `architecture.md`: arsitektur Rust/NSH, state machine, provisioning Cloudflare, keamanan, acceptance, M0.
- `design.md`: UX, information architecture, alur, state, microcopy, aksesibilitas.

Aturan: spec adalah hasil interview 119 keputusan yang disetujui user. Jangan mengubah isinya tanpa persetujuan user. Wiki boleh merujuk dan merangkum, tidak menimpa.

## Wiki layer (`docs/`)

- `docs/index.md`: katalog semua halaman, dikelompokkan per kategori. Perbarui setiap ada halaman baru atau perubahan besar.
- `docs/log.md`: rekaman kronologis append-only. Setiap entry diawali `## [YYYY-MM-DD] <tipe> | <judul>`. Tipe: `decision`, `milestone`, `interview`, `spec`.

Wiki adalah artefak yang terus bertambah. Cross-reference sudah ada di halaman; kontradiksi sudah ditandai; sintesis mencerminkan semua source yang sudah dibaca.

## Operations

**Ingest.** Saat ada source baru (keputusan, riset, milestone), agent membaca source, menulis/memperbarui halaman wiki terkait, memperbarui `index.md`, dan menambah entry ke `log.md`. Satu source bisa menyentuh beberapa halaman.

**Query.** Saat agent menjawab pertanyaan, ia membaca `index.md` dulu untuk menemukan halaman relevan, lalu halaman itu. Jawaban baik bisa disimpan kembali sebagai halaman wiki.

**Lint.** Sesekali periksa kesehatan wiki: kontradiksi antar halaman, klaim basi, halaman yatim tanpa inbound link, konsep penting tanpa halaman sendiri, cross-reference hilang.

## Konvensi

- Bahasa penjelasan: Bahasa Indonesia. istilah teknis tetap English.
- UI produk: English-only untuk v1 (lihat `system.md`).
- Tanpa em dash dalam copy yang agent tulis (antislop R-02).
- Nomor keputusan interview (Q1-Q119) adalah referensi stabil; jangan renumber.
- Angka performa/limit adalah target engineering sampai diukur (lihat `architecture.md`).

## Status saat ini

- Spec: v0.2 (konsolidasi 119 keputusan, 2026-12-22).
- M0: M0.0-M0.2 selesai (scaffold NSH mixed, cloudflared 2026.12.2 bundled, quick tunnel terbukti). Lanjut M0.3+.
