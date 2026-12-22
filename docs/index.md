# Evofast Tunnel: wiki index

Katalog dokumentasi Evofast Tunnel. Wiki ini dilayola agent sesuai `AGENTS.md` (pola LLM-wiki: raw sources + wiki + schema).

## Raw sources (spec: source of truth)

Spec hasil interview 119 keputusan yang disetujui user. Jangan diubah tanpa persetujuan user.

| File | Isi |
|---|---|
| [system.md](../system.md) | Strategi produk, persona, scope v1, model bisnis, platform, roadmap, biaya. |
| [architecture.md](../architecture.md) | Arsitektur Rust/NSH, state machine, provisioning Cloudflare, keamanan, acceptance, M0. |
| [design.md](../design.md) | UX, information architecture, alur, state, microcopy, aksesibilitas. |

## Wiki

| File | Isi |
|---|---|
| [log.md](log.md) | Rekaman kronologis append-only (tipe: interview, spec, milestone, decision). |

## Cara baca

- Mulai dari [log.md](log.md) untuk riwayat dan konteks terbaru.
- Rujuk `system.md` / `architecture.md` / `design.md` untuk keputusan authoritative.
- Keputusan interview direferensikan sebagai Q1-Q119 (stabil, jangan renumber).
