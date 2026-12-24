# Evofast Tunnel: wiki index

Katalog dokumentasi Evofast Tunnel. Wiki ini dilayani agent sesuai `AGENTS.md` (pola LLM-wiki: raw sources + wiki + schema).

## Status M0 (Windows-feasible)

Semua tahap M0 yang bisa dibuktikan di Windows selesai. M0.8 (macOS/Linux) deferred.

| Tahap | Status | Bukti |
|---|---|---|
| M0.0 git init + baseline | selesai | `4b6b6db` |
| M0.1 NSH mixed scaffold | selesai | `635a6c7`, `nsh check` + `nsh test` lolos |
| M0.2 cloudflared bundled + quick tunnel | selesai | `1405dee`, quick tunnel aktual PASS |
| M0.3 native tray + fallback | selesai | `d789bbb` |
| M0.4 process supervision | selesai | `4ccc4d2`, crash containment test lolos |
| M0.5 target identity + isolation | selesai | `c9286e6`, port-owner guard test lolos |
| M0.6 keychain secret storage | selesai | `b261758`, Credential Manager test lolos |
| M0.7 MCP stdio bridge | selesai | `abab919`, pipe forwarding test lolos |
| M0.8 cross-platform (macOS/Linux) | deferred | butuh mesin/CI target |
| M0.9 performance baseline | selesai | `da59b8e`, bridge 4.4 MB idle, cloudflared 38.6 MB idle |

## Status M1 (0.1.0-alpha, Windows)

| Fitur | Status | Bukti |
|---|---|---|
| Quick tunnel dari desktop (input port, URL, Live) | selesai | `7fab3dc`, live test lolos |
| Consent first-use publikasi | selesai | UI test + preferences.json |
| Stop / Stop all / Quit lifecycle | selesai | UI test + quit listener |
| Tray menu (Open, Stop all, Quit) | selesai | `d789bbb` + M1 tray wiring |
| English copy via i18n | selesai | `locales/en.yml` |

Belum: discovery otomatis, saved profiles, named tunnel, MCP end-to-end, email restriction, packaging.

## Status M2 (0.2.0-alpha, Windows)

| Fitur | Status | Bukti |
|---|---|---|
| Discovery lokal (HTTP/HTTPS, label framework best-effort) | selesai | `4e3ef4a`, test probe + live UI poll |
| Input manual port / IPv4 / IPv6 loopback | selesai | `4e3ef4a`, parse test + UI test |
| Beberapa tunnel aktif (limit 10) | selesai | M1 core + UI list |
| Saved profiles quick (URL baru tiap start) | selesai | `4e3ef4a`, persistence test + UI test |
| Tidak polling discovery saat UI tersembunyi | selesai | lifecycle guard di binding |
| Menyimpan profil = opt-in eksplisit | selesai | tombol Save profile |

Belum: named tunnel, MCP end-to-end, email restriction, packaging, macOS/Linux.

## Status M3 (0.3.0-beta, Windows)

| Fitur | Status | Bukti |
|---|---|---|
| Cloudflare connect (dialog OS + keychain) | selesai | `adee8f6`, mock API test + UI test |
| Provisioning named tunnel (tunnel, ingress, DNS, token) | selesai | `adee8f6`, mock provisioning test |
| Rollback kegagalan permanen | selesai | delete tunnel test |
| Journal transient + recovery tanpa create duplikat | selesai | recovery/adopt test |
| Delete permanently + cek ownership | selesai | delete test + foreign DNS test |
| Disconnect Cloudflare (stop named, hapus token, simpan resource) | selesai | core test |
| Deteksi ingress drift / token ditolak | selesai | phase `configurationChanged`, `tokenNeeded` |
| Pending verification + Retry verification | selesai | phase + UI |
| Live named (DNS/cert/connector Cloudflare nyata) | ditunda | butuh akun Cloudflare terkontrol |

Belum: MCP end-to-end, email restriction, packaging, macOS/Linux.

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
