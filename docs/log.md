# Evofast Tunnel: wiki log

Rekaman kronologis append-only. Format entry: `## [YYYY-MM-DD] <tipe> | <judul>`. Tipe: `interview`, `spec`, `milestone`, `decision`.

## [2026-12-22] interview | Enam round grilling, 119 keputusan (Q1-Q119)

Interview terstruktur Evofast Tunnel. Enam round, semua keputusan disetujui user. Mencakup positioning produk, arsitektur Rust/NSH, lifecycle tunnel, MCP ownership, Cloudflare provisioning, distribusi zero-cost, dan acceptance criteria.

## [2026-12-22] spec | Konsolidasi spec v0.2

Tiga spec dikonsolidasi ke v0.2 dari 119 keputusan. `system.md` (produk), `architecture.md` (teknis), `design.md` (UX). Commit `4b6b6db`.

## [2026-12-22] milestone | M0.0: git init + baseline spec

Repo git diinisialisasi (branch `main`). Baseline commit tiga spec v0.2.

## [2026-12-22] milestone | NSH CLI 0.9.0 → 0.10.1

`nsh upgrade` ke 0.10.1 (b799cb0). Pin `0.10.x` sesuai spec terpenuhi.

## [2026-12-22] milestone | M0.1: scaffold NSH mixed

`nsh init --template mixed`. Native crate `ext/tunnel-native/`. `nsh check` dan `nsh test` (headless) lolos. Commit `635a6c7`.

## [2026-12-22] milestone | Skills project terpasang

`mcp-builder` (Anthropic), `nsh` (resmi longbridge), `rust-best-practices` (Apollo). Project-level di `.agents/skills/`. Commit `d359e2f`.

## [2026-12-22] milestone | M0.2: cloudflared bundled + quick tunnel terbukti

`cloudflared` 2026.12.2 diunduh + SHA-256 diverifikasi. `scripts/fetch-cloudflared.mjs` dibuat. Quick tunnel aktual berhasil (URL trycloudflare.com, connectivity pre-check PASS). Commit `1405dee`.
