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

## [2026-12-22] milestone | M0.3: native tray + fallback

`Tray.set` dengan icon, tooltip, menu (Open/Quit), dan `onClick` yang memfokuskan main window sebagai fallback control surface. Commit `d789bbb`.

## [2026-12-22] milestone | M0.4: process supervision (Windows Job Object)

`supervisor.rs`: child `cloudflared` di Job Object dengan `KILL_ON_JOB_CLOSE`. Test crash containment membuktikan hard kill parent membunuh child (tanpa orphan). Commit `4ccc4d2`.

## [2026-12-22] milestone | M0.5: target identity + origin guard

`target.rs`: resolusi owner port via `GetExtendedTcpTable`, identitas proses (pid + creation time + image path), dan `check_target` yang menolak forwarding bila target berubah. Test membuktikan proses berbeda di port yang sama terdeteksi sebagai `Changed`. Commit `c9286e6`.

## [2026-12-22] milestone | M0.6: keychain secret storage

`secrets.rs`: Windows Credential Manager (strict no-plaintext fallback), service `evofast-tunnel`. Secret module tidak terekspos ke TSX. Test roundtrip + absent. Commit `b261758`.

## [2026-12-22] milestone | M0.7: MCP stdio bridge

`crates/mcp-bridge` dengan binary `evofast-tunnel-mcp`. Stdio JSON-RPC, named-pipe IPC ke core, `ERR_APP_NOT_RUNNING` tanpa core/GUI. Test forwarding lewat pipe. Commit `abab919`.

## [2026-12-22] milestone | M0.9: performance baseline

Diukur pada Windows (release build):
- `evofast-tunnel-mcp.exe`: 249 KB, idle working set 4.4 MB, private 0.7 MB.
- `cloudflared.exe` 2026.12.2: 56 MB, idle working set 38.6 MB, private 66.2 MB.
- NSH desktop app idle belum diukur (butuh packaged app + GUI run).

Catatan: angka di atas adalah baseline aktual, bukan target. Target di architecture.md (idle <=80 MB, startup <=2s) belum diverifikasi penuh karena packaged desktop belum diukur.

## [2026-12-23] milestone | M1: quick tunnel dari desktop (0.1.0-alpha)

`crates/tunnel-core` dibuat (workspace crate independen NSH) dan menampung `supervisor`, `target`, `secrets` dari `ext/tunnel-native`, ditambah `engine` (resolusi cloudflared, argumen quick tunnel, parse URL log, probe route via ureq) dan `Engine` (state tunnel, `start_quick`, `stop`, `stop_all`, target guard saat Live).

`ext/tunnel-native` menjadi binding NSH tipis: module `Tunnel` (snapshot signal + poller 250 ms, startQuick, stop, stopAll, consent, engineAvailable). `App.tsx` menjadi main window nyata: input port, consent first-use, daftar active tunnels dengan phase label, Copy/Open/Stop, Stop all, tray menu dengan stop-all, quit menghentikan seluruh connector. Copy English lewat `locales/en.yml` (nsh/i18n).

Verifikasi: `nsh check` lolos, `nsh test` 1 passed (UI: validasi port, consent sekali, error jujur), `cargo test` tunnel-core 7 passed, live quick tunnel test (ignored) lolos: URL `*.trycloudflare.com` nyata, probe 200, fase Live, Stop. Catatan: hostname quick tunnel baru butuh ~8s sebelum DNS resolve; probe menunggu 8s dan mengulang tiap 2s. Commit `7fab3dc`.

## [2026-12-23] milestone | M2: discovery, input manual, beberapa tunnel, saved profiles (0.2.0-alpha)

`tunnel-core`: modul `endpoint` (parse port / `localhost:port` / `127.0.0.1:port` / `[::1]:port`, tolak remote/LAN/wildcard, origin + display), `discovery` (enumerasi listener loopback IPv4+IPv6 via `GetExtendedTcpTable`, probe HTTP/HTTPS, label framework best-effort dari header/body, lewati proses sendiri dan engine, tanpa polling saat UI tersembunyi), `store` (JSON atomik berversi), `target` mendukung IPv6 dan wildcard listener, `Engine` menyimpan hasil discovery dan saved profiles (`profiles.json`), `validate_quick` sebelum consent.

`ext/tunnel-native`: view apps/profiles, `start_target`, `start_profile`, `save_profile`, `delete_profile`, `validate_target`, `validate_profile`, discovery poll lifecycle-aware (background = berhenti). `App.tsx`: section Local apps dengan Refresh, input manual, Save profile, Active tunnels, Saved profiles dengan Start/Remove + konfirmasi. Copy English di `locales/en.yml`.

Verifikasi: `nsh check` lolos (tanpa warning), `nsh test` 1 passed (UI: validasi input, IPv4/IPv6, error jujur sebelum consent, save/list/remove profile), `cargo test` tunnel-core 18 passed (5x stabil), live quick tunnel regression lolos (URL nyata, Live, Stop). `nsh build` lolos. Commit `4e3ef4a`.

## [2026-12-24] milestone | M3: named tunnel, DNS, verifikasi, cleanup dan recovery (0.3.0-beta)

`tunnel-core`: `cf_api` (client Cloudflare REST terisolasi: verify token, list zona, `cfd_tunnel` create/find/adopt/delete, ingress remote PUT/GET, DNS CNAME, tunnel token, connections; error terklasifikasi auth/api/transient/not-found), `journal` (recovery journal di `operations/`, tanpa credential), `credential_prompt` (dialog credential OS native, token tidak pernah ke TSX), `supervisor` spawn dengan env (TUNNEL_TOKEN lewat env, bukan argv), `engine` named args + parse registrasi, `core` named profiles (profiles.json v2), `provision_named` step machine dengan rollback pada kegagalan permanen, journal untuk kegagalan transient + recovery tanpa create duplikat, `delete_named_permanently` dengan cek ownership, `remove_named`, `disconnect_cloudflare`, deteksi ingress drift dan penolakan token, pending verification + retry.

`ext/tunnel-native`: view named profile, status Cloudflare, operations, flag provisioning di core (thread worker tidak menyentuh signal NSH), `shutdown()` tanpa signal untuk quit. UI: Settings window (scene) untuk connect/disconnect Cloudflare, form custom domain, recovery rows; main window menampilkan named profile, phase baru, Retry verification, dan konfirmasi Delete permanently.

Verifikasi: `nsh check` lolos, `nsh test` 2 passed (UI), `cargo test` tunnel-core 25 unit + 5 named_tunnel integration (rollback, transient recovery tanpa create duplikat, delete, foreign DNS guard, adopt) lolos. Live named test (DNS/cert/connector Cloudflare nyata) ditunda ke release terkontrol. Commit `adee8f6`.
