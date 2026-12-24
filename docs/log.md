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

## [2026-12-24] milestone | M4: AI integrations, MCP bridge, pairing, approval, audit (0.4.0-beta)

`tunnel-core`: modul `ai.rs` (state integrasi, pairing, scope `Selected apps` / `All eligible web apps`, target approval `Allow once` / `Allow always` / `Decline`, lease satu jam dengan expiry + `Renewal required`, emergency stop, pause setelah Stop all, revoke, audit lokal maksimal 100 entri / 7 hari, batas 5 tunnel AI dan 2 publikasi bersamaan, kode error `ERR_*`) dan `ipc.rs` (named pipe Windows dengan DACL current user, request line JSON: `hello`, `pair`, `pair_poll`, `ai_call`, `cancel`; koneksi ditangani sinkron per koneksi agar tidak deadlock baca/tulis pipe Windows). Pointer pairing non-rahasia per label client di `agents/<slug>.json`; token tetap di keychain (`agent-token:<id>`).

`crates/mcp-bridge`: stdio MCP JSON-RPC (`initialize`, `ping`, `tools/list`, `tools/call`, `notifications/cancelled`), lima tool disetujui (`list_ports`, `list_tunnels`, `create_tunnel`, `get_tunnel_status`, `stop_tunnel`), pairing otomatis saat initialize, pembacaan credential keychain lewat `credentialRef`, `--self-test`. `tools/call` berjalan di worker thread sehingga cancellation eksplisit terbaca.

`ext/tunnel-native`: view AI (management, integrations, allowed apps, pending pairings/approvals, renewals, audit), bridge path + `testBridgeConnection` (spawn bridge `--self-test`), command AI lengkap, `stopAll` menjadi Stop all user (pause AI), IPC server dimulai dari snapshot.

UI: `AI.tsx` (inbox request di main window, renewal card, activity list + Clear history, clock), `App.tsx` (badge via AI + expiry, Extend 1 hour, Renewal required + Approve/Decline, footer status AI + Activity, tray menu AI toggle + tooltip pending/paused), `Settings.tsx` (AI integrations: toggle, pause/resume note, scope select, allowed apps + remove, revoke dengan konfirmasi, Connect another agent dengan config per client + Copy + Test connection, audit). Copy English di `locales/en.yml`.

Verifikasi: `nsh check` lolos, `nsh test` 3 passed (AI off footer, Settings AI, Connect another agent guide), `cargo test` tunnel-core 25 unit + 8 `ai_contract` + 5 `named_tunnel` lolos, `cargo test` mcp-bridge 3 unit + 4 integration lolos (termasuk e2e core pipe: pairing, list_tunnels, revoke, dan tanpa core `ERR_APP_NOT_RUNNING`). Catatan: live `cloudflared` AI tunnel belum diuji di test ini (skip-engine hook); pairing + approval + lease memakai web app harness proses anak nyata.

## [2026-12-24] milestone | M5: email restriction, privasi/diagnostics, persiapan distribusi (0.5.0-beta)

`tunnel-core`: modul `mail` (parsing/normalisasi rule `--allowed-mail` persis batas cloudflared: 100 rule, 320 byte, alamat exact atau `*@domain`, ASCII/punycode; redaksi email sebelum log), modul `logs` (log connector dengan rotasi file 2 MB, cap total 10 MB, redaksi sebelum disimpan, preview diagnostics tanpa credential/email/path pribadi, Clear logs), `engine::quick_args_with_mail` (setiap rule sebagai argumen `--allowed-mail` terpisah), `engine::restore_source_for`/`bundled_source` + working copy di `<data dir>/engine/` (`Restore bundled engine` tidak pernah menyalin file ke dirinya sendiri), `Engine::start_quick_with_mail` (menolak mencampur rute publik dan email-restricted pada app yang sama; dedup hanya mode sama), saved profile opt-in `email_restricted` dengan daftar email hanya di keychain (`profile-emails:<id>`), `start_profile` menolak bila daftar tidak terbaca (tanpa downgrade publik), AI `create_tunnel` menolak target yang sedang restricted manual (`ERR_ACCESS_CONFLICT`), `reset_local_data` (blokir publikasi, stop connector, cabut AI, hapus credential yang bisa diakses, hapus preferences/profiles/audit/logs/agents, pertahankan recovery journal dan laporkan jumlahnya), preferensi `launchAtLogin`, `globalShortcut`, `theme`, `closeToTray`, `updateCheckEnabled`, `lastUpdateCheckMs`, `prepare_diagnostics`/`connector_log`/`clear_connector_logs`.

`ext/tunnel-native`: view `GeneralView` + `DiagnosticsView` dalam snapshot, `TunnelView.emailRestricted`, `ProfileView.emailRestricted`/`emailsReady`, command `validateMails`, `startQuickMail`, `startTargetMail`, `saveProfileMail`, `setProfileEmails`, `clearProfileEmails`, `setLaunchAtLogin`, `setCloseToTray`, `setTheme`, `setGlobalShortcut`, `setUpdateCheckEnabled`, `noteUpdateCheck`, `prepareDiagnostics(appVersion)`, `clearDiagnosticsPreview`, `clearConnectorLogs`, `restoreBundledEngine`, `resetLocalData`.

UI: `theme.ts` (apply theme di luar reactive run), `App.tsx` (checkbox `Restrict access by email (Cloudflare OTP)` + input daftar email dengan error actionable sebelum lookup target, badge `Live · Email restricted`, badge `Restricted`/`Email list missing` di Saved profiles, tray popover 360x480 dengan daftar tunnel ringkas + Stop all + AI switch, banner update tersedia, hidden title bar tidak diubah, close-to-tray preference), `Settings.tsx` (General: launch at login lewat `Application.setLaunchAtLogin`, close to tray, theme, global shortcut lewat `GlobalShortcut.register` dengan pesan konflik; Privacy & data: ukuran log, Clear logs, Reset local data dengan konfirmasi + urutan clear OS registrations dulu, re-enter emails untuk restricted profiles; About & diagnostics: versi app/engine, Check for updates manual/otomatis opt-in maksimal sekali per 24 jam mode notifikasi, Copy diagnostics dengan preview + redaksi, Restore bundled engine, daftar connector logs), `locales/en.yml` (+~90 string English).

Verifikasi: `nsh check` lolos, `nsh build` lolos, `nsh test` 5 passed (termasuk email-restricted empty-list refusal dan General/Privacy/About + diagnostics preview), `cargo test` tunnel-core 43 unit + 8 ai_contract + 5 mail_restriction + 2 engine_restore lolos (ai_contract diserialisasi dengan mutex karena Credential Manager paralel flaky), live `email_restricted_quick_tunnel_goes_live` lolos (cloudflared 2026.12.2, URL trycloudflare, route publik tidak menyajikan app langsung). Catatan: `nsh package --target windows` belum selesai dalam batas 300s di mesin ini (build release runner), packaging artifact + CI belum dibuat.

## [2026-12-24] milestone | M6: cross-platform core, packaging, CI/release, 1.0.0-rc.1

`tunnel-core` (Unix targets, verified on Linux in WSL):
- `supervisor.rs`: Unix supervision with a `/bin/sh` lifeline guard. The child runs in its own session (`setsid`) and process group; the guard holds the read end of a stdin pipe kept open by the app, and on EOF kills the group (TERM, then KILL after 1 s). Linux also sets `PR_SET_PDEATHSIG=SIGKILL`. `terminate` kills the process group; `process_is_alive` uses `kill(pid, 0)`. Test `hard_kill_of_parent_kills_child_in_group` proves crash containment on Linux.
- `target.rs`: Linux `/proc/net/tcp{,6}` + `/proc/<pid>/fd` listener ownership and `/proc/<pid>/exe` + `stat` starttime identity; macOS `lsof`/`ps` equivalent.
- `secrets.rs`: Unix keychain via `keyring` (macOS Keychain, Linux Secret Service through D-Bus), strict no-plaintext. Dev builds use service `evofast-tunnel-dev`. Debug-only test store (`EVOFAST_TUNNEL_TEST_SECRETS=memory`) for headless CI; release builds always use the OS keychain.
- `ipc.rs`: Unix domain socket server/client (per-user 0700 directory, socket 0600, stale-socket cleanup, single-core guard). Bridge `ipc.rs` implements the same envelope unwrapping as Windows.
- `credential_prompt.rs`: macOS `osascript` hidden-answer dialog; Linux `zenity --password` or `kdialog --password`.
- `engine.rs`: restore sets 0755 on Unix; packaged release seeds a working engine copy in the data dir from the pristine `resources/` asset on startup, so `Restore bundled engine` has a separate source.
- `core.rs`: update check against the GitHub Releases feed (`check_for_update`, stable-only for stable builds, prereleases for beta builds, drafts ignored; pure `check_update_at` for tests). Version `1.0.0-rc.1`, build 6.

`mcp-bridge`: Unix socket transport, Unix keychain reader, platform-neutral tests; e2e cross-process credential test skips honestly when no OS keychain is present. `ext/tunnel-native`: dev data dir `<data dir>-dev`, `Tunnel.checkForUpdate`, `Tunnel.dismissUpdate`, diagnostics view fields for the update banner; UI banner and Settings use the core feed instead of `nsh/updater` (no download/install, notification only); Settings shows open-source licenses.

Packaging: `scripts/fetch-cloudflared.mjs` pins all five cloudflared 2026.12.2 assets (sha256 verified, darwin `.tgz` extracted); `scripts/package.mjs` runs `nsh package`, adds `resources/cloudflared[.exe]` and the release `evofast-tunnel-mcp[.exe]`, rebuilds zip/tar.gz, compiles Inno Setup 6 installer on Windows, ad-hoc signs macOS when `codesign` exists, writes `SHA256SUMS.txt`. CI (`.github/workflows/ci.yml`) runs rust + app jobs on Windows, Ubuntu 24.04, macOS with `native-shell/setup-nsh@v1`; release workflow builds all three targets, attests provenance, publishes a GitHub release (prerelease for `-` tags). `LICENSE` (MIT) and `THIRD_PARTY_NOTICES.md` added.

Verification: Windows — `nsh check`, `nsh test` 5 passed, `cargo test` tunnel-core 45 unit + 8 ai_contract + 5 mail_restriction + 2 engine_restore + 5 named_tunnel, mcp-bridge 3 unit + 4 integration; packaged Windows app launched, seeded `engine/cloudflared.exe` into app data, and packaged `evofast-tunnel-mcp.exe --self-test` answered "Connection to Evofast Tunnel succeeded"; `.nsh/out-pkg/` has `tunnel/`, `tunnel.zip` (41.7 MB, includes engine + bridge), `tunnel-setup.exe` (18.2 MB, Inno Setup), `SHA256SUMS.txt`. Linux (WSL Ubuntu 24.04) — tunnel-core 37 unit + 8 ai_contract + 5 mail_restriction + 2 engine_restore + 5 named_tunnel passed; mcp-bridge 4 integration passed; `supervisor` crash-containment test passed. macOS not run (no Mac available).
