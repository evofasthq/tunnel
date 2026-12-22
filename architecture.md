# Evofast Tunnel: arsitektur teknis

> Planning Specification v0.2 · 2026-12-22 · Keputusan teknis untuk v1. Kemampuan NSH, IPC, supervision, dan engine masih perlu dibuktikan lewat M0; lihat [gate feasibility](#9-validasi-dan-acceptance).

Dokumen ini menetapkan batasan komponen, kontrak state, urutan provisioning, penyimpanan, dan cara pengujian. [Spesifikasi produk](system.md) menetapkan scope dan biaya. [Desain](design.md) menetapkan perilaku antarmuka. Setiap angka di sini adalah target engineering sampai diukur, bukan hasil benchmark.

## 1. Prinsip arsitektur

1. **Rust core adalah satu-satunya pemilik kebenaran.** Lifecycle, state, operasi jaringan, secret, dan keputusan otorisasi berjalan di Rust. TSX hanya merender state dan mengirim command. UI tidak menyentuh process, network, atau secret secara langsung.
2. **Satu instance desktop per OS user.** Peluncuran kedua memfokuskan window yang sudah ada. Banyak bridge MCP stdio boleh terhubung bersamaan.
3. **Dua executable, satu engine.** `evofast-tunnel` adalah desktop dan state owner. `evofast-tunnel-mcp` adalah adapter stdio tipis tanpa engine sendiri. `cloudflared` resmi dibundel sebagai child process.
4. **Komunikasi lokal lewat native IPC.** Named Pipe di Windows, Unix Domain Socket di macOS dan Linux. Tidak ada HTTP server loopback untuk MCP dan tidak ada remote MCP server di v1.
5. **State management event-driven.** UI dan MCP mengirim command ke satu command handler. Event dari proses, timer, dan OS masuk ke owner yang sama. UI membaca snapshot, bukan merekonstruksi state dari riwayat event.
6. **Rust core independen dari NSH.** Logika bisnis tidak boleh mengimpor NSH. Integrasi NSH hanya di layer native. Ini menjaga exit strategy jika framework UI harus diganti.
7. **Nol biaya operasional.** Tidak ada backend, database, server update, telemetry, atau layanan berbayar. Distribusi lewat GitHub Releases dengan free-tier CI.

```mermaid
flowchart LR
    UI[NSH Desktop UI] --> CMD[Command handler]
    TRAY[Native Tray] --> CMD
    BR[Rust MCP Bridge] -->|Named Pipe / UDS| CMD
    TIMER[Timer dan event OS] --> EVT[State owner]
    PROC[Event engine] --> EVT
    CMD --> POLICY[Otorisasi dan transisi]
    EVT --> POLICY
    POLICY --> STATE[Canonical state]
    STATE --> SNAP[Snapshot dan update]
    SNAP --> UI
    SNAP --> BR
    STATE --> MANAGER[Tunnel manager]
    MANAGER --> SUP[Process supervisor]
    SUP --> ENG[cloudflared bundled]
    POLICY --> CF[Cloudflare API client]
    STATE --> STORE[Penyimpanan lokal]
    POLICY --> KEY[Secure storage OS]
```

## 2. Struktur repository

```
evofast-tunnel/
├── nsh.json                          # manifest: id, capabilities, quitMode, dependencies
├── nsh.lock                         # versi NSH di-pin, di-commit
├── src/                             # TSX UI
│   ├── App.tsx                      # root, mount, window declaration
│   ├── Tray.tsx                    # tray, popover, menu
│   ├── components/                  # tombol, baris tunnel, status, dialog
│   ├── pages/                       # Tunnels, Settings, Onboarding, AIConnect
│   └── locales/en.ts               # i18n dari hari pertama
├── crates/
│   ├── tunnel-core/                 # logika bisnis, otorisasi, Cloudflare, supervision, persistence
│   ├── tunnel-protocol/             # kontrak IPC, tipe, dan kode error bersama
│   └── mcp-bridge/                  # adapter MCP stdio, tanpa UI
├── ext/
│   └── tunnel-native/               # integrasi NSH: native events, command binding, tray
├── resources/                       # binary cloudflared per target + checksum
├── scripts/
│   └── fetch-cloudflared.mjs         # download resmi + verifikasi SHA-256
├── tests/                           # unit, integration, contract
├── .github/workflows/               # ci.yml, release.yml
├── Cargo.toml                      # workspace
├── Cargo.lock
├── architecture.md
├── system.md
└── design.md
```

## 3. Batasan modul

| Modul | Tanggung jawab | Batasan |
|---|---|---|
| `tunnel-core` | Command handler, state owner, policy otorisasi, tunnel manager, Cloudflare API client, supervisor, persistence, audit, expiry | Tidak mengimpor NSH. Semua mutasi remote lewat operasi yang tercatat. |
| `tunnel-protocol` | Tipe command, event, hasil structured, dan kode error | Tidak berisi logika. Sumber kontrak untuk TSX dan bridge. |
| `mcp-bridge` | Terjemahkan MCP stdio ke IPC, pairing handshake, forward hasil | Tidak menyimpan profile, tidak spawn engine, tidak mengelola Cloudflare sendiri. |
| `ext/tunnel-native` | Binding NSH: tray, window, signal, native credential dialog, launch-at-login, global shortcut | Tipis. Tidak mengambil keputusan bisnis. |
| `src/` | Rendering dan interaksi | Tidak memanggil API Cloudflare, tidak spawn process, tidak membaca secret. |
| `cloudflared` | Koneksi tunnel ke edge | Versi di-pin bersama aplikasi. Tidak auto-update. |

Interface TSX ke Rust hanya command dan snapshot. Tidak ada API `get_token` untuk TSX. Secret hanya pernah berada di dalam proses Rust, dikirim ke Cloudflare lewat HTTPS, dan disimpan di secure storage OS.

## 4. State dan identitas target

### State machine publikasi

Diagram berikut menunjukkan transisi utama. Implementasi wajib menerima Stop, cancellation, dan revoke dari seluruh state aktif yang relevan.

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> Starting: Start
    Starting --> Verifying: Connector siap
    Starting --> Failed: Error permanen
    Verifying --> Live: Verifikasi lolos
    Verifying --> Pending: Menunggu route
    Pending --> Verifying: Retry
    Live --> Reconnecting: Koneksi putus
    Reconnecting --> Verifying: Terhubung kembali
    Live --> Suspended: Target tidak tersedia
    Suspended --> Verifying: Target sama kembali dalam 5 menit
    Suspended --> ReviewRequired: Identitas berubah atau tidak pasti
    ReviewRequired --> Starting: Persetujuan user
    Live --> Stopping: Stop, expiry, atau revoke
    Stopping --> Stopped: Cleanup selesai
    Failed --> Starting: Retry
```

Rust core menyimpan lifecycle, connector health, origin availability, route verification, authorization, dan expiry sebagai dimensi terpisah. Jangan menggabungkan semuanya menjadi satu enum. UI hanya menampilkan status paling relevan beserta aksi berikutnya.

### Definisi `Live`

Status `Live` mensyaratkan: publikasi masih diizinkan, connector terhubung, target lokal tersedia dengan identitas valid, dan route publik punya bukti verifikasi sesuai. Untuk tunnel email-restricted, halaman autentikasi Cloudflare adalah perilaku normal dan bukan kegagalan. Aplikasi tidak memasukkan OTP milik penerima.

Status code aplikasi bukan dasar rollback. Webhook bisa sah mengembalikan 404 atau 405 untuk `GET /`. 403 bisa berasal dari origin maupun edge, jadi status code saja tidak selalu membuktikan penyebab.

### Identitas aplikasi lokal

Persetujuan berlaku untuk aplikasi yang dimaksud, bukan nomor port. Identitas mempertimbangkan working directory project, runtime dan aplikasi, endpoint yang sudah divalidasi, instance proses selama publikasi aktif, dan persetujuan sebelumnya.

| Kondisi | Keputusan |
|---|---|
| Dev server restart untuk project yang sama dan identitas terbukti | Lanjut sesuai policy |
| Port sama, project berbeda | Persetujuan baru |
| Project dipindah ke direktori lain | Review ulang |
| PID berubah tetapi project tervalidasi | Tidak otomatis dianggap project berbeda |
| Identitas tidak cukup | Tidak boleh publish otomatis |

Discovery berjalan saat UI aktif atau permintaan MCP yang diizinkan. Supervisi target aktif berjalan terpisah selama publikasi, termasuk saat window tertutup. Sleep dan wake memicu validasi ulang sebelum publikasi dilanjutkan. Polling tidak menjamin tidak pernah ada request yang masuk ke proses pengganti; M0 harus membuktikan mekanisme isolasi target, termasuk [opsi local origin guard](#10-feasibility-dan-risiko).

### Timeout dan batas waktu

| Operasi | Nilai awal |
|---|---:|
| Pemeriksaan availability origin lokal | 3 detik |
| Cloudflare API per request | 15 detik |
| Menunggu quick tunnel mendapat URL | 30 detik |
| Verifikasi route awal | 15 detik |
| Backoff reconnect | 1-30 detik dengan jitter |
| Pending named route sebelum meminta perhatian user | 30 menit |
| Grace period target yang hilang | 5 menit |
| Graceful shutdown aplikasi | 5 detik |
| Approval pairing | 2 menit |

Timeout bukan bukti mutasi remote gagal. Retry otomatis hanya untuk operasi yang aman diulang. Named provisioning yang belum pasti masuk recovery, bukan membuat resource baru.

### Publication lease AI

Lease satu jam terikat pada registration dan identitas target. URL baru, reconnect, retry, atau restart desktop tidak mengatur ulang batas. Hanya user lewat GUI yang dapat memperpanjang atau menyetujui sesi publikasi berikutnya. Sleep tidak memperpanjang. Setelah wake, validasi expiry sebelum reconnect. Perubahan jam yang mencurigakan tidak boleh memperpanjang izin secara otomatis. Tunnel yang kedaluwarsa butuh publikasi baru dan menandai target `Renewal required` untuk integrasi terkait.

## 5. MCP contract

### Tool yang disetujui

| Tool | Fungsi | Akses |
|---|---|---|
| `list_ports` | Target web lokal yang diizinkan | Hanya target dalam scope registration |
| `list_tunnels` | Tunnel milik integrasi | Tidak membocorkan tunnel user atau integrasi lain |
| `create_tunnel` | Quick tunnel publik | Target dalam scope, tidak bertentangan dengan kebijakan akses aktif |
| `get_tunnel_status` | Status per tunnel ID | Tunnel milik integrasi |
| `stop_tunnel` | Hentikan tunnel milik integrasi | Tidak mengubah expiry, scope, atau kebijakan akses |

### Kode error domain

| Kode | Arti |
|---|---|
| `ERR_DISABLED` | AI management dimatikan |
| `ERR_NOT_AUTHORIZED` | Registration belum diizinkan atau sudah dicabut |
| `ERR_TARGET_NOT_ALLOWED` | Target di luar scope |
| `ERR_TARGET_CHANGED` | Identitas aplikasi berubah |
| `ERR_TARGET_UNAVAILABLE` | Aplikasi lokal tidak tersedia |
| `ERR_ACCESS_CONFLICT` | Bertentangan dengan kebijakan akses aktif |
| `ERR_APP_NOT_RUNNING` | Desktop tidak dapat dijalankan sesuai kebijakan |
| `ERR_ENGINE_UNAVAILABLE` | Engine tidak tersedia |
| `ERR_LIMIT_REACHED` | Batas resource tercapai |

Hasil memakai structured data dan representasi teks. Route yang belum terverifikasi dikembalikan sebagai `pending` dengan tunnel ID, bukan `live` dengan URL. Kesalahan operasi dikembalikan sebagai tool execution error yang actionable.

### Idempotensi, cancellation, dan scope

- Permintaan identik dari registration yang sama ke target aktif yang sama mengembalikan tunnel yang sudah ada.
- Permintaan bersamaan digabung menjadi satu operasi publikasi.
- Retry tidak memperpanjang expiry.
- Tidak memakai tunnel milik user atau registration lain sebagai hasil dedup.
- `stop_tunnel` yang diulang pada tunnel sendiri yang sudah berhenti memberi hasil konsisten.
- Cancellation eksplisit sebelum selesai membatalkan dan membersihkan operasi.
- Bridge terputus saat operasi belum selesai tanpa pemohon aktif lain membatalkan publikasi.
- Sesi MCP berakhir setelah tunnel berhasil dibuat memertahankan sampai expiry.
- Cancellation terlambat setelah operasi selesai tidak menghentikan tunnel secara ambigu.
- AI management OFF membatalkan operasi berjalan dan menghentikan seluruh tunnel AI.
- Revoke registration membatalkan operasi milik registration itu.
- Perubahan scope langsung memengaruhi tunnel yang sedang berjalan: target yang tidak lagi diizinkan dihentikan.

### Pairing dan registration

Setiap registration punya integration ID, nama tampilan, waktu pembuatan, scope, referensi credential, aktivitas terakhir, dan status revoke. Label client bukan bukti identitas. Mekanisme pairing membuktikan kepemilikan registration, bukan mempercayai nama atau ID publik saja.

- Default scope: `Selected apps`. Target baru diminta lewat GUI: `Allow once`, `Always allow this app`, atau `Decline`. Approval kedaluwarsa tidak bisa dipakai ulang.
- `All eligible web apps` adalah opt-in eksplisit dan tetap tunduk pada kebijakan target.
- Evofast tidak mengedit file konfigurasi client secara otomatis. Guided setup menampilkan konfigurasi per OS dengan absolute path executable, lalu `Test connection` yang membuktikan koneksi.
- Kompatibilitas target MCP `2025-11-25` dan `2026-07-28`. Adapter protokol terpisah dari logika bisnis.

### Audit

Audit lokal mencatat maksimal 100 aktivitas terakhir selama maksimal 7 hari. Isi: waktu, registration, nama tool, target, hasil, dan alasan penolakan. Audit juga mencatat perubahan trust, penghentian otomatis, dan pause. Audit tidak menyimpan credential, raw request body, full command line, atau alamat email penerima. `Clear history` tersedia dan tidak me-reset izin, pause, atau expiry.

## 6. Cloudflare dan recovery

### Onboarding credential

Metode utama v1 adalah User API Token lewat [template URL](https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/) yang membuka form token dengan permission terisi. Satu koneksi Cloudflare aktif; user memilih satu account dan boleh mengelola banyak zone dan profile. Mengganti account tidak menghapus profile account sebelumnya.

- Tidak meminta Global API Key atau password Cloudflare.
- Tidak mewajibkan akses seluruh account dan zone.
- Validasi token membuktikan validity dan expiry, bukan semua permission yang dibutuhkan.
- Input token lewat native credential dialog milik Rust. TSX tidak pernah menerima nilai token.

### Urutan provisioning named tunnel

```mermaid
sequenceDiagram
    participant UI as UI atau MCP
    participant C as tunnel-core
    participant CF as Cloudflare API
    participant K as Secure storage
    participant E as cloudflared

    UI->>C: create_profile(zone, hostname, target)
    C->>C: validasi token, hostname, target
    C->>CF: POST /accounts/{id}/cfd_tunnel
    CF-->>C: tunnel_id
    C->>CF: PUT /accounts/{id}/cfd_tunnel/{tunnel_id}/configurations
    C->>CF: POST /zones/{zone}/dns_records (CNAME, proxied)
    C->>CF: GET /accounts/{id}/cfd_tunnel/{tunnel_id}/token
    CF-->>C: tunnel_token
    C->>K: simpan tunnel_token
    C->>E: run --token
    E->>CF: connect
    C->>CF: verify_route(host)
```

Ingress wajib dipetakan ke target lokal dan memuat catch-all rule di akhir. DNS dan connector punya umur independen. Istilah resource resmi adalah `cfd_tunnel`.

### Klasifikasi kegagalan

| Kondisi | Kebijakan |
|---|---|
| Token tidak valid sebelum provisioning | Hentikan sebelum mutasi |
| Hostname collision | Tolak |
| Konfigurasi ingress gagal permanen | Rollback resource baru |
| DNS creation gagal permanen | Rollback resource baru |
| DNS propagation berlangsung | Pending verification |
| Sertifikat belum tersedia | Pending verification |
| Internet user terputus | Pause dan retry |
| Origin mengembalikan respons aplikasi | Tampilkan hasil pemeriksaan |
| Cleanup gagal | Needs attention |

Rollback hanya membersihkan resource baru milik operasi itu. Operasi yang belum pasti tidak boleh mengulang mutasi remote secara membabi buta.

### Recovery journal

Setiap operasi provisioning dan deletion menyimpan journal lokal tanpa credential: operation ID, profile ID, Cloudflare resource ID yang berhasil dibuat, langkah terakhir yang selesai, dan status cleanup. Setelah restart, aplikasi menawarkan pemulihan atau pembersihan resource yang terbukti dibuat operasi itu. Journal untuk operasi dengan resource outstanding tidak boleh dihapus oleh reset lokal tanpa peringatan risiko kehilangan data recovery.

### Otoritas dan perubahan eksternal

Remotely-managed tunnel menjadi kandidat utama dengan feasibility gate. Admin Cloudflare account adalah bagian dari trust boundary. Jangan mengandalkan polling konfigurasi sebagai satu-satunya perlindungan.

Jika ditemukan perubahan yang relevan dari luar Evofast: tampilkan `Configuration changed`, jangan menimpa DNS atau ingress otomatis, jangan menghapus resource yang kepemilikannya tidak lagi pasti, dan hentikan atau cegah publikasi ketika perubahan membuat tujuan aktual tidak sesuai otorisasi lokal. Named tunnel yang dikelola Evofast bersifat eksklusif: tidak ada import tunnel existing, tidak ada replica tambahan.

Named tunnel berhenti sementara jika jaminan otorisasi tidak dapat dipertahankan, misalnya remote ingress berubah dan tidak sesuai. Network timeout saja tidak menghentikan pekerjaan user. Disconnect dari Evofast tidak sama dengan mencabut API token dari dashboard Cloudflare.

### Resource lifecycle

| Tindakan | Connector lokal | Profile lokal | Resource Cloudflare |
|---|---|---|---|
| Stop | Dihentikan | Dipertahankan | Dipertahankan |
| Quit | Dihentikan | Dipertahankan | Dipertahankan |
| Disconnect Cloudflare | Dihentikan | Token needed | Dipertahankan |
| Remove from app | Dihentikan | Dihapus setelah pemeriksaan | Dipertahankan |
| Delete permanently | Dihentikan | Dihapus setelah cleanup | Dihapus jika ownership terbukti |
| Reset lokal | Dihentikan | Dihapus terkontrol | Dipertahankan |
| Uninstall | Dihentikan | Dipertahankan default | Dipertahankan |

`Delete permanently` berhenti bila ownership tidak terbukti atau masih ada connector eksternal aktif. Cloudflare [tidak mengizinkan penghapusan tunnel dengan koneksi aktif](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/delete/). Tidak ada transaksi atomik untuk seluruh operasi, jadi recovery journal adalah bagian dari flow normal. Deletion parsial menampilkan hasil parsial dan `Retry cleanup`, bukan klaim berhasil.

Disconnect dari Evofast bekerja saat offline atau keychain terkunci: penghentian otoritas lokal dan connector terjadi segera; penghapusan credential yang belum berhasil ditandai `Credential cleanup pending`.

Hostname named profile bersifat immutable setelah provisioning berhasil. Rename display dan target lokal setelah stop dengan persetujuan ulang diperbolehkan. Hostname baru berarti profile baru.

## 7. Penyimpanan dan privasi

### Keychain strict-only

| Kondisi | Perilaku |
|---|---|
| Keychain tersedia | Semua fitur credential bisa digunakan |
| Keychain terkunci | Tawarkan unlock atau retry |
| Keychain tidak tersedia | Nonaktifkan fitur yang butuh credential |
| User membatalkan unlock | Jangan lanjutkan operasi terkait |
| Gagal menghapus credential | Laporkan cleanup pending |
| Quick tunnel manual tanpa credential | Tetap bisa digunakan |

Jangan pernah menggunakan plaintext fallback. Jangan menyimpan token di JSON, `.env`, log, clipboard otomatis, atau file sementara. Keychain terkunci bukan bukti token dicabut. Service name keychain: `evofast-tunnel`.

### Penyimpanan lokal

JSON berversi tanpa SQLite di v1. Jumlah data relatif kecil dan satu writer melalui Rust core.

```
Application data/
├── preferences.json
├── profiles.json
├── integrations.json
├── audit.json
├── operations/
│   └── <operation-id>.json
└── logs/
```

Ketentuan: atomic writes, pemulihan saat penulisan terputus, migrasi eksplisit antarversi, single writer, permission dibatasi pada OS user terkait, credential tetap di OS keychain. Config rusak tidak menghapus resource remote. Config dari versi lebih baru tidak ditimpa otomatis oleh versi lama. SQLite dipertimbangkan hanya jika transaksi, ukuran data, atau kompleksitas recovery benar-benar mengharuskannya.

### Log dan diagnostics

Log connector lokal dengan rotasi dan batas ukuran total 10 MB. Redaksi sebelum penyimpanan, bukan hanya saat ditampilkan. `Copy diagnostics` dengan preview. `Clear logs` tersedia. Tidak ada upload otomatis. Audit AI dan engine diagnostics adalah dua jenis data berbeda.

### Recipient email

Default tidak disimpan. Hanya untuk shortcut quick tunnel yang disimpan, dengan opt-in eksplisit per profile. Daftar yang tersimpan diperlakukan sebagai data pribadi, disimpan di secure storage OS, tidak masuk audit atau diagnostics, dan bisa dihapus. Jika daftar tersimpan tidak bisa diakses, jangan membuat public link sebagai pengganti. Saved profile mempertahankan intent restricted meski daftar email harus dimasukkan ulang.

### Reset lokal

Urutan reset: blokir publikasi baru, hentikan seluruh connector yang dikelola, cabut seluruh authorization AI lokal, nonaktifkan launch at login dan shortcut, hapus credential yang bisa diakses, hapus preferences/profile/audit/logs, tangani recovery journal outstanding secara eksplisit, lalu kembalikan fresh-install state. Reset tidak mutasi DNS atau tunnel Cloudflare. Jika penghapusan credential gagal, tampilkan cleanup pending dan jangan klaim reset selesai.

## 8. Packaging dan update

| Platform | Artifact | Signing |
|---|---|---|
| Windows x64 | Installer `.exe` (Inno Setup 6) + portable `.zip` | Unsigned |
| macOS x64 dan arm64 | `.app` dalam `.zip` | Ad-hoc signed, tanpa notarization |
| Linux x64 dan arm64 | `.tar.gz` | Tanpa signing |

Portable Windows berarti tanpa installer, bukan portable credential storage. Installer dan portable dari channel yang sama memakai identitas dan data yang konsisten. Semua binary engine sudah tersedia dalam package. Recovery engine memakai `Restore bundled engine` dari asset bawaan. Jika bundle sumbernya rusak, arahkan user mengunduh ulang aplikasi dari release resmi.

Application identifier resmi: `net.evofast.tunnel`. Development build memakai `net.evofast.tunnel.dev` dengan direktori data, IPC, dan keychain terpisah.

Update: notifikasi saja. Pemeriksaan otomatis default OFF, maksimal sekali per 24 jam bila diaktifkan. Pemeriksaan manual selalu tersedia. Stable hanya menawarkan stable release; beta bisa menawarkan prerelease sesuai channel. Kegagalan update check tidak mengganggu tunnel. Tidak ada download executable di background. Gunakan immutable releases dan artifact attestations. Versi `cloudflared` dibundel dan ditinjau tiap kuartal atau saat CVE upstream relevan.

## 9. Validasi dan acceptance

### Release blocker

:::important Tidak boleh dikompromikan
1. Tidak ada publikasi tanpa otorisasi yang berlaku.
2. Tidak ada tunnel aktif tanpa control surface desktop yang bisa diakses.
3. Tidak ada orphan publication setelah crash atau Quit.
4. Tidak ada pergantian target lokal tanpa validasi dan persetujuan yang diperlukan.
5. Tidak ada credential dalam plaintext storage, state TSX, atau diagnostics.
6. Tidak ada akses AI lintas ownership.
7. Tidak ada silent downgrade dari email restriction ke public.
8. Tidak ada penghapusan atau overwrite resource Cloudflare tanpa bukti ownership.
9. Tidak ada recovery yang melakukan mutasi remote duplikat secara membabi buta.
10. Tidak ada klaim Live tanpa bukti verifikasi yang sesuai.
11. User selalu punya cara yang berfungsi untuk menghentikan publikasi.
:::

### Klasifikasi hasil feasibility

| Hasil | Arti | Keputusan |
|---|---|---|
| Pass | Kebutuhan terbukti pada packaged build | Lanjut |
| Conditional | Ada keterbatasan, fallback memenuhi requirement | Lanjut dengan batasan terdokumentasi |
| Blocked | Requirement tidak terpenuhi dan tidak ada fallback yang dapat diterima | Jangan lanjutkan cabang terkait ke public release |

| Temuan | Hasil |
|---|---|
| Linux tidak menyediakan koordinat tray, main window fallback berfungsi | Conditional |
| Global shortcut tidak didukung desktop tertentu | Conditional |
| macOS tanpa notarization butuh persetujuan OS tambahan saat instalasi | Conditional |
| NSH tidak bisa menjalankan bundled engine pada packaged app | Blocked |
| Child process tetap memublikasikan aplikasi setelah desktop crash | Blocked |
| Credential harus melewati TSX agar onboarding bekerja | Blocked |
| Isolasi target tidak bisa dijamin | Blocked |

### Testing

| Jenis | Fokus | Kapan |
|---|---|---|
| Rust unit test | State machine, otorisasi, expiry, migrasi | Setiap PR |
| Integration test | Lifecycle, persistence, rollback, recovery | Setiap PR |
| MCP contract test | Hasil, ownership, cancellation | Setiap PR |
| NSH UI test | Interaksi, state, keyboard | Setiap PR sesuai dukungan |
| Packaged smoke test | Startup, tray, engine bundling | Release candidate dan milestone |
| Live quick tunnel test | Public URL aktual | Milestone dan release |
| Live named tunnel test | DNS, ingress, certificate, cleanup | Release terkontrol |
| Manual desktop QA | OS warning, sleep/wake, tray, aksesibilitas | Sebelum public release |

Live test memakai aplikasi demo yang sengaja dibuat. Tidak memakai aplikasi pribadi atau resource production. Tidak membuka credential Cloudflare ke workflow dari pull request yang tidak dipercaya.

### Performance target

| Metrik | Target awal |
|---|---:|
| Cold startup desktop app | ≤ 2 detik |
| Membuka tray popover | ≤ 200 ms |
| Idle memory aplikasi tanpa tunnel | ≤ 80 MB |
| Idle CPU tanpa tunnel | ≤ 1% satu logical core |
| Local discovery refresh saat UI aktif | 5 detik |
| Discovery polling saat UI tertutup dan tanpa permintaan | 0 |
| Maksimum total engine log lokal | 10 MB |

Pengukuran memisahkan aplikasi desktop, Rust core dan UI runtime, MCP bridge, dan setiap child `cloudflared`. Laporkan konsumsi keseluruhan. Memory leak, CPU tidak terkendali, UI freeze, dan pertumbuhan resource tanpa batas adalah release blocker tersendiri. Angka idle adalah target engineering, bukan hard blocker.

### Batas resource

| Resource | Batas |
|---|---:|
| Total tunnel aktif | 10 |
| Tunnel aktif buatan AI, gabungan seluruh registration | 5 |
| Operasi pembuatan bersamaan | 2 |
| Saved profiles dan connected integrations | Tidak dibatasi artifisial |

Batas penuh menghasilkan error jelas. Jangan menghentikan tunnel existing secara otomatis untuk membuka kapasitas. Angka divalidasi dengan pengukuran M0 dan M1.

## 10. Feasibility dan risiko

Urutan validasi teknis M0, berdasarkan risiko:

| Tahap | Fokus | Exit criteria |
|---|---|---|
| M0.1 | NSH mixed project dan packaging | Packaged desktop berjalan |
| M0.2 | Bundled cloudflared | Quick tunnel aktual berhasil |
| M0.3 | Native tray dan fallback | Control surface selalu tersedia |
| M0.4 | Process supervision | Tidak ada orphan publication |
| M0.5 | Target identity dan isolation | Pergantian target tidak memublikasikan tanpa izin |
| M0.6 | Native credential entry dan keychain | Credential tidak melewati TSX atau plaintext |
| M0.7 | Bridge feasibility | Independen dari lifecycle GUI instance |
| M0.8 | Cross-platform validation | Bukti feasibility untuk lima target |
| M0.9 | Performance baseline | Resource consumption tercatat |

Validasi platform berjalan sepanjang M0. Exit strategy Tauri 2 satu minggu hanya untuk blocker yang berasal dari NSH. Blocker Cloudflare atau OS tidak diselesaikan dengan mengganti UI framework.

| Risiko | Dampak | Mitigasi |
|---|---|---|
| NSH di bawah 1.0, breaking change | Med | Pin `0.10.x` + `nsh.lock`. Abstraksi NSH hanya di layer native. Exit strategy Tauri 2. |
| NSH tidak bisa menjalankan executable shape atau packaging 5 platform | Med | Gate M0.1, M0.3, M0.8. Tauri 2 spike jika fundamental. |
| Isolasi target tidak bisa dijamin direct forwarding | High | M0.5 wajib. Pertimbangkan local origin guard di Rust core. |
| Supervision tidak konsisten lintas OS | High | Implementasi per-OS. Acceptance test crash per platform. |
| Credential masuk TSX | High | Native credential dialog. M0.6 sebelum onboarding penuh. |
| CF API berubah | Med | Isolasi di client. Integration test dengan recorded fixtures. |
| Remote ingress diubah di luar Evofast | Med | Deteksi perubahan, suspend publikasi, jangan overwrite. |
| Quick tunnel limit 200 in-flight, tanpa SSE | Low | Copy di UI. Use case demo. |
| Linux GNOME tray butuh AppIndicator | Low | Fallback main window. |
| cloudflared drift atau CVE | Low | Pin + checksum. Re-pin triwulanan. |
| Distribusi tanpa signing, peringatan OS | Low | Dokumentasi jujur. Evaluasi program gratis setelah ada pengguna. |
