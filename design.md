# Evofast Tunnel: UX dan product design

> Planning Specification v0.2 · 2026-12-22 · Perilaku antarmuka untuk v1. Wireframe di bawah adalah konsep dengan data contoh, bukan screenshot implementasi.

Dokumen ini menetapkan arah visual, informasi, alur, state, dan copy. [Arsitektur](architecture.md) menetapkan kontrak sistem. [Spesifikasi produk](system.md) menetapkan scope dan biaya. Copy English-only untuk v1; seluruh string lewat infrastructure i18n.

## 1. Prinsip UX dan arah visual

1. **Desktop utility, bukan dashboard SaaS.** Satu main window dengan tiga kelompok utama. Tanpa sidebar permanen, tanpa halaman analytics, tanpa welcome banner.
2. **Arah visual: native, compact, precise.** Developer utility yang tidak mengganggu pekerjaan.
3. **Zero jargon.** Copy English, imperatif, pendek. Error selalu menyebut penyebab dan aksi berikutnya, bukan kode mentah.
4. **Setiap aksi AI terlihat.** Indikator persisten di main window, tray, dan audit. Notifikasi OS bukan satu-satunya penanda.
5. **Verifikasi sebelum pamer.** Link named tunnel hanya ditampilkan sebagai Live setelah bukti verifikasi sesuai. URL quick manual boleh dicopy sebelum terverifikasi dengan penanda jujur.

| Design dial | Nilai | Alasan |
|---|---:|---|
| Energy | 1/3 | Utility yang tidak mengganggu |
| Rhythm | 2/3 | Daftar konsisten dengan penekanan pada publikasi aktif |
| Motion | 1/3 | Feedback perubahan state, bukan dekorasi |

| Elemen | Keputusan |
|---|---|
| Typography | System font. Monospace untuk port, URL, dan identifier teknis |
| Theme | System default, Light, Dark. Ikuti preferensi OS |
| Accent | System accent atau identitas Evofast yang disetujui. Semantic color untuk status |
| Layout | Baris dan section divider, bukan kumpulan kartu |
| Status | Teks + simbol + warna. Jangan hanya warna |
| Motion | Hanya untuk perubahan state dan feedback. Reduced motion mengikuti OS |
| Window | Resizable, native title bar |

App icon: konsep dua endpoint yang terhubung melalui jalur tunnel. Silhouette sederhana, terbaca dalam ukuran kecil. Tray icon monochrome yang disederhanakan. Tidak memakai logo Cloudflare, maskot, atau ilustrasi dekoratif.

## 2. Information architecture

```
Main window (kind: normal, resizable)
├── Local apps
│   ├── Baris app terdeteksi: label, endpoint, [Create link]
│   ├── Label best-effort: Vite, Node.js app, Web app, Review required
│   └── Input manual port
├── Active tunnels
│   ├── Baris tunnel: target, URL, status, [Copy] [Open] [Stop]
│   ├── Tunnel AI: badge via AI, registration, expiry
│   └── [Stop all tunnels]
├── Saved profiles
│   ├── Named profile: hostname, [Start]
│   └── Shortcut quick tersimpan: [Start] (URL baru tiap start)
└── Status bar
    ├── Engine running
    ├── AI enabled atau paused
    └── [Activity] → audit history
```

Settings (kind: dialog, owned by main window):

```
Settings
├── General: launch at login, close to tray, theme, global shortcut
├── Cloudflare: connected account, token status, [Disconnect]
├── AI integrations: allow AI management, connected integrations, permission scopes, [Connect another agent]
├── Privacy & data: activity history, [Clear history], [Clear diagnostic logs], [Reset local data]
└── About & diagnostics: application version, engine version, [Check for updates], connector logs, [Restore bundled engine], open-source licenses
```

Audit history bisa dibuka dari Activity atau halaman AI integrations. Keduanya menuju data yang sama, bukan dua implementasi.

Tray popover (versi ringkas dari main window):

```
┌─────────────────────────────────────┐
│ Evofast Tunnel          2 active    │
├─────────────────────────────────────┤
│ Frontend                    Live    │
│ :5173                  Copy   Stop  │
│                                     │
│ Backend              Live · AI      │
│ :3000                  Copy   Stop  │
│ Claude Code · Expires in 45 min     │
├─────────────────────────────────────┤
│ Create link                         │
│ Open Evofast Tunnel                 │
│ Stop all tunnels                    │
├─────────────────────────────────────┤
│ Allow AI management            ON   │
└─────────────────────────────────────┘
```

Cloudflare setup, pengaturan profile, audit lengkap, dan troubleshooting tetap di main window.

## 3. Alur utama

### F1: Quick tunnel (target kurang dari 60 detik dari install ke link)

1. Buka aplikasi. Tidak ada wizard wajib. Langsung tampilkan Local apps.
2. App terdeteksi muncul sebagai baris dengan label framework best-effort. Klik `Create link` pada target dikenali: publikasi satu klik setelah konfirmasi privasi pertama.
3. Konfirmasi privasi pertama kali: `Make this app public? Anyone with the link can access your local app on port 5173. Only share apps you trust.` Setelah consent, target dikenali tetap one-click. Target berubah atau tidak pasti tetap minta persetujuan baru.
4. Engine spawn cloudflared. Badge `Verifying` lalu `Live` + URL. URL boleh dicopy sebelum terverifikasi dengan penanda `Not verified yet`. Tidak ada auto-copy.
5. Tutup window: hide to tray jika tersedia. Quit dari tray: semua tunnel stop.

Footer URL, kecil:
> *Quick tunnel: for demos and short-lived links. Not for production traffic (200 concurrent requests, no SSE).*

### F2: Custom domain (named tunnel)

1. Settings → Cloudflare → `Create token ↗` membuka form token resmi Cloudflare dengan permission terisi.
2. User meninjau account dan zone, menyelesaikan pembuatan token, lalu memasukkan token lewat native credential dialog. TSX tidak pernah menerima nilai token.
3. Pilih zone, ketik subdomain satu tingkat: `demo.example.com`. Apex, wildcard, dan subdomain bertingkat ditolak.
4. Engine: create tunnel → configure ingress → DNS CNAME → jalankan cloudflared → tunggu sertifikat → verifikasi route → badge Live.
5. Gagal permanen: rollback resource baru. Pending: `Retry verification` atau `Cancel setup`. Cleanup gagal: `Needs attention`.

Hostname collision dengan record yang bukan buatan Evofast:
> *`demo.domainku.com` already points somewhere else. Evofast Tunnel won't take it over. Pick another name, or remove the record in Cloudflare first.*

### F3: AI agent flow

1. Settings → AI integrations → `Connect another agent`. Pilih client. Evofast menampilkan konfigurasi sesuai OS dengan absolute path executable. User memasang di user-local scope. Tidak ada edit otomatis ke file konfigurasi client.
2. Agent start bridge. Bridge request pairing. GUI menampilkan requested permissions. User allow. `Test connection` membuktikan koneksi, bukan sekadar keberadaan executable.
3. Agent panggil `create_tunnel`. Tunnel muncul di GUI dengan badge via AI, registration owner, dan expiry.
4. Toggle `Allow AI management` OFF → agent terima `ERR_DISABLED`, seluruh tunnel AI berhenti, audit tercatat.
5. Stop oleh user pada tunnel AI → `Approval required` untuk recreation oleh registration itu. Resume AI publishing tersedia setelah Stop all.

### F4: Tray interaction

- Klik tray: popover ringkas. Windows dan macOS anchored. Linux native menu atau main window jika positioning tidak tersedia.
- Tray icon: Idle (outline), Active (filled + indicator), Reconnecting (indicator), Needs attention (warning). AI via tooltip atau detail, bukan warna ungu sulit dibedakan.
- Tray menu: MenuItem dengan role standar, termasuk Quit.
- macOS: `Tray.title` opsional menampilkan jumlah tunnel aktif.
- Tidak ada animasi tray yang terus berjalan.

## 4. States dan badges

| Badge | Warna | Arti | Aksi user |
|---|---|---|---|
| **Live** | success/green | Bukti verifikasi route sesuai, target tersedia, otorisasi valid | Copy / Open |
| **Live · Email restricted** | success/green | OTP aktif, halaman autentikasi adalah perilaku normal | Copy / Open |
| **Verifying** | neutral | URL diterima, route belum terverifikasi | Copy dengan peringatan |
| **Pending verification** | warning/amber | DNS atau sertifikat belum siap | Retry / Cancel setup |
| **Reconnecting** | warning/amber | Koneksi putus, backoff aktif | Tunggu / Stop |
| **Suspended** | warning/amber | Target tidak tersedia, forwarding dihentikan | Tunggu target kembali |
| **Review required** | warning/amber | Identitas target berubah atau tidak pasti | Review / Approve |
| **App not running** | neutral | Dev server berhenti | Start app |
| **Token needed** | link/blue | Named profile butuh credential valid | Buka Settings |
| **Failed** | error/red | Error permanen | Retry |
| **Needs attention** | error/red | Cleanup atau recovery gagal | Lihat diagnostics |
| **via AI** | accent | Dibuat oleh agent lewat MCP | Info saja |
| **Renewal required** | warning/amber | Lease AI habis, butuh persetujuan user | Approve di GUI |

Status code aplikasi bukan dasar rollback. Webhook bisa sah mengembalikan 404 atau 405 untuk `GET /`.

## 5. Custom domain: pengelolaan profile

| Tindakan | Konsekuensi yang ditampilkan |
|---|---|
| Stop | Connector lokal berhenti, profile dan resource Cloudflare dipertahankan |
| Quit | Sama seperti Stop, seluruh connector dikelola dihentikan |
| Disconnect Cloudflare | Connector terkait dihentikan, credential dihapus jika bisa, profile jadi `Token needed`, resource dipertahankan. Bekerja saat offline atau keychain terkunci. |
| Remove from app | Connector berhenti, profile lokal dihapus setelah pemeriksaan, resource Cloudflare dipertahankan. Tidak bisa diimport lagi di v1. Tampilkan hostname dan resource yang dipertahankan. |
| Delete permanently | Konfirmasi, stop connector, verifikasi ownership, hapus DNS dan tunnel jika ownership terbukti. Deletion parsial menampilkan hasil parsial dan Retry cleanup. |
| Reset local data | Blokir publikasi, stop connector, cabut authorization AI, nonaktifkan startup, hapus credential dan data lokal. Tidak mutasi DNS atau tunnel. |
| Uninstall | Stop aplikasi dan connector. Data user dipertahankan default. |

Perubahan konfigurasi Cloudflare dari luar Evofast: tampilkan `Configuration changed`, jangan overwrite, jangan hapus resource yang kepemilikannya tidak pasti. Named tunnel berhenti sementara jika jaminan otorisasi tidak bisa dipertahankan. Network timeout saja tidak menghentikan pekerjaan user.

## 6. Error dan troubleshooting

| Gejala | Copy |
|---|---|
| App lokal mati | *Nothing is running on port 5173. Start your app to continue.* |
| URL berubah setelah reconnect | *Your tunnel has a new link. Copy it to share again.* |
| AI dimatikan | *AI management is off. Enable it in Settings.* |
| Engine gagal start | *The tunnel engine could not start. Restore the bundled engine and try again.* |
| Link belum terverifikasi | *Your link is ready. Copy it. Verification is still running.* |
| Token permission kurang | *Token is missing permissions. Needed: Cloudflare Tunnel, DNS, Zone Read. [Create token ↗]* |
| Cert pending lama | *Waiting for the HTTPS certificate. Usually 15 min to a few hours after nameservers are set.* |
| Hostname collision | *`demo.domainku.com` already points somewhere else. Evofast Tunnel won't take it over.* |
| Keychain terkunci | *Your credential store is locked. Unlock it to continue.* |
| Scope AI berubah | *Tunnels outside the new scope were stopped.* |

Error: penyebab + aksi, maksimal 2 kalimat. Tidak menyalahkan user, tidak menyalahkan platform secara generik. Tidak ada anthropomorfisme.

## 7. Edge cases

- **Dev server restart** → badge `App not running` lalu `Live` otomatis setelah identitas valid. Grace 5 menit.
- **App crash** → child connector ikut mati. Startup berikutnya tidak memulihkan sesi publikasi.
- **Port diambil app berbeda** → `Review required`. Persetujuan baru.
- **Multi-monitor / window dari tray** → satu engine, semua window lihat snapshot yang sama.
- **Cloudflare token dicabut** → validasi gagal → `Token needed`, named tunnel stop dengan pesan jelas.
- **Sleep/wake** → validasi expiry dan target sebelum reconnect. Sleep tidak memperpanjang lease.
- **AI membuat tunnel berulang setelah expiry** → `Renewal required`. Butuh persetujuan user.
- **Recipient list tidak bisa diakses** → jangan buat public link sebagai pengganti.

## 8. Keyboard dan aksesibilitas

- Global shortcut default OFF, configurable. Tidak merebut shortcut secara default. Kombinasi bentrok tampilkan alasan dan pilihan lain.
- Semua control dari `nsh/base` → focus ring, role, a11y tree ikut platform.
- Dialog bisa ditutup dengan Escape jika tidak sedang menyelesaikan tindakan yang tidak bisa dibatalkan.
- Screen reader, visible focus, reduced motion.
- Ukuran awal: main window 760×620, minimum 520×420, tray popover 360×480, settings 600×520, create tunnel 480×400. Adaptif terhadap monitor, DPI, dan text scaling.
- Window mengingat ukuran dan posisi terakhir yang valid. Tidak membuka di luar area monitor tersedia.

## 9. Microcopy

- Developer-first, singkat, imperatif.
- Tanpa em dash. Gunakan koma, titik, atau tanda kurung.
- Contoh sukses: *Your link is ready.*
- Contoh copy: *Link copied.*
- Tidak ada exclamation bertubi, tidak ada caps untuk penekanan.

## 10. Out of scope UI v1

Password gate config, request inspector, free-domain wizard, webhook tester, team/org views, multi-account switcher, remote MCP server config. Semua backlog setelah v1.
