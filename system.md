# Evofast Tunnel: spesifikasi produk

> Planning Specification v0.2 · 2026-12-22 · Keputusan produk untuk v1. Dukungan platform dan kemampuan teknis di bawah ini adalah target, bukan hasil pengujian.

Dokumen ini menetapkan siapa yang dilayani, batas produk, biaya, dan syarat distribusi. [Arsitektur](architecture.md) menetapkan kontrak sistem dan cara membuktikannya. [Desain](design.md) menetapkan perilaku antarmuka, alur pengguna, dan copy.

## 1. Identitas dan tujuan

Evofast Tunnel membantu developer dan AI agent membagikan aplikasi web lokal melalui Cloudflare Tunnel. Dari desktop, developer bisa melihat aplikasi mana yang sedang dibagikan, siapa yang memulainya, siapa yang boleh mengaksesnya, dan bagaimana menghentikannya.

| Identitas | Nilai |
|---|---|
| Produk dan kategori | Evofast Tunnel, utility desktop native |
| Organisasi, repository, slug | `evofasthq/tunnel`, slug `tunnel`, folder `evofast-tunnel/` |
| Situs produk | `tunnel.evofast.net` dalam ekosistem `evofast.net` |
| Application ID | `net.evofast.tunnel` untuk distribusi resmi, `net.evofast.tunnel.dev` untuk development |
| Executable | `evofast-tunnel` dan `evofast-tunnel-mcp`, dengan `.exe` di Windows |
| Lisensi | Client open source MIT. Komponen pihak ketiga tetap mengikuti lisensinya masing-masing. |
| Bahasa | UI v1 hanya English. Siapkan i18n sejak awal. Bahasa Indonesia kandidat berikutnya. |

### Pengguna dan hasil yang dicari

1. **Developer yang memakai AI** ingin agent membuat link untuk project yang dipilih tanpa meminta izin pada setiap panggilan yang sudah diotorisasi. Developer tetap bisa menghentikan link, meninjau aktivitas, atau mencabut akses satu integrasi.
2. **Developer yang mendemokan pekerjaan** ingin membagikan dev server tanpa akun. Untuk review terbatas, penerima membuktikan kepemilikan email melalui OTP di browser.
3. **Developer yang menguji webhook atau menjalankan review berulang** membutuhkan hostname stabil di domain sendiri. Menghentikan connector tidak boleh menghilangkan konfigurasi domain.

### Dasar positioning dan penamaan

Riset produk 2026-12-22 membandingkan ngrok dan `cloudflared` CLI, LocalXpose, TunnelPup, Barflare, teitunnel, Ngroker, OCT, dan PublicLocal. OCT dan PublicLocal sudah menawarkan MCP. PublicLocal juga menjadi referensi untuk pembatasan target di CLI. Fokus Evofast adalah pengalaman desktop native lintas OS, kontrol AI yang terlihat, serta provisioning dan pemulihan custom domain dalam satu aplikasi. Perbandingan ini bukan klaim eksklusivitas atau daftar fitur kompetitor yang selalu mutakhir.

Nama mengikuti Evofast Cloud dan Builder. Riset awal menemukan benturan nama atau kategori untuk TunnelKit, PortPal, OpenPort, TunnelDeck, dan PortLift. PortHatch memiliki penggunaan komersial di kategori lain. Memakai brand dan domain Evofast yang sudah ada menghindari pembelian domain baru. Riset nama tidak menggantikan pemeriksaan merek dagang dan listing sebelum publikasi.

## 2. Batas produk v1

| Kemampuan | Yang disediakan | Batas yang perlu diketahui pengguna |
|---|---|---|
| Quick tunnel | URL HTTPS sementara di `*.trycloudflare.com`, tanpa akun Evofast atau Cloudflare | Untuk demo, tanpa jaminan uptime. Maksimal 200 request in-flight, tanpa SSE. URL bisa berubah bila connector dibuat ulang. |
| Akses email | OTP untuk alamat individual, opsi lanjutan seluruh alamat di satu domain | Hanya quick tunnel lewat GUI. Perlu browser interaktif, tidak sesuai untuk webhook. Pergantian penerima menghasilkan URL baru. |
| Named tunnel | Hostname stabil, ingress, DNS, verifikasi, dan pemulihan melalui akun Cloudflare pengguna | Satu akun aktif, banyak zone dan profile. Satu tunnel khusus, satu hostname dan satu target per profile. Hanya resource buatan Evofast. |
| Aplikasi lokal | Discovery HTTP/HTTPS, label framework jika cukup bukti, input manual IPv4/IPv6 loopback | Port terbuka bukan izin publikasi. Tidak menerima URL remote, target LAN, atau layanan TCP umum. |
| Desktop | Window, tray atau fallback yang bisa diakses, beberapa tunnel, reconnect terkontrol, profile, status dan diagnostics | Tidak ada engine publikasi tanpa kontrol desktop. Menutup window berbeda dari Quit. |
| AI | Bridge MCP stdio, pairing, scope per registration, audit lokal, pause dan emergency stop | Hanya quick tunnel publik yang diizinkan. Tidak mengubah DNS, credential, expiry, scope, atau tunnel pengguna lain. |
| Distribusi | Engine resmi dibundel, pemeriksaan versi opsional dan instalasi manual | Tanpa penggantian executable otomatis atau server update Evofast. |

Gunakan satu label subdomain di bawah zone yang dipilih, misalnya `demo.example.com`. Apex, wildcard dan subdomain bertingkat tidak tersedia. Ini mengurangi risiko mengganggu domain utama dan menghindari asumsi cakupan sertifikat bertingkat pada [Universal SSL full setup](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/). Nama yang valid tetap memerlukan verifikasi DNS dan TLS.

[Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) menyediakan proteksi email langsung dari Cloudflare. Fitur ini tidak membutuhkan relay Evofast dan berbeda dari password gate umum. Jangan menyatakan suatu aplikasi privat hanya karena satu jalur dilindungi OTP. Jalur lain dapat tetap publik.

### Di luar v1

- Password gate umum, konfigurasi rate limit, statistik request, request inspector, perekaman payload, webhook tester dan replay.
- Relay milik Evofast, penyediaan domain gratis, sinkronisasi antarperangkat, shared profiles, team dan organization audit.
- Import tunnel existing, replica tambahan, banyak akun Cloudflare bersamaan, migrasi hostname otomatis, dan editor konfigurasi `cloudflared` mentah.
- Remote MCP server, engine tanpa kontrol desktop, aplikasi mobile, telemetry, analytics, dan pengiriman crash report otomatis.
- Native Windows ARM64, AppImage, Flatpak, paket distro, Store, Homebrew, Winget, Scoop dan AUR. Prioritas setelah v1 mengikuti kebutuhan pengguna, bukan janji versi tertentu.

## 3. Kendali pengguna

Instalasi baru tidak memublikasikan apa pun. AI belum terhubung. Launch at login, auto-start per profile, global shortcut dan pemeriksaan update otomatis semuanya nonaktif. Pengguna bisa membuat quick tunnel manual tanpa onboarding Cloudflare atau AI.

| Konsep | Janji kepada pengguna |
|---|---|
| Session | Publikasi yang perlu diawasi sejak akses mungkin terbuka, termasuk saat verifikasi masih berjalan. `Live` mensyaratkan bukti route, bukan jaminan bahwa fungsi bisnis aplikasi sehat. |
| Profile | Konfigurasi yang disimpan, bukan sesi yang harus dipulihkan. Named profile mempertahankan hostname. Shortcut quick yang disimpan secara eksplisit membuat URL baru setiap kali dijalankan. |
| Target | Persetujuan berlaku untuk aplikasi yang dimaksud. Perubahan atau ketidakpastian identitas memerlukan review meski port sama. |
| Registration | Setiap integrasi dipasangkan dan bisa dicabut sendiri. Default `Selected apps`. `All eligible web apps` memerlukan opt-in dan tetap tunduk pada kebijakan target. |
| Publication lease | AI mendapat satu jam waktu nyata per registration dan target. Hanya pengguna dapat memperpanjang atau menyetujui sesi berikutnya. Retry dan restart tidak mengatur ulang batas. |

Pengguna bisa membuat link publik dalam satu klik untuk target yang dikenali setelah memahami risiko akses publik. Link manual tidak memiliki expiry AI. Hanya login OS dengan dua opt-in yang dapat memulai named profile otomatis. Peluncuran oleh MCP, restart aplikasi, update dan recovery tidak memulihkan publikasi.

Stop menghentikan publikasi lokal. Stop oleh pengguna pada tunnel AI juga mewajibkan persetujuan baru untuk pasangan integrasi dan target itu. Stop all membatalkan operasi aktif dan menahan publikasi baru oleh AI sampai pengguna memilih Resume. Mematikan AI menolak seluruh tool dan menghentikan semua tunnel AI tanpa menghapus pairing. Mencabut pairing tidak menyentuh tunnel manual. Quit menghentikan seluruh connector yang dikelola aplikasi.

Stop, Quit, Disconnect, Remove from app, reset lokal dan uninstall tidak menghapus resource Cloudflare yang sudah dipertahankan. **Delete permanently** memerlukan konfirmasi dan bukti ownership. Pembatalan setup atau rollback hanya boleh membersihkan resource baru milik operasi itu. Lihat [kontrak resource](architecture.md#6-cloudflare-dan-recovery) dan [alur pengelolaan profile](design.md#5-custom-domain-pengelolaan-profile).

## 4. Biaya dan privasi

**Batas biaya operasional tambahan: Rp0/bulan.** Client dan fitur inti, termasuk quick tunnel, named tunnel dan MCP, tetap gratis. Layanan berbayar baru memerlukan pendapatan atau keputusan eksplisit pemilik produk. Pengguna membawa akun Cloudflare serta domain sendiri untuk hosted route yang stabil. Biaya domain dan paket pilihan pengguna tidak ditanggung Evofast.

| Kebutuhan | Pilihan v1 |
|---|---|
| Source dan CI | Repository GitHub publik dan [standard GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). Tidak menggunakan larger runner berbayar. |
| Distribusi dan versi | GitHub Releases, checksums, attestations, dan API GitHub. Tidak ada backend atau database pusat. |
| Dokumentasi | GitHub Pages atau Cloudflare Pages free tier pada domain yang sudah dimiliki. |
| Jalur traffic | Binary resmi `cloudflared` dan layanan Cloudflare. `tunnel.evofast.net` bukan relay v1. |
| Signing | Tidak membeli sertifikat atau membership. Evaluasi program gratis jika sudah memenuhi syarat. |

Tidak ada install ping, identitas tracking, fingerprint, atau upload audit dan log. Komunikasi yang diperlukan mencakup endpoint lokal, Cloudflare API, connector ke edge, DNS/TLS/HTTPS untuk verifikasi dan, bila diminta atau diaktifkan, GitHub untuk pemeriksaan versi. Cloudflare memproses traffic dan alamat penerima OTP. Tindakan pengguna seperti membuka link, dashboard atau release berlangsung melalui browser. Tidak adanya telemetry tidak berarti aplikasi sepenuhnya offline.

Credential hanya disimpan di secure storage OS. Pengguna dapat membersihkan aktivitas, diagnostics dan data lokal secara terpisah. Penghapusan history tidak me-reset izin, pause atau expiry. Lihat [persistence dan privasi](architecture.md#7-penyimpanan-dan-privasi).

Monetisasi ditunda. Kandidat pertama adalah managed relay dengan subdomain stabil di ekosistem `tunnel.evofast.net`, lalu kemampuan tim jika ada permintaan. Gunakan unduhan per asset GitHub Releases, stars, issues dan feedback beta sebagai proksi minat. Jangan menganggap unduhan sebagai jumlah instalasi atau pengguna aktif.

## 5. Platform dan distribusi

Windows menjadi lingkungan pengembangan pertama. Ketiga OS harus masuk validasi sejak M0. Minimum di bawah ini adalah target kompatibilitas berdasarkan [NSH v0.10.1](https://github.com/longbridge/nsh/tree/v0.10.1), bukan jaminan dukungan Evofast. Setiap klaim dukungan memerlukan packaged acceptance pada target terkait.

| Target | Minimum yang dituju | Artifact v1 | Label distribusi setelah acceptance |
|---|---|---|---|
| Windows x64 | Windows 10 1809+ | Installer `.exe` dan portable `.zip` | Stable, unsigned |
| macOS Intel x64 | macOS 14+ | `.app` dalam `.zip` | Beta, ad-hoc signed, tanpa notarization |
| macOS Apple Silicon arm64 | macOS 14+ | `.app` dalam `.zip` | Beta, ad-hoc signed, tanpa notarization |
| Linux x64 | GTK 4.14+ | `.tar.gz` | Stable |
| Linux arm64 | GTK 4.14+ | `.tar.gz` | Stable |

Uji Windows 11 x64 dan minimum yang akan diklaim, kedua arsitektur macOS, serta Ubuntu 24.04+ dan lingkungan desktop Linux yang relevan. Semua target memiliki scope fitur dan syarat keamanan yang sama. Label beta macOS menjelaskan kematangan distribusi walaupun produk sudah mencapai v1. Emulasi x64 bukan dukungan native Windows ARM64. [Artifact resmi cloudflared 2026.12.2](https://github.com/cloudflare/cloudflared/releases/expanded_assets/2026.12.2) tidak menyediakan build itu. Jangan memelihara fork engine untuk menutup kekosongan tersebut.

Jelaskan status signature, kemungkinan peringatan atau blokir [SmartScreen](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) dan pembatasan [Gatekeeper](https://developer.apple.com/developer-id/) pada halaman download. Ad-hoc signing bukan Developer ID. Checksum membantu memeriksa integritas dan attestation membantu memeriksa asal build. Keduanya tidak mengganti identitas publisher OS. [SignPath Foundation](https://signpath.org/terms) dan [Microsoft Store untuk MSIX](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options) hanya opsi evaluasi, bukan prasyarat atau jaminan kelayakan.

Stable dan beta adalah channel untuk satu instalasi resmi. Portable Windows berarti tanpa installer, bukan penyimpanan credential di sebelah executable. Development build memakai identitas, storage, IPC dan keychain yang terpisah. Pengguna mengendalikan penggantian versi dan instalasi. Lihat [packaging dan update](architecture.md#8-packaging-dan-update).

## 6. Roadmap dan keberhasilan

| Versi | Hasil yang harus dapat digunakan | Distribusi |
|---|---|---|
| `0.1.0-alpha` | Quick tunnel, tray atau fallback, Stop, Quit dan lifecycle connector | Internal |
| `0.2.0-alpha` | Discovery, input manual, beberapa tunnel dan saved profiles | Internal |
| `0.3.0-beta` | Named tunnel, DNS, verifikasi, cleanup dan recovery | Public prerelease |
| `0.4.0-beta` | MCP, pairing, authorization, audit dan expiry | Public prerelease |
| `0.5.0-beta` | Email restriction, penyempurnaan onboarding dan persiapan distribusi | Public prerelease |
| `1.0.0-rc.1` | Acceptance lintas platform dan regression | Public prerelease |
| `1.0.0` | Scope v1 lengkap, dengan label distribusi per platform di atas | Public release |

Alpha internal berarti binary hanya lewat build lokal atau draft release terbatas untuk kolaborator dengan push access. Source tetap publik. [Prerelease yang dipublikasikan](https://docs.github.com/en/rest/releases/releases) dan [artifact workflow repository publik](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts) bukan kanal distribusi privat.

Keberhasilan produk diukur lewat skenario yang bisa diulang, tanpa melacak pengguna:

- Developer dengan aplikasi lokal siap dan jaringan normal bisa memasang Evofast dan memperoleh quick link terverifikasi dalam target kurang dari 60 detik. Catat kondisi, waktu dan hambatan instalasi saat uji, termasuk peringatan OS.
- Developer bisa membagikan demo terbatas tanpa jalur publik tambahan yang dibuat diam-diam oleh Evofast. Webhook memakai route yang tidak membutuhkan OTP.
- Pengguna bisa menghentikan atau mencabut publikasi AI dari desktop, termasuk saat client AI sudah tertutup atau notifikasi OS tidak tersedia.
- Pengguna bisa menjalankan kembali hostname tetap, mengenali perubahan dari luar aplikasi dan memulihkan provisioning yang terputus tanpa mengambil alih resource lain.

Urutan validasi teknis berbeda dari urutan rilis. [Acceptance engineering](architecture.md#9-validasi-dan-acceptance) memisahkan release blocker, kemampuan wajib per milestone, dan target performa. Semua blocker yang relevan berlaku sebelum public beta pertama yang memuat fitur tersebut. Build sukses saja tidak membuktikan dukungan platform.
