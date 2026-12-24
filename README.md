# Evofast Tunnel

A native desktop app that publishes local web apps through Cloudflare Tunnel — quick tunnels without an account, or stable named tunnels on your own Cloudflare domain — and lets AI agents (Claude Code, Cursor, Codex, any MCP client) open and manage quick tunnels under visible, revocable user control.

- **Rust core** (`crates/tunnel-core`): supervision, target identity, keychain secrets, discovery, bundled `cloudflared` engine, Cloudflare provisioning, AI authorization, IPC.
- **MCP bridge** (`crates/mcp-bridge`): stdio MCP server, five approved tools, pairing over the desktop app's native IPC.
- **Desktop UI** (`App.tsx`, `Settings.tsx`, `AI.tsx`, `ext/tunnel-native`): Native Shell (NSH) TSX + a thin Rust binding.

## Status

`1.0.0-rc.1` — Windows x64 packaged (installer + portable zip), Linux and macOS Rust core implemented and tested on Linux; macOS needs a Mac to package and smoke test. See `docs/index.md` for the full milestone status and `docs/log.md` for the chronological record.

## Development

Requirements: Rust stable, Node 24, [NSH 0.10.1](https://nsh.dev/docs/installation), and the platform build tools NSH lists (Windows: Visual Studio Build Tools + LLVM; Linux: GTK 4.14+, WebKitGTK 6.0, clang).

```sh
node scripts/fetch-cloudflared.mjs    # downloads and verifies the pinned cloudflared for this OS/arch
cargo build --release --manifest-path crates/mcp-bridge/Cargo.toml  # the connect-agent guide and its test need the bridge binary
nsh check                             # cargo check + TypeScript type check
nsh test                              # Rust tests + headless UI tests
nsh build                             # bundle the app
node scripts/package.mjs              # packaged app + sidecar binaries + installer/archive + SHA256SUMS.txt
```

Development builds use separate data (`<data dir>-dev`), IPC (`evofast-tunnel-dev`) and keychain (`evofast-tunnel-dev`) names, so they never touch an installed release.

On headless Linux (CI, WSL without a keyring daemon) run Rust tests with `EVOFAST_TUNNEL_TEST_SECRETS=memory`; the in-memory store exists only in debug builds and is never used by a release build.

## Security and privacy

- No telemetry, no analytics, no Evofast backend. The only outbound calls are to the local app, Cloudflare (API, DNS/TLS, connector), and — when you ask for an update check — the public GitHub release feed.
- Credentials live only in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service). There is no plaintext fallback.
- Email-restricted quick tunnels use Cloudflare's `--allowed-mail` OTP gate; the recipient list is stored only in the keychain and never enters logs, audit, or diagnostics.
- AI tools are limited to quick tunnels, scoped per integration, with approvals, one-hour leases, and an emergency stop in the tray.

## Distribution

Windows installer (`tunnel-setup.exe`, Inno Setup 6) and portable zip are unsigned; macOS builds are ad-hoc signed without notarization (beta); Linux ships a `.tar.gz`. No paid certificates — see the download page for what each OS will warn about. Releases are built by GitHub Actions with build provenance attestations.

## License

MIT (`LICENSE`). Third-party components are listed in `THIRD_PARTY_NOTICES.md`.
