# Third-party notices

Evofast Tunnel itself is MIT-licensed (see `LICENSE`). It bundles or links the
following third-party components:

| Component | Used by | License | Source |
|---|---|---|---|
| cloudflared 2026.12.2 | Bundled engine binary (`resources/cloudflared[.exe]`) | Apache-2.0 | https://github.com/cloudflare/cloudflared |
| Native Shell (NSH) 0.10.1 | UI runtime, host executables | Apache-2.0 | https://github.com/longbridge/nsh |
| serde / serde_json | Rust core, MCP bridge | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| ureq | Rust core (Cloudflare API, route probes) | MIT OR Apache-2.0 | https://github.com/algesten/ureq |
| ring | Rust core (TLS) | ISC | https://github.com/briansmith/ring |
| keyring | Rust core, MCP bridge (macOS/Linux keychain) | MIT OR Apache-2.0 | https://github.com/hwchen/keyring-rs |
| libc | Rust core (Unix process groups, signals) | MIT OR Apache-2.0 | https://github.com/rust-lang/libc |
| windows-sys | Rust core, MCP bridge (Windows APIs) | MIT OR Apache-2.0 | https://github.com/microsoft/windows-rs |
| dxcompiler | Shipped by NSH on Windows | LLVM Apache-2.0 WITH LLVM-exception, MIT, MS-PL | https://github.com/microsoft/DirectXShaderCompiler |

Exact transitive dependency versions are pinned in each crate's `Cargo.lock`.
License texts for the Windows runner's `dxcompiler.dll` ship next to the
binary as `dxcompiler.LICENSE-*.txt`. The cloudflared binary's license text is
published in the cloudflared repository at
https://github.com/cloudflare/cloudflared/blob/master/LICENSE.
