//! The bundled `cloudflared` engine: locating the binary, the quick tunnel
//! command line, URL extraction from its log, and route verification.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::endpoint::Endpoint;

/// The name of the bundled engine, per platform.
pub fn engine_file_name() -> &'static str {
    if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    }
}

/// Resolves the bundled engine binary:
/// 1. `EVOFAST_CLOUDFLARED` (tests and advanced users),
/// 2. next to the running executable (packaged app layout),
/// 3. `resources/` in the working directory (development builds).
pub fn resolve_engine() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("EVOFAST_CLOUDFLARED") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
        return None;
    }

    let names: &[&str] = if cfg!(windows) {
        &["cloudflared.exe", "cloudflared-windows-amd64.exe"]
    } else {
        &["cloudflared"]
    };

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in names {
                candidates.push(dir.join(name));
                candidates.push(dir.join("resources").join(name));
                candidates.push(dir.join("nsh").join("resources").join(name));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        // The app root (dev runs) and up to two ancestors (crate test runs).
        let mut dir = cwd.as_path();
        for _ in 0..3 {
            for name in names {
                candidates.push(dir.join("resources").join(name));
            }
            match dir.parent() {
                Some(parent) => dir = parent,
                None => break,
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// The engine's version as the binary reports it (`2026.12.2`), when the
/// path parses as one.
pub fn engine_version(path: &Path) -> Option<String> {
    let output = std::process::Command::new(path).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find_map(|l| l.strip_prefix("cloudflared version ").map(|v| v.trim().to_owned()))
}

/// The command line for a quick tunnel to the local app at `endpoint`.
///
/// An HTTPS loopback app usually serves a self-signed development
/// certificate; the connector connects to it over the loopback interface, so
/// TLS verification is skipped only for that origin.
pub fn quick_args(endpoint: &Endpoint) -> Vec<String> {
    let mut args = vec![
        "tunnel".to_owned(),
        "--url".to_owned(),
        endpoint.origin(),
        "--no-autoupdate".to_owned(),
    ];
    if endpoint.tls {
        args.push("--no-tls-verify".to_owned());
    }
    args
}

/// The command line for a remotely managed named tunnel. The tunnel token is
/// passed separately through the `TUNNEL_TOKEN` environment variable, never
/// on the command line (which other processes can read).
pub fn named_args() -> Vec<String> {
    vec![
        "tunnel".to_owned(),
        "--no-autoupdate".to_owned(),
        "run".to_owned(),
    ]
}

/// Whether a `cloudflared` log line reports a registered connector.
///
/// The line looks like:
/// `INF Registered tunnel connection connIndex=0 connection=... location=sin14`
pub fn parse_registered(line: &str) -> bool {
    line.contains("Registered tunnel connection")
}

/// The public quick tunnel URL in a `cloudflared` log line, if present.
///
/// The banner line looks like:
/// `INF |  https://name-words.trycloudflare.com  |`
pub fn parse_quick_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '|' || c == '"')
        .unwrap_or(rest.len());
    let url = &rest[..end];
    if url.ends_with(".trycloudflare.com") {
        Some(url.to_owned())
    } else {
        None
    }
}

/// What probing the public route found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteProbe {
    /// An HTTP response reached the app (any status below 500, including
    /// application-level 4xx answers).
    Reachable { status: u16 },
    /// Hit the edge but the tunnel or origin was not ready.
    NotReady { status: u16 },
    /// The request did not complete (offline, DNS, timeout).
    Unreachable { detail: String },
}

/// Does the public URL reach the published app?
///
/// Quick tunnels answer 530 (Cloudflare error page) until the connector
/// and origin are ready. A response below 500, 404/401/403/405 included,
/// means the route reaches an app (webhooks and APIs may legitimately
/// answer 4xx to `GET /`).
pub fn probe_route(url: &str) -> RouteProbe {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(8)))
        .http_status_as_error(false)
        .build();
    let agent: ureq::Agent = config.into();
    match agent.get(url).call() {
        Ok(response) => {
            let status = response.status().as_u16();
            if status == 530 || status == 502 || status == 503 || status == 504 {
                RouteProbe::NotReady { status }
            } else {
                RouteProbe::Reachable { status }
            }
        }
        Err(error) => RouteProbe::Unreachable {
            detail: error.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::parse_quick_url;

    #[test]
    fn parses_the_banner_url_but_not_other_links() {
        let line = "2026-12-23T03:10:44Z INF |  https://enhancing-battery-leg-applying.trycloudflare.com   |";
        assert_eq!(
            parse_quick_url(line).as_deref(),
            Some("https://enhancing-battery-leg-applying.trycloudflare.com")
        );
        assert_eq!(
            parse_quick_url("INF Visit https://cloudflare.com/website-terms"),
            None
        );
    }
}
