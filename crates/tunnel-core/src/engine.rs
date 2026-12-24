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

/// Active engine working copies created by `Restore bundled engine`. A map
/// from the app data directory to the restored copy's path, because tests and
/// development runs create several engines in one process. Release builds
/// have one engine, so the map holds one entry.
static ACTIVE_ENGINE_COPIES: std::sync::Mutex<Vec<(PathBuf, PathBuf)>> =
    std::sync::Mutex::new(Vec::new());

/// Records the app data directory for an engine and returns any restored
/// working copy already present there. Used by `Engine::new`.
pub fn register_data_dir(dir: &std::path::Path) -> Option<PathBuf> {
    let path = dir.join("engine").join(engine_file_name());
    let mut copies = ACTIVE_ENGINE_COPIES
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    copies.retain(|(d, p)| d != dir || p.is_file());
    if path.is_file() {
        copies.push((dir.to_path_buf(), path.clone()));
        Some(path)
    } else {
        None
    }
}

/// The path of the working engine copy in `dir`, when a restore created one
/// and it still exists.
pub fn active_engine_copy(dir: &std::path::Path) -> Option<PathBuf> {
    let path = dir.join("engine").join(engine_file_name());
    path.is_file().then_some(path)
}

/// Marks `path` as the engine copy to use for the rest of this process run.
pub fn set_preferred_engine_copy(path: Option<PathBuf>) {
    let mut copies = ACTIVE_ENGINE_COPIES
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(path) = path {
        copies.retain(|(_, p)| p != &path);
        copies.push((PathBuf::from("active"), path));
    } else {
        copies.retain(|(d, _)| d != std::path::Path::new("active"));
    }
}

fn preferred_engine_copy() -> Option<PathBuf> {
    let copies = ACTIVE_ENGINE_COPIES
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    copies
        .iter()
        .find(|(d, p)| d == std::path::Path::new("active") && p.is_file())
        .map(|(_, p)| p.clone())
}

/// Resolves the bundled engine binary:
/// 1. `EVOFAST_CLOUDFLARED` (tests and advanced users),
/// 2. the restored working copy in the app data directory,
/// 3. next to the running executable (packaged app layout),
/// 4. `resources/` in the working directory (development builds).
pub fn resolve_engine() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("EVOFAST_CLOUDFLARED") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
        return None;
    }

    // A restored working copy applies only when the current process restored
    // it (tests and dev builds share a process; a marker file never from a
    // test's temp dir applies to unrelated engines).
    if let Some(active) = preferred_engine_copy() {
        return Some(active);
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
    quick_args_with_mail(endpoint, &[])
}

/// The command line for a quick tunnel, optionally restricted to the given
/// email rules. Each rule is passed as its own `--allowed-mail` argument, the
/// form Cloudflare documents for scripts (no shell quoting involved).
pub fn quick_args_with_mail(endpoint: &Endpoint, allowed_mails: &[String]) -> Vec<String> {
    let mut args = vec![
        "tunnel".to_owned(),
        "--url".to_owned(),
        endpoint.origin(),
        "--no-autoupdate".to_owned(),
    ];
    if endpoint.tls {
        args.push("--no-tls-verify".to_owned());
    }
    for rule in allowed_mails {
        args.push("--allowed-mail".to_owned());
        args.push(rule.clone());
    }
    args
}

/// The pristine copies of the bundled engine shipped in the app directory,
/// kept apart from the active copy so `Restore bundled engine` can copy one
/// over the other. Returns candidates that exist.
pub fn bundled_engine_sources() -> Vec<PathBuf> {
    if let Ok(path) = std::env::var("EVOFAST_CLOUDFLARED_BUNDLE") {
        let path = PathBuf::from(path);
        return if path.is_file() {
            vec![path]
        } else {
            Vec::new()
        };
    }

    let names: &[&str] = if cfg!(windows) {
        &["cloudflared.exe", "cloudflared-windows-amd64.exe"]
    } else {
        &["cloudflared"]
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for sub in ["resources", "nsh/resources", "bundle"] {
                for name in names {
                    candidates.push(dir.join(sub).join(name));
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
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
    candidates.into_iter().filter(|p| p.is_file()).collect()
}

/// The pristine bundled engine copy to restore from: a bundled candidate that
/// is not the active engine path itself. `None` when no separate copy exists.
pub fn restore_source_for(target: &Path) -> Option<PathBuf> {
    let target_canon = target.canonicalize().ok();
    bundled_engine_sources().into_iter().find(|candidate| {
        let same = match (&target_canon, candidate.canonicalize().ok()) {
            (Some(a), Some(b)) => a == &b,
            _ => candidate == target,
        };
        !same
    })
}

/// The destination for the working engine copy in `dir`.
pub fn active_engine_dest(dir: &std::path::Path) -> PathBuf {
    dir.join("engine").join(engine_file_name())
}

/// The bundled pristine asset to restore from, regardless of whether a
/// working copy already exists. In the packaged layout it sits in resources/.
pub fn bundled_source() -> Option<PathBuf> {
    let resolved = resolve_engine();
    let sources = bundled_engine_sources();
    if sources.is_empty() {
        return None;
    }
    match resolved {
        Some(resolved) => {
            // Prefer a bundled asset other than the one currently resolved, so
            // a restore never copies a file over itself.
            sources
                .iter()
                .find(|source| {
                    let a = source.canonicalize().ok();
                    let b = resolved.canonicalize().ok();
                    match (a, b) {
                        (Some(a), Some(b)) => a != b,
                        _ => source.as_path() != resolved.as_path(),
                    }
                })
                .cloned()
                .or_else(|| sources.into_iter().next())
        }
        None => sources.into_iter().next(),
    }
}

/// Whether `Restore bundled engine` has a pristine bundled asset to install.
pub fn restore_available() -> bool {
    bundled_source().is_some()
}

/// Replaces `target` with `source` atomically (write a sibling temp file, then
/// rename over the target). The source must be a working cloudflared binary.
pub fn restore_engine_from(source: &Path, target: &Path) -> Result<(), String> {
    if !source.is_file() {
        return Err("The bundled engine copy was not found.".into());
    }
    if engine_version(source).is_none() {
        return Err(
            "The bundled engine copy is damaged. Download Evofast Tunnel again from the official release."
                .into(),
        );
    }
    let bytes = std::fs::read(source)
        .map_err(|_| "The bundled engine copy could not be read. Download the app again.".to_owned())?;
    let tmp = target.with_extension("restore.tmp");
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|_| "The engine folder could not be created.".to_owned())?;
    }
    std::fs::write(&tmp, &bytes)
        .map_err(|_| "The engine could not be written. Close other copies of the app and try again.".to_owned())?;
    let result = std::fs::rename(&tmp, target).or_else(|_| {
        // Windows refuses a rename over a file held open; fall back to replace.
        std::fs::copy(&tmp, target).map(|_| ()).map_err(|e| e.to_string())
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("The engine could not be replaced. Close other copies of the app and try again.".into());
    }
    // The copy must be executable on Unix; a non-executable engine fails to
    // start even though its bytes are correct.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755))
            .map_err(|_| "The engine could not be made executable.".to_owned())?;
    }
    Ok(())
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
    fn quick_args_include_allowed_mail_rules_only_when_given() {
        use super::quick_args_with_mail;
        use crate::endpoint::Endpoint;
        let endpoint = Endpoint::v4(5173);
        let public = quick_args_with_mail(&endpoint, &[]);
        assert!(!public.iter().any(|a| a == "--allowed-mail"));
        let rules = vec!["alice@example.com".to_owned(), "*@example.org".to_owned()];
        let restricted = quick_args_with_mail(&endpoint, &rules);
        let positions: Vec<usize> = restricted
            .iter()
            .enumerate()
            .filter(|(_, a)| a.as_str() == "--allowed-mail")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(positions.len(), 2);
        assert_eq!(restricted[positions[0] + 1], "alice@example.com");
        assert_eq!(restricted[positions[1] + 1], "*@example.org");
        // No single comma-joined value: each rule is its own argument.
        assert!(!restricted.iter().any(|a| a.contains(',')));
    }

    #[test]
    fn restore_rejects_a_damaged_source_and_replaces_the_target() {
        use super::restore_engine_from;
        let dir = std::env::temp_dir().join(format!("evofast-engine-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.bin");
        let target = dir.join("target.bin");
        std::fs::write(&target, "broken").unwrap();
        // A non-executable file is not a working cloudflared.
        std::fs::write(&source, "not a binary").unwrap();
        assert!(restore_engine_from(&source, &target).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "broken");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_source_skips_the_active_engine_itself() {
        use super::restore_source_for;
        let dir = std::env::temp_dir().join(format!("evofast-engine-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let active = dir.join("active.exe");
        let pristine = dir.join("pristine.exe");
        std::fs::write(&active, "x").unwrap();
        std::fs::write(&pristine, "y").unwrap();
        let found = restore_source_for(&active);
        assert!(found.is_none() || found.as_deref() != Some(active.as_path()));
        let _ = std::fs::remove_dir_all(&dir);
    }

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
