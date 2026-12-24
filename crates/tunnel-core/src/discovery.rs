//! Local app discovery: which loopback ports serve HTTP/HTTPS, and a
//! best-effort framework label when the response gives enough evidence.
//!
//! Discovery runs only while the UI is visible (or an MCP request asks for
//! it). A port being open is never enough: the listener must answer an HTTP
//! probe as a web app. Framework labels are a hint for the user, never an
//! authorization decision.

use std::io::Read;
use std::sync::mpsc;
use std::time::Duration;

use crate::endpoint::Endpoint;

/// A web app found on a loopback port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredApp {
    pub endpoint: Endpoint,
    pub framework: Option<String>,
    pub title: Option<String>,
    pub pid: u32,
}

/// Upper bound on probed listeners; exact loopback bindings are probed
/// before wildcard sockets, and system listeners are few on a dev machine.
const MAX_PROBES: usize = 96;
/// The probe deadline for one listener.
const PROBE_TIMEOUT: Duration = Duration::from_millis(900);
/// The discovered list waits at most this long for all probes.
const DISCOVERY_DEADLINE: Duration = Duration::from_millis(3500);
/// How much of the response body is read for the framework hint.
const BODY_LIMIT: u64 = 4096;

/// Finds local web apps listening on loopback, IPv4 and IPv6.
///
/// The app's own listeners (this process and the bundled engine) are left
/// out: they are never recommendations to publish.
pub fn discover() -> Vec<DiscoveredApp> {
    discover_impl(false)
}

fn discover_impl(include_self: bool) -> Vec<DiscoveredApp> {
    let mut listeners = crate::target::loopback_listeners();
    // Exact loopback sockets first, then wildcard ones; dedupe by endpoint,
    // keeping the first (the exact loopback socket).
    listeners.sort_by_key(|l| (l.wildcard, l.endpoint.port, l.endpoint.host as u8));
    listeners.dedup_by(|a, b| a.endpoint == b.endpoint);
    listeners.truncate(MAX_PROBES);

    let own_pid = std::process::id();
    let cloudflared = crate::engine::resolve_engine();
    let candidates: Vec<_> = listeners
        .into_iter()
        .filter(|l| include_self || l.pid != own_pid)
        .filter(|l| {
            // Do not recommend the bundled connector itself.
            match &cloudflared {
                Some(path) => crate::target::identify_endpoint(&l.endpoint)
                    .map(|id| !same_file(&id.image_path, path))
                    .unwrap_or(true),
                None => true,
            }
        })
        .collect();

    let (tx, rx) = mpsc::channel();
    let total = candidates.len();
    for listener in candidates {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let result = probe_endpoint(&listener.endpoint);
            let _ = tx.send((listener, result));
        });
    }
    drop(tx);

    let mut found: Vec<DiscoveredApp> = Vec::new();
    let deadline = std::time::Instant::now() + DISCOVERY_DEADLINE;
    let mut received = 0;
    while received < total {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let Ok(done) = rx.recv_timeout(deadline - now) else {
            break;
        };
        received += 1;
        let (listener, result) = done;
        if let Some(probe) = result {
            found.push(DiscoveredApp {
                endpoint: probe.endpoint,
                framework: probe.framework,
                title: probe.title,
                pid: listener.pid,
            });
        }
    }
    found.sort_by_key(|a| (a.endpoint.port, a.endpoint.host as u8));
    found
}

fn same_file(a: &str, b: &std::path::Path) -> bool {
    let a = std::path::Path::new(a);
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a.file_name() == b.file_name(),
    }
}

struct Probe {
    endpoint: Endpoint,
    framework: Option<String>,
    title: Option<String>,
}

/// Probes a loopback endpoint as HTTP, then HTTPS. Returns the endpoint with
/// the scheme that answered as a web app.
pub fn probe_web(endpoint: Endpoint) -> Option<Endpoint> {
    probe_endpoint(&endpoint).map(|probe| probe.endpoint)
}

fn probe_endpoint(endpoint: &Endpoint) -> Option<Probe> {
    if let Some(probe) = probe_scheme(endpoint, false) {
        return Some(probe);
    }
    // An HTTPS dev server on loopback usually uses a self-signed
    // certificate; discovery only reads the response to classify it.
    probe_scheme(endpoint, true)
}

fn probe_scheme(endpoint: &Endpoint, tls: bool) -> Option<Probe> {
    let mut config = ureq::Agent::config_builder()
        .timeout_global(Some(PROBE_TIMEOUT))
        .http_status_as_error(false)
        .max_redirects(0);
    if tls {
        config = config.tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .build(),
        );
    }
    let agent: ureq::Agent = config.build().into();
    let candidate = Endpoint {
        host: endpoint.host,
        port: endpoint.port,
        tls,
    };
    let mut response = agent.get(&candidate.origin()).call().ok()?;
    let status = response.status();
    // A non-HTTP service (another protocol on the port) does not answer
    // with a valid HTTP status line; anything else is treated as a web app.
    if status.as_u16() == 0 {
        return None;
    }

    let mut header_pairs: Vec<(String, String)> = Vec::new();
    for (name, value) in response.headers() {
        if let Ok(text) = value.to_str() {
            header_pairs.push((name.as_str().to_ascii_lowercase(), text.to_owned()));
        }
    }

    let body = {
        let mut reader = response.body_mut().with_config().limit(BODY_LIMIT).reader();
        let mut buf = Vec::with_capacity(BODY_LIMIT as usize);
        let _ = reader.by_ref().take(BODY_LIMIT).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    };

    Some(Probe {
        endpoint: candidate,
        framework: detect_framework(&header_pairs, &body),
        title: detect_title(&body),
    })
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Best-effort framework label from response headers and body markers.
fn detect_framework(headers: &[(String, String)], body: &str) -> Option<String> {
    if let Some(powered) = header(headers, "x-powered-by") {
        let lower = powered.to_ascii_lowercase();
        if lower.contains("next.js") {
            return Some("Next.js".into());
        }
        if lower.contains("express") {
            return Some("Express".into());
        }
        if lower.contains("nuxt") {
            return Some("Nuxt".into());
        }
        if lower.contains("asp.net") {
            return Some("ASP.NET".into());
        }
    }
    if headers.iter().any(|(k, _)| k.starts_with("x-nextjs")) {
        return Some("Next.js".into());
    }
    if let Some(server) = header(headers, "server") {
        let lower = server.to_ascii_lowercase();
        if lower.contains("cloudflare") {
            // Not the local app's server; ignore.
        } else if lower.contains("uvicorn") {
            return Some("Python".into());
        } else if lower.contains("workspace") || lower.contains("next.js") {
            return Some("Next.js".into());
        }
    }

    let lower = body.to_ascii_lowercase();
    if lower.contains("/@vite/client") || lower.contains("vite/client") {
        return Some("Vite".into());
    }
    if lower.contains("__next_data__") || lower.contains("/_next/static/") {
        return Some("Next.js".into());
    }
    if lower.contains("__nuxt__") || lower.contains("/_nuxt/") {
        return Some("Nuxt".into());
    }
    if lower.contains("ng-version") || lower.contains("<app-root") {
        return Some("Angular".into());
    }
    if lower.contains("data-reactroot") || lower.contains("react-dom") {
        return Some("React".into());
    }
    if lower.contains("svelte") && lower.contains("script") {
        return Some("Svelte".into());
    }
    None
}

/// The `<title>` of an HTML body, trimmed, when it is reasonably short.
fn detect_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title>")? + "<title>".len();
    let end = lower[start..].find("</title>")? + start;
    let raw = body[start..end].trim();
    if raw.is_empty() || raw.len() > 80 {
        return None;
    }
    Some(raw.to_owned())
}

#[cfg(all(test, windows))]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::endpoint::Endpoint;

    use super::{detect_framework, detect_title, discover_impl};

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn detects_frameworks_from_headers_and_body_markers() {
        let vite_page = "<html><body><script type=\"module\" src=\"/@vite/client\"></script></body></html>";
        assert_eq!(detect_framework(&headers(&[]), vite_page).as_deref(), Some("Vite"));
        assert_eq!(
            detect_framework(&headers(&[("x-powered-by", "Next.js")]), "<html></html>").as_deref(),
            Some("Next.js")
        );
        assert_eq!(
            detect_framework(&headers(&[]), "<div id=\"__next\"></div><script src=\"/_next/static/chunk.js\"></script>")
                .as_deref(),
            Some("Next.js")
        );
        assert_eq!(detect_framework(&headers(&[]), "<html><body>hello</body></html>"), None);
    }

    #[test]
    fn reads_a_short_html_title() {
        assert_eq!(
            detect_title("<html><head><title> My App </title></head></html>").as_deref(),
            Some("My App")
        );
        assert_eq!(detect_title("no title"), None);
    }

    fn serve_once(status: &'static str, headers: &'static str, body: &'static str) -> (u16, Arc<AtomicBool>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let response = format!(
                            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        (port, stop)
    }

    #[test]
    fn discovery_finds_a_vite_app_and_skips_a_non_http_listener() {
        let (web_port, stop_web) = serve_once(
            "200 OK",
            "Content-Type: text/html\r\n",
            "<html><head><title>Demo</title></head><body><script src=\"/@vite/client\"></script></body></html>",
        );
        // A raw TCP listener that never answers HTTP is not a web app.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let silent_port = silent.local_addr().unwrap().port();

        // Under a loaded parallel test run, a single 900 ms probe can time
        // out before the mock answers; retry a few times before failing.
        let mut apps = discover_impl(true);
        for _ in 0..2 {
            if apps.iter().any(|a| a.endpoint == Endpoint::v4(web_port)) {
                break;
            }
            apps = discover_impl(true);
        }
        let web = apps
            .iter()
            .find(|a| a.endpoint == Endpoint::v4(web_port))
            .expect("Vite app should be discovered");
        assert_eq!(web.framework.as_deref(), Some("Vite"));
        assert_eq!(web.title.as_deref(), Some("Demo"));
        assert!(!apps.iter().any(|a| a.endpoint == Endpoint::v4(silent_port)));

        stop_web.store(true, Ordering::Relaxed);
        drop(silent);
    }
}
