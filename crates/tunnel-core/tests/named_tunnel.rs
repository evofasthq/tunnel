//! Named tunnel provisioning tests against a local mock Cloudflare API:
//! permanent failure rollback, transient failure recovery journal, tunnel
//! adoption after a crash at the first step, and partial delete cleanup.
//! The real accelerator path (DNS + certificate + connector) needs a real
//! Cloudflare account and is validated in the controlled release test.
//!
//! These tests share the real OS keychain entry for the Cloudflare API token,
//! so they hold a process-wide lock and restore any previous value.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use tunnel_core::cf_api::CfClient;
use tunnel_core::core::Engine;
use tunnel_core::endpoint::Endpoint;
use tunnel_core::journal::{OperationKind, OperationStatus, ProvisionStep};
use tunnel_core::secrets;

static KEYCHAIN_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    body: String,
}

type Responder = Arc<dyn Fn(&Seen) -> (u16, String) + Send + Sync>;

struct MockCf {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockCf {
    fn start(responder: Responder) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let seen_thread = seen.clone();
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() {
                            continue;
                        }
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() < 2 {
                            continue;
                        }
                        let method = parts[0].to_owned();
                        let path = parts[1].to_owned();
                        let mut length = 0usize;
                        loop {
                            let mut header = String::new();
                            if reader.read_line(&mut header).is_err()
                                || header == "\r\n"
                                || header.is_empty()
                            {
                                break;
                            }
                            if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                                length = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; length];
                        if length > 0 {
                            let _ = reader.read_exact(&mut body);
                        }
                        let seen_item = Seen {
                            method,
                            path,
                            body: String::from_utf8_lossy(&body).into_owned(),
                        };
                        let (status, payload) = responder(&seen_item);
                        seen_thread.lock().unwrap().push(seen_item);
                        let mut out = stream;
                        let head = format!(
                            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = out.write_all(head.as_bytes());
                        let _ = out.write_all(payload.as_bytes());
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        MockCf {
            base: format!("http://127.0.0.1:{port}"),
            seen,
            stop,
            handle: Some(handle),
        }
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| (s.method.clone(), s.path.clone()))
            .collect()
    }
}

impl Drop for MockCf {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "evofast-named-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

/// Saves and restores the real Cloudflare API token around a test so a
/// developer's connected account is never clobbered.
struct KeychainGuard {
    previous: Option<String>,
    tunnel_keys: Vec<String>,
}

impl KeychainGuard {
    fn install(api_token: &str) -> Self {
        let previous = secrets::get_secret(secrets::API_TOKEN_KEY).ok().flatten();
        secrets::set_secret(secrets::API_TOKEN_KEY, api_token).expect("store test api token");
        KeychainGuard {
            previous,
            tunnel_keys: Vec::new(),
        }
    }

    fn track_tunnel_token(&mut self, profile_id: &str) {
        self.tunnel_keys.push(secrets::tunnel_token_key(profile_id));
    }
}

impl Drop for KeychainGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(token) => {
                let _ = secrets::set_secret(secrets::API_TOKEN_KEY, token);
            }
            None => {
                let _ = secrets::delete_secret(secrets::API_TOKEN_KEY);
            }
        }
        for key in &self.tunnel_keys {
            let _ = secrets::delete_secret(key);
        }
    }
}

fn lock_keychain() -> MutexGuard<'static, ()> {
    KEYCHAIN_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Default)]
struct DnsState {
    record: Mutex<Option<(String, String)>>,
}

fn base_responder(
    fail_dns_with: Option<(u16, &'static str)>,
    existing_tunnel: Option<&'static str>,
) -> (Responder, Arc<DnsState>) {
    let existing_tunnel = existing_tunnel.map(str::to_owned);
    let state = Arc::new(DnsState::default());
    let state_r = state.clone();
    let responder: Responder = Arc::new(move |seen| match (seen.method.as_str(), seen.path.as_str()) {
        ("GET", "/user/tokens/verify") => (
            200,
            r#"{"success":true,"result":{"id":"tok","status":"active"}}"#.into(),
        ),
        ("GET", p) if p.starts_with("/zones?per_page=") => (
            200,
            r#"{"success":true,"result":[{"id":"zone-1","name":"example.com","account":{"id":"acc-1","name":"Evofast"}}]}"#.into(),
        ),
        ("GET", p) if p.starts_with("/accounts/acc-1/cfd_tunnel?name=") => match &existing_tunnel {
            Some(id) => (
                200,
                format!(
                    r#"{{"success":true,"result":[{{"id":"{id}","name":"evofast-demo.example.com"}}]}}"#
                ),
            ),
            None => (200, r#"{"success":true,"result":[]}"#.into()),
        },
        ("POST", "/accounts/acc-1/cfd_tunnel") => {
            (200, r#"{"success":true,"result":{"id":"tun-1"}}"#.into())
        }
        ("PUT", "/accounts/acc-1/cfd_tunnel/tun-1/configurations") => {
            (200, r#"{"success":true,"result":{}}"#.into())
        }
        ("GET", p) if p.starts_with("/accounts/acc-1/cfd_tunnel/") && p.ends_with("/configurations") => (
            200,
            r#"{"success":true,"result":{"config":{"ingress":[{"hostname":"demo.example.com","service":"http://127.0.0.1:5173"},{"service":"http_status:404"}]}}}"#.into(),
        ),
        ("GET", p) if p.starts_with("/zones/zone-1/dns_records?name=") => {
            let record = state_r.record.lock().unwrap().clone();
            match record {
                Some((id, content)) => (
                    200,
                    format!(
                        r#"{{"success":true,"result":[{{"id":"{id}","type":"CNAME","name":"demo.example.com","content":"{content}"}}]}}"#
                    ),
                ),
                None => (200, r#"{"success":true,"result":[]}"#.into()),
            }
        }
        ("POST", "/zones/zone-1/dns_records") => match fail_dns_with {
            Some((status, payload)) => (status, payload.into()),
            None => {
                let value: serde_json::Value =
                    serde_json::from_str(&seen.body).unwrap_or(serde_json::Value::Null);
                let content = value
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                *state_r.record.lock().unwrap() = Some(("rec-1".into(), content));
                (200, r#"{"success":true,"result":{"id":"rec-1"}}"#.into())
            }
        },
        ("GET", "/accounts/acc-1/cfd_tunnel/tun-1/token") => {
            (200, r#"{"success":true,"result":"connector-token-abc"}"#.into())
        }
        ("GET", "/accounts/acc-1/cfd_tunnel/tun-1/connections") => {
            (200, r#"{"success":true,"result":[]}"#.into())
        }
        ("DELETE", "/zones/zone-1/dns_records/rec-1") => {
            *state_r.record.lock().unwrap() = None;
            (200, r#"{"success":true,"result":{"id":"rec-1"}}"#.into())
        }
        ("DELETE", "/accounts/acc-1/cfd_tunnel/tun-1") => {
            (200, r#"{"success":true,"result":{"id":"tun-1"}}"#.into())
        }
        _ => (404, r#"{"success":false,"errors":[{"code":1000,"message":"not found"}]}"#.into()),
    });
    (responder, state)
}

/// Spawns the listener harness child process on a fresh port and waits until
/// target identity resolves it.
fn start_listener() -> (std::process::Child, u16) {
    let exe = std::env::current_exe().expect("current exe");
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let child = std::process::Command::new(exe)
        .args([
            "--exact",
            "listener_harness_child",
            "--nocapture",
            "--ignored",
        ])
        .env("EVOFAST_NAMED_LISTENER_PORT", port.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn listener");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if tunnel_core::target::identify_port(port).is_some() {
            return (child, port);
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("listener harness did not bind port {port}");
}

/// Harness test run as a child process: binds `EVOFAST_NAMED_LISTENER_PORT`.
#[test]
#[ignore]
fn listener_harness_child() {
    let Ok(port) = std::env::var("EVOFAST_NAMED_LISTENER_PORT") else {
        return;
    };
    let port: u16 = port.parse().unwrap();
    let _listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

#[test]
fn permanent_dns_failure_rolls_back_the_created_tunnel() {
    let _lock = lock_keychain();
    let dir = temp_dir("rollback");
    let _guard = KeychainGuard::install("api-token-test");
    let (responder, _state) = base_responder(
        Some((400, r#"{"success":false,"errors":[{"code":1004,"message":"DNS Validation Error"}]}"#)),
        None,
    );
    let mock = MockCf::start(responder);

    let engine = Engine::new(Some(dir.clone()));
    engine.set_cf_base(&mock.base);
    engine.set_cloudflare_token("api-token-test").expect("connect");
    let (mut child, port) = start_listener();

    let err = engine
        .provision_named("zone-1", "demo", "Demo", Endpoint::v4(port))
        .expect_err("permanent DNS failure must fail");
    assert!(err.contains("DNS"), "unexpected error: {err}");

    let calls = mock.calls();
    let methods: Vec<String> = calls.iter().map(|(m, p)| format!("{m} {p}")).collect();
    assert!(
        methods.contains(&"POST /accounts/acc-1/cfd_tunnel".to_owned()),
        "{methods:?}"
    );
    assert!(
        methods.contains(&"PUT /accounts/acc-1/cfd_tunnel/tun-1/configurations".to_owned()),
        "{methods:?}"
    );
    assert!(
        methods.contains(&"DELETE /accounts/acc-1/cfd_tunnel/tun-1".to_owned()),
        "rollback must delete the created tunnel: {methods:?}"
    );
    assert!(!methods.iter().any(|m| m.starts_with("DELETE /zones/")), "{methods:?}");
    assert!(engine.named_profiles().is_empty());
    assert!(engine.operations().is_empty());

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn transient_failure_keeps_a_journal_and_recovery_completes_without_duplicate_create() {
    let _lock = lock_keychain();
    let dir = temp_dir("recover");
    let mut guard = KeychainGuard::install("api-token-test");
    guard.track_tunnel_token("named-1");
    let (responder, _state) = base_responder(
        Some((500, "upstream down".into())),
        None,
    );
    let mock = MockCf::start(responder);

    let engine = Engine::new(Some(dir.clone()));
    engine.set_cf_base(&mock.base);
    engine.set_cloudflare_token("api-token-test").expect("connect");
    let (mut child, port) = start_listener();

    let err = engine
        .provision_named("zone-1", "demo", "Demo", Endpoint::v4(port))
        .expect_err("transient DNS failure must fail for now");
    assert!(err.contains("Could not reach Cloudflare"), "unexpected: {err}");

    let ops = engine.operations();
    assert_eq!(ops.len(), 1, "journal entry must remain: {ops:?}");
    assert_eq!(ops[0].kind, OperationKind::Provision);
    assert_eq!(ops[0].status, OperationStatus::InProgress);
    assert_eq!(ops[0].step, ProvisionStep::Ingress);
    assert_eq!(ops[0].tunnel_id.as_deref(), Some("tun-1"));
    let created_before = mock
        .calls()
        .iter()
        .filter(|(m, p)| m == "POST" && p == "/accounts/acc-1/cfd_tunnel")
        .count();
    assert_eq!(created_before, 1, "create must not be repeated on transient failure");

    drop(engine);
    drop(mock);

    // A healthy API: the tunnel already exists and is adopted by name.
    let (responder, _state) = base_responder(None, Some("tun-1"));
    let mock_healthy = MockCf::start(responder);
    let engine = Engine::new(Some(dir.clone()));
    engine.set_cf_base(&mock_healthy.base);
    let ops = engine.operations();
    assert_eq!(ops.len(), 1, "journal must survive restart");
    let op_id = ops[0].id.clone();
    let profile_id = engine.recover_operation(&op_id).expect("recovery should complete");
    assert_eq!(profile_id, "named-1");

    let profiles = engine.named_profiles();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].profile.hostname, "demo.example.com");
    assert!(profiles[0].token_ready);
    assert_eq!(
        secrets::get_secret(&secrets::tunnel_token_key("named-1")).unwrap().as_deref(),
        Some("connector-token-abc")
    );
    let calls = mock_healthy.calls();
    let creates = calls
        .iter()
        .filter(|(m, p)| m == "POST" && p == "/accounts/acc-1/cfd_tunnel")
        .count();
    assert_eq!(
        creates, 0,
        "recovery must adopt the tunnel, not create a duplicate: {calls:?}"
    );
    assert!(engine.operations().is_empty(), "journal removed after completion");

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn delete_permanently_removes_dns_and_tunnel() {
    let _lock = lock_keychain();
    let dir = temp_dir("delete");
    let mut guard = KeychainGuard::install("api-token-test");
    let (responder, _state) = base_responder(None, None);
    let mock = MockCf::start(responder);

    let engine = Engine::new(Some(dir.clone()));
    engine.set_cf_base(&mock.base);
    engine.set_cloudflare_token("api-token-test").expect("connect");
    let (mut child, port) = start_listener();
    let profile_id = engine
        .provision_named("zone-1", "demo", "Demo", Endpoint::v4(port))
        .expect("provision");
    guard.track_tunnel_token(&profile_id);
    assert_eq!(engine.named_profiles().len(), 1);

    engine
        .delete_named_permanently(&profile_id)
        .expect("delete permanently");
    assert!(engine.named_profiles().is_empty());
    assert!(engine.operations().is_empty());
    let calls = mock.calls();
    let methods: Vec<String> = calls.iter().map(|(m, p)| format!("{m} {p}")).collect();
    assert!(
        methods.contains(&"DELETE /zones/zone-1/dns_records/rec-1".to_owned()),
        "{methods:?}"
    );
    assert!(
        methods.contains(&"DELETE /accounts/acc-1/cfd_tunnel/tun-1".to_owned()),
        "{methods:?}"
    );
    assert_eq!(
        secrets::get_secret(&secrets::tunnel_token_key(&profile_id)).unwrap(),
        None,
        "local connector token must be removed"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn delete_stops_when_dns_record_was_changed_outside_evofast() {
    let _lock = lock_keychain();
    let dir = temp_dir("delete-changed");
    let mut guard = KeychainGuard::install("api-token-test");
    let (responder, _state) = base_responder(None, None);
    let mock = MockCf::start(responder);

    let engine = Engine::new(Some(dir.clone()));
    engine.set_cf_base(&mock.base);
    engine.set_cloudflare_token("api-token-test").expect("connect");
    let (mut child, port) = start_listener();
    let profile_id = engine
        .provision_named("zone-1", "demo", "Demo", Endpoint::v4(port))
        .expect("provision");
    guard.track_tunnel_token(&profile_id);

    drop(mock);
    let foreign: Responder = Arc::new(|seen| match (seen.method.as_str(), seen.path.as_str()) {
        ("GET", p) if p.starts_with("/zones/zone-1/dns_records?name=") => (
            200,
            r#"{"success":true,"result":[{"id":"rec-1","type":"CNAME","name":"demo.example.com","content":"other.example.net"}]}"#.into(),
        ),
        ("GET", "/accounts/acc-1/cfd_tunnel/tun-1/connections") => {
            (200, r#"{"success":true,"result":[]}"#.into())
        }
        ("DELETE", "/zones/zone-1/dns_records/rec-1") => {
            (200, r#"{"success":true,"result":{"id":"rec-1"}}"#.into())
        }
        ("DELETE", "/accounts/acc-1/cfd_tunnel/tun-1") => {
            (200, r#"{"success":true,"result":{"id":"tun-1"}}"#.into())
        }
        _ => (200, r#"{"success":true,"result":[]}"#.into()),
    });
    let mock2 = MockCf::start(foreign);
    engine.set_cf_base(&mock2.base);

    let err = engine
        .delete_named_permanently(&profile_id)
        .expect_err("foreign DNS must stop deletion");
    assert!(err.contains("changed outside Evofast"), "{err}");
    assert_eq!(engine.named_profiles().len(), 1);
    let ops = engine.operations();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].status, OperationStatus::NeedsAttention);
    assert!(ops[0].tunnel_id.is_some(), "tunnel must be kept for retry");
    let calls = mock2.calls();
    assert!(
        !calls.iter().any(|(m, _)| m == "DELETE"),
        "no remote deletion may happen when DNS was changed: {calls:?}"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn find_tunnel_by_name_and_ingress_helpers_parse_the_api() {
    let (responder, _state) = base_responder(None, Some("tun-9"));
    let mock = MockCf::start(responder);
    let client = CfClient::with_base("tok", &mock.base);
    let found = client.find_tunnel_by_name("acc-1", "evofast-demo.example.com").unwrap();
    assert_eq!(found.as_deref(), Some("tun-9"));
    let rules = client.get_ingress("acc-1", "tun-1").unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].service, "http://127.0.0.1:5173");
    assert_eq!(rules[1].service, "http_status:404");
}
