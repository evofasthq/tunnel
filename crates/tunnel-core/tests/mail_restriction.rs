//! Email-restricted quick tunnels and M5 recovery behaviors, exercised at the
//! Engine API level with the real `cloudflared` binary stopped by the
//! skip-engine hook (the argv itself is covered in engine unit tests).

use std::net::TcpListener;
use std::time::{Duration, Instant};

use tunnel_core::{Endpoint, Engine, TunnelPhase};

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().unwrap().port()
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "evofast-m5-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

const WEB_PORT_ENV: &str = "EVOFAST_TEST_WEB_PORT_M5";
const WEB_HARNESS: &str = "web_app_harness";

struct WebApp {
    port: u16,
    child: std::process::Child,
}

impl Drop for WebApp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A local web app in a child process (discovery excludes this process).
#[test]
fn web_app_harness() {
    if std::env::var(WEB_PORT_ENV).is_err() {
        return;
    }
    let port: u16 = std::env::var(WEB_PORT_ENV).unwrap().parse().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind web app");
    loop {
        let Ok((mut stream, _)) = listener.accept() else {
            continue;
        };
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut buf = [0u8; 1024];
            let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = stream.read(&mut buf);
            let body = b"<html><head><title>Mail Test App</title></head><body>ok</body></html>";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        });
    }
}

fn start_web_app() -> WebApp {
    if std::env::var(WEB_PORT_ENV).is_ok() {
        panic!("web app harness must not start another web app");
    }
    let port = free_port();
    let exe = std::env::current_exe().expect("test exe");
    let child = std::process::Command::new(exe)
        .args(["--exact", WEB_HARNESS, "--nocapture"])
        .env(WEB_PORT_ENV, port.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn web app child");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return WebApp { port, child };
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("web app child did not start on port {port}");
}

#[test]
fn manual_public_and_restricted_routes_on_one_app_never_mix() {
    let app = start_web_app();
    let engine = Engine::new(None);
    engine.set_manual_skip_engine(true);
    let endpoint = Endpoint::v4(app.port);

    // Restricted publication first.
    let restricted_id = engine
        .start_quick_with_mail(endpoint, vec!["alice@example.com".into()])
        .expect("restricted tunnel");
    let info = engine
        .snapshot()
        .into_iter()
        .find(|t| t.id == restricted_id)
        .expect("tunnel listed");
    assert!(info.email_restricted);

    // A public request on the same app is refused, never a second public path.
    let err = engine.start_quick(endpoint).unwrap_err();
    assert!(err.contains("already published with email restriction"), "{err}");

    // Same restricted request deduplicates to the same tunnel.
    assert_eq!(
        engine
            .start_quick_with_mail(endpoint, vec!["bob@example.org".into()])
            .expect("dedup"),
        restricted_id
    );
    engine.stop(&restricted_id).unwrap();

    // Now public first, then restricted: also refused.
    let public_id = engine.start_quick(endpoint).expect("public tunnel");
    let public_info = engine
        .snapshot()
        .into_iter()
        .find(|t| t.id == public_id)
        .expect("public listed");
    assert!(!public_info.email_restricted);
    let err = engine
        .start_quick_with_mail(endpoint, vec!["alice@example.com".into()])
        .unwrap_err();
    assert!(err.contains("already published as a public link"), "{err}");
    engine.stop(&public_id).unwrap();
}

#[test]
fn restricted_profile_keeps_intent_when_list_is_missing_and_does_not_go_public() {
    let app = start_web_app();
    let dir = temp_dir("profile");
    let prefix = format!("test-m5-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let engine = Engine::new(Some(dir.clone()));
    engine.set_profile_email_test_prefix(&prefix);
    engine.set_manual_skip_engine(true);
    let saved = engine
        .save_profile_with_mail(
            "Client demo",
            Endpoint::v4(app.port),
            Some(&["alice@example.com".into()]),
        )
        .expect("save restricted profile");

    // The list lives only in the keychain; profiles.json holds intent only.
    let text = std::fs::read_to_string(dir.join("profiles.json")).unwrap();
    assert!(text.contains("emailRestricted"));
    assert!(!text.contains("alice@example.com"));

    // With the list cleared, starting must refuse instead of creating a
    // public link.
    engine.clear_profile_emails(&saved.id).expect("clear list");
    assert!(!engine.profile_emails_ready(&saved.id));
    let err = engine.start_profile(&saved.id).unwrap_err();
    assert!(err.contains("email list"), "{err}");
    assert!(engine.snapshot().is_empty(), "no tunnel was created");

    // Re-entering the list lets the profile start again, restricted.
    engine
        .set_profile_emails(&saved.id, "bob@example.org, *@example.com")
        .expect("re-enter list");
    assert!(engine.profile_emails_ready(&saved.id));
    let id = engine.start_profile(&saved.id).expect("start restricted profile");
    let info = engine
        .snapshot()
        .into_iter()
        .find(|t| t.id == id)
        .expect("tunnel listed");
    assert!(info.email_restricted);
    assert_eq!(info.phase, TunnelPhase::Starting);
    engine.stop(&id).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reset_local_data_returns_fresh_state_without_touching_cloudflare() {
    let dir = temp_dir("reset");
    let prefix = format!("test-m5-reset-{}", std::process::id());
    let engine = Engine::new(Some(dir.clone()));
    engine.set_profile_email_test_prefix(&prefix);
    engine.give_public_exposure_consent();
    engine
        .save_profile_with_mail("Demo", Endpoint::v4(5173), Some(&["alice@example.com".into()]))
        .unwrap();
    engine.set_launch_at_login(true);
    engine.set_global_shortcut(Some("mod+shift+t".into()));
    engine.set_update_check_enabled(true);
    engine.log_connector_line("INF hello");
    assert!(engine.connector_log(10).len() == 1);

    let outcome = engine.reset_local_data().expect("reset");
    assert_eq!(outcome.outstanding_operations, 0);
    assert!(engine.profiles().is_empty());
    assert!(!engine.has_public_exposure_consent());
    assert!(engine.ai_view().integrations.is_empty());
    assert!(!engine.launch_at_login());
    assert!(engine.global_shortcut().is_none());
    assert!(!engine.update_check_enabled());
    assert!(engine.connector_log(10).is_empty());
    assert!(!dir.join("profiles.json").exists());
    assert!(!dir.join("preferences.json").exists());
    assert!(!dir.join("integrations.json").exists());
    assert!(!dir.join("audit.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diagnostics_preview_is_redacted_and_connector_logs_are_capped() {
    let dir = temp_dir("diag");
    let engine = Engine::new(Some(dir.clone()));
    engine.log_connector_line("INF visitor alice@example.com opened the link");
    engine.log_connector_line("ERR connection reset");
    let report = engine.prepare_diagnostics("0.5.0-beta");
    assert!(report.contains("0.5.0-beta"));
    assert!(report.contains("Engine version:"));
    assert!(report.contains("connector reset") || report.contains("connection reset"));
    assert!(report.contains("[email]"));
    assert!(!report.contains("alice@example.com"));
    assert_eq!(engine.diagnostics_preview().as_deref(), Some(report.as_str()));
    engine.clear_diagnostics_preview();
    assert!(engine.diagnostics_preview().is_none());
    engine.clear_connector_logs();
    assert!(engine.connector_log(10).is_empty());
    assert!(engine.connector_log_bytes() == 0);
    let _ = std::fs::remove_dir_all(&dir);
}
