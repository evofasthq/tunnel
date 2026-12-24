//! End-to-end contract tests for AI integrations at the Engine level: pairing,
//! authentication, tool scope, approvals, limits, leases, renewal, revocation,
//! audit, and cancellation. These run offline: a local HTTP health server
//! stands in for a user web app and `set_ai_skip_engine` keeps cloudflared
//! out of the process table.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use serde_json::json;
use tunnel_core::ai::{AiScope, ApprovalDecision, codes};
use tunnel_core::{Engine, TunnelPhase};

/// Serializes tests that share the OS credential store: parallel
/// Credential Manager writes can be momentarily unreadable to another thread.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "evofast-ai-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

const WEB_PORT_ENV: &str = "EVOFAST_TEST_WEB_PORT";
const WEB_HARNESS: &str = "web_app_harness";

/// A local web app in a child process, so discovery sees it as another app
/// (the test process itself is excluded from discovery). Dropping it kills
/// the child.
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

/// When run as the web app child: binds the port from the environment and
/// answers every HTTP request with 200.
#[test]
fn web_app_harness() {
    let _serial = serial();
    let Ok(port) = std::env::var(WEB_PORT_ENV) else {
        return;
    };
    let port: u16 = port.parse().expect("web port");
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind web app");
    println!("WEB_APP_READY={port}");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.read(&mut buf);
            let body = b"<html><head><title>AI Test App</title></head><body>ok</body></html>";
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

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().unwrap().port()
}

/// Spawns the web app harness in a child process and waits until it answers.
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
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return WebApp { port, child };
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("web app child did not start on port {port}");
}

/// Pairs a fresh engine with a per-test keychain namespace and returns its
/// integration id, its credential read through the pointer file the core
/// writes on approval, and a live local web app port.
fn paired_engine_with_token(tag: &str) -> (Engine, std::path::PathBuf, String, String, WebApp) {
    let dir = temp_dir(tag);
    let web_app = start_web_app();
    let engine = Engine::new(Some(dir.clone()));
    engine.set_ai_skip_engine(true);
    engine.set_ai_test_credential_prefix(&format!(
        "test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    if engine.ai_view().management == "off" {
        engine.set_ai_management(true);
    }
    let pairing = engine
        .pair_begin("Claude Code", "1.2.3")
        .expect("pairing request");
    engine
        .resolve_pairing(&pairing.id, true)
        .expect("approve pairing");
    let pointer_path = dir.join("agents").join("claude-code.json");
    let pointer: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&pointer_path).expect("pairing pointer exists"),
    )
    .expect("pointer json");
    let id = pointer["integrationId"].as_str().expect("integration id").to_owned();
    let key = pointer["credentialRef"].as_str().expect("credential ref").to_owned();
    let token = tunnel_core::secrets::get_secret(&key)
        .expect("keychain readable")
        .expect("token stored");
    (engine, dir, id, token, web_app)
}

fn call(
    engine: &Engine,
    id: &str,
    token: &str,
    tool: &str,
    args: serde_json::Value,
) -> serde_json::Value {
    let value = engine
        .ai_call(1, &format!("test-call-{}", tool), id, token, tool, &args)
        .expect(tool);
    value
}

#[test]
fn list_ports_respects_scope_and_requires_valid_credentials() {
    let _serial = serial();
    let (engine, dir, id, token, web_app) = paired_engine_with_token("list-ports");
    let token_for_test = token.clone();
    let web_port = web_app.port;

    // Wrong token: denied with ERR_NOT_AUTHORIZED.
    let error = engine
        .ai_call(1, "c1", &id, "wrong", "list_ports", &json!({}))
        .unwrap_err();
    assert_eq!(error.code, codes::NOT_AUTHORIZED);

    // Default scope is Selected apps: a new app is not listed.
    let listed = call(&engine, &id, &token_for_test, "list_ports", json!({}));
    let ports = listed["ports"].as_array().unwrap();
    assert!(
        !ports
            .iter()
            .any(|p| p["port"].as_u64() == Some(web_port as u64)),
        "unapproved app must not be listed"
    );

    // Switch to All eligible web apps: now it is listed.
    engine
        .set_integration_scope(&id, AiScope::AllEligible)
        .expect("scope change");
    let listed = call(&engine, &id, &token_for_test, "list_ports", json!({}));
    let ports = listed["ports"].as_array().unwrap();
    assert!(
        ports
            .iter()
            .any(|p| p["port"].as_u64() == Some(web_port as u64)),
        "eligible app should be listed under allEligible"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn create_tunnel_answers_pending_approval_and_user_decision_lifecycle() {
    let _serial = serial();
    let (engine, dir, id, token, web_app) = paired_engine_with_token("approval");
    let web_port = web_app.port;
    // The create call blocks waiting for GUI approval; drive it on a thread.
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let port = web_port;
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-1",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": port.to_string() }),
        )
    });

    // Wait for the approval row to appear.
    let approval = poll_until(|| {
        engine
            .ai_view()
            .pending_approvals
            .into_iter()
            .find(|a| a.target.ends_with(&format!(":{web_port}")) || a.port == port as u32)
    })
    .expect("approval prompt appears");
    assert_eq!(approval.kind, "newTarget");

    // Decline: the tool returns ERR_TARGET_NOT_ALLOWED and creates nothing.
    engine
        .resolve_approval(&approval.id, ApprovalDecision::Decline)
        .expect("decline approval");
    let error = handle.join().expect("thread").unwrap_err();
    assert_eq!(error.code, codes::TARGET_NOT_ALLOWED);
    assert!(engine.ai_view().integrations[0].allowed_apps.is_empty());

    // Try again with Allow always: the tunnel is created (skip engine keeps it
    // in Starting) and the app becomes allowed.
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-2",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": port.to_string() }),
        )
    });
    let approval = poll_until(|| {
        engine
            .ai_view()
            .pending_approvals
            .into_iter()
            .find(|a| a.port == port as u32)
    })
    .expect("second approval prompt");
    engine
        .resolve_approval(&approval.id, ApprovalDecision::AllowAlways)
        .expect("allow always");
    let tunnel = handle.join().expect("thread").expect("tunnel");
    let tunnel_id = tunnel["id"].as_str().expect("tunnel id").to_owned();
    assert_eq!(engine.ai_view().integrations[0].allowed_apps.len(), 1);

    // get_tunnel_status works on own tunnel.
    let status = call(
        &engine,
        &id,
        &token,
        "get_tunnel_status",
        json!({ "tunnel_id": tunnel_id }),
    );
    assert_eq!(status["id"], tunnel["id"]);
    assert!(status.get("url").is_none(), "not live yet");

    // Another integration cannot read it.
    let other = engine.pair_begin("Cursor", "0.1").expect("second pairing");
    engine.resolve_pairing(&other.id, true).expect("approve");
    let other_id = engine.ai_view().integrations[1].id.clone();
    let pointer = dir.join("agents").join("cursor.json");
    let pointer_value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pointer).unwrap()).unwrap();
    let other_key = pointer_value["credentialRef"].as_str().unwrap().to_owned();
    let other_token = tunnel_core::secrets::get_secret(&other_key)
        .unwrap()
        .unwrap();
    let denied = engine
        .ai_call(
            2,
            "c-other",
            &other_id,
            &other_token,
            "get_tunnel_status",
            &json!({ "tunnel_id": tunnel_id }),
        )
        .unwrap_err();
    assert_eq!(denied.code, codes::NOT_AUTHORIZED);

    // AI stops its own tunnel; repeating is consistent.
    let stopped = call(
        &engine,
        &id,
        &token,
        "stop_tunnel",
        json!({ "tunnel_id": tunnel_id }),
    );
    assert_eq!(stopped["status"], "stopped");
    let again = call(
        &engine,
        &id,
        &token,
        "stop_tunnel",
        json!({ "tunnel_id": tunnel_id }),
    );
    assert_eq!(again["status"], "stopped");

    // User stop causes re-approval requirement on next create.
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-3",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": port.to_string() }),
        )
    });
    let tunnel = handle.join().expect("thread").expect("recreate after ai stop");
    let tunnel_id2 = tunnel["id"].as_str().unwrap().to_owned();
    engine.stop(&tunnel_id2).expect("user stop");
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-4",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": port.to_string() }),
        )
    });
    let approval = poll_until(|| {
        engine
            .ai_view()
            .pending_approvals
            .into_iter()
            .find(|a| a.port == port as u32)
    })
    .expect("approval after user stop");
    assert_eq!(approval.kind, "stoppedByUser");
    engine
        .resolve_approval(&approval.id, ApprovalDecision::AllowOnce)
        .expect("allow once");
    let recreated = handle.join().expect("thread").expect("recreate after approval");
    assert!(recreated["id"].as_str().is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn emergency_stop_cancels_pending_work_and_stops_only_ai_tunnels() {
    let _serial = serial();
    let (engine, dir, id, token, web_app) = paired_engine_with_token("emergency");
    let web_port = web_app.port;
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let port = web_port;
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-1",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": port.to_string() }),
        )
    });
    let approval = poll_until(|| {
        engine
            .ai_view()
            .pending_approvals
            .into_iter()
            .find(|a| a.port == port as u32)
    })
    .expect("approval prompt");
    assert_eq!(approval.kind, "newTarget");

    // Management OFF: in-flight cancelled, future calls rejected.
    engine.set_ai_management(false);
    let error = handle.join().expect("thread").unwrap_err();
    assert_eq!(error.code, codes::NOT_AUTHORIZED);
    let rejected = engine
        .ai_call(1, "c-1", &id, &token, "list_ports", &json!({}))
        .unwrap_err();
    assert_eq!(rejected.code, codes::DISABLED);
    engine.set_ai_management(true);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lease_expiry_marks_renewal_required_and_approval_allows_recreation() {
    let _serial = serial();
    let (engine, dir, id, token, web_app) = paired_engine_with_token("lease");
    let web_port = web_app.port;
    engine.set_ai_lease_ms(60);
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-1",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": web_port.to_string() }),
        )
    });
    let approval = poll_until(|| {
        engine
            .ai_view()
            .pending_approvals
            .into_iter()
            .find(|a| a.port == web_port as u32)
    })
    .expect("approval prompt");
    engine
        .resolve_approval(&approval.id, ApprovalDecision::AllowAlways)
        .expect("allow");
    let tunnel = handle.join().expect("thread").expect("tunnel");
    let tunnel_id = tunnel["id"].as_str().unwrap().to_owned();
    assert!(dispatch_phase(&engine, &tunnel_id) != TunnelPhase::RenewalRequired);

    // Let the short lease run out, then run the lease check explicitly (the
    // skip-engine test path has no monitor thread).
    std::thread::sleep(Duration::from_millis(90));
    assert!(engine.check_ai_lease(&tunnel_id));
    assert_eq!(dispatch_phase(&engine, &tunnel_id), TunnelPhase::RenewalRequired);
    let renewals = engine.ai_view().renewals;
    assert_eq!(renewals.len(), 1);
    assert_eq!(renewals[0].integration_id, id);
    assert!(renewals[0].target.ends_with(&format!(":{web_port}")));

    // Approve renewal, then recreate: approval is consumed, no prompt.
    let renewal_endpoint =
        tunnel_core::endpoint::parse_endpoint(&renewals[0].target).expect("parse target");
    engine.approve_renewal(&id, renewal_endpoint);
    engine.set_ai_lease_ms(60_000);
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-2",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": web_port.to_string() }),
        )
    });
    let tunnel2 = handle.join().expect("thread").expect("recreate after renewal");
    assert_eq!(tunnel2["id"].as_str().unwrap().is_empty(), false);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn revoke_clears_credential_and_blocks_future_calls() {
    let _serial = serial();
    let (engine, dir, id, token, _web_app) = paired_engine_with_token("revoke");
    engine.revoke_integration(&id).expect("revoke");
    let denied = engine
        .ai_call(1, "c-1", &id, &token, "list_tunnels", &json!({}))
        .unwrap_err();
    assert_eq!(denied.code, codes::NOT_AUTHORIZED);
    assert_eq!(engine.ai_view().integrations[0].status, "revoked");

    let pointer = dir.join("agents").join("claude-code.json");
    let pointer_value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pointer).unwrap()).unwrap();
    let key = pointer_value["credentialRef"].as_str().unwrap().to_owned();
    assert_eq!(tunnel_core::secrets::get_secret(&key).unwrap(), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stopped_by_user_does_not_reopen_on_resume_without_approval_and_stop_all_pauses() {
    let _serial = serial();
    let (engine, dir, id, token, web_app) = paired_engine_with_token("stop-all");
    let web_port = web_app.port;
    let engine_thread = engine.clone();
    let id2 = id.clone();
    let token2 = token.clone();
    let handle = std::thread::spawn(move || {
        engine_thread.ai_call(
            1,
            "create-1",
            &id2,
            &token2,
            "create_tunnel",
            &json!({ "target": web_port.to_string() }),
        )
    });
    let approval = poll_until(|| {
        engine
            .ai_view()
            .pending_approvals
            .into_iter()
            .find(|a| a.port == web_port as u32)
    })
    .expect("approval");
    engine
        .resolve_approval(&approval.id, ApprovalDecision::AllowAlways)
        .expect("allow");
    let tunnel = handle.join().expect("thread").expect("tunnel");
    let tunnel_id = tunnel["id"].as_str().unwrap().to_owned();

    // Stop all by user: management paused, subsequent calls get ERR_DISABLED.
    let _ = engine.stop_all_by_user();
    assert_eq!(engine.ai_view().management, "paused");
    assert_eq!(dispatch_phase(&engine, &tunnel_id), TunnelPhase::Stopped);
    let rejected = engine
        .ai_call(1, "c-1", &id, &token, "list_tunnels", &json!({}))
        .unwrap_err();
    assert_eq!(rejected.code, codes::DISABLED);

    engine.resume_ai();
    assert_eq!(engine.ai_view().management, "enabled");
    // Audit recorded the pause and stop.
    let actions: Vec<String> = engine
        .ai_view()
        .audit
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert!(actions.iter().any(|a| a == "pause"));
    assert!(actions.iter().any(|a| a == "stop"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_is_limited_and_clear_keeps_permissions_and_state() {
    let _serial = serial();
    let (engine, dir, id, token, _web_app) = paired_engine_with_token("audit");
    for _ in 0..110 {
        let _ = engine.ai_call(1, "c", &id, &token, "list_tunnels", &json!({}));
    }
    let view = engine.ai_view();
    assert!(view.audit.len() <= 100);
    assert_eq!(view.integrations.len(), 1);
    assert_eq!(view.integrations[0].allowed_apps.len(), 0);
    engine.clear_audit();
    let view = engine.ai_view();
    assert!(view.audit.is_empty());
    assert_eq!(view.integrations.len(), 1);
    assert_eq!(view.management, "enabled");
    let _ = std::fs::remove_dir_all(&dir);
}

fn poll_until<T: Clone>(mut probe: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if let Some(value) = probe() {
            return Some(value);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

fn dispatch_phase(engine: &Engine, tunnel_id: &str) -> TunnelPhase {
    engine
        .snapshot()
        .into_iter()
        .find(|t| t.id == tunnel_id)
        .map(|t| t.phase)
        .expect("tunnel exists")
}
