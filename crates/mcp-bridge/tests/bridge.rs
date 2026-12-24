//! Tests for the MCP bridge: it runs as its own process, speaks JSON-RPC over
//! stdio, and talks to the desktop core over the native pipe. It must not
//! depend on a GUI process owning its lifecycle.

use std::io::Write;
use std::process::{Child, Command, Stdio};

fn bridge_bin() -> std::path::PathBuf {
    // Cargo sets this for integration tests of a crate with a [[bin]] target.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_evofast-tunnel-mcp"))
}

fn spawn_bridge(pipe: &str) -> Child {
    Command::new(bridge_bin())
        .arg(format!("--pipe={pipe}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bridge")
}

fn send(child: &mut Child, line: &str) {
    let stdin = child.stdin.as_mut().expect("stdin");
    writeln!(stdin, "{line}").expect("write request");
    stdin.flush().expect("flush");
}

fn read_line(child: &mut Child) -> serde_json::Value {
    // Read byte-wise: a fresh BufReader per call could buffer past the
    // newline and swallow the next response.
    use std::io::Read;
    let stdout = child.stdout.as_mut().expect("stdout");
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stdout.read(&mut byte).expect("read response");
        assert!(n > 0, "bridge closed stdout before a complete response");
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    let line = String::from_utf8_lossy(&line);
    serde_json::from_str(line.trim()).expect("valid json response")
}

fn missing_endpoint() -> String {
    #[cfg(windows)]
    {
        r"\\.\pipe\evofast-tunnel-test-nonexistent".into()
    }
    #[cfg(unix)]
    {
        std::env::temp_dir()
            .join(format!("evofast-tunnel-test-nonexistent-{}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned()
    }
}

fn test_endpoint(kind: &str) -> String {
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\evofast-tunnel-test-{kind}-{}", std::process::id())
    }
    #[cfg(unix)]
    {
        let dir = std::env::temp_dir();
        dir.join(format!(
            "evofast-tunnel-test-{kind}-{}.sock",
            std::process::id()
        ))
        .to_string_lossy()
        .into_owned()
    }
}

#[test]
fn bridge_answers_stdio_without_a_core_or_gui() {
    let mut child = spawn_bridge(&missing_endpoint());
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    );
    let response = read_line(&mut child);
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 1);
    assert_eq!(response["error"]["data"]["code"], "ERR_APP_NOT_RUNNING");
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(any(windows, unix))]
#[test]
fn bridge_negotiates_protocol_and_lists_the_five_tools_from_the_core() {
    use std::thread;

    let pipe = test_endpoint("core");
    let server = mcp_bridge::ipc::PipeServer::bind(&pipe).expect("bind pipe");
    let core = thread::spawn(move || {
        server.serve(|request| {
            let id = request.get("id").cloned().unwrap_or(serde_json::Value::Null);
            let op = request["op"].as_str().unwrap_or("");
            let result = match op {
                "hello" => serde_json::json!({
                    "app": "evofast-tunnel",
                    "version": "0.4.0-test",
                    "data_dir": std::env::temp_dir().to_string_lossy(),
                    "ai_management": "off",
                }),
                _ => serde_json::json!({}),
            };
            serde_json::json!({ "ok": true, "id": id, "result": result })
        })
    });

    let mut child = spawn_bridge(&pipe);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"Claude Code","version":"1.0"}}}"#,
    );
    let init = read_line(&mut child);
    assert_eq!(init["result"]["protocolVersion"], "2026-07-28");
    assert_eq!(init["result"]["serverInfo"]["name"], "evofast-tunnel");

    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    );
    let list = read_line(&mut child);
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "list_ports",
            "list_tunnels",
            "create_tunnel",
            "get_tunnel_status",
            "stop_tunnel"
        ]
    );

    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}"#,
    );
    let pong = read_line(&mut child);
    assert_eq!(pong["result"], serde_json::json!({}));

    let _ = child.kill();
    let _ = child.wait();
    let _ = core.join();
}

#[cfg(any(windows, unix))]
#[test]
fn bridge_reports_pending_pairing_as_an_actionable_tool_error() {
    use std::thread;

    let pipe = test_endpoint("pair");
    let empty_dir = std::env::temp_dir().join(format!("evofast-bridge-pair-{}", std::process::id()));
    std::fs::create_dir_all(&empty_dir).unwrap();
    let server = mcp_bridge::ipc::PipeServer::bind(&pipe).expect("bind pipe");
    let dir_clone = empty_dir.clone();
    let core = thread::spawn(move || {
        server.serve(move |request| {
            let id = request.get("id").cloned().unwrap_or(serde_json::Value::Null);
            let op = request["op"].as_str().unwrap_or("");
            match op {
                "hello" => serde_json::json!({
                    "ok": true,
                    "id": id,
                    "result": {
                        "app": "evofast-tunnel",
                        "version": "0.4.0-test",
                        "data_dir": dir_clone.to_string_lossy(),
                        "ai_management": "off",
                    },
                }),
                "pair" => serde_json::json!({
                    "ok": true,
                    "id": id,
                    "result": { "pairing_id": "pair-1" },
                }),
                "pair_poll" => serde_json::json!({
                    "ok": true,
                    "id": id,
                    "result": { "status": "pending" },
                }),
                _ => serde_json::json!({
                    "ok": false,
                    "id": id,
                    "error": { "code": "ERR_INVALID_ARGUMENT", "message": "unexpected op" },
                }),
            }
        })
    });

    let mut child = spawn_bridge(&pipe);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"Claude Code","version":"1.0"}}}"#,
    );
    let init = read_line(&mut child);
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");

    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_tunnel","arguments":{"target":"5173"}}}"#,
    );
    let response = read_line(&mut child);
    assert_eq!(response["id"], 2);
    assert_eq!(response["result"]["isError"], true);
    assert_eq!(
        response["result"]["structuredContent"]["code"],
        "ERR_NOT_AUTHORIZED"
    );
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("Pairing needs your approval"), "{text}");

    let _ = child.kill();
    let _ = child.wait();
    let _ = core.join();
    let _ = std::fs::remove_dir_all(&empty_dir);
}

/// End-to-end: real desktop core IPC server, real bridge process, real
/// pairing, keychain credential, and a tool call that reaches the core.
/// Only `cloudflared` is skipped (`set_ai_skip_engine`), so this proves the
/// authorization and pairing path across processes without spawning tunnels.
#[cfg(any(windows, unix))]

/// Probes the OS keychain in a worker thread so a blocked system prompt
/// cannot hang the test binary.
fn keychain_usable() -> bool {
    let probe = format!("test-bridge-probe-{}", std::process::id());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ok = tunnel_core::secrets::set_secret(&probe, "ok").is_ok();
        if ok {
            let _ = tunnel_core::secrets::delete_secret(&probe);
        }
        let _ = tx.send(ok);
    });
    rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or(false)
}

#[test]
fn bridge_completes_pairing_and_calls_the_real_core_over_the_pipe() {
    let dir = std::env::temp_dir().join(format!(
        "evofast-bridge-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let pipe = test_endpoint("e2e");
    // The e2e path needs a real shared OS keychain: the core writes the
    // credential and the separate bridge process reads it.
    // - Headless Linux has no Secret Service daemon.
    // - A headless macOS runner has a login Keychain but any access blocks on
    //   a system prompt that nobody can answer, so the probe is bounded and
    //   macOS CI is skipped outright.
    if cfg!(target_os = "macos") && std::env::var_os("CI").is_some() {
        eprintln!("macOS CI has no interactive Keychain; skipping cross-process credential test");
        return;
    }
    if !keychain_usable() {
        eprintln!("OS keychain unavailable; skipping cross-process credential test");
        return;
    }

    let engine = tunnel_core::Engine::new(Some(dir.clone()));
    engine.set_ai_skip_engine(true);
    engine.set_ai_test_credential_prefix(&format!("test-bridge-e2e-{}", std::process::id()));
    engine.set_ai_management(true);
    tunnel_core::ipc::serve(engine.clone(), &pipe).expect("serve core pipe");

    let mut child = spawn_bridge(&pipe);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"Claude Code","version":"1.0"}}}"#,
    );
    let init = read_line(&mut child);
    assert_eq!(init["result"]["protocolVersion"], "2026-07-28");

    // The bridge opened a pairing request; the user approves it in the GUI.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let pairing = loop {
        if let Some(p) = engine.ai_view().pending_pairings.into_iter().next() {
            break p;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bridge did not request pairing"
        );
        std::thread::sleep(std::time::Duration::from_millis(30));
    };
    assert_eq!(pairing.client_label, "Claude Code");
    engine.resolve_pairing(&pairing.id, true).expect("approve pairing");

    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tunnels","arguments":{}}}"#,
    );
    let response = read_line(&mut child);
    assert_eq!(response["id"], 2);
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_eq!(
        response["result"]["structuredContent"]["tunnels"],
        serde_json::json!([])
    );

    // A second call reuses the pointer and credential without pairing again.
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_ports","arguments":{}}}"#,
    );
    let response = read_line(&mut child);
    assert_eq!(response["id"], 3);
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert!(response["result"]["structuredContent"]["ports"].is_array());

    // Revoking deletes the credential and later calls fail with NOT_AUTHORIZED.
    let integration_id = engine.ai_view().integrations[0].id.clone();
    engine
        .revoke_integration(&integration_id)
        .expect("revoke integration");
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_tunnels","arguments":{}}}"#,
    );
    let response = read_line(&mut child);
    assert_eq!(response["result"]["isError"], true);
    assert_eq!(
        response["result"]["structuredContent"]["code"],
        "ERR_NOT_AUTHORIZED"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

