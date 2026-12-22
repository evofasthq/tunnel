//! Tests for the MCP bridge: it runs as its own process, speaks JSON-RPC over
//! stdio, and forwards to the core over the native pipe. It must not depend on
//! a GUI process owning its lifecycle.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn bridge_bin() -> std::path::PathBuf {
    // Cargo sets this for integration tests of a crate with a [[bin]] target.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_evofast-tunnel-mcp"))
}

#[test]
fn bridge_answers_stdio_without_a_core_or_gui() {
    let mut child = Command::new(bridge_bin())
        .arg(r"--pipe=\\.\pipe\evofast-tunnel-test-nonexistent")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bridge");

    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{}}}}"#
    )
    .expect("write request");
    stdin.flush().expect("flush");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read response");

    let response: serde_json::Value =
        serde_json::from_str(line.trim()).expect("valid json response");
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 1);
    assert_eq!(response["error"]["data"]["code"], "ERR_APP_NOT_RUNNING");

    drop(stdin);
    let _ = child.wait();
}

#[cfg(windows)]
#[test]
fn bridge_forwards_requests_to_the_core_over_the_pipe() {
    use std::io::BufRead;
    use std::thread;

    // A fake core: bind a pipe, accept the bridge, read one request line and
    // answer it. This proves the bridge forwards over IPC and returns the
    // core's response, without any GUI process.
    let pipe = r"\\.\pipe\evofast-tunnel-test-core";
    let server = mcp_bridge::ipc::PipeServer::bind(pipe).expect("bind pipe");

    let core = thread::spawn(move || {
        let mut conn = server.accept().expect("accept bridge");
        let mut reader = BufReader::new(conn.try_clone().expect("clone pipe"));
        let mut request = String::new();
        reader.read_line(&mut request).expect("read request");
        let req: serde_json::Value = serde_json::from_str(request.trim()).expect("valid request");
        let id = req["id"].clone();
        let response = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": [] }
        });
        writeln!(conn, "{response}").expect("write response");
        conn.flush().expect("flush response");
    });

    let mut child = Command::new(bridge_bin())
        .arg(format!("--pipe={pipe}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bridge");

    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{{}}}}"#
    )
    .expect("write request");
    stdin.flush().expect("flush");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read response");
    let response: serde_json::Value = serde_json::from_str(line.trim()).expect("valid response");
    assert_eq!(response["id"], 7);
    assert_eq!(response["result"]["tools"], serde_json::json!([]));

    core.join().expect("core thread");
    drop(stdin);
    let _ = child.wait();
}
