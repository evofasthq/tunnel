//! `evofast-tunnel-mcp`: MCP stdio bridge for Evofast Tunnel.
//!
//! Reads newline-delimited JSON-RPC 2.0 from stdin, forwards each request to
//! the desktop core over the native IPC pipe, and writes the core's response to
//! stdout. The bridge owns no state, spawns no engine, and manages no Cloudflare
//! resources: those live in the core.
//!
//! M0.7 proves the bridge runs independently of the GUI process lifecycle.

use mcp_bridge::ipc;

use std::io::{self, BufRead, BufReader, Write};

fn main() {
    let pipe = std::env::args()
        .skip(1)
        .find_map(|a| a.strip_prefix("--pipe=").map(str::to_owned))
        .unwrap_or_else(ipc::default_pipe_name);

    // The bridge does not need a GUI. If the core is not running, it still
    // answers stdio with an error rather than crashing.
    let mut core = ipc::connect(&pipe).ok();

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let request = line.trim();
        if request.is_empty() {
            continue;
        }

        // Forward to the core when connected; otherwise report that the desktop
        // is not running (ERR_APP_NOT_RUNNING, see architecture.md §5).
        let response = match core.as_mut() {
            Some(stream) => match forward(stream, request) {
                Ok(resp) => resp,
                Err(_) => {
                    core = None;
                    unavailable_error(request)
                }
            },
            None => unavailable_error(request),
        };

        if out.write_all(response.as_bytes()).is_err() {
            break;
        }
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
}

/// Writes one request line to the core and reads one response line.
fn forward(stream: &mut std::fs::File, request: &str) -> io::Result<String> {
    stream.write_all(request.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut resp = String::new();
    reader.read_line(&mut resp)?;
    Ok(resp.trim().to_owned())
}

/// Builds a JSON-RPC error for when the desktop core is not reachable.
fn unavailable_error(request: &str) -> String {
    let id = serde_json::from_str::<serde_json::Value>(request)
        .ok()
        .and_then(|v| v.get("id").cloned())
        .unwrap_or(serde_json::Value::Null);
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32000,
            "message": "ERR_APP_NOT_RUNNING",
            "data": { "code": "ERR_APP_NOT_RUNNING" }
        }
    })
    .to_string()
}
