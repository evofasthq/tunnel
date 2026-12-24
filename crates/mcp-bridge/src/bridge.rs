//! STDIO JSON-RPC 2.0 adapter for Evofast Tunnel's MCP tools.
//!
//! The bridge is a thin transport: it reads JSON-RPC lines from stdin, maps
//! the five approved tools to IPC calls on the desktop core, and writes the
//! responses back. Authorization, ownership, leases, limits, and audit all
//! live in the core. The bridge never spawns `cloudflared`, never talks to
//! Cloudflare, and never touches the named tunnel profiles.
//!
//! Pairing: the core returns its data directory. The bridge derives a
//! per-client pointer file name from the MCP client name and reads the
//! non-secret pointer the core writes when the user approves pairing. Until
//! then, a tool call reports that the pairing request is waiting in Evofast
//! Tunnel.
//!
//! `--self-test` proves a real bridge-to-core connection: it sends `hello`
//! through the same pipe and exits 0 on success.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::ipc::{self, BridgeError};
use crate::keychain;

const PROTOCOL_VERSION: &str = "2025-11-25";
const SUPPORTED_PROTOCOLS: &[&str] = &["2025-11-25", "2026-07-28"];
const SERVER_NAME: &str = "evofast-tunnel";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pipe = args
        .iter()
        .find_map(|a| a.strip_prefix("--pipe=").map(str::to_owned))
        .unwrap_or_else(ipc::default_pipe_name);

    if args.iter().any(|a| a == "--self-test") {
        std::process::exit(self_test(&pipe));
    }

    let bridge = Arc::new(Bridge::new(pipe));
    let out = Arc::new(Mutex::new(io::stdout()));
    let stdin = io::stdin();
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
        bridge.handle_line(request, &out);
    }
}

/// Sends `hello` through the pipe and reports success. Exit code 0 means the
/// desktop core answered over the real IPC channel.
fn self_test(pipe: &str) -> i32 {
    match ipc::call(pipe, &json!({ "op": "hello" })) {
        Ok(result) if result.get("app").and_then(Value::as_str) == Some("evofast-tunnel") => {
            println!("Connection to Evofast Tunnel succeeded.");
            0
        }
        Ok(_) => {
            eprintln!("Unexpected reply from the desktop core.");
            1
        }
        Err(error) => {
            eprintln!("{}", error.message);
            1
        }
    }
}

/// One parsed JSON-RPC request.
struct Request {
    id: Option<Value>,
    method: String,
    params: Value,
}

#[derive(Clone)]
struct Session {
    client_label: String,
    client_version: String,
    integration_id: String,
    credential_ref: String,
}

struct Bridge {
    pipe: String,
    next_call: AtomicU64,
    /// Client label and version learned at `initialize`; pairing requests and
    /// pointer lookups use them even before a session exists.
    client: Mutex<(String, String)>,
    session: Mutex<Option<Session>>,
    /// Active tool calls by JSON-RPC request id, for `notifications/cancelled`.
    calls: Mutex<HashMap<String, String>>,
}

impl Bridge {
    fn new(pipe: String) -> Self {
        Bridge {
            pipe,
            next_call: AtomicU64::new(1),
            client: Mutex::new((client_label(None), SERVER_VERSION.to_owned())),
            session: Mutex::new(None),
            calls: Mutex::new(HashMap::new()),
        }
    }

    fn call_core(&self, request: &Value) -> Result<Value, BridgeError> {
        ipc::call(&self.pipe, request)
    }

    fn write(&self, out: &Mutex<io::Stdout>, line: &str) {
        if let Ok(mut out) = out.lock() {
            if out.write_all(line.as_bytes()).is_ok()
                && out.write_all(b"\n").is_ok()
            {
                let _ = out.flush();
            }
        }
    }

    fn respond(&self, out: &Mutex<io::Stdout>, id: Value, result: Result<Value, RpcError>) {
        let line = match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string(),
            Err(error) => error.to_jsonrpc(id).to_string(),
        };
        self.write(out, &line);
    }

    fn handle_line(self: &Arc<Self>, line: &str, out: &Arc<Mutex<io::Stdout>>) {
        let request: Request = match parse_request(line) {
            Ok(request) => request,
            Err(response) => {
                self.write(out, &response);
                return;
            }
        };
        let Some(id) = request.id.clone() else {
            // Notification: never answered.
            if request.method == "notifications/cancelled" {
                self.cancel(&request.params);
            }
            return;
        };
        match request.method.as_str() {
            "initialize" => {
                let result = self.initialize(&request.params);
                self.respond(out, id, result);
            }
            "ping" => self.respond(out, id, Ok(json!({}))),
            "tools/list" => {
                let result = self.tools_list();
                self.respond(out, id, result);
            }
            "tools/call" => {
                // Tool calls run on worker threads so `notifications/cancelled`
                // is read while a publication waits for approval.
                let bridge = Arc::clone(self);
                let out = Arc::clone(out);
                let params = request.params;
                std::thread::spawn(move || {
                    let result = bridge.tools_call(&id, &params);
                    bridge.respond(&out, id, result);
                });
            }
            other => self.respond(out, id, Err(RpcError::method_not_found(other))),
        }
    }

    fn initialize(&self, params: &Value) -> Result<Value, RpcError> {
        let requested = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(PROTOCOL_VERSION);
        let version = if SUPPORTED_PROTOCOLS.contains(&requested) {
            requested
        } else {
            PROTOCOL_VERSION
        };
        let client = params.get("clientInfo");
        let client_name = client
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let client_version = client
            .and_then(|c| c.get("version"))
            .and_then(Value::as_str)
            .unwrap_or(SERVER_VERSION)
            .to_owned();
        let label = client_label(client_name.as_deref());
        *self.client.lock().unwrap_or_else(|p| p.into_inner()) =
            (label.clone(), client_version.clone());
        let _ = self.prepare_session(&label, &client_version);
        Ok(json!({
            "protocolVersion": version,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
            "instructions": "Evofast Tunnel publishes local web apps through Cloudflare Tunnel. The desktop app must be running. Publishing a new app asks the user for approval in the app.",
        }))
    }

    fn tools_list(&self) -> Result<Value, RpcError> {
        // The desktop app owns every tool; without it, tell the client why.
        self.call_core(&json!({ "op": "hello" }))
            .map_err(|_| RpcError::app_not_running())?;
        Ok(json!({ "tools": tool_definitions() }))
    }

    fn tools_call(&self, id: &Value, params: &Value) -> Result<Value, RpcError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("name is required"))?;
        let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
        if let Err(message) = validate_arguments(name, &arguments) {
            return Ok(tool_error("ERR_INVALID_ARGUMENT", &message));
        }
        // Include the process id so cancellation keys never collide across
        // bridge processes connected to the same core.
        let call_id = format!(
            "{}-call-{}",
            std::process::id(),
            self.next_call.fetch_add(1, Ordering::Relaxed)
        );
        let key = id.to_string();
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key.clone(), call_id.clone());
        let result = self.tool_call(name, &arguments, &call_id);
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
        Ok(result)
    }

    fn tool_call(&self, name: &str, arguments: &Value, call_id: &str) -> Value {
        let session = match self.ensure_session() {
            Ok(session) => session,
            Err(error) => return tool_error(&error.code, &error.message),
        };
        let token = match keychain::get_secret(&session.credential_ref) {
            Ok(Some(token)) => token,
            Ok(None) => {
                return tool_error(
                    "ERR_NOT_AUTHORIZED",
                    "This integration's credential is missing from the keychain. Connect it again from Evofast Tunnel Settings.",
                );
            }
            Err(message) => return tool_error("ERR_NOT_AUTHORIZED", &message),
        };
        let request = json!({
            "op": "ai_call",
            "integration_id": session.integration_id,
            "token": token,
            "tool": name,
            "arguments": arguments,
            "call_id": call_id,
        });
        match self.call_core(&request) {
            Ok(result) => tool_result(&result),
            Err(error) => tool_error(&error.code, &error.message),
        }
    }

    fn cancel(&self, params: &Value) {
        let Some(request_id) = params.get("requestId") else {
            return;
        };
        let key = request_id.to_string();
        let call_id = self
            .calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
        if let Some(call_id) = call_id {
            let _ = self.call_core(&json!({ "op": "cancel", "call_id": call_id }));
        }
    }

    /// Resolves the client label and version, writes it into the session, and
    /// ensures a pairing request exists when no pointer does yet.
    fn prepare_session(&self, label: &str, client_version: &str) -> Result<Session, BridgeError> {
        if let Some(existing) = self
            .session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            return Ok(Session {
                client_label: existing.client_label.clone(),
                client_version: existing.client_version.clone(),
                integration_id: existing.integration_id.clone(),
                credential_ref: existing.credential_ref.clone(),
            });
        }
        let session = self.resolve_session(label, client_version)?;
        *self.session.lock().unwrap_or_else(|p| p.into_inner()) = Some(session.clone());
        Ok(session)
    }

    fn ensure_session(&self) -> Result<Session, BridgeError> {
        if let Some(existing) = self
            .session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            return Ok(existing.clone());
        }
        let (label, version) = self.client.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let session = self.resolve_session(&label, &version)?;
        *self.session.lock().unwrap_or_else(|p| p.into_inner()) = Some(session.clone());
        Ok(session)
    }

    /// Finds the pointer for this client label, or starts a pairing request.
    /// A pending pairing returns an actionable error; the user answers in the
    /// desktop app and the client retries.
    fn resolve_session(&self, label: &str, client_version: &str) -> Result<Session, BridgeError> {
        let hello = self.call_core(&json!({ "op": "hello" }))?;
        let data_dir = hello
            .get("data_dir")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(dir) = &data_dir {
            if let Some(pointer) = read_pointer(dir, label) {
                return Ok(Session {
                    client_label: label.to_owned(),
                    client_version: client_version.to_owned(),
                    integration_id: pointer.integration_id.clone(),
                    credential_ref: pointer
                        .credential_ref
                        .unwrap_or_else(|| format!("agent-token:{}", pointer.integration_id)),
                });
            }
        }
        // Start (or reuse) the pairing request so the GUI shows it at once.
        let pairing = self.call_core(&json!({
            "op": "pair",
            "client_label": label,
            "client_version": client_version,
        }))?;
        let pairing_id = pairing
            .get("pairing_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BridgeError::new("ERR_APP_NOT_RUNNING", "The desktop core did not answer.")
            })?
            .to_owned();
        let status = self.call_core(&json!({
            "op": "pair_poll",
            "pairing_id": pairing_id,
        }))?;
        match status.get("status").and_then(Value::as_str) {
            Some("approved") => {
                let id = status
                    .get("integration_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        BridgeError::new(
                            "ERR_NOT_AUTHORIZED",
                            "The pairing answer was incomplete.",
                        )
                    })?
                    .to_owned();
                let pointer = data_dir
                    .as_deref()
                    .and_then(|dir| read_pointer(dir, label));
                Ok(Session {
                    client_label: label.to_owned(),
                    client_version: client_version.to_owned(),
                    credential_ref: pointer
                        .as_ref()
                        .and_then(|p| p.credential_ref.clone())
                        .unwrap_or_else(|| format!("agent-token:{id}")),
                    integration_id: id,
                })
            }
            Some("declined") => Err(BridgeError::new(
                "ERR_NOT_AUTHORIZED",
                "The pairing request was declined. Connect this client again from Evofast Tunnel Settings.",
            )),
            Some("expired") => Err(BridgeError::new(
                "ERR_NOT_AUTHORIZED",
                "The pairing request expired. Ask again to retry.",
            )),
            Some("pending") => Err(BridgeError::new(
                "ERR_NOT_AUTHORIZED",
                "Pairing needs your approval in Evofast Tunnel. Approve the request there, then try again.",
            )),
            _ => Err(BridgeError::new(
                "ERR_NOT_AUTHORIZED",
                "Unknown pairing answer.",
            )),
        }
    }
}

struct Pointer {
    integration_id: String,
    credential_ref: Option<String>,
}

fn read_pointer(data_dir: &str, label: &str) -> Option<Pointer> {
    let path = std::path::Path::new(data_dir)
        .join("agents")
        .join(format!("{}.json", pointer_slug(&sanitize_label(label))));
    let text = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let integration_id = value
        .get("integrationId")
        .and_then(Value::as_str)?
        .to_owned();
    let credential_ref = value
        .get("credentialRef")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(Pointer {
        integration_id,
        credential_ref,
    })
}

/// Same cleanup the core applies before naming the pointer file: only ASCII
/// alphanumerics and ` `, `-`, `_`, `.`, `/` survive, up to 40 characters.
fn sanitize_label(label: &str) -> String {
    let cleaned: String = label
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '/'))
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "MCP client".to_owned()
    } else {
        cleaned
    }
}

/// File-name-safe slug for a client label. Same algorithm as the core's
/// `ai::pointer_slug` so both sides agree on the pointer path.
fn pointer_slug(label: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in label.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-').to_owned();
    if slug.is_empty() {
        "mcp-client".to_owned()
    } else {
        slug
    }
}

/// Display label for the client. The MCP client name from `initialize` is
/// preferred, then an explicit environment override, then the parent process
/// name. The label is a display hint only; pairing proves ownership.
fn client_label(client_name: Option<&str>) -> String {
    if let Some(name) = client_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(40).collect();
        }
    }
    if let Ok(name) = std::env::var("EVOFAST_MCP_CLIENT") {
        if !name.trim().is_empty() {
            return name.trim().chars().take(40).collect();
        }
    }
    #[cfg(windows)]
    {
        if let Some(name) = parent_process_name() {
            return name;
        }
    }
    "MCP client".to_owned()
}

#[cfg(windows)]
fn parent_process_name() -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot.is_null() || snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let own = std::process::id();
        let mut parent = 0u32;
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                if entry.th32ProcessID == own {
                    parent = entry.th32ParentProcessID;
                    break;
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        if parent != 0 {
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == parent {
                        CloseHandle(snapshot);
                        let end = entry
                            .szExeFile
                            .iter()
                            .position(|c| *c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                        let label = name.trim_end_matches(".exe").to_owned();
                        if label.is_empty() {
                            return None;
                        }
                        return Some(label.chars().take(40).collect());
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
        }
        CloseHandle(snapshot);
        None
    }
}

fn parse_request(line: &str) -> Result<Request, String> {
    let value: Value = serde_json::from_str(line).map_err(|_| {
        jsonrpc_error(
            Value::Null,
            -32700,
            "Parse error",
            None,
        )
        .to_string()
    })?;
    let id = value.get("id").cloned();
    let method = value
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
    Ok(Request { id, method, params })
}

fn validate_arguments(name: &str, arguments: &Value) -> Result<(), String> {
    if !arguments.is_object() {
        return Err("arguments must be an object.".into());
    }
    match name {
        "list_ports" | "list_tunnels" => Ok(()),
        "create_tunnel" => {
            let target = arguments
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if target.is_empty() {
                return Err("target is required, for example 5173 or localhost:5173.".into());
            }
            Ok(())
        }
        "get_tunnel_status" | "stop_tunnel" => {
            let id = arguments
                .get("tunnel_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if id.is_empty() {
                return Err("tunnel_id is required.".into());
            }
            Ok(())
        }
        other => Err(format!("Unknown tool: {other}")),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_ports",
            "description": "Lists local HTTP/HTTPS web apps this integration may publish. Targets outside this integration's scope are omitted.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_tunnels",
            "description": "Lists tunnels created by this integration, with status, target, URL only when live, and lease expiry.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "create_tunnel",
            "description": "Publishes a local web app at a loopback target as a public quick tunnel for one hour. A new target asks the user for approval in the Evofast Tunnel desktop app. Returns a pending tunnel with its id before verification, and live with its public URL once verified.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Loopback target: a port such as 5173, or localhost:5173, 127.0.0.1:5173, [::1]:5173."
                    }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_tunnel_status",
            "description": "Returns the current status of one tunnel created by this integration. The public URL is included only when the tunnel is live.",
            "inputSchema": {
                "type": "object",
                "properties": { "tunnel_id": { "type": "string" } },
                "required": ["tunnel_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "stop_tunnel",
            "description": "Stops one tunnel created by this integration. Stopping an already stopped tunnel is consistent and does not change its expiry, scope, or access policy.",
            "inputSchema": {
                "type": "object",
                "properties": { "tunnel_id": { "type": "string" } },
                "required": ["tunnel_id"],
                "additionalProperties": false
            }
        }
    ])
}

fn tool_result(view: &Value) -> Value {
    let text = if view.get("tunnels").is_some() || view.get("ports").is_some() {
        serde_json::to_string_pretty(view).unwrap_or_default()
    } else {
        let status = view
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let target = view.get("target").and_then(Value::as_str).unwrap_or("");
        let mut line = match status {
            "live" => match view.get("url").and_then(Value::as_str) {
                Some(url) => format!("{target} is live at {url}"),
                None => format!("{target} is live"),
            },
            "pending" => format!(
                "{target} is pending verification (tunnel {}). The public URL appears when it is live.",
                view.get("id").and_then(Value::as_str).unwrap_or("")
            ),
            "renewalRequired" => format!(
                "{target} needs renewal approval in the Evofast Tunnel app before it can be published again."
            ),
            "stopped" => format!("{target} is stopped."),
            other => format!("{target} status: {other}"),
        };
        if let Some(message) = view.get("message").and_then(Value::as_str) {
            line.push_str(&format!(" {message}"));
        }
        let structured = serde_json::to_string(view).unwrap_or_default();
        format!("{line}\n\n{structured}")
    };
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": view,
        "isError": false
    })
}

fn tool_error(code: &str, message: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": format!("{code}: {message}") }],
        "structuredContent": { "code": code, "message": message },
        "isError": true
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn method_not_found(method: &str) -> Self {
        RpcError {
            code: -32601,
            message: format!("Method not found: {method}"),
            data: None,
        }
    }

    fn invalid_params(message: &str) -> Self {
        RpcError {
            code: -32602,
            message: message.to_owned(),
            data: None,
        }
    }

    fn app_not_running() -> Self {
        RpcError {
            code: -32000,
            message: "ERR_APP_NOT_RUNNING".to_owned(),
            data: Some(json!({ "code": "ERR_APP_NOT_RUNNING" })),
        }
    }

    fn to_jsonrpc(&self, id: Value) -> Value {
        jsonrpc_error(id, self.code, &self.message, self.data.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::{pointer_slug, sanitize_label, tool_definitions, validate_arguments};
    use serde_json::json;

    #[test]
    fn exposes_exactly_the_five_approved_tools() {
        let tools = tool_definitions();
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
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
    }

    #[test]
    fn validates_tool_arguments() {
        assert!(validate_arguments("create_tunnel", &json!({"target": "5173"})).is_ok());
        assert!(validate_arguments("create_tunnel", &json!({})).is_err());
        assert!(validate_arguments("stop_tunnel", &json!({"tunnel_id": "tun-1"})).is_ok());
        assert!(validate_arguments("get_tunnel_status", &json!({"tunnel_id": ""})).is_err());
        assert!(validate_arguments("list_ports", &json!({})).is_ok());
    }

    #[test]
    fn pointer_slug_matches_core_naming() {
        assert_eq!(pointer_slug(&sanitize_label("Claude Code")), "claude-code");
        assert_eq!(pointer_slug(&sanitize_label("Cursor: beta")), "cursor-beta");
        assert_eq!(pointer_slug("  Cursor  "), "cursor");
        assert_eq!(pointer_slug(""), "mcp-client");
        assert_eq!(pointer_slug("a/b:c"), "a-b-c");
    }
}
