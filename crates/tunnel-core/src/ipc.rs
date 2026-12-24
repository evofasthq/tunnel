//! Native IPC server for the MCP bridge (architecture.md §1.4).
//!
//! The desktop core listens on a per-user named pipe (Windows) and answers
//! newline-delimited JSON requests. There is no loopback HTTP server. Every
//! `ai_call` is authorized in the core; the bridge is only a protocol adapter.
//!
//! Security: the pipe is created with a DACL that grants access only to the
//! current OS user's SID. A second user on the same machine cannot connect.

use std::sync::Mutex;

use serde_json::{Value, json};

use crate::ai::{AiError, AiManagement, codes};
use crate::core::{Engine, lock};

/// Maximum request line (the five tools take small arguments).
const MAX_LINE: usize = 256 * 1024;

/// The default IPC endpoint name for this user and build channel.
pub fn default_pipe_name() -> String {
    platform::default_pipe_name()
}

/// Starts the IPC server on `pipe_name` in a background thread. Returns an
/// error when the endpoint cannot be created.
pub fn serve(engine: Engine, pipe_name: &str) -> Result<(), String> {
    platform::serve(engine, pipe_name)
}

/// Handles one request line. Kept separate from the transport so the protocol
/// is testable without pipes.
pub fn handle_request(engine: &Engine, conn_id: u64, line: &str) -> String {
    let request: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => {
            return error_response(Some(Value::Null), "ERR_INVALID_ARGUMENT", "Invalid JSON request.");
        }
    };
    let id = request.get("id").cloned();
    let op = request.get("op").and_then(Value::as_str).unwrap_or("");
    match op {
        "ping" => ok_response(id, json!({ "service": "evofast-tunnel-core" })),
        "hello" => {
            let management = lock(&engine.inner_for_ipc()).ai.management;
            let data_dir = lock(&engine.inner_for_ipc())
                .data_dir
                .as_ref()
                .map(|d| d.to_string_lossy().into_owned());
            ok_response(
                id,
                json!({
                    "app": "evofast-tunnel",
                    "version": env!("CARGO_PKG_VERSION"),
                    "data_dir": data_dir,
                    "ai_management": management.as_str(),
                }),
            )
        }
        "pair" => {
            let label = request
                .get("client_label")
                .and_then(Value::as_str)
                .unwrap_or("MCP client");
            let version = request
                .get("client_version")
                .and_then(Value::as_str)
                .unwrap_or("");
            match engine.pair_begin(label, version) {
                Ok(pairing) => ok_response(
                    id,
                    json!({
                        "pairing_id": pairing.id,
                        "requested_at_ms": pairing.requested_at_ms,
                        "expires_at_ms": pairing.expires_at_ms,
                    }),
                ),
                Err(message) => error_response(id, codes::LIMIT_REACHED, &message),
            }
        }
        "pair_poll" => {
            let pairing_id = request
                .get("pairing_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match engine.pair_status(pairing_id) {
                Some(status) => ok_response(
                    id,
                    json!({
                        "status": status.status,
                        "integration_id": status.integration_id,
                        "integration_name": status.integration_name,
                        "scope": status.scope,
                    }),
                ),
                None => error_response(id, codes::NOT_AUTHORIZED, "Unknown pairing request."),
            }
        }
        "ai_call" => {
            let integration_id = request
                .get("integration_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let token = request.get("token").and_then(Value::as_str).unwrap_or("");
            let tool = request.get("tool").and_then(Value::as_str).unwrap_or("");
            let arguments = request
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let caller_key = request
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match engine.ai_call(conn_id, caller_key, integration_id, token, tool, &arguments) {
                Ok(result) => ok_response(id, result),
                Err(error) => error_value(id, &error),
            }
        }
        "cancel" => {
            let caller_key = request
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let cancelled = engine.cancel_ai_call(caller_key);
            ok_response(id, json!({ "cancelled": cancelled }))
        }
        _ => error_response(
            id,
            "ERR_INVALID_ARGUMENT",
            &format!("Unknown IPC operation: {op}"),
        ),
    }
}

fn ok_response(id: Option<Value>, result: Value) -> String {
    json!({
        "ok": true,
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn error_value(id: Option<Value>, error: &AiError) -> String {
    json!({
        "ok": false,
        "id": id.unwrap_or(Value::Null),
        "error": { "code": error.code, "message": error.message },
    })
    .to_string()
}

fn error_response(id: Option<Value>, code: &str, message: &str) -> String {
    error_value(
        id,
        &AiError {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    )
}

impl Engine {
    pub(crate) fn inner_for_ipc(&self) -> &Mutex<crate::core::Inner> {
        &self.inner
    }

    /// Called when one bridge connection closes: cancel any publication that
    /// has no other requester, and terminate connectors freed by it.
    pub fn ipc_connection_closed(&self, conn_id: u64) {
        let procs = {
            let mut inner = lock(&self.inner);
            crate::ai::cancel_connection_locked(&mut inner, conn_id)
        };
        crate::ai::terminate_procs(procs);
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{BufRead, BufReader, Write};
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
    use std::thread;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
        ERROR_PIPE_CONNECTED,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{PIPE_ACCESS_DUPLEX, CreateFileW, OPEN_EXISTING};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const SDDL_REVISION_1: u32 = 1;

    use crate::core::Engine;

    use super::{MAX_LINE, handle_request};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Builds a security descriptor whose DACL grants full access only to the
    /// current user's SID. Returns the raw descriptor, freed with `LocalFree`.
    pub(super) fn owner_only_sddl() -> Result<(*mut c_void, Vec<u16>), String> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err("OpenProcessToken failed".into());
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            let mut buffer = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err("GetTokenInformation failed".into());
            }
            let user = &*(buffer.as_ptr() as *const TOKEN_USER);
            let mut sid_string: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut sid_string) == 0 {
                return Err("ConvertSidToStringSidW failed".into());
            }
            let sid_len = {
                let mut len = 0;
                while *sid_string.add(len) != 0 {
                    len += 1;
                }
                len
            };
            let sid = std::slice::from_raw_parts(sid_string, sid_len);
            let sid_text = String::from_utf16_lossy(sid);
            LocalFree(sid_string as HLOCAL);

            // Allow only the current user full access; no inherited ACEs.
            let sddl = wide(&format!("D:P(A;;GA;;;{sid_text})"));
            let mut descriptor: *mut c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".into());
            }
            Ok((descriptor, sddl))
        }
    }

    pub fn default_pipe_name() -> String {
        let user = std::env::var("USERNAME").unwrap_or_default();
        let channel = if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            "evofast-tunnel"
        };
        format!(r"\\.\pipe\{channel}-{user}")
    }

    fn create_server_instance(name: &[u16], descriptor: *mut c_void) -> Result<HANDLE, String> {
        // Safety: `descriptor` stays alive for this call; the pipe copies it.
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        unsafe {
            let h = CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                MAX_LINE as u32,
                MAX_LINE as u32,
                0,
                &mut attrs,
            );
            if h == INVALID_HANDLE_VALUE {
                return Err(format!("CreateNamedPipeW failed: {}", GetLastError()));
            }
            Ok(h)
        }
    }

    /// Connects to the core pipe as a client (used by tests and self-test).
    pub fn connect_client(name: &str) -> Result<File, String> {
        let name = wide(name);
        unsafe {
            let h = CreateFileW(
                name.as_ptr(),
                0xC0000000, // GENERIC_READ | GENERIC_WRITE
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return Err(format!("CreateFileW failed: {}", GetLastError()));
            }
            let owned = OwnedHandle::from_raw_handle(h as RawHandle);
            Ok(File::from(owned))
        }
    }

    fn handle_connection(engine: Engine, conn_id: u64, stream: File) {
        // Synchronous per-connection handling: on Windows a blocking read on
        // one handle of a pipe blocks a write on another handle to the same
        // pipe, so replies must be written from the reading thread. Each
        // bridge call uses its own connection, so requests still run
        // concurrently across connections.
        let mut writer = match stream.try_clone() {
            Ok(w) => w,
            Err(_) => return,
        };
        let reader = BufReader::new(stream);
        let mut lines = reader.lines();
        while let Some(Ok(line)) = lines.next() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let response = handle_request(&engine, conn_id, line);
            if writer.write_all(response.as_bytes()).is_err()
                || writer.write_all(b"\n").is_err()
                || writer.flush().is_err()
            {
                break;
            }
        }
        engine.ipc_connection_closed(conn_id);
    }

    pub fn serve(engine: Engine, pipe_name: &str) -> Result<(), String> {
        let name = wide(pipe_name);
        let (descriptor, sddl) = owner_only_sddl()?;
        // Create one instance up front so bind errors surface to the caller.
        let first = create_server_instance(&name, descriptor)?;
        let descriptor_addr = descriptor as usize;
        let first_addr = first as usize;
        let _ = sddl;
        thread::spawn(move || {
            let descriptor = descriptor_addr as *mut c_void;
            let mut pending: Option<HANDLE> = Some(first_addr as HANDLE);
            let mut conn_id: u64 = 1;
            loop {
                let h = match pending.take() {
                    Some(h) => h,
                    None => match create_server_instance(&name, descriptor) {
                        Ok(h) => h,
                        Err(_) => {
                            thread::sleep(std::time::Duration::from_millis(50));
                            continue;
                        }
                    },
                };
                let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
                if connected == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_PIPE_CONNECTED {
                        unsafe {
                            CloseHandle(h);
                        }
                        continue;
                    }
                }
                let file = unsafe {
                    let owned = OwnedHandle::from_raw_handle(h as RawHandle);
                    File::from(owned)
                };
                let this_conn = conn_id;
                conn_id += 1;
                let engine = engine.clone();
                thread::spawn(move || handle_connection(engine, this_conn, file));
            }
        });
        // The SDDL string and descriptor are used by the accept loop; leak the
        // string only (small, one per process) and keep the descriptor alive.
        // The loop holds `descriptor`; the SDDL buffer is not needed after
        // conversion, but keeping it avoids any use-after-free concern.
        let _ = sddl;
        let _ = descriptor;
        Ok(())
    }
}

#[cfg(unix)]
mod platform {
    use std::fs::File;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::thread;

    use crate::core::Engine;

    use super::{MAX_LINE, handle_request};

    fn socket_path(channel: &str) -> PathBuf {
        let user = std::env::var("USER").unwrap_or_default();
        // Per-user directory with mode 0700 so another local user cannot
        // create or replace the socket. Overridable for tests.
        let dir = std::env::var_os("EVOFAST_TUNNEL_IPC_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("evofast-tunnel-{user}"))
            });
        dir.join(format!("{channel}.sock"))
    }

    pub fn default_pipe_name() -> String {
        let channel = if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            "evofast-tunnel"
        };
        socket_path(channel).to_string_lossy().into_owned()
    }

    pub fn connect_client(name: &str) -> Result<File, String> {
        let stream = UnixStream::connect(name).map_err(|e| {
            format!("Evofast Tunnel is not running ({e}).")
        })?;
        use std::os::unix::io::{FromRawFd, IntoRawFd};
        let fd = stream.into_raw_fd();
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn handle_connection(engine: Engine, conn_id: u64, stream: UnixStream) {
        let mut writer = match stream.try_clone() {
            Ok(w) => w,
            Err(_) => return,
        };
        let reader = BufReader::new(stream);
        let mut lines = reader.lines();
        while let Some(Ok(line)) = lines.next() {
            let line = line.trim();
            if line.is_empty() || line.len() > MAX_LINE {
                continue;
            }
            let response = handle_request(&engine, conn_id, line);
            if writer.write_all(response.as_bytes()).is_err()
                || writer.write_all(b"\n").is_err()
                || writer.flush().is_err()
            {
                break;
            }
        }
        engine.ipc_connection_closed(conn_id);
    }

    pub fn serve(engine: Engine, pipe_name: &str) -> Result<(), String> {
        let path = PathBuf::from(pipe_name);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        // Remove a stale socket from a previous run; bind fails if a live
        // server owns the path, which is the right behaviour (single core).
        if path.exists() {
            if UnixStream::connect(&path).is_ok() {
                return Err("another Evofast Tunnel core is already serving this endpoint".into());
            }
            let _ = std::fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path)
            .map_err(|e| format!("cannot bind IPC socket {}: {e}", path.display()))?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        thread::spawn(move || {
            let mut conn_id: u64 = 1;
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let engine = engine.clone();
                        let this = conn_id;
                        conn_id += 1;
                        thread::spawn(move || handle_connection(engine, this, stream));
                    }
                    Err(_) => {
                        thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            }
        });
        Ok(())
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    use std::fs::File;

    use crate::core::Engine;

    pub fn default_pipe_name() -> String {
        "evofast-tunnel".into()
    }

    pub fn connect_client(_name: &str) -> Result<File, String> {
        Err("IPC not implemented on this target yet".into())
    }

    pub fn serve(_engine: Engine, _pipe_name: &str) -> Result<(), String> {
        Err("IPC not implemented on this target yet".into())
    }
}

#[cfg(any(windows, unix))]
pub use platform::connect_client;

/// Ensures `AiManagement` stays used in non-test builds.
#[allow(dead_code)]
fn _management_marker(m: AiManagement) -> &'static str {
    m.as_str()
}
