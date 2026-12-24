//! Native IPC transport between the MCP bridge and the desktop core.
//!
//! Windows uses a per-user named pipe; macOS and Linux use a Unix domain
//! socket (M0.8). There is no loopback HTTP server and no remote MCP server.
//! Requests and responses are single newline-delimited JSON objects.
//!
//! The bridge also ships a minimal pipe server used by its own tests.

/// An error returned by the bridge transport or the core.
#[derive(Debug, Clone)]
pub struct BridgeError {
    pub code: String,
    pub message: String,
}

impl BridgeError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        BridgeError {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::fs::File;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::BridgeError;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, SetNamedPipeHandleState, WaitNamedPipeW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The default pipe name for this OS user and build channel.
    pub fn default_pipe_name() -> String {
        let user = std::env::var("USERNAME").unwrap_or_default();
        let channel = if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            "evofast-tunnel"
        };
        format!(r"\\.\pipe\{channel}-{user}")
    }

    /// Wraps a raw handle in a `File` that closes it on drop.
    unsafe fn file_from_handle(h: HANDLE) -> Result<File, String> {
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err("invalid pipe handle".into());
        }
        let owned = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
        Ok(File::from(owned))
    }

    /// Connects to the core's pipe as a client. Returns a bidirectional stream.
    pub fn connect(name: &str) -> Result<File, String> {
        let name = wide(name);
        unsafe {
            // One bounded deadline for the whole connect attempt. A live core
            // keeps a listening instance open, so a missing instance is either
            // a core that just closed and is recreating one, or no core at all.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let h = CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if h != INVALID_HANDLE_VALUE && !h.is_null() {
                    return file_from_handle(h);
                }
                let err = windows_sys::Win32::Foundation::GetLastError();
                let transient = err == ERROR_PIPE_BUSY
                    || err == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
                if !transient || std::time::Instant::now() >= deadline {
                    return Err(format!("core IPC unavailable: {err}"));
                }
                if err == ERROR_PIPE_BUSY {
                    // Every instance is busy for a moment; wait briefly.
                    WaitNamedPipeW(name.as_ptr(), 100);
                } else {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }

    /// One synchronous request/response on a fresh connection. The core
    /// answers long approval waits on the same line.
    pub fn call(pipe_name: &str, request: &serde_json::Value) -> Result<serde_json::Value, BridgeError> {
        let mut stream = connect(pipe_name).map_err(|_| {
            BridgeError::new(
                "ERR_APP_NOT_RUNNING",
                "Evofast Tunnel is not running. Open the desktop app and try again.",
            )
        })?;
        // The pipe is byte-mode; no message framing flags need changing.
        let _ = unsafe { SetNamedPipeHandleState(stream_raw(&stream), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        let line = request.to_string();
        stream
            .write_all(line.as_bytes())
            .and_then(|_| stream.write_all(b"\n"))
            .and_then(|_| stream.flush())
            .map_err(|_| {
                BridgeError::new(
                    "ERR_APP_NOT_RUNNING",
                    "Evofast Tunnel closed the connection. Open the desktop app and try again.",
                )
            })?;
        let mut reader = BufReader::new(stream);
        let mut response = String::new();
        reader.read_line(&mut response).map_err(|_| {
            BridgeError::new(
                "ERR_APP_NOT_RUNNING",
                "Evofast Tunnel closed the connection. Open the desktop app and try again.",
            )
        })?;
        let response: serde_json::Value = serde_json::from_str(response.trim()).map_err(|_| {
            BridgeError::new(
                "ERR_APP_NOT_RUNNING",
                "Evofast Tunnel gave an invalid reply.",
            )
        })?;
        if response.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(response.get("result").cloned().unwrap_or(serde_json::Value::Null))
        } else if let Some(error) = response.get("error") {
            Err(BridgeError::new(
                error.get("code").and_then(|v| v.as_str()).unwrap_or("ERR_APP_NOT_RUNNING"),
                error
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Evofast Tunnel rejected the request."),
            ))
        } else {
            Err(BridgeError::new(
                "ERR_APP_NOT_RUNNING",
                "Evofast Tunnel gave an unexpected reply.",
            ))
        }
    }

    fn stream_raw(file: &File) -> HANDLE {
        use std::os::windows::io::AsRawHandle;
        file.as_raw_handle() as HANDLE
    }

    /// A pipe server the bridge's tests use to stand in for the core.
    pub struct PipeServer {
        name: Vec<u16>,
    }

    impl PipeServer {
        /// Creates a pipe server that can accept many sequential clients.
        pub fn bind(name: &str) -> Result<Self, String> {
            Ok(Self { name: wide(name) })
        }

        /// Waits for one client and returns the connected stream.
        pub fn accept(&self) -> Result<File, String> {
            unsafe {
                let h = CreateNamedPipeW(
                    self.name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    std::ptr::null(),
                );
                if h == INVALID_HANDLE_VALUE {
                    return Err("CreateNamedPipeW failed".into());
                }
                let connected = ConnectNamedPipe(h, std::ptr::null_mut());
                if connected == 0 {
                    let err = windows_sys::Win32::Foundation::GetLastError();
                    // ERROR_PIPE_CONNECTED (535) means the client is connected.
                    if err != 535 {
                        CloseHandle(h);
                        return Err(format!("ConnectNamedPipe failed: {err}"));
                    }
                }
                file_from_handle(h)
            }
        }

        /// Spawns a background thread that answers every request with the
        /// given handler, one connection per request.
        pub fn serve<F>(self, handler: F) -> std::thread::JoinHandle<()>
        where
            F: Fn(serde_json::Value) -> serde_json::Value + Send + 'static,
        {
            std::thread::spawn(move || loop {
                let Ok(stream) = self.accept() else { break };
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => break,
                });
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    break;
                }
                let request: serde_json::Value =
                    serde_json::from_str(line.trim()).unwrap_or(serde_json::Value::Null);
                let response = handler(request);
                let mut out = stream;
                if out.write_all(response.to_string().as_bytes()).is_err()
                    || out.write_all(b"\n").is_err()
                {
                    break;
                }
                let _ = out.flush();
            })
        }
    }

    #[allow(dead_code)]
    fn _markers() -> (mpsc::Sender<u8>, fn(&mut File) -> usize) {
        fn read_all(f: &mut File) -> usize {
            let mut buf = Vec::new();
            let _ = f.read_to_end(&mut buf);
            buf.len()
        }
        (mpsc::channel().0, read_all)
    }
}

#[cfg(unix)]
mod platform {
    use std::fs::File;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    use super::BridgeError;

    fn socket_path(channel: &str) -> PathBuf {
        let user = std::env::var("USER").unwrap_or_default();
        let dir = std::env::var_os("EVOFAST_TUNNEL_IPC_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join(format!("evofast-tunnel-{user}")));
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

    fn connect_stream(name: &str) -> Result<UnixStream, BridgeError> {
        UnixStream::connect(name).map_err(|_| {
            BridgeError::new(
                "ERR_APP_NOT_RUNNING",
                "Evofast Tunnel is not running. Open the desktop app and try again.",
            )
        })
    }

    pub fn connect(name: &str) -> Result<File, String> {
        use std::os::unix::io::{FromRawFd, IntoRawFd};
        let stream = connect_stream(name).map_err(|e| e.message)?;
        let fd = stream.into_raw_fd();
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub fn call(
        name: &str,
        request: &serde_json::Value,
    ) -> Result<serde_json::Value, BridgeError> {
        let stream = connect_stream(name)?;
        let mut writer = stream
            .try_clone()
            .map_err(|e| BridgeError::new("ERR_APP_NOT_RUNNING", format!("IPC unavailable: {e}")))?;
        writer
            .write_all(request.to_string().as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush())
            .map_err(|e| BridgeError::new("ERR_APP_NOT_RUNNING", format!("IPC write failed: {e}")))?;
        let mut reader = BufReader::new(stream);
        let mut response = String::new();
        reader
            .read_line(&mut response)
            .map_err(|e| BridgeError::new("ERR_APP_NOT_RUNNING", format!("IPC read failed: {e}")))?;
        let response: serde_json::Value = serde_json::from_str(response.trim()).map_err(|e| {
            BridgeError::new("ERR_APP_NOT_RUNNING", format!("Invalid core response: {e}"))
        })?;
        if response.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(response.get("result").cloned().unwrap_or(serde_json::Value::Null))
        } else if let Some(error) = response.get("error") {
            Err(BridgeError::new(
                error
                    .get("code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ERR_APP_NOT_RUNNING"),
                error
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Evofast Tunnel rejected the request."),
            ))
        } else {
            Err(BridgeError::new(
                "ERR_APP_NOT_RUNNING",
                "Evofast Tunnel gave an unexpected reply.",
            ))
        }
    }

    pub struct PipeServer {
        listener: UnixListener,
        path: PathBuf,
    }

    impl PipeServer {
        pub fn bind(name: &str) -> Result<Self, String> {
            let path = PathBuf::from(name);
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            Ok(Self { listener, path })
        }

        pub fn accept(&self) -> Result<File, String> {
            use std::os::unix::io::{FromRawFd, IntoRawFd};
            let (stream, _) = self.listener.accept().map_err(|e| e.to_string())?;
            let fd = stream.into_raw_fd();
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        pub fn serve<F>(self, handler: F) -> std::thread::JoinHandle<()>
        where
            F: Fn(serde_json::Value) -> serde_json::Value + Send + 'static,
        {
            std::thread::spawn(move || {
                loop {
                    let Ok(stream) = self.accept() else { break };
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => break,
                    });
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        break;
                    }
                    let request: serde_json::Value =
                        serde_json::from_str(line.trim()).unwrap_or(serde_json::Value::Null);
                    let response = handler(request);
                    let mut out = stream;
                    if out.write_all(response.to_string().as_bytes()).is_err()
                        || out.write_all(b"\n").is_err()
                    {
                        break;
                    }
                    let _ = out.flush();
                }
            })
        }
    }

    impl Drop for PipeServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    use std::fs::File;

    use super::BridgeError;

    pub fn default_pipe_name() -> String {
        "evofast-tunnel".into()
    }

    pub fn connect(_name: &str) -> Result<File, String> {
        Err("IPC not implemented on this target yet".into())
    }

    pub fn call(
        _pipe_name: &str,
        _request: &serde_json::Value,
    ) -> Result<serde_json::Value, BridgeError> {
        Err(BridgeError::new(
            "ERR_APP_NOT_RUNNING",
            "Evofast Tunnel is not running.",
        ))
    }

    pub struct PipeServer;

    impl PipeServer {
        pub fn bind(_name: &str) -> Result<Self, String> {
            Err("IPC not implemented on this target yet".into())
        }
        pub fn accept(&self) -> Result<File, String> {
            Err("IPC not implemented on this target yet".into())
        }
        pub fn serve<F>(self, _handler: F) -> std::thread::JoinHandle<()>
        where
            F: Fn(serde_json::Value) -> serde_json::Value + Send + 'static,
        {
            std::thread::spawn(|| {})
        }
    }
}

pub use platform::{PipeServer, call, connect, default_pipe_name};
