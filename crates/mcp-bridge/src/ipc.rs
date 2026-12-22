//! Native IPC between the MCP bridge and the desktop core.
//!
//! Windows uses a named pipe; macOS and Linux use a Unix domain socket (M0.8).
//! There is no loopback HTTP server: the bridge and core are separate processes
//! of the same OS user, and the pipe is the only channel.
//!
//! M0.7 proves the bridge can run and exchange JSON-RPC over the pipe without a
//! GUI process owning its lifecycle.

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The default pipe name for this OS user.
    pub fn default_pipe_name() -> String {
        format!(r"\\.\pipe\evofast-tunnel-{}", std::env::var("USERNAME").unwrap_or_default())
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
            let h = CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            file_from_handle(h)
        }
    }

    /// A pipe server the core (or a test) uses to accept bridge connections.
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
                // ConnectNamedPipe returns nonzero on success; it also returns
                // nonzero (ERROR_PIPE_CONNECTED) if a client already connected.
                let connected = ConnectNamedPipe(h, std::ptr::null_mut());
                if connected == 0 {
                    let err = windows_sys::Win32::Foundation::GetLastError();
                    // ERROR_PIPE_CONNECTED (535) means the client is connected.
                    if err != 535 {
                        CloseHandle(h);
                        return Err(format!("ConnectNamedPipe failed: {err}"));
                    }
                }
                let _ = &h as *const HANDLE as *const c_void;
                file_from_handle(h)
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use std::fs::File;

    pub fn default_pipe_name() -> String {
        format!(
            "/tmp/evofast-tunnel-{}.sock",
            std::env::var("USER").unwrap_or_default()
        )
    }

    pub fn connect(_name: &str) -> Result<File, String> {
        Err("unix socket IPC not implemented on this target yet".into())
    }

    pub struct PipeServer;

    impl PipeServer {
        pub fn bind(_name: &str) -> Result<Self, String> {
            Err("unix socket IPC not implemented on this target yet".into())
        }
        pub fn accept(&self) -> Result<File, String> {
            Err("unix socket IPC not implemented on this target yet".into())
        }
    }
}

pub use platform::{PipeServer, connect, default_pipe_name};
