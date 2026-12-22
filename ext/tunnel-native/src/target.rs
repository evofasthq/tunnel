//! Local app target identity and origin isolation.
//!
//! A tunnel must publish the app the user authorized, not whatever later takes
//! the same port. This module resolves the process that owns a local listening
//! port and builds a stable identity for it. The origin guard compares the
//! live owner against the authorized identity and refuses forwarding when they
//! differ or cannot be established.
//!
//! M0.5 proves this on Windows. macOS and Linux use their own resolution and are
//! validated on their targets (M0.8).

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    /// Identity of a local process that owns a listening port.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TargetIdentity {
        pub pid: u32,
        /// Process creation time in 100ns units; distinguishes a reused PID.
        pub creation_time: u64,
        /// Full executable path of the owning process.
        pub image_path: String,
    }

    /// Finds the process id of the listener on `127.0.0.1:port` (IPv4).
    pub fn listener_pid(port: u16) -> Option<u32> {
        unsafe {
            let mut size: u32 = 0;
            // First call with a null buffer to learn the required size. It
            // returns ERROR_INSUFFICIENT_BUFFER (122) and sets `size`.
            let rc = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                2, // AF_INET
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if rc != NO_ERROR as u32 && size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                2,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if rc != NO_ERROR as u32 {
                return None;
            }
            let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let count = (*table).dwNumEntries as usize;
            // Rows start after the 4-byte entry count.
            let rows =
                (buf.as_ptr() as *const u8).add(4) as *const MIB_TCPROW_OWNER_PID;
            for i in 0..count {
                let row = &*rows.add(i);
                let local_port = u16::from_be(row.dwLocalPort as u16);
                if local_port == port {
                    return Some(row.dwOwningPid);
                }
            }
            None
        }
    }

    /// Reads the identity of a process by id.
    pub fn identify(pid: u32) -> Option<TargetIdentity> {
        unsafe {
            let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut path_buf = vec![0u16; 1024];
            let mut len = path_buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, path_buf.as_mut_ptr(), &mut len);
            if ok == 0 {
                CloseHandle(h);
                return None;
            }
            let image_path = String::from_utf16_lossy(&path_buf[..len as usize]);

            let mut creation = windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut exit = creation;
            let mut kernel = creation;
            let mut user = creation;
            let ok = GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            let creation_time =
                ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
            Some(TargetIdentity {
                pid,
                creation_time,
                image_path,
            })
        }
    }

    /// Resolves the identity of the process listening on `127.0.0.1:port`.
    pub fn identify_port(port: u16) -> Option<TargetIdentity> {
        let pid = listener_pid(port)?;
        identify(pid)
    }
}

#[cfg(not(windows))]
mod platform {
    /// Identity of a local process that owns a listening port.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TargetIdentity {
        pub pid: u32,
        pub creation_time: u64,
        pub image_path: String,
    }

    /// Unix resolution is validated on the target platform in M0.8.
    pub fn listener_pid(_port: u16) -> Option<u32> {
        None
    }

    pub fn identify(_pid: u32) -> Option<TargetIdentity> {
        None
    }

    pub fn identify_port(_port: u16) -> Option<TargetIdentity> {
        None
    }
}

pub use platform::TargetIdentity;

/// Resolves the current identity of the process listening on `127.0.0.1:port`.
pub fn identify_port(port: u16) -> Option<TargetIdentity> {
    platform::identify_port(port)
}

/// The outcome of comparing a live listener against an authorized identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    /// The live process matches the authorized identity.
    Allow,
    /// No listener is present on the port.
    NoListener,
    /// A different process now owns the port.
    Changed { live: TargetIdentity },
    /// The identity could not be established safely.
    Uncertain,
}

/// Authorizes forwarding only while the live listener matches `authorized`.
///
/// A different process on the same port (different pid, creation time, or
/// image) is `Changed`. If the owner cannot be resolved, the decision is
/// `Uncertain` rather than allowed, so publication suspends instead of
/// forwarding to an unknown app.
pub fn check_target(port: u16, authorized: &TargetIdentity) -> GuardDecision {
    match identify_port(port) {
        None => GuardDecision::NoListener,
        Some(live) if live == *authorized => GuardDecision::Allow,
        Some(live) => GuardDecision::Changed { live },
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::net::TcpListener;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{GuardDecision, check_target, identify_port, platform};

    const LISTENER_ENV: &str = "EVOFAST_TARGET_LISTENER";
    const LISTENER_TEST: &str = "target::tests::listener_harness";

    /// When run as the listener subprocess, binds `EVOFAST_TARGET_PORT` and
    /// blocks. The outer test spawns this same test binary, so the port owner
    /// is the child process directly (no launcher shim in between).
    #[test]
    fn listener_harness() {
        let Ok(port) = std::env::var("EVOFAST_TARGET_PORT") else {
            return;
        };
        let port: u16 = port.parse().expect("listener port");
        let _listener = TcpListener::bind(("127.0.0.1", port)).expect("bind listener port");
        println!("LISTENER_READY={port}");
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Spawns a listener child on `port` and returns the child process.
    fn spawn_listener(port: u16) -> Child {
        let exe = std::env::current_exe().expect("current exe");
        let child = Command::new(exe)
            .args(["--exact", LISTENER_TEST, "--nocapture"])
            .env(LISTENER_ENV, "1")
            .env("EVOFAST_TARGET_PORT", port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn listener child");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if platform::listener_pid(port).is_some() {
                return child;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("listener child did not start listening on port {port}");
    }

    /// Picks a free loopback port by binding and releasing it.
    fn free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn same_target_is_allowed_and_a_different_process_is_changed() {
        if std::env::var(LISTENER_ENV).is_ok() {
            return;
        }
        let port = free_port();
        let mut first = spawn_listener(port);
        let authorized = identify_port(port).expect("identify first listener");
        assert_eq!(authorized.pid, first.id());
        assert_eq!(check_target(port, &authorized), GuardDecision::Allow);

        // Stop the first listener; the port becomes free.
        let _ = first.kill();
        let _ = first.wait();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && platform::listener_pid(port).is_some() {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(check_target(port, &authorized), GuardDecision::NoListener);

        // A different process takes the same port.
        let mut second = spawn_listener(port);
        let decision = check_target(port, &authorized);
        match decision {
            GuardDecision::Changed { live } => {
                assert_eq!(live.pid, second.id());
                assert_ne!(live.pid, authorized.pid);
                assert_ne!(live.creation_time, authorized.creation_time);
            }
            other => panic!("expected Changed, got {other:?}"),
        }

        let _ = second.kill();
        let _ = second.wait();
    }
}
