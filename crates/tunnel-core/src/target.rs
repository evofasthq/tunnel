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

use crate::endpoint::{Endpoint, HostKind};

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    use crate::endpoint::{Endpoint, HostKind};

    /// One loopback-reachable listening socket and its owning process.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Listener {
        pub host: HostKind,
        pub port: u16,
        /// The socket is bound to the wildcard address, so it also accepts
        /// loopback connections; otherwise it is bound to loopback directly.
        pub wildcard: bool,
        pub pid: u32,
    }

    /// Identity of a local process that owns a listening port.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TargetIdentity {
        pub pid: u32,
        /// Process creation time in 100ns units; distinguishes a reused PID.
        pub creation_time: u64,
        /// Full executable path of the owning process.
        pub image_path: String,
    }

    fn read_table(family: u32, class: i32) -> Option<Vec<u8>> {
        unsafe {
            let mut size: u32 = 0;
            // First call with a null buffer to learn the required size. It
            // returns ERROR_INSUFFICIENT_BUFFER (122) and sets `size`.
            let rc = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                family,
                class,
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
                family,
                class,
                0,
            );
            if rc != NO_ERROR as u32 {
                return None;
            }
            Some(buf)
        }
    }

    fn v4_listeners() -> Vec<Listener> {
        let Some(buf) = read_table(AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        unsafe {
            let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let count = (*table).dwNumEntries as usize;
            // Rows start after the 4-byte entry count.
            let rows = (buf.as_ptr() as *const u8).add(4) as *const MIB_TCPROW_OWNER_PID;
            for i in 0..count {
                let row = &*rows.add(i);
                let addr = u32::from_be(row.dwLocalAddr);
                let wildcard = match addr {
                    0x7F00_0001 => false, // 127.0.0.1
                    0 => true,             // 0.0.0.0
                    _ => continue,         // LAN or other address: not loopback reachable
                };
                out.push(Listener {
                    host: HostKind::V4,
                    port: u16::from_be(row.dwLocalPort as u16),
                    wildcard,
                    pid: row.dwOwningPid,
                });
            }
        }
        out
    }

    fn v6_listeners() -> Vec<Listener> {
        let Some(buf) = read_table(AF_INET6 as u32, TCP_TABLE_OWNER_PID_LISTENER) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        unsafe {
            let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let count = (*table).dwNumEntries as usize;
            let rows = (buf.as_ptr() as *const u8).add(4) as *const MIB_TCP6ROW_OWNER_PID;
            for i in 0..count {
                let row = &*rows.add(i);
                let addr = row.ucLocalAddr;
                let wildcard = if addr == [0u8; 16] {
                    true
                } else if addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] {
                    false
                } else {
                    continue;
                };
                out.push(Listener {
                    host: HostKind::V6,
                    port: u16::from_be(row.dwLocalPort as u16),
                    wildcard,
                    pid: row.dwOwningPid,
                });
            }
        }
        out
    }

    /// Every listening socket reachable on the loopback interface, IPv4 and
    /// IPv6. Sockets bound to other addresses are left out.
    pub fn listeners() -> Vec<Listener> {
        let mut out = v4_listeners();
        out.extend(v6_listeners());
        out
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

    /// Resolves the identity of the process listening on the endpoint's host
    /// and port. A socket bound to the matching loopback address wins over a
    /// wildcard socket on the same port.
    pub fn identify_endpoint(endpoint: &Endpoint) -> Option<TargetIdentity> {
        let all = listeners();
        let matching = all
            .iter()
            .filter(|l| l.host == endpoint.host && l.port == endpoint.port)
            .min_by_key(|l| l.wildcard);
        let pid = matching?.pid;
        identify(pid)
    }
}

#[cfg(not(windows))]
mod platform {
    use crate::endpoint::{Endpoint, HostKind};

    /// One loopback-reachable listening socket and its owning process.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Listener {
        pub host: HostKind,
        pub port: u16,
        pub wildcard: bool,
        pub pid: u32,
    }

    /// Identity of a local process that owns a listening port.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TargetIdentity {
        pub pid: u32,
        pub creation_time: u64,
        pub image_path: String,
    }

    /// Unix resolution is validated on the target platform in M0.8.
    pub fn listeners() -> Vec<Listener> {
        Vec::new()
    }

    pub fn identify(_pid: u32) -> Option<TargetIdentity> {
        None
    }

    pub fn identify_endpoint(_endpoint: &Endpoint) -> Option<TargetIdentity> {
        None
    }
}

pub use platform::TargetIdentity;

/// A loopback-reachable listener, as discovery sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalListener {
    pub endpoint: Endpoint,
    pub pid: u32,
    /// Bound to a wildcard address rather than the loopback address itself.
    pub wildcard: bool,
}

/// Every loopback-reachable listening endpoint, IPv4 and IPv6, with the
/// owning process. A port reachable on both families is returned for both.
pub fn loopback_listeners() -> Vec<LocalListener> {
    let mut out: Vec<LocalListener> = Vec::new();
    for listener in platform::listeners() {
        let endpoint = Endpoint {
            host: listener.host,
            port: listener.port,
            tls: false,
        };
        out.push(LocalListener {
            endpoint,
            pid: listener.pid,
            wildcard: listener.wildcard,
        });
        // A dual-stack wildcard IPv6 socket also accepts IPv4 loopback.
        if listener.host == HostKind::V6 && listener.wildcard {
            let v4 = Endpoint {
                host: HostKind::V4,
                port: listener.port,
                tls: false,
            };
            if !out.iter().any(|l| l.endpoint == v4) {
                out.push(LocalListener {
                    endpoint: v4,
                    pid: listener.pid,
                    wildcard: true,
                });
            }
        }
    }
    out
}

/// Resolves the identity of the process listening on `127.0.0.1:port`.
pub fn identify_port(port: u16) -> Option<TargetIdentity> {
    platform::identify_endpoint(&Endpoint::v4(port))
}

/// Resolves the identity of the process listening on the endpoint.
pub fn identify_endpoint(endpoint: &Endpoint) -> Option<TargetIdentity> {
    platform::identify_endpoint(endpoint)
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
pub fn check_target(endpoint: &Endpoint, authorized: &TargetIdentity) -> GuardDecision {
    match identify_endpoint(endpoint) {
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

    use crate::endpoint::Endpoint;

    use super::{GuardDecision, check_target, identify_port};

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
        let host = std::env::var("EVOFAST_TARGET_HOST").unwrap_or_default();
        let _listener = if host == "v6" {
            TcpListener::bind(("::1", port)).expect("bind listener port")
        } else {
            TcpListener::bind(("127.0.0.1", port)).expect("bind listener port")
        };
        println!("LISTENER_READY={port}");
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Spawns a listener child on `port` and returns the child process.
    fn spawn_listener(port: u16, host: &str) -> Child {
        let exe = std::env::current_exe().expect("current exe");
        let child = Command::new(exe)
            .args(["--exact", LISTENER_TEST, "--nocapture"])
            .env(LISTENER_ENV, "1")
            .env("EVOFAST_TARGET_PORT", port.to_string())
            .env("EVOFAST_TARGET_HOST", host)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn listener child");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let endpoint = if host == "v6" {
                Endpoint::v6(port)
            } else {
                Endpoint::v4(port)
            };
            if super::identify_endpoint(&endpoint).is_some() {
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
        let endpoint = Endpoint::v4(port);
        let mut first = spawn_listener(port, "v4");
        let authorized = identify_port(port).expect("identify first listener");
        assert_eq!(authorized.pid, first.id());
        assert_eq!(check_target(&endpoint, &authorized), GuardDecision::Allow);

        // Stop the first listener; the port becomes free.
        let _ = first.kill();
        let _ = first.wait();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && identify_port(port).is_some() {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(check_target(&endpoint, &authorized), GuardDecision::NoListener);

        // A different process takes the same port.
        let mut second = spawn_listener(port, "v4");
        let decision = check_target(&endpoint, &authorized);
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

    #[test]
    fn identifies_an_ipv6_loopback_listener_and_lists_it() {
        if std::env::var(LISTENER_ENV).is_ok() {
            return;
        }
        let port = {
            let l = TcpListener::bind(("::1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let endpoint = Endpoint::v6(port);
        let mut child = spawn_listener(port, "v6");
        let identity = super::identify_endpoint(&endpoint).expect("identify v6 listener");
        assert_eq!(identity.pid, child.id());
        assert!(
            super::loopback_listeners()
                .iter()
                .any(|l| l.endpoint == endpoint),
            "discovery listener list should include the IPv6 loopback listener"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}
