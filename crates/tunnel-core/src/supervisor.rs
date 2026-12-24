//! Process supervision for the tunnel engine.
//!
//! The engine (`cloudflared`) runs as a child of the desktop app. If the app
//! crashes or is killed, the child must not keep publishing. On Windows a Job
//! Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` gives that guarantee: the
//! kernel closes the job handle when the app dies and terminates every process
//! in the job.
//!
//! M0.4 proves this mechanism on Windows. macOS and Linux use their own
//! supervisors (see `architecture.md` §7) and are validated on their targets.

#[cfg(windows)]
mod platform {
    use std::process::{Child, Command};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
        PROCESS_TERMINATE,
    };

    /// A child process bound to a Job Object that dies with this process.
    pub struct SupervisedProcess {
        job: HANDLE,
        child: Child,
    }

    // The job handle is owned by this struct and closed on drop.
    unsafe impl Send for SupervisedProcess {}

    impl SupervisedProcess {
        /// Spawns `program` with `args` inside a kill-on-close job.
        ///
        /// The child is assigned to the job immediately after spawn. A crash in
        /// the tiny window between spawn and assignment could orphan the child;
        /// production code should spawn suspended, assign, then resume. M0.4
        /// proves the job mechanism itself.
        pub fn spawn(program: &str, args: &[&str]) -> Result<Self, String> {
            Self::spawn_with(program, args, &[], std::process::Stdio::null())
        }

        /// Spawns `program` with a piped stderr the caller can read output from.
        pub fn spawn_piped(program: &str, args: &[&str]) -> Result<Self, String> {
            Self::spawn_with(program, args, &[], std::process::Stdio::piped())
        }

        /// Spawns with extra environment variables (a tunnel token goes here,
        /// never on the command line) and a piped stderr.
        pub fn spawn_piped_env(
            program: &str,
            args: &[&str],
            envs: &[(&str, &str)],
        ) -> Result<Self, String> {
            Self::spawn_with(program, args, envs, std::process::Stdio::piped())
        }

        fn spawn_with(
            program: &str,
            args: &[&str],
            envs: &[(&str, &str)],
            stderr: std::process::Stdio,
        ) -> Result<Self, String> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    return Err("CreateJobObjectW failed".into());
                }

                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const core::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    CloseHandle(job);
                    return Err("SetInformationJobObject failed".into());
                }

                let mut command = Command::new(program);
                command
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(stderr);
                for (key, value) in envs {
                    command.env(key, value);
                }
                let child = match command
                    .spawn()
                {
                    Ok(child) => child,
                    Err(e) => {
                        CloseHandle(job);
                        return Err(format!("spawn {program} failed: {e}"));
                    }
                };

                let pid = child.id();
                let hproc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
                if hproc.is_null() {
                    let mut child = child;
                    let _ = child.kill();
                    CloseHandle(job);
                    return Err("OpenProcess failed".into());
                }
                let assigned = AssignProcessToJobObject(job, hproc);
                CloseHandle(hproc);
                if assigned == 0 {
                    let mut child = child;
                    let _ = child.kill();
                    CloseHandle(job);
                    return Err("AssignProcessToJobObject failed".into());
                }

                Ok(Self { job, child })
            }
        }

        /// The child's process id.
        pub fn pid(&self) -> u32 {
            self.child.id()
        }

        /// Takes the child's stderr pipe, if it was piped at spawn.
        pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
            self.child.stderr.take()
        }

        /// Kills every process in the job immediately.
        pub fn terminate(&mut self) -> Result<(), String> {
            unsafe {
                if TerminateJobObject(self.job, 1) == 0 {
                    return Err("TerminateJobObject failed".into());
                }
            }
            let _ = self.child.wait();
            Ok(())
        }

        /// Waits for the child to exit, up to `timeout`.
        pub fn wait_timeout(&mut self, timeout: std::time::Duration) -> bool {
            let deadline = std::time::Instant::now() + timeout;
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) => return true,
                    Ok(None) => {}
                    Err(_) => return false,
                }
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }

    impl Drop for SupervisedProcess {
        fn drop(&mut self) {
            // Closing the job handle with KILL_ON_JOB_CLOSE terminates the child
            // tree. This also runs when the app process dies, because the kernel
            // closes every handle on termination.
            unsafe {
                CloseHandle(self.job);
            }
        }
    }

    /// Whether a process with `pid` is still running.
    pub fn process_is_alive(pid: u32) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE as u32
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use std::process::{Child, Command};

    /// A child process supervised on Unix targets.
    ///
    /// M0.4 validates Windows first. macOS and Linux supervision (process
    /// groups, parent-death signals, or a lifeline mechanism) is validated on
    /// those targets in M0.8.
    pub struct SupervisedProcess {
        child: Child,
    }

    impl SupervisedProcess {
        pub fn spawn(program: &str, args: &[&str]) -> Result<Self, String> {
            let child = Command::new(program)
                .args(args)
                .spawn()
                .map_err(|e| format!("spawn {program} failed: {e}"))?;
            Ok(Self { child })
        }

        /// Spawns `program` with a piped stderr the caller can read output from.
        pub fn spawn_piped(program: &str, args: &[&str]) -> Result<Self, String> {
            Self::spawn_piped_env(program, args, &[])
        }

        /// Spawns with extra environment variables (a tunnel token goes here,
        /// never on the command line) and a piped stderr.
        pub fn spawn_piped_env(
            program: &str,
            args: &[&str],
            envs: &[(&str, &str)],
        ) -> Result<Self, String> {
            let mut command = Command::new(program);
            command
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped());
            for (key, value) in envs {
                command.env(key, value);
            }
            let child = command
                .spawn()
                .map_err(|e| format!("spawn {program} failed: {e}"))?;
            Ok(Self { child })
        }

        pub fn pid(&self) -> u32 {
            self.child.id()
        }

        /// Takes the child's stderr pipe, if it was piped at spawn.
        pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
            self.child.stderr.take()
        }

        pub fn terminate(&mut self) -> Result<(), String> {
            self.child
                .kill()
                .map_err(|e| format!("terminate failed: {e}"))?;
            let _ = self.child.wait();
            Ok(())
        }

        pub fn wait_timeout(&mut self, timeout: std::time::Duration) -> bool {
            let deadline = std::time::Instant::now() + timeout;
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) => return true,
                    Ok(None) => {}
                    Err(_) => return false,
                }
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }

    pub fn process_is_alive(_pid: u32) -> bool {
        // Not implemented for M0.4; validated on Unix targets in M0.8.
        false
    }
}

pub use platform::{SupervisedProcess, process_is_alive};

#[cfg(all(test, windows))]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::process_is_alive;

    const HARNESS_ENV: &str = "EVOFAST_SUPERVISOR_HARNESS";
    const TEST_NAME: &str = "supervisor::tests::harness_runs_child";

    /// When invoked as the harness subprocess (`EVOFAST_SUPERVISOR_HARNESS=1`),
    /// spawns a long-running child inside a kill-on-close job and blocks
    /// forever. The outer test hard-kills this process to simulate a crash.
    #[test]
    fn harness_runs_child() {
        if std::env::var(HARNESS_ENV).as_deref() != Ok("1") {
            return;
        }
        let proc = super::SupervisedProcess::spawn(
            "cmd.exe",
            &["/c", "ping", "-n", "120", "127.0.0.1"],
        )
        .expect("harness must spawn child in job");
        println!("HARNESS_CHILD_PID={}", proc.pid());
        // Block so the outer test can terminate this process mid-flight.
        // `terminate` is never called here: the point is to die by hard kill.
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    #[test]
    fn hard_kill_of_parent_kills_child_in_job() {
        if std::env::var(HARNESS_ENV).as_deref() == Ok("1") {
            return;
        }

        let exe = std::env::current_exe().expect("current exe");
        let mut harness = Command::new(&exe)
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(HARNESS_ENV, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn harness");

        let stdout = harness.stdout.take().expect("piped stdout");
        let mut reader = BufReader::new(stdout);
        let mut child_pid: Option<u32> = None;
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read harness stdout");
            if n == 0 {
                break;
            }
            if let Some(rest) = line.trim().strip_prefix("HARNESS_CHILD_PID=") {
                child_pid = rest.parse().ok();
                break;
            }
        }
        let child_pid = child_pid.expect("harness must report child pid");

        assert!(
            process_is_alive(child_pid),
            "child {child_pid} should be alive before the crash"
        );

        // Simulate a hard crash: TerminateProcess on the harness. No Drop runs,
        // no graceful shutdown. The kernel closes the job handle and the
        // kill-on-close limit terminates every process in the job.
        harness.kill().expect("hard kill harness");
        let _ = harness.wait();

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut alive = true;
        while Instant::now() < deadline {
            if !process_is_alive(child_pid) {
                alive = false;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            !alive,
            "child {child_pid} survived the parent hard kill: orphan publication"
        );
    }
}
