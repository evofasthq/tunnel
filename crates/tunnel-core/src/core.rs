//! The tunnel engine state: quick tunnels, their lifecycle, and the
//! target-identity guard. `tunnel-core` knows nothing about NSH; the UI
//! binding mirrors these snapshots into NSH signals.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::engine::{self, RouteProbe};
use crate::supervisor::SupervisedProcess;
use crate::target::{GuardDecision, TargetIdentity};

/// Maximum active tunnels (architecture.md §9).
pub const MAX_ACTIVE_TUNNELS: usize = 10;
/// Target disappearance grace period before the connector stops.
pub const TARGET_GRACE: Duration = Duration::from_secs(5 * 60);
/// How long a suspended route is probed again.
const PROBE_TICK: u32 = 2;

/// The lifecycle phase of a tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelPhase {
    /// Connector spawned; waiting for the quick tunnel URL.
    Starting,
    /// URL received; the public route is not verified yet.
    Verifying,
    /// Connector connected, route verified, target identity valid.
    Live,
    /// The local target is gone; forwarding is not trustworthy.
    Suspended,
    /// A different app took the port, or identity cannot be established.
    ReviewRequired,
    Stopped,
    Failed,
}

/// What the UI shows for one tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub id: String,
    pub port: u16,
    pub url: Option<String>,
    pub phase: TunnelPhase,
    pub message: Option<String>,
    pub created_at_ms: u64,
}

type SharedProc = Arc<Mutex<SupervisedProcess>>;

struct Slot {
    info: TunnelInfo,
    proc: Option<SharedProc>,
    authorized: Option<TargetIdentity>,
    stopping: bool,
    suspended_since: Option<Instant>,
    /// When the URL first appeared; a new quick tunnel hostname needs a
    /// moment before DNS answers.
    url_seen_at: Option<Instant>,
}

struct Inner {
    slots: Vec<Slot>,
    next_id: u64,
    data_dir: Option<PathBuf>,
    public_exposure_consent: bool,
}

/// A clonable handle to the engine state shared with worker threads.
#[derive(Clone)]
pub struct Engine {
    inner: Arc<Mutex<Inner>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn preferences_path(dir: &std::path::Path) -> PathBuf {
    dir.join("preferences.json")
}

impl Inner {
    fn load_consent(dir: &Option<PathBuf>) -> bool {
        let Some(dir) = dir else { return false };
        let Ok(text) = std::fs::read_to_string(preferences_path(dir)) else {
            return false;
        };
        text.contains("\"publicExposureConsent\":true")
            || text.contains("\"publicExposureConsent\": true")
    }

    fn save_consent(&self) {
        let Some(dir) = &self.data_dir else { return };
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
        let path = preferences_path(dir);
        let tmp = path.with_extension("json.tmp");
        let body = format!(
            "\n{{\n  \"publicExposureConsent\": {}\n}}\n",
            self.public_exposure_consent
        );
        if std::fs::write(&tmp, body).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    /// Finds an active slot by id and applies `f`.
    fn with_slot(&mut self, id: &str, f: impl FnOnce(&mut Slot)) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.info.id == id) {
            f(slot);
        }
    }
}

impl Engine {
    /// A fresh engine. `data_dir` stores preferences; `None` keeps them in
    /// memory (tests).
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let consent = Inner::load_consent(&data_dir);
        Engine {
            inner: Arc::new(Mutex::new(Inner {
                slots: Vec::new(),
                next_id: 1,
                data_dir,
                public_exposure_consent: consent,
            })),
        }
    }

    /// Reads whether public exposure has been explained and accepted before.
    pub fn has_public_exposure_consent(&self) -> bool {
        lock(&self.inner).public_exposure_consent
    }

    /// Records that the user accepted public exposure for this session and
    /// later ones, persisted when a data directory is configured.
    pub fn give_public_exposure_consent(&self) {
        let mut inner = lock(&self.inner);
        inner.public_exposure_consent = true;
        inner.save_consent();
    }

    /// A snapshot of tunnels for the UI, newest first.
    pub fn snapshot(&self) -> VecDeque<TunnelInfo> {
        let inner = lock(&self.inner);
        let mut infos: Vec<TunnelInfo> = inner.slots.iter().map(|s| s.info.clone()).collect();
        infos.reverse();
        infos.into()
    }

    /// Starts a public quick tunnel to the local app on `port`.
    ///
    /// Refuses when the port has no local app, when the tunnel limit is
    /// reached, or when the engine binary is missing.
    pub fn start_quick(&self, port: u16) -> Result<String, String> {
        if port == 0 {
            return Err("Enter a port between 1 and 65535.".into());
        }
        let Some(authorized) = crate::target::identify_port(port) else {
            return Err(format!(
                "Nothing is running on port {port}. Start your app to continue."
            ));
        };
        let Some(path) = engine::resolve_engine() else {
            return Err(
                "The tunnel engine could not be found. Restore the bundled engine and try again."
                    .into(),
            );
        };

        let (id, running) = {
            let mut inner = lock(&self.inner);
            let active = inner
                .slots
                .iter()
                .filter(|s| {
                    !matches!(
                        s.info.phase,
                        TunnelPhase::Stopped | TunnelPhase::Failed
                    )
                })
                .count();
            if active >= MAX_ACTIVE_TUNNELS {
                return Err(format!(
                    "You already have {MAX_ACTIVE_TUNNELS} active tunnels. Stop one before creating another."
                ));
            }
            // Same port already public: return the existing tunnel instead of
            // publishing a second route to the same app.
            if let Some(existing) = inner.slots.iter().find(|s| {
                s.info.port == port
                    && !matches!(s.info.phase, TunnelPhase::Stopped | TunnelPhase::Failed)
            }) {
                return Ok(existing.info.id.clone());
            }

            let id = format!("tun-{}", inner.next_id);
            inner.next_id += 1;

            let args = engine::quick_args(port);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let path_str = path.to_string_lossy().into_owned();
            let mut proc = SupervisedProcess::spawn_piped(&path_str, &arg_refs)?;
            let stderr = proc.take_stderr();
            let proc = Arc::new(Mutex::new(proc));

            inner.slots.push(Slot {
                info: TunnelInfo {
                    id: id.clone(),
                    port,
                    url: None,
                    phase: TunnelPhase::Starting,
                    message: None,
                    created_at_ms: now_ms(),
                },
                proc: Some(proc.clone()),
                authorized: Some(authorized),
                stopping: false,
                suspended_since: None,
                url_seen_at: None,
            });
            (id, (proc, stderr))
        };

        let (proc, stderr) = running;
        let engine = self.clone();

        // Reader: parses the quick tunnel URL from the engine's log and
        // reports an unexpected exit.
        {
            let id = id.clone();
            let engine = engine.clone();
            let proc = proc.clone();
            thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                if let Some(stderr) = stderr {
                    for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                        if let Some(url) = engine::parse_quick_url(&line) {
                            let mut inner = lock(&engine.inner);
                            inner.with_slot(&id, |slot| {
                                if slot.info.url.is_none() && !slot.stopping {
                                    slot.info.url = Some(url);
                                    slot.url_seen_at = Some(Instant::now());
                                    if slot.info.phase == TunnelPhase::Starting {
                                        slot.info.phase = TunnelPhase::Verifying;
                                    }
                                }
                            });
                        }
                    }
                }
                // The stderr pipe closed: the engine exited.
                engine.on_engine_exit(&id, &proc);
            });
        }

        // Monitor: verifies the public route and guards the target identity.
        {
            let id = id.clone();
            let engine = engine.clone();
            thread::spawn(move || {
                let mut tick: u32 = 0;
                loop {
                    thread::sleep(Duration::from_millis(1000));
                    if !engine.monitor_tick(&id, &mut tick) {
                        break;
                    }
                }
            });
        }

        Ok(id)
    }

    /// Stops one tunnel. Stopping an already stopped tunnel is consistent.
    pub fn stop(&self, id: &str) -> Result<(), String> {
        let proc = {
            let mut inner = lock(&self.inner);
            let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == id) else {
                return Err("That tunnel no longer exists.".into());
            };
            if matches!(slot.info.phase, TunnelPhase::Stopped) {
                return Ok(());
            }
            slot.stopping = true;
            slot.info.phase = TunnelPhase::Stopped;
            slot.info.message = None;
            slot.suspended_since = None;
            slot.proc.take()
        };
        if let Some(proc) = proc {
            if let Ok(mut p) = proc.lock() {
                let _ = p.terminate();
            }
        }
        Ok(())
    }

    /// Stops every tunnel. Returns how many were active.
    pub fn stop_all(&self) -> usize {
        let procs = {
            let mut inner = lock(&self.inner);
            let mut procs = Vec::new();
            for slot in &mut inner.slots {
                if !matches!(
                    slot.info.phase,
                    TunnelPhase::Stopped | TunnelPhase::Failed
                ) {
                    slot.stopping = true;
                    slot.info.phase = TunnelPhase::Stopped;
                    slot.info.message = None;
                    slot.suspended_since = None;
                    if let Some(proc) = slot.proc.take() {
                        procs.push(proc);
                    }
                }
            }
            procs
        };
        let count = procs.len();
        for proc in procs {
            if let Ok(mut p) = proc.lock() {
                let _ = p.terminate();
            }
        }
        count
    }

    /// Called by the reader thread when the engine's stderr closes.
    fn on_engine_exit(&self, id: &str, _proc: &SharedProc) {
        let mut inner = lock(&self.inner);
        inner.with_slot(id, |slot| {
            if slot.stopping || matches!(slot.info.phase, TunnelPhase::Stopped) {
                return;
            }
            if matches!(
                slot.info.phase,
                TunnelPhase::ReviewRequired | TunnelPhase::Suspended
            ) {
                // The monitor decided; keep its message.
                return;
            }
            slot.proc = None;
            slot.info.phase = TunnelPhase::Failed;
            slot.info.message = Some("The tunnel engine stopped unexpectedly.".into());
        });
    }

    /// One monitor iteration. Returns false when the tunnel is finished and
    /// monitoring should stop.
    fn monitor_tick(&self, id: &str, tick: &mut u32) -> bool {
        *tick = tick.wrapping_add(1);

        // 1. Target identity check.
        enum Action {
            None,
            Resume,
            Suspend,
            Review(String),
            StopExpired,
            Finished,
        }

        let action = {
            let mut inner = lock(&self.inner);
            let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == id) else {
                return false;
            };
            if matches!(
                slot.info.phase,
                TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::ReviewRequired
            ) {
                // Terminal or waiting on the user.
                Action::Finished
            } else if let Some(authorized) = &slot.authorized {
                match crate::target::check_target(slot.info.port, authorized) {
                    GuardDecision::Allow => {
                        if slot.info.phase == TunnelPhase::Suspended {
                            slot.info.phase = TunnelPhase::Verifying;
                            slot.suspended_since = None;
                            slot.info.message = None;
                            Action::Resume
                        } else {
                            Action::None
                        }
                    }
                    GuardDecision::NoListener => {
                        if slot.info.phase == TunnelPhase::Suspended {
                            match slot.suspended_since {
                                Some(since) if since.elapsed() >= TARGET_GRACE => {
                                    Action::StopExpired
                                }
                                _ => Action::None,
                            }
                        } else {
                            slot.info.phase = TunnelPhase::Suspended;
                            slot.suspended_since = Some(Instant::now());
                            Action::Suspend
                        }
                    }
                    GuardDecision::Changed { .. } => {
                        Action::Review(format!(
                            "A different app took port {}. Review before publishing again.",
                            slot.info.port
                        ))
                    }
                    GuardDecision::Uncertain => Action::Review(format!(
                        "Could not verify the app on port {}.",
                        slot.info.port
                    )),
                }
            } else {
                Action::None
            }
        };

        match action {
            Action::Finished => return false,
            Action::Review(message) => {
                let proc = {
                    let mut inner = lock(&self.inner);
                    let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == id) else {
                        return false;
                    };
                    slot.info.phase = TunnelPhase::ReviewRequired;
                    slot.info.message = Some(message);
                    slot.proc.take()
                };
                if let Some(proc) = proc {
                    if let Ok(mut p) = proc.lock() {
                        let _ = p.terminate();
                    }
                }
                return false;
            }
            Action::StopExpired => {
                let proc = {
                    let mut inner = lock(&self.inner);
                    let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == id) else {
                        return false;
                    };
                    slot.stopping = true;
                    slot.info.phase = TunnelPhase::Stopped;
                    slot.info.message =
                        Some("Stopped after the app was gone for 5 minutes.".into());
                    slot.suspended_since = None;
                    slot.proc.take()
                };
                if let Some(proc) = proc {
                    if let Ok(mut p) = proc.lock() {
                        let _ = p.terminate();
                    }
                }
                return false;
            }
            Action::Resume | Action::None | Action::Suspend => {}
        }

        // 2. Public route verification, every other tick while Verifying.
        // A fresh quick tunnel hostname can take several seconds before DNS
        // resolves; probing earlier caches a negative answer on some systems,
        // so wait before the first probe.
        let pending = {
            let inner = lock(&self.inner);
            inner
                .slots
                .iter()
                .find(|s| s.info.id == id)
                .and_then(|slot| {
                    if slot.info.phase == TunnelPhase::Verifying {
                        let seen = slot.url_seen_at?;
                        if seen.elapsed() >= Duration::from_secs(8) {
                            Some(slot.info.url.clone()?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
        };

        if let Some(url) = pending {
            if *tick % PROBE_TICK == 0 {
                let probe = engine::probe_route(&url);
                let mut inner = lock(&self.inner);
                inner.with_slot(id, |slot| {
                    if slot.info.phase == TunnelPhase::Verifying {
                        if let RouteProbe::Reachable { .. } = probe {
                            slot.info.phase = TunnelPhase::Live;
                        }
                    }
                });
            }
        }

        true
    }
}
