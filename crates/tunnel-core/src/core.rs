//! The tunnel engine state: quick tunnels, their lifecycle, saved quick
//! profiles, and the target-identity guard. `tunnel-core` knows nothing about
//! NSH; the UI binding mirrors these snapshots into NSH signals.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::discovery::DiscoveredApp;
use crate::endpoint::Endpoint;
use crate::engine::{self, RouteProbe};
use crate::store::{read_json, write_json};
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
    pub endpoint: Endpoint,
    pub url: Option<String>,
    pub phase: TunnelPhase,
    pub message: Option<String>,
    pub created_at_ms: u64,
}

/// A saved quick shortcut: a named endpoint that creates a fresh URL when
/// started. Named tunnel profiles arrive with the Cloudflare milestone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProfile {
    pub id: String,
    pub name: String,
    pub endpoint: Endpoint,
}

/// On-disk shape of `profiles.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfilesFile {
    version: u32,
    profiles: Vec<SavedProfile>,
}

/// On-disk shape of `preferences.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PreferencesFile {
    #[serde(rename = "publicExposureConsent", default)]
    public_exposure_consent: bool,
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
    profiles: Vec<SavedProfile>,
    apps: Vec<DiscoveredApp>,
    discovering: bool,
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

fn profiles_path(dir: &std::path::Path) -> PathBuf {
    dir.join("profiles.json")
}

impl Inner {
    fn load_preferences(dir: &Option<PathBuf>) -> PreferencesFile {
        let Some(dir) = dir else {
            return PreferencesFile::default();
        };
        read_json::<PreferencesFile>(&preferences_path(dir)).unwrap_or_default()
    }

    fn save_preferences(&self) {
        let Some(dir) = &self.data_dir else { return };
        let prefs = PreferencesFile {
            public_exposure_consent: self.public_exposure_consent,
        };
        let _ = write_json(&preferences_path(dir), &prefs);
    }

    fn load_profiles(dir: &Option<PathBuf>) -> Vec<SavedProfile> {
        let Some(dir) = dir else { return Vec::new() };
        read_json::<ProfilesFile>(&profiles_path(dir))
            .map(|file| file.profiles)
            .unwrap_or_default()
    }

    fn save_profiles(&self) {
        let Some(dir) = &self.data_dir else { return };
        let file = ProfilesFile {
            version: 1,
            profiles: self.profiles.clone(),
        };
        let _ = write_json(&profiles_path(dir), &file);
    }

    fn next_profile_id(&self) -> String {
        let next = self
            .profiles
            .iter()
            .filter_map(|p| p.id.strip_prefix("prof-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            + 1;
        format!("prof-{next}")
    }

    /// Finds an active slot by id and applies `f`.
    fn with_slot(&mut self, id: &str, f: impl FnOnce(&mut Slot)) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.info.id == id) {
            f(slot);
        }
    }
}

impl Engine {
    /// A fresh engine. `data_dir` stores preferences and profiles; `None`
    /// keeps them in memory (tests).
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let prefs = Inner::load_preferences(&data_dir);
        let profiles = Inner::load_profiles(&data_dir);
        Engine {
            inner: Arc::new(Mutex::new(Inner {
                slots: Vec::new(),
                next_id: 1,
                data_dir,
                public_exposure_consent: prefs.public_exposure_consent,
                profiles,
                apps: Vec::new(),
                discovering: false,
            })),
        }
    }

    /// The latest discovery result (empty until the first refresh).
    pub fn discovered_apps(&self) -> Vec<DiscoveredApp> {
        lock(&self.inner).apps.clone()
    }

    /// Starts a background discovery pass when one is not already running.
    /// Discovery only runs when a surface asks (visible UI or MCP), never on
    /// its own in the background.
    pub fn refresh_apps(&self) {
        {
            let mut inner = lock(&self.inner);
            if inner.discovering {
                return;
            }
            inner.discovering = true;
        }
        let engine = self.clone();
        thread::spawn(move || {
            let apps = crate::discovery::discover();
            let mut inner = lock(&engine.inner);
            inner.apps = apps;
            inner.discovering = false;
        });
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
        inner.save_preferences();
    }

    /// A snapshot of tunnels for the UI, newest first.
    pub fn snapshot(&self) -> VecDeque<TunnelInfo> {
        let inner = lock(&self.inner);
        let mut infos: Vec<TunnelInfo> = inner.slots.iter().map(|s| s.info.clone()).collect();
        infos.reverse();
        infos.into()
    }

    /// The saved quick profiles.
    pub fn profiles(&self) -> Vec<SavedProfile> {
        lock(&self.inner).profiles.clone()
    }

    /// Saves a quick shortcut. A profile name is required and must be unique
    /// enough to tell rows apart; the endpoint may repeat (a project can be
    /// saved under two names, for example a client demo and a webhook test).
    pub fn save_profile(&self, name: &str, endpoint: Endpoint) -> Result<SavedProfile, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("Enter a name for this profile.".into());
        }
        if name.chars().count() > 60 {
            return Err("Use a shorter profile name.".into());
        }
        let mut inner = lock(&self.inner);
        if inner
            .profiles
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(name) && p.endpoint == endpoint)
        {
            return Err("A profile with that name already exists for this app.".into());
        }
        let profile = SavedProfile {
            id: inner.next_profile_id(),
            name: name.to_owned(),
            endpoint,
        };
        inner.profiles.push(profile.clone());
        inner.save_profiles();
        Ok(profile)
    }

    /// Removes a saved profile. It never touches an active tunnel: a running
    /// publication keeps its own identity until stopped.
    pub fn delete_profile(&self, id: &str) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let before = inner.profiles.len();
        inner.profiles.retain(|p| p.id != id);
        if inner.profiles.len() == before {
            return Err("That profile no longer exists.".into());
        }
        inner.save_profiles();
        Ok(())
    }

    /// Starts a saved quick profile: a new quick tunnel with a fresh URL
    /// each time it runs (saved quick shortcuts are never restored with an
    /// old URL).
    pub fn start_profile(&self, id: &str) -> Result<String, String> {
        let endpoint = lock(&self.inner)
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.endpoint)
            .ok_or_else(|| "That profile no longer exists.".to_owned())?;
        self.start_quick(endpoint)
    }

    /// Checks that a quick tunnel to `endpoint` can be published now: the
    /// port is valid, a local app owns it, and the bundled engine exists.
    /// Lets the UI report the problem before asking for public-exposure
    /// consent.
    pub fn validate_quick(&self, endpoint: Endpoint) -> Result<(), String> {
        if endpoint.port == 0 {
            return Err("Enter a port between 1 and 65535.".into());
        }
        if crate::target::identify_endpoint(&endpoint).is_none() {
            return Err(format!(
                "Nothing is running on {}. Start your app to continue.",
                endpoint.display()
            ));
        }
        if engine::resolve_engine().is_none() {
            return Err(
                "The tunnel engine could not be found. Restore the bundled engine and try again."
                    .into(),
            );
        }
        Ok(())
    }

    /// Starts a public quick tunnel to the local app at `endpoint`.
    ///
    /// Refuses when the port has no local app, when the tunnel limit is
    /// reached, or when the engine binary is missing.
    pub fn start_quick(&self, endpoint: Endpoint) -> Result<String, String> {
        self.validate_quick(endpoint)?;
        let Some(authorized) = crate::target::identify_endpoint(&endpoint) else {
            return Err(format!(
                "Nothing is running on {}. Start your app to continue.",
                endpoint.display()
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
            // Same endpoint already public: return the existing tunnel instead
            // of publishing a second route to the same app.
            if let Some(existing) = inner.slots.iter().find(|s| {
                s.info.endpoint == endpoint
                    && !matches!(s.info.phase, TunnelPhase::Stopped | TunnelPhase::Failed)
            }) {
                return Ok(existing.info.id.clone());
            }

            let id = format!("tun-{}", inner.next_id);
            inner.next_id += 1;

            let args = engine::quick_args(&endpoint);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let path_str = path.to_string_lossy().into_owned();
            let mut proc = SupervisedProcess::spawn_piped(&path_str, &arg_refs)?;
            let stderr = proc.take_stderr();
            let proc = Arc::new(Mutex::new(proc));

            inner.slots.push(Slot {
                info: TunnelInfo {
                    id: id.clone(),
                    endpoint,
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
                match crate::target::check_target(&slot.info.endpoint, authorized) {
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
                            "A different app took {}. Review before publishing again.",
                            slot.info.endpoint.display()
                        ))
                    }
                    GuardDecision::Uncertain => Action::Review(format!(
                        "Could not verify the app on {}.",
                        slot.info.endpoint.display()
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

#[cfg(test)]
mod tests {
    use super::{Engine, SavedProfile};
    use crate::endpoint::Endpoint;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "evofast-core-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn saved_profiles_persist_and_regenerate_from_disk() {
        let dir = temp_dir("profiles");
        {
            let engine = Engine::new(Some(dir.clone()));
            let saved = engine
                .save_profile("Client demo", Endpoint::v4(5173))
                .expect("save profile");
            assert_eq!(saved.id, "prof-1");
            assert_eq!(saved.name, "Client demo");
            assert!(engine.save_profile("client demo", Endpoint::v4(5173)).is_err());
            engine
                .save_profile("Webhook", Endpoint::v6(3000))
                .expect("save second profile");
        }
        {
            let engine = Engine::new(Some(dir.clone()));
            let profiles = engine.profiles();
            assert_eq!(profiles.len(), 2);
            assert_eq!(profiles[0], SavedProfile {
                id: "prof-1".into(),
                name: "Client demo".into(),
                endpoint: Endpoint::v4(5173),
            });
            assert_eq!(profiles[1].endpoint, Endpoint::v6(3000));
            engine.delete_profile("prof-1").expect("delete profile");
            assert!(engine.delete_profile("prof-1").is_err());
            // A new id does not collide with a deleted profile's id.
            let third = engine.save_profile("Third", Endpoint::v4(8080)).expect("save third");
            assert_eq!(third.id, "prof-3");
        }
        {
            let engine = Engine::new(Some(dir.clone()));
            assert_eq!(engine.profiles().len(), 2);
            assert!(!engine.profiles().iter().any(|p| p.id == "prof-1"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn consent_persists_across_engines() {
        let dir = temp_dir("consent");
        {
            let engine = Engine::new(Some(dir.clone()));
            assert!(!engine.has_public_exposure_consent());
            engine.give_public_exposure_consent();
            assert!(engine.has_public_exposure_consent());
        }
        {
            let engine = Engine::new(Some(dir.clone()));
            assert!(engine.has_public_exposure_consent());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_profile_refuses_a_missing_profile_and_a_closed_port() {
        let engine = Engine::new(None);
        assert!(engine.start_profile("prof-404").is_err());
        // Loopback port with no listener: quick tunnel refuses before spawning.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let saved = engine.save_profile("Nothing", Endpoint::v4(port)).unwrap();
        let err = engine.start_profile(&saved.id).unwrap_err();
        assert!(err.contains("Nothing is running"), "{err}");
    }
}
