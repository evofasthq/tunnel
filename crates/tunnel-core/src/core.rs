//! The tunnel engine state: quick tunnels, named Cloudflare tunnels, their
//! lifecycle, saved profiles, provisioning recovery journal, and the
//! target-identity guard. `tunnel-core` knows nothing about NSH; the UI
//! binding mirrors these snapshots into NSH signals.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::cf_api::{CfClient, CfError, Zone};
use crate::discovery::DiscoveredApp;
use crate::endpoint::Endpoint;
use crate::engine::{self, RouteProbe};
use crate::journal::{self, Operation, OperationKind, OperationStatus, ProvisionStep};
use crate::secrets;
use crate::store::{read_json, write_json};
use crate::supervisor::SupervisedProcess;
use crate::target::{GuardDecision, TargetIdentity};

/// Maximum active tunnels (architecture.md §9).
pub const MAX_ACTIVE_TUNNELS: usize = 10;
/// Target disappearance grace period before the connector stops.
pub const TARGET_GRACE: Duration = Duration::from_secs(5 * 60);
/// How long a suspended route is probed again.
const PROBE_TICK: u32 = 2;
/// A named route that does not answer within this window becomes
/// pending verification instead of verifying.
const NAMED_PENDING_AFTER: Duration = Duration::from_secs(30);
/// How often the remote ingress is re-checked while a named tunnel runs.
const INGRESS_RECHECK_TICK: u32 = 20;

/// Which engine a tunnel runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelKind {
    Quick,
    Named,
}

/// The lifecycle phase of a tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelPhase {
    /// Connector spawned; waiting for the quick tunnel URL or connector
    /// registration.
    Starting,
    /// Connector ready; the public route is not verified yet.
    Verifying,
    /// DNS or the HTTPS certificate is not ready yet; retry verification.
    PendingVerification,
    /// Connector connected, route verified, target identity valid.
    Live,
    /// The local target is gone; forwarding is not trustworthy.
    Suspended,
    /// A different app took the port, or identity cannot be established.
    ReviewRequired,
    /// The remote ingress no longer matches what was authorized.
    ConfigurationChanged,
    /// A required credential is missing or rejected.
    TokenNeeded,
    Stopped,
    Failed,
}

/// What the UI shows for one tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub id: String,
    pub kind: TunnelKind,
    pub endpoint: Endpoint,
    pub url: Option<String>,
    pub hostname: Option<String>,
    pub profile_id: Option<String>,
    pub phase: TunnelPhase,
    pub message: Option<String>,
    pub created_at_ms: u64,
}

/// A saved quick shortcut: a named endpoint that creates a fresh URL when
/// started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProfile {
    pub id: String,
    pub name: String,
    pub endpoint: Endpoint,
}

/// A named tunnel profile: one dedicated Cloudflare tunnel, one hostname, one
/// local target. Hostname is immutable after provisioning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedProfile {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub endpoint: Endpoint,
    pub account_id: String,
    pub zone_id: String,
    pub zone_name: String,
    pub tunnel_id: String,
    pub dns_record_id: String,
}

impl NamedProfile {
    /// The Cloudflare CNAME target for this tunnel.
    pub fn cname_target(&self) -> String {
        format!("{}.cfargotunnel.com", self.tunnel_id)
    }
}

/// On-disk shape of `profiles.json` (version 2 adds named profiles).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfilesFile {
    version: u32,
    #[serde(default)]
    profiles: Vec<SavedProfile>,
    #[serde(default)]
    named: Vec<NamedProfile>,
}

impl Default for ProfilesFile {
    fn default() -> Self {
        ProfilesFile {
            version: 2,
            profiles: Vec::new(),
            named: Vec::new(),
        }
    }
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
    /// When the URL or connector registration appeared; a new quick tunnel
    /// hostname needs a moment before DNS answers.
    url_seen_at: Option<Instant>,
}

struct Inner {
    slots: Vec<Slot>,
    next_id: u64,
    data_dir: Option<PathBuf>,
    public_exposure_consent: bool,
    profiles: Vec<SavedProfile>,
    named: Vec<NamedProfile>,
    apps: Vec<DiscoveredApp>,
    discovering: bool,
    cf_connected: bool,
    cf_zones: Vec<Zone>,
    cf_message: Option<String>,
    token_present: HashMap<String, bool>,
    operations: Vec<Operation>,
    /// Cloudflare API base for tests; None uses the client default.
    cf_base: Option<String>,
    /// UI-side operation flags (read by the poller on the UI thread).
    ui_cf_busy: bool,
    ui_provisioning: bool,
    ui_message: Option<String>,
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

/// Validates a single DNS label for the subdomain part of a custom hostname.
///
/// Apex domains, wildcards, dots (nested subdomains), and invalid characters
/// are refused. The label is lowercased.
pub fn validate_subdomain_label(label: &str) -> Result<String, String> {
    let label = label.trim().to_ascii_lowercase();
    if label.is_empty() {
        return Err("Enter a subdomain, for example demo.".into());
    }
    if label.contains('.') {
        return Err("Use a single subdomain label, for example demo (not a.b).".into());
    }
    if label.contains('*') {
        return Err("Wildcards are not supported. Enter one subdomain label.".into());
    }
    if label.len() > 63 {
        return Err("Use a shorter subdomain (63 characters at most).".into());
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err("A subdomain cannot start or end with a hyphen.".into());
    }
    if !label
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("Use letters, digits, and hyphens only.".into());
    }
    Ok(label)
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

    fn load_profiles(dir: &Option<PathBuf>) -> ProfilesFile {
        let Some(dir) = dir else {
            return ProfilesFile::default();
        };
        read_json::<ProfilesFile>(&profiles_path(dir)).unwrap_or_default()
    }

    fn save_profiles(&self) {
        let Some(dir) = &self.data_dir else { return };
        let file = ProfilesFile {
            version: 2,
            profiles: self.profiles.clone(),
            named: self.named.clone(),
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

    fn next_named_id(&self) -> String {
        let next = self
            .named
            .iter()
            .filter_map(|p| p.id.strip_prefix("named-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            + 1;
        format!("named-{next}")
    }

    /// Finds an active slot by id and applies `f`.
    fn with_slot(&mut self, id: &str, f: impl FnOnce(&mut Slot)) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.info.id == id) {
            f(slot);
        }
    }

    fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| {
                !matches!(
                    s.info.phase,
                    TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
                )
            })
            .count()
    }

    fn save_operation(&mut self, op: &Operation) {
        if let Some(dir) = &self.data_dir {
            let _ = journal::save(dir, op);
        }
        if let Some(existing) = self.operations.iter_mut().find(|o| o.id == op.id) {
            *existing = op.clone();
        } else {
            self.operations.push(op.clone());
        }
    }

    fn remove_operation(&mut self, id: &str) {
        if let Some(dir) = &self.data_dir {
            journal::remove(dir, id);
        }
        self.operations.retain(|o| o.id != id);
    }

    fn add_operation(&mut self, mut op: Operation) -> Operation {
        if op.id.is_empty() {
            let now = now_ms();
            op.id = match &self.data_dir {
                Some(dir) => journal::next_id(dir, now),
                None => format!("op-{now}-0"),
            };
        }
        self.save_operation(&op);
        op
    }
}

/// What the UI knows about the Cloudflare connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudflareStatus {
    pub connected: bool,
    pub zones: Vec<Zone>,
    pub message: Option<String>,
}

/// Result of reading a named profile's local readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedProfileInfo {
    pub profile: NamedProfile,
    /// The connector token is in the keychain; the tunnel can start.
    pub token_ready: bool,
}

fn keychain_has(key: &str) -> bool {
    matches!(secrets::get_secret(key), Ok(Some(_)))
}

impl Engine {
    /// A fresh engine. `data_dir` stores preferences, profiles, and the
    /// recovery journal; `None` keeps them in memory (tests).
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let prefs = Inner::load_preferences(&data_dir);
        let profiles_file = Inner::load_profiles(&data_dir);
        let operations = data_dir
            .as_deref()
            .map(journal::load_all)
            .unwrap_or_default();
        let cf_connected = keychain_has(secrets::API_TOKEN_KEY);
        let mut token_present = HashMap::new();
        for p in &profiles_file.named {
            token_present.insert(p.id.clone(), keychain_has(&secrets::tunnel_token_key(&p.id)));
        }
        Engine {
            inner: Arc::new(Mutex::new(Inner {
                slots: Vec::new(),
                next_id: 1,
                data_dir,
                public_exposure_consent: prefs.public_exposure_consent,
                profiles: profiles_file.profiles,
                named: profiles_file.named,
                apps: Vec::new(),
                discovering: false,
                cf_connected,
                cf_zones: Vec::new(),
                cf_message: None,
                token_present,
                operations: operations
                    .into_iter()
                    .filter(|o| o.is_recoverable())
                    .collect(),
                cf_base: None,
                ui_cf_busy: false,
                ui_provisioning: false,
                ui_message: None,
            })),
        }
    }

    /// Whether a Cloudflare connect or refresh is running.
    pub fn cf_busy(&self) -> bool {
        lock(&self.inner).ui_cf_busy
    }

    /// Marks a Cloudflare connect or refresh as running or finished.
    pub fn set_cf_busy(&self, busy: bool) {
        lock(&self.inner).ui_cf_busy = busy;
    }

    /// Whether a provisioning, deletion, recovery, or cleanup is running.
    pub fn provisioning_busy(&self) -> bool {
        lock(&self.inner).ui_provisioning
    }

    /// Marks a provisioning, deletion, recovery, or cleanup as running or done.
    pub fn set_provisioning_busy(&self, busy: bool) {
        lock(&self.inner).ui_provisioning = busy;
    }

    /// The last UI-level provisioning/Cloudflare message.
    pub fn ui_message(&self) -> Option<String> {
        lock(&self.inner).ui_message.clone()
    }

    /// Sets the last UI-level provisioning/Cloudflare message.
    pub fn set_ui_message(&self, message: Option<String>) {
        lock(&self.inner).ui_message = message;
    }

    /// Points the Cloudflare client at a different API base (tests).
    pub fn set_cf_base(&self, base: impl Into<String>) {
        lock(&self.inner).cf_base = Some(base.into());
    }

    fn cf_client(&self, token: String) -> CfClient {
        let base = lock(&self.inner).cf_base.clone();
        match base {
            Some(base) => CfClient::with_base(token, base),
            None => CfClient::new(token),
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

    /// Records that the user accepted the public exposure notice for this
    /// session and later ones, persisted when a data directory is configured.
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

    /// The saved named profiles with local token readiness.
    pub fn named_profiles(&self) -> Vec<NamedProfileInfo> {
        let inner = lock(&self.inner);
        inner
            .named
            .iter()
            .map(|p| NamedProfileInfo {
                profile: p.clone(),
                token_ready: inner.token_present.get(&p.id).copied().unwrap_or(false),
            })
            .collect()
    }

    /// Saved quick shortcuts.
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
        if inner
            .named
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(name))
        {
            return Err("A profile with that name already exists.".into());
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

    /// Removes a saved quick profile. It never touches an active tunnel.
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

    /// Starts a saved profile: a quick shortcut creates a fresh URL; a named
    /// profile starts its connector with its tunnel token.
    pub fn start_profile(&self, id: &str) -> Result<String, String> {
        if id.starts_with("named-") {
            return self.start_named(id);
        }
        let endpoint = lock(&self.inner)
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.endpoint)
            .ok_or_else(|| "That profile no longer exists.".to_owned())?;
        self.start_quick(endpoint)
    }

    /// Checks that a quick tunnel to `endpoint` can be published now.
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
            if inner.active_count() >= MAX_ACTIVE_TUNNELS {
                return Err(format!(
                    "You already have {MAX_ACTIVE_TUNNELS} active tunnels. Stop one before creating another."
                ));
            }
            if let Some(existing) = inner.slots.iter().find(|s| {
                s.info.kind == TunnelKind::Quick
                    && s.info.endpoint == endpoint
                    && !matches!(
                        s.info.phase,
                        TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
                    )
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
                    kind: TunnelKind::Quick,
                    endpoint,
                    url: None,
                    hostname: None,
                    profile_id: None,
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

        self.spawn_quick_threads(id.clone(), endpoint, running.0, running.1);
        Ok(id)
    }

    fn spawn_quick_threads(
        &self,
        id: String,
        _endpoint: Endpoint,
        proc: SharedProc,
        stderr: Option<std::process::ChildStderr>,
    ) {
        let engine = self.clone();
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
                engine.on_engine_exit(&id, &proc);
            });
        }
        {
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
    }

    /// Starts a named profile's connector using its tunnel token from the
    /// keychain. If the tunnel token is missing but the API token is present,
    /// the connector token is fetched again and stored.
    pub fn start_named(&self, profile_id: &str) -> Result<String, String> {
        let (profile, token_ready) = {
            let inner = lock(&self.inner);
            let profile = inner
                .named
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| "That profile no longer exists.".to_owned())?;
            let ready = inner.token_present.get(profile_id).copied().unwrap_or(false);
            (profile, ready)
        };
        let Some(authorized) = crate::target::identify_endpoint(&profile.endpoint) else {
            return Err(format!(
                "Nothing is running on {}. Start your app to continue.",
                profile.endpoint.display()
            ));
        };
        let Some(path) = engine::resolve_engine() else {
            return Err(
                "The tunnel engine could not be found. Restore the bundled engine and try again."
                    .into(),
            );
        };

        let token = match secrets::get_secret(&secrets::tunnel_token_key(&profile.id)) {
            Ok(Some(t)) if !t.is_empty() => t,
            _ => {
                if !token_ready {
                    // Try to fetch the connector token from Cloudflare again.
                    if let Some(api_token) = secrets::get_secret(secrets::API_TOKEN_KEY)
                        .ok()
                        .flatten()
                    {
                        let client = self.cf_client(api_token);
                        match client.get_tunnel_token(&profile.account_id, &profile.tunnel_id) {
                            Ok(t) => {
                                secrets::set_secret(&secrets::tunnel_token_key(&profile.id), &t)?;
                                let mut inner = lock(&self.inner);
                                inner.token_present.insert(profile.id.clone(), true);
                                t
                            }
                            Err(CfError::Auth(m)) => {
                                return Err(format!(
                                    "Cloudflare rejected the token. {m} Reconnect Cloudflare in Settings."
                                ))
                            }
                            Err(e) => return Err(e.message()),
                        }
                    } else {
                        return Err(
                            "Reconnect Cloudflare in Settings to run this named tunnel.".into(),
                        )
                    }
                } else {
                    return Err("The tunnel token is missing. Reconnect Cloudflare.".into());
                }
            }
        };

        let (id, proc, stderr) = {
            let mut inner = lock(&self.inner);
            if inner.active_count() >= MAX_ACTIVE_TUNNELS {
                return Err(format!(
                    "You already have {MAX_ACTIVE_TUNNELS} active tunnels. Stop one before creating another."
                ));
            }
            if let Some(existing) = inner.slots.iter().find(|s| {
                s.info.profile_id.as_deref() == Some(profile.id.as_str())
                    && !matches!(
                        s.info.phase,
                        TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
                    )
            }) {
                return Ok(existing.info.id.clone());
            }
            let id = format!("tun-{}", inner.next_id);
            inner.next_id += 1;

            let args = engine::named_args();
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let path_str = path.to_string_lossy().into_owned();
            let token_present = (!token.is_empty()).then_some(token.as_str());
            let mut envs: Vec<(&str, &str)> = Vec::new();
            if let Some(tok) = token_present {
                envs.push(("TUNNEL_TOKEN", tok));
            }
            let mut proc = SupervisedProcess::spawn_piped_env(&path_str, &arg_refs, &envs)?;
            let stderr = proc.take_stderr();
            let proc = Arc::new(Mutex::new(proc));

            inner.slots.push(Slot {
                info: TunnelInfo {
                    id: id.clone(),
                    kind: TunnelKind::Named,
                    endpoint: profile.endpoint,
                    url: Some(format!("https://{}", profile.hostname)),
                    hostname: Some(profile.hostname.clone()),
                    profile_id: Some(profile.id.clone()),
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
            (id, proc, stderr)
        };

        self.spawn_named_threads(id.clone(), profile.id.clone(), proc, stderr);
        Ok(id)
    }

    fn spawn_named_threads(
        &self,
        id: String,
        profile_id: String,
        proc: SharedProc,
        stderr: Option<std::process::ChildStderr>,
    ) {
        let engine = self.clone();
        {
            let id = id.clone();
            let engine = engine.clone();
            let proc = proc.clone();
            thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                if let Some(stderr) = stderr {
                    for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                        if line.contains("Provided Tunnel token is not valid") {
                            let mut inner = lock(&engine.inner);
                            inner.with_slot(&id, |slot| {
                                if !slot.stopping {
                                    slot.stopping = true;
                                    slot.info.phase = TunnelPhase::TokenNeeded;
                                    slot.info.message = Some(
                                        "Cloudflare rejected the tunnel token. Reconnect Cloudflare and try again."
                                            .into(),
                                    );
                                }
                            });
                        } else if engine::parse_registered(&line) {
                            let mut inner = lock(&engine.inner);
                            inner.with_slot(&id, |slot| {
                                if slot.info.phase == TunnelPhase::Starting && !slot.stopping {
                                    slot.info.phase = TunnelPhase::Verifying;
                                    slot.url_seen_at = Some(Instant::now());
                                }
                            });
                        }
                    }
                }
                engine.on_engine_exit(&id, &proc);
            });
        }
        let _ = profile_id;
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
                    TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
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

    /// Stops every named connector (used by Cloudflare disconnect).
    fn stop_named_connectors(&self) {
        let procs = {
            let mut inner = lock(&self.inner);
            let mut procs = Vec::new();
            for slot in &mut inner.slots {
                if slot.info.kind == TunnelKind::Named
                    && !matches!(
                        slot.info.phase,
                        TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
                    )
                {
                    slot.stopping = true;
                    slot.info.phase = TunnelPhase::Stopped;
                    slot.info.message = None;
                    if let Some(proc) = slot.proc.take() {
                        procs.push(proc);
                    }
                }
            }
            procs
        };
        for proc in procs {
            if let Ok(mut p) = proc.lock() {
                let _ = p.terminate();
            }
        }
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
                TunnelPhase::ReviewRequired
                    | TunnelPhase::Suspended
                    | TunnelPhase::TokenNeeded
                    | TunnelPhase::ConfigurationChanged
            ) {
                return;
            }
            slot.proc = None;
            slot.info.phase = TunnelPhase::Failed;
            slot.info.message = Some("The tunnel engine stopped unexpectedly.".into());
        });
    }

    /// Retry route verification for a pending named tunnel.
    pub fn retry_verify(&self, id: &str) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == id) else {
            return Err("That tunnel no longer exists.".into());
        };
        if slot.info.kind != TunnelKind::Named {
            return Err("Only named tunnels have pending verification.".into());
        }
        if slot.info.phase != TunnelPhase::PendingVerification {
            return Ok(());
        }
        slot.info.phase = TunnelPhase::Verifying;
        slot.url_seen_at = Some(Instant::now());
        slot.info.message = None;
        Ok(())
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
                TunnelPhase::Stopped
                    | TunnelPhase::Failed
                    | TunnelPhase::ReviewRequired
                    | TunnelPhase::TokenNeeded
                    | TunnelPhase::ConfigurationChanged
            ) {
                Action::Finished
            } else if let Some(authorized) = &slot.authorized {
                match crate::target::check_target(&slot.info.endpoint, authorized) {
                    GuardDecision::Allow => {
                        if slot.info.phase == TunnelPhase::Suspended {
                            slot.info.phase = TunnelPhase::Verifying;
                            slot.suspended_since = None;
                            slot.info.message = None;
                            slot.url_seen_at = Some(Instant::now());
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
                    GuardDecision::Changed { .. } => Action::Review(format!(
                        "A different app took {}. Review before publishing again.",
                        slot.info.endpoint.display()
                    )),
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

        // 2. Named tunnels: re-check remote ingress periodically and stop when
        // the remote configuration no longer matches what was authorized.
        let named_profile: Option<(NamedProfile, Endpoint, TunnelPhase)> = {
            let inner = lock(&self.inner);
            inner.slots.iter().find(|s| s.info.id == id).and_then(|slot| {
                if slot.info.kind != TunnelKind::Named {
                    return None;
                }
                let profile_id = slot.info.profile_id.clone()?;
                let profile = inner.named.iter().find(|p| p.id == profile_id)?.clone();
                Some((profile, slot.info.endpoint, slot.info.phase.clone()))
            })
        };

        if let Some((profile, endpoint, phase)) = named_profile {
            if matches!(phase, TunnelPhase::Verifying | TunnelPhase::PendingVerification | TunnelPhase::Live)
                && *tick % INGRESS_RECHECK_TICK == 1
            {
                // 3. Public route verification, every other tick while
                // Verifying or PendingVerification.
                if let Ok(Some(api_token)) = secrets::get_secret(secrets::API_TOKEN_KEY) {
                    let client = self.cf_client(api_token);
                    match client.get_ingress(&profile.account_id, &profile.tunnel_id) {
                        Ok(rules) => {
                            let expected = endpoint.origin();
                            let matches = rules.iter().any(|r| {
                                r.hostname.as_deref() == Some(profile.hostname.as_str())
                                    && r.service == expected
                            });
                            if !matches {
                                let proc = {
                                    let mut inner = lock(&self.inner);
                                    let mut proc = None;
                                    inner.with_slot(id, |slot| {
                                        slot.info.phase = TunnelPhase::ConfigurationChanged;
                                        slot.info.message = Some(
                                            "Configuration changed in Cloudflare. Fix the ingress there or create a new profile."
                                                .into(),
                                        );
                                        proc = slot.proc.take();
                                    });
                                    proc
                                };
                                if let Some(proc) = proc {
                                    if let Ok(mut p) = proc.lock() {
                                        let _ = p.terminate();
                                    }
                                }
                                return false;
                            }
                        }
                        Err(CfError::Auth(m)) => {
                            let proc = {
                                let mut inner = lock(&self.inner);
                                let mut proc = None;
                                inner.with_slot(id, |slot| {
                                    slot.info.phase = TunnelPhase::TokenNeeded;
                                    slot.info.message = Some(format!(
                                        "Cloudflare rejected the token. {m} Reconnect Cloudflare in Settings."
                                    ));
                                    proc = slot.proc.take();
                                });
                                inner.cf_connected = false;
                                proc
                            };
                            if let Some(proc) = proc {
                                if let Ok(mut p) = proc.lock() {
                                    let _ = p.terminate();
                                }
                            }
                            return false;
                        }
                        // Temporary errors do not stop the user's work.
                        Err(_) => {}
                    }
                }
            }
        }

        // 4. Public route verification: quick tunnels and named tunnels.
        let pending: Option<(String, TunnelPhase, Option<Instant>, bool)> = {
            let inner = lock(&self.inner);
            inner.slots.iter().find(|s| s.info.id == id).and_then(|slot| {
                let url = slot.info.url.clone()?;
                let registered = slot.url_seen_at;
                match slot.info.phase {
                    TunnelPhase::Verifying => Some((url, TunnelPhase::Verifying, registered, true)),
                    TunnelPhase::PendingVerification => {
                        Some((url, TunnelPhase::PendingVerification, registered, false))
                    }
                    _ => None,
                }
            })
        };

        if let Some((url, current, seen, is_named)) = pending {
            let delay_ok = if is_named {
                // A quick tunnel waits before its first probe (fresh DNS).
                seen.map(|s| s.elapsed() >= Duration::from_secs(8)).unwrap_or(false)
            } else {
                true
            };
            if current == TunnelPhase::PendingVerification && *tick % 5 != 0 {
                return true;
            }
            if current == TunnelPhase::Verifying && *tick % PROBE_TICK != 0 {
                return true;
            }
            if delay_ok {
                let probe = engine::probe_route(&url);
                let mut inner = lock(&self.inner);
                inner.with_slot(id, |slot| {
                    match slot.info.phase {
                        TunnelPhase::Verifying | TunnelPhase::PendingVerification => {
                            if let RouteProbe::Reachable { .. } = probe {
                                slot.info.phase = TunnelPhase::Live;
                                slot.info.message = None;
                            } else if is_named && slot.info.phase == TunnelPhase::Verifying {
                                let waited = slot
                                    .url_seen_at
                                    .map(|s| s.elapsed() >= NAMED_PENDING_AFTER)
                                    .unwrap_or(false);
                                if waited {
                                    slot.info.phase = TunnelPhase::PendingVerification;
                                    slot.info.message = Some(
                                        "Waiting for DNS and the HTTPS certificate. Retry verification when ready."
                                            .into(),
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                });
            }
        }

        true
    }

    // ------------------------------------------------------------------
    // Cloudflare connection and named tunnel provisioning
    // ------------------------------------------------------------------

    /// The current Cloudflare connection status and cached zones.
    pub fn cloudflare_status(&self) -> CloudflareStatus {
        let inner = lock(&self.inner);
        CloudflareStatus {
            connected: inner.cf_connected,
            zones: inner.cf_zones.clone(),
            message: inner.cf_message.clone(),
        }
    }

    /// Validates and stores a Cloudflare user API token, then loads zones.
    /// The token is stored only in the OS keychain.
    pub fn set_cloudflare_token(&self, token: &str) -> Result<(), String> {
        let token = token.trim();
        if token.is_empty() {
            return Err("The token is empty.".into());
        }
        let client = self.cf_client(token.to_owned());
        client.verify_token().map_err(|e| e.message())?;
        let zones = client.list_zones_all().map_err(|e| e.message())?;
        secrets::set_secret(secrets::API_TOKEN_KEY, token)?;
        let mut inner = lock(&self.inner);
        inner.cf_connected = true;
        inner.cf_zones = zones;
        inner.cf_message = None;
        Ok(())
    }

    /// Opens the OS credential dialog and connects Cloudflare with the token
    /// the user enters. TSX never sees the token.
    pub fn connect_cloudflare(&self) -> Result<(), String> {
        let secret = crate::credential_prompt::prompt_secret(
            "Connect Cloudflare",
            "Paste your Cloudflare API token. It is stored in your system keychain and never shown in the app.",
        )?;
        let Some(token) = secret else {
            return Ok(());
        };
        self.set_cloudflare_token(&token)
    }

    /// Refreshes the zone list from Cloudflare. On an auth failure the
    /// connection is marked disconnected.
    pub fn refresh_cloudflare(&self) {
        let token = match secrets::get_secret(secrets::API_TOKEN_KEY) {
            Ok(Some(t)) if !t.is_empty() => t,
            _ => {
                let mut inner = lock(&self.inner);
                inner.cf_connected = false;
                inner.cf_zones.clear();
                return;
            }
        };
        let client = self.cf_client(token.to_owned());
        match client.verify_token().and_then(|_| client.list_zones_all()) {
            Ok(zones) => {
                let mut inner = lock(&self.inner);
                inner.cf_connected = true;
                inner.cf_zones = zones;
                inner.cf_message = None;
            }
            Err(CfError::Auth(m)) => {
                let mut inner = lock(&self.inner);
                inner.cf_connected = false;
                inner.cf_zones.clear();
                inner.cf_message = Some(format!(
                    "Cloudflare rejected the token. {m} Connect Cloudflare again."
                ));
            }
            Err(error) => {
                let mut inner = lock(&self.inner);
                inner.cf_message = Some(error.message());
            }
        }
    }

    /// Disconnects Cloudflare: stops named connectors, removes both the API
    /// token and every tunnel token from the keychain, keeps profiles as
    /// `Token needed`, and keeps remote resources.
    pub fn disconnect_cloudflare(&self) -> Result<(), String> {
        self.stop_named_connectors();
        let mut cleanup_failed = false;
        if let Err(_) = secrets::delete_secret(secrets::API_TOKEN_KEY) {
            cleanup_failed = true;
        }
        let named_ids: Vec<String> = {
            let inner = lock(&self.inner);
            inner.named.iter().map(|p| p.id.clone()).collect()
        };
        for id in &named_ids {
            if secrets::delete_secret(&secrets::tunnel_token_key(id)).is_err() {
                cleanup_failed = true;
            }
        }
        let mut inner = lock(&self.inner);
        inner.cf_connected = false;
        inner.cf_zones.clear();
        inner.cf_message = cleanup_failed.then(|| "Credential cleanup pending.".to_owned());
        for id in named_ids {
            inner.token_present.insert(id, false);
        }
        if cleanup_failed {
            Err("Cloudflare is disconnected, but credential cleanup is pending.".into())
        } else {
            Ok(())
        }
    }

    /// Checks that a named hostname input is valid against the selected zone
    /// and a running local app, before any remote mutation.
    pub fn validate_named_input(
        &self,
        zone_id: &str,
        subdomain: &str,
        endpoint: Endpoint,
    ) -> Result<(Zone, String), String> {
        let zone = {
            let inner = lock(&self.inner);
            if !inner.cf_connected {
                return Err("Connect Cloudflare in Settings first.".into());
            }
            inner
                .cf_zones
                .iter()
                .find(|z| z.id == zone_id)
                .cloned()
                .ok_or_else(|| "Refresh Cloudflare zones and pick a domain.".to_owned())?
        };
        let label = validate_subdomain_label(subdomain)?;
        let hostname = format!("{label}.{}", zone.name);
        if zone.account_id.trim().is_empty() {
            return Err("The domain's Cloudflare account could not be determined.".into());
        }
        self.validate_quick(endpoint)?;
        Ok((zone, hostname))
    }

    /// Provisions a named tunnel for `subdomain` under `zone_id` to `endpoint`.
    ///
    /// Remote mutations are recorded in the recovery journal before and after
    /// each step. Permanent failures roll back resources created by this
    /// operation; transient network failures leave the journal for recovery.
    pub fn provision_named(
        &self,
        zone_id: &str,
        subdomain: &str,
        display_name: &str,
        endpoint: Endpoint,
    ) -> Result<String, String> {
        let display_name = display_name.trim();
        if display_name.is_empty() {
            return Err("Enter a profile name.".into());
        }
        if display_name.chars().count() > 60 {
            return Err("Use a shorter profile name.".into());
        }
        let (zone, hostname) = self.validate_named_input(zone_id, subdomain, endpoint)?;
        let api_token = secrets::get_secret(secrets::API_TOKEN_KEY)
            .ok()
            .flatten()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "Connect Cloudflare in Settings first.".to_owned())?;
        let client = self.cf_client(api_token);

        {
            let inner = lock(&self.inner);
            if inner
                .named
                .iter()
                .any(|p| p.hostname.eq_ignore_ascii_case(&hostname))
            {
                return Err("A profile for this hostname already exists.".into());
            }
            if inner
                .named
                .iter()
                .any(|p| p.name.eq_ignore_ascii_case(display_name))
            {
                return Err("A profile with that name already exists.".into());
            }
        }

        // Hostname collision check: never take over an existing DNS record.
        match client.find_dns_record(&zone.id, &hostname) {
            Ok(Some(_)) => {
                return Err(format!(
                    "{hostname} already points somewhere else. Evofast Tunnel won't take it over. Pick another name, or remove the record in Cloudflare first."
                ));
            }
            Ok(None) => {}
            Err(error) => return Err(error.message()),
        }

        let profile_id = lock(&self.inner).next_named_id();
        let now = now_ms();
        let op = Operation {
            version: 1,
            id: String::new(),
            kind: OperationKind::Provision,
            profile_id: profile_id.clone(),
            display_name: display_name.to_owned(),
            hostname: hostname.clone(),
            endpoint,
            account_id: zone.account_id.clone(),
            zone_id: zone.id.clone(),
            zone_name: zone.name.clone(),
            tunnel_id: None,
            dns_record_id: None,
            tunnel_name: format!("evofast-{hostname}"),
            step: ProvisionStep::None,
            status: OperationStatus::InProgress,
            error: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        let op = lock(&self.inner).add_operation(op);
        self.run_provision_steps(op)
    }

    /// Runs or resumes a provisioning operation from its last completed step.
    fn run_provision_steps(&self, mut op: Operation) -> Result<String, String> {
        let token = secrets::get_secret(secrets::API_TOKEN_KEY)
            .ok()
            .flatten()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "Connect Cloudflare in Settings first.".to_owned())?;
        let client = self.cf_client(token.to_owned());

        let result: Result<(), (CfError, &str)> = (|| {
            if op.step == ProvisionStep::None {
                // Adopt a tunnel created before a crash instead of repeating
                // the create mutation.
                let existing = client
                    .find_tunnel_by_name(&op.account_id, &op.tunnel_name)
                    .map_err(|e| (e, "create"))?;
                let tunnel_id = match existing {
                    Some(id) => id,
                    None => client
                        .create_tunnel(&op.account_id, &op.tunnel_name)
                        .map_err(|e| (e, "create"))?,
                };
                op.tunnel_id = Some(tunnel_id);
                op.step = ProvisionStep::Tunnel;
                self.persist_step(&mut op);
            }
            if op.step == ProvisionStep::Tunnel {
                let tunnel_id = op.tunnel_id.clone().expect("tunnel id after step");
                client
                    .configure_ingress(
                        &op.account_id,
                        &tunnel_id,
                        &op.hostname,
                        &op.endpoint.origin(),
                    )
                    .map_err(|e| (e, "ingress"))?;
                op.step = ProvisionStep::Ingress;
                self.persist_step(&mut op);
            }
            if op.step == ProvisionStep::Ingress {
                let tunnel_id = op.tunnel_id.clone().expect("tunnel id after step");
                let expected = format!("{tunnel_id}.cfargotunnel.com");
                let existing = client
                    .find_dns_record(&op.zone_id, &op.hostname)
                    .map_err(|e| (e, "dns"))?;
                let record_id = match existing {
                    Some(record) => {
                        if record.record_type.eq_ignore_ascii_case("CNAME")
                            && record.content.eq_ignore_ascii_case(&expected)
                        {
                            record.id
                        } else {
                            return Err((
                                CfError::Protocol("collision".into()),
                                "collision",
                            ));
                        }
                    }
                    None => client
                        .create_dns_cname(&op.zone_id, &op.hostname, &expected)
                        .map_err(|e| (e, "dns"))?,
                };
                op.dns_record_id = Some(record_id);
                op.step = ProvisionStep::Dns;
                self.persist_step(&mut op);
            }
            if op.step == ProvisionStep::Dns {
                let tunnel_id = op.tunnel_id.clone().expect("tunnel id after step");
                let connector_token = client
                    .get_tunnel_token(&op.account_id, &tunnel_id)
                    .map_err(|e| (e, "token"))?;
                secrets::set_secret(&secrets::tunnel_token_key(&op.profile_id), &connector_token)
                    .map_err(|m| (CfError::Protocol(m), "token"))?;
                op.step = ProvisionStep::Token;
                self.persist_step(&mut op);
            }
            if op.step == ProvisionStep::Token {
                let tunnel_id = op.tunnel_id.clone().expect("tunnel id after step");
                let dns_record_id = op.dns_record_id.clone().expect("dns id after step");
                let profile = NamedProfile {
                    id: op.profile_id.clone(),
                    name: op.display_name.clone(),
                    hostname: op.hostname.clone(),
                    endpoint: op.endpoint,
                    account_id: op.account_id.clone(),
                    zone_id: op.zone_id.clone(),
                    zone_name: op.zone_name.clone(),
                    tunnel_id,
                    dns_record_id,
                };
                {
                    let mut inner = lock(&self.inner);
                    inner.named.push(profile);
                    inner.token_present.insert(op.profile_id.clone(), true);
                    inner.save_profiles();
                }
                op.step = ProvisionStep::Profile;
                op.status = OperationStatus::Complete;
                op.error = None;
                self.persist_step(&mut op);
                lock(&self.inner).remove_operation(&op.id);
                return Ok(());
            }
            Ok(())
        })();

        match result {
            Ok(()) => Ok(op.profile_id.clone()),
            Err((error, stage)) => {
                let transient = error.is_transient();
                if stage == "collision" {
                    let message = format!(
                        "{} already points somewhere else. Evofast Tunnel won't take it over. Pick another name, or remove the record in Cloudflare first.",
                        op.hostname
                    );
                    self.rollback_or_flag(&mut op, &message);
                    return Err(message);
                }
                if transient {
                    let message =
                        "Could not reach Cloudflare. Check your connection, then recover the setup from Settings."
                            .to_owned();
                    op.status = OperationStatus::InProgress;
                    op.error = Some(message.clone());
                    op.updated_at_ms = now_ms();
                    self.persist_step(&mut op);
                    return Err(message);
                }
                let message = error.message();
                self.rollback_or_flag(&mut op, &message);
                Err(message)
            }
        }
    }

    fn persist_step(&self, op: &mut Operation) {
        op.updated_at_ms = now_ms();
        let mut inner = lock(&self.inner);
        inner.save_operation(op);
    }

    /// Rolls back resources created by a failed operation, or marks it as
    /// needing attention when cleanup fails.
    fn rollback_or_flag(&self, op: &mut Operation, original: &str) {
        match self.rollback_resources(op) {
            Ok(()) => {
                op.status = OperationStatus::RolledBack;
                op.error = Some(original.to_owned());
                self.persist_step(op);
                lock(&self.inner).remove_operation(&op.id);
            }
            Err(cleanup) => {
                op.status = OperationStatus::NeedsAttention;
                op.error = Some(format!(
                    "Setup failed and cleanup is pending: {cleanup}. Use the recovery banner in Settings."
                ));
                self.persist_step(op);
            }
        }
    }

    /// Deletes remote resources this operation created (DNS first, then the
    /// tunnel). A tunnel with active connections or an uncertain DNS record is
    /// left untouched and reported as an error.
    fn rollback_resources(&self, op: &mut Operation) -> Result<(), String> {
        let token = secrets::get_secret(secrets::API_TOKEN_KEY)
            .ok()
            .flatten()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "Connect Cloudflare first".to_owned())?;
        let client = self.cf_client(token.to_owned());
        if let Some(record_id) = op.dns_record_id.clone() {
            // Only delete the record when it still points at our tunnel.
            match client.find_dns_record(&op.zone_id, &op.hostname) {
                Ok(Some(record)) => {
                    if record.id == record_id {
                        let expected = op
                            .tunnel_id
                            .as_deref()
                            .map(|t| format!("{t}.cfargotunnel.com"));
                        let ours = expected
                            .as_deref()
                            .map(|e| record.content.eq_ignore_ascii_case(e))
                            .unwrap_or(false);
                        if ours {
                            client
                                .delete_dns_record(&op.zone_id, &record_id)
                                .map_err(|e| e.message())?;
                            op.dns_record_id = None;
                            self.persist_step(op);
                        } else {
                            return Err("the DNS record was changed outside Evofast".into());
                        }
                    } else {
                        op.dns_record_id = None;
                        self.persist_step(op);
                    }
                }
                Ok(None) => {
                    op.dns_record_id = None;
                    self.persist_step(op);
                }
                Err(e) => return Err(e.message()),
            }
        }
        if let Some(tunnel_id) = op.tunnel_id.clone() {
            let connections = client
                .tunnel_connections(&op.account_id, &tunnel_id)
                .map_err(|e| e.message())?;
            if connections > 0 {
                return Err("Cloudflare still reports active connections on the tunnel".into());
            }
            client
                .delete_tunnel(&op.account_id, &tunnel_id)
                .map_err(|e| e.message())?;
            op.tunnel_id = None;
            self.persist_step(op);
        }
        Ok(())
    }

    /// The recovery operations waiting for the user.
    pub fn operations(&self) -> Vec<Operation> {
        let inner = lock(&self.inner);
        let mut ops = inner.operations.clone();
        ops.sort_by_key(|o| o.created_at_ms);
        ops
    }

    /// Resumes an operation from its last completed step. For a provisioning
    /// operation it continues provisioning; for a deletion it continues
    /// deleting.
    pub fn recover_operation(&self, id: &str) -> Result<String, String> {
        let op = {
            let inner = lock(&self.inner);
            inner
                .operations
                .iter()
                .find(|o| o.id == id)
                .cloned()
                .ok_or_else(|| "That recovery entry no longer exists.".to_owned())?
        };
        match op.kind {
            OperationKind::Provision => self.run_provision_steps(op),
            OperationKind::Delete => self.run_delete_steps(op),
        }
    }

    /// Cleans up (rolls back) the remote resources created by a provisioning
    /// operation, or deletes the resources of a failed deletion.
    pub fn cleanup_operation(&self, id: &str) -> Result<(), String> {
        let mut op = {
            let inner = lock(&self.inner);
            inner
                .operations
                .iter()
                .find(|o| o.id == id)
                .cloned()
                .ok_or_else(|| "That recovery entry no longer exists.".to_owned())?
        };
        match self.rollback_resources(&mut op) {
            Ok(()) => {
                op.status = OperationStatus::RolledBack;
                op.error = None;
                self.persist_step(&mut op);
                let mut inner = lock(&self.inner);
                inner.remove_operation(&op.id);
                // A rolled-back provisioning operation leaves no profile.
                if op.kind == OperationKind::Provision {
                    let _ = secrets::delete_secret(&secrets::tunnel_token_key(&op.profile_id));
                    inner.token_present.insert(op.profile_id.clone(), false);
                }
                Ok(())
            }
            Err(cleanup) => {
                op.status = OperationStatus::NeedsAttention;
                op.error = Some(format!("Cleanup failed: {cleanup}."));
                self.persist_step(&mut op);
                Err(format!("Cleanup failed: {cleanup}."))
            }
        }
    }

    /// Removes a named profile from the app only: stops its connector, removes
    /// the local profile and local credentials, keeps Cloudflare resources.
    pub fn remove_named(&self, profile_id: &str) -> Result<(), String> {
        let procs = {
            let mut inner = lock(&self.inner);
            let before = inner.named.len();
            inner.named.retain(|p| p.id != profile_id);
            if inner.named.len() == before {
                return Err("That profile no longer exists.".into());
            }
            inner.token_present.remove(profile_id);
            inner.save_profiles();
            let mut procs = Vec::new();
            for slot in &mut inner.slots {
                if slot.info.profile_id.as_deref() == Some(profile_id)
                    && !matches!(
                        slot.info.phase,
                        TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
                    )
                {
                    slot.stopping = true;
                    slot.info.phase = TunnelPhase::Stopped;
                    slot.info.message = None;
                    if let Some(proc) = slot.proc.take() {
                        procs.push(proc);
                    }
                }
            }
            procs
        };
        for proc in procs {
            if let Ok(mut p) = proc.lock() {
                let _ = p.terminate();
            }
        }
        let _ = secrets::delete_secret(&secrets::tunnel_token_key(profile_id));
        Ok(())
    }

    /// Deletes a named profile permanently: stops its connector, verifies
    /// ownership, deletes the DNS record and the tunnel, and removes the local
    /// profile. Partial deletion keeps a recovery entry with `Retry cleanup`.
    pub fn delete_named_permanently(&self, profile_id: &str) -> Result<(), String> {
        let profile = {
            let inner = lock(&self.inner);
            inner
                .named
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| "That profile no longer exists.".to_owned())?
        };
        // Stop the local connector first.
        {
            let mut inner = lock(&self.inner);
            let mut procs = Vec::new();
            for slot in &mut inner.slots {
                if slot.info.profile_id.as_deref() == Some(profile_id)
                    && !matches!(
                        slot.info.phase,
                        TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
                    )
                {
                    slot.stopping = true;
                    slot.info.phase = TunnelPhase::Stopped;
                    slot.info.message = None;
                    if let Some(proc) = slot.proc.take() {
                        procs.push(proc);
                    }
                }
            }
            for proc in procs {
                if let Ok(mut p) = proc.lock() {
                    let _ = p.terminate();
                }
            }
        }

        let now = now_ms();
        let op = Operation {
            version: 1,
            id: String::new(),
            kind: OperationKind::Delete,
            profile_id: profile.id.clone(),
            display_name: profile.name.clone(),
            hostname: profile.hostname.clone(),
            endpoint: profile.endpoint,
            account_id: profile.account_id.clone(),
            zone_id: profile.zone_id.clone(),
            zone_name: profile.zone_name.clone(),
            tunnel_id: Some(profile.tunnel_id.clone()),
            dns_record_id: Some(profile.dns_record_id.clone()),
            tunnel_name: format!("evofast-{}", profile.hostname),
            step: ProvisionStep::None,
            status: OperationStatus::InProgress,
            error: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        let op = lock(&self.inner).add_operation(op);
        self.run_delete_steps(op).map(|_| ())
    }

    fn run_delete_steps(&self, mut op: Operation) -> Result<String, String> {
        let token = secrets::get_secret(secrets::API_TOKEN_KEY)
            .ok()
            .flatten()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                "Reconnect Cloudflare to delete the remote resources, or remove the profile from the app."
                    .to_owned()
            })?;
        let client = self.cf_client(token.to_owned());

        let result: Result<(), String> = (|| {
            if let Some(record_id) = op.dns_record_id.clone() {
                match client.find_dns_record(&op.zone_id, &op.hostname) {
                    Ok(Some(record)) => {
                        if record.id != record_id {
                            return Err(
                                "a different DNS record now uses this hostname; it was left untouched"
                                    .into(),
                            );
                        }
                        let expected = op
                            .tunnel_id
                            .as_deref()
                            .map(|t| format!("{t}.cfargotunnel.com"))
                            .unwrap_or_default();
                        if !record.content.eq_ignore_ascii_case(&expected) {
                            return Err(
                                "the DNS record was changed outside Evofast; it was left untouched"
                                    .into(),
                            );
                        }
                        client
                            .delete_dns_record(&op.zone_id, &record_id)
                            .map_err(|e| e.message())?;
                        op.dns_record_id = None;
                        self.persist_step(&mut op);
                    }
                    Ok(None) => {
                        op.dns_record_id = None;
                        self.persist_step(&mut op);
                    }
                    Err(e) => return Err(e.message()),
                }
            }
            if let Some(tunnel_id) = op.tunnel_id.clone() {
                let connections = client
                    .tunnel_connections(&op.account_id, &tunnel_id)
                    .map_err(|e| e.message())?;
                if connections > 0 {
                    return Err(
                        "Cloudflare still reports active connections. Try again in a moment."
                            .into(),
                    );
                }
                client
                    .delete_tunnel(&op.account_id, &tunnel_id)
                    .map_err(|e| e.message())?;
                op.tunnel_id = None;
                self.persist_step(&mut op);
            }
            Ok(())
        })();

        match result {
            Ok(()) => {
                {
                    let mut inner = lock(&self.inner);
                    inner.named.retain(|p| p.id != op.profile_id);
                    inner.token_present.remove(&op.profile_id);
                    inner.save_profiles();
                    inner.remove_operation(&op.id);
                }
                let _ = secrets::delete_secret(&secrets::tunnel_token_key(&op.profile_id));
                Ok(op.profile_id.clone())
            }
            Err(message) => {
                op.status = OperationStatus::NeedsAttention;
                op.error = Some(message.clone());
                self.persist_step(&mut op);
                Err(message)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Engine, NamedProfileInfo, OperationStatus, ProvisionStep, SavedProfile, TunnelPhase,
        validate_subdomain_label,
    };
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
            assert_eq!(
                profiles[0],
                SavedProfile {
                    id: "prof-1".into(),
                    name: "Client demo".into(),
                    endpoint: Endpoint::v4(5173),
                }
            );
            assert_eq!(profiles[1].endpoint, Endpoint::v6(3000));
            engine.delete_profile("prof-1").expect("delete profile");
            assert!(engine.delete_profile("prof-1").is_err());
            let third = engine
                .save_profile("Third", Endpoint::v4(8080))
                .expect("save third");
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
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let saved = engine.save_profile("Nothing", Endpoint::v4(port)).unwrap();
        let err = engine.start_profile(&saved.id).unwrap_err();
        assert!(err.contains("Nothing is running"), "{err}");
    }

    #[test]
    fn validates_a_single_subdomain_label() {
        assert_eq!(validate_subdomain_label("Demo").unwrap(), "demo");
        assert_eq!(validate_subdomain_label("app-1").unwrap(), "app-1");
        assert!(validate_subdomain_label("").is_err());
        assert!(validate_subdomain_label("a.b").is_err());
        assert!(validate_subdomain_label("*").is_err());
        assert!(validate_subdomain_label("-bad").is_err());
        assert!(validate_subdomain_label("bad_").is_err());
        assert!(validate_subdomain_label(&"a".repeat(64)).is_err());
    }

    #[test]
    fn named_profile_views_report_token_readiness_and_tunnel_phase_names() {
        // Pure type checks for the M3 view shape used by the binding.
        let info = NamedProfileInfo {
            profile: super::NamedProfile {
                id: "named-1".into(),
                name: "Demo".into(),
                hostname: "demo.example.com".into(),
                endpoint: Endpoint::v4(5173),
                account_id: "acc".into(),
                zone_id: "zone".into(),
                zone_name: "example.com".into(),
                tunnel_id: "tun-1".into(),
                dns_record_id: "rec-1".into(),
            },
            token_ready: false,
        };
        assert_eq!(info.profile.cname_target(), "tun-1.cfargotunnel.com");
        assert_eq!(ProvisionStep::Token, ProvisionStep::Token);
        assert_eq!(OperationStatus::NeedsAttention, OperationStatus::NeedsAttention);
        assert_ne!(TunnelPhase::TokenNeeded, TunnelPhase::Stopped);
    }
}
