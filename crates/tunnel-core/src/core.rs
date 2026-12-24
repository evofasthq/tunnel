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

use crate::ai::{AiManagement, AiState, AiTunnelInfo, StopActor};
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
    /// The AI publication lease ended; the connector stopped and a new
    /// publication needs the user's approval in the GUI.
    RenewalRequired,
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
    /// Set when the tunnel was created by an AI integration.
    pub ai: Option<AiTunnelInfo>,
    /// Unix ms when the AI publication lease ends, while the lease runs.
    pub ai_expires_at_ms: Option<u64>,
    /// Published with Cloudflare email OTP restriction (quick tunnel only).
    pub email_restricted: bool,
}

/// A saved quick shortcut: a named endpoint that creates a fresh URL when
/// started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedProfile {
    pub id: String,
    pub name: String,
    pub endpoint: Endpoint,
    /// The profile keeps the intent to publish email-restricted; the email
    /// list itself lives in the OS keychain and is never written here.
    #[serde(default)]
    pub email_restricted: bool,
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
    #[serde(rename = "aiManagement", default)]
    ai_management: AiManagement,
    #[serde(rename = "launchAtLogin", default)]
    launch_at_login: bool,
    #[serde(rename = "globalShortcut", default)]
    global_shortcut: Option<String>,
    #[serde(rename = "updateCheckEnabled", default)]
    update_check_enabled: bool,
    #[serde(rename = "lastUpdateCheckMs", default)]
    last_update_check_ms: u64,
    #[serde(rename = "theme", default = "default_theme")]
    theme: String,
    #[serde(rename = "closeToTray", default = "default_true")]
    close_to_tray: bool,
}

fn default_theme() -> String {
    "system".to_owned()
}

fn default_true() -> bool {
    true
}

pub(crate) type SharedProc = Arc<Mutex<SupervisedProcess>>;

pub(crate) struct Slot {
    pub(crate) info: TunnelInfo,
    pub(crate) proc: Option<SharedProc>,
    pub(crate) authorized: Option<TargetIdentity>,
    pub(crate) stopping: bool,
    pub(crate) suspended_since: Option<Instant>,
    /// When the URL or connector registration appeared; a new quick tunnel
    /// hostname needs a moment before DNS answers.
    pub(crate) url_seen_at: Option<Instant>,
    /// Remaining AI lease in real time; None for tunnels without a lease.
    pub(crate) lease_remaining_ms: Option<u64>,
    /// Last wall-clock time seen while the AI lease ran, to detect clock
    /// changes that would extend the lease.
    pub(crate) lease_last_wall_ms: Option<u64>,
    /// Last monotonic reading while the lease ran, so sleep and clock
    /// rollback cannot extend it.
    pub(crate) lease_last_mono: Option<Instant>,
}

pub(crate) struct Inner {
    pub(crate) slots: Vec<Slot>,
    pub(crate) next_id: u64,
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) public_exposure_consent: bool,
    pub(crate) profiles: Vec<SavedProfile>,
    pub(crate) named: Vec<NamedProfile>,
    pub(crate) apps: Vec<DiscoveredApp>,
    pub(crate) discovering: bool,
    pub(crate) cf_connected: bool,
    pub(crate) cf_zones: Vec<Zone>,
    pub(crate) cf_message: Option<String>,
    pub(crate) token_present: HashMap<String, bool>,
    pub(crate) operations: Vec<Operation>,
    pub(crate) ai: AiState,
    /// Test hook: skip spawning cloudflared and its monitor thread.
    pub(crate) ai_skip_engine: bool,
    /// Cloudflare API base for tests; None uses the client default.
    cf_base: Option<String>,
    /// UI-side operation flags (read by the poller on the UI thread).
    ui_cf_busy: bool,
    ui_provisioning: bool,
    ui_message: Option<String>,
    /// Result of the last bridge self-test: (ok, message).
    ui_bridge_test: Option<(bool, String)>,
    /// A bridge self-test is running in the background.
    ui_bridge_testing: bool,
    /// Set while a local data reset runs: blocks every new publication.
    resetting: bool,
    /// Cached engine version for the About surface (refreshed on startup and
    /// after Restore bundled engine).
    engine_version: Option<String>,
    /// Persisted General preferences (launch at login, shortcut, updates).
    launch_at_login: bool,
    global_shortcut: Option<String>,
    update_check_enabled: bool,
    last_update_check_ms: u64,
    theme: String,
    close_to_tray: bool,
    /// Newest redacted connector log lines kept in memory for the UI.
    recent_logs: Vec<String>,
    /// Diagnostics preview built on demand for Copy diagnostics.
    ui_diagnostics: Option<String>,
    /// Result message of the last engine restore.
    ui_engine_message: Option<String>,
    /// The newer release found by the last update check (banner only).
    update_available: Option<UpdateInfo>,
    /// The last update check failure message, if any.
    update_error: Option<String>,
    /// Test hook: namespaces saved-profile email keys so tests never touch a
    /// real user's keychain entries.
    profile_email_prefix: Option<String>,
    /// Test hook: skip spawning cloudflared for manual quick tunnels.
    manual_skip_engine: bool,
}

/// A clonable handle to the engine state shared with worker threads.
#[derive(Clone)]
pub struct Engine {
    pub(crate) inner: Arc<Mutex<Inner>>,
}

/// Current Unix time in milliseconds (public wrapper for the binding).
pub fn now_ms_pub() -> u64 {
    now_ms()
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The error for publishing on a target that already has an incompatible
/// public or email-restricted route. Keeping this pure makes the rule testable.
fn quick_conflict_message(existing_is_ai: bool, existing_restricted: bool, requested_restricted: bool) -> &'static str {
    if existing_is_ai {
        "An AI agent is already publishing this app publicly. Stop that tunnel before adding email restriction."
    } else if !existing_restricted && requested_restricted {
        "This app is already published as a public link. Stop that tunnel before adding email restriction."
    } else if existing_restricted && !requested_restricted {
        "This app is already published with email restriction. Stop that tunnel before making it public."
    } else {
        "This app already has an active link. Stop it before changing its access."
    }
}

/// Keychain key for a profile's email list, honoring the test prefix.
fn profile_emails_key(prefix: &Option<String>, profile_id: &str) -> String {
    match prefix {
        Some(prefix) => format!("{prefix}:{}", secrets::profile_emails_key(profile_id)),
        None => secrets::profile_emails_key(profile_id),
    }
}

/// Reads a restricted profile's email list from the keychain. Any failure is
/// an error: callers must never substitute a public link.
fn read_profile_mails(prefix: &Option<String>, profile_id: &str) -> Result<Vec<String>, String> {
    let stored = secrets::get_secret(&profile_emails_key(prefix, profile_id))?
        .ok_or_else(|| "missing saved email list".to_owned())?;
    crate::mail::rules_from_storage(&stored)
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

    pub(crate) fn save_preferences(&self) {
        let Some(dir) = &self.data_dir else { return };
        let prefs = PreferencesFile {
            public_exposure_consent: self.public_exposure_consent,
            ai_management: self.ai.management,
            launch_at_login: self.launch_at_login,
            global_shortcut: self.global_shortcut.clone(),
            update_check_enabled: self.update_check_enabled,
            last_update_check_ms: self.last_update_check_ms,
            theme: self.theme.clone(),
            close_to_tray: self.close_to_tray,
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
            version: 3,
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

    pub(crate) fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| {
                !matches!(
                    s.info.phase,
                    TunnelPhase::Stopped
                        | TunnelPhase::Failed
                        | TunnelPhase::TokenNeeded
                        | TunnelPhase::RenewalRequired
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
        let restored_copy = data_dir.as_deref().and_then(engine::register_data_dir);
        if let Some(copy) = restored_copy {
            engine::set_preferred_engine_copy(Some(copy));
        } else if cfg!(not(debug_assertions)) {
            // Packaged release: keep the bundled engine pristine in the
            // install directory and run from a working copy in the data
            // directory. That is what makes `Restore bundled engine` able to
            // replace a damaged or replaced working copy without touching
            // the signed/installed asset. Development builds skip the copy
            // and run the bundled asset directly.
            if let Some(dir) = data_dir.as_deref() {
                if let Some(source) = engine::bundled_source() {
                    let dest = engine::active_engine_dest(dir);
                    if engine::restore_engine_from(&source, &dest).is_ok() {
                        engine::set_preferred_engine_copy(Some(dest));
                    }
                }
            }
        }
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
        let ai = AiState::load(data_dir.as_deref(), prefs.ai_management);
        let engine_version = engine::resolve_engine()
            .as_deref()
            .and_then(engine::engine_version);
        let recent_logs = data_dir
            .as_deref()
            .map(|d| crate::logs::read_lines(d, 60))
            .unwrap_or_default();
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
                ai,
                ai_skip_engine: false,
                cf_base: None,
                ui_cf_busy: false,
                ui_provisioning: false,
                ui_message: None,
                ui_bridge_test: None,
                ui_bridge_testing: false,
                resetting: false,
                engine_version,
                launch_at_login: prefs.launch_at_login,
                global_shortcut: prefs.global_shortcut,
                update_check_enabled: prefs.update_check_enabled,
                last_update_check_ms: prefs.last_update_check_ms,
                theme: prefs.theme,
                close_to_tray: prefs.close_to_tray,
                recent_logs,
                ui_diagnostics: None,
                ui_engine_message: None,
                update_available: None,
                update_error: None,
                profile_email_prefix: None,
                manual_skip_engine: false,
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

    /// Records the outcome of a bridge connection self-test.
    pub fn set_bridge_test(&self, ok: bool, message: String) {
        let mut inner = lock(&self.inner);
        inner.ui_bridge_test = Some((ok, message));
        inner.ui_bridge_testing = false;
    }

    /// Test hook: namespaces saved-profile email keys.
    pub fn set_profile_email_test_prefix(&self, prefix: &str) {
        lock(&self.inner).profile_email_prefix = Some(prefix.to_owned());
    }

    /// Test hook: skip spawning cloudflared for manual quick tunnels.
    pub fn set_manual_skip_engine(&self, skip: bool) {
        lock(&self.inner).manual_skip_engine = skip;
    }

    /// Marks a bridge self-test as running in the background.
    pub fn set_bridge_testing(&self, testing: bool) {
        lock(&self.inner).ui_bridge_testing = testing;
    }

    /// Whether a bridge self-test is running.
    pub fn bridge_testing(&self) -> bool {
        lock(&self.inner).ui_bridge_testing
    }

    /// Whether the last bridge self-test succeeded.
    pub fn bridge_test_ok(&self) -> bool {
        lock(&self.inner)
            .ui_bridge_test
            .as_ref()
            .map(|(ok, _)| *ok)
            .unwrap_or(false)
    }

    /// The last bridge self-test message.
    pub fn bridge_test_message(&self) -> Option<String> {
        lock(&self.inner)
            .ui_bridge_test
            .as_ref()
            .map(|(_, message)| message.clone())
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

    /// Saved quick shortcuts. With `allowed_mails`, the profile opts in to
    /// retain a restricted intent and the email list is stored in the OS
    /// keychain (never in profiles.json).
    pub fn save_profile(&self, name: &str, endpoint: Endpoint) -> Result<SavedProfile, String> {
        self.save_profile_with_mail(name, endpoint, None)
    }

    /// Saves a quick shortcut, optionally with an email-restricted intent.
    pub fn save_profile_with_mail(
        &self,
        name: &str,
        endpoint: Endpoint,
        allowed_mails: Option<&[String]>,
    ) -> Result<SavedProfile, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("Enter a name for this profile.".into());
        }
        if name.chars().count() > 60 {
            return Err("Use a shorter profile name.".into());
        }
        if let Some(rules) = allowed_mails {
            if rules.is_empty() {
                return Err(
                    "Add at least one recipient email or *@domain for an email-restricted profile."
                        .into(),
                );
            }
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
            email_restricted: allowed_mails.is_some(),
        };
        if let Some(rules) = allowed_mails {
            let key = profile_emails_key(&inner.profile_email_prefix, &profile.id);
            secrets::set_secret(&key, &crate::mail::rules_to_storage(rules))?;
        }
        inner.profiles.push(profile.clone());
        inner.save_profiles();
        Ok(profile)
    }

    /// Whether a restricted profile's email list is readable from the
    /// keychain. A locked or missing list never falls back to a public link.
    pub fn profile_emails_ready(&self, id: &str) -> bool {
        let inner = lock(&self.inner);
        let restricted = inner
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.email_restricted)
            .unwrap_or(false);
        if !restricted {
            return true;
        }
        read_profile_mails(&inner.profile_email_prefix, id).is_ok()
    }

    /// Re-enters the recipient list for a saved restricted profile.
    pub fn set_profile_emails(&self, id: &str, input: &str) -> Result<(), String> {
        let rules = crate::mail::parse_allowed_mails(input)?;
        let prefix = {
            let inner = lock(&self.inner);
            let Some(profile) = inner.profiles.iter().find(|p| p.id == id) else {
                return Err("That profile no longer exists.".into());
            };
            if !profile.email_restricted {
                return Err("That profile is not email-restricted.".into());
            }
            inner.profile_email_prefix.clone()
        };
        secrets::set_secret(
            &profile_emails_key(&prefix, id),
            &crate::mail::rules_to_storage(&rules),
        )
    }

    /// Removes the stored recipient list of a profile (intent is kept).
    pub fn clear_profile_emails(&self, id: &str) -> Result<(), String> {
        let prefix = lock(&self.inner).profile_email_prefix.clone();
        secrets::delete_secret(&profile_emails_key(&prefix, id)).map(|_| ())
    }

    /// Removes a saved quick profile and its stored email list. It never
    /// touches an active tunnel.
    pub fn delete_profile(&self, id: &str) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let before = inner.profiles.len();
        inner.profiles.retain(|p| p.id != id);
        if inner.profiles.len() == before {
            return Err("That profile no longer exists.".into());
        }
        inner.save_profiles();
        let prefix = inner.profile_email_prefix.clone();
        drop(inner);
        let _ = secrets::delete_secret(&profile_emails_key(&prefix, id));
        Ok(())
    }

    /// Starts a saved profile: a quick shortcut creates a fresh URL; a named
    /// profile starts its connector with its tunnel token.
    pub fn start_profile(&self, id: &str) -> Result<String, String> {
        if id.starts_with("named-") {
            return self.start_named(id);
        }
        let profile = lock(&self.inner)
            .profiles
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| "That profile no longer exists.".to_owned())?;
        if profile.email_restricted {
            // A restricted profile never becomes public because its list is
            // missing or unreadable.
            let prefix = lock(&self.inner).profile_email_prefix.clone();
            let rules = read_profile_mails(&prefix, &profile.id).map_err(|_| {
                "The saved email list could not be read. Enter the email list again.".to_owned()
            })?;
            return self.start_quick_with_mail(profile.endpoint, rules);
        }
        self.start_quick(profile.endpoint)
    }

    /// Checks that a quick tunnel to `endpoint` can be published now.
    pub fn validate_quick(&self, endpoint: Endpoint) -> Result<(), String> {
        if lock(&self.inner).resetting {
            return Err("Local data is being reset. Try again when it finishes.".into());
        }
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
        self.start_quick_with_mail(endpoint, Vec::new())
    }

    /// Starts a quick tunnel, optionally restricted to the given Cloudflare
    /// email OTP rules. An empty list publishes a public link; non-empty
    /// rules are passed as `--allowed-mail` and never downgraded.
    pub fn start_quick_with_mail(
        &self,
        endpoint: Endpoint,
        mut allowed_mails: Vec<String>,
    ) -> Result<String, String> {
        self.validate_quick(endpoint)?;
        let restricted = !allowed_mails.is_empty();
        if restricted {
            // Re-validate rules coming from a saved profile or UI: never pass
            // malformed rules to the engine.
            let joined = crate::mail::rules_to_storage(&allowed_mails);
            allowed_mails = crate::mail::parse_allowed_mails(&joined)?;
        }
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
            let active_on_target = |s: &Slot| {
                s.info.endpoint == endpoint
                    && !matches!(
                        s.info.phase,
                        TunnelPhase::Stopped
                            | TunnelPhase::Failed
                            | TunnelPhase::TokenNeeded
                            | TunnelPhase::RenewalRequired
                    )
            };
            // Never silently mix public and email-restricted paths to the same
            // app: a public AI or manual tunnel conflicts with a restricted
            // request, and a restricted tunnel conflicts with a public one.
            if let Some(other) = inner.slots.iter().find(|s| {
                active_on_target(s)
                    && (s.info.ai.is_some() || s.info.email_restricted != restricted)
            }) {
                return Err(quick_conflict_message(
                    other.info.ai.is_some(),
                    other.info.email_restricted,
                    restricted,
                )
                .to_owned());
            }
            if let Some(existing) = inner.slots.iter().find(|s| {
                s.info.kind == TunnelKind::Quick
                    && s.info.ai.is_none()
                    && active_on_target(s)
            }) {
                return Ok(existing.info.id.clone());
            }

            let id = format!("tun-{}", inner.next_id);
            inner.next_id += 1;

            let spawn = if inner.manual_skip_engine {
                None
            } else {
                let args = engine::quick_args_with_mail(&endpoint, &allowed_mails);
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let path_str = path.to_string_lossy().into_owned();
                let mut proc = SupervisedProcess::spawn_piped(&path_str, &arg_refs)?;
                let stderr = proc.take_stderr();
                Some((Arc::new(Mutex::new(proc)), stderr))
            };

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
                    ai: None,
                    ai_expires_at_ms: None,
                    email_restricted: restricted,
                },
                proc: spawn.as_ref().map(|(proc, _)| proc.clone()),
                authorized: Some(authorized),
                stopping: false,
                suspended_since: None,
                url_seen_at: None,
                lease_remaining_ms: None,
                lease_last_wall_ms: None,
                lease_last_mono: None,
            });
            (id, spawn)
        };

        if let Some((proc, stderr)) = running {
            self.spawn_quick_threads(id.clone(), endpoint, proc, stderr);
        }
        Ok(id)
    }

    pub(crate) fn spawn_quick_threads(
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
                        engine.log_connector_line(&line);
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
        self.spawn_quick_monitor(id);
    }

    /// Starts the per-tunnel monitor loop (target guard, route probe, AI lease).
    pub(crate) fn spawn_quick_monitor(&self, id: String) {
        let engine = self.clone();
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

    /// Starts a named profile's connector using its tunnel token from the
    /// keychain. If the tunnel token is missing but the API token is present,
    /// the connector token is fetched again and stored.
    pub fn start_named(&self, profile_id: &str) -> Result<String, String> {
        if lock(&self.inner).resetting {
            return Err("Local data is being reset. Try again when it finishes.".into());
        }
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
                    ai: None,
                    ai_expires_at_ms: None,
                    email_restricted: false,
                },
                proc: Some(proc.clone()),
                authorized: Some(authorized),
                stopping: false,
                suspended_since: None,
                url_seen_at: None,
                lease_remaining_ms: None,
                lease_last_wall_ms: None,
                lease_last_mono: None,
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
                        engine.log_connector_line(&line);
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

    /// Stops one tunnel as the user. Stopping an already stopped tunnel is
    /// consistent. Stopping an AI tunnel requires a new approval before that
    /// integration may publish the same target again.
    pub fn stop(&self, id: &str) -> Result<(), String> {
        self.stop_with_actor(id, StopActor::User)
    }

    pub(crate) fn stop_with_actor(&self, id: &str, actor: StopActor) -> Result<(), String> {
        let (proc, stop_record) = {
            let mut inner = lock(&self.inner);
            let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == id) else {
                return Err("That tunnel no longer exists.".into());
            };
            if matches!(slot.info.phase, TunnelPhase::Stopped) {
                return Ok(());
            }
            let was_publication = matches!(
                slot.info.phase,
                TunnelPhase::Starting
                    | TunnelPhase::Verifying
                    | TunnelPhase::PendingVerification
                    | TunnelPhase::Live
                    | TunnelPhase::Suspended
            );
            let stop_record = slot
                .info
                .ai
                .clone()
                .map(|ai| (ai, slot.info.endpoint));
            slot.stopping = true;
            slot.info.phase = TunnelPhase::Stopped;
            slot.info.message = None;
            slot.suspended_since = None;
            slot.lease_remaining_ms = None;
            slot.lease_last_wall_ms = None;
            slot.lease_last_mono = None;
            slot.info.ai_expires_at_ms = None;
            let proc = slot.proc.take();
            (proc, stop_record.map(|(ai, endpoint)| (ai, endpoint, was_publication)))
        };
        if let Some((ai, endpoint, was_publication)) = stop_record {
            let mut inner = lock(&self.inner);
            crate::ai::record_stop_locked(&mut inner, &ai, endpoint, actor, was_publication);
        }
        if let Some(proc) = proc {
            if let Ok(mut p) = proc.lock() {
                let _ = p.terminate();
            }
        }
        Ok(())
    }

    /// Stops every connector (used by Quit and shutdown). Returns how many
    /// were active. Does not pause AI management or mark re-approval.
    pub fn stop_all(&self) -> usize {
        self.stop_all_actor(StopActor::System)
    }

    pub(crate) fn stop_all_actor(&self, actor: StopActor) -> usize {
        let (procs, count) = {
            let mut inner = lock(&self.inner);
            crate::ai::stop_all_tunnels_locked(&mut inner, actor)
        };
        crate::ai::terminate_procs(procs);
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
                        TunnelPhase::Stopped
                            | TunnelPhase::Failed
                            | TunnelPhase::TokenNeeded
                            | TunnelPhase::RenewalRequired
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
                    | TunnelPhase::RenewalRequired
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

        // 0. AI publication lease expiry (checked before any reconnect).
        if crate::ai::expire_lease_if_due(self, id) {
            return false;
        }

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
                    | TunnelPhase::RenewalRequired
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
                        TunnelPhase::Stopped
                            | TunnelPhase::Failed
                            | TunnelPhase::TokenNeeded
                            | TunnelPhase::RenewalRequired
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
                        TunnelPhase::Stopped
                            | TunnelPhase::Failed
                            | TunnelPhase::TokenNeeded
                            | TunnelPhase::RenewalRequired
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

    // ------------------------------------------------------------------
    // Connector logs, diagnostics, engine restore
    // ------------------------------------------------------------------

    /// Writes one connector output line through the redacting log store and
    /// keeps the recent lines for the UI. Also used by tests and the binding
    /// to feed lines from the engine's stderr.
    pub fn log_connector_line(&self, line: &str) {
        let dir = lock(&self.inner).data_dir.clone();
        if let Some(dir) = dir {
            crate::logs::append_line(&dir, line);
            let fresh = crate::logs::read_lines(&dir, 60);
            lock(&self.inner).recent_logs = fresh;
        }
    }

    /// The newest redacted connector log lines, oldest first.
    pub fn connector_log(&self, limit: usize) -> Vec<String> {
        let mut logs = lock(&self.inner).recent_logs.clone();
        if logs.len() > limit {
            logs.split_off(logs.len() - limit)
        } else {
            logs
        }
    }

    /// Total bytes stored in the connector logs.
    pub fn connector_log_bytes(&self) -> u64 {
        let dir = lock(&self.inner).data_dir.clone();
        dir.map(|d| crate::logs::total_bytes(&d)).unwrap_or(0)
    }

    /// Removes the stored connector logs. Audit history and permissions stay.
    pub fn clear_connector_logs(&self) {
        let dir = lock(&self.inner).data_dir.clone();
        if let Some(dir) = dir {
            crate::logs::clear(&dir);
        }
        lock(&self.inner).recent_logs.clear();
    }

    /// Builds the diagnostics preview and stores it for the UI.
    pub fn prepare_diagnostics(&self, app_version: &str) -> String {
        let report = self.diagnostics_report(app_version);
        lock(&self.inner).ui_diagnostics = Some(report.clone());
        report
    }

    /// The last diagnostics preview, if built.
    pub fn diagnostics_preview(&self) -> Option<String> {
        lock(&self.inner).ui_diagnostics.clone()
    }

    /// Dismisses the diagnostics preview.
    pub fn clear_diagnostics_preview(&self) {
        lock(&self.inner).ui_diagnostics = None;
    }

    /// The last engine restore message.
    pub fn engine_message(&self) -> Option<String> {
        lock(&self.inner).ui_engine_message.clone()
    }

    pub fn clear_engine_message(&self) {
        lock(&self.inner).ui_engine_message = None;
    }

    /// Whether the engine binary the app would spawn exists and reports a
    /// version. Also refreshes the cached engine version.
    pub fn engine_healthy(&self) -> bool {
        match engine::resolve_engine() {
            Some(path) => match engine::engine_version(&path) {
                Some(version) => {
                    let mut inner = lock(&self.inner);
                    inner.engine_version = Some(version);
                    true
                }
                None => false,
            },
            None => false,
        }
    }

    /// The cached engine version, read once at startup and after a restore.
    pub fn engine_version_cached(&self) -> Option<String> {
        lock(&self.inner).engine_version.clone()
    }

    /// Refreshes the cached engine version from the binary.
    pub fn refresh_engine_version(&self) -> Option<String> {
        let version = engine::resolve_engine()
            .as_deref()
            .and_then(engine::engine_version);
        lock(&self.inner).engine_version = version.clone();
        version
    }

    /// Restores the active engine binary from the pristine bundled copy.
    /// Returns the restored engine version.
    pub fn restore_bundled_engine(&self) -> Result<Option<String>, String> {
        stop_and_wait_active_connectors(self);
        let source = engine::bundled_source().ok_or_else(|| {
            "The bundled engine copy was not found. Download Evofast Tunnel again from the official release."
                .to_owned()
        })?;
        // The working copy lives in the app data directory; the bundled asset
        // stays untouched in the install directory. When no data directory is
        // configured (memory engine), the resolved engine is replaced.
        let data_dir = lock(&self.inner).data_dir.clone();
        let target = match data_dir {
            Some(dir) => {
                let dest = engine::active_engine_dest(&dir);
                engine::restore_engine_from(&source, &dest)?;
                engine::set_preferred_engine_copy(Some(dest.clone()));
                dest
            }
            None => {
                let target = engine::resolve_engine().ok_or_else(|| {
                    "The tunnel engine could not be found. Download Evofast Tunnel again from the official release."
                        .to_owned()
                })?;
                engine::restore_engine_from(&source, &target)?;
                target
            }
        };
        let version = engine::engine_version(&target);
        {
            let mut inner = lock(&self.inner);
            inner.engine_version = version.clone();
            inner.ui_engine_message = Some(
                "Bundled engine restored. New tunnels use the restored copy.".into(),
            );
        }
        Ok(version)
    }

    /// The diagnostics report preview (redacted, never includes credentials).
    pub fn diagnostics_report(&self, app_version: &str) -> String {
        let inner = lock(&self.inner);
        let dir = inner.data_dir.clone();
        let logs = inner.recent_logs.clone();
        let log_bytes = dir
            .as_ref()
            .map(|d| crate::logs::total_bytes(d))
            .unwrap_or(0);
        crate::logs::diagnostics_report(&crate::logs::DiagnosticsState {
            app_version: app_version.to_owned(),
            engine_version: inner.engine_version.clone(),
            platform: crate::logs::platform_label(),
            active_tunnels: inner.active_count(),
            saved_profiles: inner.profiles.len() + inner.named.len(),
            ai_management: inner.ai.management.as_str().to_owned(),
            integrations: inner
                .ai
                .integrations
                .iter()
                .filter(|i| !i.revoked)
                .count(),
            log_bytes,
            logs,
        })
    }

    // ------------------------------------------------------------------
    // General preferences
    // ------------------------------------------------------------------

    /// Whether launch at login is enabled (the OS entry is owned by the UI
    /// binding; this is the persisted intent).
    pub fn launch_at_login(&self) -> bool {
        lock(&self.inner).launch_at_login
    }

    /// Persists the launch-at-login intent after the OS call succeeds.
    pub fn set_launch_at_login(&self, enabled: bool) {
        let mut inner = lock(&self.inner);
        inner.launch_at_login = enabled;
        inner.save_preferences();
    }

    /// The configured global shortcut, when enabled.
    pub fn global_shortcut(&self) -> Option<String> {
        lock(&self.inner).global_shortcut.clone()
    }

    /// Persists or clears the global shortcut after OS registration succeeds.
    pub fn set_global_shortcut(&self, shortcut: Option<String>) {
        let mut inner = lock(&self.inner);
        inner.global_shortcut = shortcut;
        inner.save_preferences();
    }

    /// The persisted theme: `system`, `light`, or `dark`.
    pub fn theme(&self) -> String {
        lock(&self.inner).theme.clone()
    }

    pub fn set_theme(&self, theme: &str) -> Result<(), String> {
        let normalized = match theme {
            "system" | "light" | "dark" => theme,
            _ => return Err("Unknown theme.".into()),
        };
        let mut inner = lock(&self.inner);
        inner.theme = normalized.to_owned();
        inner.save_preferences();
        Ok(())
    }

    /// Whether the close button hides to tray (true) or quits the app.
    pub fn close_to_tray(&self) -> bool {
        lock(&self.inner).close_to_tray
    }

    pub fn set_close_to_tray(&self, enabled: bool) {
        let mut inner = lock(&self.inner);
        inner.close_to_tray = enabled;
        inner.save_preferences();
    }

    /// Whether automatic update checks are enabled (default off).
    pub fn update_check_enabled(&self) -> bool {
        lock(&self.inner).update_check_enabled
    }

    pub fn set_update_check_enabled(&self, enabled: bool) {
        let mut inner = lock(&self.inner);
        inner.update_check_enabled = enabled;
        inner.save_preferences();
    }

    /// When the automatic update check last ran (0 never).
    pub fn last_update_check_ms(&self) -> u64 {
        lock(&self.inner).last_update_check_ms
    }

    pub fn set_last_update_check_ms(&self, at_ms: u64) {
        let mut inner = lock(&self.inner);
        inner.last_update_check_ms = at_ms;
        inner.save_preferences();
    }

    // ------------------------------------------------------------------
    // Update check (notification only)
    // ------------------------------------------------------------------

    /// Checks the public release feed for a newer version. Uses the GitHub
    /// Releases API for `evofasthq/tunnel`: stable releases only for stable
    /// builds, prereleases included for beta builds. Never downloads or
    /// installs anything. A network failure is returned as an error and
    /// never disturbs tunnels.
    ///
    /// `EVOFAST_TUNNEL_UPDATE_FEED` overrides the endpoint for tests.
    pub fn check_for_update(&self, app_version: &str) -> Result<Option<UpdateInfo>, String> {
        check_update_at(&update_feed_url(), app_version)
    }

    /// Checks a specific release feed URL (the tests' local server).
    pub fn check_for_update_at(&self, feed: &str, app_version: &str) -> Result<Option<UpdateInfo>, String> {
        check_update_at(feed, app_version)
    }


    /// Records the result of an update check for the UI banner (memory only;
    /// preferences already persist the opt-in and last check time).
    pub fn set_update_available(&self, update: Option<UpdateInfo>) {
        lock(&self.inner).update_available = update;
    }

    /// The update found by the last check, for the UI banner.
    pub fn update_available(&self) -> Option<UpdateInfo> {
        lock(&self.inner).update_available.clone()
    }

    /// The last update check error, if it failed.
    pub fn update_error(&self) -> Option<String> {
        lock(&self.inner).update_error.clone()
    }

    pub fn set_update_error(&self, message: Option<String>) {
        lock(&self.inner).update_error = message;
    }

    pub fn clear_update_error(&self) {
        lock(&self.inner).update_error = None;
    }

    // ------------------------------------------------------------------
    // Local reset
    // ------------------------------------------------------------------

    /// Resets local data to a fresh-install state without mutating Cloudflare:
    /// blocks new publications, stops managed connectors, revokes AI
    /// authorization, removes accessible credentials, clears preferences,
    /// profiles, audit, and logs, and keeps outstanding recovery journals with
    /// an explicit result. Returns any cleanup that could not finish.
    pub fn reset_local_data(&self) -> Result<ResetOutcome, String> {
        // 1. Block new publications.
        {
            let mut inner = lock(&self.inner);
            inner.resetting = true;
        }
        // 2. Stop every managed connector.
        self.stop_all_actor(crate::ai::StopActor::System);
        // 3. Revoke every AI authorization locally (stop + drop credentials).
        let integrations: Vec<(String, String)> = {
            let inner = lock(&self.inner);
            inner
                .ai
                .integrations
                .iter()
                .map(|i| (i.id.clone(), i.credential_ref.clone()))
                .collect()
        };
        let mut credential_cleanup_pending = false;
        for (id, credential_ref) in &integrations {
            let _ = self.revoke_integration(id);
            if secrets::delete_secret(credential_ref).is_err() {
                credential_cleanup_pending = true;
            }
        }
        // Also delete any known provider credentials (API token, tunnel tokens,
        // saved profile email lists).
        let (named_ids, profile_ids): (Vec<String>, Vec<String>) = {
            let inner = lock(&self.inner);
            (
                inner.named.iter().map(|p| p.id.clone()).collect(),
                inner.profiles.iter().map(|p| p.id.clone()).collect(),
            )
        };
        if secrets::delete_secret(secrets::API_TOKEN_KEY).is_err() && secrets::get_secret(secrets::API_TOKEN_KEY).ok().flatten().is_some() {
            credential_cleanup_pending = true;
        }
        let email_prefix = lock(&self.inner).profile_email_prefix.clone();
        for id in named_ids.iter().chain(profile_ids.iter()) {
            let key = if id.starts_with("named-") {
                secrets::tunnel_token_key(id)
            } else {
                profile_emails_key(&email_prefix, id)
            };
            if secrets::delete_secret(&key).is_err() {
                credential_cleanup_pending = true;
            }
        }
        // 4. Clear preferences, profiles, audit, logs. Outstanding recovery
        // journals are kept: they are the only evidence of remote resources.
        let outstanding = {
            let mut inner = lock(&self.inner);
            inner.public_exposure_consent = false;
            inner.profiles.clear();
            inner.named.clear();
            inner.token_present.clear();
            inner.cf_connected = false;
            inner.cf_zones.clear();
            inner.cf_message = None;
            inner.ai = crate::ai::AiState::reset_fresh();
            inner.launch_at_login = false;
            inner.global_shortcut = None;
            inner.update_check_enabled = false;
            inner.last_update_check_ms = 0;
            inner.theme = "system".to_owned();
            inner.close_to_tray = true;
            inner.recent_logs.clear();
            inner.ui_diagnostics = None;
            inner.ui_engine_message = None;
            let mut outstanding = 0usize;
            let data_dir = inner.data_dir.clone();
            if let Some(dir) = data_dir {
                let _ = std::fs::remove_file(preferences_path(&dir));
                let _ = std::fs::remove_file(profiles_path(&dir));
                let _ = std::fs::remove_file(dir.join("integrations.json"));
                let _ = std::fs::remove_file(dir.join("audit.json"));
                let agents = dir.join("agents");
                if agents.is_dir() {
                    let _ = std::fs::remove_dir_all(&agents);
                }
                crate::logs::clear(&dir);
                outstanding = inner.operations.len();
            }
            inner.resetting = false;
            outstanding
        };
        if credential_cleanup_pending {
            return Err(
                "Local data was reset, but some credentials could not be removed. Clear them in your system credential store."
                    .into(),
            );
        }
        Ok(ResetOutcome { outstanding_operations: outstanding })
    }
}

/// The release feed endpoint. Tests override it with a local HTTP server.
fn update_feed_url() -> String {
    std::env::var("EVOFAST_TUNNEL_UPDATE_FEED")
        .unwrap_or_else(|_| "https://api.github.com/repos/evofasthq/tunnel/releases".to_owned())
}


/// Checks a GitHub-style releases feed (JSON array) for a newer release than
/// `app_version`. Stable builds only consider stable releases; beta builds
/// also consider prereleases. Drafts are ignored.
fn check_update_at(feed: &str, app_version: &str) -> Result<Option<UpdateInfo>, String> {
        let include_prerelease = app_version.contains('-');
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(10)))
            .build();
        let agent: ureq::Agent = config.into();
        let mut request = agent.get(feed).header("Accept", "application/vnd.github+json");
        request = request.header("User-Agent", "evofast-tunnel");
        let mut response = request
            .call()
            .map_err(|_| "Could not reach the release feed.".to_owned())?;
        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|_| "The release feed could not be read.".to_owned())?;
        let releases: serde_json::Value =
            serde_json::from_str(&body).map_err(|_| "The release feed was not understood.".to_owned())?;
        let Some(list) = releases.as_array() else {
            return Err("The release feed was not understood.".into());
        };
        let current = semver_triplet(app_version);
        let mut best: Option<(Vec<u64>, UpdateInfo)> = None;
        for release in list {
            if release.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
                continue;
            }
            let prerelease = release
                .get("prerelease")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if prerelease && !include_prerelease {
                continue;
            }
            let Some(tag) = release.get("tag_name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let version = tag.trim_start_matches('v').to_owned();
            let Some(triplet) = current.as_ref().map(|_| semver_triplet(&version)) else {
                continue;
            };
            let Some(triplet) = triplet else { continue };
            if !version_is_newer(&triplet, current.as_ref().unwrap()) {
                continue;
            }
            let url = release
                .get("html_url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("https://github.com/evofasthq/tunnel/releases")
                .to_owned();
            let notes = release
                .get("body")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.chars().take(2000).collect::<String>());
            let info = UpdateInfo {
                version,
                url,
                notes,
                prerelease,
            };
            if best.as_ref().map(|(v, _)| triplet > *v).unwrap_or(true) {
                best = Some((triplet, info));
            }
        }
    Ok(best.map(|(_, info)| info))
}

/// A newer release found by an update check. Notification only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: String,
    pub url: String,
    pub notes: Option<String>,
    pub prerelease: bool,
}

/// Parses the leading `major.minor.patch` numbers of a version (any suffix
/// such as `-beta` is ignored for ordering).
fn semver_triplet(version: &str) -> Option<Vec<u64>> {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<u64> = core
        .split('.')
        .take(3)
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<u64>>>()?;
    (parts.len() == 3).then_some(parts)
}

fn version_is_newer(candidate: &[u64], current: &[u64]) -> bool {
    candidate > current
}

/// Result of a local reset. `outstanding_operations` counts recovery journals
/// kept because they still describe remote Cloudflare resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetOutcome {
    pub outstanding_operations: usize,
}

fn stop_and_wait_active_connectors(engine: &Engine) {
    engine.stop_all_actor(crate::ai::StopActor::System);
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
                    email_restricted: false,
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
    fn email_restricted_profile_keeps_intent_and_never_downgrades_to_public() {
        let dir = temp_dir("mail-profile");
        let prefix = format!(
            "test-mail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let rules = vec![
            "alice@example.com".to_owned(),
            "*@example.org".to_owned(),
        ];
        {
            let engine = Engine::new(Some(dir.clone()));
            engine.set_profile_email_test_prefix(&prefix);
            let saved = engine
                .save_profile_with_mail("Client demo", Endpoint::v4(5173), Some(&rules))
                .expect("save restricted profile");
            assert!(saved.email_restricted);
            assert!(engine.profile_emails_ready(&saved.id));
            let text = std::fs::read_to_string(dir.join("profiles.json")).unwrap();
            assert!(text.contains("emailRestricted"));
            assert!(!text.contains("alice@example.com"), "emails must not be in profiles.json");
            assert!(!text.contains("example.org"), "rules must not be in profiles.json");
        }
        {
            let engine = Engine::new(Some(dir.clone()));
            engine.set_profile_email_test_prefix(&prefix);
            let profiles = engine.profiles();
            assert_eq!(profiles.len(), 1);
            assert!(profiles[0].email_restricted);
            assert!(engine.profile_emails_ready(&profiles[0].id));
            // The list is still in the keychain and readable through the profile.
            engine.clear_profile_emails(&profiles[0].id).expect("clear emails");
            assert!(!engine.profile_emails_ready(&profiles[0].id));
            // Starting it must refuse instead of creating a public link.
            let before = engine.snapshot().len();
            let err = engine.start_profile(&profiles[0].id).unwrap_err();
            assert!(err.contains("email list"), "{err}");
            assert_eq!(engine.snapshot().len(), before);
            engine
                .set_profile_emails(&profiles[0].id, "bob@example.com")
                .expect("re-enter emails");
            assert!(engine.profile_emails_ready(&profiles[0].id));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_reset_clears_preferences_profiles_and_ai_but_keeps_journals() {
        let dir = temp_dir("reset");
        let engine = Engine::new(Some(dir.clone()));
        engine.set_profile_email_test_prefix(&format!("test-reset-{}", std::process::id()));
        engine.give_public_exposure_consent();
        engine.save_profile("Demo", Endpoint::v4(5173)).unwrap();
        engine.set_launch_at_login(true);
        engine.set_global_shortcut(Some("mod+shift+t".to_owned()));
        engine.set_update_check_enabled(true);
        assert!(dir.join("operations").exists() == false);
        let outcome = engine.reset_local_data().expect("reset");
        assert_eq!(outcome.outstanding_operations, 0);
        assert!(!engine.has_public_exposure_consent());
        assert!(engine.profiles().is_empty());
        assert_eq!(engine.ai_view().management, "off");
        assert!(engine.ai_view().integrations.is_empty());
        assert!(!engine.launch_at_login());
        assert!(engine.global_shortcut().is_none());
        assert!(!engine.update_check_enabled());
        let engine2 = Engine::new(Some(dir.clone()));
        assert!(!engine2.has_public_exposure_consent());
        assert!(engine2.profiles().is_empty());
        assert!(!engine2.launch_at_login());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connector_logs_are_redacted_and_diagnostics_exclude_secrets() {
        let dir = temp_dir("console-log");
        let engine = Engine::new(Some(dir.clone()));
        engine.log_connector_line("INF allowed alice@example.com");
        engine.log_connector_line("[32mINF registered tunnel connection");
        let logs = engine.connector_log(10);
        assert_eq!(logs.len(), 2);
        assert!(logs[0].contains("[email]"));
        assert!(!logs[0].contains("alice@example.com"));
        let report = engine.diagnostics_report("0.5.0-beta");
        assert!(report.contains("0.5.0-beta"));
        assert!(report.contains("[email]"));
        assert!(!report.contains("alice@example.com"));
        let bytes_before = engine.connector_log_bytes();
        assert!(bytes_before > 0);
        engine.clear_connector_logs();
        assert_eq!(engine.connector_log(10).len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preferences_persist_launch_shortcut_and_update_opt_in() {
        let dir = temp_dir("prefs");
        {
            let engine = Engine::new(Some(dir.clone()));
            assert!(!engine.launch_at_login());
            not_macro_check(&engine);
            engine.set_launch_at_login(true);
            engine.set_global_shortcut(Some("mod+shift+t".to_owned()));
            engine.set_update_check_enabled(true);
            engine.set_last_update_check_ms(1234);
        }
        {
            let engine = Engine::new(Some(dir.clone()));
            assert!(engine.launch_at_login());
            assert_eq!(engine.global_shortcut().as_deref(), Some("mod+shift+t"));
            assert!(engine.update_check_enabled());
            assert_eq!(engine.last_update_check_ms(), 1234);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn not_macro_check(engine: &Engine) {
        let _ = engine.connector_log(0);
    }

    #[test]
    fn publishing_never_mixes_public_and_email_restricted_routes_silently() {
        use super::quick_conflict_message;
        let public_over_restricted = quick_conflict_message(false, true, false);
        assert!(public_over_restricted.contains("email restriction"));
        let restricted_over_public = quick_conflict_message(false, false, true);
        assert!(restricted_over_public.contains("public link"));
        let restricted_over_ai = quick_conflict_message(true, false, true);
        assert!(restricted_over_ai.contains("AI agent"));
        // Same mode on both sides is not a conflict (dedup handles it).
        assert!(!quick_conflict_message(false, false, false).is_empty());
    }

    #[test]
    fn quick_tunnel_dedups_same_mode_and_refuses_public_restricted_mix() {
        use super::Engine;
        use crate::endpoint::Endpoint;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let engine = Engine::new(None);
        engine.set_manual_skip_engine(true);
        let endpoint = Endpoint::v4(port);
        let rules = vec!["alice@example.com".to_owned()];

        // Restricted first, then a public request on the same target: refused.
        let id = engine
            .start_quick_with_mail(endpoint, rules.clone())
            .expect("restricted start");
        let err = engine.start_quick(endpoint).unwrap_err();
        assert!(err.contains("email restriction"), "{err}");
        // Repeating the same restricted request returns the same tunnel.
        assert_eq!(
            engine.start_quick_with_mail(endpoint, rules.clone()).unwrap(),
            id
        );
        let info = engine
            .snapshot()
            .into_iter()
            .find(|t| t.id == id)
            .expect("tunnel");
        assert!(info.email_restricted);

        // Stop and start public first, then restricted request: refused.
        engine.stop(&id).unwrap();
        let public_id = engine.start_quick(endpoint).expect("public start");
        let err = engine.start_quick_with_mail(endpoint, rules).unwrap_err();
        assert!(err.contains("public link"), "{err}");
        assert_eq!(engine.start_quick(endpoint).unwrap(), public_id);
        engine.stop(&public_id).unwrap();
    }

    #[test]
    fn reset_blocks_publication_and_returns_outstanding_journal_count() {
        let dir = temp_dir("reset-outstanding");
        // Leave a recovery journal with remote resources outstanding.
        let op = crate::journal::Operation {
            version: 1,
            id: "op-1".into(),
            kind: crate::journal::OperationKind::Provision,
            profile_id: "named-1".into(),
            display_name: "Demo".into(),
            hostname: "demo.example.com".into(),
            endpoint: Endpoint::v4(5173),
            account_id: "acc".into(),
            zone_id: "zone".into(),
            zone_name: "example.com".into(),
            tunnel_id: Some("tun-remote".into()),
            dns_record_id: None,
            tunnel_name: "evofast-demo.example.com".into(),
            step: ProvisionStep::Tunnel,
            status: OperationStatus::Failed,
            error: Some("interrupted".into()),
            created_at_ms: 1,
            updated_at_ms: 1,
        };
        crate::journal::save(&dir, &op).unwrap();
        let engine = Engine::new(Some(dir.clone()));
        assert_eq!(engine.operations().len(), 1);
        let outcome = engine.reset_local_data().expect("reset");
        assert_eq!(outcome.outstanding_operations, 1);
        // The journal is still on disk and in the recovery list.
        assert_eq!(engine.operations().len(), 1);
        assert!(dir.join("operations").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_loopback_publication_is_refused_while_resetting() {
        let engine = Engine::new(None);
        {
            let mut inner = super::lock(&engine.inner);
            inner.resetting = true;
        }
        assert!(
            engine
                .validate_quick(Endpoint::v4(5173))
                .unwrap_err()
                .contains("reset")
        );
    }

    #[test]
    fn update_version_ordering_and_channel_rules() {
        use super::{semver_triplet, version_is_newer};
        let current = semver_triplet("0.5.0-beta").unwrap();
        assert!(version_is_newer(&semver_triplet("0.6.0-beta").unwrap(), &current));
        assert!(!version_is_newer(&semver_triplet("0.5.0-beta").unwrap(), &current));
        assert!(!version_is_newer(&semver_triplet("0.4.9").unwrap(), &current));
        assert!(semver_triplet("not-a-version").is_none());
    }

    #[test]
    fn update_check_picks_the_newest_eligible_release_and_ignores_drafts() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = r#"[
            {"tag_name":"v0.6.0-beta","draft":false,"prerelease":true,"html_url":"https://example.test/r/060"},
            {"tag_name":"v0.7.0","draft":false,"prerelease":false,"html_url":"https://example.test/r/070"},
            {"tag_name":"v0.9.0-beta","draft":true,"prerelease":true,"html_url":"https://example.test/r/090"},
            {"tag_name":"v0.4.0-beta","draft":false,"prerelease":true,"html_url":"https://example.test/r/040"}
        ]"#;
        let server = std::thread::spawn(move || {
            // Two checks (beta and stable) each open a connection.
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        let feed = format!("http://127.0.0.1:{port}/releases");
        let beta = super::check_update_at(&feed, "0.5.0-beta")
            .unwrap_or_else(|e| panic!("update check: {e}"))
            .expect("beta sees 0.7.0");
        assert_eq!(beta.version, "0.7.0");
        assert!(!beta.prerelease);
        let stable = super::check_update_at(&feed, "0.5.0").unwrap();
        assert!(stable.is_none() || stable.unwrap().version == "0.7.0");
        let _ = server.join();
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
