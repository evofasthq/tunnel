//! AI integrations: pairing, per-registration scope, the five-tool MCP
//! contract, publication leases, approvals, revocation, and the local audit
//! trail (architecture.md §4, §5).
//!
//! Everything here runs inside the Rust core. The bridge only translates MCP
//! stdio to IPC calls; it never decides authorization, never spawns the engine,
//! and never handles Cloudflare credentials or named tunnels.
//!
//! Credentials: each integration has one random token stored in the OS
//! keychain under `agent-token:<integration id>`. The token never enters JSON
//! state, the audit trail, or TSX.

use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::core::{Engine, Inner, Slot, TunnelInfo, TunnelKind, TunnelPhase, lock, now_ms};
use crate::endpoint::{Endpoint, parse_endpoint};
use crate::secrets;
use crate::store::{read_json, write_json};
use crate::supervisor::SupervisedProcess;
use crate::target::TargetIdentity;

/// Combined AI tunnel limit across every registration.
pub const MAX_AI_ACTIVE_TUNNELS: usize = 5;
/// Concurrent AI publication operations (approval waits included).
pub const MAX_AI_INFLIGHT_CREATES: usize = 2;
/// Publication lease for an AI-created tunnel: one hour of real time.
pub const AI_LEASE_MS: u64 = 60 * 60 * 1000;
/// Pairing approval window.
pub const PAIRING_TIMEOUT_MS: u64 = 2 * 60 * 1000;
/// Target approval window.
pub const APPROVAL_TIMEOUT_MS: u64 = 2 * 60 * 1000;
/// Audit retention: last 100 entries, at most 7 days.
pub const AUDIT_MAX_ENTRIES: usize = 100;
pub const AUDIT_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Error codes from architecture.md §5.
pub mod codes {
    pub const DISABLED: &str = "ERR_DISABLED";
    pub const NOT_AUTHORIZED: &str = "ERR_NOT_AUTHORIZED";
    pub const TARGET_NOT_ALLOWED: &str = "ERR_TARGET_NOT_ALLOWED";
    pub const TARGET_CHANGED: &str = "ERR_TARGET_CHANGED";
    pub const TARGET_UNAVAILABLE: &str = "ERR_TARGET_UNAVAILABLE";
    pub const ACCESS_CONFLICT: &str = "ERR_ACCESS_CONFLICT";
    pub const APP_NOT_RUNNING: &str = "ERR_APP_NOT_RUNNING";
    pub const ENGINE_UNAVAILABLE: &str = "ERR_ENGINE_UNAVAILABLE";
    pub const LIMIT_REACHED: &str = "ERR_LIMIT_REACHED";
}

/// An actionable domain error returned to an MCP tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiError {
    pub code: String,
    pub message: String,
}

impl AiError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        AiError {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    fn disabled(message: impl Into<String>) -> Self {
        Self::new(codes::DISABLED, message)
    }

    fn not_authorized(message: impl Into<String>) -> Self {
        Self::new(codes::NOT_AUTHORIZED, message)
    }

    fn target_not_allowed(message: impl Into<String>) -> Self {
        Self::new(codes::TARGET_NOT_ALLOWED, message)
    }

    fn target_changed(message: impl Into<String>) -> Self {
        Self::new(codes::TARGET_CHANGED, message)
    }

    fn target_unavailable(message: impl Into<String>) -> Self {
        Self::new(codes::TARGET_UNAVAILABLE, message)
    }

    fn limit_reached(message: impl Into<String>) -> Self {
        Self::new(codes::LIMIT_REACHED, message)
    }

    fn engine_unavailable(message: impl Into<String>) -> Self {
        Self::new(codes::ENGINE_UNAVAILABLE, message)
    }

    fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new("ERR_INVALID_ARGUMENT", message)
    }
}

/// AI management switch. `Off` is the fresh-install default and the emergency
/// stop; `Paused` is set by Stop all and lifted only by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum AiManagement {
    #[default]
    Off,
    Enabled,
    Paused,
}

impl AiManagement {
    pub fn as_str(self) -> &'static str {
        match self {
            AiManagement::Off => "off",
            AiManagement::Enabled => "enabled",
            AiManagement::Paused => "paused",
        }
    }
}

/// What an integration may publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum AiScope {
    #[default]
    SelectedApps,
    AllEligible,
}

impl AiScope {
    pub fn as_str(self) -> &'static str {
        match self {
            AiScope::SelectedApps => "selectedApps",
            AiScope::AllEligible => "allEligible",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "selectedApps" => Some(AiScope::SelectedApps),
            "allEligible" => Some(AiScope::AllEligible),
            _ => None,
        }
    }
}

/// One local app an integration may publish, tied to its executable path so a
/// different app on the same port never inherits the approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowedApp {
    pub endpoint: Endpoint,
    pub image_path: String,
}

/// One paired agent integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Integration {
    pub id: String,
    pub name: String,
    pub scope: AiScope,
    pub created_at_ms: u64,
    pub last_activity_at_ms: u64,
    pub revoked: bool,
    /// Keychain key of the pairing credential. The value itself is never
    /// stored here.
    pub credential_ref: String,
    pub allowed_apps: Vec<AllowedApp>,
}

/// AI ownership attached to a tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiTunnelInfo {
    pub integration_id: String,
    pub integration_name: String,
}

/// Who ended a tunnel, deciding whether re-approval is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopActor {
    User,
    Ai,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce,
    AllowAlways,
    Decline,
}

impl ApprovalDecision {
    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "allowOnce" => Some(ApprovalDecision::AllowOnce),
            "allowAlways" => Some(ApprovalDecision::AllowAlways),
            "decline" => Some(ApprovalDecision::Decline),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalKind {
    NewTarget,
    IdentityChanged,
    StoppedByUser,
    Renewal,
}

impl ApprovalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalKind::NewTarget => "newTarget",
            ApprovalKind::IdentityChanged => "identityChanged",
            ApprovalKind::StoppedByUser => "stoppedByUser",
            ApprovalKind::Renewal => "renewal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    AllowOnce,
    AllowAlways,
    Decline,
    Cancelled(String),
}

/// Blocks an IPC worker thread until the user answers in the GUI.
pub(crate) struct ApprovalWaiter {
    state: Mutex<Option<ApprovalOutcome>>,
    cv: Condvar,
}

impl ApprovalWaiter {
    fn new() -> Self {
        ApprovalWaiter {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn resolve(&self, outcome: ApprovalOutcome) {
        let mut state = lock(&self.state);
        if state.is_none() {
            *state = Some(outcome);
            self.cv.notify_all();
        }
    }

    /// Waits until resolved or `timeout` elapses. `None` means timed out.
    fn wait(&self, timeout: Duration) -> Option<ApprovalOutcome> {
        let deadline = Instant::now() + timeout;
        let mut state = lock(&self.state);
        loop {
            if let Some(outcome) = state.clone() {
                return Some(outcome);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (guard, _) = self
                .cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|p| p.into_inner());
            state = guard;
        }
    }
}

pub(crate) struct PendingApproval {
    pub(crate) id: String,
    #[allow(dead_code)]
    pub(crate) inflight_id: u64,
    pub(crate) integration_id: String,
    pub(crate) integration_name: String,
    pub(crate) endpoint: Endpoint,
    pub(crate) identity: TargetIdentity,
    pub(crate) kind: ApprovalKind,
    pub(crate) requested_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) waiter: Arc<ApprovalWaiter>,
}

pub(crate) struct PendingPairing {
    pub(crate) id: String,
    pub(crate) client_label: String,
    pub(crate) client_version: String,
    pub(crate) requested_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) status: PairingStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PairingStatus {
    Pending,
    Approved { integration_id: String },
    Declined,
    Expired,
}

impl PairingStatus {
    #[allow(dead_code)]
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            PairingStatus::Pending => "pending",
            PairingStatus::Approved { .. } => "approved",
            PairingStatus::Declined => "declined",
            PairingStatus::Expired => "expired",
        }
    }
}

type InflightResult = Arc<(Mutex<Option<Result<AiTunnelView, AiError>>>, Condvar)>;

pub(crate) struct InflightCreate {
    pub(crate) id: u64,
    pub(crate) integration_id: String,
    pub(crate) endpoint: Endpoint,
    pub(crate) conns: Vec<u64>,
    pub(crate) callers: Vec<String>,
    pub(crate) approval_id: Option<String>,
    pub(crate) waiter: Arc<ApprovalWaiter>,
    pub(crate) result: InflightResult,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Renewal {
    pub(crate) integration_id: String,
    pub(crate) endpoint: Endpoint,
    pub(crate) expired_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub id: u64,
    pub at_ms: u64,
    pub integration_id: Option<String>,
    pub integration_name: String,
    pub action: String,
    pub target: Option<String>,
    pub result: String,
    pub reason: Option<String>,
}

/// In-memory AI state owned by the core.
pub(crate) struct AiState {
    pub(crate) management: AiManagement,
    /// False until the user first enables AI or approves a first pairing, so
    /// an emergency stop is never silently undone by a later pairing.
    pub(crate) configured: bool,
    pub(crate) integrations: Vec<Integration>,
    pub(crate) pending_pairings: Vec<PendingPairing>,
    next_pairing: u64,
    pub(crate) approvals: Vec<PendingApproval>,
    next_approval: u64,
    pub(crate) inflight: Vec<InflightCreate>,
    next_inflight: u64,
    /// User stopped an AI tunnel: this integration needs approval again for
    /// that target.
    pub(crate) reapproval: Vec<(String, Endpoint)>,
    pub(crate) renewals: Vec<Renewal>,
    /// User approved a renewal in the GUI; the next create by that
    /// integration for that target consumes it.
    pub(crate) renewal_approved: Vec<(String, Endpoint)>,
    pub(crate) next_audit_id: u64,
    pub(crate) audit: Vec<AuditEntry>,
    /// Test hook: override the one-hour lease.
    pub(crate) lease_ms: u64,
    /// Test hook: override the two-minute approval window.
    pub(crate) approval_timeout_ms: u64,
    /// Test hook: keychain key prefix so parallel tests never collide on
    /// `agent-token:<id>`.
    pub(crate) credential_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntegrationsFile {
    version: u32,
    #[serde(default)]
    integrations: Vec<Integration>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditFile {
    version: u32,
    next_id: u64,
    #[serde(default)]
    entries: Vec<AuditEntry>,
}

fn integrations_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("integrations.json")
}

fn audit_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("audit.json")
}

impl AiState {
    pub(crate) fn load(dir: Option<&std::path::Path>, management: AiManagement) -> Self {
        let integrations = dir
            .and_then(|d| read_json::<IntegrationsFile>(&integrations_path(d)))
            .map(|f| f.integrations)
            .unwrap_or_default();
        let audit_file = dir.and_then(|d| read_json::<AuditFile>(&audit_path(d)));
        let now = now_ms();
        let mut audit: Vec<AuditEntry> = audit_file
            .as_ref()
            .map(|f| f.entries.clone())
            .unwrap_or_default();
        prune_audit(&mut audit, now);
        let next_audit_id = audit_file
            .map(|f| f.next_id)
            .unwrap_or(1)
            .max(audit.iter().map(|e| e.id).max().unwrap_or(0) + 1);
        let configured = management != AiManagement::Off || !integrations.is_empty();
        AiState {
            management,
            configured,
            integrations,
            pending_pairings: Vec::new(),
            next_pairing: 1,
            approvals: Vec::new(),
            next_approval: 1,
            inflight: Vec::new(),
            next_inflight: 1,
            reapproval: Vec::new(),
            renewals: Vec::new(),
            renewal_approved: Vec::new(),
            next_audit_id,
            audit,
            lease_ms: AI_LEASE_MS,
            approval_timeout_ms: APPROVAL_TIMEOUT_MS,
            credential_prefix: None,
        }
    }

    /// A fresh-install AI state used by local data reset.
    pub(crate) fn reset_fresh() -> Self {
        AiState {
            management: AiManagement::Off,
            configured: false,
            integrations: Vec::new(),
            pending_pairings: Vec::new(),
            next_pairing: 1,
            approvals: Vec::new(),
            next_approval: 1,
            inflight: Vec::new(),
            next_inflight: 1,
            reapproval: Vec::new(),
            renewals: Vec::new(),
            renewal_approved: Vec::new(),
            next_audit_id: 1,
            audit: Vec::new(),
            lease_ms: AI_LEASE_MS,
            approval_timeout_ms: APPROVAL_TIMEOUT_MS,
            credential_prefix: None,
        }
    }

    pub(crate) fn save_integrations(&self, dir: &Option<std::path::PathBuf>) {
        let Some(dir) = dir else { return };
        let file = IntegrationsFile {
            version: 1,
            integrations: self.integrations.clone(),
        };
        let _ = write_json(&integrations_path(dir), &file);
    }

    pub(crate) fn save_audit(&self, dir: &Option<std::path::PathBuf>) {
        let Some(dir) = dir else { return };
        let file = AuditFile {
            version: 1,
            next_id: self.next_audit_id,
            entries: self.audit.clone(),
        };
        let _ = write_json(&audit_path(dir), &file);
    }
}

fn prune_audit(entries: &mut Vec<AuditEntry>, now: u64) {
    entries.retain(|e| now.saturating_sub(e.at_ms) <= AUDIT_MAX_AGE_MS);
    if entries.len() > AUDIT_MAX_ENTRIES {
        let drop = entries.len() - AUDIT_MAX_ENTRIES;
        entries.drain(0..drop);
    }
}

/// Appends one audit record and persists it. Never stores credentials or raw
/// request bodies.
pub(crate) fn audit_locked(
    inner: &mut Inner,
    integration_id: Option<&str>,
    integration_name: &str,
    action: &str,
    target: Option<&str>,
    result: &str,
    reason: Option<&str>,
) {
    let now = now_ms();
    let id = inner.ai.next_audit_id;
    inner.ai.next_audit_id += 1;
    inner.ai.audit.push(AuditEntry {
        id,
        at_ms: now,
        integration_id: integration_id.map(str::to_owned),
        integration_name: integration_name.to_owned(),
        action: action.to_owned(),
        target: target.map(str::to_owned),
        result: result.to_owned(),
        reason: reason.map(str::to_owned),
    });
    prune_audit(&mut inner.ai.audit, now);
    inner.ai.save_audit(&inner.data_dir);
}

fn same_target(a: &Endpoint, b: &Endpoint) -> bool {
    a.host == b.host && a.port == b.port
}

fn same_entry(entries: &[(String, Endpoint)], integration_id: &str, endpoint: Endpoint) -> bool {
    entries
        .iter()
        .any(|(id, ep)| id == integration_id && same_target(ep, &endpoint))
}

fn retain_entry(entries: &mut Vec<(String, Endpoint)>, integration_id: &str, endpoint: Endpoint) {
    entries.retain(|(id, ep)| !(id == integration_id && same_target(ep, &endpoint)));
}

fn push_entry(entries: &mut Vec<(String, Endpoint)>, integration_id: &str, endpoint: Endpoint) {
    if !same_entry(entries, integration_id, endpoint) {
        entries.push((integration_id.to_owned(), endpoint));
    }
}

impl Engine {
    /// Appends one audit entry.
    pub(crate) fn record_audit(
        &self,
        integration_id: Option<&str>,
        integration_name: &str,
        action: &str,
        target: Option<&str>,
        result: &str,
        reason: Option<&str>,
    ) {
        let mut inner = lock(&self.inner);
        audit_locked(
            &mut inner,
            integration_id,
            integration_name,
            action,
            target,
            result,
            reason,
        );
    }

    /// Test hook: namespaces keychain keys for one engine so parallel tests
    /// never share a credential entry.
    pub fn set_ai_test_credential_prefix(&self, prefix: &str) {
        lock(&self.inner).ai.credential_prefix = Some(prefix.to_owned());
    }

    /// Test hook: overrides the AI publication lease.
    pub fn set_ai_lease_ms(&self, lease_ms: u64) {
        lock(&self.inner).ai.lease_ms = lease_ms.max(1);
    }

    /// Test hook: overrides the target approval window.
    pub fn set_ai_approval_timeout_ms(&self, timeout_ms: u64) {
        lock(&self.inner).ai.approval_timeout_ms = timeout_ms.max(1);
    }

    /// Test hook: creates AI tunnels without spawning cloudflared and without
    /// the monitor thread, so contract tests stay fast and offline.
    pub fn set_ai_skip_engine(&self, skip: bool) {
        lock(&self.inner).ai_skip_engine = skip;
    }

    /// Runs the lease check for one tunnel now (tests and wake handling).
    pub fn check_ai_lease(&self, tunnel_id: &str) -> bool {
        expire_lease_if_due(self, tunnel_id)
    }

    /// Cancels one call's interest in an in-flight publication (MCP
    /// cancellation). Cancels the publication when no caller remains.
    pub fn cancel_ai_call(&self, caller_key: &str) -> bool {
        let mut cancelled = false;
        {
            let mut inner = lock(&self.inner);
            let mut ids = Vec::new();
            for inflight in &mut inner.ai.inflight {
                if inflight.callers.iter().any(|c| c == caller_key) {
                    inflight.callers.retain(|c| c != caller_key);
                    if inflight.callers.is_empty() {
                        ids.push(inflight.id);
                    }
                }
            }
            for id in ids {
                if let Some(index) = inner.ai.inflight.iter().position(|i| i.id == id) {
                    let inflight = inner.ai.inflight.remove(index);
                    if let Some(approval_id) = &inflight.approval_id {
                        inner.ai.approvals.retain(|a| &a.id != approval_id);
                    }
                    inflight.waiter.resolve(ApprovalOutcome::Cancelled(
                        "The request was cancelled.".to_owned(),
                    ));
                    let (mutex, cv) = &*inflight.result;
                    *lock(mutex) = Some(Err(AiError::not_authorized(
                        "The request was cancelled.",
                    )));
                    cv.notify_all();
                    cancelled = true;
                }
            }
        }
        cancelled
    }

    // ------------------------------------------------------------------
    // Management switch, Stop all, scope, revoke
    // ------------------------------------------------------------------

    /// Turns AI management on or performs the emergency stop (off).
    pub fn set_ai_management(&self, enabled: bool) {
        if enabled {
            let mut inner = lock(&self.inner);
            if inner.ai.management != AiManagement::Enabled {
                inner.ai.management = AiManagement::Enabled;
                inner.ai.configured = true;
                audit_locked(
                    &mut inner,
                    None,
                    "Evofast Tunnel",
                    "aiManagement",
                    None,
                    "info",
                    Some("enabled"),
                );
                inner.save_preferences();
            }
            return;
        }
        // Emergency stop: reject future calls, cancel in-flight work, stop
        // every AI tunnel, keep pairings and user tunnels.
        let procs = {
            let mut inner = lock(&self.inner);
            if inner.ai.management != AiManagement::Off {
                inner.ai.management = AiManagement::Off;
                inner.ai.configured = true;
            }
            cancel_all_inflight_locked(&mut inner, "AI management is off.");
            let procs = stop_ai_tunnels_locked(&mut inner, "AI management is off.");
            audit_locked(
                &mut inner,
                None,
                "Evofast Tunnel",
                "aiManagement",
                None,
                "info",
                Some("off"),
            );
            inner.save_preferences();
            procs
        };
        terminate_procs(procs);
    }

    /// Lifts the pause set by Stop all.
    pub fn resume_ai(&self) {
        let mut inner = lock(&self.inner);
        if inner.ai.management != AiManagement::Paused {
            return;
        }
        inner.ai.management = AiManagement::Enabled;
        inner.ai.configured = true;
        audit_locked(
            &mut inner,
            None,
            "Evofast Tunnel",
            "aiManagement",
            None,
            "info",
            Some("resumed"),
        );
        inner.save_preferences();
    }

    /// The user's Stop all: stops every tunnel, cancels pending AI operations,
    /// and holds new AI publications until the user resumes. AI tunnels stopped
    /// this way need approval again before that integration may recreate them.
    pub fn stop_all_by_user(&self) -> usize {
        let (procs, count) = {
            let mut inner = lock(&self.inner);
            cancel_all_inflight_locked(&mut inner, "Stopped by the user.");
            let paused = inner.ai.management == AiManagement::Enabled;
            if paused {
                inner.ai.management = AiManagement::Paused;
            }
            let (procs, count) = stop_all_tunnels_locked(&mut inner, StopActor::User);
            if paused {
                inner.save_preferences();
                audit_locked(
                    &mut inner,
                    None,
                    "Evofast Tunnel",
                    "pause",
                    None,
                    "info",
                    Some("Stop all paused AI publishing until Resume"),
                );
            }
            (procs, count)
        };
        terminate_procs(procs);
        count
    }

    /// Changes an integration's scope and stops running tunnels that fall
    /// outside the new scope.
    pub fn set_integration_scope(&self, integration_id: &str, scope: AiScope) -> Result<(), String> {
        let procs = {
            let mut inner = lock(&self.inner);
            let Some(index) = inner.ai.integrations.iter().position(|i| i.id == integration_id)
            else {
                return Err("That integration no longer exists.".into());
            };
            if inner.ai.integrations[index].revoked {
                return Err("That integration is revoked.".into());
            }
            inner.ai.integrations[index].scope = scope;
            let name = inner.ai.integrations[index].name.clone();
            inner.ai.save_integrations(&inner.data_dir);
            audit_locked(
                &mut inner,
                Some(integration_id),
                &name,
                "scope",
                None,
                "info",
                Some(scope.as_str()),
            );
            let allowed_snapshot: Vec<AllowedApp> = inner
                .ai
                .integrations
                .iter()
                .find(|i| i.id == integration_id)
                .map(|i| i.allowed_apps.clone())
                .unwrap_or_default();
            let mut procs = Vec::new();
            let mut stopped_targets = Vec::new();
            for slot in &mut inner.slots {
                let Some(ai) = slot.info.ai.clone() else {
                    continue;
                };
                if ai.integration_id != integration_id || !is_publication_active(&slot.info.phase) {
                    continue;
                }
                let image = slot
                    .authorized
                    .as_ref()
                    .map(|id| id.image_path.clone())
                    .unwrap_or_default();
                let still_allowed = match scope {
                    AiScope::AllEligible => true,
                    AiScope::SelectedApps => allowed_snapshot.iter().any(|a| {
                        same_target(&a.endpoint, &slot.info.endpoint)
                            && a.image_path.eq_ignore_ascii_case(&image)
                    }),
                };
                if !still_allowed {
                    stop_slot_locked(slot);
                    stopped_targets.push(slot.info.endpoint.display());
                    if let Some(proc) = slot.proc.take() {
                        procs.push(proc);
                    }
                }
            }
            if !stopped_targets.is_empty() {
                audit_locked(
                    &mut inner,
                    Some(integration_id),
                    &name,
                    "scopeStop",
                    Some(&stopped_targets.join(", ")),
                    "info",
                    Some("Tunnels outside the new scope were stopped."),
                );
            }
            procs
        };
        terminate_procs(procs);
        Ok(())
    }

    /// Removes one allowed app and stops the integration's tunnels for it.
    pub fn remove_allowed_app(&self, integration_id: &str, target: &Endpoint) -> Result<(), String> {
        let procs = {
            let mut inner = lock(&self.inner);
            let Some(index) = inner.ai.integrations.iter().position(|i| i.id == integration_id)
            else {
                return Err("That integration no longer exists.".into());
            };
            let before = inner.ai.integrations[index].allowed_apps.len();
            inner.ai.integrations[index]
                .allowed_apps
                .retain(|a| !same_target(&a.endpoint, target));
            if inner.ai.integrations[index].allowed_apps.len() == before {
                return Err("That app is not in the allowed list.".into());
            }
            let name = inner.ai.integrations[index].name.clone();
            inner.ai.save_integrations(&inner.data_dir);
            audit_locked(
                &mut inner,
                Some(integration_id),
                &name,
                "allowedApp",
                Some(&target.display()),
                "info",
                Some("removed"),
            );
            let mut procs = Vec::new();
            for slot in &mut inner.slots {
                let owned = slot
                    .info
                    .ai
                    .as_ref()
                    .map(|ai| ai.integration_id == integration_id)
                    .unwrap_or(false);
                if owned
                    && same_target(&slot.info.endpoint, target)
                    && is_publication_active(&slot.info.phase)
                {
                    stop_slot_locked(slot);
                    if let Some(proc) = slot.proc.take() {
                        procs.push(proc);
                    }
                }
            }
            procs
        };
        terminate_procs(procs);
        Ok(())
    }

    /// Revokes one integration: stops its tunnels, cancels its pending work,
    /// deletes its keychain credential, and keeps it listed as revoked.
    pub fn revoke_integration(&self, integration_id: &str) -> Result<(), String> {
        let (procs, credential_ref) = {
            let mut inner = lock(&self.inner);
            let Some(index) = inner.ai.integrations.iter().position(|i| i.id == integration_id)
            else {
                return Err("That integration no longer exists.".into());
            };
            if inner.ai.integrations[index].revoked {
                return Ok(());
            }
            inner.ai.integrations[index].revoked = true;
            let credential_ref = inner.ai.integrations[index].credential_ref.clone();
            let name = inner.ai.integrations[index].name.clone();
            inner.ai.save_integrations(&inner.data_dir);
            let mut procs = Vec::new();
            for slot in &mut inner.slots {
                let owned = slot
                    .info
                    .ai
                    .as_ref()
                    .map(|ai| ai.integration_id == integration_id)
                    .unwrap_or(false);
                if owned && is_publication_active(&slot.info.phase) {
                    stop_slot_locked(slot);
                    if let Some(proc) = slot.proc.take() {
                        procs.push(proc);
                    }
                }
            }
            cancel_integration_inflight_locked(&mut inner, integration_id, "Integration revoked.");
            inner.ai.reapproval.retain(|(id, _)| id != integration_id);
            inner.ai.renewals.retain(|r| r.integration_id != integration_id);
            inner
                .ai
                .renewal_approved
                .retain(|(id, _)| id != integration_id);
            audit_locked(
                &mut inner,
                Some(integration_id),
                &name,
                "revoke",
                None,
                "info",
                None,
            );
            (procs, credential_ref)
        };
        terminate_procs(procs);
        if secrets::delete_secret(&credential_ref).is_err() {
            self.record_audit(
                Some(integration_id),
                "Evofast Tunnel",
                "credentialCleanup",
                None,
                "error",
                Some("credential cleanup pending"),
            );
            return Err("Integration revoked, but credential cleanup is pending.".into());
        }
        Ok(())
    }

    /// Clears activity history. Does not change permissions, pause, or expiry.
    pub fn clear_audit(&self) {
        let mut inner = lock(&self.inner);
        inner.ai.audit.clear();
        inner.ai.save_audit(&inner.data_dir);
    }

    /// The user extends an active AI tunnel's lease by one hour.
    pub fn extend_ai_tunnel(&self, tunnel_id: &str) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == tunnel_id) else {
            return Err("That tunnel no longer exists.".into());
        };
        let Some(ai) = slot.info.ai.clone() else {
            return Err("Only AI-created tunnels have a lease.".into());
        };
        let Some(remaining) = slot.lease_remaining_ms else {
            return Err("That tunnel has no active lease to extend.".into());
        };
        slot.lease_remaining_ms = Some(remaining.saturating_add(AI_LEASE_MS));
        let now = now_ms();
        slot.info.ai_expires_at_ms = Some(now.saturating_add(remaining.saturating_add(AI_LEASE_MS)));
        slot.lease_last_wall_ms = Some(now);
        slot.lease_last_mono = Some(Instant::now());
        let target = slot.info.endpoint.display();
        audit_locked(
            &mut inner,
            Some(&ai.integration_id),
            &ai.integration_name,
            "leaseExtend",
            Some(&target),
            "info",
            Some("+1 hour"),
        );
        Ok(())
    }

    // ------------------------------------------------------------------
    // Pairing
    // ------------------------------------------------------------------

    /// Creates (or reuses) a pending pairing request for a bridge.
    pub fn pair_begin(
        &self,
        client_label: &str,
        client_version: &str,
    ) -> Result<PendingPairingView, String> {
        let label = sanitize_label(client_label);
        let version = client_version.trim().chars().take(40).collect::<String>();
        let mut inner = lock(&self.inner);
        let now = now_ms();
        for p in &mut inner.ai.pending_pairings {
            if p.status == PairingStatus::Pending && p.expires_at_ms <= now {
                p.status = PairingStatus::Expired;
            }
        }
        // Keep answered requests reachable by a polling bridge for a moment.
        inner.ai.pending_pairings.retain(|p| match &p.status {
            PairingStatus::Pending => p.expires_at_ms > now,
            // Keep answered requests reachable for a short window so a
            // polling bridge always reads its answer.
            _ => p.expires_at_ms.saturating_add(5 * 60 * 1000) > now,
        });
        if let Some(existing) = inner.ai.pending_pairings.iter().find(|p| {
            p.status == PairingStatus::Pending
                && p.client_label == label
                && p.client_version == version
        }) {
            return Ok(pairing_view(existing));
        }
        if inner
            .ai
            .pending_pairings
            .iter()
            .filter(|p| p.status == PairingStatus::Pending)
            .count()
            >= 5
        {
            return Err("Too many pairing requests are waiting. Answer the open ones first.".into());
        }
        let id = format!("pair-{}", inner.ai.next_pairing);
        inner.ai.next_pairing += 1;
        let pairing = PendingPairing {
            id,
            client_label: label,
            client_version: version,
            requested_at_ms: now,
            expires_at_ms: now + PAIRING_TIMEOUT_MS,
            status: PairingStatus::Pending,
        };
        let view = pairing_view(&pairing);
        inner.ai.pending_pairings.push(pairing);
        Ok(view)
    }

    /// The bridge polls its pairing request.
    pub fn pair_status(&self, pairing_id: &str) -> Option<PairingStatusView> {
        let mut inner = lock(&self.inner);
        let now = now_ms();
        let Some(p) = inner
            .ai
            .pending_pairings
            .iter_mut()
            .find(|p| p.id == pairing_id)
        else {
            return None;
        };
        if p.status == PairingStatus::Pending && p.expires_at_ms <= now {
            p.status = PairingStatus::Expired;
        }
        let (status, integration_id) = match &p.status {
            PairingStatus::Approved { integration_id } => {
                ("approved", Some(integration_id.clone()))
            }
            PairingStatus::Pending => ("pending", None),
            PairingStatus::Declined => ("declined", None),
            PairingStatus::Expired => ("expired", None),
        };
        let integration = integration_id.as_deref().and_then(|id| {
            inner
                .ai
                .integrations
                .iter()
                .find(|i| i.id == id)
                .cloned()
        });
        Some(PairingStatusView {
            status: status.to_owned(),
            integration_id,
            integration_name: integration.as_ref().map(|i| i.name.clone()),
            scope: integration.as_ref().map(|i| i.scope.as_str().to_owned()),
        })
    }

    /// The user answers a pairing request in the GUI. Allow creates the
    /// integration and stores its credential in the OS keychain.
    pub fn resolve_pairing(&self, pairing_id: &str, allow: bool) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let now = now_ms();
        let Some(index) = inner
            .ai
            .pending_pairings
            .iter()
            .position(|p| p.id == pairing_id)
        else {
            return Err("That pairing request no longer exists.".into());
        };
        let label = inner.ai.pending_pairings[index].client_label.clone();
        let version = inner.ai.pending_pairings[index].client_version.clone();
        match &inner.ai.pending_pairings[index].status {
            PairingStatus::Pending => {}
            PairingStatus::Expired => {
                return Err("That pairing request expired. Ask the agent to connect again.".into());
            }
            PairingStatus::Approved { .. } => return Ok(()),
            PairingStatus::Declined => {
                return Err("That pairing request was declined.".into());
            }
        }
        if inner.ai.pending_pairings[index].expires_at_ms <= now {
            inner.ai.pending_pairings[index].status = PairingStatus::Expired;
            return Err("That pairing request expired. Ask the agent to connect again.".into());
        }
        let name = display_name(&label, &version);
        if !allow {
            inner.ai.pending_pairings[index].status = PairingStatus::Declined;
            audit_locked(
                &mut inner,
                None,
                &name,
                "pairing",
                None,
                "denied",
                Some("declined"),
            );
            return Ok(());
        }
        let next = inner
            .ai
            .integrations
            .iter()
            .filter_map(|i| i.id.strip_prefix("int-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            + 1;
        let integration_id = format!("int-{next}");
        let credential_ref = match &inner.ai.credential_prefix {
            Some(prefix) => format!("{prefix}:{}", secrets::agent_token_key(&integration_id)),
            None => secrets::agent_token_key(&integration_id),
        };
        let token = generate_token().map_err(|e| format!("could not create credential: {e}"))?;
        secrets::set_secret(&credential_ref, &token)?;
        let pointer_credential_ref = credential_ref.clone();
        inner.ai.integrations.push(Integration {
            id: integration_id.clone(),
            name: name.clone(),
            scope: AiScope::SelectedApps,
            created_at_ms: now,
            last_activity_at_ms: now,
            revoked: false,
            credential_ref,
            allowed_apps: Vec::new(),
        });
        inner.ai.pending_pairings[index].status = PairingStatus::Approved {
            integration_id: integration_id.clone(),
        };
        // Connecting the first agent is the explicit opt-in that turns AI
        // management on; an emergency stop stays off until toggled again.
        if inner.ai.management == AiManagement::Off && !inner.ai.configured {
            inner.ai.management = AiManagement::Enabled;
            inner.save_preferences();
        }
        inner.ai.configured = true;
        inner.ai.save_integrations(&inner.data_dir);
        // Non-secret pointer so the bridge knows which integration this
        // machine paired. The credential itself stays in the keychain.
        // The agents directory is created and restricted to the current
        // user because it names the paired integration.
        if let Some(dir) = &inner.data_dir {
            let agents = dir.join("agents");
            let _ = std::fs::create_dir_all(&agents);
            let pointer = agents.join(format!("{}.json", pointer_slug(&label)));
            let _ = write_json(
                &pointer,
                &serde_json::json!({
                    "version": 1,
                    "clientLabel": label,
                    "integrationId": integration_id,
                    "credentialRef": pointer_credential_ref,
                }),
            );
        }
        audit_locked(
            &mut inner,
            Some(&integration_id),
            &name,
            "pairing",
            None,
            "ok",
            Some("approved"),
        );
        Ok(())
    }

    // ------------------------------------------------------------------
    // Target approval
    // ------------------------------------------------------------------

    /// The user answers a target approval prompt.
    pub fn resolve_approval(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let Some(index) = inner
            .ai
            .approvals
            .iter()
            .position(|a| a.id == approval_id)
        else {
            return Err("That approval request no longer exists.".into());
        };
        let approval = inner.ai.approvals.remove(index);
        let now = now_ms();
        let target = approval.endpoint.display();
        if approval.expires_at_ms <= now {
            approval.waiter.resolve(ApprovalOutcome::Decline);
            audit_locked(
                &mut inner,
                Some(&approval.integration_id),
                &approval.integration_name,
                "approval",
                Some(&target),
                "denied",
                Some("expired"),
            );
            return Err("That approval request expired. Ask the agent to try again.".into());
        }
        match decision {
            ApprovalDecision::Decline => {
                audit_locked(
                    &mut inner,
                    Some(&approval.integration_id),
                    &approval.integration_name,
                    "approval",
                    Some(&target),
                    "denied",
                    Some("declined"),
                );
                approval.waiter.resolve(ApprovalOutcome::Decline);
            }
            ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => {
                retain_entry(&mut inner.ai.reapproval, &approval.integration_id, approval.endpoint);
                inner.ai.renewals.retain(|r| {
                    !(r.integration_id == approval.integration_id
                        && same_target(&r.endpoint, &approval.endpoint))
                });
                retain_entry(
                    &mut inner.ai.renewal_approved,
                    &approval.integration_id,
                    approval.endpoint,
                );
                let outcome = if decision == ApprovalDecision::AllowAlways {
                    if let Some(current) = inner
                        .ai
                        .integrations
                        .iter_mut()
                        .find(|i| i.id == approval.integration_id && !i.revoked)
                    {
                        if !current.allowed_apps.iter().any(|a| {
                            same_target(&a.endpoint, &approval.endpoint)
                                && a.image_path.eq_ignore_ascii_case(&approval.identity.image_path)
                        }) {
                            current.allowed_apps.push(AllowedApp {
                                endpoint: approval.endpoint,
                                image_path: approval.identity.image_path.clone(),
                            });
                        }
                        inner.ai.save_integrations(&inner.data_dir);
                    }
                    ApprovalOutcome::AllowAlways
                } else {
                    ApprovalOutcome::AllowOnce
                };
                audit_locked(
                    &mut inner,
                    Some(&approval.integration_id),
                    &approval.integration_name,
                    "approval",
                    Some(&target),
                    "ok",
                    Some(if decision == ApprovalDecision::AllowAlways {
                        "allow always"
                    } else {
                        "allow once"
                    }),
                );
                approval.waiter.resolve(outcome);
            }
        }
        Ok(())
    }

    /// User approves a renewal from the renewal row before the agent retries.
    /// The next create for that integration and target consumes it.
    pub fn approve_renewal(&self, integration_id: &str, endpoint: Endpoint) {
        let mut inner = lock(&self.inner);
        let name = integration_name_locked(&inner, integration_id);
        let was_present = inner
            .ai
            .renewals
            .iter()
            .any(|r| r.integration_id == integration_id && same_target(&r.endpoint, &endpoint));
        inner
            .ai
            .renewals
            .retain(|r| !(r.integration_id == integration_id && same_target(&r.endpoint, &endpoint)));
        if was_present {
            push_entry(&mut inner.ai.renewal_approved, integration_id, endpoint);
            for slot in &mut inner.slots {
                let owned = slot
                    .info
                    .ai
                    .as_ref()
                    .map(|ai| ai.integration_id == integration_id)
                    .unwrap_or(false);
                if owned
                    && same_target(&slot.info.endpoint, &endpoint)
                    && slot.info.phase == TunnelPhase::RenewalRequired
                {
                    slot.info.phase = TunnelPhase::Stopped;
                    slot.info.message = Some(
                        "Renewal approved. The agent can publish this app again.".to_owned(),
                    );
                }
            }
        }
        audit_locked(
            &mut inner,
            Some(integration_id),
            &name,
            "renewal",
            Some(&endpoint.display()),
            "ok",
            Some("approved"),
        );
    }

    /// Declines an expired lease renewal. The agent's next create asks again.
    pub fn decline_renewal(&self, integration_id: &str, endpoint: Endpoint) {
        let mut inner = lock(&self.inner);
        let name = integration_name_locked(&inner, integration_id);
        inner
            .ai
            .renewals
            .retain(|r| !(r.integration_id == integration_id && same_target(&r.endpoint, &endpoint)));
        retain_entry(&mut inner.ai.renewal_approved, integration_id, endpoint);
        for slot in &mut inner.slots {
            let owned = slot
                .info
                .ai
                .as_ref()
                .map(|ai| ai.integration_id == integration_id)
                .unwrap_or(false);
            if owned
                && same_target(&slot.info.endpoint, &endpoint)
                && slot.info.phase == TunnelPhase::RenewalRequired
            {
                slot.info.phase = TunnelPhase::Stopped;
                slot.info.message = Some(
                    "Renewal declined. The agent can ask to publish this app again.".to_owned(),
                );
            }
        }
        audit_locked(
            &mut inner,
            Some(integration_id),
            &name,
            "renewal",
            Some(&endpoint.display()),
            "denied",
            Some("declined"),
        );
    }

    // ------------------------------------------------------------------
    // Bridge authentication and tool dispatch
    // ------------------------------------------------------------------

    /// Verifies an integration id and its keychain-backed token.
    pub(crate) fn authenticate_ai(
        &self,
        integration_id: &str,
        token: &str,
    ) -> Result<Integration, AiError> {
        let integration = {
            let inner = lock(&self.inner);
            inner
                .ai
                .integrations
                .iter()
                .find(|i| i.id == integration_id)
                .cloned()
        };
        let Some(integration) = integration else {
            return Err(AiError::not_authorized(
                "This integration is not paired. Connect it from Evofast Tunnel Settings.",
            ));
        };
        if integration.revoked {
            return Err(AiError::not_authorized(
                "This integration was revoked. Connect it again from Evofast Tunnel Settings.",
            ));
        }
        let stored = secrets::get_secret(&integration.credential_ref)
            .ok()
            .flatten()
            .unwrap_or_default();
        if stored.is_empty() || !constant_time_eq(stored.as_bytes(), token.as_bytes()) {
            return Err(AiError::not_authorized(
                "This integration's credential is not valid. Connect it again from Evofast Tunnel Settings.",
            ));
        }
        Ok(integration)
    }

    /// Handles one MCP tool call from the bridge. `conn_id` identifies the
    /// IPC connection so a disconnect can cancel a pending publication.
    pub fn ai_call(
        &self,
        conn_id: u64,
        caller_key: &str,
        integration_id: &str,
        token: &str,
        tool: &str,
        arguments: &Value,
    ) -> Result<Value, AiError> {
        let target_for_audit = audit_target(tool, arguments);
        let integration = match self.authenticate_ai(integration_id, token) {
            Ok(i) => i,
            Err(error) => {
                self.record_audit(
                    Some(integration_id),
                    integration_id,
                    tool,
                    target_for_audit.as_deref(),
                    "denied",
                    Some(&error.code),
                );
                return Err(error);
            }
        };
        let management = lock(&self.inner).ai.management;
        match management {
            AiManagement::Off => {
                let error = AiError::disabled("AI management is off. Enable it in Settings.");
                self.record_audit(
                    Some(&integration.id),
                    &integration.name,
                    tool,
                    target_for_audit.as_deref(),
                    "denied",
                    Some(&error.code),
                );
                return Err(error);
            }
            AiManagement::Paused => {
                let error = AiError::disabled(
                    "AI publishing is paused after Stop all. Resume it in Settings.",
                );
                self.record_audit(
                    Some(&integration.id),
                    &integration.name,
                    tool,
                    target_for_audit.as_deref(),
                    "denied",
                    Some(&error.code),
                );
                return Err(error);
            }
            AiManagement::Enabled => {}
        }
        {
            let mut inner = lock(&self.inner);
            if let Some(found) = inner.ai.integrations.iter_mut().find(|i| i.id == integration.id)
            {
                found.last_activity_at_ms = now_ms();
            }
            inner.ai.save_integrations(&inner.data_dir);
        }
        let result: Result<Value, AiError> = match tool {
            "list_ports" => self.ai_list_ports(&integration),
            "list_tunnels" => self.ai_list_tunnels(&integration),
            "create_tunnel" => self.ai_create_tunnel(&integration, arguments, conn_id, caller_key),
            "get_tunnel_status" => self.ai_get_tunnel_status(&integration, arguments),
            "stop_tunnel" => self.ai_stop_tunnel(&integration, arguments),
            other => Err(AiError::invalid_argument(format!("Unknown tool: {other}"))),
        };
        let mut inner = lock(&self.inner);
        match &result {
            Ok(value) => {
                let target = target_for_audit
                    .or_else(|| value.get("target").and_then(Value::as_str).map(str::to_owned));
                audit_locked(
                    &mut inner,
                    Some(&integration.id),
                    &integration.name,
                    tool,
                    target.as_deref(),
                    "ok",
                    None,
                );
            }
            Err(error) => {
                audit_locked(
                    &mut inner,
                    Some(&integration.id),
                    &integration.name,
                    tool,
                    target_for_audit.as_deref(),
                    "denied",
                    Some(&error.code),
                );
            }
        }
        result
    }

    fn ai_list_ports(&self, integration: &Integration) -> Result<Value, AiError> {
        // Discovery runs for this allowed request.
        let apps = crate::discovery::discover();
        let mut ports = Vec::new();
        for app in apps {
            let identity = crate::target::identify_endpoint(&app.endpoint);
            let allowed = match integration.scope {
                AiScope::AllEligible => true,
                AiScope::SelectedApps => identity
                    .as_ref()
                    .map(|id| {
                        integration.allowed_apps.iter().any(|a| {
                            same_target(&a.endpoint, &app.endpoint)
                                && a.image_path.eq_ignore_ascii_case(&id.image_path)
                        })
                    })
                    .unwrap_or(false),
            };
            if !allowed {
                continue;
            }
            let mut item = json!({
                "target": app.endpoint.display(),
                "port": app.endpoint.port,
                "tls": app.endpoint.tls,
            });
            if let Some(framework) = app.framework {
                item["framework"] = json!(framework);
            }
            if let Some(title) = app.title {
                item["title"] = json!(title);
            }
            ports.push(item);
        }
        Ok(json!({ "ports": ports }))
    }

    fn ai_list_tunnels(&self, integration: &Integration) -> Result<Value, AiError> {
        let inner = lock(&self.inner);
        let now = now_ms();
        let tunnels: Vec<Value> = inner
            .slots
            .iter()
            .filter(|s| {
                s.info
                    .ai
                    .as_ref()
                    .map(|ai| ai.integration_id == integration.id)
                    .unwrap_or(false)
            })
            .map(|slot| slot_view_json(slot, now))
            .collect();
        Ok(json!({ "tunnels": tunnels }))
    }

    fn ai_get_tunnel_status(
        &self,
        integration: &Integration,
        arguments: &Value,
    ) -> Result<Value, AiError> {
        let id = arguments
            .get("tunnel_id")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::invalid_argument("tunnel_id is required."))?;
        let inner = lock(&self.inner);
        let now = now_ms();
        let slot = inner.slots.iter().find(|s| {
            s.info.id == id
                && s.info
                    .ai
                    .as_ref()
                    .map(|ai| ai.integration_id == integration.id)
                    .unwrap_or(false)
        });
        match slot {
            Some(slot) => Ok(slot_view_json(slot, now)),
            None => Err(AiError::not_authorized(
                "That tunnel does not belong to this integration.",
            )),
        }
    }

    fn ai_stop_tunnel(
        &self,
        integration: &Integration,
        arguments: &Value,
    ) -> Result<Value, AiError> {
        let id = arguments
            .get("tunnel_id")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::invalid_argument("tunnel_id is required."))?;
        let owned = {
            let inner = lock(&self.inner);
            inner
                .slots
                .iter()
                .find(|s| s.info.id == id)
                .map(|slot| {
                    slot.info
                        .ai
                        .as_ref()
                        .map(|ai| ai.integration_id == integration.id)
                        .unwrap_or(false)
                })
                .unwrap_or(false)
        };
        if !owned {
            return Err(AiError::not_authorized(
                "That tunnel does not belong to this integration.",
            ));
        }
        self.stop_with_actor(id, StopActor::Ai)
            .map_err(|_| AiError::not_authorized("That tunnel does not belong to this integration."))?;
        let inner = lock(&self.inner);
        let now = now_ms();
        let slot = inner
            .slots
            .iter()
            .find(|s| s.info.id == id)
            .ok_or_else(|| AiError::not_authorized("That tunnel no longer exists."))?;
        Ok(slot_view_json(slot, now))
    }

    fn ai_create_tunnel(
        &self,
        integration: &Integration,
        arguments: &Value,
        conn_id: u64,
        caller_key: &str,
    ) -> Result<Value, AiError> {
        let raw = arguments
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::invalid_argument("target is required."))?;
        let endpoint = parse_endpoint(raw).map_err(|message| {
            AiError::target_not_allowed(format!(
                "{message} Only local HTTP or HTTPS web apps can be published."
            ))
        })?;

        // 1. Confirm the live local web app identity.
        let identity = crate::target::identify_endpoint(&endpoint).ok_or_else(|| {
            AiError::target_unavailable(format!(
                "Nothing is running on {}. Start your app and try again.",
                endpoint.display()
            ))
        })?;
        let endpoint = crate::discovery::probe_web(endpoint).ok_or_else(|| {
            AiError::target_unavailable(format!(
                "{} does not answer as an HTTP web app. Only local web apps can be published.",
                endpoint.display()
            ))
        })?;
        if crate::engine::resolve_engine().is_none() {
            return Err(AiError::engine_unavailable(
                "The tunnel engine could not be found. Restore the bundled engine and try again.",
            ));
        }

        // 2. Join an existing identical in-flight create, or register ours.
        let mut joined: Option<InflightResult> = None;
        let mut inflight_id: Option<u64> = None;
        {
            let mut inner = lock(&self.inner);
            if let Some(existing) = inner.ai.inflight.iter_mut().find(|i| {
                i.integration_id == integration.id && same_target(&i.endpoint, &endpoint)
            }) {
                if !existing.conns.contains(&conn_id) {
                    existing.conns.push(conn_id);
                }
                if !existing.callers.iter().any(|c| c == caller_key) {
                    existing.callers.push(caller_key.to_owned());
                }
                joined = Some(existing.result.clone());
            } else {
                // Never publish a public AI path for an app whose active
                // manual tunnel is email-restricted: that would create a
                // silent second public route.
                if inner.slots.iter().any(|s| {
                    s.info.ai.is_none()
                        && s.info.email_restricted
                        && same_target(&s.info.endpoint, &endpoint)
                        && is_publication_active(&s.info.phase)
                }) {
                    return Err(AiError::new(
                        codes::ACCESS_CONFLICT,
                        "This app is published with email restriction. Only a human can change who may open it; publish it without restriction first.",
                    ));
                }
                // Reuse an active publication for the same target (no new
                // lease, no new connector).
                let existing = inner.slots.iter().find(|s| {
                    s.info
                        .ai
                        .as_ref()
                        .map(|ai| ai.integration_id == integration.id)
                        .unwrap_or(false)
                        && same_target(&s.info.endpoint, &endpoint)
                        && is_publication_active(&s.info.phase)
                });
                if let Some(slot) = existing {
                    return Ok(slot_view_json(slot, now_ms()));
                }
                if inner.ai.inflight.len() >= MAX_AI_INFLIGHT_CREATES {
                    return Err(AiError::limit_reached(
                        "Two AI publications are already starting. Try again shortly.",
                    ));
                }
                let id = inner.ai.next_inflight;
                inner.ai.next_inflight += 1;
                let waiter = Arc::new(ApprovalWaiter::new());
                inner.ai.inflight.push(InflightCreate {
                    id,
                    integration_id: integration.id.clone(),
                    endpoint,
                    conns: vec![conn_id],
                    callers: vec![caller_key.to_owned()],
                    approval_id: None,
                    waiter,
                    result: Arc::new((Mutex::new(None), Condvar::new())),
                });
                inflight_id = Some(id);
            }
        }
        if let Some(result) = joined {
            let view = wait_for_inflight(result, Duration::from_millis(155_000))?;
            return Ok(serde_json::to_value(view).unwrap_or(Value::Null));
        }
        let inflight_id = inflight_id.expect("inflight id");
        let outcome = self.run_inflight_create(inflight_id, integration, endpoint, identity);
        let mut inner = lock(&self.inner);
        complete_inflight_locked(&mut inner, inflight_id, outcome.clone());
        match outcome {
            Ok(view) => Ok(serde_json::to_value(view).unwrap_or(Value::Null)),
            Err(error) => Err(error),
        }
    }

    /// Approval, limit checks, and spawn for one in-flight create.
    fn run_inflight_create(
        &self,
        inflight_id: u64,
        integration: &Integration,
        endpoint: Endpoint,
        identity: TargetIdentity,
    ) -> Result<AiTunnelView, AiError> {
        let waiter = {
            let inner = lock(&self.inner);
            inner
                .ai
                .inflight
                .iter()
                .find(|i| i.id == inflight_id)
                .map(|i| i.waiter.clone())
                .ok_or_else(|| AiError::not_authorized("The publication was cancelled."))?
        };

        // Decide whether the user must approve this publication.
        let approval = {
            let inner = lock(&self.inner);
            let a = &inner.ai;
            let image = &identity.image_path;
            let allowed_in_scope = match integration.scope {
                AiScope::AllEligible => true,
                AiScope::SelectedApps => integration.allowed_apps.iter().any(|app| {
                    same_target(&app.endpoint, &endpoint)
                        && app.image_path.eq_ignore_ascii_case(image)
                }),
            };
            let stopped_by_user = same_entry(&a.reapproval, &integration.id, endpoint);
            let renewal_present = a
                .renewals
                .iter()
                .any(|r| r.integration_id == integration.id && same_target(&r.endpoint, &endpoint));
            let renewal_pre = same_entry(&a.renewal_approved, &integration.id, endpoint);
            let previous_identity = inner.slots.iter().find_map(|s| {
                let owned = s
                    .info
                    .ai
                    .as_ref()
                    .map(|ai| ai.integration_id == integration.id)
                    .unwrap_or(false);
                if owned
                    && same_target(&s.info.endpoint, &endpoint)
                    && s.info.phase == TunnelPhase::ReviewRequired
                {
                    s.authorized.as_ref().map(|a| a.image_path.clone())
                } else {
                    None
                }
            });
            let identity_changed = previous_identity
                .as_ref()
                .map(|old| !old.eq_ignore_ascii_case(image))
                .unwrap_or(false);

            if renewal_present && !renewal_pre {
                Some(ApprovalKind::Renewal)
            } else if stopped_by_user {
                Some(ApprovalKind::StoppedByUser)
            } else if identity_changed && !allowed_in_scope {
                Some(ApprovalKind::IdentityChanged)
            } else if !allowed_in_scope {
                Some(ApprovalKind::NewTarget)
            } else {
                None
            }
        };

        if let Some(kind) = approval {
            if let Some(error) = self.await_target_approval(
                inflight_id,
                integration,
                endpoint,
                identity.clone(),
                kind,
                &waiter,
            ) {
                return Err(error);
            }
            match crate::target::identify_endpoint(&endpoint) {
                Some(live) if live == identity => {}
                _ => {
                    return Err(AiError::target_changed(format!(
                        "The app on {} changed while waiting for approval. Ask again to approve the current app.",
                        endpoint.display()
                    )));
                }
            }
        } else {
            // A pre-approved renewal is single-use; consume it here.
            let mut inner = lock(&self.inner);
            retain_entry(&mut inner.ai.renewal_approved, &integration.id, endpoint);
        }

        // Limit checks and spawn under one lock.
        let (view, spawn) = {
            let mut inner = lock(&self.inner);
            if inner.active_count() >= crate::core::MAX_ACTIVE_TUNNELS {
                return Err(AiError::limit_reached(format!(
                    "You already have {} active tunnels. Stop one before creating another.",
                    crate::core::MAX_ACTIVE_TUNNELS
                )));
            }
            let ai_active = inner
                .slots
                .iter()
                .filter(|s| s.info.ai.is_some() && is_publication_active(&s.info.phase))
                .count();
            if ai_active >= MAX_AI_ACTIVE_TUNNELS {
                return Err(AiError::limit_reached(format!(
                    "AI can have at most {MAX_AI_ACTIVE_TUNNELS} active tunnels. Stop one before creating another."
                )));
            }
            let skip_engine = inner.ai_skip_engine;
            let id = format!("tun-{}", inner.next_id);
            inner.next_id += 1;
            let spawned = if skip_engine {
                None
            } else {
                let Some(path) = crate::engine::resolve_engine() else {
                    return Err(AiError::engine_unavailable(
                        "The tunnel engine could not be found. Restore the bundled engine and try again.",
                    ));
                };
                let args = crate::engine::quick_args(&endpoint);
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let path_str = path.to_string_lossy().into_owned();
                let mut proc = SupervisedProcess::spawn_piped(&path_str, &arg_refs).map_err(|_| {
                    AiError::new(
                        codes::ENGINE_UNAVAILABLE,
                        "The tunnel engine could not start. Restore the bundled engine and try again.",
                    )
                })?;
                let stderr = proc.take_stderr();
                Some((Arc::new(Mutex::new(proc)), stderr))
            };
            let lease = inner.ai.lease_ms;
            let now = now_ms();
            let info = TunnelInfo {
                id: id.clone(),
                kind: TunnelKind::Quick,
                endpoint,
                url: None,
                hostname: None,
                profile_id: None,
                phase: TunnelPhase::Starting,
                message: None,
                created_at_ms: now,
                ai: Some(AiTunnelInfo {
                    integration_id: integration.id.clone(),
                    integration_name: integration.name.clone(),
                }),
                ai_expires_at_ms: Some(now.saturating_add(lease)),
                email_restricted: false,
            };
            inner.slots.push(Slot {
                info,
                proc: spawned.as_ref().map(|(p, _)| p.clone()),
                authorized: Some(identity),
                stopping: false,
                suspended_since: None,
                url_seen_at: None,
                lease_remaining_ms: Some(lease),
                lease_last_wall_ms: Some(now),
                lease_last_mono: Some(Instant::now()),
            });
            let view = slot_view(inner.slots.last().expect("just pushed"), now);
            (view, spawned)
        };

        if let Some((proc, stderr)) = spawn {
            self.spawn_quick_threads(view.id.clone(), endpoint, proc, stderr);
        }
        Ok(view)
    }

    /// Creates the pending approval, waits for the GUI answer, and reports a
    /// domain error if the publication must not proceed.
    fn await_target_approval(
        &self,
        inflight_id: u64,
        integration: &Integration,
        endpoint: Endpoint,
        identity: TargetIdentity,
        kind: ApprovalKind,
        waiter: &Arc<ApprovalWaiter>,
    ) -> Option<AiError> {
        let approval_id;
        let timeout_ms;
        {
            let mut inner = lock(&self.inner);
            let id = format!("appr-{}", inner.ai.next_approval);
            inner.ai.next_approval += 1;
            let now = now_ms();
            timeout_ms = inner.ai.approval_timeout_ms;
            approval_id = id.clone();
            inner.ai.approvals.push(PendingApproval {
                id: id.clone(),
                inflight_id,
                integration_id: integration.id.clone(),
                integration_name: integration.name.clone(),
                endpoint,
                identity,
                kind,
                requested_at_ms: now,
                expires_at_ms: now + timeout_ms,
                waiter: waiter.clone(),
            });
            if let Some(inflight) = inner.ai.inflight.iter_mut().find(|i| i.id == inflight_id) {
                inflight.approval_id = Some(id);
            }
        }
        let outcome = waiter.wait(Duration::from_millis(timeout_ms.saturating_add(2_000)));
        {
            let mut inner = lock(&self.inner);
            inner.ai.approvals.retain(|a| a.id != approval_id);
            if let Some(inflight) = inner.ai.inflight.iter_mut().find(|i| i.id == inflight_id) {
                inflight.approval_id = None;
            }
        }
        let target = endpoint.display();
        match outcome {
            Some(ApprovalOutcome::AllowOnce) | Some(ApprovalOutcome::AllowAlways) => {
                // Side effects (allowed list, renewal clearing) were applied
                // when the GUI answered.
                None
            }
            Some(ApprovalOutcome::Decline) => {
                let (code, message) = match kind {
                    ApprovalKind::Renewal => (
                        codes::TARGET_NOT_ALLOWED,
                        format!(
                            "The renewal for {target} was declined. The user can approve it in Evofast Tunnel."
                        ),
                    ),
                    ApprovalKind::StoppedByUser => (
                        codes::TARGET_NOT_ALLOWED,
                        format!(
                            "The user stopped the previous tunnel for {target} and declined publishing again."
                        ),
                    ),
                    ApprovalKind::IdentityChanged => (
                        codes::TARGET_CHANGED,
                        format!("A different app now owns {target} and publishing it was declined."),
                    ),
                    ApprovalKind::NewTarget => (
                        codes::TARGET_NOT_ALLOWED,
                        format!(
                            "Publishing {target} was declined. The user can allow this app in Evofast Tunnel."
                        ),
                    ),
                };
                Some(AiError::new(code, message))
            }
            Some(ApprovalOutcome::Cancelled(reason)) => Some(AiError::not_authorized(
                if reason.is_empty() {
                    "The publication was cancelled.".to_owned()
                } else {
                    reason
                },
            )),
            None => Some(AiError::target_not_allowed(format!(
                "Approval for {target} expired. Ask again to retry."
            ))),
        }
    }

    // ------------------------------------------------------------------
    // View for the GUI
    // ------------------------------------------------------------------

    /// Builds the AI view, pruning stale rows.
    pub fn ai_view(&self) -> AiView {
        let mut inner = lock(&self.inner);
        let now = now_ms();
        for p in &mut inner.ai.pending_pairings {
            if p.status == PairingStatus::Pending && p.expires_at_ms <= now {
                p.status = PairingStatus::Expired;
            }
        }
        inner
            .ai
            .pending_pairings
            .retain(|p| p.status == PairingStatus::Pending && p.expires_at_ms > now);
        prune_audit(&mut inner.ai.audit, now);
        let integrations: Vec<IntegrationView> = inner
            .ai
            .integrations
            .iter()
            .map(|i| {
                let active = inner
                    .slots
                    .iter()
                    .filter(|s| {
                        s.info
                            .ai
                            .as_ref()
                            .map(|ai| ai.integration_id == i.id)
                            .unwrap_or(false)
                            && is_publication_active(&s.info.phase)
                    })
                    .count() as u32;
                IntegrationView {
                    id: i.id.clone(),
                    name: i.name.clone(),
                    scope: i.scope.as_str().to_owned(),
                    status: if i.revoked { "revoked" } else { "connected" }.to_owned(),
                    created_at_ms: i.created_at_ms,
                    last_activity_at_ms: i.last_activity_at_ms,
                    allowed_apps: i
                        .allowed_apps
                        .iter()
                        .map(|a| AllowedAppView {
                            target: a.endpoint.display(),
                            app_name: file_name(&a.image_path),
                        })
                        .collect(),
                    active_tunnels: active,
                }
            })
            .collect();
        let pending_pairings: Vec<PendingPairingView> = inner
            .ai
            .pending_pairings
            .iter()
            .filter(|p| p.status == PairingStatus::Pending && p.expires_at_ms > now)
            .map(pairing_view)
            .collect();
        let pending_approvals: Vec<PendingApprovalView> = inner
            .ai
            .approvals
            .iter()
            .filter(|a| a.expires_at_ms > now)
            .map(|a| PendingApprovalView {
                id: a.id.clone(),
                integration_id: a.integration_id.clone(),
                integration_name: a.integration_name.clone(),
                target: a.endpoint.display(),
                port: a.endpoint.port as u32,
                app_name: file_name(&a.identity.image_path),
                kind: a.kind.as_str().to_owned(),
                requested_at_ms: a.requested_at_ms,
                expires_at_ms: a.expires_at_ms,
            })
            .collect();
        let renewals: Vec<RenewalView> = inner
            .ai
            .renewals
            .iter()
            .map(|r| RenewalView {
                integration_id: r.integration_id.clone(),
                integration_name: integration_name_locked(&inner, &r.integration_id),
                target: r.endpoint.display(),
                port: r.endpoint.port as u32,
                expired_at_ms: r.expired_at_ms,
            })
            .collect();
        let audit: Vec<AuditView> = inner
            .ai
            .audit
            .iter()
            .rev()
            .map(|e| AuditView {
                id: e.id,
                at_ms: e.at_ms,
                integration_name: e.integration_name.clone(),
                action: e.action.clone(),
                target: e.target.clone(),
                result: e.result.clone(),
                reason: e.reason.clone(),
            })
            .collect();
        AiView {
            management: inner.ai.management.as_str().to_owned(),
            integrations,
            pending_pairings,
            pending_approvals,
            renewals,
            audit,
        }
    }
}

/// Builds the GUI view from a pending pairing.
fn pairing_view(p: &PendingPairing) -> PendingPairingView {
    PendingPairingView {
        id: p.id.clone(),
        client_label: p.client_label.clone(),
        client_version: p.client_version.clone(),
        requested_at_ms: p.requested_at_ms,
        expires_at_ms: p.expires_at_ms,
    }
}

/// What the binding reads for AI status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiView {
    pub management: String,
    pub integrations: Vec<IntegrationView>,
    pub pending_pairings: Vec<PendingPairingView>,
    pub pending_approvals: Vec<PendingApprovalView>,
    pub renewals: Vec<RenewalView>,
    pub audit: Vec<AuditView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationView {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub status: String,
    pub created_at_ms: u64,
    pub last_activity_at_ms: u64,
    pub allowed_apps: Vec<AllowedAppView>,
    pub active_tunnels: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedAppView {
    pub target: String,
    pub app_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPairingView {
    pub id: String,
    pub client_label: String,
    pub client_version: String,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalView {
    pub id: String,
    pub integration_id: String,
    pub integration_name: String,
    pub target: String,
    pub port: u32,
    pub app_name: String,
    pub kind: String,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalView {
    pub integration_id: String,
    pub integration_name: String,
    pub target: String,
    pub port: u32,
    pub expired_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditView {
    pub id: u64,
    pub at_ms: u64,
    pub integration_name: String,
    pub action: String,
    pub target: Option<String>,
    pub result: String,
    pub reason: Option<String>,
}

/// The result of polling a pairing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingStatusView {
    pub status: String,
    pub integration_id: Option<String>,
    pub integration_name: Option<String>,
    pub scope: Option<String>,
}

/// Tunnel view returned by the AI tools. URL is present only when Live;
/// unverified routes are `pending` with the tunnel id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiTunnelView {
    pub id: String,
    pub status: String,
    pub target: String,
    pub port: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

fn status_name(phase: &TunnelPhase) -> &'static str {
    match phase {
        TunnelPhase::Starting | TunnelPhase::Verifying | TunnelPhase::PendingVerification => {
            "pending"
        }
        TunnelPhase::Live => "live",
        TunnelPhase::Suspended => "suspended",
        TunnelPhase::ReviewRequired => "reviewRequired",
        TunnelPhase::ConfigurationChanged => "configurationChanged",
        TunnelPhase::TokenNeeded => "tokenNeeded",
        TunnelPhase::RenewalRequired => "renewalRequired",
        TunnelPhase::Stopped => "stopped",
        TunnelPhase::Failed => "failed",
    }
}

fn slot_view(slot: &Slot, now: u64) -> AiTunnelView {
    let active = is_publication_active(&slot.info.phase);
    let expires_at_ms = if active {
        slot.lease_remaining_ms.map(|rem| now.saturating_add(rem))
    } else {
        None
    };
    let url = if slot.info.phase == TunnelPhase::Live {
        slot.info.url.clone()
    } else {
        None
    };
    AiTunnelView {
        id: slot.info.id.clone(),
        status: status_name(&slot.info.phase).to_owned(),
        target: slot.info.endpoint.display(),
        port: slot.info.endpoint.port as u32,
        url,
        expires_at_ms,
        message: slot.info.message.clone(),
    }
}

fn slot_view_json(slot: &Slot, now: u64) -> Value {
    serde_json::to_value(slot_view(slot, now)).unwrap_or(Value::Null)
}

fn is_publication_active(phase: &TunnelPhase) -> bool {
    matches!(
        phase,
        TunnelPhase::Starting
            | TunnelPhase::Verifying
            | TunnelPhase::PendingVerification
            | TunnelPhase::Live
            | TunnelPhase::Suspended
    )
}

fn audit_target(tool: &str, arguments: &Value) -> Option<String> {
    match tool {
        "create_tunnel" => arguments
            .get("target")
            .and_then(Value::as_str)
            .map(str::to_owned),
        "get_tunnel_status" | "stop_tunnel" => arguments
            .get("tunnel_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    }
}

fn wait_for_inflight(result: InflightResult, timeout: Duration) -> Result<AiTunnelView, AiError> {
    let deadline = Instant::now() + timeout;
    let (mutex, cv) = &*result;
    let mut guard = lock(mutex);
    loop {
        if let Some(value) = guard.clone() {
            return value;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(AiError::new(
                codes::NOT_AUTHORIZED,
                "The publication was cancelled.",
            ));
        }
        let (next, _) = cv
            .wait_timeout(guard, deadline - now)
            .unwrap_or_else(|p| p.into_inner());
        guard = next;
    }
}

/// Marks an in-flight operation complete and wakes joined waiters.
fn complete_inflight_locked(inner: &mut Inner, inflight_id: u64, value: Result<AiTunnelView, AiError>) {
    let Some(index) = inner.ai.inflight.iter().position(|i| i.id == inflight_id) else {
        return;
    };
    let inflight = inner.ai.inflight.remove(index);
    if let Some(approval_id) = &inflight.approval_id {
        inner.ai.approvals.retain(|a| &a.id != approval_id);
    }
    let (mutex, cv) = &*inflight.result;
    *lock(mutex) = Some(value);
    cv.notify_all();
}

/// A bridge connection closed before its operation finished: cancel the
/// publication when no requester remains. Returns connectors to terminate.
pub(crate) fn cancel_connection_locked(inner: &mut Inner, conn_id: u64) -> Vec<crate::core::SharedProc> {
    let mut procs = Vec::new();
    let mut cancelled = Vec::new();
    let mut ids = Vec::new();
    let _ = &mut procs;
    for inflight in &mut inner.ai.inflight {
        inflight.conns.retain(|c| *c != conn_id);
        if inflight.conns.is_empty() {
            ids.push(inflight.id);
        }
    }
    for id in ids {
        if let Some(index) = inner.ai.inflight.iter().position(|i| i.id == id) {
            let inflight = inner.ai.inflight.remove(index);
            if let Some(approval_id) = &inflight.approval_id {
                inner.ai.approvals.retain(|a| &a.id != approval_id);
            }
            inflight.waiter.resolve(ApprovalOutcome::Cancelled(
                "The bridge disconnected before the operation completed.".to_owned(),
            ));
            let (mutex, cv) = &*inflight.result;
            *lock(mutex) = Some(Err(AiError::not_authorized(
                "The bridge disconnected before the operation completed.",
            )));
            cv.notify_all();
            cancelled.push(inflight.integration_id.clone());
        }
    }
    for integration_id in cancelled {
        let name = integration_name_locked(inner, &integration_id);
        audit_locked(
            inner,
            Some(&integration_id),
            &name,
            "operation",
            None,
            "info",
            Some("cancelled: bridge disconnected"),
        );
    }
    let _ = &mut procs;
    procs
}

/// Cancels every in-flight AI publication (management off or Stop all).
fn cancel_all_inflight_locked(inner: &mut Inner, reason: &str) -> usize {
    let inflight: Vec<InflightCreate> = inner.ai.inflight.drain(..).collect();
    let count = inflight.len();
    for item in &inflight {
        item.waiter.resolve(ApprovalOutcome::Cancelled(reason.to_owned()));
        let (mutex, cv) = &*item.result;
        *lock(mutex) = Some(Err(AiError::not_authorized(reason)));
        cv.notify_all();
    }
    inner.ai.approvals.clear();
    count
}

/// Cancels in-flight work owned by one integration (revoke).
fn cancel_integration_inflight_locked(
    inner: &mut Inner,
    integration_id: &str,
    reason: &str,
) -> usize {
    let mut remaining = Vec::new();
    let mut count = 0;
    for item in inner.ai.inflight.drain(..) {
        if item.integration_id == integration_id {
            count += 1;
            item.waiter.resolve(ApprovalOutcome::Cancelled(reason.to_owned()));
            let (mutex, cv) = &*item.result;
            *lock(mutex) = Some(Err(AiError::not_authorized(reason)));
            cv.notify_all();
        } else {
            remaining.push(item);
        }
    }
    inner.ai.inflight = remaining;
    inner.ai.approvals.retain(|a| a.integration_id != integration_id);
    count
}

/// Stops every AI tunnel (emergency off). Returns the connectors to terminate.
fn stop_ai_tunnels_locked(inner: &mut Inner, reason: &str) -> Vec<crate::core::SharedProc> {
    let mut procs = Vec::new();
    let mut entries = Vec::new();
    for slot in &mut inner.slots {
        let Some(ai) = slot.info.ai.clone() else {
            continue;
        };
        if matches!(
            slot.info.phase,
            TunnelPhase::Stopped | TunnelPhase::Failed | TunnelPhase::TokenNeeded
        ) {
            continue;
        }
        stop_slot_locked(slot);
        slot.info.message = Some(reason.to_owned());
        if let Some(proc) = slot.proc.take() {
            procs.push(proc);
        }
        entries.push((ai.integration_id, ai.integration_name, slot.info.endpoint.display()));
    }
    for (id, name, target) in entries {
        audit_locked(
            inner,
            Some(&id),
            &name,
            "autoStop",
            Some(&target),
            "info",
            Some(reason),
        );
    }
    procs
}

fn stop_slot_locked(slot: &mut Slot) {
    slot.stopping = true;
    slot.info.phase = TunnelPhase::Stopped;
    slot.info.message = None;
    slot.suspended_since = None;
    slot.lease_remaining_ms = None;
    slot.lease_last_wall_ms = None;
    slot.lease_last_mono = None;
    slot.info.ai_expires_at_ms = None;
}

/// Stops every tunnel slot (Stop all). Returns connectors and the count.
pub(crate) fn stop_all_tunnels_locked(
    inner: &mut Inner,
    actor: StopActor,
) -> (Vec<crate::core::SharedProc>, usize) {
    let mut procs = Vec::new();
    let mut count = 0;
    let mut entries = Vec::new();
    for slot in &mut inner.slots {
        if matches!(
            slot.info.phase,
            TunnelPhase::Stopped
                | TunnelPhase::Failed
                | TunnelPhase::TokenNeeded
                | TunnelPhase::RenewalRequired
        ) {
            continue;
        }
        let was_publication = is_publication_active(&slot.info.phase);
        if let Some(ai) = slot.info.ai.clone() {
            if actor == StopActor::User && was_publication {
                push_entry(&mut inner.ai.reapproval, &ai.integration_id, slot.info.endpoint);
            }
            entries.push((
                ai.integration_id,
                ai.integration_name,
                slot.info.endpoint.display(),
                was_publication,
            ));
        }
        if slot.proc.is_some() {
            count += 1;
        }
        stop_slot_locked(slot);
        if let Some(proc) = slot.proc.take() {
            procs.push(proc);
        }
    }
    for (id, name, target, was_publication) in entries {
        if was_publication {
            audit_locked(
                inner,
                Some(&id),
                &name,
                "stop",
                Some(&target),
                "info",
                Some(match actor {
                    StopActor::User => "stopped by user",
                    StopActor::Ai => "stopped by AI",
                    StopActor::System => "stopped by app",
                }),
            );
        }
    }
    (procs, count)
}

pub(crate) fn terminate_procs(procs: Vec<crate::core::SharedProc>) {
    for proc in procs {
        if let Ok(mut p) = proc.lock() {
            let _ = p.terminate();
        }
    }
}

/// Called under the core lock when an AI tunnel stops by user or system: a
/// user stop of an AI tunnel obliges a fresh approval for that integration and
/// target. AI stops and shutdown do not.
pub(crate) fn record_stop_locked(
    inner: &mut Inner,
    ai: &AiTunnelInfo,
    endpoint: Endpoint,
    actor: StopActor,
    was_publication: bool,
) {
    if actor == StopActor::User && was_publication {
        push_entry(&mut inner.ai.reapproval, &ai.integration_id, endpoint);
    }
    if was_publication {
        audit_locked(
            inner,
            Some(&ai.integration_id),
            &ai.integration_name,
            "stop",
            Some(&endpoint.display()),
            "info",
            Some(match actor {
                StopActor::User => "stopped by user",
                StopActor::Ai => "stopped by AI",
                StopActor::System => "stopped by app",
            }),
        );
    }
}

/// Monitor hook: expires an AI tunnel's lease when its one-hour budget runs
/// out. Returns true when the tunnel was expired and monitoring should stop.
pub(crate) fn expire_lease_if_due(engine: &Engine, id: &str) -> bool {
    let renewal_tuple = {
        let mut inner = lock(&engine.inner);
        let Some(slot) = inner.slots.iter_mut().find(|s| s.info.id == id) else {
            return true;
        };
        if !is_publication_active(&slot.info.phase) {
            return matches!(
                slot.info.phase,
                TunnelPhase::Stopped
                    | TunnelPhase::Failed
                    | TunnelPhase::RenewalRequired
            ) || slot.lease_remaining_ms.is_none();
        }
        let Some(remaining) = slot.lease_remaining_ms else {
            return false;
        };
        let now_wall = now_ms();
        let now_mono = Instant::now();
        let wall_delta = slot
            .lease_last_wall_ms
            .map(|last| now_wall.saturating_sub(last))
            .unwrap_or(0);
        let mono_delta = slot
            .lease_last_mono
            .map(|last| now_mono.duration_since(last).as_millis() as u64)
            .unwrap_or(0);
        // Real time counts, including sleep; a clock rollback cannot extend.
        let elapsed = wall_delta.max(mono_delta);
        slot.lease_last_wall_ms = Some(now_wall);
        slot.lease_last_mono = Some(now_mono);
        if elapsed < remaining {
            slot.lease_remaining_ms = Some(remaining - elapsed);
            return false;
        }
        slot.lease_remaining_ms = None;
        slot.lease_last_wall_ms = None;
        slot.lease_last_mono = None;
        slot.info.ai_expires_at_ms = None;
        slot.stopping = true;
        slot.info.phase = TunnelPhase::RenewalRequired;
        slot.info.message = Some(
            "AI publication lease expired. Approve renewal in Evofast Tunnel to publish again."
                .to_owned(),
        );
        let ai_owner = slot.info.ai.clone();
        let endpoint = slot.info.endpoint;
        let renewal = ai_owner.as_ref().map(|ai| Renewal {
            integration_id: ai.integration_id.clone(),
            endpoint,
            expired_at_ms: now_wall,
        });
        (slot.proc.take(), ai_owner, endpoint, renewal)
    };
    let (proc, ai_owner, endpoint, renewal) = renewal_tuple;
    if let Some(proc) = proc {
        if let Ok(mut p) = proc.lock() {
            let _ = p.terminate();
        }
    }
    if let Some(renewal) = renewal {
        let mut inner = lock(&engine.inner);
        if !inner.ai.renewals.iter().any(|r| {
            r.integration_id == renewal.integration_id
                && same_target(&r.endpoint, &renewal.endpoint)
        }) {
            inner.ai.renewals.push(renewal);
        }
    }
    if let Some(ai) = ai_owner {
        let mut inner = lock(&engine.inner);
        audit_locked(
            &mut inner,
            Some(&ai.integration_id),
            &ai.integration_name,
            "leaseExpired",
            Some(&endpoint.display()),
            "info",
            Some("renewal required"),
        );
    }
    true
}

fn integration_name_locked(inner: &Inner, integration_id: &str) -> String {
    inner
        .ai
        .integrations
        .iter()
        .find(|i| i.id == integration_id)
        .map(|i| i.name.clone())
        .unwrap_or_default()
}

fn display_name(label: &str, version: &str) -> String {
    if version.is_empty() {
        label.to_owned()
    } else {
        format!("{label} {version}")
    }
}

/// File-name-safe slug for a client label, identical in the bridge. Two MCP
/// clients with different labels keep separate registration pointers.
pub fn pointer_slug(label: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in label.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-').to_owned();
    if slug.is_empty() {
        "mcp-client".to_owned()
    } else {
        slug
    }
}

fn sanitize_label(label: &str) -> String {
    let cleaned: String = label
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '/'))
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "MCP client".to_owned()
    } else {
        cleaned
    }
}

fn file_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_owned())
}

fn generate_token() -> Result<String, String> {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| "system random unavailable".to_owned())?;
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Used by the monitor tests; keeps the constant visible to the crate.
pub fn audit_limits() -> (usize, u64) {
    (AUDIT_MAX_ENTRIES, AUDIT_MAX_AGE_MS)
}

/// Ensures imported `thread` stays linked for worker helpers in this module.
#[allow(dead_code)]
fn _thread_marker() {
    let _ = thread::current();
}
