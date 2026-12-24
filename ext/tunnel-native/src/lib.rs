//! NSH binding for Evofast Tunnel. Business logic (supervision, target
//! identity, engine, discovery, Cloudflare provisioning, tunnel state) lives
//! in `tunnel-core`; this crate only exposes it to TSX and keeps the UI
//! snapshot in sync. Secrets never cross this boundary: the Cloudflare API
//! token is collected by a native OS dialog in Rust and stored in the OS
//! keychain.

use std::sync::LazyLock;
use std::time::Duration;

use nsh_core::prelude::*;
/// The app's persistent data directory. Development builds use a sibling
/// `<dir>-dev` so they never share preferences, profiles, or the recovery
/// journal with an installed release.
fn app_data_dir() -> Option<std::path::PathBuf> {
    let dir = nsh_core::data_dir()?;
    if cfg!(debug_assertions) {
        let name = dir.file_name()?.to_string_lossy().into_owned();
        Some(dir.with_file_name(format!("{name}-dev")))
    } else {
        Some(dir)
    }
}

use tunnel_core::ai::{AiScope, ApprovalDecision};
use tunnel_core::endpoint::parse_endpoint;
use tunnel_core::journal::Operation;
use tunnel_core::{Endpoint, Engine, TunnelKind, TunnelPhase};

/// The engine for this process, initialized once on first use.
fn engine() -> &'static Engine {
    static ENGINE: LazyLock<Engine> = LazyLock::new(|| Engine::new(app_data_dir()));
    &ENGINE
}

/// One tunnel as the UI shows it.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct TunnelView {
    /// Stable tunnel id.
    pub id: String,
    /// `quick` or `named`.
    pub kind: String,
    /// The loopback port being published.
    pub port: u32,
    /// The local endpoint as shown: `localhost:5173` or `[::1]:5173`.
    pub target: String,
    /// The public URL once the engine provides one.
    pub url: Option<String>,
    /// One of `starting`, `verifying`, `pendingVerification`, `live`,
    /// `suspended`, `reviewRequired`, `configurationChanged`, `tokenNeeded`,
    /// `stopped`, `failed`.
    pub phase: String,
    /// Why the tunnel needs attention, when it does.
    pub message: Option<String>,
    /// Name of the AI integration that created this tunnel.
    pub ai_integration: Option<String>,
    /// Integration id, for copy-free commands.
    pub ai_integration_id: Option<String>,
    /// Unix ms when the AI publication lease ends.
    pub ai_expires_at_ms: Option<u64>,
    /// Published with Cloudflare email OTP restriction.
    pub email_restricted: bool,
}

fn view(info: tunnel_core::TunnelInfo) -> TunnelView {
    let kind = match info.kind {
        TunnelKind::Quick => "quick",
        TunnelKind::Named => "named",
    };
    let phase = match info.phase {
        TunnelPhase::Starting => "starting",
        TunnelPhase::Verifying => "verifying",
        TunnelPhase::PendingVerification => "pendingVerification",
        TunnelPhase::Live => "live",
        TunnelPhase::Suspended => "suspended",
        TunnelPhase::ReviewRequired => "reviewRequired",
        TunnelPhase::ConfigurationChanged => "configurationChanged",
        TunnelPhase::TokenNeeded => "tokenNeeded",
        TunnelPhase::RenewalRequired => "renewalRequired",
        TunnelPhase::Stopped => "stopped",
        TunnelPhase::Failed => "failed",
    };
    let (ai_integration, ai_integration_id) = match info.ai {
        Some(ai) => (Some(ai.integration_name), Some(ai.integration_id)),
        None => (None, None),
    };
    TunnelView {
        id: info.id,
        kind: kind.to_owned(),
        port: info.endpoint.port as u32,
        target: info.endpoint.display(),
        url: info.url,
        phase: phase.to_owned(),
        message: info.message,
        ai_integration,
        ai_integration_id,
        ai_expires_at_ms: info.ai_expires_at_ms,
        email_restricted: info.email_restricted,
    }
}

/// A local web app found on a loopback port.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct AppView {
    /// The endpoint as shown: `localhost:5173` or `[::1]:5173`.
    pub target: String,
    /// Loopback port.
    pub port: u32,
    /// Best-effort framework label, when the response gave enough evidence.
    pub framework: Option<String>,
    /// The page's `<title>`, when one was present.
    pub title: Option<String>,
    /// Whether the app answered over HTTPS.
    pub tls: bool,
}

/// A saved quick shortcut or named tunnel profile.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct ProfileView {
    /// Stable profile id.
    pub id: String,
    /// The name the user gave it.
    pub name: String,
    /// The endpoint as shown.
    pub target: String,
    /// Loopback port.
    pub port: u32,
    /// `quick` or `named`.
    pub kind: String,
    /// The public hostname for a named profile.
    pub hostname: Option<String>,
    /// Whether the named profile's connector token is stored locally.
    pub token_ready: bool,
    /// Saved shortcut keeps the email-restricted intent.
    pub email_restricted: bool,
    /// Saved recipient list is readable from the keychain (restricted only).
    pub emails_ready: bool,
}

/// A Cloudflare zone the token can manage.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct ZoneView {
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub account_name: String,
}

/// A Cloudflare zone as the form sees it.
#[derive(Debug, Clone, PartialEq, JsObject)]
pub struct CloudflareView {
    pub connected: bool,
    pub zones: Vec<ZoneView>,
    pub message: Option<String>,
    /// A connection attempt or zone refresh is running in the background.
    pub busy: bool,
}

/// A provisioning or deletion recovery entry waiting for the user.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct OperationView {
    pub id: String,
    /// `provision` or `delete`.
    pub kind: String,
    pub profile_id: String,
    pub display_name: String,
    pub hostname: String,
    /// `inProgress`, `failed`, `needsAttention`, `rolledBack`.
    pub status: String,
    pub error: Option<String>,
    /// Whether remote resources are outstanding.
    pub has_resources: bool,
    /// When the operation began, in Unix milliseconds.
    pub created_at_ms: u64,
}

fn operation_view(op: Operation) -> OperationView {
    let has_resources = op.has_outstanding_resources();
    let kind = match op.kind {
        tunnel_core::journal::OperationKind::Provision => "provision",
        tunnel_core::journal::OperationKind::Delete => "delete",
    };
    let status = match op.status {
        tunnel_core::journal::OperationStatus::InProgress => "inProgress",
        tunnel_core::journal::OperationStatus::Failed => "failed",
        tunnel_core::journal::OperationStatus::NeedsAttention => "needsAttention",
        tunnel_core::journal::OperationStatus::RolledBack => "rolledBack",
        tunnel_core::journal::OperationStatus::Complete => "complete",
    };
    OperationView {
        id: op.id,
        kind: kind.to_owned(),
        profile_id: op.profile_id,
        display_name: op.display_name,
        hostname: op.hostname,
        status: status.to_owned(),
        error: op.error,
        has_resources,
        created_at_ms: op.created_at_ms,
    }
}

/// One paired AI integration.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct IntegrationView {
    pub id: String,
    pub name: String,
    /// `selectedApps` or `allEligible`.
    pub scope: String,
    /// `connected` or `revoked`.
    pub status: String,
    pub created_at_ms: u64,
    pub last_activity_at_ms: u64,
    pub active_tunnels: u32,
    pub allowed_apps: Vec<AllowedAppView>,
}

/// One app an integration may publish without asking again.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct AllowedAppView {
    pub target: String,
    pub app_name: String,
}

/// A pairing request waiting for the user.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct PendingPairingView {
    pub id: String,
    pub client_label: String,
    pub client_version: String,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
}

/// A target approval waiting for the user.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct PendingApprovalView {
    pub id: String,
    pub integration_id: String,
    pub integration_name: String,
    pub target: String,
    pub port: u32,
    pub app_name: String,
    /// `newTarget`, `identityChanged`, `stoppedByUser`, or `renewal`.
    pub kind: String,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
}

/// An expired AI lease waiting for the user's renewal approval.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct RenewalView {
    pub integration_id: String,
    pub integration_name: String,
    pub target: String,
    pub port: u32,
    pub expired_at_ms: u64,
}

/// One local AI activity history entry.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct AuditView {
    pub id: u64,
    pub at_ms: u64,
    pub integration_name: String,
    pub action: String,
    pub target: Option<String>,
    pub result: String,
    pub reason: Option<String>,
}

/// AI management state, integrations, replies, and activity history.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct AiView {
    /// `off`, `enabled`, or `paused`.
    pub management: String,
    pub integrations: Vec<IntegrationView>,
    pub pending_pairings: Vec<PendingPairingView>,
    pub pending_approvals: Vec<PendingApprovalView>,
    pub renewals: Vec<RenewalView>,
    pub audit: Vec<AuditView>,
}

/// Absolute path of the bridge executable and the connection self-test result.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct BridgeInfo {
    pub path: Option<String>,
    /// A connection self-test is running.
    pub testing: bool,
    pub test_ok: bool,
    pub test_message: Option<String>,
}

/// General preferences: launch at login, close to tray, theme, shortcut, and
/// update opt-in. OS calls (login item, shortcut) are made through NSH by the
/// UI; this view mirrors and persists the intended values.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct GeneralView {
    pub launch_at_login: bool,
    pub close_to_tray: bool,
    /// `system`, `light`, or `dark`.
    pub theme: String,
    pub global_shortcut: Option<String>,
    pub update_check_enabled: bool,
    pub last_update_check_ms: u64,
}

/// Diagnostics and About state: versions, connector logs, diagnostic preview.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct DiagnosticsView {
    pub app_version: String,
    pub engine_version: Option<String>,
    pub engine_healthy: bool,
    pub engine_path: Option<String>,
    pub restore_available: bool,
    /// Newest redacted connector log lines, oldest first.
    pub logs: Vec<String>,
    pub log_bytes: u64,
    /// Built on demand by Preview diagnostics; safe to copy.
    pub diagnostics_preview: Option<String>,
    pub engine_message: Option<String>,
    /// A newer release found by the last update check (notification only).
    pub update_available_version: Option<String>,
    pub update_available_url: Option<String>,
    /// The last update check error, when it failed.
    pub update_error: Option<String>,
    /// When the last update check ran, for the Settings outcome message.
    pub last_update_check_ms: u64,
}

/// Everything the main window reads, owned by Rust.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct TunnelState {
    /// Every tunnel this session created, newest first.
    pub tunnels: Vec<TunnelView>,
    /// Local web apps found on loopback.
    pub apps: Vec<AppView>,
    /// Saved quick shortcuts and named profiles.
    pub profiles: Vec<ProfileView>,
    /// Cloudflare connection status and zones.
    pub cloudflare: CloudflareView,
    /// Recovery entries for provisioning or deletion interrupted by a
    /// failure or restart.
    pub operations: Vec<OperationView>,
    /// A named provisioning or deletion operation is running.
    pub provisioning: bool,
    /// The result of the last provisioning or deletion attempt.
    pub provision_message: Option<String>,
    /// AI management, integrations, pending approvals, and activity history.
    pub ai: AiView,
    /// Bridge executable path and last Test connection result.
    pub bridge: BridgeInfo,
    /// General preferences.
    pub general: GeneralView,
    /// About and diagnostics state.
    pub diagnostics: DiagnosticsView,
}

impl Default for CloudflareView {
    fn default() -> Self {
        CloudflareView {
            connected: false,
            zones: Vec::new(),
            message: None,
            busy: false,
        }
    }
}

/// Resolves the bridge executable: env override, packaged layout next to the
/// app, then development build outputs.
fn bridge_path() -> Option<String> {
    if let Ok(path) = std::env::var("EVOFAST_MCP_BRIDGE") {
        if std::path::Path::new(&path).is_file() {
            return Some(path);
        }
        return None;
    }
    let exe_name = if cfg!(windows) {
        "evofast-tunnel-mcp.exe"
    } else {
        "evofast-tunnel-mcp"
    };
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(exe_name));
            candidates.push(dir.join("resources").join(exe_name));
            candidates.push(dir.join("bin").join(exe_name));
            candidates.push(dir.join("nsh").join("resources").join(exe_name));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let mut dir = cwd.as_path();
        for _ in 0..5 {
            candidates.push(dir.join("crates/mcp-bridge/target/release").join(exe_name));
            candidates.push(dir.join("crates/mcp-bridge/target/debug").join(exe_name));
            candidates.push(dir.join("resources").join(exe_name));
            match dir.parent() {
                Some(parent) => dir = parent,
                None => break,
            }
        }
    }
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

/// Whether the poller (and discovery loop) has been started.
#[derive(Debug, Clone, Default, PartialEq)]
struct PollStarted(bool);

/// The last time discovery was requested, to run it at most every few
/// seconds while the UI is visible.
#[derive(Debug, Clone, Default, PartialEq)]
struct LastDiscovery(u64);

fn refresh() {
    let snapshot = engine().snapshot();
    let tunnels: Vec<TunnelView> = snapshot.into_iter().map(view).collect();
    let apps: Vec<AppView> = engine()
        .discovered_apps()
        .into_iter()
        .map(|a| AppView {
            target: a.endpoint.display(),
            port: a.endpoint.port as u32,
            framework: a.framework,
            title: a.title,
            tls: a.endpoint.tls,
        })
        .collect();
    let mut profiles: Vec<ProfileView> = engine()
        .profiles()
        .into_iter()
        .map(|p| {
            let emails_ready = !p.email_restricted || engine().profile_emails_ready(&p.id);
            ProfileView {
                id: p.id,
                name: p.name,
                target: p.endpoint.display(),
                port: p.endpoint.port as u32,
                kind: "quick".into(),
                hostname: None,
                token_ready: true,
                email_restricted: p.email_restricted,
                emails_ready,
            }
        })
        .collect();
    for named in engine().named_profiles() {
        profiles.push(ProfileView {
            id: named.profile.id,
            name: named.profile.name,
            target: named.profile.endpoint.display(),
            port: named.profile.endpoint.port as u32,
            kind: "named".into(),
            hostname: Some(named.profile.hostname),
            token_ready: named.token_ready,
            email_restricted: false,
            emails_ready: true,
        });
    }
    let cf = engine().cloudflare_status();
    let cf_view = CloudflareView {
        connected: cf.connected,
        zones: cf
            .zones
            .into_iter()
            .map(|z| ZoneView {
                id: z.id,
                name: z.name,
                account_id: z.account_id,
                account_name: z.account_name,
            })
            .collect(),
        message: cf.message,
        busy: engine().cf_busy(),
    };
    let operations: Vec<OperationView> = engine().operations().into_iter().map(operation_view).collect();
    let ai = engine().ai_view();
    let ai_view = AiView {
        management: ai.management,
        integrations: ai
            .integrations
            .into_iter()
            .map(|i| IntegrationView {
                id: i.id,
                name: i.name,
                scope: i.scope,
                status: i.status,
                created_at_ms: i.created_at_ms,
                last_activity_at_ms: i.last_activity_at_ms,
                active_tunnels: i.active_tunnels,
                allowed_apps: i
                    .allowed_apps
                    .into_iter()
                    .map(|a| AllowedAppView {
                        target: a.target,
                        app_name: a.app_name,
                    })
                    .collect(),
            })
            .collect(),
        pending_pairings: ai
            .pending_pairings
            .into_iter()
            .map(|p| PendingPairingView {
                id: p.id,
                client_label: p.client_label,
                client_version: p.client_version,
                requested_at_ms: p.requested_at_ms,
                expires_at_ms: p.expires_at_ms,
            })
            .collect(),
        pending_approvals: ai
            .pending_approvals
            .into_iter()
            .map(|a| PendingApprovalView {
                id: a.id,
                integration_id: a.integration_id,
                integration_name: a.integration_name,
                target: a.target,
                port: a.port,
                app_name: a.app_name,
                kind: a.kind,
                requested_at_ms: a.requested_at_ms,
                expires_at_ms: a.expires_at_ms,
            })
            .collect(),
        renewals: ai
            .renewals
            .into_iter()
            .map(|r| RenewalView {
                integration_id: r.integration_id,
                integration_name: r.integration_name,
                target: r.target,
                port: r.port,
                expired_at_ms: r.expired_at_ms,
            })
            .collect(),
        audit: ai
            .audit
            .into_iter()
            .map(|a| AuditView {
                id: a.id,
                at_ms: a.at_ms,
                integration_name: a.integration_name,
                action: a.action,
                target: a.target,
                result: a.result,
                reason: a.reason,
            })
            .collect(),
    };
    let bridge = BridgeInfo {
        path: bridge_path(),
        testing: engine().bridge_testing(),
        test_ok: engine().bridge_test_ok(),
        test_message: engine().bridge_test_message(),
    };
    let general = GeneralView {
        launch_at_login: engine().launch_at_login(),
        close_to_tray: engine().close_to_tray(),
        theme: engine().theme(),
        global_shortcut: engine().global_shortcut(),
        update_check_enabled: engine().update_check_enabled(),
        last_update_check_ms: engine().last_update_check_ms(),
    };
    let engine_path = tunnel_core::engine::resolve_engine();
    let diagnostics = DiagnosticsView {
        app_version: String::new(),
        engine_version: engine().engine_version_cached(),
        engine_healthy: engine_path.is_some()
            && engine().engine_version_cached().is_some(),
        engine_path: engine_path.map(|p| p.to_string_lossy().into_owned()),
        restore_available: tunnel_core::engine::restore_available(),
        logs: engine().connector_log(60),
        log_bytes: engine().connector_log_bytes(),
        diagnostics_preview: engine().diagnostics_preview(),
        engine_message: engine().engine_message(),
        update_available_version: engine()
            .update_available()
            .map(|u| u.version),
        update_available_url: engine().update_available().map(|u| u.url),
        update_error: engine().update_error(),
        last_update_check_ms: engine().last_update_check_ms(),
    };
    if let Some(state) = try_global::<TunnelState>() {
        state.set(TunnelState {
            tunnels,
            apps,
            profiles,
            cloudflare: cf_view,
            operations,
            provisioning: engine().provisioning_busy(),
            provision_message: engine().ui_message(),
            ai: ai_view,
            bridge,
            general,
            diagnostics,
        });
    }
}

/// Tricks discovery into running again only when it is due and the app is
/// in the foreground or visible (not hidden to the tray).
fn maybe_refresh_discovery() {
    if matches!(lifecycle(), nsh_core::platform::Lifecycle::Background) {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let last = global::<LastDiscovery>();
    if now.saturating_sub(last.get_untracked().0) >= 4000 {
        last.set(LastDiscovery(now));
        engine().refresh_apps();
    }
}

/// Tunnel commands and state. The desktop UI imports this as `Tunnel`.
#[module]
#[derive(Debug)]
pub struct Tunnel;

#[module]
impl Tunnel {
    /// The live snapshot of tunnels, discovered apps, saved profiles, and
    /// Cloudflare status. Starts a 250 ms poller once so changes from worker
    /// threads reach the UI.
    pub fn snapshot(_cx: &mut ModuleCx) -> Signal<TunnelState> {
        let state = global::<TunnelState>();
        let started = global::<PollStarted>();
        if !started.get_untracked().0 {
            started.set(PollStarted(true));
            // The desktop app is the state owner; the MCP bridge connects to
            // this native IPC endpoint. Failure leaves manual tunnels working.
            let pipe_name = std::env::var("EVOFAST_TUNNEL_PIPE")
                .unwrap_or_else(|_| tunnel_core::ipc::default_pipe_name());
            let _ = tunnel_core::ipc::serve(engine().clone(), &pipe_name);
            refresh();
            set_interval(Duration::from_millis(250), refresh);
            set_interval(Duration::from_millis(1000), maybe_refresh_discovery);
            engine().refresh_apps();
        }
        state
    }

    /// Publishes the loopback app at `port` with a public quick tunnel.
    pub fn start_quick(port: u32) -> Result<String, String> {
        let port = u16::try_from(port).map_err(|_| "Enter a port between 1 and 65535.".to_owned())?;
        let id = engine().start_quick(Endpoint::v4(port))?;
        refresh();
        Ok(id)
    }

    /// Validates and normalizes a recipient email list for a restricted
    /// quick tunnel. Throws with an actionable message on invalid input.
    pub fn validate_mails(input: String) -> Result<Vec<String>, String> {
        tunnel_core::mail::parse_allowed_mails(&input)
    }

    /// Publishes the loopback app at `port` restricted to the given Cloudflare
    /// email OTP rules (comma or newline separated). Empty input is refused,
    /// never downgraded to a public link.
    pub fn start_quick_mail(port: u32, emails: String) -> Result<String, String> {
        let port = u16::try_from(port).map_err(|_| "Enter a port between 1 and 65535.".to_owned())?;
        let rules = tunnel_core::mail::parse_allowed_mails(&emails)?;
        let id = engine().start_quick_with_mail(Endpoint::v4(port), rules)?;
        refresh();
        Ok(id)
    }

    /// Checks that whatever the user typed names a running local app and
    /// the engine is available, before consent is asked.
    pub fn validate_target(input: String) -> Result<(), String> {
        let endpoint = parse_endpoint(&input)?;
        engine().validate_quick(endpoint)
    }

    /// Checks a saved profile's app is still running on its endpoint.
    pub fn validate_profile(id: String) -> Result<(), String> {
        let endpoint = engine()
            .profiles()
            .into_iter()
            .find(|p| p.id == id)
            .map(|p| p.endpoint)
            .or_else(|| {
                engine()
                    .named_profiles()
                    .into_iter()
                    .find(|p| p.profile.id == id)
                    .map(|p| p.profile.endpoint)
            })
            .ok_or_else(|| "That profile no longer exists.".to_owned())?;
        engine().validate_quick(endpoint)
    }

    /// Publishes whatever the user typed: a port, `localhost:port`,
    /// `127.0.0.1:port`, or `[::1]:port`.
    pub fn start_target(input: String) -> Result<String, String> {
        let endpoint = parse_endpoint(&input)?;
        let id = engine().start_quick(endpoint)?;
        refresh();
        Ok(id)
    }

    /// Publishes the typed loopback app restricted to the given email rules.
    pub fn start_target_mail(input: String, emails: String) -> Result<String, String> {
        let endpoint = parse_endpoint(&input)?;
        let rules = tunnel_core::mail::parse_allowed_mails(&emails)?;
        let id = engine().start_quick_with_mail(endpoint, rules)?;
        refresh();
        Ok(id)
    }

    /// Starts a saved quick profile (fresh URL) or a named profile (connector).
    pub fn start_profile(id: String) -> Result<String, String> {
        let tunnel_id = engine().start_profile(&id)?;
        refresh();
        Ok(tunnel_id)
    }

    /// Saves the endpoint the user typed as a named quick shortcut.
    pub fn save_profile(name: String, input: String) -> Result<String, String> {
        let endpoint = parse_endpoint(&input)?;
        let profile = engine().save_profile(&name, endpoint)?;
        refresh();
        Ok(profile.id)
    }

    /// Saves a quick shortcut; with `emails` non-empty, the profile opts in to
    /// email restriction and stores the list in the OS keychain only.
    pub fn save_profile_mail(
        name: String,
        input: String,
        emails: String,
    ) -> Result<String, String> {
        let endpoint = parse_endpoint(&input)?;
        let rules = if emails.trim().is_empty() {
            None
        } else {
            Some(tunnel_core::mail::parse_allowed_mails(&emails)?)
        };
        let profile = engine().save_profile_with_mail(&name, endpoint, rules.as_deref())?;
        refresh();
        Ok(profile.id)
    }

    /// Re-enters the recipient list for a saved restricted profile.
    pub fn set_profile_emails(id: String, emails: String) -> Result<(), String> {
        let result = engine().set_profile_emails(&id, &emails);
        refresh();
        result
    }

    /// Removes a saved profile's recipient list (keeps the restricted intent).
    pub fn clear_profile_emails(id: String) -> Result<(), String> {
        let result = engine().clear_profile_emails(&id);
        refresh();
        result
    }

    /// Removes a saved profile. A named profile keeps its Cloudflare resources;
    /// an active tunnel it started keeps running until stopped.
    pub fn delete_profile(id: String) -> Result<(), String> {
        let result = if id.starts_with("named-") {
            engine().remove_named(&id)
        } else {
            engine().delete_profile(&id)
        };
        refresh();
        result
    }

    /// Opens the OS credential dialog and connects Cloudflare. The token is
    /// never returned to TSX; the dialog runs on a worker thread.
    pub fn connect_cloudflare() {
        if engine().cf_busy() {
            return;
        }
        engine().set_cf_busy(true);
        engine().set_ui_message(None);
        refresh();
        std::thread::spawn(|| {
            let result = engine().connect_cloudflare();
            engine().set_cf_busy(false);
            match result {
                Ok(()) => engine().set_ui_message(None),
                Err(message) => engine().set_ui_message(Some(message)),
            }
        });
    }

    /// Removes the Cloudflare token and tunnel tokens from the keychain and
    /// stops named connectors. Profiles and remote resources are kept.
    pub fn disconnect_cloudflare() -> Result<(), String> {
        let result = engine().disconnect_cloudflare();
        refresh();
        result
    }

    /// Reloads the zone list from Cloudflare.
    pub fn refresh_cloudflare() {
        if engine().cf_busy() {
            return;
        }
        engine().set_cf_busy(true);
        engine().set_ui_message(None);
        refresh();
        std::thread::spawn(|| {
            engine().refresh_cloudflare();
            engine().set_cf_busy(false);
        });
    }

    /// Validates a custom-domain form before any remote mutation. Returns the
    /// full hostname.
    pub fn validate_named(zone_id: String, subdomain: String, input: String) -> Result<String, String> {
        let endpoint = parse_endpoint(&input)?;
        let (_, hostname) = engine().validate_named_input(&zone_id, &subdomain, endpoint)?;
        Ok(hostname)
    }

    /// Starts provisioning a named tunnel in the background. Progress and the
    /// outcome appear in the snapshot (`provisioning`, `provisionMessage`,
    /// `operations`, `profiles`).
    pub fn provision_named(
        zone_id: String,
        subdomain: String,
        name: String,
        input: String,
    ) -> Result<(), String> {
        if engine().provisioning_busy() {
            return Err("A setup is already running.".into());
        }
        let endpoint = parse_endpoint(&input)?;
        // Validate synchronously so obvious form errors show at once.
        engine().validate_named_input(&zone_id, &subdomain, endpoint)?;
        if name.trim().is_empty() {
            return Err("Enter a profile name.".into());
        }
        engine().set_provisioning_busy(true);
        engine().set_ui_message(None);
        refresh();
        std::thread::spawn(move || {
            let result = engine().provision_named(&zone_id, &subdomain, &name, endpoint);
            engine().set_provisioning_busy(false);
            match result {
                Ok(_) => engine().set_ui_message(Some("Custom domain is ready.".into())),
                Err(message) => engine().set_ui_message(Some(message)),
            }
        });
        Ok(())
    }

    /// Deletes a named profile and its Cloudflare resources in the background.
    pub fn delete_named_permanently(profile_id: String) -> Result<(), String> {
        if engine().provisioning_busy() {
            return Err("A setup or cleanup is already running.".into());
        }
        engine().set_provisioning_busy(true);
        engine().set_ui_message(None);
        refresh();
        std::thread::spawn(move || {
            let result = engine().delete_named_permanently(&profile_id);
            engine().set_provisioning_busy(false);
            match result {
                Ok(()) => engine().set_ui_message(Some("Custom domain deleted.".into())),
                Err(message) => engine().set_ui_message(Some(message)),
            }
        });
        Ok(())
    }

    /// Resumes an interrupted provisioning or deletion from its journal.
    pub fn recover_operation(id: String) -> Result<(), String> {
        if engine().provisioning_busy() {
            return Err("A setup or cleanup is already running.".into());
        }
        engine().set_provisioning_busy(true);
        engine().set_ui_message(None);
        refresh();
        std::thread::spawn(move || {
            let result = engine().recover_operation(&id);
            engine().set_provisioning_busy(false);
            match result {
                Ok(_) => engine().set_ui_message(Some("Recovery finished.".into())),
                Err(message) => engine().set_ui_message(Some(message)),
            }
        });
        Ok(())
    }

    /// Cleans up remote resources created by an interrupted operation.
    pub fn cleanup_operation(id: String) -> Result<(), String> {
        if engine().provisioning_busy() {
            return Err("A setup or cleanup is already running.".into());
        }
        engine().set_provisioning_busy(true);
        engine().set_ui_message(None);
        refresh();
        std::thread::spawn(move || {
            let result = engine().cleanup_operation(&id);
            engine().set_provisioning_busy(false);
            match result {
                Ok(()) => engine().set_ui_message(Some("Cleanup finished.".into())),
                Err(message) => engine().set_ui_message(Some(message)),
            }
        });
        Ok(())
    }

    /// Retries verification of a named tunnel waiting on DNS or certificate.
    pub fn retry_verify(id: String) -> Result<(), String> {
        let result = engine().retry_verify(&id);
        refresh();
        result
    }

    /// Stops one tunnel.
    pub fn stop(id: String) -> Result<(), String> {
        let result = engine().stop(&id);
        refresh();
        result
    }

    /// The user's Stop all: stops every tunnel, cancels pending AI work, and
    /// holds new AI publications until Resume.
    pub fn stop_all() -> u32 {
        let count = engine().stop_all_by_user();
        refresh();
        count as u32
    }

    /// Stops every active tunnel without touching signals (used on quit,
    /// after the reactive runtime is gone).
    pub fn shutdown() -> u32 {
        engine().stop_all() as u32
    }

    /// Asks for a discovery pass now (the Refresh button).
    pub fn refresh_apps() {
        engine().refresh_apps();
    }

    /// Whether the first-use public exposure notice has been accepted.
    pub fn consent_granted() -> bool {
        engine().has_public_exposure_consent()
    }

    /// Records the user's acceptance of the public exposure notice.
    pub fn give_consent() {
        engine().give_public_exposure_consent();
    }

    /// Whether the bundled tunnel engine can be found.
    pub fn engine_available() -> bool {
        tunnel_core::engine::resolve_engine().is_some()
    }

    // ------------------------------------------------------------------
    // AI integrations
    // ------------------------------------------------------------------

    /// Turns AI management on or performs the emergency stop (off). Turning
    /// it off rejects tool calls, cancels pending work, and stops AI tunnels.
    pub fn set_ai_management(enabled: bool) {
        engine().set_ai_management(enabled);
        refresh();
    }

    /// Lifts the pause set by Stop all.
    pub fn resume_ai() {
        engine().resume_ai();
        refresh();
    }

    /// Answers a pairing request from an agent.
    pub fn resolve_pairing(id: String, allow: bool) -> Result<(), String> {
        let result = engine().resolve_pairing(&id, allow);
        refresh();
        result
    }

    /// Answers a target approval: `allowOnce`, `allowAlways`, or `decline`.
    pub fn resolve_approval(id: String, decision: String) -> Result<(), String> {
        let parsed = ApprovalDecision::from_str(&decision)
            .ok_or_else(|| "Unknown approval decision.".to_owned())?;
        let result = engine().resolve_approval(&id, parsed);
        refresh();
        result
    }

    /// Changes an integration's scope.
    pub fn set_integration_scope(id: String, scope: String) -> Result<(), String> {
        let parsed = AiScope::from_str(&scope).ok_or_else(|| "Unknown scope.".to_owned())?;
        let result = engine().set_integration_scope(&id, parsed);
        refresh();
        result
    }

    /// Removes one allowed app from an integration.
    pub fn remove_allowed_app(id: String, target: String) -> Result<(), String> {
        let endpoint = parse_endpoint(&target)?;
        let result = engine().remove_allowed_app(&id, &endpoint);
        refresh();
        result
    }

    /// Revokes one integration and deletes its credential.
    pub fn revoke_integration(id: String) -> Result<(), String> {
        let result = engine().revoke_integration(&id);
        refresh();
        result
    }

    /// Approves renewal of an expired AI lease for one integration and target.
    pub fn approve_renewal(integration_id: String, target: String) -> Result<(), String> {
        let endpoint = parse_endpoint(&target)?;
        engine().approve_renewal(&integration_id, endpoint);
        refresh();
        Ok(())
    }

    /// Declines renewal of an expired AI lease.
    pub fn decline_renewal(integration_id: String, target: String) -> Result<(), String> {
        let endpoint = parse_endpoint(&target)?;
        engine().decline_renewal(&integration_id, endpoint);
        refresh();
        Ok(())
    }

    /// Extends an active AI tunnel by one hour.
    pub fn extend_ai_tunnel(tunnel_id: String) -> Result<(), String> {
        let result = engine().extend_ai_tunnel(&tunnel_id);
        refresh();
        result
    }

    /// Clears activity history without changing permissions, pause, or expiry.
    pub fn clear_audit() {
        engine().clear_audit();
        refresh();
    }

    /// The absolute path of the MCP bridge executable, when found.
    pub fn bridge_path() -> Option<String> {
        bridge_path()
    }

    /// Spawns the bridge with `--self-test` against the core pipe and records
    /// whether a real bridge-to-core round trip succeeded.
    pub fn test_bridge_connection() {
        let Some(path) = bridge_path() else {
            engine().set_bridge_test(
                false,
                "The MCP bridge executable was not found. Reinstall the app or restore the bridge binary.".into(),
            );
            refresh();
            return;
        };
        let pipe_name = std::env::var("EVOFAST_TUNNEL_PIPE")
            .unwrap_or_else(|_| tunnel_core::ipc::default_pipe_name());
        engine().set_bridge_testing(true);
        refresh();
        std::thread::spawn(move || {
            let output = std::process::Command::new(&path)
                .arg("--self-test")
                .arg(format!("--pipe={pipe_name}"))
                .output();
            match output {
                Ok(out) => {
                    let ok = out.status.success();
                    let text = if ok {
                        String::from_utf8_lossy(&out.stdout).trim().to_owned()
                    } else {
                        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                        if err.is_empty() {
                            "The MCP bridge could not reach Evofast Tunnel.".into()
                        } else {
                            err
                        }
                    };
                    engine().set_bridge_test(ok, text);
                }
                Err(_) => {
                    engine().set_bridge_test(
                        false,
                        "The MCP bridge could not be started. Check the executable path and try again.".into(),
                    );
                }
            }
            refresh();
        });
    }

    // ------------------------------------------------------------------
    // General preferences
    // ------------------------------------------------------------------

    /// Persists the launch-at-login intent. The UI calls
    /// `Application.setLaunchAtLogin` first and reports failure there.
    pub fn set_launch_at_login(enabled: bool) {
        engine().set_launch_at_login(enabled);
        refresh();
    }

    /// Persists close-to-tray behavior.
    pub fn set_close_to_tray(enabled: bool) {
        engine().set_close_to_tray(enabled);
        refresh();
    }

    /// Persists the theme (`system`, `light`, or `dark`).
    pub fn set_theme(theme: String) -> Result<(), String> {
        let result = engine().set_theme(&theme);
        refresh();
        result
    }

    /// Persists the global shortcut after NSH registration succeeded, or
    /// clears it after unregister.
    pub fn set_global_shortcut(shortcut: Option<String>) {
        let shortcut = shortcut.filter(|s| !s.trim().is_empty());
        engine().set_global_shortcut(shortcut);
        refresh();
    }

    /// Persists the automatic update check opt-in (default off).
    pub fn set_update_check_enabled(enabled: bool) {
        engine().set_update_check_enabled(enabled);
        refresh();
    }

    /// Records when the last update check ran.
    pub fn note_update_check() {
        engine().set_last_update_check_ms(tunnel_core::core::now_ms_pub());
        refresh();
    }

    /// Checks the public release feed for a newer version in the background.
    /// Notification only: nothing is downloaded or installed. The result
    /// appears in `diagnostics.updateAvailableVersion` (or `updateError`).
    pub fn check_for_update(app_version: String) {
        engine().set_update_error(None);
        std::thread::spawn(move || {
            match engine().check_for_update(&app_version) {
                Ok(found) => {
                    engine().set_update_available(found);
                    engine().clear_update_error();
                }
                Err(message) => {
                    engine().set_update_available(None);
                    engine().set_update_error(Some(message));
                }
            }
            engine().set_last_update_check_ms(tunnel_core::core::now_ms_pub());
            refresh();
        });
    }

    /// Clears the "update available" banner.
    pub fn dismiss_update() {
        engine().set_update_available(None);
        refresh();
    }

    // ------------------------------------------------------------------
    // Diagnostics, logs, engine restore
    // ------------------------------------------------------------------

    /// Builds the redacted diagnostics preview and returns it. `app_version`
    /// is the packaged app version from NSH's `appInfo()`.
    pub fn prepare_diagnostics(app_version: String) -> String {
        let report = engine().prepare_diagnostics(&app_version);
        refresh();
        report
    }

    /// Clears the diagnostics preview.
    pub fn clear_diagnostics_preview() {
        engine().clear_diagnostics_preview();
        refresh();
    }

    /// Clears stored connector logs. Audit history and permissions stay.
    pub fn clear_connector_logs() {
        engine().clear_connector_logs();
        refresh();
    }

    /// Restores the active engine from the pristine bundled copy in the
    /// background; progress and outcome appear in `diagnostics`.
    pub fn restore_bundled_engine() {
        if engine().provisioning_busy() {
            return;
        }
        engine().clear_engine_message();
        engine().set_provisioning_busy(true);
        refresh();
        std::thread::spawn(|| {
            let result = engine().restore_bundled_engine();
            if let Err(message) = result {
                engine().set_ui_message(Some(message));
                engine().clear_engine_message();
            }
            engine().set_provisioning_busy(false);
            refresh();
        });
    }

    /// Resets local data to fresh-install state without mutating Cloudflare.
    /// The caller disables OS launch-at-login and the global shortcut first.
    pub fn reset_local_data() -> Result<String, String> {
        let outcome = engine().reset_local_data()?;
        refresh();
        if outcome.outstanding_operations > 0 {
            Ok(format!(
                "Local data was reset. {} recovery {} kept because they still describe Cloudflare resources. Delete or recover them in Settings.",
                outcome.outstanding_operations,
                if outcome.outstanding_operations == 1 { "journal was" } else { "journals were" }
            ))
        } else {
            Ok("Local data was reset to a fresh install. Cloudflare DNS records and tunnels were not changed.".into())
        }
    }
}

#[native_module("tunnel-native")]
fn native(registry: &mut Registry) {
    registry.module::<Tunnel>();
}
