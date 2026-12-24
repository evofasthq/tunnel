//! NSH binding for Evofast Tunnel. Business logic (supervision, target
//! identity, engine, discovery, Cloudflare provisioning, tunnel state) lives
//! in `tunnel-core`; this crate only exposes it to TSX and keeps the UI
//! snapshot in sync. Secrets never cross this boundary: the Cloudflare API
//! token is collected by a native OS dialog in Rust and stored in the OS
//! keychain.

use std::sync::LazyLock;
use std::time::Duration;

use nsh_core::prelude::*;
use tunnel_core::endpoint::parse_endpoint;
use tunnel_core::journal::Operation;
use tunnel_core::{Endpoint, Engine, TunnelKind, TunnelPhase};

/// The engine for this process, initialized once on first use.
fn engine() -> &'static Engine {
    static ENGINE: LazyLock<Engine> = LazyLock::new(|| Engine::new(nsh_core::data_dir()));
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
        TunnelPhase::Stopped => "stopped",
        TunnelPhase::Failed => "failed",
    };
    TunnelView {
        id: info.id,
        kind: kind.to_owned(),
        port: info.endpoint.port as u32,
        target: info.endpoint.display(),
        url: info.url,
        phase: phase.to_owned(),
        message: info.message,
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
        .map(|p| ProfileView {
            id: p.id,
            name: p.name,
            target: p.endpoint.display(),
            port: p.endpoint.port as u32,
            kind: "quick".into(),
            hostname: None,
            token_ready: true,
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
    if let Some(state) = try_global::<TunnelState>() {
        state.set(TunnelState {
            tunnels,
            apps,
            profiles,
            cloudflare: cf_view,
            operations,
            provisioning: engine().provisioning_busy(),
            provision_message: engine().ui_message(),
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

    /// Stops every active tunnel; returns how many were stopped.
    pub fn stop_all() -> u32 {
        let count = engine().stop_all();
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
}

#[native_module("tunnel-native")]
fn native(registry: &mut Registry) {
    registry.module::<Tunnel>();
}
