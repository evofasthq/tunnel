//! NSH binding for Evofast Tunnel. Business logic (supervision, target
//! identity, engine, discovery, tunnel state) lives in `tunnel-core`; this
//! crate only exposes it to TSX and keeps the UI snapshot in sync.

use std::sync::LazyLock;
use std::time::Duration;

use nsh_core::prelude::*;
use tunnel_core::endpoint::parse_endpoint;
use tunnel_core::{Endpoint, Engine, TunnelPhase};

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
    /// The loopback port being published.
    pub port: u32,
    /// The local endpoint as shown: `localhost:5173` or `[::1]:5173`.
    pub target: String,
    /// The public URL once the engine provides one.
    pub url: Option<String>,
    /// One of `starting`, `verifying`, `live`, `suspended`,
    /// `reviewRequired`, `stopped`, `failed`.
    pub phase: String,
    /// Why the tunnel needs attention, when it does.
    pub message: Option<String>,
}

fn view(info: tunnel_core::TunnelInfo) -> TunnelView {
    let phase = match info.phase {
        TunnelPhase::Starting => "starting",
        TunnelPhase::Verifying => "verifying",
        TunnelPhase::Live => "live",
        TunnelPhase::Suspended => "suspended",
        TunnelPhase::ReviewRequired => "reviewRequired",
        TunnelPhase::Stopped => "stopped",
        TunnelPhase::Failed => "failed",
    };
    TunnelView {
        id: info.id,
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

/// A saved quick shortcut. Starting it creates a fresh URL.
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
}

/// Everything the main window reads, owned by Rust.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct TunnelState {
    /// Every tunnel this session created, newest first.
    pub tunnels: Vec<TunnelView>,
    /// Local web apps found on loopback.
    pub apps: Vec<AppView>,
    /// Saved quick shortcuts.
    pub profiles: Vec<ProfileView>,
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
    let profiles: Vec<ProfileView> = engine()
        .profiles()
        .into_iter()
        .map(|p| ProfileView {
            id: p.id,
            name: p.name,
            target: p.endpoint.display(),
            port: p.endpoint.port as u32,
        })
        .collect();
    if let Some(state) = try_global::<TunnelState>() {
        state.set(TunnelState {
            tunnels,
            apps,
            profiles,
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
    /// The live snapshot of tunnels, discovered apps, and saved profiles.
    /// Starts a 250 ms poller once per surface so changes from the engine's
    /// worker threads reach the UI.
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
    /// Returns the tunnel id, or rejects with a message for the user.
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

    /// Starts a saved quick profile: a new quick tunnel with a fresh URL.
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

    /// Removes a saved profile. An active tunnel it started keeps running.
    pub fn delete_profile(id: String) -> Result<(), String> {
        let result = engine().delete_profile(&id);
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
