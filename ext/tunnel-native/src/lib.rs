//! NSH binding for Evofast Tunnel. Business logic (supervision, target
//! identity, engine, tunnel state) lives in `tunnel-core`; this crate only
//! exposes it to TSX and keeps the UI snapshot in sync.

use std::sync::LazyLock;
use std::time::Duration;

use nsh_core::prelude::*;
use tunnel_core::{Engine, TunnelPhase};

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
    /// The local port being published.
    pub port: u32,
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
        port: info.port as u32,
        url: info.url,
        phase: phase.to_owned(),
        message: info.message,
    }
}

/// The tunnel list snapshot owned by Rust.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct TunnelState {
    /// Every tunnel this session created, newest first.
    pub tunnels: Vec<TunnelView>,
}

/// Whether this surface's poller has been started.
#[derive(Debug, Clone, Default, PartialEq)]
struct PollStarted(bool);

/// Reads the current engine state into the surface's signal. Safe to call
/// outside the reactive runtime (for example from the quit listener):
/// there is no surface to update then.
fn refresh() {
    let tunnels: Vec<TunnelView> = engine().snapshot().into_iter().map(view).collect();
    if let Some(state) = try_global::<TunnelState>() {
        state.set(TunnelState { tunnels });
    }
}

/// Tunnel commands and state. The desktop UI imports this as `Tunnel`.
#[module]
#[derive(Debug)]
pub struct Tunnel;

#[module]
impl Tunnel {
    /// The live list of tunnels. Starts a 250 ms poller once per surface so
    /// changes from the engine's worker threads reach the UI.
    pub fn snapshot(_cx: &mut ModuleCx) -> Signal<TunnelState> {
        let state = global::<TunnelState>();
        let started = global::<PollStarted>();
        if !started.get_untracked().0 {
            started.set(PollStarted(true));
            refresh();
            set_interval(Duration::from_millis(250), refresh);
        }
        state
    }

    /// Publishes the local app on `port` with a public quick tunnel. Returns
    /// the tunnel id, or rejects with a message for the user.
    pub fn start_quick(port: u32) -> Result<String, String> {
        let port = u16::try_from(port).map_err(|_| "Enter a port between 1 and 65535.".to_owned())?;
        let id = engine().start_quick(port)?;
        refresh();
        Ok(id)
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
