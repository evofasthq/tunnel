//! Evofast Tunnel's core: process supervision, local target identity,
//! keychain secrets, local discovery, the bundled engine, and the tunnel
//! state. It has no dependency on NSH; the desktop UI binding lives in
//! `ext/tunnel-native`.

pub mod cf_api;
pub mod core;
pub mod credential_prompt;
pub mod discovery;
pub mod endpoint;
pub mod engine;
pub mod journal;
pub mod secrets;
pub mod store;
pub mod supervisor;
pub mod target;

pub use core::{Engine, NamedProfile, NamedProfileInfo, SavedProfile, TunnelInfo, TunnelKind, TunnelPhase};
pub use endpoint::{Endpoint, HostKind};
