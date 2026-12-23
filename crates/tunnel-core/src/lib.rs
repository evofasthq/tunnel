//! Evofast Tunnel's core: process supervision, local target identity,
//! keychain secrets, the bundle engine, and the tunnel state. It has no
//! dependency on NSH; the desktop UI binding lives in `ext/tunnel-native`.

pub mod core;
pub mod engine;
pub mod secrets;
pub mod supervisor;
pub mod target;

pub use core::{Engine, TunnelInfo, TunnelPhase};
