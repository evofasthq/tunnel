//! Evofast Tunnel's core: process supervision, local target identity,
//! keychain secrets, local discovery, the bundled engine, and the tunnel
//! state. It has no dependency on NSH; the desktop UI binding lives in
//! `ext/tunnel-native`.

pub mod ai;
pub mod cf_api;
pub mod core;
pub mod credential_prompt;
pub mod discovery;
pub mod endpoint;
pub mod engine;
pub mod ipc;
pub mod journal;
pub mod logs;
pub mod mail;
pub mod secrets;
pub mod store;
pub mod supervisor;
pub mod target;

pub use ai::{
    AiError, AiManagement, AiScope, AiTunnelView, AiView, ApprovalDecision, ApprovalKind, AuditView,
    IntegrationView, PendingApprovalView, PendingPairingView, RenewalView,
};
pub use core::{
    Engine, now_ms_pub, NamedProfile, NamedProfileInfo, ResetOutcome, SavedProfile, TunnelInfo, TunnelKind,
    TunnelPhase, UpdateInfo,
};
pub use endpoint::{Endpoint, HostKind};
