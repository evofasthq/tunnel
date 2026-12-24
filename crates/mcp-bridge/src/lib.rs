//! `mcp-bridge`: MCP stdio adapter that forwards Evofast Tunnel's five
//! approved tools to the desktop core over native IPC.

pub mod bridge;
pub mod ipc;
pub mod keychain;

pub use bridge::run;
