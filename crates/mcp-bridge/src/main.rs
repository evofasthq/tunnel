//! `evofast-tunnel-mcp`: MCP stdio bridge for Evofast Tunnel.
//!
//! All protocol and pairing logic lives in the `mcp_bridge` library so tests
//! exercise the same code. The binary only forwards `--pipe` and exits.

fn main() {
    mcp_bridge::run();
}
