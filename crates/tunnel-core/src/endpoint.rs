//! A loopback endpoint: the local host and port an app listens on.
//!
//! Only loopback addresses are publishable. A remote URL, a LAN address, or a
//! wildcard is refused at parse time; the port alone defaults to IPv4
//! loopback (`127.0.0.1`).

use serde::{Deserialize, Serialize};

/// Which loopback address a target uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostKind {
    /// `127.0.0.1`
    V4,
    /// `::1`
    V6,
}

impl HostKind {
    /// The literal address used to reach the app.
    pub fn ip(self) -> &'static str {
        match self {
            HostKind::V4 => "127.0.0.1",
            HostKind::V6 => "::1",
        }
    }
}

/// A local web app endpoint: loopback host, port, and scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub host: HostKind,
    pub port: u16,
    /// Whether the app serves HTTPS. Discovery sets this when the probe
    /// answered over TLS; manual input and IPv4 defaults are HTTP.
    #[serde(default)]
    pub tls: bool,
}

impl Endpoint {
    /// IPv4 loopback over HTTP.
    pub fn v4(port: u16) -> Self {
        Endpoint { host: HostKind::V4, port, tls: false }
    }

    /// IPv6 loopback over HTTP.
    pub fn v6(port: u16) -> Self {
        Endpoint { host: HostKind::V6, port, tls: false }
    }

    /// The origin URL the engine connects to.
    pub fn origin(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        match self.host {
            HostKind::V4 => format!("{scheme}://127.0.0.1:{}", self.port),
            HostKind::V6 => format!("{scheme}://[::1]:{}", self.port),
        }
    }

    /// The human-facing endpoint: `localhost:5173` or `[::1]:5173`.
    pub fn display(&self) -> String {
        match self.host {
            HostKind::V4 => format!("localhost:{}", self.port),
            HostKind::V6 => format!("[::1]:{}", self.port),
        }
    }
}

const INVALID: &str = "Enter a port or a loopback address, for example 5173 or [::1]:5173.";

fn parse_port(text: &str) -> Result<u16, String> {
    let port: u32 = text
        .parse()
        .map_err(|_| "Enter a port between 1 and 65535.".to_owned())?;
    if port == 0 || port > 65535 {
        return Err("Enter a port between 1 and 65535.".into());
    }
    Ok(port as u16)
}

/// Parses manual target input:
///
/// - `5173` (port only, IPv4 loopback),
/// - `127.0.0.1:5173` or `localhost:5173` (IPv4 loopback),
/// - `[::1]:5173` (IPv6 loopback).
///
/// Remote hosts, LAN addresses, and wildcards are refused.
pub fn parse_endpoint(input: &str) -> Result<Endpoint, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err(INVALID.into());
    }
    if text.chars().all(|c| c.is_ascii_digit()) {
        return Ok(Endpoint::v4(parse_port(text)?));
    }

    let (host, port_text) = if let Some(rest) = text.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return Err(INVALID.into());
        };
        let Some(port_text) = tail.strip_prefix(':') else {
            return Err(INVALID.into());
        };
        (addr, port_text)
    } else {
        let Some((host, port_text)) = text.rsplit_once(':') else {
            return Err(INVALID.into());
        };
        if host.contains(':') {
            return Err("Use brackets for an IPv6 address, for example [::1]:5173.".into());
        }
        (host, port_text)
    };

    let port = parse_port(port_text)?;
    match host {
        "127.0.0.1" | "localhost" => Ok(Endpoint::v4(port)),
        "::1" => Ok(Endpoint::v6(port)),
        _ => Err(INVALID.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Endpoint, HostKind, parse_endpoint};

    #[test]
    fn parses_port_only_and_loopback_addresses() {
        assert_eq!(parse_endpoint("5173"), Ok(Endpoint::v4(5173)));
        assert_eq!(parse_endpoint(" 127.0.0.1:3000 "), Ok(Endpoint::v4(3000)));
        assert_eq!(parse_endpoint("localhost:8080"), Ok(Endpoint::v4(8080)));
        assert_eq!(parse_endpoint("[::1]:5173"), Ok(Endpoint::v6(5173)));
    }

    #[test]
    fn refuses_remote_lan_wildcard_and_bad_ports() {
        assert!(parse_endpoint("http://example.com").is_err());
        assert!(parse_endpoint("example.com:443").is_err());
        assert!(parse_endpoint("192.168.1.10:5173").is_err());
        assert!(parse_endpoint("0.0.0.0:5173").is_err());
        assert!(parse_endpoint("::1:5173").is_err());
        assert!(parse_endpoint("0").is_err());
        assert!(parse_endpoint("70000").is_err());
        assert!(parse_endpoint("").is_err());
    }

    #[test]
    fn origin_and_display_follow_the_host() {
        let v4 = Endpoint::v4(5173);
        assert_eq!(v4.origin(), "http://127.0.0.1:5173");
        assert_eq!(v4.display(), "localhost:5173");
        let v6 = Endpoint::v6(5173);
        assert_eq!(v6.origin(), "http://[::1]:5173");
        assert_eq!(v6.display(), "[::1]:5173");
        let tls = Endpoint { host: HostKind::V4, port: 8443, tls: true };
        assert_eq!(tls.origin(), "https://127.0.0.1:8443");
    }
}
