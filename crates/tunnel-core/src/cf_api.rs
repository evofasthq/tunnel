//! Cloudflare REST API client for named tunnel provisioning.
//!
//! Every remote mutation and lookup goes through this module so the API
//! contract lives in one place. The token is a bearer credential supplied by
//! the caller from the OS keychain; it is never logged, stored in JSON, or
//! passed to TSX.
//!
//! Endpoints used (see `architecture.md` §6):
//! - `GET  /user/tokens/verify`
//! - `GET  /accounts`
//! - `GET  /zones?account.id=...`
//! - `POST /accounts/{id}/cfd_tunnel`
//! - `PUT  /accounts/{id}/cfd_tunnel/{tunnel_id}/configurations`
//! - `GET  /accounts/{id}/cfd_tunnel/{tunnel_id}/configurations`
//! - `GET  /accounts/{id}/cfd_tunnel/{tunnel_id}/token`
//! - `GET  /accounts/{id}/cfd_tunnel/{tunnel_id}/connections`
//! - `DELETE /accounts/{id}/cfd_tunnel/{tunnel_id}`
//! - `GET  /zones/{zone_id}/dns_records?name=...`
//! - `POST /zones/{zone_id}/dns_records`
//! - `DELETE /zones/{zone_id}/dns_records/{record_id}`

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The default Cloudflare API base URL.
pub const DEFAULT_BASE: &str = "https://api.cloudflare.com/client/v4";

/// A Cloudflare API failure, classified for rollback and retry decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfError {
    /// 401/403: the token is invalid, expired, disabled, or lacks permission.
    Auth(String),
    /// A structured API error (4xx with `success: false`).
    Api { code: u32, message: String },
    /// Network failure, timeout, or 5xx: retry later, do not roll back.
    Temporary(String),
    /// The resource does not exist (404).
    NotFound,
    /// An unparseable response.
    Protocol(String),
}

impl CfError {
    /// Whether the failure is transient (network or server side).
    pub fn is_transient(&self) -> bool {
        matches!(self, CfError::Temporary(_))
    }

    /// A user-facing sentence for the error.
    pub fn message(&self) -> String {
        match self {
            CfError::Auth(m) => format!("Cloudflare rejected the token. {m}"),
            CfError::Api { message, .. } => format!("Cloudflare API error: {message}"),
            CfError::Temporary(m) => format!("Could not reach Cloudflare. {m}"),
            CfError::NotFound => "The Cloudflare resource no longer exists.".into(),
            CfError::Protocol(m) => format!("Unexpected Cloudflare response. {m}"),
        }
    }
}

/// A Cloudflare account the token can access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub name: String,
}

/// A zone (domain) the token can manage, with the account that owns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub account_name: String,
}

/// The result of verifying an API token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: String,
    pub status: String,
    pub expires_on: Option<String>,
}

/// One ingress rule as Cloudflare stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressRule {
    #[serde(default)]
    pub hostname: Option<String>,
    pub service: String,
}

/// A DNS record as returned by the records list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub id: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
}

/// The client. Construct with a token and, optionally, a base URL for tests.
pub struct CfClient {
    token: String,
    base: String,
}

impl CfClient {
    /// A client for the production API, or `EVOFAST_CF_API_BASE` when set.
    pub fn new(token: impl Into<String>) -> Self {
        let base = std::env::var("EVOFAST_CF_API_BASE")
            .ok()
            .filter(|b| !b.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BASE.to_owned());
        CfClient {
            token: token.into(),
            base: base.trim_end_matches('/').to_owned(),
        }
    }

    /// A client against an explicit base URL (tests and mocks).
    pub fn with_base(token: impl Into<String>, base: impl Into<String>) -> Self {
        CfClient {
            token: token.into(),
            base: base.into().trim_end_matches('/').to_owned(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, CfError> {
        let url = self.url(path);
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .build();
        let agent: ureq::Agent = config.into();
        let auth = format!("Bearer {}", self.token);

        let response = match method {
            "GET" => agent.get(&url).header("Authorization", &auth).call(),
            "POST" | "PUT" => {
                let payload = body
                    .map(|b| serde_json::to_string(b).unwrap_or_else(|_| "{}".into()))
                    .unwrap_or_else(|| "{}".into());
                let builder = if method == "POST" {
                    agent.post(&url)
                } else {
                    agent.put(&url)
                };
                builder
                    .header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .send(payload)
            }
            "DELETE" => agent.delete(&url).header("Authorization", &auth).call(),
            other => return Err(CfError::Protocol(format!("unsupported method {other}"))),
        };

        let mut response = match response {
            Ok(r) => r,
            Err(error) => return Err(CfError::Temporary(error.to_string())),
        };
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|e| CfError::Temporary(format!("read body failed: {e}")))?;
        let value: serde_json::Value = if text.trim().is_empty() {
            serde_json::Value::Null
        } else {
            match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => {
                    if status >= 500 {
                        return Err(CfError::Temporary(format!("HTTP {status}")));
                    }
                    return Err(CfError::Protocol(format!(
                        "HTTP {status} with a non-JSON body"
                    )));
                }
            }
        };

        if status == 404 {
            return Err(CfError::NotFound);
        }
        if status == 401 || status == 403 {
            return Err(CfError::Auth(api_message(&value, status)));
        }
        if status >= 500 {
            return Err(CfError::Temporary(format!("HTTP {status}")));
        }
        let success = value.get("success").and_then(|v| v.as_bool());
        if success != Some(true) {
            if let Some(first) = value.pointer("/errors/0") {
                let code = first.get("code").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let message = first
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error")
                    .to_owned();
                return Err(CfError::Api { code, message });
            }
            return Err(CfError::Protocol(format!(
                "HTTP {status} without a success flag"
            )));
        }
        Ok(value)
    }

    /// Validates the token and reports its status and expiry.
    pub fn verify_token(&self) -> Result<TokenInfo, CfError> {
        let value = self.request("GET", "/user/tokens/verify", None)?;
        let result = value.get("result").cloned().unwrap_or(serde_json::Value::Null);
        let id = result
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let status = result
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_owned();
        let expires_on = result
            .get("expires_on")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if status != "active" {
            return Err(CfError::Auth(format!("Token status is {status}.")));
        }
        Ok(TokenInfo {
            id,
            status,
            expires_on,
        })
    }

    /// Lists accounts the token can access.
    pub fn list_accounts(&self) -> Result<Vec<Account>, CfError> {
        let value = self.request("GET", "/accounts?per_page=50", None)?;
        let result = value
            .get("result")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(result
            .into_iter()
            .filter_map(|a| {
                Some(Account {
                    id: a.get("id")?.as_str()?.to_owned(),
                    name: a.get("name")?.as_str()?.to_owned(),
                })
            })
            .collect())
    }

    /// Lists every zone the token can see, with the owning account. Uses the
    /// zone-scoped read permission, so the token does not also need account
    /// read access.
    pub fn list_zones_all(&self) -> Result<Vec<Zone>, CfError> {
        let value = self.request("GET", "/zones?per_page=50", None)?;
        let result = value
            .get("result")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(result
            .into_iter()
            .filter_map(|z| {
                let account = z.get("account");
                Some(Zone {
                    id: z.get("id")?.as_str()?.to_owned(),
                    name: z.get("name")?.as_str()?.to_owned(),
                    account_id: account
                        .and_then(|a| a.get("id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    account_name: account
                        .and_then(|a| a.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                })
            })
            .collect())
    }

    /// Lists zones in one account.
    pub fn list_zones(&self, account_id: &str) -> Result<Vec<Zone>, CfError> {
        let path = format!("/zones?account.id={account_id}&per_page=50");
        let value = self.request("GET", &path, None)?;
        let result = value
            .get("result")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(result
            .into_iter()
            .filter_map(|z| {
                let account = z.get("account");
                Some(Zone {
                    id: z.get("id")?.as_str()?.to_owned(),
                    name: z.get("name")?.as_str()?.to_owned(),
                    account_id: account
                        .and_then(|a| a.get("id"))
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                        .unwrap_or_else(|| account_id.to_owned()),
                    account_name: account
                        .and_then(|a| a.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                })
            })
            .collect())
    }

    /// Creates a remotely managed tunnel. Official resource: `cfd_tunnel`.
    pub fn create_tunnel(&self, account_id: &str, name: &str) -> Result<String, CfError> {
        let body = serde_json::json!({
            "name": name,
            "config_src": "cloudflare",
        });
        let path = format!("/accounts/{account_id}/cfd_tunnel");
        let value = self.request("POST", &path, Some(&body))?;
        value
            .pointer("/result/id")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(|| CfError::Protocol("tunnel create returned no id".into()))
    }

    /// Finds a non-deleted tunnel by exact name (used to adopt a tunnel created
    /// before a crash at the journal's first step, instead of creating a
    /// duplicate).
    pub fn find_tunnel_by_name(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<Option<String>, CfError> {
        let path = format!("/accounts/{account_id}/cfd_tunnel?name={name}&is_deleted=false");
        let value = self.request("GET", &path, None)?;
        let items = value
            .get("result")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for item in items {
            let item_name = item.get("name").and_then(|v| v.as_str());
            let deleted = item
                .get("deleted_at")
                .map(|v| !v.is_null())
                .unwrap_or(false);
            if item_name == Some(name) && !deleted {
                if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                    return Ok(Some(id.to_owned()));
                }
            }
        }
        Ok(None)
    }

    /// Replaces the remotely managed ingress configuration for one hostname,
    /// ending with the required catch-all rule.
    pub fn configure_ingress(
        &self,
        account_id: &str,
        tunnel_id: &str,
        hostname: &str,
        service: &str,
    ) -> Result<(), CfError> {
        let body = serde_json::json!({
            "config": {
                "ingress": [
                    { "hostname": hostname, "service": service },
                    { "service": "http_status:404" },
                ]
            }
        });
        let path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations");
        self.request("PUT", &path, Some(&body))?;
        Ok(())
    }

    /// Reads the remote ingress rules to detect external changes.
    pub fn get_ingress(
        &self,
        account_id: &str,
        tunnel_id: &str,
    ) -> Result<Vec<IngressRule>, CfError> {
        let path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations");
        let value = self.request("GET", &path, None)?;
        let raw = value
            .pointer("/result/config/ingress")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        serde_json::from_value(raw)
            .map_err(|e| CfError::Protocol(format!("bad ingress config: {e}")))
    }

    /// Fetches the connector token for a tunnel. This is a secret: store it
    /// in the OS keychain, never in JSON, logs, or TSX.
    pub fn get_tunnel_token(&self, account_id: &str, tunnel_id: &str) -> Result<String, CfError> {
        let path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token");
        let value = self.request("GET", &path, None)?;
        match value.get("result") {
            Some(serde_json::Value::String(token)) if !token.is_empty() => Ok(token.clone()),
            _ => Err(CfError::Protocol("tunnel token response had no token".into())),
        }
    }

    /// Lists a DNS record by exact name, if present.
    pub fn find_dns_record(&self, zone_id: &str, name: &str) -> Result<Option<DnsRecord>, CfError> {
        let path = format!("/zones/{zone_id}/dns_records?name={name}");
        let value = self.request("GET", &path, None)?;
        let items = value
            .get("result")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for item in items {
            let record = serde_json::from_value::<DnsRecord>(item.clone()).ok();
            if let Some(record) = record {
                if record.name.eq_ignore_ascii_case(name) {
                    return Ok(Some(record));
                }
            }
        }
        Ok(None)
    }

    /// Creates a proxied CNAME pointing the hostname at the tunnel.
    pub fn create_dns_cname(
        &self,
        zone_id: &str,
        name: &str,
        target: &str,
    ) -> Result<String, CfError> {
        let body = serde_json::json!({
            "type": "CNAME",
            "name": name,
            "content": target,
            "proxied": true,
            "comment": "Evofast Tunnel",
        });
        let path = format!("/zones/{zone_id}/dns_records");
        let value = self.request("POST", &path, Some(&body))?;
        value
            .pointer("/result/id")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(|| CfError::Protocol("DNS create returned no id".into()))
    }

    /// Deletes a DNS record. A record that is already gone counts as deleted.
    pub fn delete_dns_record(&self, zone_id: &str, record_id: &str) -> Result<(), CfError> {
        let path = format!("/zones/{zone_id}/dns_records/{record_id}");
        match self.request("DELETE", &path, None) {
            Ok(_) | Err(CfError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Counts active connector connections on a tunnel.
    pub fn tunnel_connections(
        &self,
        account_id: &str,
        tunnel_id: &str,
    ) -> Result<usize, CfError> {
        let path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/connections");
        let value = self.request("GET", &path, None)?;
        let items = value
            .get("result")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut count = 0usize;
        for item in items {
            count += item
                .get("conns")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(1);
        }
        Ok(count)
    }

    /// Deletes a tunnel. Cloudflare refuses while connections are active, and
    /// a tunnel that is already gone counts as deleted.
    pub fn delete_tunnel(&self, account_id: &str, tunnel_id: &str) -> Result<(), CfError> {
        let path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}");
        match self.request("DELETE", &path, None) {
            Ok(_) | Err(CfError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn api_message(value: &serde_json::Value, status: u16) -> String {
    if let Some(first) = value.pointer("/errors/0") {
        if let Some(message) = first.get("message").and_then(|v| v.as_str()) {
            return message.to_owned();
        }
    }
    format!("HTTP {status}")
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use super::{CfClient, CfError};

    /// A request the mock server received.
    #[derive(Debug, Clone)]
    struct Seen {
        method: String,
        path: String,
        auth: String,
        body: String,
    }

    type Responder = Arc<dyn Fn(&Seen) -> (u16, String) + Send + Sync>;

    struct MockCf {
        base: String,
        seen: Arc<Mutex<Vec<Seen>>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockCf {
        fn start(responder: Responder) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let seen_thread = seen.clone();
            let stop_thread = stop.clone();
            let handle = thread::spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut line = String::new();
                            if reader.read_line(&mut line).is_err() {
                                continue;
                            }
                            let parts: Vec<&str> = line.split_whitespace().collect();
                            if parts.len() < 2 {
                                continue;
                            }
                            let method = parts[0].to_owned();
                            let path = parts[1].to_owned();
                            let mut auth = String::new();
                            let mut length = 0usize;
                            loop {
                                let mut header = String::new();
                                if reader.read_line(&mut header).is_err() || header == "\r\n" || header.is_empty() {
                                    break;
                                }
                                let lower = header.to_ascii_lowercase();
                                if lower.starts_with("authorization:") {
                                    auth = header
                                        .split_once(':')
                                        .map(|(_, v)| v.trim().to_owned())
                                        .unwrap_or_default();
                                }
                                if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                                    length = v.trim().parse().unwrap_or(0);
                                }
                            }
                            let mut body = vec![0u8; length];
                            if length > 0 {
                                let _ = reader.read_exact(&mut body);
                            }
                            let seen = Seen {
                                method,
                                path,
                                auth,
                                body: String::from_utf8_lossy(&body).into_owned(),
                            };
                            let (status, payload) = responder(&seen);
                            seen_thread.lock().unwrap().push(seen);
                            let mut out = stream;
                            let reason = if status == 200 { "OK" } else { "ERR" };
                            let head = format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len()
                            );
                            let _ = out.write_all(head.as_bytes());
                            let _ = out.write_all(payload.as_bytes());
                        }
                        Err(_) => thread::sleep(std::time::Duration::from_millis(5)),
                    }
                }
            });
            MockCf {
                base: format!("http://127.0.0.1:{port}"),
                seen,
                stop,
                handle: Some(handle),
            }
        }

        fn client(&self) -> CfClient {
            CfClient::with_base("secret-token", &self.base)
        }
    }

    impl Drop for MockCf {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn provisions_and_cleans_up_a_named_tunnel_through_the_api() {
        let responder: Responder = Arc::new(|seen| {
            let body = &seen.body;
            match (seen.method.as_str(), seen.path.as_str()) {
                ("GET", "/user/tokens/verify") => (
                    200,
                    r#"{"success":true,"errors":[],"result":{"id":"tok-1","status":"active","expires_on":"2027-01-01T00:00:00Z"}}"#.into(),
                ),
                ("GET", path) if path.starts_with("/accounts?") => (
                    200,
                    r#"{"success":true,"result":[{"id":"acc-1","name":"Evofast"}]}"#.into(),
                ),
                ("GET", path) if path.starts_with("/zones?") => (
                    200,
                    r#"{"success":true,"result":[{"id":"zone-1","name":"example.com"}]}"#.into(),
                ),
                ("POST", "/accounts/acc-1/cfd_tunnel") => {
                    assert!(body.contains(r#""config_src":"cloudflare""#), "{body}");
                    (200, r#"{"success":true,"result":{"id":"tun-abc"}}"#.into())
                }
                ("PUT", "/accounts/acc-1/cfd_tunnel/tun-abc/configurations") => {
                    let value: serde_json::Value = serde_json::from_str(body).unwrap();
                    let ingress = value["config"]["ingress"].as_array().unwrap();
                    assert_eq!(ingress[0]["hostname"], "demo.example.com");
                    assert_eq!(ingress[0]["service"], "http://127.0.0.1:5173");
                    assert_eq!(ingress[1]["service"], "http_status:404");
                    (200, r#"{"success":true,"result":{}}"#.into())
                }
                ("GET", path) if path.starts_with("/zones/zone-1/dns_records?name=") => (
                    200,
                    r#"{"success":true,"result":[]}"#.into(),
                ),
                ("POST", "/zones/zone-1/dns_records") => {
                    let value: serde_json::Value = serde_json::from_str(body).unwrap();
                    assert_eq!(value["type"], "CNAME");
                    assert_eq!(value["name"], "demo.example.com");
                    assert_eq!(value["content"], "tun-abc.cfargotunnel.com");
                    assert_eq!(value["proxied"], true);
                    (200, r#"{"success":true,"result":{"id":"rec-1"}}"#.into())
                }
                ("GET", "/accounts/acc-1/cfd_tunnel/tun-abc/token") => (
                    200,
                    r#"{"success":true,"result":"eyJ0dW5uZWwtdG9rZW4ifQ=="}"#.into(),
                ),
                ("GET", "/accounts/acc-1/cfd_tunnel/tun-abc/connections") => (
                    200,
                    r#"{"success":true,"result":[]}"#.into(),
                ),
                ("DELETE", "/zones/zone-1/dns_records/rec-1") => {
                    (200, r#"{"success":true,"result":{"id":"rec-1"}}"#.into())
                }
                ("DELETE", "/accounts/acc-1/cfd_tunnel/tun-abc") => {
                    (200, r#"{"success":true,"result":{"id":"tun-abc"}}"#.into())
                }
                _ => (404, r#"{"success":false,"errors":[{"code":1000,"message":"not found"}]}"#.into()),
            }
        });
        let mock = MockCf::start(responder);
        let client = mock.client();

        let info = client.verify_token().expect("verify");
        assert_eq!(info.status, "active");
        let accounts = client.list_accounts().expect("accounts");
        assert_eq!(accounts[0].id, "acc-1");
        let zones = client.list_zones("acc-1").expect("zones");
        assert_eq!(zones[0].name, "example.com");

        let tunnel_id = client.create_tunnel("acc-1", "evofast-demo").expect("create tunnel");
        assert_eq!(tunnel_id, "tun-abc");
        client
            .configure_ingress("acc-1", &tunnel_id, "demo.example.com", "http://127.0.0.1:5173")
            .expect("ingress");
        assert!(client.find_dns_record("zone-1", "demo.example.com").expect("find").is_none());
        let record_id = client
            .create_dns_cname("zone-1", "demo.example.com", "tun-abc.cfargotunnel.com")
            .expect("dns");
        assert_eq!(record_id, "rec-1");
        let token = client.get_tunnel_token("acc-1", &tunnel_id).expect("token");
        assert_eq!(token, "eyJ0dW5uZWwtdG9rZW4ifQ==");
        assert_eq!(client.tunnel_connections("acc-1", &tunnel_id).expect("connections"), 0);
        client.delete_dns_record("zone-1", &record_id).expect("delete dns");
        client.delete_tunnel("acc-1", &tunnel_id).expect("delete tunnel");

        // Discovery probes all loopback listeners concurrently, so this mock
        // also sees bare `GET /` probes from that test; keep the API calls.
        let seen: Vec<Seen> = mock
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.path.starts_with("/user/") || s.path.starts_with("/accounts") || s.path.starts_with("/zones"))
            .cloned()
            .collect();
        assert_eq!(seen.len(), 11, "requests: {:?}", seen.iter().map(|s| format!("{} {}", s.method, s.path)).collect::<Vec<_>>());
        assert!(seen.iter().all(|s| s.auth == "Bearer secret-token"));
        // The API token never appears in a request body.
        assert!(seen.iter().all(|s| !s.body.contains("secret-token")));
    }

    #[test]
    fn classifies_auth_api_temporary_and_not_found_failures() {
        let responder: Responder = Arc::new(|seen| match seen.path.as_str() {
            "/user/tokens/verify" => (
                401,
                r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#.into(),
            ),
            "/accounts?per_page=50" => (
                200,
                r#"{"success":false,"errors":[{"code":1001,"message":"Account is invalid"}]}"#.into(),
            ),
            "/accounts/x/cfd_tunnel/t/configurations" => (500, "oops".into()),
            "/accounts/x/cfd_tunnel/t/connections" => (
                404,
                r#"{"success":false,"errors":[{"code":1000,"message":"not found"}]}"#.into(),
            ),
            _ => (200, r#"{"success":true,"result":[]}"#.into()),
        });
        let mock = MockCf::start(responder);
        let client = mock.client();

        assert!(matches!(client.verify_token(), Err(CfError::Auth(_))));
        assert!(matches!(client.list_accounts(), Err(CfError::Api { code: 1001, .. })));
        let temp = client.get_ingress("x", "t").unwrap_err();
        assert!(temp.is_transient(), "5xx must be transient: {temp:?}");
        assert_eq!(client.tunnel_connections("x", "t"), Err(CfError::NotFound));
        // Deleting an absent resource counts as success.
        assert_eq!(client.delete_tunnel("x", "t"), Ok(()));
    }

    #[test]
    fn detects_an_existing_dns_record_and_ingress_change() {
        let responder: Responder = Arc::new(|seen| match seen.path.as_str() {
            "/zones/z/dns_records?name=demo.example.com" => (
                200,
                r#"{"success":true,"result":[{"id":"rec-9","type":"CNAME","name":"demo.example.com","content":"old.example.net"}]}"#.into(),
            ),
            "/accounts/a/cfd_tunnel/t/configurations" => (
                200,
                r#"{"success":true,"result":{"config":{"ingress":[{"hostname":"demo.example.com","service":"http://127.0.0.1:9000"},{"service":"http_status:404"}]}}}"#.into(),
            ),
            _ => (404, r#"{"success":false,"errors":[{"code":1000,"message":"not found"}]}"#.into()),
        });
        let mock = MockCf::start(responder);
        let client = mock.client();
        let record = client.find_dns_record("z", "demo.example.com").unwrap().expect("record");
        assert_eq!(record.content, "old.example.net");
        let rules = client.get_ingress("a", "t").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].hostname.as_deref(), Some("demo.example.com"));
        assert_eq!(rules[0].service, "http://127.0.0.1:9000");
        assert_eq!(rules[1].service, "http_status:404");
    }
}
