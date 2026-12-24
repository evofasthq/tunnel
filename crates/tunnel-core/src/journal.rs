//! Persistent recovery journal for named tunnel provisioning and deletion.
//!
//! Remote mutations are not atomic as a group. Every provisioning and deletion
//! operation writes a journal file under `operations/<id>.json` recording the
//! Cloudflare resource IDs it created and the last completed step, so a crash
//! or permanent failure can be recovered or cleaned up without repeating
//! remote mutations blindly.
//!
//! The journal never contains credentials.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::endpoint::Endpoint;
use crate::store::{read_json, write_json};

/// What kind of remote operation the journal tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperationKind {
    Provision,
    Delete,
}

/// The last completed step of a provisioning operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProvisionStep {
    /// Nothing created remotely yet.
    None,
    /// `cfd_tunnel` created.
    Tunnel,
    /// Remote ingress configuration written.
    Ingress,
    /// DNS CNAME created.
    Dns,
    /// Connector token fetched and stored in the keychain.
    Token,
    /// Local profile saved; the operation is complete.
    Profile,
}

/// The outcome of the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OperationStatus {
    /// Still running.
    InProgress,
    /// A permanent error occurred; the error text is in `error`.
    Failed,
    /// Rollback of created resources failed; needs attention.
    NeedsAttention,
    /// Cleaned up; resources created by the operation were removed.
    RolledBack,
    /// Finished; the profile holds the resources (provision) or the remote
    /// resources are gone (delete). Kept as ownership evidence.
    Complete,
}

/// One journal entry, persisted as `operations/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub version: u32,
    pub id: String,
    pub kind: OperationKind,
    pub profile_id: String,
    pub display_name: String,
    pub hostname: String,
    pub endpoint: Endpoint,
    pub account_id: String,
    pub zone_id: String,
    pub zone_name: String,
    pub tunnel_id: Option<String>,
    pub dns_record_id: Option<String>,
    /// The Cloudflare tunnel name chosen by the operation, kept so a restart
    /// can adopt a tunnel created just before a crash (no duplicate create).
    #[serde(default)]
    pub tunnel_name: String,
    pub step: ProvisionStep,
    pub status: OperationStatus,
    pub error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl Operation {
    /// Whether the journal has remote resources outstanding.
    pub fn has_outstanding_resources(&self) -> bool {
        self.tunnel_id.is_some() || self.dns_record_id.is_some()
    }

    /// Whether a restart offer is meaningful for this operation.
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self.status,
            OperationStatus::InProgress
                | OperationStatus::Failed
                | OperationStatus::NeedsAttention
        )
    }
}

fn operations_dir(dir: &Path) -> PathBuf {
    dir.join("operations")
}

fn operation_path(dir: &Path, id: &str) -> PathBuf {
    operations_dir(dir).join(format!("{id}.json"))
}

/// Writes or replaces a journal entry atomically.
pub fn save(dir: &Path, op: &Operation) -> Result<(), String> {
    write_json(&operation_path(dir, &op.id), op)
}

/// Removes a journal entry once its resources are gone or the operation is
/// complete.
pub fn remove(dir: &Path, id: &str) {
    let _ = std::fs::remove_file(operation_path(dir, id));
}

/// Loads every journal entry. Damaged files are skipped (never deleted).
pub fn load_all(dir: &Path) -> Vec<Operation> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(operations_dir(dir)) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Some(op) = read_json::<Operation>(&path) {
            out.push(op);
        }
    }
    out.sort_by_key(|o| o.created_at_ms);
    out
}

/// Generates a new operation id that does not collide with existing files.
pub fn next_id(dir: &Path, now_ms: u64) -> String {
    let mut n = 0u32;
    loop {
        let id = format!("op-{now_ms}-{n}");
        if !operation_path(dir, &id).exists() {
            return id;
        }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{Operation, OperationKind, OperationStatus, ProvisionStep, load_all, next_id, remove, save};
    use crate::endpoint::Endpoint;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "evofast-journal-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn saves_loads_and_removes_a_journal_without_credentials() {
        let dir = temp_dir("basic");
        let op = Operation {
            version: 1,
            id: next_id(&dir, 1000),
            kind: OperationKind::Provision,
            profile_id: "named-1".into(),
            display_name: "Demo".into(),
            hostname: "demo.example.com".into(),
            endpoint: Endpoint::v4(5173),
            account_id: "acc-1".into(),
            zone_id: "zone-1".into(),
            zone_name: "example.com".into(),
            tunnel_id: Some("tun-1".into()),
            dns_record_id: None,
            tunnel_name: "evofast-demo.example.com".into(),
            step: ProvisionStep::Tunnel,
            status: OperationStatus::InProgress,
            error: None,
            created_at_ms: 1000,
            updated_at_ms: 1000,
        };
        save(&dir, &op).expect("save journal");
        let loaded = load_all(&dir);
        assert_eq!(loaded, vec![op.clone()]);
        assert!(op.has_outstanding_resources());
        assert!(op.is_recoverable());

        let path = dir.join("operations").join(format!("{}.json", op.id));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("token"));
        assert!(!text.contains("Bearer"));

        remove(&dir, &op.id);
        assert!(load_all(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ids_do_not_collide_and_damaged_files_are_skipped() {
        let dir = temp_dir("ids");
        let first = next_id(&dir, 42);
        std::fs::create_dir_all(dir.join("operations")).unwrap();
        std::fs::write(dir.join("operations").join(format!("{first}.json")), "{}").unwrap();
        let second = next_id(&dir, 42);
        assert_ne!(first, second);
        std::fs::write(dir.join("operations").join("broken.json"), "{ nope").unwrap();
        assert!(load_all(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
