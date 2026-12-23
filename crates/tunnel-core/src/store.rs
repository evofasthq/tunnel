//! Versioned JSON persistence with atomic writes.
//!
//! One writer (the Rust core), no SQLite in v1. A write goes to a temporary
//! file in the same directory and is renamed over the target, so a crash
//! leaves either the old file or the new one, never a half-written file.

use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Writes `value` as JSON to `path` atomically, creating the directory when
/// needed. Returns an error message suitable for logs, not for users.
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let Some(dir) = path.parent() else {
        return Err("storage path has no parent directory".into());
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("create dir failed: {e}"))?;
    let body = serde_json::to_string_pretty(value).map_err(|e| format!("encode failed: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body).map_err(|e| format!("write failed: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename failed: {e}"))?;
    Ok(())
}

/// Reads JSON from `path`. A missing file, unreadable file, or invalid JSON
/// all return `None`: a damaged config must not block the app or destroy
/// remote resources.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::{read_json, write_json};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Sample {
        name: String,
        count: u32,
    }

    #[test]
    fn round_trips_json_atomically_and_ignores_damaged_files() {
        let dir = std::env::temp_dir().join(format!(
            "evofast-store-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("sample.json");
        let value = Sample {
            name: "demo".into(),
            count: 2,
        };
        write_json(&path, &value).expect("write");
        assert_eq!(read_json::<Sample>(&path), Some(value));
        assert!(!path.with_extension("json.tmp").exists());

        std::fs::write(&path, "{ not json").unwrap();
        assert_eq!(read_json::<Sample>(&path), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
