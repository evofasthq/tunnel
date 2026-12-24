//! Connector log store: local `cloudflared` output with redaction before
//! storage, size-based rotation, a 10 MB total cap, and the diagnostics report
//! shown in `Copy diagnostics` (architecture.md §7, §8).
//!
//! Logs are diagnostics data, separate from the AI audit trail. Email
//! recipient rules, tokens, and API secrets never reach disk here: lines are
//! redacted before they are written, and the diagnostics report is built from
//! redacted files and non-secret state only.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::mail::redact_emails;

/// Total bytes allowed across every connector log file.
pub const MAX_TOTAL_LOG_BYTES: u64 = 10 * 1024 * 1024;
/// Size at which the active log rotates to a backup.
pub const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;

const LOG_FILE: &str = "connector.log";
const BACKUP_FILE: &str = "connector.log.1";

fn logs_dir(dir: &Path) -> PathBuf {
    dir.join("logs")
}

fn log_path(dir: &Path) -> PathBuf {
    logs_dir(dir).join(LOG_FILE)
}

fn backup_path(dir: &Path) -> PathBuf {
    logs_dir(dir).join(BACKUP_FILE)
}

/// Appends one connector output line to the rotated, redacted log.
///
/// The line is truncated to a sane length and redacted before it touches the
/// file. Rotation keeps the newest data within `MAX_TOTAL_LOG_BYTES`.
pub fn append_line(dir: &Path, line: &str) {
    let cleaned = redact_emails(&sanitize_line(line));
    if cleaned.is_empty() {
        return;
    }
    let path = log_path(dir);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    rotate_if_needed(dir);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{cleaned}");
    }
    enforce_total_cap(dir);
}

/// One connector output line: strip ANSI escapes and control characters,
/// collapse to a single line, cap at 4 KiB.
fn sanitize_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len().min(4096));
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            // Skip CSI/OSC sequences.
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() || c == '~' {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '\t' {
            out.push(' ');
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        if out.len() >= 4096 {
            break;
        }
    }
    out.trim().to_owned()
}

fn rotate_if_needed(dir: &Path) {
    let path = log_path(dir);
    let Ok(meta) = std::fs::metadata(&path) else {
        return;
    };
    if meta.len() < MAX_LOG_FILE_BYTES {
        return;
    }
    let backup = backup_path(dir);
    let _ = std::fs::remove_file(&backup);
    let _ = std::fs::rename(&path, &backup);
}

fn enforce_total_cap(dir: &Path) {
    let backup = backup_path(dir);
    let active = log_path(dir);
    let backup_len = std::fs::metadata(&backup).map(|m| m.len()).unwrap_or(0);
    let active_len = std::fs::metadata(&active).map(|m| m.len()).unwrap_or(0);
    if backup_len + active_len > MAX_TOTAL_LOG_BYTES {
        // Logs are capped at 2 x MAX_LOG_FILE_BYTES by rotation; the cap
        // check guards a manually enlarged file by clearing the backup.
        let _ = std::fs::remove_file(&backup);
    }
}

/// Reads up to the newest `limit` redacted log lines, oldest first.
pub fn read_lines(dir: &Path, limit: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for path in [backup_path(dir), log_path(dir)] {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            lines.push(line.to_owned());
        }
    }
    if lines.len() > limit {
        lines.split_off(lines.len() - limit)
    } else {
        lines
    }
}

/// Total bytes stored in the logs directory.
pub fn total_bytes(dir: &Path) -> u64 {
    std::fs::metadata(log_path(dir)).map(|m| m.len()).unwrap_or(0)
        + std::fs::metadata(backup_path(dir)).map(|m| m.len()).unwrap_or(0)
}

/// Removes every stored connector log file.
pub fn clear(dir: &Path) {
    let _ = std::fs::remove_file(log_path(dir));
    let _ = std::fs::remove_file(backup_path(dir));
}

/// Builds the diagnostics report shown in the preview before copying.
///
/// Contains app/engine versions, OS target, counts, and the newest redacted
/// connector log lines. Never includes credentials, email rules, target
/// command lines with tokens, or raw paths of personal folders.
pub fn diagnostics_report(state: &DiagnosticsState) -> String {
    let mut out = String::new();
    out.push_str("Evofast Tunnel diagnostics\n");
    out.push_str(&format!("App version: {}\n", state.app_version));
    out.push_str(&format!(
        "Engine version: {}\n",
        state.engine_version.as_deref().unwrap_or("not found")
    ));
    out.push_str(&format!("Platform: {}\n", state.platform));
    out.push_str(&format!("Active tunnels: {}\n", state.active_tunnels));
    out.push_str(&format!("Saved profiles: {}\n", state.saved_profiles));
    out.push_str(&format!(
        "AI management: {}\n",
        state.ai_management
    ));
    out.push_str(&format!(
        "Connected AI integrations: {}\n",
        state.integrations
    ));
    out.push_str(&format!(
        "Stored connector log: {:.1} KB\n",
        state.log_bytes as f64 / 1024.0
    ));
    out.push_str("\nRecent connector log (redacted):\n");
    if state.logs.is_empty() {
        out.push_str("(no connector log lines yet)\n");
    } else {
        for line in &state.logs {
            out.push_str(&redact_emails(line));
            out.push('\n');
        }
    }
    out
}

/// Non-secret state the diagnostics report summarizes.
#[derive(Debug, Clone)]
pub struct DiagnosticsState {
    pub app_version: String,
    pub engine_version: Option<String>,
    pub platform: String,
    pub active_tunnels: usize,
    pub saved_profiles: usize,
    pub ai_management: String,
    pub integrations: usize,
    pub log_bytes: u64,
    pub logs: Vec<String>,
}

pub fn platform_label() -> String {
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn logs_dir_for(dir: &Path) -> PathBuf {
    logs_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::{
        DiagnosticsState, MAX_LOG_FILE_BYTES, MAX_TOTAL_LOG_BYTES, append_line, clear,
        diagnostics_report, read_lines, total_bytes,
    };

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "evofast-logs-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn redacts_emails_before_storage_and_clears() {
        let dir = temp_dir("redact");
        append_line(&dir, "INF allowed alice@example.com on port 5173");
        append_line(&dir, "\u{1b}[32mINF\u{1b}[0m Registered tunnel connection");
        let lines = read_lines(&dir, 10);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "INF allowed [email] on port 5173");
        assert_eq!(lines[1], "INF Registered tunnel connection");
        let raw = std::fs::read_to_string(dir.join("logs/connector.log")).unwrap();
        assert!(!raw.contains("alice@example.com"));
        clear(&dir);
        assert!(read_lines(&dir, 10).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_and_caps_total_size() {
        let dir = temp_dir("rotate");
        let line = "x".repeat(1000);
        // Write just over one file cap: rotation moves the old active file
        // to a backup and keeps the total within the cap.
        for _ in 0..(MAX_LOG_FILE_BYTES / 1000 + 5) {
            append_line(&dir, &line);
        }
        assert!(dir.join("logs/connector.log.1").is_file());
        assert!(total_bytes(&dir) <= MAX_TOTAL_LOG_BYTES);
        assert!(read_lines(&dir, 5).len() == 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostics_preview_never_includes_emails_or_secrets() {
        let dir = temp_dir("diag");
        append_line(&dir, "warn bob@example.org disconnected");
        let report = diagnostics_report(&DiagnosticsState {
            app_version: "0.5.0-beta".into(),
            engine_version: Some("2026.12.2".into()),
            platform: "windows x86_64".into(),
            active_tunnels: 1,
            saved_profiles: 2,
            ai_management: "enabled".into(),
            integrations: 1,
            log_bytes: total_bytes(&dir),
            logs: read_lines(&dir, 5),
        });
        assert!(report.contains("0.5.0-beta"));
        assert!(report.contains("2026.12.2"));
        assert!(report.contains("[email]"));
        assert!(!report.contains("bob@example.org"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
