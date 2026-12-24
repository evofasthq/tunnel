//! Restore bundled engine with real files: a working engine copy in the data
//! directory is created from the pristine bundled asset, and a damaged copy
//! is replaced without touching the bundled source.

use std::path::PathBuf;

use tunnel_core::Engine;

/// The preferred working engine copy is process-wide, so these tests run one
/// at a time.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "evofast-engine-m5-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn restore_creates_working_copy_and_replaces_a_damaged_one() {
    let _serial = serial();
    // Needs the real bundled cloudflared; skip when the dev resources are absent.
    let Some(source) = tunnel_core::engine::bundled_source() else {
        eprintln!("bundled cloudflared not found; skipping restore test");
        return;
    };
    let a = std::fs::read(&source).expect("read bundled engine");
    // A working copy that is not the pristine asset: corrupt the copy, not the source.
    let dir = temp_dir("restore");
    let dest = tunnel_core::engine::active_engine_dest(&dir);
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    std::fs::write(&dest, b"damaged").unwrap();

    let engine = Engine::new(Some(dir.clone()));
    // A restore needs the source to be a working binary; if the bundled source
    // itself is valid, the damaged working copy is replaced.
    let version = engine.restore_bundled_engine().expect("restore");
    assert!(version.is_some(), "restored copy reports a version");
    assert_eq!(std::fs::read(&dest).unwrap(), a, "working copy matches pristine source");
    assert!(dest.is_file());
    // Memory-engine restore (no data dir) is refused when the resolved binary
    // is the only copy and is itself the bundled asset.
    let engine = Engine::new(None);
    match engine.restore_bundled_engine() {
        Ok(v) => assert!(v.is_some()),
        Err(message) => assert!(message.contains("engine"), "{message}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_working_copy_takes_precedence_after_a_restore() {
    let _serial = serial();
    let Some(source) = tunnel_core::engine::bundled_source() else {
        eprintln!("bundled cloudflared not found; skipping preference test");
        return;
    };
    let dir = temp_dir("prefer");
    let engine = Engine::new(Some(dir.clone()));
    engine.restore_bundled_engine().expect("restore");
    let after = tunnel_core::engine::resolve_engine();
    assert!(after.is_some());
    let dest = tunnel_core::engine::active_engine_dest(&dir);
    assert_eq!(after.as_deref(), Some(dest.as_path()));
    // The bundled source stays intact.
    assert_eq!(std::fs::read(&source).unwrap(), std::fs::read(&dest).unwrap());
    // Avoid affecting later tests in this process.
    tunnel_core::engine::set_preferred_engine_copy(None);
    let _ = std::fs::remove_dir_all(&dir);
}
