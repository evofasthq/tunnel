//! Secret storage via the OS keychain.
//!
//! Credentials never live in plaintext files, TSX state, or logs. This module
//! is the only place that reads and writes secrets, and it uses the platform
//! keychain. If the keychain is unavailable, operations return an error rather
//! than falling back to plaintext.
//!
//! Service name is `evofast-tunnel` (see `architecture.md` §7). M0.6 proves the
//! Windows Credential Manager path and the strict no-plaintext-fallback rule.

#[cfg(windows)]
mod platform {
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };

    /// The keychain service name used for every credential. Development
    /// builds use their own service so they never share credentials with an
    /// installed stable/beta app.
    pub const SERVICE: &str = "evofast-tunnel";

    pub fn service() -> &'static str {
        if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            SERVICE
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Target name for a credential key under the service.
    fn target(key: &str) -> Vec<u16> {
        wide(&format!("{}:{key}", service()))
    }

    /// Stores `secret` under `key` in the Windows Credential Manager.
    ///
    /// Returns `Err` if the credential store is unavailable. There is no
    /// plaintext fallback.
    pub fn set_secret(key: &str, secret: &str) -> Result<(), String> {
        let mut target = target(key);
        let mut user = wide("evofast-tunnel");
        let mut blob = secret.as_bytes().to_vec();
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: ptr::null_mut(),
            TargetAlias: ptr::null_mut(),
            UserName: user.as_mut_ptr(),
        };
        unsafe {
            if CredWriteW(&cred, 0) == 0 {
                return Err("CredWriteW failed: credential store unavailable".into());
            }
        }
        Ok(())
    }

    /// Reads the secret under `key`. Returns `Ok(None)` when absent.
    pub fn get_secret(key: &str) -> Result<Option<String>, String> {
        let target = target(key);
        let mut pcred: *mut CREDENTIALW = ptr::null_mut();
        unsafe {
            let ok = CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred);
            if ok == 0 {
                let err = windows_sys::Win32::Foundation::GetLastError();
                if err == ERROR_NOT_FOUND {
                    return Ok(None);
                }
                return Err("CredReadW failed: credential store unavailable".into());
            }
            let cred = &*pcred;
            let bytes =
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            let secret = String::from_utf8_lossy(bytes).into_owned();
            CredFree(pcred as *const core::ffi::c_void);
            Ok(Some(secret))
        }
    }

    /// Deletes the secret under `key`. Returns `Ok(false)` when absent.
    pub fn delete_secret(key: &str) -> Result<bool, String> {
        let target = target(key);
        unsafe {
            if CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) == 0 {
                let err = windows_sys::Win32::Foundation::GetLastError();
                if err == ERROR_NOT_FOUND {
                    return Ok(false);
                }
                return Err("CredDeleteW failed: credential store unavailable".into());
            }
        }
        Ok(true)
    }
}

#[cfg(unix)]
mod platform {
    use keyring::Entry;

    /// The keychain service name used for every credential. Development
    /// builds use their own service so they never share credentials with an
    /// installed stable/beta app.
    pub const SERVICE: &str = "evofast-tunnel";

    pub fn service() -> &'static str {
        if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            SERVICE
        }
    }

    /// Builds an entry for `key`. On macOS this is the login Keychain and on
    /// Linux the Secret Service (GNOME Keyring / KWallet through D-Bus). The
    /// keyring crate refuses to fall back to plaintext; when the secret
    /// service is unavailable we return an error instead of storing a file.
    fn entry(key: &str) -> Result<Entry, String> {
        Entry::new(service(), key).map_err(|_| {
            "Your keychain is unavailable. Unlock your desktop's keychain and try again."
                .to_owned()
        })
    }

    fn unavailable(_reason: keyring::Error) -> String {
        "Your keychain is locked or unavailable. Unlock it to continue.".to_owned()
    }

    /// Stores `secret` under `key` in the OS keychain.
    pub fn set_secret(key: &str, secret: &str) -> Result<(), String> {
        let entry = entry(key)?;
        entry
            .set_password(secret)
            .map_err(unavailable)
    }

    /// Reads the secret under `key`. Returns `Ok(None)` when absent.
    pub fn get_secret(key: &str) -> Result<Option<String>, String> {
        let entry = entry(key)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(unavailable(error)),
        }
    }

    /// Deletes the secret under `key`. Returns `Ok(false)` when absent.
    pub fn delete_secret(key: &str) -> Result<bool, String> {
        let entry = entry(key)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(error) => Err(unavailable(error)),
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    /// The keychain service name used for every credential.
    pub const SERVICE: &str = "evofast-tunnel";

    pub fn service() -> &'static str {
        if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            SERVICE
        }
    }

    pub fn set_secret(_key: &str, _secret: &str) -> Result<(), String> {
        Err("keychain not implemented on this target yet".into())
    }

    pub fn get_secret(_key: &str) -> Result<Option<String>, String> {
        Err("keychain not implemented on this target yet".into())
    }

    pub fn delete_secret(_key: &str) -> Result<bool, String> {
        Err("keychain not implemented on this target yet".into())
    }
}

pub use platform::SERVICE;
use platform as backend;

/// Test-only in-memory secret store so keychain-dependent tests can run on
/// machines without a desktop keyring (CI, headless Linux). Enabled only in
/// debug builds when `EVOFAST_TUNNEL_TEST_SECRETS=memory`; release builds
/// always use the OS keychain and never a plaintext or in-memory fallback.
#[cfg(debug_assertions)]
mod test_store {
    use std::collections::HashMap;
    use std::sync::Mutex;

    static STORE: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

    pub fn enabled() -> bool {
        std::env::var("EVOFAST_TUNNEL_TEST_SECRETS").as_deref() == Ok("memory")
    }

    pub fn set(key: &str, secret: &str) {
        let mut guard = STORE.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .get_or_insert_with(HashMap::new)
            .insert(key.to_owned(), secret.to_owned());
    }

    pub fn get(key: &str) -> Option<String> {
        let guard = STORE.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .and_then(|map| map.get(key).cloned())
    }

    pub fn delete(key: &str) -> bool {
        let mut guard = STORE.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .as_mut()
            .and_then(|map| map.remove(key))
            .is_some()
    }
}

/// Stores `secret` under `key` in the OS keychain (or the test store in
/// debug builds with `EVOFAST_TUNNEL_TEST_SECRETS=memory`).
pub fn set_secret(key: &str, secret: &str) -> Result<(), String> {
    #[cfg(debug_assertions)]
    if test_store::enabled() {
        test_store::set(key, secret);
        return Ok(());
    }
    backend::set_secret(key, secret)
}

/// Reads the secret under `key`. Returns `Ok(None)` when absent.
pub fn get_secret(key: &str) -> Result<Option<String>, String> {
    #[cfg(debug_assertions)]
    if test_store::enabled() {
        return Ok(test_store::get(key));
    }
    backend::get_secret(key)
}

/// Deletes the secret under `key`. Returns `Ok(false)` when absent.
pub fn delete_secret(key: &str) -> Result<bool, String> {
    #[cfg(debug_assertions)]
    if test_store::enabled() {
        return Ok(test_store::delete(key));
    }
    backend::delete_secret(key)
}

/// Keychain key for the Cloudflare user API token (management credential).
pub const API_TOKEN_KEY: &str = "cloudflare-api-token";

/// Keychain key for a named tunnel's connector token. The connector token is
/// a secret like the API token and is stored in the keychain, never in JSON.
pub fn tunnel_token_key(profile_id: &str) -> String {
    format!("tunnel-token:{profile_id}")
}

/// Keychain key for an AI integration's pairing credential. The bridge reads
/// the same entry to authenticate with the core; the token never enters JSON
/// state or the UI.
pub fn agent_token_key(integration_id: &str) -> String {
    format!("agent-token:{integration_id}")
}

/// Keychain key for a saved profile's opt-in recipient email list. The list
/// is personal data and never enters profiles.json, audit, or diagnostics.
pub fn profile_emails_key(profile_id: &str) -> String {
    format!("profile-emails:{profile_id}")
}

#[cfg(all(test, windows))]
mod tests {
    use super::{delete_secret, get_secret, set_secret};

    /// A unique key per test so parallel tests do not collide.
    fn test_key(suffix: &str) -> String {
        format!("test-{}", suffix)
    }

    #[test]
    fn stores_reads_and_deletes_a_secret_in_the_keychain() {
        let key = test_key("roundtrip");
        let _ = delete_secret(&key);

        set_secret(&key, "cloudflare-token-abc123").expect("store secret");
        let got = get_secret(&key).expect("read secret");
        assert_eq!(got.as_deref(), Some("cloudflare-token-abc123"));

        assert!(delete_secret(&key).expect("delete secret"));
        let after = get_secret(&key).expect("read deleted secret");
        assert_eq!(after, None);
    }

    #[test]
    fn absent_secret_is_none_not_an_error() {
        let key = test_key("absent");
        let _ = delete_secret(&key);
        assert_eq!(get_secret(&key).expect("read absent"), None);
        assert!(!delete_secret(&key).expect("delete absent"));
    }
}
