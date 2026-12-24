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

    /// The keychain service name used for every credential.
    pub const SERVICE: &str = "evofast-tunnel";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Target name for a credential key under the service.
    fn target(key: &str) -> Vec<u16> {
        wide(&format!("{SERVICE}:{key}"))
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

#[cfg(not(windows))]
mod platform {
    /// The keychain service name used for every credential.
    pub const SERVICE: &str = "evofast-tunnel";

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

pub use platform::{SERVICE, delete_secret, get_secret, set_secret};

/// Keychain key for the Cloudflare user API token (management credential).
pub const API_TOKEN_KEY: &str = "cloudflare-api-token";

/// Keychain key for a named tunnel's connector token. The connector token is
/// a secret like the API token and is stored in the keychain, never in JSON.
pub fn tunnel_token_key(profile_id: &str) -> String {
    format!("tunnel-token:{profile_id}")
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
