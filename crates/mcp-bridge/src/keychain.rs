//! Keychain reader for AI integration credentials.
//!
//! The bridge reads the credential the desktop core stored when the user
//! approved pairing (`evofast-tunnel:agent-token:<integration id>`). Secrets
//! are never written to JSON files, logs, or stdio.

#[cfg(windows)]
mod platform {
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{
        CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
    };

    const SERVICE: &str = "evofast-tunnel";

    /// Development builds read from the dev service, matching the core.
    fn service() -> &'static str {
        if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            SERVICE
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Reads a credential key the core stored, for example
    /// `agent-token:int-1`. The key is the non-secret reference from the
    /// pairing pointer; the value stays in the OS credential store.
    pub fn get_secret(key: &str) -> Result<Option<String>, String> {
        let target = wide(&format!("{}:{key}", service()));
        let mut pcred: *mut CREDENTIALW = ptr::null_mut();
        unsafe {
            let ok = CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred);
            if ok == 0 {
                let err = windows_sys::Win32::Foundation::GetLastError();
                if err == ERROR_NOT_FOUND {
                    return Ok(None);
                }
                return Err("Your credential store is locked or unavailable. Unlock it to continue."
                    .into());
            }
            let cred = &*pcred;
            let bytes =
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            let secret = String::from_utf8_lossy(bytes).into_owned();
            CredFree(pcred as *const core::ffi::c_void);
            if secret.is_empty() {
                Ok(None)
            } else {
                Ok(Some(secret))
            }
        }
    }
}

#[cfg(unix)]
mod platform {
    /// Reads a credential key the core stored, for example
    /// `agent-token:int-1`, from the desktop's Secret Service (Linux) or
    /// login Keychain (macOS).
    pub fn get_secret(key: &str) -> Result<Option<String>, String> {
        let service = if cfg!(debug_assertions) {
            "evofast-tunnel-dev"
        } else {
            "evofast-tunnel"
        };
        let entry = keyring::Entry::new(service, key)
            .map_err(|_| "Your keychain is unavailable. Unlock it to continue.".to_owned())?;
        match entry.get_password() {
            Ok(secret) if secret.is_empty() => Ok(None),
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err("Your keychain is locked or unavailable. Unlock it to continue.".to_owned()),
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    pub fn get_secret(_key: &str) -> Result<Option<String>, String> {
        Err("keychain not implemented on this target yet".into())
    }
}

pub use platform::get_secret;
