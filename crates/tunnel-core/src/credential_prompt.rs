//! Native credential entry for secrets.
//!
//! The API token is collected by the OS credential dialog, not by a TSX input:
//! TSX never receives or renders a secret. The dialog is shown on a worker
//! thread so the engine thread stays responsive; the caller receives the value
//! in Rust memory only and stores it in the OS keychain.

/// Shows the OS credential dialog for a secret (the password field).
///
/// Returns `Ok(Some(secret))` when the user confirmed, `Ok(None)` when they
/// cancelled, and `Err` when the dialog could not be shown.
pub fn prompt_secret(title: &str, message: &str) -> Result<Option<String>, String> {
    platform::prompt_secret(title, message)
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::Foundation::ERROR_CANCELLED;
    use windows_sys::Win32::Security::Credentials::{
        CREDUI_FLAGS_DO_NOT_PERSIST, CREDUI_FLAGS_EXCLUDE_CERTIFICATES,
        CREDUI_FLAGS_GENERIC_CREDENTIALS, CREDUI_FLAGS_PASSWORD_ONLY_OK, CREDUI_INFOW,
        CredUIPromptForCredentialsW,
    };

    const USERNAME_CAP: usize = 513;
    const PASSWORD_CAP: usize = 4096;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn prompt_secret(title: &str, message: &str) -> Result<Option<String>, String> {
        let caption = wide(title);
        let text = wide(message);
        let target = wide("EvofastTunnelCloudflareApiToken");
        let info = CREDUI_INFOW {
            cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
            hwndParent: std::ptr::null_mut(),
            pszMessageText: text.as_ptr(),
            pszCaptionText: caption.as_ptr(),
            hbmBanner: std::ptr::null_mut(),
        };
        let mut username = vec![0u16; USERNAME_CAP];
        let mut password = vec![0u16; PASSWORD_CAP];
        let mut save = 0i32;
        let flags = CREDUI_FLAGS_GENERIC_CREDENTIALS
            | CREDUI_FLAGS_DO_NOT_PERSIST
            | CREDUI_FLAGS_EXCLUDE_CERTIFICATES
            | CREDUI_FLAGS_PASSWORD_ONLY_OK;
        let code = unsafe {
            CredUIPromptForCredentialsW(
                &info,
                target.as_ptr(),
                std::ptr::null(),
                0,
                username.as_mut_ptr(),
                USERNAME_CAP as u32,
                password.as_mut_ptr(),
                PASSWORD_CAP as u32,
                &mut save,
                flags,
            )
        };
        let result = if code == ERROR_CANCELLED {
            Ok(None)
        } else if code != 0 {
            Err(format!("credential dialog failed with code {code}"))
        } else {
            let end = password
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(password.len());
            let secret = String::from_utf16_lossy(&password[..end]);
            let trimmed = secret.trim().to_owned();
            Ok(if trimmed.is_empty() { None } else { Some(trimmed) })
        };
        // Best-effort scrub of the secret from memory before dropping buffers.
        for slot in password.iter_mut() {
            *slot = 0;
        }
        result
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn prompt_secret(_title: &str, _message: &str) -> Result<Option<String>, String> {
        Err("native credential dialog is not implemented on this target yet".into())
    }
}
