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

#[cfg(unix)]
mod platform {
    use std::process::Command;

    /// Shows a native hidden-answer dialog through the desktop's own tool:
    /// `osascript` on macOS, `zenity` or `kdialog` on Linux. The secret is
    /// read from the tool's standard output into Rust memory only.
    pub fn prompt_secret(title: &str, message: &str) -> Result<Option<String>, String> {
        #[cfg(target_os = "macos")]
        {
            let script = format!(
                "display dialog \"{}\" with title \"{}\" default answer \"\" with hidden answer buttons {{\"Cancel\", \"OK\"}} default button \"OK\" cancel button \"Cancel\"",
                escape_for_applescript(message),
                escape_for_applescript(title),
            );
            return run_dialog(
                Command::new("osascript").args(["-e", &script]),
            );
        }
        #[cfg(target_os = "linux")]
        {
            let title_arg = format!("--title={title}");
            let text_arg = format!("--text={message}");
            if let Some(result) = try_dialog(
                Command::new("zenity").args(["--password", &title_arg, &text_arg]),
            ) {
                return result;
            }
            if let Some(result) = try_dialog(
                Command::new("kdialog").args(["--password", &format!("{message} ({title})")]),
            ) {
                return result;
            }
            return Err("No native credential dialog is available. Install zenity or kdialog, or connect Cloudflare from a desktop session.".into());
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (title, message);
            Err("native credential dialog is not implemented on this target yet".into())
        }
    }

    #[cfg(target_os = "macos")]
    fn escape_for_applescript(text: &str) -> String {
        text.replace('\\', "\\\\").replace('"', "\\\"")
    }

    #[cfg(target_os = "linux")]
    fn try_dialog(command: &mut Command) -> Option<Result<Option<String>, String>> {
        // `zenity`/`kdialog` missing: try the next tool. Present but failed:
        // treat cancellation (exit 1) as cancel and other exits as errors.
        if command.get_program().is_empty() {
            return None;
        }
        let program = command.get_program().to_string_lossy().into_owned();
        match command.output() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(Err(format!("could not show {program}: {e}"))),
            Ok(output) => Some(interpret(output.status.code(), &output.stdout)),
        }
    }

    #[cfg(target_os = "macos")]
    fn run_dialog(command: &mut Command) -> Result<Option<String>, String> {
        let output = command
            .output()
            .map_err(|e| format!("could not show the macOS credential dialog: {e}"))?;
        // osascript prints `button returned:OK, text returned:<secret>` on
        // success, and exits non-zero with "User canceled" when cancelled.
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let secret = text
                .split("text returned:")
                .nth(1)
                .unwrap_or("")
                .trim()
                .to_owned();
            return Ok(if secret.is_empty() { None } else { Some(secret) });
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("User canceled") || stderr.contains("-128") {
            Ok(None)
        } else {
            Err("The credential dialog could not be shown.".into())
        }
    }

    #[cfg(target_os = "linux")]
    fn interpret(code: Option<i32>, stdout: &[u8]) -> Result<Option<String>, String> {
        match code {
            Some(0) => {
                let secret = String::from_utf8_lossy(stdout).trim().to_owned();
                Ok(if secret.is_empty() { None } else { Some(secret) })
            }
            Some(1) => Ok(None),
            _ => Err("The credential dialog was closed before a token was entered.".into()),
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    pub fn prompt_secret(_title: &str, _message: &str) -> Result<Option<String>, String> {
        Err("native credential dialog is not implemented on this target yet".into())
    }
}
