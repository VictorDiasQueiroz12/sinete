//! Opening the device-flow verification page in the system browser.
//!
//! The URL comes from the service, which got it from the identity provider.
//! It is still checked here before it reaches a child process: only plain
//! `https://` URLs without whitespace or control characters are opened, and
//! the URL is passed as a single argument, never through a shell.

use std::process::Command;

/// Longest URL accepted.
const MAX_URL_LEN: usize = 2048;

/// Whether `url` is safe to hand to the system URL opener.
pub(crate) fn is_safe_url(url: &str) -> bool {
    url.len() <= MAX_URL_LEN
        && url
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('-'))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Opens `url` in the default browser and waits for the opener to exit.
/// Blocking: run it off the UI thread.
pub(crate) fn open(url: &str) -> std::io::Result<()> {
    if !is_safe_url(url) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to open an unsafe URL",
        ));
    }
    let status = opener(url).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("the URL opener failed"))
    }
}

#[cfg(target_os = "macos")]
fn opener(url: &str) -> Command {
    let mut command = Command::new("open");
    command.arg(url);
    command
}

#[cfg(windows)]
fn opener(url: &str) -> Command {
    let mut command = Command::new("rundll32.exe");
    command.arg("url.dll,FileProtocolHandler").arg(url);
    command
}

#[cfg(not(any(target_os = "macos", windows)))]
fn opener(url: &str) -> Command {
    let mut command = Command::new("xdg-open");
    command.arg(url);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_https_urls_are_safe() {
        assert!(is_safe_url("https://login.example.com/device?code=AB"));
        for bad in [
            "http://login.example.com/device",
            "file:///etc/passwd",
            "https://",
            "https://--help",
            "https://example.com/a b",
            "https://example.com/\n",
            "javascript:alert(1)",
            "",
        ] {
            assert!(!is_safe_url(bad), "accepted {bad:?}");
        }
        assert!(!is_safe_url(&format!(
            "https://example.com/{}",
            "a".repeat(MAX_URL_LEN)
        )));
    }
}
