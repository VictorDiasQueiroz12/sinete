//! Opening a URL in the user's default browser.

use std::io;

use url::Url;

/// Longest URL [`open_url`] accepts.
pub const MAX_URL_LEN: usize = 2048;

/// Whether `url` is safe to hand to the system URL opener: a plain
/// `https://` URL with a host that does not start with `-`, no whitespace
/// or control characters, and at most [`MAX_URL_LEN`] bytes.
#[must_use]
pub fn is_safe_url(url: &str) -> bool {
    url.len() <= MAX_URL_LEN
        && url
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('-'))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The systems with their own URL opener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenerOs {
    /// macOS: `open`.
    Mac,
    /// Windows: `rundll32.exe url.dll,FileProtocolHandler`.
    Windows,
    /// Linux and other Unix systems: `xdg-open`.
    Other,
}

impl OpenerOs {
    /// The system this build runs on.
    pub const CURRENT: Self = if cfg!(target_os = "macos") {
        Self::Mac
    } else if cfg!(windows) {
        Self::Windows
    } else {
        Self::Other
    };
}

/// The program and argument vector that open `url` on `os`. The URL is
/// always one argument and no shell is involved, so `?`, `&` and `%` in it
/// reach the opener unchanged. On Windows the opener is
/// `rundll32.exe url.dll,FileProtocolHandler`: unlike `explorer.exe` it
/// never falls back to opening a folder window for input it cannot parse.
#[must_use]
pub fn opener_command(os: OpenerOs, url: &str) -> (&'static str, Vec<String>) {
    match os {
        OpenerOs::Mac => ("open", vec![url.to_owned()]),
        OpenerOs::Windows => (
            "rundll32.exe",
            vec!["url.dll,FileProtocolHandler".to_owned(), url.to_owned()],
        ),
        OpenerOs::Other => ("xdg-open", vec![url.to_owned()]),
    }
}

/// Opens `url` in the user's default browser without waiting for it: the
/// one opener behind both the `portal` command and the desktop app.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] if [`is_safe_url`] rejects `url`;
/// otherwise the launcher cannot be started.
pub fn open_url(url: &str) -> io::Result<()> {
    if !is_safe_url(url) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to open an unsafe URL",
        ));
    }
    let (program, args) = opener_command(OpenerOs::CURRENT, url);
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    // Reap the launcher so it does not stay a zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// Opens the pairing page `uri` in the user's default browser (see
/// [`open_url`]).
///
/// The engine never calls this: the caller decides whether the pairing page
/// opens by itself.
///
/// # Errors
///
/// As [`open_url`].
pub fn open_default_browser(uri: &Url) -> io::Result<()> {
    open_url(uri.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_https_urls_are_safe() {
        assert!(is_safe_url("https://login.example.com/device?code=AB&x=1"));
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
        assert!(matches!(
            open_url("http://example.com/"),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[test]
    fn opener_argument_vector_keeps_the_url_whole_on_every_system() {
        let url = "https://login.example.com/device?user_code=AB-CD&state=x%20y&next=%2F";
        assert_eq!(
            opener_command(OpenerOs::Windows, url),
            (
                "rundll32.exe",
                vec!["url.dll,FileProtocolHandler".to_owned(), url.to_owned()]
            )
        );
        assert_eq!(
            opener_command(OpenerOs::Mac, url),
            ("open", vec![url.to_owned()])
        );
        assert_eq!(
            opener_command(OpenerOs::Other, url),
            ("xdg-open", vec![url.to_owned()])
        );
        // The running system's rule is one of the three.
        let current = opener_command(OpenerOs::CURRENT, url);
        assert_eq!(current.1.last().map(String::as_str), Some(url));
    }
}
