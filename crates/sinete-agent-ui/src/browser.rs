//! Opening the device-flow verification page in the system browser.
//!
//! The URL comes from the service, which got it from the identity provider.
//! It is still checked before it reaches a child process: only plain
//! `https://` URLs without whitespace or control characters are opened, and
//! the URL is passed as a single argument, never through a shell. The check
//! and the opener are the engine's ([`sinete_agent::portal::open_url`]), the
//! same ones the `sinete-agent portal` command uses.

#[cfg(test)]
use sinete_agent::portal::MAX_URL_LEN;
pub(crate) use sinete_agent::portal::is_safe_url;

/// Opens `url` in the default browser. The opener is started, not waited
/// for. Blocking only for the process start: run it off the UI thread.
pub(crate) fn open(url: &str) -> std::io::Result<()> {
    sinete_agent::portal::open_url(url)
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
