//! The installation's public origin and the callback path appended to it.

use reqwest::Url;
use url::Host;

use super::OidcError;

/// Path of the callback route, appended to the origin to form the redirect URI.
pub(crate) const CALLBACK_PATH: &str = "/auth/oidc/callback";

/// The exact public HTTPS origin of the installation, such as
/// `https://vault.example.test`. The redirect URI registered with the identity
/// provider is this origin followed by [`CALLBACK_PATH`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    value: String,
}

impl Origin {
    /// Parses a canonical origin: `https`, a DNS name as host (lowercase labels
    /// of letters, digits and hyphens, a dot, a top-level label with a letter;
    /// no IP literal, no underscore, no bare `localhost`), an optional
    /// non-default port, no path, query, fragment or credentials. A
    /// `*.localhost` name is accepted, as in the console's TLS single sign-on
    /// profile; the Vault has no plain-HTTP development mode.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidConfig`] for anything else.
    pub(crate) fn parse(value: &str) -> Result<Self, OidcError> {
        let url = Url::parse(value).map_err(|_| OidcError::InvalidConfig)?;
        let Some(Host::Domain(host)) = url.host() else {
            return Err(OidcError::InvalidConfig);
        };
        if url.scheme() != "https"
            || !is_dns_name(host)
            || url.port() == Some(0)
            || url.origin().ascii_serialization() != value
        {
            return Err(OidcError::InvalidConfig);
        }
        Ok(Self {
            value: value.to_owned(),
        })
    }

    /// The origin as written, without a trailing slash.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }
}

/// The console's rule for a host name (`sinete-site`, `auth.rs`).
fn is_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.as_bytes().iter().any(u8::is_ascii_lowercase))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
