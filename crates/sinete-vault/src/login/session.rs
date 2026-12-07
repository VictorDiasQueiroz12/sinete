//! Cookies and session facts.
//!
//! The cookies keep the names, the format and the hashing of the console's
//! (`sinete-site`, `auth.rs`), so a session row the console wrote is accepted
//! here after the cutover. The session facts are what the console derives from
//! a session row on every page (`session_access` and `eligible_role` in its
//! `http.rs`), computed in the Vault so the console can read them over the
//! internal endpoint instead of the tables.

use axum::http::{HeaderMap, HeaderValue, header};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{PgExecutor, Postgres, Transaction};
use zeroize::Zeroizing;

use super::oidc::{LOGIN_TTL, OidcClient};
use super::{LoginError, store};

/// Lifetime of a browser session.
pub(crate) const SESSION_SECONDS: i64 = 8 * 60 * 60;

/// The two cookies of the login routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CookieKind {
    /// The browser session: `__Host-sinete-session`, `SameSite=Strict`.
    Session,
    /// Binds a sign-in in flight to its browser: `__Host-sinete-oidc`,
    /// `SameSite=Lax`, because the provider's redirect back is a cross-site
    /// navigation that must carry it.
    Oidc,
}

impl CookieKind {
    fn name(self) -> &'static str {
        match self {
            Self::Session => "__Host-sinete-session",
            Self::Oidc => "__Host-sinete-oidc",
        }
    }

    fn seconds(self) -> i64 {
        match self {
            Self::Session => SESSION_SECONDS,
            Self::Oidc => i64::from(LOGIN_TTL),
        }
    }

    fn same_site(self) -> &'static str {
        match self {
            Self::Session => "Strict",
            Self::Oidc => "Lax",
        }
    }
}

/// The token in the cookie `kind`, when exactly one cookie of that name is
/// present and its value has the shape of a token (64 lowercase hex
/// characters). Duplicates, and values of another shape, give `None`.
pub(crate) fn cookie_token(headers: &HeaderMap, kind: CookieKind) -> Option<SecretString> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|cookies| cookies.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter(|(name, _)| *name == kind.name())
        .map(|(_, value)| value);
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let token = SecretString::from(value.to_owned());
    super::proof_hash(&token).ok()?;
    Some(token)
}

/// The `Set-Cookie` header that sets the cookie `kind` to `token`, or clears
/// it when there is none. `Path=/`, `HttpOnly`, `Secure` and the `__Host-`
/// prefix, which forbids a `Domain`. The header value is marked sensitive.
///
/// # Errors
/// [`LoginError::Encoding`] if the value is not a valid header value.
pub(crate) fn set_cookie(
    kind: CookieKind,
    token: Option<&SecretString>,
) -> Result<HeaderValue, LoginError> {
    let (value, max_age) = match token {
        Some(token) => (token.expose_secret(), kind.seconds()),
        None => ("", 0),
    };
    let encoded = Zeroizing::new(format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite={}; Secure",
        kind.name(),
        kind.same_site()
    ));
    let mut header = HeaderValue::from_str(&encoded).map_err(|_| LoginError::Encoding)?;
    header.set_sensitive(true);
    Ok(header)
}

/// What the Vault knows about a live session after the checks of
/// [`lookup`].
pub(crate) struct Access {
    /// The session row with its effective administrator and auditor roles.
    pub(crate) session: store::Session,
    /// Whether the session has no SSO registration. The Vault serves SSO only,
    /// so this is always `false`.
    pub(crate) local: bool,
    /// Whether a fresh confirmation could raise the session to an
    /// administrator or auditor role.
    pub(crate) may_elevate: bool,
    /// Whether a fresh confirmation could raise the session to administrator.
    pub(crate) may_elevate_admin: bool,
    /// The issuer of the client that answered: the identity provider this
    /// installation's active registration names.
    pub(crate) issuer: String,
}

/// Looks up the session whose cookie hashes to `hash` for `origin`, inside the
/// registration lock, and derives what the console needs to know about it.
/// `None` when the session is unknown, expired, of another origin or another
/// registration, or its user is disabled; the caller must not say which.
///
/// # Errors
/// [`LoginError::InactivePolicy`] when the client's registration is not the
/// active one, and storage errors.
pub(crate) async fn lookup(
    tx: &mut Transaction<'_, Postgres>,
    client: &OidcClient,
    origin: &str,
    hash: &[u8],
) -> Result<Option<Access>, LoginError> {
    let Some((session, local)) = resolve(tx, client, origin, hash).await? else {
        return Ok(None);
    };
    let may_elevate = eligible(&mut **tx, client, &session, false).await?;
    let may_elevate_admin = eligible(&mut **tx, client, &session, true).await?;
    Ok(Some(Access {
        session,
        local,
        may_elevate,
        may_elevate_admin,
        issuer: client.issuer().to_owned(),
    }))
}

/// As [`lookup`], without the elevation facts. Returns the session and the
/// `local` flag.
///
/// # Errors
/// As [`lookup`].
pub(crate) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    client: &OidcClient,
    origin: &str,
    hash: &[u8],
) -> Result<Option<(store::Session, bool)>, LoginError> {
    store::require_current(tx, client.registration()).await?;
    let Some(session) = store::session_by_hash(&mut **tx, origin, hash, false).await? else {
        return Ok(None);
    };
    access(&mut **tx, client, session).await
}

/// Applies the registration and the role lease to a session row: a session of
/// another registration is refused, and the administrator or auditor role
/// counts only while the account's last observation still grants it and the
/// lease has not ended.
pub(crate) async fn access<'e>(
    db: impl PgExecutor<'e>,
    client: &OidcClient,
    mut session: store::Session,
) -> Result<Option<(store::Session, bool)>, LoginError> {
    // The Vault serves SSO only: a session with no registration is never
    // accepted, so `local` is always false.
    let Some(registration) = session.oidc_registration.as_deref() else {
        return Ok(None);
    };
    if registration != client.registration() {
        return Ok(None);
    }
    session.is_admin = false;
    let lease = session
        .oidc_admin_issued_at
        .map(|issued_at| (issued_at, true))
        .or_else(|| {
            session
                .oidc_auditor_issued_at
                .map(|issued_at| (issued_at, false))
        });
    if let Some((issued_at, is_admin)) = lease {
        let current =
            store::oidc_role_is_current(db, session.id, client.issuer(), issued_at, is_admin)
                .await?;
        if !current {
            session.oidc_privileged_until = None;
        }
        session.is_admin = current && is_admin;
        session.is_auditor = current && !is_admin;
    }
    Ok(Some((session, false)))
}

/// Whether a fresh confirmation could raise `session` to a privileged role:
/// the policy requires MFA for privileged access, the session is bound to this
/// registration, and its account may still hold the role.
pub(crate) async fn eligible<'e>(
    db: impl PgExecutor<'e>,
    client: &OidcClient,
    session: &store::Session,
    admin_only: bool,
) -> Result<bool, LoginError> {
    if !client.privileged_requires_mfa()
        || session.oidc_registration.as_deref() != Some(client.registration())
    {
        return Ok(false);
    }
    store::eligible_role(
        db,
        session.id,
        client.registration(),
        client.issuer(),
        admin_only,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::new_proof;

    fn headers(cookies: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        }
        headers
    }

    #[test]
    fn cookies_carry_the_attributes_the_console_sets() {
        let token = new_proof().unwrap();
        let session = set_cookie(CookieKind::Session, Some(&token)).unwrap();
        assert!(session.is_sensitive());
        let session = session.to_str().unwrap();
        assert!(session.starts_with("__Host-sinete-session="));
        assert!(session.ends_with("; Path=/; Max-Age=28800; HttpOnly; SameSite=Strict; Secure"));
        let oidc = set_cookie(CookieKind::Oidc, Some(&token)).unwrap();
        assert!(oidc.is_sensitive());
        let oidc = oidc.to_str().unwrap();
        assert!(oidc.starts_with("__Host-sinete-oidc="));
        assert!(oidc.ends_with("; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Secure"));
        // The `__Host-` prefix forbids a Domain attribute.
        assert!(!session.contains("Domain") && !oidc.contains("Domain"));
    }

    #[test]
    fn clearing_a_cookie_sets_an_empty_value_and_a_zero_age() {
        let cleared = set_cookie(CookieKind::Session, None).unwrap();
        assert_eq!(
            cleared.to_str().unwrap(),
            "__Host-sinete-session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"
        );
    }

    #[test]
    #[allow(
        clippy::manual_assert_eq,
        reason = "Do not print login proofs on assertion failure"
    )]
    fn only_one_well_formed_cookie_of_the_right_name_is_a_token() {
        let token = new_proof().unwrap();
        let value = token.expose_secret();
        let mixed = format!("a=b; __Host-sinete-session={value}; c=d");
        let good = headers(&[mixed.as_str()]);
        let found = cookie_token(&good, CookieKind::Session).unwrap();
        assert!(found.expose_secret() == value);
        assert!(cookie_token(&good, CookieKind::Oidc).is_none());
        let first = format!("__Host-sinete-session={value}");
        let split = headers(&[first.as_str(), "other=1; __Host-sinete-oidc=x"]);
        assert!(cookie_token(&split, CookieKind::Session).is_some());

        let twice = headers(&[first.as_str(), first.as_str()]);
        assert!(cookie_token(&twice, CookieKind::Session).is_none());
        for bad in [
            "__Host-sinete-session=",
            "__Host-sinete-session=short",
            "__Host-sinete-session=ABCDEF",
            "sinete-session=value",
        ] {
            assert!(cookie_token(&headers(&[bad]), CookieKind::Session).is_none());
        }
        let upper = format!("__Host-sinete-session={}", value.to_ascii_uppercase());
        assert!(cookie_token(&headers(&[upper.as_str()]), CookieKind::Session).is_none());
    }
}
