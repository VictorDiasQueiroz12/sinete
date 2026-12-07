//! What an agent's session token and device id come to.
//!
//! The agent opens no portal, so the portal list that lived here is gone
//! (plan 0006, section 4.7); the check of the token stays. The caller
//! presents the agent session token and the device id; the Vault checks them
//! with `custody.agent_session`, the same function it applies at every
//! signature, so a token only works for the device it was issued to.
//!
//! - A device an administrator did not release is [`Access::NotReleased`].
//! - A released device with a live session is [`Access::Released`].
//! - Anything else is [`Access::Invalid`], and never says why.

use aws_lc_rs::digest;
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::pairing::{self, PairingError, TOKEN_PREFIX};

/// What a token and a device id come to. The native routes of plan 0006 check
/// the session with it.
pub(crate) enum Access {
    /// A live session on a released device.
    Released {
        /// The person the session belongs to.
        user: Uuid,
        /// Their organization.
        organization: Uuid,
        /// The browser session the agent session hangs from.
        session: Uuid,
        /// Until when the person's recent identity confirmation counts, if
        /// they gave one.
        use_confirmed_until: Option<OffsetDateTime>,
    },
    /// A live session on a device nobody released yet.
    NotReleased,
    /// Anything else: an unknown, expired or revoked token, another device's
    /// token, a disabled person, a revoked device. Never says which.
    Invalid,
}

/// Checks `token` for `device`.
///
/// # Errors
/// Storage errors.
pub(crate) async fn access(
    tx: &mut Transaction<'_, Postgres>,
    token: &str,
    device: &str,
) -> Result<Access, PairingError> {
    if !well_formed(token) || !pairing::valid_device_id(device) {
        return Ok(Access::Invalid);
    }
    let hash = digest::digest(&digest::SHA256, token.as_bytes());
    let session: Option<(Uuid, Uuid, Uuid, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT user_id, organization_id, session_id, use_confirmed_until
         FROM custody.agent_session($1, $2)",
    )
    .bind(hash.as_ref())
    .bind(device)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((user, organization, session, use_confirmed_until)) = session {
        return Ok(Access::Released {
            user,
            organization,
            session,
            use_confirmed_until,
        });
    }
    let refusal: Option<String> =
        sqlx::query_scalar("SELECT custody.agent_session_refusal($1, $2)")
            .bind(hash.as_ref())
            .bind(device)
            .fetch_one(&mut **tx)
            .await?;
    Ok(match refusal.as_deref() {
        Some("device_not_released") => Access::NotReleased,
        _ => Access::Invalid,
    })
}

/// The shape of a token: the `sat.` prefix and 43 characters of base64url.
pub(crate) fn well_formed(token: &str) -> bool {
    token.strip_prefix(TOKEN_PREFIX).is_some_and(|rest| {
        rest.len() == 43
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn a_token_is_the_prefix_and_43_url_safe_characters() {
        let body = "A".repeat(43);
        assert!(well_formed(&format!("sat.{body}")));
        for bad in [
            String::new(),
            body.clone(),
            format!("sat.{}", &body[..42]),
            format!("sat.{body}A"),
            format!("sat.{}=", &body[..42]),
            format!("xat.{body}"),
        ] {
            assert!(!well_formed(&bad), "{bad}");
        }
    }
}
