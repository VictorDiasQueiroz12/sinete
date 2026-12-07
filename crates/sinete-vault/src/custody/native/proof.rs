//! The session and device-key proof every native request carries (plan 0006,
//! section 4.4, option P).
//!
//! The bearer session says which person; the proof says it is the computer
//! the session was issued to, now, once. The device signs a canonical form of
//! the request with the key whose hash its device id was derived from, and the
//! Vault remembers the nonce so the same proof is never accepted twice.

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::shared::{self, Failure, unavailable};
use crate::login::device_key::{self, DeviceKey, PROOF_SIGNATURE_LEN};
use crate::login::pairing::{self, TOKEN_PREFIX};

/// How far a proof's timestamp may be from the Vault's clock, either way.
const PROOF_SKEW_SECONDS: u64 = 60;
/// How long a proof's nonce is remembered. More than twice the skew, so a
/// proof cannot be replayed while its timestamp is still good.
const NONCE_KEEP: &str = "5 minutes";
/// Shortest and longest nonce, in bytes.
const NONCE_LEN: std::ops::RangeInclusive<usize> = 16..=32;

/// What a native request carries to prove who sends it: the bearer session
/// and a signature by the device key.
///
/// The device signs [`device_key::proof_message`] over, in order: the route's path, the
/// device id, the SHA-256 of the token, the timestamp in decimal ASCII, the
/// nonce bytes, and then the route's own fields (see each route). A proof is
/// good for one request, within a minute of the Vault's clock.
pub(in crate::custody) struct Proof<'a> {
    /// The route, as the agent called it.
    pub(in crate::custody) path: &'static str,
    /// The device id the Vault derived from the device key.
    pub(in crate::custody) device_id: &'a str,
    /// The `sat.` bearer session token.
    pub(in crate::custody) token: &'a str,
    /// Seconds since the epoch on the agent's clock.
    pub(in crate::custody) timestamp: i64,
    /// 16 to 32 random bytes, base64url without padding.
    pub(in crate::custody) nonce: &'a str,
    /// The 64-byte ECDSA signature, base64url without padding.
    pub(in crate::custody) signature: &'a str,
}

#[derive(sqlx::FromRow)]
pub(super) struct Session {
    #[sqlx(rename = "session_id")]
    pub(super) id: Uuid,
    pub(super) organization_id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) use_confirmed_until: Option<OffsetDateTime>,
}

pub(super) enum Access {
    Released(Session),
    NotReleased,
}

/// The shape of a token: the `sat.` prefix and 43 characters of base64url.
fn well_formed_token(token: &str) -> bool {
    token.strip_prefix(TOKEN_PREFIX).is_some_and(|rest| {
        rest.len() == 43
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

/// Checks the session and the proof, in this order of cost, and spends the
/// proof's nonce. Every failure is [`Failure::Unauthorized`]. A device nobody
/// released yet still proves itself, so the list can tell it apart.
pub(super) async fn authenticate(
    tx: &mut Transaction<'_, Postgres>,
    proof: &Proof<'_>,
    fields: &[&[u8]],
) -> Result<Access, Failure> {
    if !well_formed_token(proof.token)
        || !pairing::valid_device_id(proof.device_id)
        || proof.timestamp.abs_diff(shared::now_seconds()) > PROOF_SKEW_SECONDS
    {
        return Err(Failure::Unauthorized);
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(proof.nonce)
        .ok()
        .filter(|nonce| NONCE_LEN.contains(&nonce.len()))
        .ok_or(Failure::Unauthorized)?;
    let signature = URL_SAFE_NO_PAD
        .decode(proof.signature)
        .ok()
        .filter(|signature| signature.len() == PROOF_SIGNATURE_LEN)
        .ok_or(Failure::Unauthorized)?;
    let hash = digest::digest(&SHA256, proof.token.as_bytes());

    let key: Option<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT organization_id, public_key FROM custody.native_device_key($1, $2)")
            .bind(hash.as_ref())
            .bind(proof.device_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(unavailable)?;
    let (organization, der) = key.ok_or(Failure::Unauthorized)?;
    let key = DeviceKey::from_der(&der).map_err(|_| Failure::Unauthorized)?;
    if key.id() != proof.device_id {
        return Err(Failure::Unauthorized);
    }
    let timestamp = proof.timestamp.to_string();
    let token_hash: &[u8] = hash.as_ref();
    let mut parts: Vec<&[u8]> = vec![
        proof.path.as_bytes(),
        proof.device_id.as_bytes(),
        token_hash,
        timestamp.as_bytes(),
        &nonce,
    ];
    parts.extend_from_slice(fields);
    if !key.verifies(&device_key::proof_message(&parts), &signature) {
        return Err(Failure::Unauthorized);
    }
    // Only a proof that checked out reaches the table, so nobody who lacks the
    // device key can fill it.
    let fresh: bool =
        sqlx::query_scalar("SELECT custody.native_proof_accept($1, $2, $3, $4::text::interval)")
            .bind(organization)
            .bind(proof.device_id)
            .bind(&nonce)
            .bind(NONCE_KEEP)
            .fetch_one(&mut **tx)
            .await
            .map_err(unavailable)?;
    if !fresh {
        return Err(Failure::Unauthorized);
    }

    let session: Option<Session> = sqlx::query_as(
        "SELECT session_id, organization_id, user_id, use_confirmed_until
         FROM custody.agent_session($1, $2)",
    )
    .bind(hash.as_ref())
    .bind(proof.device_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)?;
    if let Some(session) = session {
        return if session.organization_id == organization {
            Ok(Access::Released(session))
        } else {
            Err(Failure::Unauthorized)
        };
    }
    // Ask why only to tell a device nobody released from every other reason.
    let refusal: Option<String> =
        sqlx::query_scalar("SELECT custody.agent_session_refusal($1, $2)")
            .bind(hash.as_ref())
            .bind(proof.device_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(unavailable)?;
    if refusal.as_deref() == Some("device_not_released") {
        Ok(Access::NotReleased)
    } else {
        Err(Failure::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_the_prefix_and_43_url_safe_characters() {
        let body = "A".repeat(43);
        assert!(well_formed_token(&format!("sat.{body}")));
        for bad in [
            String::new(),
            body.clone(),
            format!("sat.{}", &body[..42]),
            format!("sat.{body}A"),
            format!("sat.{}=", &body[..42]),
        ] {
            assert!(!well_formed_token(&bad), "{bad}");
        }
    }
}
