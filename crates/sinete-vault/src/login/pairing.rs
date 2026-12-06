//! Device pairing and the agent session token (plan 0003, slice L9), ported
//! from the console's `device_pair.rs` to run as the Vault's database role.
//!
//! A machine asks for a pairing with a device id and a challenge (the SHA-256
//! of a verifier it keeps). A signed-in person types the user code and approves
//! the device. The machine then redeems the pairing with its verifier and gets
//! an agent session token, a bearer credential of the `sat1.` shape that
//! `custody.agent_session` validates. The database stores only the SHA-256 of
//! the token. The wire (5-minute pairing, 8-hour token, one-time redemption) is
//! the console's, unchanged.
//!
//! Every function that writes takes the caller's transaction or opens its own
//! and commits it together with its ledger event. The statements are the
//! console's, kept textually close.

use aws_lc_rs::{constant_time::verify_slices_are_equal, digest, rand};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use sinete_core::audit::EventKind;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{LoginError, store};

/// Prefix of an agent session token.
pub(crate) const TOKEN_PREFIX: &str = "sat1.";
/// The characters of a user code: no `0`, `1`, `I` or `O`.
const PAIRING_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Why a pairing operation did not happen.
///
/// No variant carries data: a database error can echo key values and a token
/// must never reach a log line.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PairingError {
    /// A value is malformed: a challenge, a verifier, a device id or a code.
    #[error("invalid pairing request")]
    Input,
    /// The system random generator failed.
    #[error("could not generate a pairing value")]
    Random,
    /// The login storage or the ledger refused the operation.
    #[error(transparent)]
    Login(#[from] LoginError),
}

impl From<sqlx::Error> for PairingError {
    fn from(_: sqlx::Error) -> Self {
        Self::Login(LoginError::Storage)
    }
}

/// The SSO registration and issuer a pairing is bound to, from the OIDC client.
#[derive(Clone, Copy)]
pub(crate) struct Binding<'a> {
    /// The active registration.
    pub(crate) registration: &'a [u8],
    /// The configured issuer.
    pub(crate) issuer: &'a str,
}

/// The signed-in browser session that acts on a pairing.
#[derive(Clone, Copy)]
pub(crate) struct Browser {
    /// The browser session.
    pub(crate) session: Uuid,
    /// Its user.
    pub(crate) user: Uuid,
    /// The user's organization.
    pub(crate) organization: Uuid,
}

/// A pairing a machine started.
pub(crate) struct Started {
    /// The pairing id the machine redeems with.
    pub(crate) pair_id: Uuid,
    /// The code the person types, `XXXXX-XXXXX`.
    pub(crate) user_code: String,
}

/// What a redemption came to.
pub(crate) enum Redeemed {
    /// No live pairing matches, or the verifier is wrong.
    Unknown,
    /// The pairing exists but no person approved it yet, or the approving
    /// session is gone. The machine asks again.
    Pending,
    /// The credential was issued. It is not stored anywhere in this form.
    Issued {
        /// The bearer token, shown once.
        token: Zeroizing<String>,
        /// Unix seconds at which it stops working.
        expires_at: i64,
    },
}

/// The devices a person has, as the page lists them.
pub(crate) struct Listing {
    /// Devices with a live agent session.
    pub(crate) devices: Vec<String>,
    /// Devices with an approved pairing no machine redeemed yet.
    pub(crate) pending: Vec<String>,
}

/// Records a pairing a machine asked for. It lives 5 minutes.
///
/// # Errors
/// [`PairingError::Input`] for a malformed challenge or device id;
/// [`LoginError::InactivePolicy`] when `registration` is not the active one;
/// storage errors.
pub(crate) async fn start(
    db: &PgPool,
    registration: &[u8],
    device_id: &str,
    challenge: &str,
) -> Result<Started, PairingError> {
    let challenge = decode_32(challenge).ok_or(PairingError::Input)?;
    if !valid_device_id(device_id) {
        return Err(PairingError::Input);
    }
    let code = new_user_code()?;
    let pair_id = Uuid::now_v7();
    let mut tx = db.begin().await?;
    store::require_current(&mut tx, registration).await?;
    sqlx::query("DELETE FROM custody.agent_pairings WHERE expires_at <= clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO custody.agent_pairings
             (id, device_id, challenge, user_code_hash, expires_at)
         VALUES ($1, $2, $3, $4, statement_timestamp() + interval '5 minutes')",
    )
    .bind(pair_id)
    .bind(device_id)
    .bind(&challenge[..32])
    .bind(code_hash(&code)?.as_ref())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Started {
        pair_id,
        user_code: code,
    })
}

/// Redeems an approved pairing: checks the verifier against the challenge,
/// issues the agent session token and deletes the pairing, in one transaction
/// with the `console.device.paired` ledger event.
///
/// # Errors
/// [`PairingError::Input`] for a malformed verifier;
/// [`LoginError::InactivePolicy`] when the binding is not the active
/// registration; storage and audit errors.
pub(crate) async fn redeem(
    db: &PgPool,
    binding: Binding<'_>,
    pair_id: Uuid,
    verifier: &SecretString,
) -> Result<Redeemed, PairingError> {
    let verifier = verifier.expose_secret();
    let _decoded = decode_32(verifier).ok_or(PairingError::Input)?;
    let challenge = digest::digest(&digest::SHA256, verifier.as_bytes());
    let mut tx = db.begin().await?;
    store::require_current(&mut tx, binding.registration).await?;
    let pairing: Option<(Vec<u8>, Option<Uuid>)> = sqlx::query_as(
        "SELECT challenge, session_id FROM custody.agent_pairings
         WHERE id = $1 AND expires_at > clock_timestamp()",
    )
    .bind(pair_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((expected, session)) = pairing else {
        return Ok(Redeemed::Unknown);
    };
    if verify_slices_are_equal(&expected, challenge.as_ref()).is_err() {
        return Ok(Redeemed::Unknown);
    }
    let Some(session) = session else {
        tx.commit().await?;
        return Ok(Redeemed::Pending);
    };
    // Session rotation locks the user and session before moving its pairings.
    // Use the same order and let the PC retry if rotation already won.
    if !lock_active_session(&mut tx, session).await? {
        tx.commit().await?;
        return Ok(Redeemed::Pending);
    }
    let ready = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM custody.agent_pairings
         WHERE id = $1 AND session_id = $2 AND expires_at > clock_timestamp() FOR UPDATE",
    )
    .bind(pair_id)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?;
    if ready.is_none() {
        return Ok(Redeemed::Unknown);
    }

    let token = new_agent_token()?;
    let token_hash = digest::digest(&digest::SHA256, token.as_bytes());
    let issued = issue(&mut tx, pair_id, session, binding, token_hash.as_ref()).await?;
    let Some((device, user, organization, expires_at)) = issued else {
        return Ok(Redeemed::Unknown);
    };
    sqlx::query("DELETE FROM custody.agent_pairings WHERE id = $1")
        .bind(pair_id)
        .execute(&mut *tx)
        .await?;
    store::audit(
        &mut tx,
        &store::user_event(EventKind::RuleChanged, user, organization)
            .with("action", "console.device.paired")
            .with("device_id", device),
    )
    .await?;
    tx.commit().await?;
    Ok(Redeemed::Issued { token, expires_at })
}

/// Locks the user and then the session row of a live SSO session, the order
/// session rotation uses. `false` when the session is gone, expired, has no
/// registration or its user is disabled.
///
/// # Errors
/// Storage errors.
pub(crate) async fn lock_active_session(
    tx: &mut Transaction<'_, Postgres>,
    session: Uuid,
) -> Result<bool, PairingError> {
    Ok(sqlx::query_scalar::<_, Uuid>(
        "WITH locked_user AS MATERIALIZED (
             SELECT u.id FROM custody.console_sessions AS s
             JOIN custody.console_users AS u ON u.id = s.user_id
             WHERE s.id = $1 AND s.oidc_registration IS NOT NULL
               AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL
             FOR SHARE OF u
         )
         SELECT s.id FROM custody.console_sessions AS s
         JOIN locked_user AS u ON u.id = s.user_id
         WHERE s.id = $1 AND s.oidc_registration IS NOT NULL
           AND s.expires_at > clock_timestamp()
         FOR SHARE OF s",
    )
    .bind(session)
    .fetch_optional(&mut **tx)
    .await?
    .is_some())
}

async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    pairing: Uuid,
    session: Uuid,
    binding: Binding<'_>,
    hash: &[u8],
) -> Result<Option<(String, Uuid, Uuid, i64)>, PairingError> {
    Ok(sqlx::query_as(
        "WITH issued AS (
             INSERT INTO custody.agent_sessions
                 (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
             SELECT $1, p.device_id, s.id, l.issuer, l.subject, s.oidc_registration,
                    LEAST(s.expires_at, statement_timestamp() + interval '8 hours')
             FROM custody.agent_pairings AS p
             JOIN custody.console_sessions AS s ON s.id = p.session_id
             JOIN custody.console_users AS u ON u.id = s.user_id
             JOIN custody.console_oidc_links AS l ON l.user_id = u.id
               AND l.issuer = p.issuer AND l.subject = p.subject
             WHERE p.id = $2 AND s.id = $3 AND p.expires_at > clock_timestamp()
               AND p.registration = $4 AND s.oidc_registration = $4 AND l.issuer = $5
               AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL AND l.last_oidc_admitted
             RETURNING device_id, session_id, expires_at
         )
         SELECT i.device_id, u.id, u.organization_id, trunc(extract(epoch FROM i.expires_at))::bigint
         FROM issued AS i JOIN custody.console_sessions AS s ON s.id = i.session_id
         JOIN custody.console_users AS u ON u.id = s.user_id",
    )
    .bind(hash)
    .bind(pairing)
    .bind(session)
    .bind(binding.registration)
    .bind(binding.issuer)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Finds the pairing no person approved yet whose user code is `code`, to show
/// its device before the person confirms. Returns the pairing id and device id.
///
/// # Errors
/// [`PairingError::Input`] for a malformed code; storage errors.
pub(crate) async fn review(
    tx: &mut Transaction<'_, Postgres>,
    code: &str,
) -> Result<Option<(Uuid, String)>, PairingError> {
    let hash = code_hash(code)?;
    Ok(sqlx::query_as(
        "SELECT id, device_id FROM custody.agent_pairings
         WHERE user_code_hash = $1 AND session_id IS NULL AND expires_at > clock_timestamp()",
    )
    .bind(hash.as_ref())
    .fetch_optional(&mut **tx)
    .await?)
}

/// Binds the pairing `pair_id` (whose user code is `code`) to the person's
/// session and records `console.device.approved`. `false` when no live,
/// unapproved pairing matches, or the person's link or session no longer
/// qualifies.
///
/// # Errors
/// [`PairingError::Input`] for a malformed code; storage and audit errors.
pub(crate) async fn approve(
    tx: &mut Transaction<'_, Postgres>,
    browser: Browser,
    binding: Binding<'_>,
    pair_id: Uuid,
    code: &str,
) -> Result<bool, PairingError> {
    let hash = code_hash(code)?;
    let device: Option<String> = sqlx::query_scalar(
        "UPDATE custody.agent_pairings AS p
         SET session_id = s.id, issuer = l.issuer, subject = l.subject, registration = s.oidc_registration
         FROM custody.console_sessions AS s
         JOIN custody.console_users AS u ON u.id = s.user_id
         JOIN custody.console_oidc_links AS l ON l.user_id = u.id
         WHERE p.id = $1 AND p.user_code_hash = $2 AND p.session_id IS NULL
           AND p.expires_at > clock_timestamp() AND s.id = $3
           AND s.oidc_registration = $4 AND s.expires_at > clock_timestamp()
           AND l.issuer = $5 AND l.last_oidc_admitted AND u.disabled_at IS NULL
         RETURNING p.device_id",
    )
    .bind(pair_id)
    .bind(hash.as_ref())
    .bind(browser.session)
    .bind(binding.registration)
    .bind(binding.issuer)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(device) = device else {
        return Ok(false);
    };
    store::audit(
        tx,
        &store::user_event(EventKind::RuleChanged, browser.user, browser.organization)
            .with("action", "console.device.approved")
            .with("device_id", device),
    )
    .await?;
    Ok(true)
}

/// Cancels the person's approved but unclaimed pairings of `device` and
/// revokes its agent sessions, recording `console.device.revoked` when
/// something changed. Another person's device of the same id is untouched.
///
/// # Errors
/// [`PairingError::Input`] for a malformed device id; storage and audit errors.
pub(crate) async fn revoke(
    tx: &mut Transaction<'_, Postgres>,
    browser: Browser,
    device: &str,
) -> Result<(), PairingError> {
    if !valid_device_id(device) {
        return Err(PairingError::Input);
    }
    // Cancel approved but unclaimed challenges before updating tokens. A
    // concurrent redemption either sees the cancellation or inserts its
    // credential before this transaction's UPDATE can run.
    let canceled = sqlx::query(
        "DELETE FROM custody.agent_pairings AS p USING custody.console_sessions AS s
         WHERE p.session_id = s.id AND s.user_id = $1 AND p.device_id = $2",
    )
    .bind(browser.user)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    let revoked = sqlx::query(
        "UPDATE custody.agent_sessions AS a SET revoked_at = clock_timestamp()
         FROM custody.console_sessions AS s
         WHERE a.session_id = s.id AND s.user_id = $1 AND a.device_id = $2 AND a.revoked_at IS NULL",
    )
    .bind(browser.user)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    if canceled.rows_affected() > 0 || revoked.rows_affected() > 0 {
        store::audit(
            tx,
            &store::user_event(EventKind::RuleChanged, browser.user, browser.organization)
                .with("action", "console.device.revoked")
                .with("device_id", device),
        )
        .await?;
    }
    Ok(())
}

/// The devices of `user` under `registration`, as the console's page lists
/// them: agent sessions that are live, and approved pairings not yet redeemed.
///
/// # Errors
/// Storage errors.
pub(crate) async fn listing(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    registration: &[u8],
) -> Result<Listing, PairingError> {
    let devices = sqlx::query_scalar(
        "SELECT DISTINCT a.device_id FROM custody.agent_sessions AS a
         JOIN custody.console_sessions AS s ON s.id = a.session_id
         WHERE s.user_id = $1 AND a.registration = $2 AND a.expires_at > clock_timestamp()
           AND s.expires_at > clock_timestamp() AND a.revoked_at IS NULL
         ORDER BY a.device_id",
    )
    .bind(user)
    .bind(registration)
    .fetch_all(&mut **tx)
    .await?;
    let pending = sqlx::query_scalar(
        "SELECT DISTINCT p.device_id FROM custody.agent_pairings AS p
         JOIN custody.console_sessions AS s ON s.id = p.session_id
         WHERE s.user_id = $1 AND p.registration = $2 AND p.expires_at > clock_timestamp()
           AND s.expires_at > clock_timestamp()
         ORDER BY p.device_id",
    )
    .bind(user)
    .bind(registration)
    .fetch_all(&mut **tx)
    .await?;
    Ok(Listing { devices, pending })
}

/// The user code in the form it is stored and compared in.
///
/// # Errors
/// [`PairingError::Input`] unless it is `XXXXX-XXXXX` over the code alphabet,
/// ignoring case and surrounding space.
pub(crate) fn canonical_code(code: &str) -> Result<String, PairingError> {
    let canonical = code.trim().to_ascii_uppercase();
    let bytes = canonical.as_bytes();
    if bytes.len() != 11
        || bytes[5] != b'-'
        || !bytes[..5]
            .iter()
            .chain(&bytes[6..])
            .all(|byte| PAIRING_ALPHABET.contains(byte))
    {
        return Err(PairingError::Input);
    }
    Ok(canonical)
}

fn code_hash(code: &str) -> Result<digest::Digest, PairingError> {
    Ok(digest::digest(
        &digest::SHA256,
        canonical_code(code)?.as_bytes(),
    ))
}

fn valid_device_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn decode_32(value: &str) -> Option<Zeroizing<[u8; 33]>> {
    if value.len() != 43 {
        return None;
    }
    let mut decoded = Zeroizing::new([0; 33]);
    (URL_SAFE_NO_PAD.decode_slice(value, &mut decoded[..]).ok()? == 32).then_some(decoded)
}

fn new_agent_token() -> Result<Zeroizing<String>, PairingError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::fill(&mut raw[..]).map_err(|_| PairingError::Random)?;
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]));
    Ok(Zeroizing::new(format!(
        "{TOKEN_PREFIX}{}",
        encoded.as_str()
    )))
}

fn new_user_code() -> Result<String, PairingError> {
    let mut random = [0; 10];
    rand::fill(&mut random).map_err(|_| PairingError::Random)?;
    let mut code = String::with_capacity(11);
    for (index, byte) in random.into_iter().enumerate() {
        if index == 5 {
            code.push('-');
        }
        code.push(char::from(PAIRING_ALPHABET[usize::from(byte & 31)]));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn verification_values_have_distinct_formats() {
        let code = new_user_code().unwrap();
        assert_eq!(code.len(), 11);
        assert!(code_hash(&code).is_ok());
        assert_eq!(
            code_hash(&code).unwrap().as_ref(),
            code_hash(&code.to_ascii_lowercase()).unwrap().as_ref()
        );
        assert!(code_hash("O0000-OOOOO").is_err());

        let value = URL_SAFE_NO_PAD.encode([1; 32]);
        let decoded = decode_32(&value).unwrap();
        assert_eq!(&decoded[..32], &[1; 32]);
        assert!(decode_32(&format!("{value}=")).is_none());
        assert!(decode_32(&format!("{TOKEN_PREFIX}{value}")).is_none());
        let token = new_agent_token().unwrap();
        assert!(decode_32(token.strip_prefix(TOKEN_PREFIX).unwrap()).is_some());
        // An alternate encoding of the final byte must be rejected.
        let mut suffix = URL_SAFE_NO_PAD.encode([0; 32]);
        suffix.pop();
        suffix.push('B');
        assert!(decode_32(&suffix).is_none());
        assert!(valid_device_id("PC.financeiro-01"));
        assert!(!valid_device_id(".hidden"));
        assert!(!valid_device_id("PC/financeiro"));
    }

    #[test]
    fn a_code_is_canonical_in_upper_case_without_surrounding_space() {
        assert_eq!(canonical_code(" abcde-fghjk ").unwrap(), "ABCDE-FGHJK");
        for bad in [
            "",
            "ABCDE-FGHJ",
            "ABCDEFGHJKL",
            "ABCDE_FGHJK",
            "ABCDE-FGHJ1",
        ] {
            assert!(canonical_code(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_token_is_the_prefix_and_43_characters_and_never_repeats() {
        let first = new_agent_token().unwrap();
        let second = new_agent_token().unwrap();
        assert!(first.starts_with(TOKEN_PREFIX));
        assert_eq!(first.len(), TOKEN_PREFIX.len() + 43);
        assert_ne!(first.as_str(), second.as_str());
    }
}
