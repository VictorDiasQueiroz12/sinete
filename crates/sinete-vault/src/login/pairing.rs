//! Device pairing and the agent session token (plan 0003, slice L9, ported
//! from the console's `device_pair.rs` to run as the Vault's database role;
//! plan 0005, slice S1, for the device key and certificate).
//!
//! A machine asks for a pairing with its own public key, a name, an operating
//! system and a challenge (the SHA-256 of a verifier it keeps). The Vault
//! derives the device id from the key ([`DeviceKey`]). A signed-in person types
//! the user code and approves the device: that records the device (see
//! [`devices`]) and binds the pairing to the person's session. The machine then
//! redeems the pairing with its verifier and gets an agent session token, a
//! bearer credential of the `sat.` shape that `custody.agent_session`
//! validates, and a device certificate for its key. The database stores only
//! the SHA-256 of the token. The 5-minute pairing, the 8-hour token and the
//! one-time redemption are the console's, unchanged.
//!
//! The token is not enough to use a certificate: `custody.agent_session` also
//! requires that an administrator released the device (see [`devices`]).
//!
//! Every function that writes takes the caller's transaction or opens its own
//! and commits it together with its ledger event. The statements are the
//! console's, kept textually close.

use aws_lc_rs::{constant_time, digest, rand};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use sinete_core::audit::EventKind;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::device_ca::{DeviceCa, IssuedCertificate};
use super::device_key::DeviceKey;
use super::{LoginError, devices, store};

/// Prefix of an agent session token.
pub(crate) const TOKEN_PREFIX: &str = "sat.";
/// Most computers one person may have confirmed that nobody released or revoked
/// yet. Past it a further confirmation is refused until an administrator
/// releases or revokes one, so one account cannot fill the administrators' list.
pub(crate) const MAX_WAITING_PER_USER: i64 = 5;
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
    /// The device certificate could not be signed.
    #[error("could not issue the device certificate")]
    Certificate,
    /// The person already has [`MAX_WAITING_PER_USER`] computers waiting for
    /// release.
    #[error("too many computers wait for release")]
    TooManyWaiting,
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

/// What a machine sent to start a pairing, after validation.
pub(crate) struct NewPairing<'a> {
    /// The device's public key. The Vault derives the device id from it.
    pub(crate) key: &'a DeviceKey,
    /// The computer's name. Display only and untrusted.
    pub(crate) name: &'a str,
    /// Its operating system. Display only and untrusted.
    pub(crate) os: &'a str,
    /// The address the gateway saw, when it told the Vault.
    pub(crate) remote_addr: Option<&'a str>,
    /// Base64url of the SHA-256 of the verifier the machine keeps.
    pub(crate) challenge: &'a str,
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
    /// The pairing belongs to a device an administrator revoked.
    Revoked,
    /// The credential was issued. It is not stored anywhere in this form.
    Issued {
        /// The bearer token, shown once.
        token: Zeroizing<String>,
        /// Unix seconds at which it stops working.
        expires_at: i64,
        /// The certificate for the machine's key.
        certificate: IssuedCertificate,
    },
}

/// The columns of a live pairing that redemption reads.
#[derive(sqlx::FromRow)]
struct Stored {
    challenge: Vec<u8>,
    session_id: Option<Uuid>,
    public_key: Option<Vec<u8>>,
}

/// The columns of a pairing a person approved.
#[derive(sqlx::FromRow)]
struct Approved {
    device_id: String,
    public_key: Vec<u8>,
    device_name: Option<String>,
    os: Option<String>,
    remote_addr: Option<String>,
}

/// A pairing no person approved yet, as the confirmation page shows it.
#[derive(sqlx::FromRow)]
pub(crate) struct Reviewed {
    /// The pairing id the confirm form posts back.
    pub(crate) pair_id: Uuid,
    /// The device id derived from the machine's key.
    pub(crate) device_id: String,
    /// The computer's name, as the agent sent it. Untrusted: escape it.
    pub(crate) name: String,
    /// The operating system, as the agent sent it. Untrusted: escape it.
    pub(crate) os: String,
    /// The address the gateway saw when the pairing started.
    pub(crate) remote_addr: Option<String>,
    /// When the machine started the pairing.
    pub(crate) requested_at: OffsetDateTime,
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
/// [`PairingError::Input`] for a malformed challenge;
/// [`LoginError::InactivePolicy`] when `registration` is not the active one;
/// storage errors.
pub(crate) async fn start(
    db: &PgPool,
    registration: &[u8],
    request: NewPairing<'_>,
) -> Result<Started, PairingError> {
    let challenge = decode_32(request.challenge).ok_or(PairingError::Input)?;
    let code = new_user_code()?;
    let pair_id = Uuid::now_v7();
    let mut tx = db.begin().await?;
    store::require_current(&mut tx, registration).await?;
    sqlx::query("DELETE FROM custody.agent_pairings WHERE expires_at <= clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO custody.agent_pairings
             (id, device_id, challenge, user_code_hash, expires_at,
              public_key, device_name, os, remote_addr)
         VALUES ($1, $2, $3, $4, statement_timestamp() + interval '5 minutes',
                 $5, $6, $7, $8)",
    )
    .bind(pair_id)
    .bind(request.key.id())
    .bind(&challenge[..32])
    .bind(code_hash(&code)?.as_ref())
    .bind(request.key.spki())
    .bind(request.name)
    .bind(request.os)
    .bind(request.remote_addr)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Started {
        pair_id,
        user_code: code,
    })
}

/// Redeems an approved pairing: checks the verifier against the challenge,
/// issues the agent session token and the device certificate and deletes the
/// pairing, in one transaction with the `console.device.paired` ledger event.
/// A pairing that carries no key (one the previous release started) is unknown:
/// the machine starts again.
///
/// # Errors
/// [`PairingError::Input`] for a malformed verifier;
/// [`LoginError::InactivePolicy`] when the binding is not the active
/// registration; [`PairingError::Certificate`] when the certificate cannot be
/// signed; storage and audit errors.
pub(crate) async fn redeem(
    db: &PgPool,
    binding: Binding<'_>,
    ca: &DeviceCa,
    pair_id: Uuid,
    verifier: &SecretString,
) -> Result<Redeemed, PairingError> {
    let verifier = verifier.expose_secret();
    let _decoded = decode_32(verifier).ok_or(PairingError::Input)?;
    let challenge = digest::digest(&digest::SHA256, verifier.as_bytes());
    let mut tx = db.begin().await?;
    store::require_current(&mut tx, binding.registration).await?;
    let pairing: Option<Stored> = sqlx::query_as(
        "SELECT challenge, session_id, public_key FROM custody.agent_pairings
         WHERE id = $1 AND expires_at > clock_timestamp()",
    )
    .bind(pair_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(Stored {
        challenge: expected,
        session_id: session,
        public_key,
    }) = pairing
    else {
        return Ok(Redeemed::Unknown);
    };
    if constant_time::verify_slices_are_equal(&expected, challenge.as_ref()).is_err() {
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

    // A pairing with no key cannot get a certificate.
    let Some(key) = public_key.and_then(|der| DeviceKey::from_der(&der).ok()) else {
        return Ok(Redeemed::Unknown);
    };
    let token = new_agent_token()?;
    let token_hash = digest::digest(&digest::SHA256, token.as_bytes());
    let issued = issue(&mut tx, pair_id, session, binding, token_hash.as_ref()).await?;
    let Some((device, user, organization, expires_at)) = issued else {
        // The pairing is gone, no longer qualifies, or its device was revoked.
        return Ok(
            if devices::is_revoked(&mut tx, session, key.sha256()).await? {
                Redeemed::Revoked
            } else {
                Redeemed::Unknown
            },
        );
    };
    if device != key.id() {
        return Ok(Redeemed::Unknown);
    }
    let certificate = ca
        .issue(&key, OffsetDateTime::now_utc())
        .map_err(|_| PairingError::Certificate)?;
    sqlx::query("DELETE FROM custody.agent_pairings WHERE id = $1")
        .bind(pair_id)
        .execute(&mut *tx)
        .await?;
    store::audit(
        &mut tx,
        &store::user_event(EventKind::RuleChanged, user, organization)
            .with("action", "console.device.paired")
            .with("device_id", device.as_str())
            .with("certificate_serial", certificate.serial.as_str())
            .with("certificate_not_after", certificate.not_after.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(Redeemed::Issued {
        token,
        expires_at,
        certificate,
    })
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
               AND NOT EXISTS (
                   SELECT 1 FROM custody.devices AS d
                   WHERE d.organization_id = u.organization_id AND d.device_id = p.device_id
                     AND d.revoked_at IS NOT NULL)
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
/// its device before the person confirms.
///
/// # Errors
/// [`PairingError::Input`] for a malformed code; storage errors.
pub(crate) async fn review(
    tx: &mut Transaction<'_, Postgres>,
    code: &str,
) -> Result<Option<Reviewed>, PairingError> {
    let hash = code_hash(code)?;
    Ok(sqlx::query_as(
        "SELECT id AS pair_id, device_id, COALESCE(device_name, '') AS name,
                COALESCE(os, '') AS os, remote_addr, created_at AS requested_at
         FROM custody.agent_pairings
         WHERE user_code_hash = $1 AND session_id IS NULL AND expires_at > clock_timestamp()",
    )
    .bind(hash.as_ref())
    .fetch_optional(&mut **tx)
    .await?)
}

/// Binds the pairing `pair_id` (whose user code is `code`) to the person's
/// session, records the device (see [`devices::record_pairing`]) and records
/// `console.device.approved`. `false` when no live, unapproved pairing with a
/// key matches, the device was revoked, or the person's link or session no
/// longer qualifies.
///
/// # Errors
/// [`PairingError::Input`] for a malformed code;
/// [`PairingError::TooManyWaiting`] when the person already has
/// [`MAX_WAITING_PER_USER`] other computers waiting for release (the caller
/// must roll back); storage and audit errors.
pub(crate) async fn approve(
    tx: &mut Transaction<'_, Postgres>,
    browser: Browser,
    binding: Binding<'_>,
    pair_id: Uuid,
    code: &str,
) -> Result<bool, PairingError> {
    let hash = code_hash(code)?;
    let paired: Option<Approved> = sqlx::query_as(
        "UPDATE custody.agent_pairings AS p
             SET session_id = s.id, issuer = l.issuer, subject = l.subject, registration = s.oidc_registration
             FROM custody.console_sessions AS s
             JOIN custody.console_users AS u ON u.id = s.user_id
             JOIN custody.console_oidc_links AS l ON l.user_id = u.id
             WHERE p.id = $1 AND p.user_code_hash = $2 AND p.session_id IS NULL
               AND p.expires_at > clock_timestamp() AND s.id = $3
               AND s.oidc_registration = $4 AND s.expires_at > clock_timestamp()
               AND l.issuer = $5 AND l.last_oidc_admitted AND u.disabled_at IS NULL
               AND p.public_key IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM custody.devices AS d
                   WHERE d.organization_id = u.organization_id AND d.device_id = p.device_id
                     AND d.revoked_at IS NOT NULL)
             RETURNING p.device_id, p.public_key, p.device_name, p.os, p.remote_addr",
        )
        .bind(pair_id)
        .bind(hash.as_ref())
        .bind(browser.session)
        .bind(binding.registration)
        .bind(binding.issuer)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(Approved {
        device_id: device,
        public_key,
        device_name: name,
        os,
        remote_addr,
    }) = paired
    else {
        return Ok(false);
    };
    // The key was validated when the pairing started; a row that fails here
    // was not written by `start`, and the caller rolls the binding back.
    let key = DeviceKey::from_der(&public_key).map_err(|_| PairingError::Input)?;
    if key.id() != device {
        return Err(PairingError::Input);
    }
    // Refusing here rolls the binding above back with the caller's transaction.
    devices::require_room_to_wait(tx, browser.organization, browser.user, &device).await?;
    devices::record_pairing(
        tx,
        browser.organization,
        browser.user,
        &key,
        &devices::Described {
            name: name.as_deref().unwrap_or("Unknown computer"),
            os: os.as_deref().unwrap_or("unknown"),
            remote_addr: remote_addr.as_deref(),
        },
    )
    .await?;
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

/// Whether `device` is one of `user`'s own: the person has or had an agent
/// session or an approved pairing for it, or confirmed its code first.
///
/// # Errors
/// [`PairingError::Input`] for a malformed device id; storage errors.
pub(crate) async fn owns_device(
    tx: &mut Transaction<'_, Postgres>,
    browser: Browser,
    device: &str,
) -> Result<bool, PairingError> {
    if !valid_device_id(device) {
        return Err(PairingError::Input);
    }
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM custody.agent_sessions AS a
                        JOIN custody.console_sessions AS s ON s.id = a.session_id
                        WHERE s.user_id = $1 AND a.device_id = $2)
             OR EXISTS (SELECT 1 FROM custody.agent_pairings AS p
                        JOIN custody.console_sessions AS s ON s.id = p.session_id
                        WHERE s.user_id = $1 AND p.device_id = $2)
             OR EXISTS (SELECT 1 FROM custody.devices AS d
                        WHERE d.organization_id = $3 AND d.device_id = $2
                          AND d.first_paired_by = $1)",
    )
    .bind(browser.user)
    .bind(device)
    .bind(browser.organization)
    .fetch_one(&mut **tx)
    .await?)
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

pub(crate) fn valid_device_id(value: &str) -> bool {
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
