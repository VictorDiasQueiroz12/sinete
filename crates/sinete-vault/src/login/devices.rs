//! The device records and their release (plan 0005, sections 4.3 and 6).
//!
//! A device is one public key (see `DeviceKey` in `device_key`).
//! The Vault records it when a person confirms the pairing's code, and from then
//! on it is *waiting for release*. An agent session works from a device only
//! after an administrator released it and while nobody revoked it:
//! `custody.agent_session` joins this table, so a caller that forgets to check
//! fails closed.
//!
//! # Who may release
//!
//! One administrator. The route (`POST /devices` with `action=release`) takes
//! the administrator through [`admin::require_admin`](super::admin::require_admin):
//! a live session of this registration whose administrator role is current.
//! There is no quorum, because a release lets nobody use a certificate: a
//! certificate still needs a published usage rule, which keeps its own quorum.
//! The person who confirmed the code may release the device, so on an
//! installation with one administrator the six-step first run works.
//!
//! # Records
//!
//! Release and revocation each write one ledger event in the transaction that
//! changes the row, so either both happen or neither does:
//!
//! - `console.device.released`: the administrator is the actor; the event
//!   carries the device and the person who first confirmed its code.
//! - `console.device.revoked` with `scope=administrator`: the administrator is
//!   the actor; the event carries the device.
//!
//! Revocation by an administrator is final for that key: the device cannot be
//! confirmed again. The agent makes a new key to start over.

use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::device_key::DeviceKey;
use super::pairing::{Browser, PairingError};
use super::store;

/// Most rows of one list.
const LIST_LIMIT: i64 = 200;

/// What the agent said about itself. Display only.
pub(crate) struct Described<'a> {
    /// The computer's name.
    pub(crate) name: &'a str,
    /// Its operating system.
    pub(crate) os: &'a str,
    /// The address the gateway saw.
    pub(crate) remote_addr: Option<&'a str>,
}

/// A device row as the Computadores page lists it.
#[derive(sqlx::FromRow)]
pub(crate) struct Listed {
    /// The device id.
    pub(crate) device_id: String,
    /// The computer's name, as the agent sent it. Untrusted: escape it.
    pub(crate) name: String,
    /// The operating system, as the agent sent it. Untrusted: escape it.
    pub(crate) os: String,
    /// The address the gateway saw.
    pub(crate) remote_addr: Option<String>,
    /// When the code was last confirmed while the device was unreleased, or
    /// when it was released for a released device.
    pub(crate) changed_at: OffsetDateTime,
    /// The display name of the person who first confirmed the code.
    pub(crate) confirmed_by: String,
}

/// The devices of an organization, split as the page shows them.
pub(crate) struct Devices {
    /// Confirmed and not released: the "waiting for release" list.
    pub(crate) waiting: Vec<Listed>,
    /// Released and not revoked, each with its "revoke" button.
    pub(crate) released: Vec<Listed>,
}

/// Fails with [`PairingError::TooManyWaiting`] when `person` already has
/// [`MAX_WAITING_PER_USER`](super::pairing::MAX_WAITING_PER_USER) computers other
/// than `device` that they confirmed and nobody released or revoked. A computer
/// the person confirmed before is not counted against itself, so confirming it
/// again always works. Takes a lock on the person's count, so two confirmations
/// at once cannot both pass.
///
/// # Errors
/// [`PairingError::TooManyWaiting`]; storage errors.
pub(crate) async fn require_room_to_wait(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    person: Uuid,
    device: &str,
) -> Result<(), PairingError> {
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))",
    )
    .bind(person.to_string())
    .execute(&mut **tx)
    .await?;
    let waiting: i64 = sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM custody.devices
         WHERE organization_id = $1 AND first_paired_by = $2 AND device_id <> $3
           AND released_at IS NULL AND revoked_at IS NULL",
    )
    .bind(organization)
    .bind(person)
    .bind(device)
    .fetch_one(&mut **tx)
    .await?;
    if waiting >= super::pairing::MAX_WAITING_PER_USER {
        return Err(PairingError::TooManyWaiting);
    }
    Ok(())
}

/// Records that `person` confirmed the code of `key`'s device.
///
/// A new key is inserted as waiting for release. A key that is already
/// recorded keeps its release and its history; while it is unreleased its name,
/// system and address are refreshed from this pairing, so the administrator
/// sees the computer as it presented itself last. A released device is never
/// renamed by a later pairing. A record of the same device id with another key
/// hash is left alone and the pairing is refused.
///
/// # Errors
/// [`PairingError::Input`] when the recorded key hash for this device id is not
/// `key`'s; storage errors.
pub(crate) async fn record_pairing(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    person: Uuid,
    key: &DeviceKey,
    described: &Described<'_>,
) -> Result<(), PairingError> {
    let written = sqlx::query(
        "INSERT INTO custody.devices AS d
             (organization_id, device_id, public_key_sha256, name, os, remote_addr, first_paired_by,
              public_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (organization_id, device_id) DO UPDATE
         SET name = EXCLUDED.name, os = EXCLUDED.os, remote_addr = EXCLUDED.remote_addr,
             paired_at = pg_catalog.clock_timestamp()
         WHERE d.released_at IS NULL AND d.revoked_at IS NULL
           AND d.public_key_sha256 = EXCLUDED.public_key_sha256",
    )
    .bind(organization)
    .bind(key.id())
    .bind(&key.sha256()[..])
    .bind(described.name)
    .bind(described.os)
    .bind(described.remote_addr)
    .bind(person)
    .bind(key.spki())
    .execute(&mut **tx)
    .await?;
    // A device recorded before the Vault kept public keys has none. The key
    // of this pairing hashes to the recorded hash, so it is that device's key:
    // keep it, whatever the device's release state, so the native routes can
    // check its proofs.
    sqlx::query(
        "UPDATE custody.devices SET public_key = $4
         WHERE organization_id = $1 AND device_id = $2 AND public_key_sha256 = $3
           AND public_key IS NULL",
    )
    .bind(organization)
    .bind(key.id())
    .bind(&key.sha256()[..])
    .bind(key.spki())
    .execute(&mut **tx)
    .await?;
    if written.rows_affected() == 0 {
        // Nothing written: either the device is released or revoked, which
        // keeps its record, or the record belongs to another key.
        let same_key: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM custody.devices
                            WHERE organization_id = $1 AND device_id = $2
                              AND public_key_sha256 = $3)",
        )
        .bind(organization)
        .bind(key.id())
        .bind(&key.sha256()[..])
        .fetch_one(&mut **tx)
        .await?;
        if !same_key {
            return Err(PairingError::Input);
        }
    }
    Ok(())
}

/// Whether the device with this key hash was revoked in the organization of
/// the person behind browser session `session`, the organization the pairing
/// belongs to. Another organization's record of the same key does not count.
///
/// # Errors
/// Storage errors.
pub(crate) async fn is_revoked(
    tx: &mut Transaction<'_, Postgres>,
    session: Uuid,
    sha256: &[u8; 32],
) -> Result<bool, PairingError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM custody.devices AS d
                        JOIN custody.console_users AS u ON u.organization_id = d.organization_id
                        JOIN custody.console_sessions AS s ON s.user_id = u.id
                        WHERE s.id = $1 AND d.public_key_sha256 = $2
                          AND d.revoked_at IS NOT NULL)",
    )
    .bind(session)
    .bind(&sha256[..])
    .fetch_one(&mut **tx)
    .await?)
}

/// Releases `device` for the organization of `administrator`, who must have
/// been checked as an administrator by the caller in this transaction, and
/// records `console.device.released`. `false` when the organization has no such
/// device, or it is already released or revoked: nothing changes and nothing
/// is recorded.
///
/// # Errors
/// [`PairingError::Input`] for a malformed device id; storage and audit
/// errors. On an audit error the caller must roll back.
pub(crate) async fn release(
    tx: &mut Transaction<'_, Postgres>,
    administrator: Browser,
    device: &str,
) -> Result<bool, PairingError> {
    if !super::pairing::valid_device_id(device) {
        return Err(PairingError::Input);
    }
    let released: Option<Uuid> = sqlx::query_scalar(
        "UPDATE custody.devices
         SET released_at = pg_catalog.clock_timestamp(), released_by = $1
         WHERE organization_id = $2 AND device_id = $3
           AND released_at IS NULL AND revoked_at IS NULL
         RETURNING first_paired_by",
    )
    .bind(administrator.user)
    .bind(administrator.organization)
    .bind(device)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(confirmed_by) = released else {
        return Ok(false);
    };
    store::audit(
        tx,
        &store::user_event(
            EventKind::RuleChanged,
            administrator.user,
            administrator.organization,
        )
        .with("action", "console.device.released")
        .with("device_id", device)
        .with("confirmed_by", confirmed_by.to_string()),
    )
    .await?;
    Ok(true)
}

/// Revokes `device` for the organization of `administrator`, as
/// [`release`] requires the caller to have checked. The device record, every
/// live agent session of the device and every approved pairing nobody redeemed
/// yet end in this transaction, and `console.device.revoked` is recorded.
/// `false` when the organization has no such device or it is already revoked.
///
/// # Errors
/// [`PairingError::Input`] for a malformed device id; storage and audit
/// errors. On an audit error the caller must roll back.
pub(crate) async fn revoke(
    tx: &mut Transaction<'_, Postgres>,
    administrator: Browser,
    device: &str,
) -> Result<bool, PairingError> {
    if !super::pairing::valid_device_id(device) {
        return Err(PairingError::Input);
    }
    // Cancel approved but unclaimed pairings before the sessions, so a
    // concurrent redemption either sees the cancellation or inserts its
    // session before this transaction's `UPDATE` of sessions runs. The device
    // row decides in the end: `custody.agent_session` refuses a revoked one.
    sqlx::query(
        "DELETE FROM custody.agent_pairings AS p USING custody.console_sessions AS s,
             custody.console_users AS u
         WHERE p.session_id = s.id AND s.user_id = u.id
           AND u.organization_id = $1 AND p.device_id = $2",
    )
    .bind(administrator.organization)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    let revoked = sqlx::query(
        "UPDATE custody.devices
         SET revoked_at = pg_catalog.clock_timestamp(), revoked_by = $1
         WHERE organization_id = $2 AND device_id = $3 AND revoked_at IS NULL",
    )
    .bind(administrator.user)
    .bind(administrator.organization)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    if revoked.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE custody.agent_sessions AS a SET revoked_at = pg_catalog.clock_timestamp()
         FROM custody.console_sessions AS s, custody.console_users AS u
         WHERE a.session_id = s.id AND s.user_id = u.id AND u.organization_id = $1
           AND a.device_id = $2 AND a.revoked_at IS NULL",
    )
    .bind(administrator.organization)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    store::audit(
        tx,
        &store::user_event(
            EventKind::RuleChanged,
            administrator.user,
            administrator.organization,
        )
        .with("action", "console.device.revoked")
        .with("scope", "administrator")
        .with("device_id", device),
    )
    .await?;
    Ok(true)
}

/// The devices of `organization` for the Computadores page, newest first, at
/// most 200 of each list. The waiting list is ordered by when each device was
/// first confirmed, which a later confirmation does not change, so confirming an
/// old device again cannot push the others down the list.
///
/// # Errors
/// Storage errors.
pub(crate) async fn listing(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
) -> Result<Devices, PairingError> {
    let waiting = sqlx::query_as(
        "SELECT d.device_id, d.name, d.os, d.remote_addr, d.paired_at AS changed_at,
                u.display_name AS confirmed_by
         FROM custody.devices AS d
         JOIN custody.console_users AS u
           ON u.organization_id = d.organization_id AND u.id = d.first_paired_by
         WHERE d.organization_id = $1 AND d.released_at IS NULL AND d.revoked_at IS NULL
         ORDER BY d.first_paired_at DESC, d.device_id LIMIT $2",
    )
    .bind(organization)
    .bind(LIST_LIMIT)
    .fetch_all(&mut **tx)
    .await?;
    let released = sqlx::query_as(
        "SELECT d.device_id, d.name, d.os, d.remote_addr, d.released_at AS changed_at,
                u.display_name AS confirmed_by
         FROM custody.devices AS d
         JOIN custody.console_users AS u
           ON u.organization_id = d.organization_id AND u.id = d.first_paired_by
         WHERE d.organization_id = $1 AND d.released_at IS NOT NULL AND d.revoked_at IS NULL
         ORDER BY d.released_at DESC, d.device_id LIMIT $2",
    )
    .bind(organization)
    .bind(LIST_LIMIT)
    .fetch_all(&mut **tx)
    .await?;
    Ok(Devices { waiting, released })
}
