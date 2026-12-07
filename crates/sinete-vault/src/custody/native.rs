//! Native signing: what the agent asks the Vault so that a computer's own
//! certificate store can offer a company certificate (plan 0006, sections 4.4
//! and 4.5).
//!
//! Two operations, both machine routes of the custody listener:
//!
//! - [`list`]: the certificates this person may use natively on this computer;
//! - [`sign`]: one RSA signature over a digest the operating system hands over.
//!
//! The Vault is not told a host: the operating system only gives a digest, so
//! the portal rules of earlier plans cannot apply. What decides is a native
//! grant (a person's or the organization's), the organization's switch, the
//! person's confirmation and a budget. Every signature and every denial is a
//! ledger event in the transaction that decides it, and the signature leaves
//! this module only after that transaction committed.
//!
//! Each request proves two things. The bearer session says which person; the
//! device-key proof says it is the computer the session was issued to, now,
//! once. See [`Proof`] and `docs/protocol/protocol.md`.

mod budget;
mod proof;

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use der::Decode;
use serde::Serialize;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sinete_keys::a1::{
    CertificateContext, LocalA1Vault, SignRequest as LocalSignRequest, SignatureScheme,
};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;
use x509_cert::Certificate;

pub(in crate::custody) use self::proof::Proof;
use self::proof::{Access, Session, authenticate};

const CERTIFICATE_PREFIX: &str = "nat.";
const MAX_CERTIFICATES: usize = 128;
const MAX_RESPONSE_CERTIFICATE_BYTES: usize = 3 * 1024 * 1024;
/// Match the maximum chain produced by the A1 importer, including the leaf.
const MAX_LIST_CHAIN_BYTES: i64 = 256 * 1024;
/// Longest program path, publisher and certificate label the Vault keeps.
const MAX_PROGRAM_PATH: usize = 512;
const MAX_PROGRAM_PUBLISHER: usize = 256;

/// Why a native request was not served. The route turns each into a status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    /// A bad token, device, revocation, proof, timestamp or replay, or a device
    /// nobody released (for a signature). Always the same `401`, with no reason.
    Unauthorized,
    /// The request is well formed JSON the route cannot use: an unknown
    /// scheme, a digest of the wrong length, a malformed certificate id or
    /// program claim. Nothing is recorded.
    Input,
    /// The decision is no. The reason is recorded in the ledger and told to the
    /// caller, who has just proved who they are.
    Denied(&'static str),
    /// The person's budget on this computer is spent. Recorded.
    Budget,
    /// The computer's own request budget is spent.
    TooManyRequests,
    /// Storage, the ledger or the signing key could not answer.
    Unavailable,
}

fn unavailable<E>(_: E) -> Failure {
    Failure::Unavailable
}

fn now_seconds() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// One certificate a person may use natively.
#[derive(Serialize)]
pub(super) struct Entry {
    /// Opaque: binds the certificate, its current version and the grant's
    /// revision. What `sign` takes back.
    id: String,
    /// The name the person sees.
    label: String,
    /// End of validity, seconds since the epoch.
    not_after: i64,
    /// The public chain in standard base64 DER, the leaf first.
    chain: Vec<String>,
    /// Whether the grant's confirmation is met now. A certificate that is not
    /// ready is listed, so the person can be told to confirm their identity,
    /// and a signature with it is refused until they do.
    ready: bool,
}

/// The answer of [`list`].
#[derive(Serialize)]
pub(super) struct Listing {
    /// `false` until an administrator releases the computer.
    released: bool,
    /// Changes whenever the list or a certificate's readiness changes.
    list_revision: String,
    certificates: Vec<Entry>,
}

#[derive(sqlx::FromRow)]
struct ListedRow {
    id: Uuid,
    version_id: Uuid,
    revision: i64,
    label: String,
    certificate_der: Vec<u8>,
    certificate_intermediates: Option<Vec<Vec<u8>>>,
    ready: bool,
}

impl ListedRow {
    fn entry(self, now: u64) -> Option<Entry> {
        let cert = Certificate::from_der(&self.certificate_der).ok()?;
        let not_after = valid_until(&cert, now)?;
        let intermediates = self.certificate_intermediates?;
        for der in &intermediates {
            valid_until(&Certificate::from_der(der).ok()?, now)?;
        }
        let chain = std::iter::once(self.certificate_der)
            .chain(intermediates)
            .map(|der| STANDARD.encode(der))
            .collect();
        Some(Entry {
            id: Selected {
                id: self.id,
                version: self.version_id,
                revision: self.revision,
            }
            .reference(),
            label: self.label,
            not_after,
            chain,
            ready: self.ready,
        })
    }
}

fn valid_until(certificate: &Certificate, now: u64) -> Option<i64> {
    let validity = certificate.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    (not_before..not_after).contains(&now).then_some(())?;
    i64::try_from(not_after).ok()
}

/// The `ORDER BY` that picks which grant covers a certificate for a person: a
/// grant that is ready now first, then the person's own before the
/// organization's, then the newest revision. The list and the signature share
/// it, so they always name the same grant. `$until` is the placeholder of the
/// end of the person's recent identity confirmation and `$now` the clock the
/// caller compares it with.
macro_rules! grant_preference {
    ($until:literal, $now:literal) => {
        concat!(
            "ORDER BY (g.confirmation = 'provider_session' OR COALESCE(",
            $until,
            " > ",
            $now,
            ", FALSE)) DESC, (g.user_id IS NOT NULL) DESC, g.revision DESC"
        )
    };
}

/// The certificates the person behind a session may use natively on this
/// computer. Read-only apart from the proof's nonce: no ledger event.
///
/// `spend_device` takes one request from the computer's own budget once the
/// proof checked out.
pub(super) async fn list(
    db: &PgPool,
    proof: &Proof<'_>,
    spend_device: &(dyn Fn(&str) -> bool + Sync),
) -> Result<Listing, Failure> {
    let mut tx = db.begin().await.map_err(unavailable)?;
    let access = authenticate(&mut tx, proof, &[]).await?;
    if !spend_device(proof.device_id) {
        tx.commit().await.map_err(unavailable)?;
        return Err(Failure::TooManyRequests);
    }
    let session = match access {
        Access::NotReleased => {
            tx.commit().await.map_err(unavailable)?;
            return Ok(Listing {
                released: false,
                list_revision: revision_of(&[]),
                certificates: Vec::new(),
            });
        }
        Access::Released(session) => session,
    };
    let enabled: bool = sqlx::query_scalar(
        "SELECT COALESCE((SELECT s.enabled FROM custody.native_use_settings AS s
                          WHERE s.organization_id = $1), FALSE)",
    )
    .bind(session.organization_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    let certificates = if enabled {
        list_certificates(&mut tx, &session).await?
    } else {
        Vec::new()
    };
    tx.commit().await.map_err(unavailable)?;
    Ok(Listing {
        released: true,
        list_revision: revision_of(&certificates),
        certificates,
    })
}

/// A digest of the list: each certificate id and whether it is ready.
fn revision_of(certificates: &[Entry]) -> String {
    let mut context = digest::Context::new(&SHA256);
    for entry in certificates {
        context.update(entry.id.as_bytes());
        context.update(if entry.ready { b":1\n" } else { b":0\n" });
    }
    hex(context.finish().as_ref())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

async fn list_certificates(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
) -> Result<Vec<Entry>, Failure> {
    let now = u64::try_from(now_seconds()).map_err(unavailable)?;
    let rows: Vec<ListedRow> = sqlx::query_as(concat!(
        "SELECT cert.id, cert.version_id, grant_row.revision, cert.label, cert.certificate_der,
                CASE WHEN COALESCE(pg_catalog.array_ndims(cert.certificate_intermediates), 1) = 1
                     AND COALESCE(pg_catalog.array_lower(cert.certificate_intermediates, 1), 1) = 1
                     AND (SELECT pg_catalog.octet_length(cert.certificate_der)
                                 + COALESCE(pg_catalog.sum(pg_catalog.octet_length(issuer.der)), 0)
                          FROM pg_catalog.unnest(cert.certificate_intermediates) AS issuer(der)
                          HAVING pg_catalog.count(*) = pg_catalog.count(issuer.der)) <= $4
                     THEN cert.certificate_intermediates END AS certificate_intermediates,
                grant_row.ready
         FROM custody.vault_a1_inventory AS cert
         JOIN LATERAL (
             -- The person's own grant or the organization's (user_id NULL): the
             -- one that is ready now, the person's own first.
             SELECT g.revision,
                    (g.confirmation = 'provider_session'
                     OR COALESCE($3 > pg_catalog.transaction_timestamp(), FALSE)) AS ready
             FROM custody.native_use_grants AS g
             WHERE g.organization_id = cert.organization_id AND g.certificate_id = cert.id
               AND g.active AND g.revision > 0
               AND (g.user_id = $2 OR g.user_id IS NULL)
             ",
        grant_preference!("$3", "pg_catalog.transaction_timestamp()"),
        "
             LIMIT 1
         ) AS grant_row ON TRUE
         WHERE cert.organization_id = $1
         ORDER BY cert.id LIMIT $5"
    ))
    .bind(session.organization_id)
    .bind(session.user_id)
    .bind(session.use_confirmed_until)
    .bind(MAX_LIST_CHAIN_BYTES)
    .bind(i64::try_from(MAX_CERTIFICATES + 1).map_err(unavailable)?)
    .fetch_all(&mut **tx)
    .await
    .map_err(unavailable)?;
    let mut entries = Vec::new();
    let mut chain_bytes = 0_usize;
    let mut skipped = false;
    for row in rows {
        let Some(entry) = row.entry(now) else {
            skipped = true;
            continue;
        };
        if entries.len() == MAX_CERTIFICATES {
            // Too many to list whole: refuse rather than hide some.
            return Err(Failure::Unavailable);
        }
        chain_bytes += entry.chain.iter().map(String::len).sum::<usize>();
        if chain_bytes > MAX_RESPONSE_CERTIFICATE_BYTES {
            return Err(Failure::Unavailable);
        }
        entries.push(entry);
    }
    if skipped {
        tracing::debug!("ignored unusable certificate material during native listing");
    }
    Ok(entries)
}

/// The certificate a signature names: its id, the version the caller saw and
/// the revision of the grant the caller saw.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Selected {
    id: Uuid,
    version: Uuid,
    revision: i64,
}

impl Selected {
    fn parse(value: &str) -> Option<Self> {
        let (id, rest) = value.strip_prefix(CERTIFICATE_PREFIX)?.split_once('.')?;
        let (version, revision) = rest.split_once('.')?;
        if id.len() != 32 || version.len() != 32 {
            return None;
        }
        let selection = Self {
            id: Uuid::parse_str(id).ok()?,
            version: Uuid::parse_str(version).ok()?,
            revision: revision.parse().ok()?,
        };
        (selection.revision > 0 && selection.reference() == value).then_some(selection)
    }

    fn reference(self) -> String {
        format!(
            "{CERTIFICATE_PREFIX}{}.{}.{}",
            self.id.simple(),
            self.version.simple(),
            self.revision
        )
    }
}

/// The scheme names on the wire.
fn parse_scheme(name: &str) -> Option<SignatureScheme> {
    Some(match name {
        "rsa-pkcs1-sha256" => SignatureScheme::RsaPkcs1Sha256,
        "rsa-pkcs1-sha384" => SignatureScheme::RsaPkcs1Sha384,
        "rsa-pkcs1-sha512" => SignatureScheme::RsaPkcs1Sha512,
        "rsa-pss-sha256" => SignatureScheme::RsaPssSha256,
        "rsa-pss-sha384" => SignatureScheme::RsaPssSha384,
        "rsa-pss-sha512" => SignatureScheme::RsaPssSha512,
        _ => return None,
    })
}

/// The agent's description of who asked the operating system for a signature.
/// A claim: recorded and never trusted for a decision. A missing part is empty.
pub(super) struct Program<'a> {
    /// The program's path.
    pub(super) path: &'a str,
    /// Its SHA-256 in lower case hex, or empty.
    pub(super) sha256: &'a str,
    /// Its publisher, or empty.
    pub(super) publisher: &'a str,
}

impl Program<'_> {
    /// Whether the claim fits what the ledger keeps: bounded, printable text and
    /// a hash that is exactly 64 lower case hex digits.
    fn valid(&self) -> bool {
        let text = |value: &str, limit: usize| {
            value.len() <= limit && !value.chars().any(char::is_control)
        };
        text(self.path, MAX_PROGRAM_PATH)
            && text(self.publisher, MAX_PROGRAM_PUBLISHER)
            && (self.sha256.is_empty()
                || (self.sha256.len() == 64
                    && self
                        .sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))))
    }
}

/// What a native signature asks.
pub(super) struct SignInput<'a> {
    /// The certificate id `list` gave.
    pub(super) certificate_id: &'a str,
    /// One of the six scheme names, such as `rsa-pss-sha256`.
    pub(super) algorithm: &'a str,
    /// The digest to sign, base64url without padding.
    pub(super) digest: &'a str,
    /// The agent's claim about the caller.
    pub(super) program: Program<'a>,
}

/// The answer of [`sign`].
#[derive(Serialize)]
pub(super) struct Signed {
    /// The signature, base64url without padding.
    signature: String,
    /// The ledger sequence of the event that recorded it.
    ledger_seq: u64,
}

#[derive(sqlx::FromRow)]
struct StoredKey {
    certificate_der: Vec<u8>,
    envelope: Vec<u8>,
}

/// The grant the signature is judged by, read from the locked row.
#[derive(sqlx::FromRow)]
struct Rule {
    /// Whether the grant names the whole organization rather than the person.
    organization: bool,
    /// The grant's current revision.
    revision: i64,
    /// Whether the grant's confirmation is met now.
    authorized: bool,
}

impl Rule {
    fn audience(&self) -> &'static str {
        if self.organization {
            "organization"
        } else {
            "person"
        }
    }
}

/// Everything the ledger event of a decision records.
struct Facts<'a> {
    session: &'a Session,
    device: &'a str,
    selected: Selected,
    scheme: &'a str,
    digest_sha256: String,
    program: &'a Program<'a>,
}

impl Facts<'_> {
    /// The event of `kind`. It has the person, the device, the certificate,
    /// the scheme, the digest's hash and the time, the agent's claim about the
    /// program, and no host: the Vault never learns one.
    fn event(&self, kind: EventKind, rule: Option<&Rule>) -> AuditEvent {
        let mut event =
            AuditEvent::new(kind, ActorId::new(format!("user:{}", self.session.user_id)))
                .with("action", "native_sign")
                .with("organization_id", self.session.organization_id.to_string())
                .with("session_id", self.session.session_id.to_string())
                .with("device", self.device)
                .with("certificate_id", self.selected.id.to_string())
                .with("version_id", self.selected.version.to_string())
                .with("scheme", self.scheme)
                .with("digest_sha256", self.digest_sha256.as_str())
                .with("used_at", now_seconds().to_string());
        // The agent's claim, marked as one by its name.
        for (key, value) in [
            ("program_claim_path", self.program.path),
            ("program_claim_sha256", self.program.sha256),
            ("program_claim_publisher", self.program.publisher),
        ] {
            if !value.is_empty() {
                event = event.with(key, value);
            }
        }
        // The grant is the locked row's, never the caller's claim. With no such
        // row, the revision the caller asked for is recorded under its own name.
        match rule {
            Some(rule) => event
                .with("usage_revision", rule.revision.to_string())
                .with("usage_audience", rule.audience()),
            None => event.with("requested_revision", self.selected.revision.to_string()),
        }
    }
}

/// Records a denial and commits it, then answers `failure`. An answer is only
/// given once the denial is recorded: if the ledger fails the caller gets
/// [`Failure::Unavailable`] and nothing is kept.
async fn deny(
    mut tx: Transaction<'_, Postgres>,
    facts: &Facts<'_>,
    rule: Option<&Rule>,
    reason: &'static str,
    failure: Failure,
) -> Failure {
    let event = facts
        .event(EventKind::PolicyDenied, rule)
        .with("reason", reason);
    if sinete_db::custody_ledger::append(&mut tx, &event)
        .await
        .is_err()
        || tx.commit().await.is_err()
    {
        return Failure::Unavailable;
    }
    failure
}

/// Signs one digest for the person behind a session, if every check passes.
///
/// The checks, in order, each a denial recorded in the ledger except the first:
/// the session, the release of the device and the proof; the organization's
/// switch; the certificate; the grant; the grant's confirmation; the budget.
/// Then the key signs, the ledger event is written and the transaction
/// commits, and only then is the signature returned.
pub(super) async fn sign(
    db: &PgPool,
    vault: &LocalA1Vault,
    proof: &Proof<'_>,
    input: &SignInput<'_>,
    spend_device: &(dyn Fn(&str) -> bool + Sync),
) -> Result<Signed, Failure> {
    // Shape errors cost nothing and leave no trace.
    let scheme = parse_scheme(input.algorithm).ok_or(Failure::Input)?;
    let to_sign = URL_SAFE_NO_PAD
        .decode(input.digest)
        .ok()
        .filter(|bytes| bytes.len() == scheme.digest_len())
        .ok_or(Failure::Input)?;
    let selected = Selected::parse(input.certificate_id).ok_or(Failure::Input)?;
    if !input.program.valid() {
        return Err(Failure::Input);
    }

    let mut tx = db.begin().await.map_err(unavailable)?;
    let fields: [&[u8]; 6] = [
        input.certificate_id.as_bytes(),
        input.algorithm.as_bytes(),
        &to_sign,
        input.program.path.as_bytes(),
        input.program.sha256.as_bytes(),
        input.program.publisher.as_bytes(),
    ];
    let session = match authenticate(&mut tx, proof, &fields).await? {
        Access::Released(session) => session,
        // The list says `released: false`; a signature just fails like any
        // other bad session.
        Access::NotReleased => return Err(Failure::Unauthorized),
    };
    if !spend_device(proof.device_id) {
        tx.commit().await.map_err(unavailable)?;
        return Err(Failure::TooManyRequests);
    }
    let facts = Facts {
        session: &session,
        device: proof.device_id,
        selected,
        scheme: input.algorithm,
        digest_sha256: hex(digest::digest(&SHA256, &to_sign).as_ref()),
        program: &input.program,
    };
    let Allowed {
        mut tx,
        certificate,
        rule,
    } = allow(tx, &facts).await?;

    // The scheme and the digest length were checked above. Sign, write the
    // event, commit, and only then release the signature.
    let context = CertificateContext::for_version(session.organization_id, selected.version);
    let signature = vault
        .sign_authorized(
            LocalSignRequest {
                context,
                scheme,
                digest: &to_sign,
            },
            &certificate.certificate_der,
            &certificate.envelope,
            |operation, _| {
                operation.context == context
                    && operation.scheme == scheme
                    && operation.digest == to_sign.as_slice()
            },
        )
        .map_err(unavailable)?;
    let event = facts.event(EventKind::CertificateUsedNative, Some(&rule));
    let receipt = sinete_db::custody_ledger::append(&mut tx, &event)
        .await
        .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Signed {
        signature: URL_SAFE_NO_PAD.encode(signature),
        ledger_seq: receipt.seq,
    })
}

/// What the decision checks hand to the signature: the open transaction that
/// holds the locks, the key material and the grant that allowed it.
struct Allowed {
    tx: Transaction<'static, Postgres>,
    certificate: StoredKey,
    rule: Rule,
}

/// The checks after the proof: the organization's switch, the certificate, the
/// grant, its confirmation and the budget. A no is recorded and committed
/// before it is answered.
async fn allow(
    mut tx: Transaction<'static, Postgres>,
    facts: &Facts<'_>,
) -> Result<Allowed, Failure> {
    let session = facts.session;
    let selected = facts.selected;
    // The organization's switch. NULL, an organization that never set it, is off.
    let enabled: Option<bool> = sqlx::query_scalar("SELECT custody.lock_native_use_setting($1)")
        .bind(session.organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
    if enabled != Some(true) {
        return Err(deny(tx, facts, None, "native_off", Failure::Denied("native_off")).await);
    }

    let certificate: Option<StoredKey> = sqlx::query_as(
        "SELECT certificate_der, envelope FROM custody.vault_a1_inventory
         WHERE organization_id = $1 AND id = $2 AND version_id = $3
         FOR SHARE NOWAIT",
    )
    .bind(session.organization_id)
    .bind(selected.id)
    .bind(selected.version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?;
    let Some(certificate) = certificate else {
        let failure = Failure::Denied("certificate_version");
        return Err(deny(tx, facts, None, "certificate_version", failure).await);
    };

    // The grant names the certificate, not a version: the version checked above
    // is the current one, and the ledger event records it. Lock the person's
    // and the organization's grants, judge by the one the list prefers, and
    // only if the revision the caller selected is that grant's own.
    let rule = match locked_rule(&mut tx, session, selected).await? {
        Some(rule) if rule.revision == selected.revision => rule,
        _ => {
            let failure = Failure::Denied("native_grant");
            return Err(deny(tx, facts, None, "native_grant", failure).await);
        }
    };
    if !rule.authorized {
        let failure = Failure::Denied("confirmation_required");
        return Err(deny(tx, facts, Some(&rule), "confirmation_required", failure).await);
    }

    // The budget. Nothing is spent unless it covers this signature, and the
    // spend rolls back with the transaction if the signature is not made.
    let spent = budget::spend(
        &mut tx,
        session.organization_id,
        session.user_id,
        facts.device,
    )
    .await?;
    if !spent {
        return Err(deny(tx, facts, Some(&rule), "budget", Failure::Budget).await);
    }
    Ok(Allowed {
        tx,
        certificate,
        rule,
    })
}

/// Locks the person's and the organization's grants for the certificate, then
/// reads the one the list prefers (`grant_preference!`).
async fn locked_rule(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    selected: Selected,
) -> Result<Option<Rule>, Failure> {
    sqlx::query("SELECT revision FROM custody.lock_native_use_rule($1, $2, $3)")
        .bind(session.organization_id)
        .bind(session.user_id)
        .bind(selected.id)
        .fetch_all(&mut **tx)
        .await
        .map_err(unavailable)?;
    sqlx::query_as(concat!(
        "SELECT (g.user_id IS NULL) AS organization, g.revision,
                (g.confirmation = 'provider_session'
                 OR COALESCE($4 > pg_catalog.clock_timestamp(), FALSE)) AS authorized
         FROM custody.native_use_grants AS g
         WHERE g.organization_id = $1 AND g.certificate_id = $3
           AND g.active AND g.revision > 0
           AND (g.user_id = $2 OR g.user_id IS NULL) ",
        grant_preference!("$4", "pg_catalog.clock_timestamp()"),
        " LIMIT 1"
    ))
    .bind(session.organization_id)
    .bind(session.user_id)
    .bind(selected.id)
    .bind(session.use_confirmed_until)
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn a_certificate_id_round_trips_and_nothing_else_parses() {
        let selected = Selected {
            id: Uuid::now_v7(),
            version: Uuid::now_v7(),
            revision: 3,
        };
        let reference = selected.reference();
        assert!(reference.starts_with("nat."));
        assert!(Selected::parse(&reference).unwrap() == selected);
        for bad in [
            String::new(),
            reference.replacen("nat.", "ca1.", 1),
            reference.replacen("nat.", "nat.0", 1),
            reference.replace(".3", ".0"),
            reference.replace(".3", ".03"),
            reference.replace(".3", ".-3"),
            format!("{reference}.1"),
            reference.to_uppercase(),
        ] {
            assert!(Selected::parse(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_six_scheme_names_have_the_length_of_their_hash() {
        for (name, length) in [
            ("rsa-pkcs1-sha256", 32),
            ("rsa-pss-sha256", 32),
            ("rsa-pkcs1-sha384", 48),
            ("rsa-pss-sha384", 48),
            ("rsa-pkcs1-sha512", 64),
            ("rsa-pss-sha512", 64),
        ] {
            assert_eq!(parse_scheme(name).unwrap().digest_len(), length, "{name}");
        }
        for bad in [
            "",
            "rsa-pkcs1-sha1",
            "ecdsa-sha256",
            "RSA-PSS-SHA256",
            "rsa-pss-sha256 ",
        ] {
            assert!(parse_scheme(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_program_claim_is_bounded_printable_text_and_a_lower_case_hash() {
        fn claim<'a>(path: &'a str, sha256: &'a str, publisher: &'a str) -> Program<'a> {
            Program {
                path,
                sha256,
                publisher,
            }
        }
        let hash = "a".repeat(64);
        assert!(claim("", "", "").valid());
        assert!(claim("/Applications/Safari.app", &hash, "Apple Inc.").valid());
        assert!(!claim("bad\npath", "", "").valid());
        assert!(!claim("", "", "bad\u{7}publisher").valid());
        assert!(!claim("", &"A".repeat(64), "").valid());
        assert!(!claim("", &"a".repeat(63), "").valid());
        assert!(!claim("", &"g".repeat(64), "").valid());
        assert!(!claim(&"p".repeat(MAX_PROGRAM_PATH + 1), "", "").valid());
        assert!(!claim("", "", &"p".repeat(MAX_PROGRAM_PUBLISHER + 1)).valid());
    }
}
