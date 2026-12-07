//! The native certificate list: what a person may use natively on a computer.

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use der::Decode;
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;
use x509_cert::Certificate;

use super::proof::{self, Access, Proof, Session};
use super::shared::{self, Failure, Selected};

const MAX_CERTIFICATES: usize = 128;
const LIST_BATCH_SIZE: u16 = 128;
const MAX_RESPONSE_CERTIFICATE_BYTES: usize = 3 * 1024 * 1024;
/// Match the maximum chain produced by the A1 importer, including the leaf.
const MAX_LIST_CHAIN_BYTES: i64 = 256 * 1024;

/// One certificate a person may use natively.
#[derive(Serialize)]
pub(in crate::custody) struct Entry {
    /// Opaque: binds the certificate, its current version and the grant's
    /// identity and revision. What `sign` takes back.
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

/// The longest organization or person name the list carries, in characters.
const MAX_NAME_CHARS: usize = 128;

/// A name the app may show: trimmed, not empty, at most [`MAX_NAME_CHARS`]
/// characters and no control character. Anything else is left out rather
/// than cut or repaired.
fn clean_name(name: &str) -> Option<String> {
    (name == name.trim()
        && !name.is_empty()
        && name.chars().count() <= MAX_NAME_CHARS
        && !name.chars().any(char::is_control))
    .then(|| name.to_owned())
}

/// The answer of [`list()`].
#[derive(Serialize)]
pub(in crate::custody) struct Listing {
    /// `false` until an administrator releases the computer.
    released: bool,
    /// The organization's display name, for the app's screen. Absent for a
    /// computer that is not released, or when the name is not printable text.
    #[serde(skip_serializing_if = "Option::is_none")]
    organization: Option<String>,
    /// The display name of the person behind the session; absent as above.
    #[serde(skip_serializing_if = "Option::is_none")]
    person: Option<String>,
    /// Changes whenever the list or a certificate's readiness changes.
    list_revision: String,
    certificates: Vec<Entry>,
}

#[derive(sqlx::FromRow)]
struct ListedRow {
    id: Uuid,
    version_id: Uuid,
    grant_id: Uuid,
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
                grant: self.grant_id,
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
    (not_before..=not_after).contains(&now).then_some(())?;
    i64::try_from(not_after).ok()
}
/// The certificates the person behind a session may use natively on this
/// computer. Read-only apart from the proof's nonce: no ledger event.
///
/// `spend_device` takes one request from the computer's own budget once the
/// proof checked out.
pub(in crate::custody) async fn list(
    db: &PgPool,
    proof: &Proof<'_>,
    spend_device: &(dyn Fn(&str) -> bool + Sync),
) -> Result<Listing, Failure> {
    let mut tx = db.begin().await.map_err(shared::unavailable)?;
    let access = proof::authenticate(&mut tx, proof, &[]).await?;
    if !spend_device(proof.device_id) {
        tx.commit().await.map_err(shared::unavailable)?;
        return Err(Failure::TooManyRequests);
    }
    let session = match access {
        Access::NotReleased => {
            tx.commit().await.map_err(shared::unavailable)?;
            return Ok(Listing {
                released: false,
                organization: None,
                person: None,
                list_revision: revision_of(&[]),
                certificates: Vec::new(),
            });
        }
        Access::Released(session) => session,
    };
    // Hold the setting through the grant read so a disable cannot commit
    // between the two decisions.
    let enabled: Option<bool> = sqlx::query_scalar("SELECT custody.lock_native_use_setting($1)")
        .bind(session.organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(shared::unavailable)?;
    let certificates = if enabled == Some(true) {
        list_certificates(&mut tx, &session).await?
    } else {
        Vec::new()
    };
    let names: Option<(String, String)> = sqlx::query_as(
        "SELECT o.name, u.display_name
         FROM custody.console_organizations AS o
         JOIN custody.console_users AS u ON u.organization_id = o.id
         WHERE o.id = $1 AND u.id = $2",
    )
    .bind(session.organization_id)
    .bind(session.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(shared::unavailable)?;
    tx.commit().await.map_err(shared::unavailable)?;
    let (organization, person) = names.map_or((None, None), |(organization, person)| {
        (clean_name(&organization), clean_name(&person))
    });
    Ok(Listing {
        released: true,
        organization,
        person,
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
    shared::hex(context.finish().as_ref())
}

async fn list_certificates(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
) -> Result<Vec<Entry>, Failure> {
    let now = u64::try_from(shared::now_seconds()).map_err(shared::unavailable)?;
    let mut entries = Vec::new();
    let mut chain_bytes = 0_usize;
    let mut skipped = false;
    let mut after = None;
    loop {
        let rows: Vec<ListedRow> = sqlx::query_as(
            "SELECT cert.id, cert.version_id, grant_row.id AS grant_id, grant_row.revision, cert.label, cert.certificate_der,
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
                 SELECT g.id, g.revision,
                        (g.confirmation = 'provider_session'
                         OR COALESCE($3 > pg_catalog.transaction_timestamp(), FALSE)) AS ready
                 FROM custody.preferred_native_use_rule(cert.organization_id, $2, cert.id) AS g
             ) AS grant_row ON TRUE
             WHERE cert.organization_id = $1 AND ($6::uuid IS NULL OR cert.id > $6)
             ORDER BY cert.id LIMIT $5",
        )
        .bind(session.organization_id)
        .bind(session.user_id)
        .bind(session.use_confirmed_until)
        .bind(MAX_LIST_CHAIN_BYTES)
        .bind(i64::from(LIST_BATCH_SIZE))
        .bind(after)
        .fetch_all(&mut **tx)
        .await
        .map_err(shared::unavailable)?;
        let last_batch = rows.len() < usize::from(LIST_BATCH_SIZE);
        for row in rows {
            after = Some(row.id);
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
        if last_batch {
            break;
        }
    }
    if skipped {
        tracing::debug!("ignored unusable certificate material during native listing");
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use der::Decode as _;

    use super::{Certificate, MAX_NAME_CHARS, clean_name, valid_until};

    #[test]
    #[allow(clippy::unwrap_used, reason = "test certificate")]
    fn the_leaf_is_valid_through_its_last_second() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let generated = params.self_signed(&key).unwrap();
        let certificate = Certificate::from_der(generated.der()).unwrap();
        let validity = certificate.tbs_certificate().validity();
        let first = validity.not_before.to_unix_duration().as_secs();
        let last = validity.not_after.to_unix_duration().as_secs();
        let end = i64::try_from(last).unwrap();
        assert_eq!(valid_until(&certificate, first - 1), None);
        assert_eq!(valid_until(&certificate, first), Some(end));
        assert_eq!(valid_until(&certificate, last), Some(end));
        assert_eq!(valid_until(&certificate, last + 1), None);
    }

    #[test]
    fn a_name_is_trimmed_printable_and_at_most_128_characters() {
        assert_eq!(clean_name("  Ana Lima "), None);
        assert_eq!(clean_name("Ana Lima\n"), None);
        assert_eq!(clean_name("Empresa Ação"), Some("Empresa Ação".to_owned()));
        assert_eq!(clean_name("   "), None);
        assert_eq!(clean_name("Ana\nLima"), None);
        assert_eq!(clean_name("Ana\u{7}"), None);
        let longest = "ç".repeat(MAX_NAME_CHARS);
        assert_eq!(clean_name(&longest), Some(longest));
        assert_eq!(clean_name(&"ç".repeat(MAX_NAME_CHARS + 1)), None);
    }
}
