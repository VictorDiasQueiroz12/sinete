//! Certificates and their sealed private keys, in Postgres.
//!
//! [`CertificateRepo`] is used by the vault role: it stores an imported
//! certificate that the vault already parsed and sealed (the insert and the
//! import event in the ledger are one transaction), reads active
//! certificates with their envelopes, revokes, and rewraps every envelope to
//! the current KEK after a rotation. This crate never sees a PKCS#12 file or
//! its password: the caller passes a [`SealedCertificate`].
//! [`CertificateRepo::list_metadata`] reads only the columns the console role
//! is granted.
//!
//! The certificate id is a UUID v7; its hyphenated lowercase text form is
//! the AAD of the envelope (see `sinete_core::crypto`).
//!
//! The KEK provider is called inline. Providers that do network I/O (KMS,
//! HSM) must be wrapped by the caller so the calls happen on a blocking
//! task; the sealed-file provider is purely local.

use aws_lc_rs::digest;
use secrecy::SecretString;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::crypto::{
    self, CryptoError, ENVELOPE_FORMAT, Envelope, KekProvider, KekRef, WrappedDek,
};
use sinete_core::id::ActorId;
use sinete_core::pkcs12::Pkcs12Error;
use sinete_core::signing::KeyAlgorithm;
use sqlx::{PgConnection, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Db;
use crate::ledger::LedgerStore;

/// Rows rewrapped per transaction.
pub const REWRAP_BATCH: i64 = 100;

/// Errors from the certificate store. No variant carries secret data.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CertificateError {
    /// A database or ledger error.
    #[error(transparent)]
    Db(#[from] crate::Error),
    /// The PKCS#12 file was rejected.
    #[error("cannot import the PKCS#12 file: {0}")]
    Pkcs12(#[from] Pkcs12Error),
    /// Sealing, opening or rewrapping an envelope failed.
    #[error("envelope operation failed: {0}")]
    Crypto(#[from] CryptoError),
    /// The same certificate was already imported for the organization.
    #[error("certificate already imported")]
    Duplicate,
    /// No active certificate with this id in the organization.
    #[error("certificate not found")]
    NotFound,
    /// A stored row has a value that cannot be valid.
    #[error("certificate row has an invalid {0}")]
    Corrupt(&'static str),
}

impl From<sqlx::Error> for CertificateError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(crate::Error::Sqlx(e))
    }
}

/// Lifecycle of a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateStatus {
    /// May be used, subject to policy.
    Active,
    /// Revoked: never used again.
    Revoked,
}

impl CertificateStatus {
    fn parse(s: &str) -> Result<Self, CertificateError> {
        match s {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            _ => Err(CertificateError::Corrupt("status")),
        }
    }
}

/// Public facts about a certificate: what the console may read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateMetadata {
    /// Certificate id.
    pub id: Uuid,
    /// Organization.
    pub org: String,
    /// Holder name.
    pub holder_name: String,
    /// Holder document (CPF/CNPJ digits) or empty.
    pub holder_document: String,
    /// Leaf subject common name.
    pub common_name: String,
    /// Serial number, lowercase hex.
    pub serial: String,
    /// `notAfter`.
    pub not_after: OffsetDateTime,
    /// Key type.
    pub key_algorithm: KeyAlgorithm,
    /// Certificate groups (Cedar `CertGroup`s).
    pub groups: Vec<String>,
    /// KEK currently wrapping the DEK.
    pub kek: KekRef,
    /// Status.
    pub status: CertificateStatus,
    /// When it was imported.
    pub created_at: OffsetDateTime,
}

/// A certificate with its envelope, as the vault reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRecord {
    /// Public facts.
    pub metadata: CertificateMetadata,
    /// The leaf's public key.
    pub public_key: Vec<u8>,
    /// DER chain, leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The sealed private key.
    pub envelope: Envelope,
}

impl CertificateRecord {
    /// The id as the envelope AAD expects it.
    #[must_use]
    pub fn id_string(&self) -> String {
        self.metadata.id.to_string()
    }
}

/// Result of an import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportReceipt {
    /// The new certificate id.
    pub id: Uuid,
    /// Ledger sequence number of the import event.
    pub ledger_seq: u64,
}

/// Result of a rewrap run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewrapReport {
    /// The KEK every envelope now uses.
    pub kek: KekRef,
    /// Envelopes rewrapped by this run.
    pub rewrapped: u64,
    /// Ledger sequence of the last batch event, if any batch ran.
    pub last_ledger_seq: Option<u64>,
}

/// An imported certificate, already parsed and sealed by the caller (the
/// vault). The envelope's AAD is the hyphenated lowercase text of
/// [`SealedCertificate::id`].
pub struct SealedCertificate {
    /// The new certificate id (UUID v7), also the envelope AAD.
    pub id: Uuid,
    /// Holder name.
    pub holder_name: String,
    /// Holder document (CPF/CNPJ digits) or empty.
    pub holder_document: String,
    /// Leaf subject common name.
    pub common_name: String,
    /// Serial number, lowercase hex.
    pub serial: String,
    /// `notAfter`.
    pub not_after: OffsetDateTime,
    /// Key type.
    pub key_algorithm: KeyAlgorithm,
    /// The leaf's public key.
    pub public_key: Vec<u8>,
    /// DER chain, leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The sealed private key; its KEK reference is recorded with the row.
    pub envelope: Envelope,
}

impl std::fmt::Debug for SealedCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedCertificate")
            .field("id", &self.id)
            .field("serial", &self.serial)
            .field("kek", &self.envelope.dek.kek)
            .finish_non_exhaustive()
    }
}

/// Parses and seals the contents of an approved certificate import. The
/// vault implements it; this crate only calls it from [`crate::changes::apply_change`],
/// at the point where the change's effect is applied, so the order of
/// operations inside the transaction does not change.
pub trait ImportSealer: Send + Sync {
    /// Parses the `.pfx` and seals its private key. Must not touch the
    /// database and must drop the plaintext key before returning.
    ///
    /// # Errors
    ///
    /// [`CertificateError::Pkcs12`] for a bad file or password,
    /// [`CertificateError::Crypto`] if sealing fails.
    fn seal_import(
        &self,
        pfx: &[u8],
        password: &SecretString,
    ) -> Result<SealedCertificate, CertificateError>;
}

/// What an import needs besides the sealed certificate.
pub struct ImportRequest<'a> {
    /// Organization.
    pub org: &'a str,
    /// Certificate groups to place it in.
    pub groups: &'a [String],
    /// The certificate, parsed and sealed.
    pub certificate: &'a SealedCertificate,
    /// Who imports it (recorded in the ledger).
    pub actor: &'a ActorId,
}

impl std::fmt::Debug for ImportRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportRequest")
            .field("org", &self.org)
            .field("groups", &self.groups)
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

const ROW_COLUMNS: &str = "id, org, holder_name, holder_document, common_name, serial, not_after, \
     key_algorithm, groups, kek_id, kek_version, status, created_at, \
     public_key, chain_der, envelope_format, envelope_nonce, envelope_ciphertext, envelope_dek";

const METADATA_COLUMNS: &str = "id, org, holder_name, holder_document, common_name, serial, \
     not_after, key_algorithm, groups, kek_id, kek_version, status, created_at";

type MetadataRow = (
    Uuid,
    String,
    String,
    String,
    String,
    String,
    OffsetDateTime,
    String,
    Vec<String>,
    String,
    i64,
    String,
    OffsetDateTime,
);

/// `id, envelope_format, envelope_nonce, envelope_ciphertext, envelope_dek, kek_id,
/// kek_version`.
type RewrapRow = (Uuid, i16, Vec<u8>, Vec<u8>, Vec<u8>, String, i64);

type EnvelopeColumns = (Vec<u8>, Vec<Vec<u8>>, i16, Vec<u8>, Vec<u8>, Vec<u8>);

/// Reads and writes `certificates`. Holds only the ledger chain to record
/// events in.
#[derive(Clone, Debug)]
pub struct CertificateRepo {
    ledger: LedgerStore,
}

impl Default for CertificateRepo {
    fn default() -> Self {
        Self::new(LedgerStore::main())
    }
}

impl CertificateRepo {
    /// A repository recording its events in `ledger`.
    #[must_use]
    pub fn new(ledger: LedgerStore) -> Self {
        Self { ledger }
    }

    /// Imports a certificate the caller already parsed and sealed: inserts
    /// the row and appends a `RuleChanged` (`change = certificate.import`)
    /// event, in one transaction. (The name is kept from the time this
    /// function parsed the file itself.)
    ///
    /// # Errors
    ///
    /// [`CertificateError::Duplicate`] if already imported, or a database
    /// error. Nothing is stored on error.
    pub async fn import_pkcs12(
        &self,
        db: &Db,
        request: &ImportRequest<'_>,
    ) -> Result<ImportReceipt, CertificateError> {
        let mut tx = db.begin().await?;
        let receipt = self.import_pkcs12_in(&mut tx, request).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    /// [`import_pkcs12`](Self::import_pkcs12) inside `tx`: the caller
    /// commits (for an import approved as a change, together with the
    /// change record).
    ///
    /// # Errors
    ///
    /// As [`import_pkcs12`](Self::import_pkcs12).
    pub async fn import_pkcs12_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        request: &ImportRequest<'_>,
    ) -> Result<ImportReceipt, CertificateError> {
        let SealedCertificate {
            id,
            holder_name,
            holder_document,
            common_name,
            serial,
            not_after,
            key_algorithm,
            public_key,
            chain,
            envelope,
        } = request.certificate;
        let id = *id;
        let id_text = id.to_string();
        let leaf_sha256 = sha256(chain.first().map_or(&[], Vec::as_slice));

        let inserted = sqlx::query(
            "INSERT INTO certificates (id, org, holder_name, holder_document, common_name, serial, \
                 not_after, key_algorithm, public_key, leaf_sha256, chain_der, groups, \
                 envelope_format, envelope_nonce, envelope_ciphertext, envelope_dek, kek_id, kek_version) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) \
             ON CONFLICT (org, leaf_sha256) DO NOTHING",
        )
        .bind(id)
        .bind(request.org)
        .bind(holder_name)
        .bind(holder_document)
        .bind(common_name)
        .bind(serial)
        .bind(*not_after)
        .bind(key_algorithm.name())
        .bind(public_key)
        .bind(&leaf_sha256[..])
        .bind(chain)
        .bind(request.groups)
        .bind(i16::from(envelope.format))
        .bind(&envelope.nonce[..])
        .bind(&envelope.ciphertext)
        .bind(&envelope.dek.bytes)
        .bind(&envelope.dek.kek.id)
        .bind(i64::from(envelope.dek.kek.version))
        .execute(&mut **tx)
        .await?;
        if inserted.rows_affected() != 1 {
            return Err(CertificateError::Duplicate);
        }
        let event = AuditEvent::new(EventKind::RuleChanged, request.actor.clone())
            .with("change", "certificate.import")
            .with("org", request.org)
            .with("certificate", id_text.as_str())
            .with("serial", serial.as_str())
            .with("leaf_sha256", hex(&leaf_sha256))
            .with("kek", envelope.dek.kek.to_string());
        let receipt = self.ledger.append(tx, &event).await?;
        Ok(ImportReceipt {
            id,
            ledger_seq: receipt.seq,
        })
    }

    /// The active certificate `id` of `org`, with its envelope.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn get_active(
        &self,
        conn: &mut PgConnection,
        org: &str,
        id: Uuid,
    ) -> Result<Option<CertificateRecord>, CertificateError> {
        let row = sqlx::query_as::<_, FullRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {ROW_COLUMNS} FROM certificates \
             WHERE org = $1 AND id = $2 AND status = 'active'"
        )))
        .bind(org)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
        row.map(record_from_row).transpose()
    }

    /// Every active certificate of `org`, with envelopes, oldest first.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn list_active(
        &self,
        conn: &mut PgConnection,
        org: &str,
    ) -> Result<Vec<CertificateRecord>, CertificateError> {
        let rows = sqlx::query_as::<_, FullRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {ROW_COLUMNS} FROM certificates \
             WHERE org = $1 AND status = 'active' ORDER BY id"
        )))
        .bind(org)
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter().map(record_from_row).collect()
    }

    /// Metadata of every certificate of `org` (any status), using only the
    /// columns the console role may read.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn list_metadata(
        &self,
        conn: &mut PgConnection,
        org: &str,
    ) -> Result<Vec<CertificateMetadata>, CertificateError> {
        let rows = sqlx::query_as::<_, MetadataRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {METADATA_COLUMNS} FROM certificates WHERE org = $1 ORDER BY id"
        )))
        .bind(org)
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter().map(metadata_from_row).collect()
    }

    /// Revokes the active certificate `id` of `org` inside `tx` and appends
    /// a `RuleChanged` (`change = certificate.revoke`) event. Returns the
    /// ledger sequence. The caller commits.
    ///
    /// # Errors
    ///
    /// [`CertificateError::NotFound`] if there is no such active
    /// certificate, or a database error.
    pub async fn revoke_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        org: &str,
        id: Uuid,
        actor: &ActorId,
        reason: &str,
    ) -> Result<u64, CertificateError> {
        let updated = sqlx::query(
            "UPDATE certificates \
             SET status = 'revoked', revoked_at = now(), revocation_reason = $3, updated_at = now() \
             WHERE org = $1 AND id = $2 AND status = 'active'",
        )
        .bind(org)
        .bind(id)
        .bind(reason)
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(CertificateError::NotFound);
        }
        let event = AuditEvent::new(EventKind::RuleChanged, actor.clone())
            .with("change", "certificate.revoke")
            .with("org", org)
            .with("certificate", id.to_string())
            .with("reason", reason);
        Ok(self.ledger.append(tx, &event).await?.seq)
    }

    /// [`CertificateRepo::revoke_in`] in its own transaction.
    ///
    /// # Errors
    ///
    /// As [`CertificateRepo::revoke_in`].
    pub async fn revoke(
        &self,
        db: &Db,
        org: &str,
        id: Uuid,
        actor: &ActorId,
        reason: &str,
    ) -> Result<u64, CertificateError> {
        let mut tx = db.begin().await?;
        let seq = self.revoke_in(&mut tx, org, id, actor, reason).await?;
        tx.commit().await?;
        Ok(seq)
    }

    /// Rewraps every envelope (all organizations, any status) whose DEK is
    /// not wrapped by `kek.current()`, in batches of `batch` rows. Each
    /// batch is one transaction that locks its rows (`FOR UPDATE SKIP
    /// LOCKED`, so concurrent runs share the work), rewraps them, and
    /// appends one `RuleChanged` (`change = kek.rewrap`) event.
    ///
    /// The encrypted key material is untouched; only the wrapped DEK and the
    /// KEK reference change. Run it after the new KEK version is durable
    /// (the sealed file written), and retire the old version only after it
    /// returns.
    ///
    /// # Errors
    ///
    /// A KEK failure (for example an envelope wrapped by a version the
    /// provider no longer holds) or a database error stops the run; batches
    /// committed before stay rewrapped.
    pub async fn rewrap_all(
        &self,
        db: &Db,
        kek: &dyn KekProvider,
        actor: &ActorId,
        batch: i64,
    ) -> Result<RewrapReport, CertificateError> {
        let current = kek.current();
        let version = i64::from(current.version);
        let mut report = RewrapReport {
            kek: current.clone(),
            rewrapped: 0,
            last_ledger_seq: None,
        };
        loop {
            let mut tx = db.begin().await?;
            let rows: Vec<RewrapRow> = sqlx::query_as(
                "SELECT id, envelope_format, envelope_nonce, envelope_ciphertext, envelope_dek, \
                        kek_id, kek_version \
                 FROM certificates \
                 WHERE NOT (kek_id = $1 AND kek_version = $2) \
                 ORDER BY id \
                 LIMIT $3 \
                 FOR UPDATE SKIP LOCKED",
            )
            .bind(&current.id)
            .bind(version)
            .bind(batch.max(1))
            .fetch_all(&mut *tx)
            .await?;
            if rows.is_empty() {
                tx.rollback().await?;
                return Ok(report);
            }
            let count = rows.len();
            for (id, format, nonce, ciphertext, dek, kek_id, kek_version) in rows {
                let envelope = envelope_from(format, nonce, ciphertext, dek, kek_id, kek_version)?;
                let rewrapped = crypto::rewrap(kek, &id.to_string(), &envelope)?;
                let updated = sqlx::query(
                    "UPDATE certificates \
                     SET envelope_dek = $2, kek_id = $3, kek_version = $4, updated_at = now() \
                     WHERE id = $1 AND kek_id = $5 AND kek_version = $6",
                )
                .bind(id)
                .bind(&rewrapped.dek.bytes)
                .bind(&rewrapped.dek.kek.id)
                .bind(i64::from(rewrapped.dek.kek.version))
                .bind(&envelope.dek.kek.id)
                .bind(i64::from(envelope.dek.kek.version))
                .execute(&mut *tx)
                .await?;
                if updated.rows_affected() != 1 {
                    return Err(CertificateError::NotFound);
                }
            }
            let event = AuditEvent::new(EventKind::RuleChanged, actor.clone())
                .with("change", "kek.rewrap")
                .with("kek", current.to_string())
                .with("count", count.to_string());
            let receipt = self.ledger.append(&mut tx, &event).await?;
            tx.commit().await?;
            report.rewrapped += count as u64;
            report.last_ledger_seq = Some(receipt.seq);
        }
    }

    /// Number of envelopes not yet wrapped by `kek`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn count_not_wrapped_by(
        &self,
        conn: &mut PgConnection,
        kek: &KekRef,
    ) -> Result<u64, CertificateError> {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM certificates WHERE NOT (kek_id = $1 AND kek_version = $2)",
        )
        .bind(&kek.id)
        .bind(i64::from(kek.version))
        .fetch_one(&mut *conn)
        .await?;
        u64::try_from(n).map_err(|_| CertificateError::Corrupt("count"))
    }
}

#[derive(sqlx::FromRow)]
struct FullRow {
    id: Uuid,
    org: String,
    holder_name: String,
    holder_document: String,
    common_name: String,
    serial: String,
    not_after: OffsetDateTime,
    key_algorithm: String,
    groups: Vec<String>,
    kek_id: String,
    kek_version: i64,
    status: String,
    created_at: OffsetDateTime,
    public_key: Vec<u8>,
    chain_der: Vec<Vec<u8>>,
    envelope_format: i16,
    envelope_nonce: Vec<u8>,
    envelope_ciphertext: Vec<u8>,
    envelope_dek: Vec<u8>,
}

fn record_from_row(row: FullRow) -> Result<CertificateRecord, CertificateError> {
    let envelope_columns: EnvelopeColumns = (
        row.public_key,
        row.chain_der,
        row.envelope_format,
        row.envelope_nonce,
        row.envelope_ciphertext,
        row.envelope_dek,
    );
    let metadata = metadata_from_row((
        row.id,
        row.org,
        row.holder_name,
        row.holder_document,
        row.common_name,
        row.serial,
        row.not_after,
        row.key_algorithm,
        row.groups,
        row.kek_id.clone(),
        row.kek_version,
        row.status,
        row.created_at,
    ))?;
    let (public_key, chain, format, nonce, ciphertext, dek) = envelope_columns;
    let envelope = envelope_from(format, nonce, ciphertext, dek, row.kek_id, row.kek_version)?;
    Ok(CertificateRecord {
        metadata,
        public_key,
        chain,
        envelope,
    })
}

fn metadata_from_row(row: MetadataRow) -> Result<CertificateMetadata, CertificateError> {
    let (
        id,
        org,
        holder_name,
        holder_document,
        common_name,
        serial,
        not_after,
        key_algorithm,
        groups,
        kek_id,
        kek_version,
        status,
        created_at,
    ) = row;
    Ok(CertificateMetadata {
        id,
        org,
        holder_name,
        holder_document,
        common_name,
        serial,
        not_after,
        key_algorithm: parse_algorithm(&key_algorithm)?,
        groups,
        kek: KekRef {
            id: kek_id,
            version: u32::try_from(kek_version)
                .map_err(|_| CertificateError::Corrupt("kek_version"))?,
        },
        status: CertificateStatus::parse(&status)?,
        created_at,
    })
}

fn envelope_from(
    format: i16,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    dek: Vec<u8>,
    kek_id: String,
    kek_version: i64,
) -> Result<Envelope, CertificateError> {
    let format = u8::try_from(format).map_err(|_| CertificateError::Corrupt("envelope_format"))?;
    if format != ENVELOPE_FORMAT {
        return Err(CertificateError::Crypto(CryptoError::UnsupportedFormat(
            format,
        )));
    }
    Ok(Envelope {
        format,
        dek: WrappedDek {
            kek: KekRef {
                id: kek_id,
                version: u32::try_from(kek_version)
                    .map_err(|_| CertificateError::Corrupt("kek_version"))?,
            },
            bytes: dek,
        },
        nonce: nonce
            .try_into()
            .map_err(|_| CertificateError::Corrupt("envelope_nonce"))?,
        ciphertext,
    })
}

fn parse_algorithm(s: &str) -> Result<KeyAlgorithm, CertificateError> {
    match s {
        "rsa" => Ok(KeyAlgorithm::Rsa),
        "ecdsa-p256" => Ok(KeyAlgorithm::EcdsaP256),
        _ => Err(CertificateError::Corrupt("key_algorithm")),
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithms_roundtrip_through_their_names() {
        for alg in [KeyAlgorithm::Rsa, KeyAlgorithm::EcdsaP256] {
            assert_eq!(parse_algorithm(alg.name()).unwrap(), alg);
        }
        assert!(parse_algorithm("dsa").is_err());
    }

    #[test]
    fn envelope_rows_are_validated() {
        let ok = envelope_from(1, vec![0; 12], vec![0; 32], vec![0; 60], "k".into(), 1);
        assert!(ok.is_ok());
        assert!(envelope_from(2, vec![0; 12], vec![], vec![], "k".into(), 1).is_err());
        assert!(envelope_from(1, vec![0; 11], vec![], vec![], "k".into(), 1).is_err());
        assert!(envelope_from(1, vec![0; 12], vec![], vec![], "k".into(), -1).is_err());
    }

    #[test]
    fn import_request_debug_hides_the_envelope() {
        let actor = ActorId::new("user:ana");
        let certificate = SealedCertificate {
            id: Uuid::nil(),
            holder_name: "ANA".into(),
            holder_document: String::new(),
            common_name: "ANA".into(),
            serial: "01".into(),
            not_after: OffsetDateTime::UNIX_EPOCH,
            key_algorithm: KeyAlgorithm::Rsa,
            public_key: vec![],
            chain: vec![],
            envelope: Envelope {
                format: ENVELOPE_FORMAT,
                dek: WrappedDek {
                    kek: KekRef {
                        id: "k".into(),
                        version: 1,
                    },
                    bytes: b"WRAPPEDDEK".to_vec(),
                },
                nonce: [0; 12],
                ciphertext: b"CIPHERTEXT".to_vec(),
            },
        };
        let req = ImportRequest {
            org: "acme",
            groups: &[],
            certificate: &certificate,
            actor: &actor,
        };
        // `Debug` prints bytes as decimal numbers, so look for those.
        let decimal = |bytes: &[u8]| {
            bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let text = format!("{req:?}");
        assert!(!text.contains(&decimal(b"WRAPPEDDEK")));
        assert!(!text.contains(&decimal(b"CIPHERTEXT")));
    }
}
