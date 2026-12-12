//! Postgres implementations of the vault's traits, over `sinete-db`.
//!
//! - [`PostgresCertificateStore`]: active certificates of the vault's
//!   organization, with envelopes ([`crate::store::CertificateStore`]).
//! - [`PostgresChangeStore`]: admin passkeys and transactional change
//!   application ([`crate::changes::ChangeStore`]).
//! - [`PostgresAdmin`]: PKCS#12 import, revocation and envelope rewrap for
//!   the operator service ([`crate::admin::CertificateAdmin`]).
//!
//! All of them use the vault's database role.

use std::sync::Arc;

use secrecy::SecretString;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::change::{ApprovedChange, ChangeKind};
use sinete_core::crypto::{KekProvider, KekRef};
use sinete_core::id::ActorId;
use sinete_core::webauthn::{AdminCredential, VerifiedApproval};
use sinete_db::Db;
use sinete_db::certificates::{
    CertificateError, CertificateRecord, CertificateRepo, ImportRequest, ImportSealer,
    REWRAP_BATCH, SealedCertificate,
};
use sinete_db::changes::{self, AdminStore, AppliedChange, ChangeApplyError};
use sinete_db::ledger::LedgerStore;
use sinete_db::policies::PolicyStoreError;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::admin::{AdminError, CertificateAdmin, Imported};
use crate::changes::{ChangeStore, ChangeStoreError};
use crate::store::{CertificateStore, StoreError, StoredCertificate};
use sinete_keys::import::{self, SealImportError};
use sinete_keys::kek::KekSlot;

/// Active certificates of one organization.
#[derive(Clone, Debug)]
pub struct PostgresCertificateStore {
    db: Db,
    org: String,
    repo: CertificateRepo,
}

impl PostgresCertificateStore {
    /// The store for `org`.
    #[must_use]
    pub fn new(db: Db, org: impl Into<String>) -> Self {
        Self {
            db,
            org: org.into(),
            repo: CertificateRepo::default(),
        }
    }
}

fn stored(record: CertificateRecord) -> StoredCertificate {
    StoredCertificate {
        id: record.id_string(),
        holder_name: record.metadata.holder_name,
        holder_document: record.metadata.holder_document,
        serial: record.metadata.serial,
        not_after_unix: record.metadata.not_after.unix_timestamp(),
        groups: record.metadata.groups,
        key_algorithm: record.metadata.key_algorithm,
        public_key: record.public_key,
        chain: record.chain,
        sealed_key: record.envelope,
    }
}

fn unavailable(e: &dyn std::fmt::Display) -> StoreError {
    tracing::error!(error = %e, "certificate store failed");
    StoreError
}

impl CertificateStore for PostgresCertificateStore {
    async fn get(&self, id: &str) -> Result<Option<StoredCertificate>, StoreError> {
        // A malformed id cannot exist; same answer as an unknown one.
        let Ok(id) = Uuid::parse_str(id) else {
            return Ok(None);
        };
        let mut conn = self
            .db
            .pool()
            .acquire()
            .await
            .map_err(|e| unavailable(&e))?;
        let record = self
            .repo
            .get_active(&mut conn, &self.org, id)
            .await
            .map_err(|e| unavailable(&e))?;
        Ok(record.map(stored))
    }

    async fn list(&self) -> Result<Vec<StoredCertificate>, StoreError> {
        let mut conn = self
            .db
            .pool()
            .acquire()
            .await
            .map_err(|e| unavailable(&e))?;
        let records = self
            .repo
            .list_active(&mut conn, &self.org)
            .await
            .map_err(|e| unavailable(&e))?;
        Ok(records.into_iter().map(stored).collect())
    }
}

/// Admin passkeys (the console's) and change application in Postgres.
#[derive(Clone, Debug)]
pub struct PostgresChangeStore {
    db: Db,
    org: Option<String>,
    ledger: LedgerStore,
}

impl PostgresChangeStore {
    /// Changes of `org`, with events in the main ledger chain.
    #[must_use]
    pub fn new(db: Db, org: impl Into<String>) -> Self {
        Self {
            db,
            org: Some(org.into()),
            ledger: LedgerStore::main(),
        }
    }

    pub(crate) fn for_custody(db: Db) -> Self {
        Self {
            db,
            org: None,
            ledger: LedgerStore::main(),
        }
    }

    // Resolve at request time so replicas started before first sign-in do
    // not have to restart. A failed lookup never falls back to another org.
    async fn organization(&self) -> Result<String, ChangeStoreError> {
        if let Some(org) = &self.org {
            return Ok(org.clone());
        }
        sqlx::query_scalar::<_, Option<String>>("SELECT custody.installed_primary_organization()")
            .fetch_one(self.db.pool())
            .await
            .map_err(|_| ChangeStoreError::Unavailable)?
            .ok_or(ChangeStoreError::Rejected(
                "finish the initial SSO administrator sign-in",
            ))
    }
}

impl ChangeStore for PostgresChangeStore {
    async fn credentials(&self, _org: &str) -> Result<Vec<AdminCredential>, ChangeStoreError> {
        let org = self.organization().await?;
        let mut conn = self.db.pool().acquire().await.map_err(|e| {
            tracing::error!(error = %e, "change store unavailable");
            ChangeStoreError::Unavailable
        })?;
        AdminStore.credentials(&mut conn, &org).await.map_err(|e| {
            tracing::error!(error = %e, "cannot read admin credentials");
            ChangeStoreError::Unavailable
        })
    }

    async fn apply(
        &self,
        kek: Arc<KekSlot>,
        change: ApprovedChange,
        hash: [u8; 32],
        approvals: Vec<VerifiedApproval>,
        required: usize,
    ) -> Result<AppliedChange, ChangeStoreError> {
        if kek.is_sealed() && matches!(change.kind, ChangeKind::CertificateImport { .. }) {
            return Err(ChangeStoreError::Sealed);
        }
        let org = self.organization().await?;
        changes::apply_change_with_quorum(
            &self.db,
            &self.ledger,
            &KekSealer(kek.as_ref()),
            &org,
            &change,
            &hash,
            &approvals,
            required,
        )
        .await
        .map_err(|e| match e {
            ChangeApplyError::AlreadyApplied => ChangeStoreError::AlreadyApplied,
            ChangeApplyError::StaleRule { .. } => ChangeStoreError::Rejected("stale rule version"),
            ChangeApplyError::StalePasskey => {
                ChangeStoreError::Rejected("passkey no longer matches the approved change")
            }
            ChangeApplyError::InvalidRule(_)
            | ChangeApplyError::Policy(PolicyStoreError::Invalid(_)) => {
                ChangeStoreError::Rejected("invalid rule")
            }
            ChangeApplyError::Certificate(CertificateError::Pkcs12(_)) => {
                ChangeStoreError::Rejected("invalid PKCS#12 file or password")
            }
            ChangeApplyError::Certificate(CertificateError::Duplicate) => {
                ChangeStoreError::Rejected("certificate already imported")
            }
            ChangeApplyError::NotForVault => ChangeStoreError::Rejected("applied by the console"),
            other => {
                tracing::error!(error = %other, "cannot apply change");
                ChangeStoreError::Unavailable
            }
        })
    }
}

/// Import, revocation and rewrap for the operator service.
#[derive(Clone, Debug)]
pub struct PostgresAdmin {
    db: Db,
    org: String,
    repo: CertificateRepo,
    ledger: LedgerStore,
}

impl PostgresAdmin {
    /// Operations on `org`'s certificates.
    #[must_use]
    pub fn new(db: Db, org: impl Into<String>) -> Self {
        Self {
            db,
            org: org.into(),
            repo: CertificateRepo::default(),
            ledger: LedgerStore::main(),
        }
    }
}

/// Parses and seals an import under `kek`, as the database types expect it.
fn seal_for_db(
    kek: &dyn KekProvider,
    pfx: &[u8],
    password: &SecretString,
) -> Result<SealedCertificate, CertificateError> {
    let sealed = import::parse_and_seal(kek, pfx, password).map_err(|e| match e {
        SealImportError::Pkcs12(p) => CertificateError::Pkcs12(p),
        SealImportError::Crypto(c) => CertificateError::Crypto(c),
    })?;
    let not_after = OffsetDateTime::from_unix_timestamp(sealed.not_after_unix)
        .map_err(|_| CertificateError::Corrupt("not_after"))?;
    Ok(SealedCertificate {
        id: sealed.id,
        holder_name: sealed.holder_name,
        holder_document: sealed.holder_document,
        common_name: sealed.common_name,
        serial: sealed.serial,
        not_after,
        key_algorithm: sealed.key_algorithm,
        public_key: sealed.public_key,
        chain: sealed.chain,
        envelope: sealed.envelope,
    })
}

/// The vault's [`ImportSealer`]: seals under the current KEK.
struct KekSealer<'a>(&'a dyn KekProvider);

impl ImportSealer for KekSealer<'_> {
    fn seal_import(
        &self,
        pfx: &[u8],
        password: &SecretString,
    ) -> Result<SealedCertificate, CertificateError> {
        seal_for_db(self.0, pfx, password)
    }
}

fn admin_error(e: CertificateError) -> AdminError {
    match e {
        CertificateError::Pkcs12(p) => AdminError::Rejected(p.to_string()),
        CertificateError::Duplicate => AdminError::Rejected("certificate already imported".into()),
        CertificateError::NotFound => AdminError::NotFound,
        other => {
            tracing::error!(error = %other, "certificate operation failed");
            AdminError::Unavailable
        }
    }
}

impl CertificateAdmin for PostgresAdmin {
    async fn import(
        &self,
        kek: Arc<KekSlot>,
        pfx: Zeroizing<Vec<u8>>,
        password: SecretString,
        groups: Vec<String>,
        actor: ActorId,
    ) -> Result<Imported, AdminError> {
        let certificate = seal_for_db(kek.as_ref(), &pfx, &password).map_err(admin_error)?;
        let receipt = self
            .repo
            .import_pkcs12(
                &self.db,
                &ImportRequest {
                    org: &self.org,
                    groups: &groups,
                    certificate: &certificate,
                    actor: &actor,
                },
            )
            .await
            .map_err(admin_error)?;
        Ok(Imported {
            certificate_id: receipt.id.to_string(),
            ledger_seq: receipt.ledger_seq,
        })
    }

    async fn revoke(
        &self,
        certificate_id: String,
        reason: String,
        actor: ActorId,
    ) -> Result<u64, AdminError> {
        let id = Uuid::parse_str(&certificate_id).map_err(|_| AdminError::NotFound)?;
        self.repo
            .revoke(&self.db, &self.org, id, &actor, &reason)
            .await
            .map_err(admin_error)
    }

    async fn record_rotation(&self, kek: KekRef, actor: ActorId) -> Result<u64, AdminError> {
        let event = AuditEvent::new(EventKind::RuleChanged, actor)
            .with("change", "kek.rotate")
            .with("kek", kek.to_string());
        let append = async {
            let mut tx = self.db.begin().await?;
            let receipt = self.ledger.append(&mut tx, &event).await?;
            tx.commit().await?;
            Ok::<u64, sinete_db::Error>(receipt.seq)
        };
        append.await.map_err(|e| {
            tracing::error!(error = %e, "cannot record KEK rotation");
            AdminError::Unavailable
        })
    }

    async fn rewrap_all(&self, kek: Arc<KekSlot>, actor: ActorId) -> Result<u64, AdminError> {
        self.repo
            .rewrap_all(&self.db, kek.as_ref(), &actor, REWRAP_BATCH)
            .await
            .map(|r| r.rewrapped)
            .map_err(admin_error)
    }
}
