//! The `VaultAdmin` gRPC service: unseal, seal status, PKCS#12 import,
//! revocation and KEK rotation.
//!
//! It is served on the vault's mTLS port only to peers with the operator
//! identity ([`crate::server`] enforces that per RPC path). Shares and PFX
//! passwords are never logged: the request types have redacted `Debug`,
//! and this module logs only progress and error kinds.
//!
//! Unsealing is recorded in the ledger (`ProcessStarted`, `phase =
//! unsealed`). If that commit fails the vault seals itself again: an
//! unrecorded unseal does not stand.

use std::future::Future;
use std::sync::Arc;

use secrecy::SecretString;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::crypto::KekRef;
use sinete_core::id::ActorId;
use sinete_proto::sinete::vault_admin_server::{VaultAdmin, VaultAdminServer};
use sinete_proto::sinete::{
    ImportPkcs12Request, ImportPkcs12Response, RevokeCertificateRequest, RevokeCertificateResponse,
    RotateKekRequest, RotateKekResponse, SealStatusRequest, SealStatusResponse, UnsealRequest,
    UnsealResponse,
};
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

use crate::audit::AuditSink;
use sinete_keys::kek::{KekError, KekSlot};

/// A successful import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    /// New certificate id.
    pub certificate_id: String,
    /// Ledger sequence of the import event.
    pub ledger_seq: u64,
}

/// Why an operator command failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdminError {
    /// The input was refused (bad file or password, duplicate). The text
    /// holds no secret.
    #[error("rejected: {0}")]
    Rejected(String),
    /// No such active certificate.
    #[error("not found")]
    NotFound,
    /// The database or ledger is unavailable.
    #[error("unavailable")]
    Unavailable,
}

/// Certificate operations behind the operator service. The Postgres
/// implementation is [`crate::pg::PostgresAdmin`].
pub trait CertificateAdmin: Send + Sync + 'static {
    /// Imports a PKCS#12 file, sealed with the current KEK, and records it.
    fn import(
        &self,
        kek: Arc<KekSlot>,
        pfx: Zeroizing<Vec<u8>>,
        password: SecretString,
        groups: Vec<String>,
        actor: ActorId,
    ) -> impl Future<Output = Result<Imported, AdminError>> + Send;

    /// Revokes a certificate and records it. Returns the ledger sequence.
    fn revoke(
        &self,
        certificate_id: String,
        reason: String,
        actor: ActorId,
    ) -> impl Future<Output = Result<u64, AdminError>> + Send;

    /// Records that a new KEK version became current.
    fn record_rotation(
        &self,
        kek: KekRef,
        actor: ActorId,
    ) -> impl Future<Output = Result<u64, AdminError>> + Send;

    /// Rewraps every envelope to the current KEK. Returns how many changed.
    fn rewrap_all(
        &self,
        kek: Arc<KekSlot>,
        actor: ActorId,
    ) -> impl Future<Output = Result<u64, AdminError>> + Send;
}

/// The `VaultAdmin` service.
pub struct AdminService<B, A> {
    backend: B,
    audit: A,
    kek: Arc<KekSlot>,
}

impl<B: CertificateAdmin, A: AuditSink> AdminService<B, A> {
    /// Builds the service.
    #[must_use]
    pub fn new(backend: B, audit: A, kek: Arc<KekSlot>) -> Self {
        Self {
            backend,
            audit,
            kek,
        }
    }

    /// Wraps the service in the generated tonic server.
    #[must_use]
    pub fn into_server(self) -> VaultAdminServer<Self> {
        VaultAdminServer::new(self)
    }

    fn require_unsealed(&self) -> Result<(), Status> {
        if self.kek.is_sealed() {
            Err(Status::failed_precondition("vault is sealed"))
        } else {
            Ok(())
        }
    }
}

fn operator(name: &str) -> Result<ActorId, Status> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'));
    if ok {
        Ok(ActorId::new(format!("operator:{name}")))
    } else {
        Err(Status::invalid_argument("operator name is required"))
    }
}

fn status_of(e: &AdminError) -> Status {
    match e {
        AdminError::Rejected(reason) => Status::invalid_argument(reason.clone()),
        AdminError::NotFound => Status::not_found("certificate not found"),
        AdminError::Unavailable => Status::unavailable("database unavailable"),
    }
}

fn kek_status(e: &KekError) -> Status {
    use sinete_core::sealed_kek::SealError;
    match e {
        KekError::MalformedShare => Status::invalid_argument("malformed share"),
        KekError::Seal(SealError::WrongShareSet) => {
            Status::invalid_argument("share does not belong to this vault")
        }
        KekError::Seal(SealError::DuplicateShare(_)) => {
            Status::already_exists("share already submitted")
        }
        KekError::Seal(SealError::OpenFailed) => Status::permission_denied(
            "unseal failed: a share is wrong; every share was discarded, start over",
        ),
        KekError::AlreadyUnsealed => Status::failed_precondition("vault is already unsealed"),
        KekError::Sealed => Status::failed_precondition("vault is sealed"),
        KekError::NotRotatable => {
            Status::failed_precondition("this KEK provider is not rotated by the vault")
        }
        _ => Status::internal("KEK operation failed"),
    }
}

#[tonic::async_trait]
impl<B: CertificateAdmin, A: AuditSink> VaultAdmin for AdminService<B, A> {
    async fn seal_status(
        &self,
        _request: Request<SealStatusRequest>,
    ) -> Result<Response<SealStatusResponse>, Status> {
        let st = self.kek.status();
        let current = st.current.unwrap_or(KekRef {
            id: String::new(),
            version: 0,
        });
        Ok(Response::new(SealStatusResponse {
            sealed: st.sealed,
            shares_submitted: u32::from(st.shares_submitted),
            threshold: u32::from(st.threshold),
            kek_id: current.id,
            kek_version: current.version,
        }))
    }

    async fn unseal(
        &self,
        request: Request<UnsealRequest>,
    ) -> Result<Response<UnsealResponse>, Status> {
        let share = Zeroizing::new(request.into_inner().share);
        let st = self.kek.submit_share(&share).map_err(|e| {
            tracing::warn!(error = %e, "unseal share rejected");
            kek_status(&e)
        })?;
        drop(share);
        if st.sealed {
            tracing::info!(
                have = st.shares_submitted,
                need = st.threshold,
                "unseal share accepted"
            );
        } else {
            let event = AuditEvent::new(EventKind::ProcessStarted, ActorId::new("process:vault"))
                .with("phase", "unsealed")
                .with(
                    "kek",
                    st.current
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                );
            if self.audit.commit(event).await.is_err() {
                let _ = self.kek.seal();
                tracing::error!("cannot record the unseal; sealed again");
                return Err(Status::unavailable(
                    "audit ledger unavailable; still sealed",
                ));
            }
            tracing::info!("vault unsealed");
        }
        Ok(Response::new(UnsealResponse {
            sealed: st.sealed,
            shares_submitted: u32::from(st.shares_submitted),
            threshold: u32::from(st.threshold),
        }))
    }

    async fn import_pkcs12(
        &self,
        request: Request<ImportPkcs12Request>,
    ) -> Result<Response<ImportPkcs12Response>, Status> {
        self.require_unsealed()?;
        let req = request.into_inner();
        let actor = operator(&req.operator)?;
        let password = SecretString::from(req.password);
        let pfx = Zeroizing::new(req.pfx);
        let imported = self
            .backend
            .import(Arc::clone(&self.kek), pfx, password, req.groups, actor)
            .await
            .map_err(|e| status_of(&e))?;
        Ok(Response::new(ImportPkcs12Response {
            certificate_id: imported.certificate_id,
            ledger_seq: imported.ledger_seq,
        }))
    }

    async fn revoke_certificate(
        &self,
        request: Request<RevokeCertificateRequest>,
    ) -> Result<Response<RevokeCertificateResponse>, Status> {
        let req = request.into_inner();
        let actor = operator(&req.operator)?;
        if req.reason.is_empty() {
            return Err(Status::invalid_argument("reason is required"));
        }
        let ledger_seq = self
            .backend
            .revoke(req.certificate_id, req.reason, actor)
            .await
            .map_err(|e| status_of(&e))?;
        Ok(Response::new(RevokeCertificateResponse { ledger_seq }))
    }

    async fn rotate_kek(
        &self,
        request: Request<RotateKekRequest>,
    ) -> Result<Response<RotateKekResponse>, Status> {
        self.require_unsealed()?;
        let actor = operator(&request.into_inner().operator)?;
        let kek = Arc::clone(&self.kek);
        // File write and fsync: off the async workers.
        let current = tokio::task::spawn_blocking(move || kek.rotate())
            .await
            .map_err(|_| Status::internal("KEK rotation failed"))?
            .map_err(|e| {
                tracing::error!(error = %e, "KEK rotation failed");
                kek_status(&e)
            })?;
        tracing::info!(kek = %current, "KEK rotated");
        self.backend
            .record_rotation(current.clone(), actor.clone())
            .await
            .map_err(|e| status_of(&e))?;
        let rewrapped = self
            .backend
            .rewrap_all(Arc::clone(&self.kek), actor)
            .await
            .map_err(|e| status_of(&e))?;
        Ok(Response::new(RotateKekResponse {
            kek_id: current.id,
            kek_version: current.version,
            rewrapped,
        }))
    }
}

#[cfg(test)]
mod tests {
    use sinete_core::sealed_kek::SealedKekFile;

    use super::*;
    use crate::audit::InMemoryAuditSink;

    struct NoBackend;
    impl CertificateAdmin for NoBackend {
        fn import(
            &self,
            _: Arc<KekSlot>,
            _: Zeroizing<Vec<u8>>,
            _: SecretString,
            _: Vec<String>,
            _: ActorId,
        ) -> impl Future<Output = Result<Imported, AdminError>> + Send {
            std::future::ready(Err(AdminError::Unavailable))
        }
        fn revoke(
            &self,
            _: String,
            _: String,
            _: ActorId,
        ) -> impl Future<Output = Result<u64, AdminError>> + Send {
            std::future::ready(Err(AdminError::NotFound))
        }
        fn record_rotation(
            &self,
            _: KekRef,
            _: ActorId,
        ) -> impl Future<Output = Result<u64, AdminError>> + Send {
            std::future::ready(Ok(1))
        }
        fn rewrap_all(
            &self,
            _: Arc<KekSlot>,
            _: ActorId,
        ) -> impl Future<Output = Result<u64, AdminError>> + Send {
            std::future::ready(Ok(0))
        }
    }

    #[tokio::test]
    async fn unseal_needs_the_threshold_and_is_recorded() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 3).unwrap();
        let kek = Arc::new(KekSlot::sealed(file, None));
        let audit = Arc::new(InMemoryAuditSink::new());
        let svc = AdminService::new(NoBackend, Arc::clone(&audit), Arc::clone(&kek));
        let import = || {
            Request::new(ImportPkcs12Request {
                pfx: vec![1],
                password: "p".into(),
                groups: vec![],
                operator: "ops".into(),
            })
        };
        assert_eq!(
            svc.import_pkcs12(import()).await.unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );
        let r = svc
            .unseal(Request::new(UnsealRequest {
                share: shares[0].encode().to_string(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(r.sealed);
        assert_eq!((r.shares_submitted, r.threshold), (1, 2));
        let r = svc
            .unseal(Request::new(UnsealRequest {
                share: shares[1].encode().to_string(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(!r.sealed);
        assert_eq!(audit.kinds(), vec![EventKind::ProcessStarted]);
        let st = svc
            .seal_status(Request::new(SealStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(!st.sealed);
        assert_eq!(st.kek_version, 1);
        // Now import reaches the backend.
        assert_eq!(
            svc.import_pkcs12(import()).await.unwrap_err().code(),
            tonic::Code::Unavailable
        );
    }

    #[tokio::test]
    async fn unrecorded_unseal_seals_again() {
        struct Down;
        impl AuditSink for Down {
            fn commit(
                &self,
                _event: AuditEvent,
            ) -> impl Future<Output = Result<u64, crate::audit::AuditError>> + Send {
                std::future::ready(Err(crate::audit::AuditError))
            }
        }
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 2).unwrap();
        let kek = Arc::new(KekSlot::sealed(file, None));
        let svc = AdminService::new(NoBackend, Down, Arc::clone(&kek));
        for (i, s) in shares.iter().enumerate() {
            let r = svc
                .unseal(Request::new(UnsealRequest {
                    share: s.encode().to_string(),
                }))
                .await;
            if i == 1 {
                assert_eq!(r.unwrap_err().code(), tonic::Code::Unavailable);
            }
        }
        assert!(kek.is_sealed());
    }

    #[tokio::test]
    async fn wrong_share_is_refused_and_operator_is_required() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 2).unwrap();
        let (_, other) = SealedKekFile::create("sealed:main", 2, 2).unwrap();
        let kek = Arc::new(KekSlot::sealed(file, None));
        let svc = AdminService::new(NoBackend, InMemoryAuditSink::new(), Arc::clone(&kek));
        let err = svc
            .unseal(Request::new(UnsealRequest {
                share: other[0].encode().to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(!err.message().contains("sinete-share"));
        drop(shares);
        let err = svc
            .revoke_certificate(Request::new(RevokeCertificateRequest {
                certificate_id: "x".into(),
                reason: "lost".into(),
                operator: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }
}
