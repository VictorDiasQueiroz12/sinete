use std::sync::Arc;

use sinete_core::crypto::KekProvider;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

use crate::EdgeError;
use crate::config::Config;
use crate::grpc::{
    CertificateChains, GrpcRemoteSigner, PemDirectoryChains, StaticChains, VaultClientOptions,
};
use crate::ledger::PostgresRecorder;
use crate::proxy::ProxyDeps;

/// The production parts of the edge.
#[derive(Clone, Debug)]
pub struct EdgeDeps {
    /// Vault signer, session verifier and recorder for the proxy.
    pub proxy: ProxyDeps,
}

impl EdgeDeps {
    /// The production parts:
    ///
    /// - `vault`: a transport to the vault's gRPC service, typically a
    ///   `tonic::transport::Channel` already configured with the edge's
    ///   mTLS identity and the vault's CA;
    /// - `db`: a pool connected as the `sinete_edge` role
    ///   (`sinete_db::Process::Edge`);
    /// - `audit_kek`: the audit KEK provider that wraps the per-session
    ///   content keys (not the certificates' KEK).
    ///
    /// The vault is both the [`ProxyDeps::signer`] and the
    /// [`ProxyDeps::sessions`] verifier.
    /// Without a local chain directory, only certificates carrying a chain
    /// from the authenticated Vault are usable.
    ///
    /// # Errors
    /// Reserved for failures constructing the configured dependencies.
    pub fn production<T>(
        vault: T,
        db: sinete_db::Db,
        audit_kek: Arc<dyn KekProvider>,
        config: &Config,
    ) -> Result<Self, EdgeError>
    where
        T: GrpcService<tonic::body::Body> + Clone + Send + Sync + 'static,
        T::Future: Send,
        T::Error: Into<StdError>,
        T::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let chains: Arc<dyn CertificateChains> = match &config.vault.certificate_chains {
            Some(dir) => Arc::new(PemDirectoryChains::new(dir)),
            None => Arc::new(StaticChains::new()),
        };
        let signer = Arc::new(GrpcRemoteSigner::new(
            vault,
            chains,
            VaultClientOptions::from(&config.vault),
        ));
        Ok(Self {
            proxy: ProxyDeps {
                signer: Arc::clone(&signer) as _,
                sessions: signer,
                recorder: Arc::new(PostgresRecorder::postgres(db, audit_kek)),
            },
        })
    }
}
