use sinete_packs::apps::AppError;
use sinete_packs::packs::PackError;

use crate::ca::CaError;
use crate::identity::ClientAuthError;
/// Errors building the proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The application list is invalid.
    #[error("applications: {0}")]
    Apps(#[from] AppError),
    /// A pack could not be loaded or applied.
    #[error("packs: {0}")]
    Packs(#[from] PackError),
    /// The company CA could not be loaded.
    #[error("company CA: {0}")]
    Ca(#[from] CaError),
    /// The upstream root store could not be loaded.
    #[error("upstream roots: {0}")]
    Roots(String),
    /// The listener's client authentication could not be built.
    #[error("client_auth: {0}")]
    ClientAuth(#[from] ClientAuthError),
    /// The TLS stack rejected the configuration.
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
}
