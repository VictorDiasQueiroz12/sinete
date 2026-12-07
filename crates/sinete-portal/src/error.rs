use crate::proxy::ProxyError;

/// Errors starting or running the edge.
#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    /// The proxy configuration is invalid.
    #[error("proxy: {0}")]
    Proxy(#[from] ProxyError),
    /// A listener failed.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}
