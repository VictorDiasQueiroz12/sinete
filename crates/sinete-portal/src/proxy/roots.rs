use std::path::Path;

use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use super::error::ProxyError;
/// The Mozilla root program, as compiled into `webpki-roots`.
#[must_use]
pub fn webpki_root_store() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Loads every certificate of a PEM file into a root store.
///
/// # Errors
///
/// Fails if the file cannot be read, holds an invalid certificate, or holds
/// none.
pub fn pem_root_store(path: &Path) -> Result<RootCertStore, ProxyError> {
    let mut roots = RootCertStore::empty();
    let certs =
        CertificateDer::pem_file_iter(path).map_err(|e| ProxyError::Roots(e.to_string()))?;
    for cert in certs {
        let cert = cert.map_err(|e| ProxyError::Roots(e.to_string()))?;
        roots.add(cert)?;
    }
    if roots.is_empty() {
        return Err(ProxyError::Roots("no certificate in file".into()));
    }
    Ok(roots)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn webpki_roots_are_not_empty() {
        assert!(!webpki_root_store().is_empty());
    }
}
