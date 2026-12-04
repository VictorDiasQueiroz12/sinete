use std::{fs, future::Future, io, path::Path, sync::Arc, time::Duration};

use axum::Router;
use axum_server::{Handle, tls::TlsInfo, tls_rustls::RustlsConfig};
use der::Decode as _;
use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use tokio::net::TcpListener;
use x509_cert::{
    Certificate,
    ext::pkix::{SubjectAltName, name::GeneralName},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Peer {
    Gateway,
    Console,
}

impl Peer {
    pub(super) fn from_tls(info: &TlsInfo) -> Option<Self> {
        let leaf = Certificate::from_der(info.peer_certificates.first()?).ok()?;
        let (_, san) = leaf
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .ok()??;
        let mut peers = san.0.iter().filter_map(|name| {
            let GeneralName::DnsName(name) = name else {
                return None;
            };
            match name.as_str() {
                "sinete-custody-gateway" => Some(Self::Gateway),
                "sinete-custody-console" => Some(Self::Console),
                _ => None,
            }
        });
        let peer = peers.next()?;
        peers.next().is_none().then_some(peer)
    }
}

pub(super) fn load(
    cert_path: &Path,
    key_path: &Path,
    gateway_client_ca: Option<&Path>,
) -> io::Result<RustlsConfig> {
    let certificate = fs::read(cert_path)
        .map_err(|_| io::Error::other("unable to read custody HTTPS certificate"))?;
    let chain = CertificateDer::pem_slice_iter(&certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::other("invalid custody HTTPS certificate"))?;
    let key = Zeroizing::new(
        fs::read(key_path).map_err(|_| io::Error::other("unable to read custody HTTPS key"))?,
    );
    let key = PrivateKeyDer::from_pem_slice(&key)
        .map_err(|_| io::Error::other("invalid custody HTTPS key"))?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| io::Error::other("unable to configure custody HTTPS protocols"))?;
    let config = if let Some(path) = gateway_client_ca {
        let pem = fs::read(path)
            .map_err(|_| io::Error::other("unable to read custody gateway client CA"))?;
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(&pem) {
            let certificate =
                certificate.map_err(|_| io::Error::other("invalid custody gateway client CA"))?;
            roots
                .add(certificate)
                .map_err(|_| io::Error::other("invalid custody gateway client CA"))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| io::Error::other("unable to configure custody gateway client CA"))?;
        config.with_client_cert_verifier(verifier)
    } else {
        config.with_no_client_auth()
    };
    let mut config = config
        .with_single_cert(chain, key)
        .map_err(|_| io::Error::other("incompatible custody HTTPS certificate and key"))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

pub(super) async fn serve(
    listener: TcpListener,
    tls: RustlsConfig,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let listen = listener.local_addr()?;
    let handle = Handle::new();
    let server =
        axum_server::tls_rustls::from_tcp_rustls(listener.into_std()?, tls)?.handle(handle.clone());
    tracing::info!(process = "vault", %listen, "listening with TLS");
    let serving = server.serve(app.into_make_service());
    tokio::pin!(serving);
    let result = tokio::select! {
        result = &mut serving => result,
        () = shutdown => {
            handle.graceful_shutdown(Some(Duration::from_secs(5)));
            serving.await
        }
    };
    result.map_err(|error| io::Error::new(error.kind(), "custody HTTPS listener failed"))
}
