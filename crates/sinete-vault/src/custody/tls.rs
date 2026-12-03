use std::{fs, future::Future, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use axum::Router;
use axum_server::{Handle, tls_rustls::RustlsConfig};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

pub(super) fn load(cert_path: &Path, key_path: &Path) -> io::Result<RustlsConfig> {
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
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| io::Error::other("unable to configure custody HTTPS protocols"))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|_| io::Error::other("incompatible custody HTTPS certificate and key"))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

pub(super) async fn serve(
    address: SocketAddr,
    tls: RustlsConfig,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let listener = TcpListener::bind(address).await?;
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
