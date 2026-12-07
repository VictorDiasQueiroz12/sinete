//! TLS and identity helpers: the CAs a Sinete publishes, the device
//! certificate's id and the browser's pin of the portal CA.

use std::sync::Arc;

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use url::Url;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use super::Error;

/// The certificates in `pem`, at least one, each a valid X.509
/// certificate.
///
/// # Errors
///
/// [`Error::Certificate`] otherwise.
pub(super) fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Certificate)?;
    if certificates.is_empty()
        || certificates
            .iter()
            .any(|certificate| Certificate::from_der(certificate.as_ref()).is_err())
    {
        return Err(Error::Certificate);
    }
    Ok(certificates)
}

/// The TLS configuration for the Edge: it trusts only `edge_ca`, presents
/// the device certificate `chain` with `key`, and offers the Edge's ALPN.
pub(super) fn edge_tls(
    edge_ca: &str,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, Error> {
    let mut config = tls_config(edge_ca)?
        .with_client_auth_cert(chain, key)
        .map_err(|_| Error::DeviceIdentity)?;
    config.alpn_protocols = vec![super::EDGE_ALPN.to_vec()];
    Ok(Arc::new(config))
}

/// The TLS configuration for a portal behind the Edge: it trusts only
/// `portal_ca`.
pub(super) fn portal_tls(portal_ca: &str) -> Result<Arc<ClientConfig>, Error> {
    Ok(Arc::new(tls_config(portal_ca)?.with_no_client_auth()))
}

fn tls_config(
    pem: &str,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, Error> {
    let mut roots = RootCertStore::empty();
    for cert in certificates(pem)? {
        roots.add(cert).map_err(|_| Error::Certificate)?;
    }
    Ok(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Config)?
        .with_root_certificates(roots),
    )
}

/// The `--ignore-certificate-errors-spki-list` value for the portal CA in
/// `pem`: the base64 SHA-256 of each certificate's `SubjectPublicKeyInfo`
/// (DER), comma-separated.
///
/// # Errors
///
/// [`Error::BrowserPortalCa`] if `pem` holds no certificate, or one that is
/// not a valid X.509 certificate.
pub(super) fn browser_spki_pins(pem: &str) -> Result<String, Error> {
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::BrowserPortalCa)?;
    if certificates.is_empty() {
        return Err(Error::BrowserPortalCa);
    }
    let pins = certificates
        .iter()
        .map(|certificate| spki_sha256(certificate.as_ref()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(pins.join(","))
}

/// Base64 (standard, padded) SHA-256 of the DER `SubjectPublicKeyInfo` of the
/// DER certificate `der`: the form Chromium's SPKI list expects.
fn spki_sha256(der: &[u8]) -> Result<String, Error> {
    let certificate = Certificate::from_der(der).map_err(|_| Error::BrowserPortalCa)?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Error::BrowserPortalCa)?;
    Ok(STANDARD.encode(digest::digest(&SHA256, &spki)))
}

/// `value` as an `https://` URL with a host and no credentials (no `@`
/// anywhere), fragment or port 0.
pub(super) fn https_url(value: &str) -> Result<Url, Error> {
    let url = Url::parse(value).map_err(|_| Error::Config)?;
    if !value.starts_with("https://")
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || byte == b'\\' || byte == b'@')
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(Error::Config);
    }
    Ok(url)
}

/// The DER `SubjectPublicKeyInfo` of the DER certificate `leaf`.
pub(super) fn public_key_of(leaf: &[u8]) -> Result<Vec<u8>, Error> {
    Certificate::from_der(leaf)
        .map_err(|_| Error::DeviceIdentity)?
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Error::DeviceIdentity)
}

/// The id in the device certificate's single `urn:sinete:device:<id>` SAN.
pub(super) fn device_id(leaf: &[u8]) -> Result<String, Error> {
    let certificate = Certificate::from_der(leaf).map_err(|_| Error::DeviceIdentity)?;
    let (_, names) = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|_| Error::DeviceIdentity)?
        .ok_or(Error::DeviceIdentity)?;
    let mut ids = names.0.iter().filter_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => {
            uri.as_str().strip_prefix("urn:sinete:device:")
        }
        _ => None,
    });
    let id = ids.next().ok_or(Error::DeviceIdentity)?;
    if ids.next().is_some()
        || id.is_empty()
        || id.len() > 128
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(Error::DeviceIdentity);
    }
    Ok(id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_urls_refuse_everything_but_plain_https_with_a_host() {
        assert_eq!(
            https_url("https://portal.example.test/files?id=abc")
                .unwrap()
                .query(),
            Some("id=abc")
        );
        for value in [
            "http://console.example.test",
            "https://@console.example.test",
            "https://u:p@console.example.test",
            "https://console.example.test/#x",
            "https://console.example.test:0/",
            "https://console.example.test/a b",
            "https:\\\\console.example.test",
        ] {
            assert!(https_url(value).is_err(), "{value}");
        }
    }

    /// A CA certificate generated by OpenSSL (DER, hex), and the SPKI hash
    /// OpenSSL computed for it: `openssl x509 -pubkey -noout | openssl pkey
    /// -pubin -outform der | openssl dgst -sha256 -binary | base64`.
    const OPENSSL_CA_DER: &str = "308201ce30820174a00302010202146e4bfbef3bbbb72e82f197f202f961cb63\
                              6ab0b7300a06082a8648ce3d04030230333120301e06035504030c1753696e65\
                              74652070726f7879204341202870726f6f6629310f300d060355040a0c065369\
                              6e657465301e170d3236313230353138313034335a170d323731323035313831\
                              3034335a30333120301e06035504030c1753696e6574652070726f7879204341\
                              202870726f6f6629310f300d060355040a0c0653696e6574653059301306072a\
                              8648ce3d020106082a8648ce3d030107034200041ad86b72400995de023a39fa\
                              a239bff7495eefa63e5a3a7eef7e06aaa63e6179800c7f7c3f52167dc81404ab\
                              468fca5650a25482d0f1d6cf97f95cfc6b0d8c83a3663064301f0603551d2304\
                              1830168014d2605f5c4e7f3de27412398caf65d494c78a1dce30120603551d13\
                              0101ff040830060101ff020100300e0603551d0f0101ff040403020186301d06\
                              03551d0e04160414d2605f5c4e7f3de27412398caf65d494c78a1dce300a0608\
                              2a8648ce3d0403020348003045022100940935af840dc21cbc4957ecbeae543c\
                              c551590dc955cb07cc9ae6a0b9b357ae022057a11290495e2cef719385eb97f1\
                              7b91a14489fc2b2f6d826814f87f9bfcedb7";
    const OPENSSL_SPKI: &str = "V9toma+DRweD8P5BoZm9ki0pi9alCmYwxyN9io9VnBM=";

    /// Base64 SHA-256 of `spki`, computed without the code under test.
    fn expected_pin(spki: &[u8]) -> String {
        STANDARD.encode(digest::digest(&SHA256, spki))
    }

    #[test]
    fn browser_pin_is_the_sha256_of_the_ca_subject_public_key_info() {
        // rcgen encodes the SPKI itself, independently of x509-cert.
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let ca = params.self_signed(&key).unwrap();
        let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
        assert_eq!(
            spki_sha256(ca.der()).unwrap(),
            expected_pin(&spki),
            "the pin hashes the SPKI, not the certificate"
        );
        assert_ne!(spki_sha256(ca.der()).unwrap(), expected_pin(ca.der()));
        // A certificate and hash computed by OpenSSL.
        let der = (0..OPENSSL_CA_DER.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&OPENSSL_CA_DER[at..at + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&der)
        );
        assert_eq!(browser_spki_pins(&pem).unwrap(), OPENSSL_SPKI);

        // Every certificate in the file is pinned, in order (CA rotation).
        let other = rcgen::KeyPair::generate().unwrap();
        let other_ca = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&other)
            .unwrap();
        let both = ca.pem() + &other_ca.pem();
        let other_spki = rcgen::PublicKeyData::subject_public_key_info(&other);
        assert_eq!(
            browser_spki_pins(&both).unwrap(),
            format!("{},{}", expected_pin(&spki), expected_pin(&other_spki))
        );
    }

    #[test]
    fn browser_pin_refuses_text_without_a_valid_certificate() {
        let key = rcgen::KeyPair::generate().unwrap();
        let corrupt = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(b"not a certificate")
        );
        let key_only = key.serialize_pem();
        for case in ["", "not a PEM file", key_only.as_str(), corrupt.as_str()] {
            assert!(
                matches!(browser_spki_pins(case), Err(Error::BrowserPortalCa)),
                "{case}"
            );
            assert!(matches!(certificates(case), Err(Error::Certificate)));
        }
    }
}
