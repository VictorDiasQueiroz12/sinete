//! Identity helpers: the certificates a Sinete publishes and the device
//! certificate's id.

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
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
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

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

    #[test]
    fn certificates_refuse_text_without_a_valid_certificate() {
        let key = rcgen::KeyPair::generate().unwrap();
        let corrupt = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(b"not a certificate")
        );
        let key_only = key.serialize_pem();
        for case in ["", "not a PEM file", key_only.as_str(), corrupt.as_str()] {
            assert!(matches!(certificates(case), Err(Error::Certificate)));
        }
    }
}
