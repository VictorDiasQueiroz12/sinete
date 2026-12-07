use aws_lc_rs::rsa;
use der::asn1::AnyRef;
use der::{Decode, Reader, Tag, Tagged};
use ribergshamra_core::Error as Pkcs12Error;
use ribergshamra_pkcs12::{Pkcs12Contents, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretString};
use x509_cert::Certificate;
use x509_cert::ext::pkix::BasicConstraints;

use super::certificate;
use super::compat;
use super::limits::{IMPORT_LIMITS, MAX_CHAIN_BYTES, MAX_INTERMEDIATE_COUNT};
use crate::a1::A1Error;

pub(in crate::a1) struct Validated {
    pub(in crate::a1) private_key: PrivateKeyDer,
    pub(in crate::a1) leaf: Vec<u8>,
    pub(in crate::a1) intermediates: Vec<Vec<u8>>,
}

pub(in crate::a1) fn validate(
    bundle: &[u8],
    password: &SecretString,
) -> Result<Validated, A1Error> {
    let password = password.expose_secret();
    if bundle.len() > IMPORT_LIMITS.max_input_len
        || password.is_empty()
        || password.len() > IMPORT_LIMITS.max_password_len
    {
        return Err(A1Error::InvalidBundle);
    }

    require_mac_data(bundle)?;
    let Pkcs12Contents {
        private_keys,
        certificates,
    } = compat::parse_compatibility(bundle, password).unwrap_or_else(|| {
        ribergshamra_pkcs12::parse_pkcs12_with_limits(bundle, password, &IMPORT_LIMITS)
            .map_err(classify_parse_error)
    })?;

    let [private_key] = <[_; 1]>::try_from(private_keys).map_err(|_| A1Error::InvalidPrivateKey)?;
    let key =
        rsa::KeyPair::from_pkcs8(private_key.as_ref()).map_err(|_| A1Error::InvalidPrivateKey)?;
    let mut matching = None;
    let mut candidates = Vec::new();
    for der in certificates {
        let cert = certificate::parse_certificate(&der)?;
        if certificate::has_public_key(&cert, &key) {
            if matching.is_some() {
                return Err(A1Error::CertificateMismatch);
            }
            certificate::validate_certificate(&cert)?;
            matching = Some((der, cert));
        } else if cert
            .tbs_certificate()
            .get_extension::<BasicConstraints>()
            .is_ok_and(|constraints| constraints.is_some_and(|(_, constraint)| constraint.ca))
        {
            candidates.push((der, cert));
        }
    }
    let (leaf, certificate) = matching.ok_or(A1Error::CertificateMismatch)?;
    let intermediates = intermediates(&certificate, leaf.len(), candidates);
    Ok(Validated {
        private_key,
        leaf,
        intermediates,
    })
}

// Package only the issuer path present in the bundle. Its trust and
// signatures are checked by the TLS peer against its own trust store.
fn intermediates(
    leaf: &Certificate,
    mut bytes: usize,
    mut candidates: Vec<(Vec<u8>, Certificate)>,
) -> Vec<Vec<u8>> {
    let mut issuer = leaf.tbs_certificate().issuer().clone();
    let mut chain = Vec::new();
    for _ in 0..MAX_INTERMEDIATE_COUNT {
        let mut matches = candidates
            .iter()
            .enumerate()
            .filter(|(_, (_, cert))| cert.tbs_certificate().subject() == &issuer);
        let Some((index, _)) = matches.next() else {
            break;
        };
        if matches.next().is_some() {
            break;
        }
        let (der, certificate) = candidates.swap_remove(index);
        let info = certificate.tbs_certificate();
        bytes += der.len();
        if bytes > MAX_CHAIN_BYTES || info.subject() == info.issuer() {
            break;
        }
        issuer = info.issuer().clone();
        chain.push(der);
    }
    chain
}

fn classify_parse_error(error: Pkcs12Error) -> A1Error {
    match error {
        Pkcs12Error::UnsupportedAlgorithm(_) => A1Error::UnsupportedBundleEncryption,
        // The parser currently reports a bad MAC through a general Key error.
        Pkcs12Error::Key(message)
            if message == "PKCS#12 MAC verification failed (wrong password?)" =>
        {
            A1Error::BundleIntegrity
        }
        _ => A1Error::InvalidBundle,
    }
}

fn require_mac_data(bundle: &[u8]) -> Result<(), A1Error> {
    // PFX has an optional MacData field. The downstream parser verifies the
    // MAC, and this check makes its presence mandatory for vault imports.
    let pfx = AnyRef::from_der(bundle).map_err(|_| A1Error::InvalidBundle)?;
    let (version, auth_safe, mac_data): (u8, AnyRef<'_>, Option<AnyRef<'_>>) = pfx
        .sequence(|reader| {
            Ok::<_, der::Error>((reader.decode()?, reader.decode()?, reader.decode()?))
        })
        .map_err(|_| A1Error::InvalidBundle)?;
    if version != 3 || auth_safe.tag() != Tag::Sequence {
        return Err(A1Error::InvalidBundle);
    }
    match mac_data {
        Some(mac_data) if mac_data.tag() == Tag::Sequence => Ok(()),
        Some(_) => Err(A1Error::InvalidBundle),
        None => Err(A1Error::MissingBundleIntegrity),
    }
}
