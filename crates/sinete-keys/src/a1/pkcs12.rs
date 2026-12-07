mod compat;

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rsa;
use aws_lc_rs::signature::KeyPair as _;
use der::asn1::AnyRef;
use der::oid::ObjectIdentifier;
use der::{Decode, Reader, Tag, Tagged};
use ribergshamra_core::Error as Pkcs12Error;
use ribergshamra_pkcs12::{Pkcs12Contents, Pkcs12Limits, PrivateKeyDer, parse_pkcs12_with_limits};
use secrecy::{ExposeSecret, SecretString};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use super::A1Error;

const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub(super) const MAX_CERTIFICATE_LEN: usize = 64 * 1024;
const MAX_INTERMEDIATE_COUNT: usize = 8;
const MAX_CHAIN_BYTES: usize = 256 * 1024;
const IMPORT_LIMITS: Pkcs12Limits = Pkcs12Limits {
    max_input_len: 1024 * 1024,
    max_password_len: 1024,
    max_salt_len: 64,
    max_iterations: 500_000,
    max_kdf_work: 2_000_000,
    max_content_infos: 8,
    max_bags: 32,
};

pub(super) struct Validated {
    pub(super) private_key: PrivateKeyDer,
    pub(super) leaf: Vec<u8>,
    pub(super) intermediates: Vec<Vec<u8>>,
}

pub(super) fn validate(bundle: &[u8], password: &SecretString) -> Result<Validated, A1Error> {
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
        parse_pkcs12_with_limits(bundle, password, &IMPORT_LIMITS).map_err(classify_parse_error)
    })?;

    let [private_key] = <[_; 1]>::try_from(private_keys).map_err(|_| A1Error::InvalidPrivateKey)?;
    let key =
        rsa::KeyPair::from_pkcs8(private_key.as_ref()).map_err(|_| A1Error::InvalidPrivateKey)?;
    let mut matching = None;
    let mut candidates = Vec::new();
    for der in certificates {
        let cert = parse_certificate(&der)?;
        if has_public_key(&cert, &key) {
            if matching.is_some() {
                return Err(A1Error::CertificateMismatch);
            }
            validate_certificate(&cert)?;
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

fn parse_certificate(der: &[u8]) -> Result<Certificate, A1Error> {
    if der.len() > MAX_CERTIFICATE_LEN {
        return Err(A1Error::InvalidCertificate);
    }
    Certificate::from_der(der).map_err(|_| A1Error::InvalidCertificate)
}

pub(super) fn validate_leaf(der: &[u8], key: &rsa::KeyPair) -> Result<(), A1Error> {
    let cert = parse_certificate(der)?;
    if !has_public_key(&cert, key) {
        return Err(A1Error::CertificateMismatch);
    }
    validate_certificate(&cert)
}

fn has_public_key(cert: &Certificate, key: &rsa::KeyPair) -> bool {
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        == Some(key.public_key().as_ref())
}

fn validate_certificate(cert: &Certificate) -> Result<(), A1Error> {
    let tbs = cert.tbs_certificate();
    let algorithm = &tbs.subject_public_key_info().algorithm;
    if algorithm.oid != RSA_ENCRYPTION
        || algorithm.parameters.as_ref().is_some_and(|p| !p.is_null())
        || cert.signature_algorithm() != tbs.signature()
        || cert.signature().as_bytes().is_none_or(<[u8]>::is_empty)
    {
        return Err(A1Error::InvalidCertificate);
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| A1Error::InvalidCertificate)?
        .as_secs();
    let validity = tbs.validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    if !(not_before..=not_after).contains(&now) {
        return Err(A1Error::CertificateOutsideValidity);
    }

    let constraints = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|_| A1Error::InvalidCertificate)?;
    let usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| A1Error::InvalidCertificate)?;
    if constraints.is_some_and(|(_, constraints)| constraints.ca)
        || usage.is_some_and(|(_, usage)| {
            usage.key_cert_sign() || !(usage.digital_signature() || usage.non_repudiation())
        })
    {
        return Err(A1Error::InvalidCertificate);
    }
    Ok(())
}
