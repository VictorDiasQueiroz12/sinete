use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rsa;
use aws_lc_rs::signature::KeyPair as _;
use der::Decode;
use der::oid::ObjectIdentifier;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use super::limits::MAX_CERTIFICATE_LEN;
use crate::a1::A1Error;

const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

pub(super) fn parse_certificate(der: &[u8]) -> Result<Certificate, A1Error> {
    if der.len() > MAX_CERTIFICATE_LEN {
        return Err(A1Error::InvalidCertificate);
    }
    Certificate::from_der(der).map_err(|_| A1Error::InvalidCertificate)
}

pub(in crate::a1) fn validate_leaf(der: &[u8], key: &rsa::KeyPair) -> Result<(), A1Error> {
    let cert = parse_certificate(der)?;
    if !has_public_key(&cert, key) {
        return Err(A1Error::CertificateMismatch);
    }
    validate_certificate(&cert)
}

pub(super) fn has_public_key(cert: &Certificate, key: &rsa::KeyPair) -> bool {
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        == Some(key.public_key().as_ref())
}

pub(super) fn validate_certificate(cert: &Certificate) -> Result<(), A1Error> {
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
