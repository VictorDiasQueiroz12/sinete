//! libssl must accept the public key of the certificates the tests of the
//! Edge generate (rcgen): a handshake that fails with a decode error on the
//! server's key would otherwise look like a network problem.

// Test code may unwrap and panic, and calls libcrypto directly.
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;

use aws_lc_sys as lc;

#[test]
fn libcrypto_parses_the_public_key_of_a_generated_certificate() {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["portal.test".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    let mut cursor = der.as_ptr();
    // SAFETY: `cursor` points at `der.len()` readable bytes; d2i advances it
    // within them. The certificate and the key are freed once.
    let (parsed, pubkey) = unsafe {
        let x509 = lc::d2i_X509(
            std::ptr::null_mut(),
            &raw mut cursor,
            der.len().try_into().unwrap(),
        );
        let pubkey = if x509.is_null() {
            std::ptr::null_mut()
        } else {
            lc::X509_get_pubkey(x509)
        };
        let parsed = !x509.is_null();
        if !x509.is_null() {
            lc::X509_free(x509);
        }
        (parsed, pubkey)
    };
    assert!(parsed, "d2i_X509 rejected the certificate");
    assert!(!pubkey.is_null(), "X509_get_pubkey rejected its key");
    // SAFETY: `pubkey` is a key returned above, freed once.
    unsafe { lc::EVP_PKEY_free(pubkey) };
}

/// The walk libssl makes to find the key (`ssl_cert_skip_to_spki`, then
/// `EVP_parse_public_key`), step by step.
#[test]
fn the_key_is_found_where_libssl_looks_for_it() {
    const SEQUENCE: u32 = 0x2000_0010;
    const INTEGER: u32 = 0x02;
    const CONTEXT_0: u32 = 0xa000_0000;
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["portal.test".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    let mut steps = Vec::new();
    // SAFETY: Every CBS reads inside `der`, which outlives them; the calls
    // follow ssl_cert_skip_to_spki.
    let parsed = unsafe {
        let mut buf = lc::CBS::default();
        lc::CBS_init(&raw mut buf, der.as_ptr(), der.len());
        let mut top = lc::CBS::default();
        let mut tbs = lc::CBS::default();
        let mut present = 0;
        steps.push((
            "certificate",
            lc::CBS_get_asn1(&raw mut buf, &raw mut top, SEQUENCE),
        ));
        steps.push((
            "tbs",
            lc::CBS_get_asn1(&raw mut top, &raw mut tbs, SEQUENCE),
        ));
        steps.push((
            "version",
            lc::CBS_get_optional_asn1(
                &raw mut tbs,
                std::ptr::null_mut(),
                &raw mut present,
                CONTEXT_0,
            ),
        ));
        steps.push((
            "serial",
            lc::CBS_get_asn1(&raw mut tbs, std::ptr::null_mut(), INTEGER),
        ));
        for name in ["signature", "issuer", "validity", "subject"] {
            steps.push((
                name,
                lc::CBS_get_asn1(&raw mut tbs, std::ptr::null_mut(), SEQUENCE),
            ));
        }
        let pubkey = lc::EVP_parse_public_key(&raw mut tbs);
        let ok = !pubkey.is_null();
        if ok {
            lc::EVP_PKEY_free(pubkey);
        }
        ok
    };
    assert!(
        steps.iter().all(|(_, ok)| *ok == 1) && parsed,
        "steps {steps:?}, key parsed {parsed}, certificate {}",
        der.iter().fold(String::new(), |mut hex, b| {
            write!(hex, "{b:02x}").unwrap();
            hex
        })
    );
}
