//! libssl must accept the public key of the certificates the tests of the
//! Edge generate (rcgen): a handshake that fails with a decode error on the
//! server's key would otherwise look like a network problem.

// Test code may unwrap and panic, and calls libcrypto directly.
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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
