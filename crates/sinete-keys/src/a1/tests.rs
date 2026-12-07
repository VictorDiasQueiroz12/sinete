#![allow(
    clippy::unwrap_used,
    clippy::wildcard_imports,
    reason = "test code; also compiled for the `test-support` fixture, where clippy does not see a test"
)]
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        unused_imports,
        reason = "compiled outside tests only to expose the `test-support` fixture"
    )
)]

use std::sync::OnceLock;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256, UnparsedPublicKey,
};
use der::{Decode, Encode, Reader, Tag, asn1::AnyRef};
use p12_keystore::{
    EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey, PrivateKeyChain,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256};
use secrecy::SecretString;
use uuid::Uuid;
use x509_cert::Certificate;
use zeroize::Zeroizing;

use super::envelope::KEY_LEN;
use super::vault::certificate_fingerprint;
use super::*;

/// The password of the synthetic bundle: random bytes in hex, generated once
/// per run, so no fixed password is written in the source.
fn password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(|| {
        let mut bytes = [0_u8; 16];
        aws_lc_rs::rand::fill(&mut bytes).unwrap();
        bytes
            .iter()
            .map(|byte| char::from(b'a' + byte % 26))
            .collect()
    })
}
const KEK_ID: Uuid = Uuid::from_u128(1);
const CONTEXT: CertificateContext = CertificateContext {
    organization_id: Uuid::from_u128(2),
    certificate_id: Uuid::from_u128(3),
};

fn vault(kek_id: Uuid, fill: u8) -> LocalA1Vault {
    LocalA1Vault::read_kek(kek_id, &mut [fill; KEY_LEN].as_slice()).unwrap()
}

fn leaf_params() -> CertificateParams {
    let mut params = CertificateParams::new(vec!["a1-test.invalid".to_owned()]).unwrap();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params
}

fn add_identity(
    store: &mut KeyStore,
    label: &str,
    private_key: &KeyPair,
    certificate_key: &KeyPair,
    params: &CertificateParams,
) {
    let certificate = params.self_signed(certificate_key).unwrap();
    let chain = PrivateKeyChain::new(
        label,
        PrivateKey::from_der(private_key.serialized_der()).unwrap(),
        [p12_keystore::Certificate::from_der(certificate.der().as_ref()).unwrap()],
    );
    store.add_entry(label, KeyStoreEntry::PrivateKeyChain(chain));
}

fn write_bundle(store: &KeyStore) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(store.writer(password()).write().unwrap())
}

fn bundle() -> &'static Zeroizing<Vec<u8>> {
    static BUNDLE: OnceLock<Zeroizing<Vec<u8>>> = OnceLock::new();
    BUNDLE.get_or_init(|| {
        let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
        let mut store = KeyStore::new();
        add_identity(&mut store, "leaf", &key, &key, &leaf_params());
        write_bundle(&store)
    })
}

/// The synthetic A1 bundle and its test password.
#[must_use]
pub fn synthetic_pkcs12() -> (&'static [u8], &'static str) {
    (bundle().as_slice(), password())
}

fn import(vault: &LocalA1Vault) -> SealedA1 {
    vault
        .import_pkcs12(CONTEXT, bundle(), &password().into())
        .unwrap()
}

fn request(context: CertificateContext) -> SignRequest<'static> {
    SignRequest {
        context,
        scheme: SignatureScheme::RsaPkcs1Sha256,
        digest: &[123; 32],
    }
}

#[test]
fn signs_only_the_authorized_digest_and_scheme_after_reloading_kek() {
    let sealed = import(&vault(KEK_ID, 7));
    let reopened_vault = vault(KEK_ID, 7);
    let cert = Certificate::from_der(&sealed.certificate_der).unwrap();
    let public_key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap();
    let message = b"synthetic authorized operation";
    let digest = digest::digest(&digest::SHA256, message);
    let digest = <&[u8; 32]>::try_from(digest.as_ref()).unwrap();
    for (scheme, verify_as) in [
        (SignatureScheme::RsaPkcs1Sha256, &RSA_PKCS1_2048_8192_SHA256),
        (SignatureScheme::RsaPssSha256, &RSA_PSS_2048_8192_SHA256),
    ] {
        let signature = reopened_vault
            .sign_authorized(
                SignRequest {
                    context: CONTEXT,
                    scheme,
                    digest,
                },
                &sealed.certificate_der,
                &sealed.envelope,
                |request, fingerprint| {
                    request.context == CONTEXT
                        && request.scheme == scheme
                        && request.digest == digest
                        && fingerprint.as_ref()
                            == certificate_fingerprint(&sealed.certificate_der).as_ref()
                },
            )
            .unwrap();
        let verifier = UnparsedPublicKey::new(verify_as, public_key);
        verifier.verify(message, &signature).unwrap();
        assert!(verifier.verify(b"different operation", &signature).is_err());
    }
}

#[test]
fn signs_every_rsa_scheme_and_verifies_with_the_public_key() {
    use aws_lc_rs::signature::{
        RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA384,
        RSA_PSS_2048_8192_SHA512, VerificationAlgorithm,
    };

    let sealed = import(&vault(KEK_ID, 7));
    let vault = vault(KEK_ID, 7);
    let cert = Certificate::from_der(&sealed.certificate_der).unwrap();
    let public_key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap();
    let message = b"synthetic authorized operation";
    let cases: [(
        SignatureScheme,
        &'static digest::Algorithm,
        &'static dyn VerificationAlgorithm,
    ); 6] = [
        (
            SignatureScheme::RsaPkcs1Sha256,
            &digest::SHA256,
            &RSA_PKCS1_2048_8192_SHA256,
        ),
        (
            SignatureScheme::RsaPkcs1Sha384,
            &digest::SHA384,
            &RSA_PKCS1_2048_8192_SHA384,
        ),
        (
            SignatureScheme::RsaPkcs1Sha512,
            &digest::SHA512,
            &RSA_PKCS1_2048_8192_SHA512,
        ),
        (
            SignatureScheme::RsaPssSha256,
            &digest::SHA256,
            &RSA_PSS_2048_8192_SHA256,
        ),
        (
            SignatureScheme::RsaPssSha384,
            &digest::SHA384,
            &RSA_PSS_2048_8192_SHA384,
        ),
        (
            SignatureScheme::RsaPssSha512,
            &digest::SHA512,
            &RSA_PSS_2048_8192_SHA512,
        ),
    ];
    for (scheme, hash, verify_as) in cases {
        let digest = digest::digest(hash, message);
        assert_eq!(digest.as_ref().len(), scheme.digest_len());
        let signature = vault
            .sign_authorized(
                SignRequest {
                    context: CONTEXT,
                    scheme,
                    digest: digest.as_ref(),
                },
                &sealed.certificate_der,
                &sealed.envelope,
                |_, _| true,
            )
            .unwrap();
        let verifier = UnparsedPublicKey::new(verify_as, public_key);
        verifier.verify(message, &signature).unwrap();
        assert!(verifier.verify(b"different operation", &signature).is_err());
    }
}

#[test]
fn refuses_a_digest_that_does_not_have_the_length_of_the_scheme() {
    let sealed = import(&vault(KEK_ID, 7));
    let vault = vault(KEK_ID, 7);
    for (scheme, length) in [
        (SignatureScheme::RsaPkcs1Sha256, 48),
        (SignatureScheme::RsaPssSha256, 64),
        (SignatureScheme::RsaPkcs1Sha384, 32),
        (SignatureScheme::RsaPssSha384, 64),
        (SignatureScheme::RsaPkcs1Sha512, 48),
        (SignatureScheme::RsaPssSha512, 0),
    ] {
        let digest = vec![9_u8; length];
        assert_eq!(
            vault.sign_authorized(
                SignRequest {
                    context: CONTEXT,
                    scheme,
                    digest: &digest,
                },
                &sealed.certificate_der,
                // The envelope is never opened for a digest of the wrong
                // length, so even an empty one is refused the same way.
                &[],
                |_, _| true,
            ),
            Err(A1Error::Crypto)
        );
    }
}

#[test]
fn rejects_denied_signing_before_opening_the_envelope() {
    let sealed = import(&vault(KEK_ID, 7));
    let result =
        vault(KEK_ID, 7)
            .sign_authorized(request(CONTEXT), &sealed.certificate_der, &[], |_, _| false);
    assert_eq!(result, Err(A1Error::Denied));
}

#[test]
fn authenticates_both_envelope_layers_and_rejects_wrong_binding() {
    let writer = vault(KEK_ID, 7);
    let sealed = import(&writer);
    let again = import(&writer);
    assert_ne!(again.envelope, sealed.envelope);

    let assert_rejected = |vault: &LocalA1Vault, context, cert: &[u8], envelope: &[u8]| {
        assert_eq!(
            vault.sign_authorized(request(context), cert, envelope, |_, _| true),
            Err(A1Error::InvalidEnvelope)
        );
    };
    let cert = &sealed.certificate_der;
    assert_rejected(&vault(KEK_ID, 8), CONTEXT, cert, &sealed.envelope);
    assert_rejected(
        &vault(Uuid::from_u128(4), 7),
        CONTEXT,
        cert,
        &sealed.envelope,
    );
    for context in [
        CertificateContext {
            organization_id: Uuid::from_u128(5),
            ..CONTEXT
        },
        CertificateContext {
            certificate_id: Uuid::from_u128(6),
            ..CONTEXT
        },
    ] {
        assert_rejected(&writer, context, cert, &sealed.envelope);
    }
    let mut swapped_certificate = cert.clone();
    *swapped_certificate.last_mut().unwrap() ^= 1;
    assert_rejected(&writer, CONTEXT, &swapped_certificate, &sealed.envelope);
    assert_rejected(
        &writer,
        CONTEXT,
        cert,
        &sealed.envelope[..sealed.envelope.len() - 1],
    );

    let mut tampered = sealed.envelope;
    for index in 0..tampered.len() {
        tampered[index] ^= 1;
        assert_rejected(&writer, CONTEXT, cert, &tampered);
        tampered[index] ^= 1;
    }
}

#[test]
fn rejects_wrong_password_missing_mac_and_corrupt_mac() {
    let vault = vault(KEK_ID, 7);
    let pfx = AnyRef::from_der(bundle()).unwrap();
    let (version, auth_safe, mac_data) = pfx
        .sequence(|reader| {
            Ok::<_, der::Error>((
                reader.tlv_bytes()?,
                reader.tlv_bytes()?,
                reader.tlv_bytes()?,
            ))
        })
        .unwrap();
    let body = Zeroizing::new([version, auth_safe].concat());
    let missing_mac = Zeroizing::new(AnyRef::new(Tag::Sequence, &body).unwrap().to_der().unwrap());

    let mut corrupt_mac = Zeroizing::new(bundle().to_vec());
    let mac_offset = corrupt_mac.len() - mac_data.len();
    // The first bytes of MacData are the sequence and DigestInfo headers.
    corrupt_mac[mac_offset + mac_data.len() / 2] ^= 1;
    for (data, password, reason) in [
        (
            bundle(),
            SecretString::from("wrong fixture password"),
            A1Error::BundleIntegrity,
        ),
        (
            &missing_mac,
            password().into(),
            A1Error::MissingBundleIntegrity,
        ),
        (&corrupt_mac, password().into(), A1Error::BundleIntegrity),
    ] {
        assert_eq!(
            vault.import_pkcs12(CONTEXT, data, &password).err(),
            Some(reason)
        );
    }
}

#[test]
fn legacy_pfx_import_requires_a_valid_mac() {
    let vault = vault(KEK_ID, 7);
    let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
    let mut store = KeyStore::new();
    add_identity(&mut store, "leaf", &key, &key, &leaf_params());
    for algorithm in [
        // The fixture writer's variant name says RC4, but encodes the RC2-40 OID.
        EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc,
        EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
    ] {
        let fixture = Zeroizing::new(
            store
                .writer(password())
                .encryption_algorithm(algorithm)
                .mac_algorithm(MacAlgorithm::HmacSha1)
                .write()
                .unwrap(),
        );
        let sealed = vault
            .import_pkcs12(CONTEXT, &fixture, &password().into())
            .unwrap();
        assert!(!sealed.envelope.is_empty());
        assert_eq!(
            vault
                .import_pkcs12(CONTEXT, &fixture, &"different fixture password".into())
                .err(),
            Some(A1Error::BundleIntegrity),
        );
    }
}

#[test]
fn rejects_mismatched_unsupported_and_ambiguous_private_keys() {
    let vault = vault(KEK_ID, 7);
    let rsa = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
    let ec = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let other_rsa = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
    for (key, cert_key, expected) in [
        (&rsa, &other_rsa, A1Error::CertificateMismatch),
        (&ec, &ec, A1Error::InvalidPrivateKey),
    ] {
        let mut store = KeyStore::new();
        add_identity(&mut store, "leaf", key, cert_key, &leaf_params());
        assert_eq!(
            vault
                .import_pkcs12(CONTEXT, &write_bundle(&store), &password().into())
                .err(),
            Some(expected)
        );
    }

    let mut store = KeyStore::new();
    add_identity(&mut store, "first", &rsa, &rsa, &leaf_params());
    let extra_certificate = leaf_params().self_signed(&rsa).unwrap();
    store.add_entry(
        "another matching leaf",
        KeyStoreEntry::Certificate(
            p12_keystore::Certificate::from_der(extra_certificate.der().as_ref()).unwrap(),
        ),
    );
    assert_eq!(
        vault
            .import_pkcs12(CONTEXT, &write_bundle(&store), &password().into())
            .err(),
        Some(A1Error::CertificateMismatch)
    );
    add_identity(
        &mut store,
        "second key",
        &other_rsa,
        &other_rsa,
        &leaf_params(),
    );
    assert_eq!(
        vault
            .import_pkcs12(CONTEXT, &write_bundle(&store), &password().into())
            .err(),
        Some(A1Error::InvalidPrivateKey)
    );
}

#[test]
fn rejects_expired_ca_and_encryption_only_certificates() {
    let vault = vault(KEK_ID, 7);
    let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
    let mut expired = leaf_params();
    expired.not_before = rcgen::date_time_ymd(2000, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let mut ca = leaf_params();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let mut encryption_only = leaf_params();
    encryption_only.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment];
    for (params, reason) in [
        (expired, A1Error::CertificateOutsideValidity),
        (ca, A1Error::InvalidCertificate),
        (encryption_only, A1Error::InvalidCertificate),
    ] {
        let mut store = KeyStore::new();
        add_identity(&mut store, "leaf", &key, &key, &params);
        assert_eq!(
            vault
                .import_pkcs12(CONTEXT, &write_bundle(&store), &password().into())
                .err(),
            Some(reason)
        );
    }
}

#[test]
fn rejects_short_and_overlong_kek_input() {
    for len in [0, KEY_LEN - 1, KEY_LEN + 1] {
        assert_eq!(
            LocalA1Vault::read_kek(KEK_ID, &mut &vec![7; len][..]).err(),
            Some(A1Error::InvalidKek)
        );
    }
}
