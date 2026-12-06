//! Table tests of the Vault's `WebAuthn` verifiers: the registration verifier of
//! [`super::webauthn`] and the assertion verifier the Vault runs at approval and at
//! apply (`sinete_core::webauthn::verify_assertion`). The vectors are those of the
//! console's parity test (`sinete-site/src/webauthn_parity.rs`); every key,
//! credential id and challenge is generated here.

use sinete_core::webauthn::{
    AdminCredential, Assertion, RelyingParty as CoreRelyingParty, WebAuthnError, verify_assertion,
};

use super::{
    webauthn::{Challenge, RelyingParty, WebauthnError, b64, unb64, verify_registration},
    webauthn_test_support::{FLAG_UP, FLAG_UV, SoftAuthenticator},
};

const RP_ID: &str = "console.example";
const ORIGIN: &str = "https://console.example";

fn rp() -> RelyingParty {
    RelyingParty::from_origin(ORIGIN).unwrap()
}

fn registered() -> (SoftAuthenticator, Vec<u8>) {
    let auth = SoftAuthenticator::new(b"vault-handle-0123");
    let challenge = Challenge::random().unwrap();
    let response = auth.register(RP_ID, ORIGIN, &challenge.to_b64());
    let credential = verify_registration(&rp(), &challenge, &response).unwrap();
    (auth, credential.public_key.to_vec())
}

struct Vector {
    name: &'static str,
    assertion: Assertion,
    challenge: [u8; 32],
    public_key: Vec<u8>,
    stored_count: u32,
    rp_id: &'static str,
    origin: &'static str,
    expect: Result<(), WebAuthnError>,
}

fn vector(
    name: &'static str,
    expect: Result<(), WebAuthnError>,
    tweak: impl FnOnce(&mut Vector),
) -> Vector {
    let (mut auth, public_key) = registered();
    let challenge = Challenge::random().unwrap().0;
    let assertion = auth.assert(RP_ID, ORIGIN, &b64(&challenge));
    let mut vector = Vector {
        name,
        assertion,
        challenge,
        public_key,
        stored_count: 0,
        rp_id: RP_ID,
        origin: ORIGIN,
        expect,
    };
    tweak(&mut vector);
    vector
}

/// A signature by another authenticator over this vector's challenge, with
/// `flags` set.
fn with_flags(v: &mut Vector, flags: u8) {
    let (mut auth, public_key) = registered();
    auth.flags = flags;
    v.assertion = auth.assert(RP_ID, ORIGIN, &b64(&v.challenge));
    v.public_key = public_key;
}

fn vectors() -> Vec<Vector> {
    vec![
        vector("valid", Ok(()), |_| {}),
        vector("valid with older stored counter", Ok(()), |v| {
            v.stored_count = 1;
        }),
        vector("another challenge", Err(WebAuthnError::ClientData), |v| {
            v.challenge = Challenge::random().unwrap().0;
        }),
        vector(
            "origin the assertion was not made for",
            Err(WebAuthnError::ClientData),
            |v| v.origin = "https://other.example",
        ),
        vector(
            "relying party the assertion was not made for",
            Err(WebAuthnError::AuthenticatorData),
            |v| v.rp_id = "other.example",
        ),
        vector("tampered signature", Err(WebAuthnError::Signature), |v| {
            let last = v.assertion.signature.len() - 1;
            v.assertion.signature[last] ^= 0x01;
        }),
        vector(
            "tampered authenticator data",
            Err(WebAuthnError::Signature),
            |v| {
                let last = v.assertion.authenticator_data.len() - 1;
                v.assertion.authenticator_data[last] ^= 0x01;
            },
        ),
        vector("tampered client data", Err(WebAuthnError::Signature), |v| {
            v.assertion.client_data_json.push(b' ');
        }),
        vector("replayed counter", Err(WebAuthnError::Counter), |v| {
            v.stored_count = 2;
        }),
        vector("counter went back", Err(WebAuthnError::Counter), |v| {
            v.stored_count = 50;
        }),
        vector("another public key", Err(WebAuthnError::Signature), |v| {
            v.public_key = registered().1;
        }),
        vector(
            "user verification missing",
            Err(WebAuthnError::AuthenticatorData),
            |v| with_flags(v, FLAG_UP),
        ),
        vector(
            "user presence missing",
            Err(WebAuthnError::AuthenticatorData),
            |v| with_flags(v, FLAG_UV),
        ),
        vector(
            "truncated authenticator data",
            Err(WebAuthnError::AuthenticatorData),
            |v| v.assertion.authenticator_data.truncate(36),
        ),
    ]
}

#[test]
fn the_assertion_verifier_gives_the_expected_verdict_on_every_vector() {
    for v in vectors() {
        // Each tweak that changes what the client signed also changes what the
        // credential id says, so the credential is rebuilt from the assertion.
        let credential = AdminCredential {
            credential_id: v.assertion.credential_id.clone(),
            admin_id: "user:vector".to_owned(),
            public_key: v.public_key.clone(),
            sign_count: v.stored_count,
        };
        let rp = CoreRelyingParty {
            id: v.rp_id.to_owned(),
            origins: vec![v.origin.to_owned()],
        };
        let verdict = verify_assertion(&rp, &credential, &v.assertion, &v.challenge).map(|_| ());
        assert_eq!(verdict, v.expect, "{}", v.name);
    }
}

#[test]
fn registration_round_trips_and_keeps_the_key_and_counter() {
    let auth = SoftAuthenticator::new(b"vault-handle-0123");
    let challenge = Challenge::random().unwrap();
    let response = auth.register(RP_ID, ORIGIN, &challenge.to_b64());
    let credential = verify_registration(&rp(), &challenge, &response).unwrap();
    assert_eq!(credential.id, auth.credential_id);
    assert_eq!(credential.sign_count, 1);
    assert_eq!(credential.cose_key, auth.cose_key());
    assert_eq!(credential.public_key.to_vec(), auth.public_key());
}

#[test]
fn registration_refuses_what_the_console_refuses() {
    let auth = SoftAuthenticator::new(b"vault-handle-0123");
    let challenge = Challenge::random().unwrap();
    let other = Challenge::random().unwrap();
    let cases = [
        (
            auth.register(RP_ID, ORIGIN, &other.to_b64()),
            WebauthnError::ClientData,
        ),
        (
            auth.register(RP_ID, "https://evil.example", &challenge.to_b64()),
            WebauthnError::ClientData,
        ),
        (
            auth.register("evil.example", ORIGIN, &challenge.to_b64()),
            WebauthnError::RpId,
        ),
    ];
    for (response, expected) in cases {
        assert_eq!(
            verify_registration(&rp(), &challenge, &response),
            Err(expected)
        );
    }
    let mut no_verification = SoftAuthenticator::new(b"vault-handle-0123");
    no_verification.flags = FLAG_UP;
    let response = no_verification.register(RP_ID, ORIGIN, &challenge.to_b64());
    assert_eq!(
        verify_registration(&rp(), &challenge, &response),
        Err(WebauthnError::UserVerification)
    );
    let mut trailing = auth.register(RP_ID, ORIGIN, &challenge.to_b64());
    trailing.attestation_object.push(0);
    assert_eq!(
        verify_registration(&rp(), &challenge, &trailing),
        Err(WebauthnError::Malformed)
    );
    // An assertion's client data is not a registration's.
    let mut assertion_data = auth.register(RP_ID, ORIGIN, &challenge.to_b64());
    assertion_data.client_data_json =
        SoftAuthenticator::client_data("webauthn.get", &challenge.to_b64(), ORIGIN);
    assert_eq!(
        verify_registration(&rp(), &challenge, &assertion_data),
        Err(WebauthnError::ClientData)
    );
    // Truncated attestation.
    let mut cut = auth.register(RP_ID, ORIGIN, &challenge.to_b64());
    cut.attestation_object.truncate(20);
    assert!(verify_registration(&rp(), &challenge, &cut).is_err());
}

#[test]
fn the_relying_party_is_the_host_of_the_origin() {
    let with_port = RelyingParty::from_origin("https://console.example:8443").unwrap();
    assert_eq!(with_port.id, "console.example");
    assert_eq!(with_port.origin, "https://console.example:8443");
    assert!(RelyingParty::from_origin("not an origin").is_none());
}

#[test]
fn base64url_is_unpadded() {
    assert_eq!(unb64(&b64(b"\x00\xff")).unwrap(), b"\x00\xff");
    assert!(unb64("***").is_err());
    assert!(unb64("AA==").is_err());
}
