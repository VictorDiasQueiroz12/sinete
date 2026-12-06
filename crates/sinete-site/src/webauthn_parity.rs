//! The two `WebAuthn` assertion verifiers must agree.
//!
//! This crate carries the console verifier ([`crate::webauthn`]) and depends
//! on `sinete-core`, which holds the verifier the vault runs. Both are kept
//! as they are; this test feeds them the same generated assertions and checks
//! that they give the same accept or reject verdict. All keys, credential ids
//! and challenges are generated here.

use sinete_core::webauthn as vault_verifier;

use crate::webauthn::{
    self as console, Challenge, RelyingParty, SoftAuthenticator, verify_registration,
};

const RP_ID: &str = "console.example";
const ORIGIN: &str = "https://console.example";
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

struct Vector {
    name: &'static str,
    assertion: console::Assertion,
    challenge: Challenge,
    public_key: Vec<u8>,
    stored_count: u32,
    credential_id: Vec<u8>,
    rp_id: &'static str,
    origin: &'static str,
    expect_accept: bool,
}

fn console_rp(vector: &Vector) -> RelyingParty {
    RelyingParty {
        id: vector.rp_id.to_owned(),
        name: "Sinete".to_owned(),
        origin: vector.origin.to_owned(),
    }
}

fn registered() -> (SoftAuthenticator, Vec<u8>) {
    let auth = SoftAuthenticator::new(b"parity-handle-0123").unwrap();
    let challenge = Challenge::random().unwrap();
    let response = auth.register(RP_ID, ORIGIN, &challenge.to_b64());
    let rp = RelyingParty {
        id: RP_ID.to_owned(),
        name: "Sinete".to_owned(),
        origin: ORIGIN.to_owned(),
    };
    let credential = verify_registration(&rp, &challenge, &response).unwrap();
    (auth, credential.public_key.to_vec())
}

fn vector(name: &'static str, expect_accept: bool, tweak: impl FnOnce(&mut Vector)) -> Vector {
    let (mut auth, public_key) = registered();
    let challenge = Challenge::random().unwrap();
    let assertion = auth.assert(RP_ID, ORIGIN, &challenge.to_b64()).unwrap();
    let mut v = Vector {
        name,
        assertion,
        challenge,
        public_key,
        stored_count: 0,
        credential_id: auth.credential_id.clone(),
        rp_id: RP_ID,
        origin: ORIGIN,
        expect_accept,
    };
    tweak(&mut v);
    v
}

fn signed_by(
    auth: &mut SoftAuthenticator,
    v: &Vector,
    rp_id: &str,
    origin: &str,
) -> console::Assertion {
    auth.assert(rp_id, origin, &v.challenge.to_b64()).unwrap()
}

fn vectors() -> Vec<Vector> {
    vec![
        vector("valid", true, |_| {}),
        vector("valid with older stored counter", true, |v| {
            v.stored_count = 1;
        }),
        vector("another challenge", false, |v| {
            v.challenge = Challenge::random().unwrap();
        }),
        vector("origin the assertion was not made for", false, |v| {
            v.origin = "https://other.example";
        }),
        vector("relying party the assertion was not made for", false, |v| {
            v.rp_id = "other.example";
        }),
        vector("tampered signature", false, |v| {
            let last = v.assertion.signature.len() - 1;
            v.assertion.signature[last] ^= 0x01;
        }),
        vector("tampered authenticator data", false, |v| {
            let last = v.assertion.authenticator_data.len() - 1;
            v.assertion.authenticator_data[last] ^= 0x01;
        }),
        vector("tampered client data", false, |v| {
            v.assertion.client_data_json.push(b' ');
        }),
        vector("replayed counter", false, |v| {
            v.stored_count = 2;
        }),
        vector("counter went back", false, |v| {
            v.stored_count = 50;
        }),
        vector("another public key", false, |v| {
            v.public_key = registered().1;
        }),
        vector("user verification missing", false, |v| {
            let (mut auth, public_key) = registered();
            auth.flags = FLAG_UP;
            v.assertion = signed_by(&mut auth, v, RP_ID, ORIGIN);
            v.public_key = public_key;
        }),
        vector("user presence missing", false, |v| {
            let (mut auth, public_key) = registered();
            auth.flags = FLAG_UV;
            v.assertion = signed_by(&mut auth, v, RP_ID, ORIGIN);
            v.public_key = public_key;
        }),
        vector("truncated authenticator data", false, |v| {
            v.assertion.authenticator_data.truncate(36);
        }),
    ]
}

fn console_verdict(v: &Vector) -> bool {
    console::verify_assertion(
        &console_rp(v),
        &v.challenge,
        &v.assertion,
        &v.public_key,
        v.stored_count,
    )
    .is_ok()
}

fn core_verdict(v: &Vector) -> bool {
    let rp = vault_verifier::RelyingParty {
        id: v.rp_id.to_owned(),
        origins: vec![v.origin.to_owned()],
    };
    let credential = vault_verifier::AdminCredential {
        credential_id: v.credential_id.clone(),
        admin_id: "user:parity".to_owned(),
        public_key: v.public_key.clone(),
        sign_count: v.stored_count,
    };
    let assertion = vault_verifier::Assertion {
        credential_id: v.assertion.credential_id.clone(),
        authenticator_data: v.assertion.authenticator_data.clone(),
        client_data_json: v.assertion.client_data_json.clone(),
        signature: v.assertion.signature.clone(),
    };
    vault_verifier::verify_assertion(&rp, &credential, &assertion, &v.challenge.0).is_ok()
}

#[test]
fn console_and_core_verifiers_agree_on_generated_assertions() {
    for v in vectors() {
        let by_console = console_verdict(&v);
        let by_core = core_verdict(&v);
        assert_eq!(by_console, v.expect_accept, "console verifier: {}", v.name);
        assert_eq!(by_core, v.expect_accept, "core verifier: {}", v.name);
    }
}
