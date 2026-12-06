//! A software ES256 authenticator for tests: its key lives in process memory
//! and every key, credential id and challenge is generated per run. It makes
//! what `navigator.credentials.create()` and `.get()` return.

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use ciborium::value::{Integer, Value};
use sinete_core::webauthn::Assertion;

use super::webauthn::RegistrationResponse;

pub(crate) const FLAG_UP: u8 = 0x01;
pub(crate) const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

/// A software authenticator holding one credential.
pub(crate) struct SoftAuthenticator {
    key: EcdsaKeyPair,
    /// Credential id.
    pub(crate) credential_id: Vec<u8>,
    /// User handle returned in assertions.
    pub(crate) user_handle: Vec<u8>,
    /// Counter of the next assertion is this plus one.
    pub(crate) counter: u32,
    /// Flags set in authenticator data (UP and UV by default).
    pub(crate) flags: u8,
}

impl SoftAuthenticator {
    /// A new authenticator with a fresh key and a random credential id.
    pub(crate) fn new(user_handle: &[u8]) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let mut credential_id = vec![0u8; 32];
        rng.fill(&mut credential_id).unwrap();
        Self {
            key,
            credential_id,
            user_handle: user_handle.to_vec(),
            counter: 1,
            flags: FLAG_UP | FLAG_UV,
        }
    }

    /// The public key as an uncompressed SEC1 point.
    pub(crate) fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }

    /// The `COSE_Key` of the public key.
    pub(crate) fn cose_key(&self) -> Vec<u8> {
        let point = self.key.public_key().as_ref();
        let map = Value::Map(vec![
            (
                Value::Integer(Integer::from(1)),
                Value::Integer(Integer::from(2)),
            ),
            (
                Value::Integer(Integer::from(3)),
                Value::Integer(Integer::from(-7)),
            ),
            (
                Value::Integer(Integer::from(-1)),
                Value::Integer(Integer::from(1)),
            ),
            (
                Value::Integer(Integer::from(-2)),
                Value::Bytes(point[1..33].to_vec()),
            ),
            (
                Value::Integer(Integer::from(-3)),
                Value::Bytes(point[33..65].to_vec()),
            ),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&map, &mut out).unwrap();
        out
    }

    pub(crate) fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        serde_json::json!({
            "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false
        })
        .to_string()
        .into_bytes()
    }

    fn auth_data(&self, rp_id: &str, attested: Option<&[u8]>) -> Vec<u8> {
        let mut data = sha256(rp_id.as_bytes());
        data.push(self.flags | if attested.is_some() { FLAG_AT } else { 0 });
        data.extend_from_slice(&self.counter.to_be_bytes());
        if let Some(cose) = attested {
            data.extend_from_slice(&[0u8; 16]);
            let len = u16::try_from(self.credential_id.len()).unwrap();
            data.extend_from_slice(&len.to_be_bytes());
            data.extend_from_slice(&self.credential_id);
            data.extend_from_slice(cose);
        }
        data
    }

    /// What `navigator.credentials.create()` returns for `challenge`
    /// (base64url) on `origin` for `rp_id`.
    pub(crate) fn register(
        &self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
    ) -> RegistrationResponse {
        let auth_data = self.auth_data(rp_id, Some(&self.cose_key()));
        let attestation = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(Vec::new())),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]);
        let mut attestation_object = Vec::new();
        ciborium::ser::into_writer(&attestation, &mut attestation_object).unwrap();
        RegistrationResponse {
            client_data_json: Self::client_data("webauthn.create", challenge, origin),
            attestation_object,
        }
    }

    /// What `navigator.credentials.get()` returns for `challenge` (base64url).
    /// Increments the counter first.
    pub(crate) fn assert(&mut self, rp_id: &str, origin: &str, challenge: &str) -> Assertion {
        self.counter = self.counter.saturating_add(1);
        self.sign_assertion(rp_id, origin, challenge)
    }

    /// As [`assert`](Self::assert) with the counter left as it is.
    pub(crate) fn sign_assertion(&self, rp_id: &str, origin: &str, challenge: &str) -> Assertion {
        let authenticator_data = self.auth_data(rp_id, None);
        let client_data_json = Self::client_data("webauthn.get", challenge, origin);
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&sha256(&client_data_json));
        let signature = self
            .key
            .sign(&SystemRandom::new(), &signed)
            .unwrap()
            .as_ref()
            .to_vec();
        Assertion {
            credential_id: self.credential_id.clone(),
            authenticator_data,
            client_data_json,
            signature,
        }
    }
}
