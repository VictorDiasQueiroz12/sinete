//! The subset of `WebAuthn` Level 3 the console needs, verified with
//! aws-lc-rs: passkey registration with attestation `"none"` and
//! assertions, ES256 (ECDSA P-256 with SHA-256) only, user verification
//! always required.
//!
//! Checks, in the order the specification lists them (§7.1, §7.2):
//!
//! - `clientDataJSON`: `type` is `webauthn.create`/`webauthn.get`, the
//!   `challenge` is the one this server issued (single use; for approvals it
//!   is the SHA-256 of the change), `origin` is exactly the console's public
//!   origin and `crossOrigin` is not `true`;
//! - authenticator data: `rpIdHash` is SHA-256 of the configured RP ID, the
//!   user-present and user-verified flags are set;
//! - registration: format `"none"` with an empty statement, attested
//!   credential data with an ES256 `COSE_Key` on P-256 whose point is valid,
//!   nothing after it but declared extensions;
//! - assertion: the signature over `authenticatorData || SHA-256(clientDataJSON)`
//!   verifies with the stored public key, and the signature counter moved
//!   forward (or both counters are zero, as for synced passkeys). A counter
//!   that does not move forward means a cloned authenticator and fails.
//!
//! The browser side is `assets/passkey.js`, served from `/assets` (CSP
//! `script-src 'self'`).

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, EcdsaKeyPair, KeyPair, ParsedPublicKey, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::{Integer, Value};
use serde::Deserialize;

use crate::primitives::{RandomError, constant_time_eq, fill_random, sha256};

/// Bytes in a challenge.
pub const CHALLENGE_LEN: usize = 32;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
/// COSE algorithm identifier of ES256.
pub const COSE_ES256: i64 = -7;

/// The relying party: who the passkeys are for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    /// RP ID: the console's host name or a registrable suffix of it.
    pub id: String,
    /// Name shown by authenticators.
    pub name: String,
    /// Exact origin browsers report (`https://host[:port]`).
    pub origin: String,
}

impl RelyingParty {
    fn id_hash(&self) -> [u8; 32] {
        sha256(self.id.as_bytes())
    }
}

/// Why a `WebAuthn` response was refused. Deliberately coarse: the reason is
/// logged for operators, the user sees a generic message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WebauthnError {
    /// A field is not valid base64url, JSON or CBOR, or has the wrong shape.
    #[error("malformed WebAuthn response")]
    Malformed,
    /// `type`, `challenge`, `origin` or `crossOrigin` do not match.
    #[error("client data does not match this request")]
    ClientData,
    /// The RP ID hash does not match.
    #[error("authenticator data is for another relying party")]
    RpId,
    /// User presence or verification is missing.
    #[error("user verification missing")]
    UserVerification,
    /// Attestation other than `"none"`, or a key other than ES256 on P-256.
    #[error("unsupported attestation or key")]
    Unsupported,
    /// The signature does not verify.
    #[error("signature does not verify")]
    Signature,
    /// The signature counter did not move forward.
    #[error("signature counter did not increase")]
    Counter,
}

/// A challenge issued by the server.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Challenge(pub [u8; CHALLENGE_LEN]);

impl Challenge {
    /// A fresh random challenge.
    ///
    /// # Errors
    ///
    /// Fails if the system random number generator fails.
    pub fn random() -> Result<Self, RandomError> {
        let mut b = [0u8; CHALLENGE_LEN];
        fill_random(&mut b)?;
        Ok(Self(b))
    }

    /// The challenge for approving a change: SHA-256 of its canonical bytes.
    #[must_use]
    pub fn for_change(change: &[u8]) -> Self {
        Self(sha256(change))
    }

    /// base64url, as browsers put it in `clientDataJSON`.
    #[must_use]
    pub fn to_b64(&self) -> String {
        b64(&self.0)
    }
}

impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Challenge(..)")
    }
}

/// base64url without padding.
#[must_use]
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url, with or without padding.
///
/// # Errors
///
/// [`WebauthnError::Malformed`] on invalid input.
pub fn unb64(s: &str) -> Result<Vec<u8>, WebauthnError> {
    URL_SAFE_NO_PAD
        .decode(s.trim().trim_end_matches('='))
        .map_err(|_| WebauthnError::Malformed)
}

/// `navigator.credentials.create()` result, as posted by `passkey.js`.
pub struct RegistrationResponse {
    /// `response.clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// `response.attestationObject`.
    pub attestation_object: Vec<u8>,
}

/// A verified new passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCredential {
    /// Credential id.
    pub id: Vec<u8>,
    /// The `COSE_Key` bytes as sent.
    pub cose_key: Vec<u8>,
    /// The key as an uncompressed SEC1 point.
    pub public_key: [u8; 65],
    /// Initial signature counter.
    pub sign_count: u32,
    /// Authenticator model.
    pub aaguid: [u8; 16],
}

/// `navigator.credentials.get()` result, as posted by `passkey.js`.
#[derive(Clone)]
pub struct Assertion {
    /// `rawId`.
    pub credential_id: Vec<u8>,
    /// `response.authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// `response.clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// `response.signature` (DER).
    pub signature: Vec<u8>,
    /// `response.userHandle`, for discoverable credentials.
    pub user_handle: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
}

fn check_client_data(
    rp: &RelyingParty,
    raw: &[u8],
    kind: &str,
    challenge: &Challenge,
) -> Result<(), WebauthnError> {
    let cd: ClientData = serde_json::from_slice(raw).map_err(|_| WebauthnError::Malformed)?;
    let got = unb64(&cd.challenge).map_err(|_| WebauthnError::ClientData)?;
    let ok = cd.kind == kind
        && constant_time_eq(&got, &challenge.0)
        && cd.origin == rp.origin
        && cd.cross_origin != Some(true);
    if ok {
        Ok(())
    } else {
        Err(WebauthnError::ClientData)
    }
}

struct AuthData<'a> {
    flags: u8,
    sign_count: u32,
    rest: &'a [u8],
}

fn parse_auth_data<'a>(rp: &RelyingParty, data: &'a [u8]) -> Result<AuthData<'a>, WebauthnError> {
    if data.len() < 37 {
        return Err(WebauthnError::Malformed);
    }
    let (rp_hash, rest) = data.split_at(32);
    if !constant_time_eq(rp_hash, &rp.id_hash()) {
        return Err(WebauthnError::RpId);
    }
    let flags = rest[0];
    let sign_count = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
    if flags & FLAG_UP == 0 || flags & FLAG_UV == 0 {
        return Err(WebauthnError::UserVerification);
    }
    Ok(AuthData {
        flags,
        sign_count,
        rest: &rest[5..],
    })
}

fn int_key(map: &[(Value, Value)], key: i64) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == i128::from(key)))
        .map(|(_, v)| v)
}

fn as_int(v: Option<&Value>) -> Option<i128> {
    match v {
        Some(Value::Integer(i)) => Some(i128::from(*i)),
        _ => None,
    }
}

fn read_cbor(input: &mut &[u8]) -> Result<Value, WebauthnError> {
    ciborium::de::from_reader(input).map_err(|_| WebauthnError::Malformed)
}

/// Parses an ES256 P-256 `COSE_Key` into an uncompressed SEC1 point.
fn es256_point(key: &Value) -> Result<[u8; 65], WebauthnError> {
    let Value::Map(map) = key else {
        return Err(WebauthnError::Malformed);
    };
    // kty EC2 (2), alg ES256 (-7), crv P-256 (1).
    if as_int(int_key(map, 1)) != Some(2)
        || as_int(int_key(map, 3)) != Some(i128::from(COSE_ES256))
        || as_int(int_key(map, -1)) != Some(1)
    {
        return Err(WebauthnError::Unsupported);
    }
    let coord = |k| match int_key(map, k) {
        Some(Value::Bytes(b)) if b.len() == 32 => Ok(b.as_slice()),
        _ => Err(WebauthnError::Malformed),
    };
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(coord(-2)?);
    point[33..].copy_from_slice(coord(-3)?);
    ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).map_err(|_| WebauthnError::Unsupported)?;
    Ok(point)
}

/// Verifies a registration (`navigator.credentials.create()`) against the
/// challenge stored in the session.
///
/// # Errors
///
/// A [`WebauthnError`] for any failed check.
pub fn verify_registration(
    rp: &RelyingParty,
    challenge: &Challenge,
    response: &RegistrationResponse,
) -> Result<NewCredential, WebauthnError> {
    check_client_data(rp, &response.client_data_json, "webauthn.create", challenge)?;

    let mut input = response.attestation_object.as_slice();
    let Value::Map(att) = read_cbor(&mut input)? else {
        return Err(WebauthnError::Malformed);
    };
    if !input.is_empty() {
        return Err(WebauthnError::Malformed);
    }
    let text = |name: &str| {
        att.iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
            .map(|(_, v)| v)
    };
    match (text("fmt"), text("attStmt")) {
        (Some(Value::Text(fmt)), Some(Value::Map(stmt))) if fmt == "none" && stmt.is_empty() => {}
        (Some(Value::Text(_)), Some(Value::Map(_))) => return Err(WebauthnError::Unsupported),
        _ => return Err(WebauthnError::Malformed),
    }
    let Some(Value::Bytes(auth_data)) = text("authData") else {
        return Err(WebauthnError::Malformed);
    };

    let data = parse_auth_data(rp, auth_data)?;
    if data.flags & FLAG_AT == 0 || data.rest.len() < 18 {
        return Err(WebauthnError::Malformed);
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&data.rest[..16]);
    let id_len = usize::from(u16::from_be_bytes([data.rest[16], data.rest[17]]));
    let rest = &data.rest[18..];
    if !(16..=1023).contains(&id_len) || rest.len() < id_len {
        return Err(WebauthnError::Malformed);
    }
    let (id, mut key_bytes) = rest.split_at(id_len);
    let before = key_bytes;
    let key = read_cbor(&mut key_bytes)?;
    let cose_key = before[..before.len() - key_bytes.len()].to_vec();
    if data.flags & FLAG_ED != 0 {
        let Value::Map(_) = read_cbor(&mut key_bytes)? else {
            return Err(WebauthnError::Malformed);
        };
    }
    if !key_bytes.is_empty() {
        return Err(WebauthnError::Malformed);
    }
    let public_key = es256_point(&key)?;
    Ok(NewCredential {
        id: id.to_vec(),
        cose_key,
        public_key,
        sign_count: data.sign_count,
        aaguid,
    })
}

/// Verifies an assertion against the challenge and the stored credential,
/// and returns the new signature counter to store.
///
/// # Errors
///
/// A [`WebauthnError`] for any failed check.
pub fn verify_assertion(
    rp: &RelyingParty,
    challenge: &Challenge,
    assertion: &Assertion,
    public_key: &[u8],
    stored_count: u32,
) -> Result<u32, WebauthnError> {
    check_client_data(rp, &assertion.client_data_json, "webauthn.get", challenge)?;
    let data = parse_auth_data(rp, &assertion.authenticator_data)?;
    let mut signed = Vec::with_capacity(assertion.authenticator_data.len() + 32);
    signed.extend_from_slice(&assertion.authenticator_data);
    signed.extend_from_slice(&sha256(&assertion.client_data_json));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key)
        .verify(&signed, &assertion.signature)
        .map_err(|_| WebauthnError::Signature)?;
    if (data.sign_count != 0 || stored_count != 0) && data.sign_count <= stored_count {
        return Err(WebauthnError::Counter);
    }
    Ok(data.sign_count)
}

/// A software ES256 authenticator, **for tests and local development only**:
/// its key lives in process memory. It produces exactly what a browser and
/// a platform authenticator would post.
pub struct SoftAuthenticator {
    key: EcdsaKeyPair,
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// User handle returned in assertions.
    pub user_handle: Vec<u8>,
    /// Next signature counter.
    pub counter: u32,
    /// Flags set in authenticator data (UP and UV by default).
    pub flags: u8,
}

impl SoftAuthenticator {
    /// A new authenticator with a fresh key and a random credential id.
    ///
    /// # Errors
    ///
    /// Fails if key generation or the random number generator fails.
    pub fn new(user_handle: &[u8]) -> Result<Self, RandomError> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &rng,
        )
        .map_err(|_| RandomError)?;
        let key = EcdsaKeyPair::from_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8.as_ref(),
        )
        .map_err(|_| RandomError)?;
        let mut credential_id = vec![0u8; 32];
        fill_random(&mut credential_id)?;
        Ok(Self {
            key,
            credential_id,
            user_handle: user_handle.to_vec(),
            counter: 1,
            flags: FLAG_UP | FLAG_UV,
        })
    }

    /// The public key as an uncompressed SEC1 point.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }

    /// The `COSE_Key` of the public key.
    #[must_use]
    pub fn cose_key(&self) -> Vec<u8> {
        let point = self.key.public_key().as_ref();
        let map = Value::Map(vec![
            (
                Value::Integer(Integer::from(1)),
                Value::Integer(Integer::from(2)),
            ),
            (
                Value::Integer(Integer::from(3)),
                Value::Integer(Integer::from(COSE_ES256)),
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
        // Writing to a Vec cannot fail.
        let _ = ciborium::ser::into_writer(&map, &mut out);
        out
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        serde_json::json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false })
            .to_string()
            .into_bytes()
    }

    fn auth_data(&self, rp_id: &str, attested: Option<&[u8]>) -> Vec<u8> {
        let mut d = sha256(rp_id.as_bytes()).to_vec();
        d.push(self.flags | if attested.is_some() { FLAG_AT } else { 0 });
        d.extend_from_slice(&self.counter.to_be_bytes());
        if let Some(cose) = attested {
            d.extend_from_slice(&[0u8; 16]);
            let len = u16::try_from(self.credential_id.len()).unwrap_or(0);
            d.extend_from_slice(&len.to_be_bytes());
            d.extend_from_slice(&self.credential_id);
            d.extend_from_slice(cose);
        }
        d
    }

    /// What `navigator.credentials.create()` returns for `challenge`
    /// (base64url) on `origin` for `rp_id`.
    #[must_use]
    pub fn register(&self, rp_id: &str, origin: &str, challenge: &str) -> RegistrationResponse {
        let auth_data = self.auth_data(rp_id, Some(&self.cose_key()));
        let att = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(Vec::new())),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]);
        let mut attestation_object = Vec::new();
        let _ = ciborium::ser::into_writer(&att, &mut attestation_object);
        RegistrationResponse {
            client_data_json: Self::client_data("webauthn.create", challenge, origin),
            attestation_object,
        }
    }

    /// What `navigator.credentials.get()` returns for `challenge`
    /// (base64url). Increments the counter first.
    ///
    /// # Errors
    ///
    /// Fails if signing fails.
    pub fn assert(
        &mut self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
    ) -> Result<Assertion, RandomError> {
        self.counter = self.counter.saturating_add(1);
        let authenticator_data = self.auth_data(rp_id, None);
        let client_data_json = Self::client_data("webauthn.get", challenge, origin);
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&sha256(&client_data_json));
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let signature = self
            .key
            .sign(&rng, &signed)
            .map_err(|_| RandomError)?
            .as_ref()
            .to_vec();
        Ok(Assertion {
            credential_id: self.credential_id.clone(),
            authenticator_data,
            client_data_json,
            signature,
            user_handle: Some(self.user_handle.clone()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp() -> RelyingParty {
        RelyingParty {
            id: "console.example".into(),
            name: "Sinete".into(),
            origin: "https://console.example".into(),
        }
    }

    fn registered() -> (SoftAuthenticator, NewCredential) {
        let auth = SoftAuthenticator::new(b"handle-0123456789").unwrap();
        let ch = Challenge::random().unwrap();
        let resp = auth.register("console.example", "https://console.example", &ch.to_b64());
        let cred = verify_registration(&rp(), &ch, &resp).unwrap();
        (auth, cred)
    }

    #[test]
    fn registration_and_assertion_round_trip() {
        let (mut auth, cred) = registered();
        assert_eq!(cred.id, auth.credential_id);
        assert_eq!(cred.sign_count, 1);
        assert_eq!(cred.cose_key, auth.cose_key());
        let ch = Challenge::random().unwrap();
        let a = auth
            .assert("console.example", "https://console.example", &ch.to_b64())
            .unwrap();
        assert_eq!(
            verify_assertion(&rp(), &ch, &a, &cred.public_key, cred.sign_count),
            Ok(2)
        );
        // Replaying it once the counter moved fails.
        assert_eq!(
            verify_assertion(&rp(), &ch, &a, &cred.public_key, 2),
            Err(WebauthnError::Counter)
        );
    }

    #[test]
    fn registration_checks() {
        let auth = SoftAuthenticator::new(b"handle-0123456789").unwrap();
        let ch = Challenge::random().unwrap();
        let other = Challenge::random().unwrap();
        let resp = auth.register(
            "console.example",
            "https://console.example",
            &other.to_b64(),
        );
        assert_eq!(
            verify_registration(&rp(), &ch, &resp),
            Err(WebauthnError::ClientData)
        );
        let resp = auth.register("console.example", "https://evil.example", &ch.to_b64());
        assert_eq!(
            verify_registration(&rp(), &ch, &resp),
            Err(WebauthnError::ClientData)
        );
        let resp = auth.register("evil.example", "https://console.example", &ch.to_b64());
        assert_eq!(
            verify_registration(&rp(), &ch, &resp),
            Err(WebauthnError::RpId)
        );
        let mut no_uv = SoftAuthenticator::new(b"handle-0123456789").unwrap();
        no_uv.flags = FLAG_UP;
        let resp = no_uv.register("console.example", "https://console.example", &ch.to_b64());
        assert_eq!(
            verify_registration(&rp(), &ch, &resp),
            Err(WebauthnError::UserVerification)
        );
        let mut resp = auth.register("console.example", "https://console.example", &ch.to_b64());
        resp.attestation_object.push(0);
        assert_eq!(
            verify_registration(&rp(), &ch, &resp),
            Err(WebauthnError::Malformed)
        );
    }

    #[test]
    fn assertion_checks() {
        let (mut auth, cred) = registered();
        let ch = Challenge::random().unwrap();
        let o = "https://console.example";
        let good = auth.assert("console.example", o, &ch.to_b64()).unwrap();
        // Wrong challenge, origin, RP ID.
        assert_eq!(
            verify_assertion(
                &rp(),
                &Challenge::random().unwrap(),
                &good,
                &cred.public_key,
                0
            ),
            Err(WebauthnError::ClientData)
        );
        let a = auth
            .assert("console.example", "https://evil.example", &ch.to_b64())
            .unwrap();
        assert_eq!(
            verify_assertion(&rp(), &ch, &a, &cred.public_key, 0),
            Err(WebauthnError::ClientData)
        );
        let a = auth.assert("evil.example", o, &ch.to_b64()).unwrap();
        assert_eq!(
            verify_assertion(&rp(), &ch, &a, &cred.public_key, 0),
            Err(WebauthnError::RpId)
        );
        // Tampered authenticator data or signature.
        let mut t = good.clone();
        t.authenticator_data[36] ^= 1;
        assert_eq!(
            verify_assertion(&rp(), &ch, &t, &cred.public_key, 0),
            Err(WebauthnError::Signature)
        );
        let mut t = good.clone();
        t.client_data_json = SoftAuthenticator::client_data("webauthn.get", &ch.to_b64(), o);
        t.client_data_json.push(b' ');
        assert_eq!(
            verify_assertion(&rp(), &ch, &t, &cred.public_key, 0),
            Err(WebauthnError::Signature)
        );
        // Another key.
        let (_, other) = registered();
        assert_eq!(
            verify_assertion(&rp(), &ch, &good, &other.public_key, 0),
            Err(WebauthnError::Signature)
        );
        // A counter that does not increase is a clone.
        assert_eq!(
            verify_assertion(&rp(), &ch, &good, &cred.public_key, 5),
            Err(WebauthnError::Counter)
        );
        // No user verification.
        auth.flags = FLAG_UP;
        let a = auth.assert("console.example", o, &ch.to_b64()).unwrap();
        assert_eq!(
            verify_assertion(&rp(), &ch, &a, &cred.public_key, 0),
            Err(WebauthnError::UserVerification)
        );
        // A registration's client data is not an assertion's.
        let mut t = good;
        t.client_data_json = SoftAuthenticator::client_data("webauthn.create", &ch.to_b64(), o);
        assert_eq!(
            verify_assertion(&rp(), &ch, &t, &cred.public_key, 0),
            Err(WebauthnError::ClientData)
        );
    }

    #[test]
    fn change_challenge_is_its_hash() {
        assert_eq!(Challenge::for_change(b"x").0, sha256(b"x"));
        assert_eq!(unb64(&b64(b"\x00\xff")).unwrap(), b"\x00\xff");
        assert!(unb64("***").is_err());
    }
}
