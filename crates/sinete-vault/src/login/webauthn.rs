//! Passkey registration verification (`WebAuthn` Level 3, attestation `"none"`,
//! ES256 on P-256 only, user verification always required).
//!
//! A port of the registration half of `sinete-site`'s `webauthn.rs` (plan 0003,
//! slice L8, decision C14: this code stays in an AGPL crate). The console keeps
//! its copy until its login code is deleted; its test module and the parity
//! test pin the shared behaviour. Assertions are not verified here: approvals
//! go through `sinete_core::webauthn::verify_assertion`, the verifier the Vault
//! also runs when it applies a change.
//!
//! Checks, in the order of the specification (section 7.1): `clientDataJSON`
//! has `type` `webauthn.create`, the challenge this server issued, exactly the
//! console's public origin and no `crossOrigin: true`; the authenticator data
//! carries the SHA-256 of the RP id with user presence and verification set;
//! the attested credential data holds an ES256 `COSE_Key` whose point is on the
//! curve, and nothing follows it but declared extensions.

use aws_lc_rs::constant_time;
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ParsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::Value;
use serde::Deserialize;
use url::Url;

/// Bytes in a challenge.
pub(crate) const CHALLENGE_LEN: usize = 32;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
/// COSE algorithm identifier of ES256.
const COSE_ES256: i64 = -7;

/// The relying party the passkeys are for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelyingParty {
    /// RP id: the console's host name.
    pub(crate) id: String,
    /// Exact origin browsers report (`https://host[:port]`).
    pub(crate) origin: String,
}

impl RelyingParty {
    /// The relying party of a canonical HTTPS origin: the host is the RP id.
    /// `None` when `origin` has no host.
    pub(crate) fn from_origin(origin: &str) -> Option<Self> {
        let url = Url::parse(origin).ok()?;
        Some(Self {
            id: url.host_str()?.to_owned(),
            origin: origin.to_owned(),
        })
    }

    fn id_hash(&self) -> [u8; 32] {
        sha256(self.id.as_bytes())
    }
}

/// Why a registration was refused. The reason is for tests and operators; the
/// browser sees one generic answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum WebauthnError {
    /// A field is not valid base64url, JSON or CBOR, or has the wrong shape.
    #[error("malformed WebAuthn response")]
    Malformed,
    /// `type`, `challenge`, `origin` or `crossOrigin` do not match.
    #[error("client data does not match this request")]
    ClientData,
    /// The RP id hash does not match.
    #[error("authenticator data is for another relying party")]
    RpId,
    /// User presence or verification is missing.
    #[error("user verification missing")]
    UserVerification,
    /// Attestation other than `"none"`, or a key other than ES256 on P-256.
    #[error("unsupported attestation or key")]
    Unsupported,
}

/// A challenge issued by the server.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Challenge(pub(crate) [u8; CHALLENGE_LEN]);

impl Challenge {
    /// A fresh random challenge.
    ///
    /// # Errors
    /// Fails if the system random generator fails.
    pub(crate) fn random() -> Result<Self, aws_lc_rs::error::Unspecified> {
        let mut bytes = [0u8; CHALLENGE_LEN];
        SystemRandom::new().fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// base64url, as browsers put it in `clientDataJSON`.
    pub(crate) fn to_b64(self) -> String {
        b64(&self.0)
    }
}

impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Challenge(..)")
    }
}

/// base64url without padding.
pub(crate) fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding.
///
/// # Errors
/// [`WebauthnError::Malformed`] on invalid input.
pub(crate) fn unb64(text: &str) -> Result<Vec<u8>, WebauthnError> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| WebauthnError::Malformed)
}

/// `navigator.credentials.create()` result, as the browser script posts it.
pub(crate) struct RegistrationResponse {
    /// `response.clientDataJSON`.
    pub(crate) client_data_json: Vec<u8>,
    /// `response.attestationObject`.
    pub(crate) attestation_object: Vec<u8>,
}

/// A verified new passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NewCredential {
    /// Credential id.
    pub(crate) id: Vec<u8>,
    /// The `COSE_Key` bytes as sent.
    pub(crate) cose_key: Vec<u8>,
    /// The key as an uncompressed SEC1 point.
    pub(crate) public_key: [u8; 65],
    /// Initial signature counter.
    pub(crate) sign_count: u32,
    /// Authenticator model.
    pub(crate) aaguid: [u8; 16],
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

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&SHA256, bytes).as_ref());
    out
}

fn equal(left: &[u8], right: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(left, right).is_ok()
}

fn check_client_data(
    rp: &RelyingParty,
    raw: &[u8],
    challenge: &Challenge,
) -> Result<(), WebauthnError> {
    let data: ClientData = serde_json::from_slice(raw).map_err(|_| WebauthnError::Malformed)?;
    let got = unb64(&data.challenge).map_err(|_| WebauthnError::ClientData)?;
    if data.kind == "webauthn.create"
        && equal(&got, &challenge.0)
        && data.origin == rp.origin
        && data.cross_origin != Some(true)
    {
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
    let (Some((rp_hash, rest)), true) = (data.split_at_checked(32), data.len() >= 37) else {
        return Err(WebauthnError::Malformed);
    };
    if !equal(rp_hash, &rp.id_hash()) {
        return Err(WebauthnError::RpId);
    }
    let [flags, c0, c1, c2, c3, rest @ ..] = rest else {
        return Err(WebauthnError::Malformed);
    };
    if flags & FLAG_UP == 0 || flags & FLAG_UV == 0 {
        return Err(WebauthnError::UserVerification);
    }
    Ok(AuthData {
        flags: *flags,
        sign_count: u32::from_be_bytes([*c0, *c1, *c2, *c3]),
        rest,
    })
}

fn int_key(map: &[(Value, Value)], key: i64) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == i128::from(key)))
        .map(|(_, v)| v)
}

fn as_int(value: Option<&Value>) -> Option<i128> {
    match value {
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
    let coordinate = |k| match int_key(map, k) {
        Some(Value::Bytes(bytes)) if bytes.len() == 32 => Ok(bytes.as_slice()),
        _ => Err(WebauthnError::Malformed),
    };
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(coordinate(-2)?);
    point[33..].copy_from_slice(coordinate(-3)?);
    ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).map_err(|_| WebauthnError::Unsupported)?;
    Ok(point)
}

/// Verifies a registration against the challenge stored for the session.
///
/// # Errors
/// A [`WebauthnError`] for any failed check.
pub(crate) fn verify_registration(
    rp: &RelyingParty,
    challenge: &Challenge,
    response: &RegistrationResponse,
) -> Result<NewCredential, WebauthnError> {
    check_client_data(rp, &response.client_data_json, challenge)?;

    let mut input = response.attestation_object.as_slice();
    let Value::Map(attestation) = read_cbor(&mut input)? else {
        return Err(WebauthnError::Malformed);
    };
    if !input.is_empty() {
        return Err(WebauthnError::Malformed);
    }
    let text = |name: &str| {
        attestation
            .iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
            .map(|(_, v)| v)
    };
    match (text("fmt"), text("attStmt")) {
        (Some(Value::Text(format)), Some(Value::Map(statement)))
            if format == "none" && statement.is_empty() => {}
        (Some(Value::Text(_)), Some(Value::Map(_))) => return Err(WebauthnError::Unsupported),
        _ => return Err(WebauthnError::Malformed),
    }
    let Some(Value::Bytes(auth_data)) = text("authData") else {
        return Err(WebauthnError::Malformed);
    };

    let data = parse_auth_data(rp, auth_data)?;
    let (true, Some((aaguid, rest))) = (data.flags & FLAG_AT != 0, data.rest.split_at_checked(16))
    else {
        return Err(WebauthnError::Malformed);
    };
    let Some(([high, low], rest)) = rest.split_first_chunk::<2>() else {
        return Err(WebauthnError::Malformed);
    };
    let id_len = usize::from(u16::from_be_bytes([*high, *low]));
    if !(16..=1023).contains(&id_len) {
        return Err(WebauthnError::Malformed);
    }
    let Some((id, mut key_bytes)) = rest.split_at_checked(id_len) else {
        return Err(WebauthnError::Malformed);
    };
    let before = key_bytes;
    let key = read_cbor(&mut key_bytes)?;
    let consumed = before.len() - key_bytes.len();
    let cose_key = before[..consumed].to_vec();
    if data.flags & FLAG_ED != 0 {
        let Value::Map(_) = read_cbor(&mut key_bytes)? else {
            return Err(WebauthnError::Malformed);
        };
    }
    if !key_bytes.is_empty() {
        return Err(WebauthnError::Malformed);
    }
    let public_key = es256_point(&key)?;
    let mut model = [0u8; 16];
    model.copy_from_slice(aaguid);
    Ok(NewCredential {
        id: id.to_vec(),
        cose_key,
        public_key,
        sign_count: data.sign_count,
        aaguid: model,
    })
}
