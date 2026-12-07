//! The client of the Vault's native routes (`docs/protocol/protocol.md`,
//! section 12b): the certificates this person may use on this computer, and
//! one signature over a digest.
//!
//! Every request carries the bearer session and a proof by the device key
//! over a canonical form of the request, a timestamp and a single-use nonce.
//! The session token, the proof, the nonce and the digest are never shown by
//! `Debug` and never logged.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use super::key::DeviceKey;
use super::pair::{self, Session};

/// The route that lists the certificates.
pub(super) const CERTIFICATES_PATH: &str = "/agent/native/certificates";
/// The route that signs one digest.
pub(super) const SIGN_PATH: &str = "/agent/native/sign";
/// What the proof's message starts with. A fixed constant, not a version.
const PROOF_LABEL: &[u8] = b"sinete.native.proof";
/// Nonce length in bytes (the Vault accepts 16 to 32).
const NONCE_LEN: usize = 16;
/// A list is at most 128 certificates and 3 MiB of chains; the base64 of
/// that and the JSON around it fit here.
const MAX_LIST_RESPONSE: usize = 5 * 1024 * 1024;
const MAX_SIGN_RESPONSE: usize = 16 * 1024;

/// The six digest signature schemes of the native path. The certificates
/// are RSA, so ECDSA is not offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Algorithm {
    /// PKCS#1 v1.5 over a SHA-256 digest.
    #[serde(rename = "rsa-pkcs1-sha256")]
    RsaPkcs1Sha256,
    /// PKCS#1 v1.5 over a SHA-384 digest.
    #[serde(rename = "rsa-pkcs1-sha384")]
    RsaPkcs1Sha384,
    /// PKCS#1 v1.5 over a SHA-512 digest.
    #[serde(rename = "rsa-pkcs1-sha512")]
    RsaPkcs1Sha512,
    /// PSS with MGF1 and a salt as long as the hash, SHA-256.
    #[serde(rename = "rsa-pss-sha256")]
    RsaPssSha256,
    /// PSS with MGF1 and a salt as long as the hash, SHA-384.
    #[serde(rename = "rsa-pss-sha384")]
    RsaPssSha384,
    /// PSS with MGF1 and a salt as long as the hash, SHA-512.
    #[serde(rename = "rsa-pss-sha512")]
    RsaPssSha512,
}

impl Algorithm {
    /// Every scheme.
    pub const ALL: [Self; 6] = [
        Self::RsaPkcs1Sha256,
        Self::RsaPkcs1Sha384,
        Self::RsaPkcs1Sha512,
        Self::RsaPssSha256,
        Self::RsaPssSha384,
        Self::RsaPssSha512,
    ];

    /// The name on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RsaPkcs1Sha256 => "rsa-pkcs1-sha256",
            Self::RsaPkcs1Sha384 => "rsa-pkcs1-sha384",
            Self::RsaPkcs1Sha512 => "rsa-pkcs1-sha512",
            Self::RsaPssSha256 => "rsa-pss-sha256",
            Self::RsaPssSha384 => "rsa-pss-sha384",
            Self::RsaPssSha512 => "rsa-pss-sha512",
        }
    }

    /// The length the digest must have: 32, 48 or 64 bytes.
    #[must_use]
    pub fn digest_len(self) -> usize {
        match self {
            Self::RsaPkcs1Sha256 | Self::RsaPssSha256 => 32,
            Self::RsaPkcs1Sha384 | Self::RsaPssSha384 => 48,
            Self::RsaPkcs1Sha512 | Self::RsaPssSha512 => 64,
        }
    }
}

/// One certificate the person may use natively, as the Vault lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NativeCertificate {
    /// Opaque; binds the certificate, its version and the grant's revision.
    pub id: String,
    /// The name the person sees.
    pub label: String,
    /// End of validity, seconds since the epoch.
    pub not_after: i64,
    /// The public chain, leaf first, each DER in standard base64.
    pub chain: Vec<String>,
    /// `false` when the grant needs a recent confirmation of the person's
    /// identity that was not given.
    pub ready: bool,
}

/// The Vault's answer to the list: the whole truth.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NativeList {
    /// `false` until an administrator releases the computer.
    pub released: bool,
    /// Changes whenever the list or a certificate's readiness changes.
    pub list_revision: String,
    /// The certificates the person may use natively.
    pub certificates: Vec<NativeCertificate>,
    /// The organization's display name. Dropped unless it is printable text
    /// of at most [`MAX_NAME_CHARS`] characters.
    #[serde(default, deserialize_with = "name")]
    pub organization: Option<String>,
    /// The display name of the person behind the session; dropped as above.
    #[serde(default, deserialize_with = "name")]
    pub person: Option<String>,
}

/// The longest organization or person name the agent keeps, in characters.
pub const MAX_NAME_CHARS: usize = 128;

/// A name the app may show: trimmed, not empty, at most [`MAX_NAME_CHARS`]
/// characters, no control character. The Vault checks the same; the agent
/// does not trust it.
#[must_use]
pub fn clean_name(name: &str) -> Option<String> {
    let name = name.trim();
    (!name.is_empty()
        && name.chars().count() <= MAX_NAME_CHARS
        && !name.chars().any(char::is_control))
    .then(|| name.to_owned())
}

fn name<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let name = Option::<String>::deserialize(deserializer)?;
    Ok(name.as_deref().and_then(clean_name))
}

/// The agent's description of the program that asked, a claim the Vault
/// records and never trusts for a decision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProgramClaim {
    /// Full path of the executable (at most 512 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// SHA-256 of the executable, 64 lower case hex digits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The code-signing publisher (at most 256 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

/// What one native signature asks for.
pub struct SignInput {
    /// An `id` of the last list.
    pub certificate_id: String,
    /// The scheme.
    pub algorithm: Algorithm,
    /// The digest, of the length of the scheme's hash.
    pub digest: Vec<u8>,
    /// The caller, when the agent knows it.
    pub program: Option<ProgramClaim>,
}

impl fmt::Debug for SignInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInput")
            .field("certificate_id", &self.certificate_id)
            .field("algorithm", &self.algorithm)
            .field("digest", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Why the Vault refused a signature (`403`), as it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenyReason {
    /// The organization has native use off.
    NativeOff,
    /// The certificate was renewed or replaced since the list.
    CertificateVersion,
    /// No grant covers this person and certificate.
    NativeGrant,
    /// The grant needs a recent confirmation of the person's identity.
    ConfirmationRequired,
    /// A reason this agent does not know.
    Other,
}

impl DenyReason {
    fn parse(reason: &str) -> Self {
        match reason {
            "native_off" => Self::NativeOff,
            "certificate_version" => Self::CertificateVersion,
            "native_grant" => Self::NativeGrant,
            "confirmation_required" => Self::ConfirmationRequired,
            _ => Self::Other,
        }
    }
}

/// Why a native request failed. Messages hold no secret.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeError {
    /// `401`: the session, the device or the proof is not accepted. The
    /// Vault gives no reason; the session is over.
    #[error("the Sinete does not accept this session or device")]
    Unauthorized,
    /// `403`: the Vault decided no.
    #[error("the Sinete refused to sign")]
    Denied(DenyReason),
    /// `429`: the signature budget is spent.
    #[error("too many signatures; try again later")]
    Budget,
    /// `400`: the request was malformed.
    #[error("the Sinete did not accept the request")]
    Input,
    /// `503` or any other status: the Vault cannot answer now.
    #[error("the Sinete cannot answer now")]
    Unavailable,
    /// The Sinete cannot be reached.
    #[error("no connection to Sinete")]
    Network,
    /// The answer is not what the protocol says.
    #[error("the Sinete answered something unexpected")]
    Response,
    /// The proof could not be made (random numbers, clock or key).
    #[error("cannot prove this computer's identity")]
    Proof,
}

/// The common fields of every native request, then the route's own.
#[derive(Serialize)]
struct Envelope<'a, T: Serialize> {
    device_id: &'a str,
    token: &'a str,
    timestamp: i64,
    nonce: &'a str,
    proof: &'a str,
    #[serde(flatten)]
    route: T,
}

#[derive(Serialize)]
struct ListFields {}

#[derive(Serialize)]
struct SignFields<'a> {
    certificate_id: &'a str,
    algorithm: Algorithm,
    digest: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    program: Option<&'a ProgramClaim>,
}

#[derive(Deserialize)]
struct Signed {
    signature: String,
}

#[derive(Deserialize)]
struct Denied {
    denied: String,
}

/// The bytes of an optional claim part: absent is the empty string.
fn part(value: Option<&String>) -> &[u8] {
    value.map_or(&b""[..], String::as_bytes)
}

/// The bytes the device signs: the label, then each field, every one
/// preceded by its length as four bytes, big endian.
fn proof_message(fields: &[&[u8]]) -> Vec<u8> {
    let mut message = Vec::new();
    for field in std::iter::once(PROOF_LABEL).chain(fields.iter().copied()) {
        message.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
        message.extend_from_slice(field);
    }
    message
}

/// The proof fields of one request.
struct Proof {
    timestamp: i64,
    nonce: String,
    signature: String,
}

/// Makes the proof of one request. `fields` are the route's own fields in
/// the order the protocol signs them.
fn prove(
    key: &DeviceKey,
    session: &Session,
    path: &str,
    timestamp: i64,
    nonce: &[u8],
    fields: &[&[u8]],
) -> Result<Proof, NativeError> {
    let token_hash = digest::digest(&SHA256, session.bearer().expose_secret().as_bytes());
    let stamp = timestamp.to_string();
    let mut parts: Vec<&[u8]> = vec![
        path.as_bytes(),
        session.device_id().as_bytes(),
        token_hash.as_ref(),
        stamp.as_bytes(),
        nonce,
    ];
    parts.extend_from_slice(fields);
    let signature = key
        .sign_proof(&proof_message(&parts))
        .map_err(|_| NativeError::Proof)?;
    Ok(Proof {
        timestamp,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        signature: URL_SAFE_NO_PAD.encode(signature),
    })
}

/// The Vault's native routes for one session of this computer.
///
/// Built by [`Portal::native`](super::Portal::native). Share it behind an
/// [`Arc`]; it is cheap to use from several tasks.
pub struct NativeClient {
    client: reqwest::Client,
    list: Url,
    sign: Url,
    session: Session,
    key: Arc<DeviceKey>,
}

impl fmt::Debug for NativeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeClient")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl NativeClient {
    pub(super) fn new(
        client: reqwest::Client,
        list: Url,
        sign: Url,
        session: Session,
        key: DeviceKey,
    ) -> Self {
        Self {
            client,
            list,
            sign,
            session,
            key: Arc::new(key),
        }
    }

    /// Asks which certificates the person may use on this computer.
    ///
    /// # Errors
    ///
    /// [`NativeError::Unauthorized`] when the session or device is not
    /// accepted (the session is over), [`NativeError::Unavailable`],
    /// [`NativeError::Network`] or [`NativeError::Response`] otherwise.
    pub async fn list(&self) -> Result<NativeList, NativeError> {
        let body = self
            .post(
                self.list.clone(),
                CERTIFICATES_PATH,
                &[],
                ListFields {},
                MAX_LIST_RESPONSE,
            )
            .await?;
        serde_json::from_slice(&body).map_err(|_| NativeError::Response)
    }

    /// Asks the Vault to sign `input.digest` with the certificate. The
    /// signature is returned as the Vault made it.
    ///
    /// # Errors
    ///
    /// [`NativeError::Denied`] when the Vault says no,
    /// [`NativeError::Budget`] when the budget is spent, and the errors of
    /// [`NativeClient::list`].
    pub async fn sign(&self, input: &SignInput) -> Result<Vec<u8>, NativeError> {
        let digest = URL_SAFE_NO_PAD.encode(&input.digest);
        let claim = input.program.as_ref();
        let fields: [&[u8]; 6] = [
            input.certificate_id.as_bytes(),
            input.algorithm.as_str().as_bytes(),
            &input.digest,
            part(claim.and_then(|claim| claim.path.as_ref())),
            part(claim.and_then(|claim| claim.sha256.as_ref())),
            part(claim.and_then(|claim| claim.publisher.as_ref())),
        ];
        let body = self
            .post(
                self.sign.clone(),
                SIGN_PATH,
                &fields,
                SignFields {
                    certificate_id: &input.certificate_id,
                    algorithm: input.algorithm,
                    digest: &digest,
                    program: claim,
                },
                MAX_SIGN_RESPONSE,
            )
            .await?;
        let signed: Signed = serde_json::from_slice(&body).map_err(|_| NativeError::Response)?;
        URL_SAFE_NO_PAD
            .decode(signed.signature)
            .ok()
            .filter(|signature| !signature.is_empty())
            .ok_or(NativeError::Response)
    }

    async fn post<T: Serialize>(
        &self,
        url: Url,
        path: &'static str,
        fields: &[&[u8]],
        route: T,
        limit: usize,
    ) -> Result<Vec<u8>, NativeError> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .ok_or(NativeError::Proof)?;
        let mut nonce = Zeroizing::new([0_u8; NONCE_LEN]);
        rand::fill(&mut nonce[..]).map_err(|_| NativeError::Proof)?;
        let proof = prove(
            &self.key,
            &self.session,
            path,
            timestamp,
            &nonce[..],
            fields,
        )?;
        let envelope = Envelope {
            device_id: self.session.device_id(),
            token: self.session.bearer().expose_secret(),
            timestamp: proof.timestamp,
            nonce: &proof.nonce,
            proof: &proof.signature,
            route,
        };
        let response = self
            .client
            .post(url)
            .json(&envelope)
            .send()
            .await
            .map_err(|_| NativeError::Network)?;
        let status = response.status();
        // The Vault gives no reason with a 401: the headers say it all, and a
        // body that is cut short or too large must not hide that the session
        // is over.
        if status == StatusCode::UNAUTHORIZED {
            return Err(NativeError::Unauthorized);
        }
        let body = pair::read_limited(response, limit).await.ok();
        outcome(status, body.as_deref().map(Vec::as_slice))
    }
}

/// The result of an answer: `body` is `None` when it could not be read
/// (truncated or over the limit). A refusal is told by its status alone
/// then; only a success needs its body.
fn outcome(status: StatusCode, body: Option<&[u8]>) -> Result<Vec<u8>, NativeError> {
    match (refusal(status, body.unwrap_or_default()), body) {
        (None, Some(body)) => Ok(body.to_vec()),
        (None, None) => Err(NativeError::Response),
        (Some(error), _) => Err(error),
    }
}

/// What a status and body mean: `None` for success.
fn refusal(status: StatusCode, body: &[u8]) -> Option<NativeError> {
    match status {
        StatusCode::OK => None,
        StatusCode::UNAUTHORIZED => Some(NativeError::Unauthorized),
        StatusCode::FORBIDDEN => Some(NativeError::Denied(
            serde_json::from_slice::<Denied>(body).map_or(DenyReason::Other, |denied| {
                DenyReason::parse(&denied.denied)
            }),
        )),
        StatusCode::TOO_MANY_REQUESTS => Some(NativeError::Budget),
        StatusCode::BAD_REQUEST => Some(NativeError::Input),
        _ => Some(NativeError::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_list_names_are_kept_only_when_printable_and_short() {
        let parse = |organization: &str, person: &str| -> super::NativeList {
            serde_json::from_value(serde_json::json!({
                "released": true,
                "list_revision": "r",
                "certificates": [],
                "organization": organization,
                "person": person,
            }))
            .unwrap()
        };
        let list = parse(" Empresa Ação ", "Ana Lima");
        assert_eq!(list.organization.as_deref(), Some("Empresa Ação"));
        assert_eq!(list.person.as_deref(), Some("Ana Lima"));
        let list = parse("Org\u{1b}[31m", &"x".repeat(super::MAX_NAME_CHARS + 1));
        assert_eq!((list.organization, list.person), (None, None));
        // Absent names are fine: an older or unreleased answer has none.
        let list: super::NativeList = serde_json::from_value(serde_json::json!({
            "released": false, "list_revision": "r", "certificates": []
        }))
        .unwrap();
        assert_eq!((list.organization, list.person), (None, None));
    }

    use std::time::Duration;

    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use secrecy::SecretString;
    use tokio::time::Instant;

    use super::*;

    fn random<const N: usize>() -> [u8; N] {
        let mut bytes = Zeroizing::new([0_u8; N]);
        rand::fill(&mut bytes[..]).unwrap();
        *bytes
    }

    fn session() -> (Session, String) {
        let token = format!("sat.{}", URL_SAFE_NO_PAD.encode(random::<32>()));
        let session = Session {
            token: Arc::new(SecretString::from(token.clone())),
            until: Instant::now() + Duration::from_mins(1),
            device_id: "abcdefghijklmnopqrstuvwxyz".into(),
        };
        (session, token)
    }

    #[test]
    fn the_proof_message_prefixes_every_field_with_its_length() {
        let message = proof_message(&[b"ab", b""]);
        let mut expected = Vec::new();
        expected.extend_from_slice(&19_u32.to_be_bytes());
        expected.extend_from_slice(b"sinete.native.proof");
        expected.extend_from_slice(&2_u32.to_be_bytes());
        expected.extend_from_slice(b"ab");
        expected.extend_from_slice(&0_u32.to_be_bytes());
        assert_eq!(message, expected);
    }

    #[test]
    fn a_proof_verifies_with_the_device_key_over_the_protocol_message() {
        let key = DeviceKey::generate().unwrap();
        let (session, token) = session();
        let nonce = random::<NONCE_LEN>();
        let proof = prove(
            &key,
            &session,
            SIGN_PATH,
            1_800_000_000,
            &nonce,
            &[b"cert-1", b"rsa-pss-sha256", &[1, 2, 3], b"", b"", b""],
        )
        .unwrap();
        let hash = digest::digest(&SHA256, token.as_bytes());
        let expected = proof_message(&[
            SIGN_PATH.as_bytes(),
            session.device_id().as_bytes(),
            hash.as_ref(),
            b"1800000000",
            &nonce,
            b"cert-1",
            b"rsa-pss-sha256",
            &[1, 2, 3],
            b"",
            b"",
            b"",
        ]);
        let signature = URL_SAFE_NO_PAD.decode(&proof.signature).unwrap();
        assert_eq!(signature.len(), 64);
        let spki = key.public_key_der();
        let point = &spki[spki.len() - 65..];
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(&expected, &signature)
            .unwrap();
        // Another route, or a changed field, does not verify.
        let other = proof_message(&[CERTIFICATES_PATH.as_bytes()]);
        assert!(
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(&other, &signature)
                .is_err()
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(&proof.nonce).unwrap(), nonce);
    }

    #[test]
    fn statuses_map_to_the_errors_of_the_protocol() {
        assert_eq!(refusal(StatusCode::OK, b""), None);
        assert_eq!(
            refusal(StatusCode::UNAUTHORIZED, b""),
            Some(NativeError::Unauthorized)
        );
        assert_eq!(
            refusal(StatusCode::FORBIDDEN, br#"{"denied":"native_grant"}"#),
            Some(NativeError::Denied(DenyReason::NativeGrant))
        );
        assert_eq!(
            refusal(StatusCode::FORBIDDEN, b"nonsense"),
            Some(NativeError::Denied(DenyReason::Other))
        );
        assert_eq!(
            refusal(StatusCode::TOO_MANY_REQUESTS, b""),
            Some(NativeError::Budget)
        );
        assert_eq!(
            refusal(StatusCode::SERVICE_UNAVAILABLE, b""),
            Some(NativeError::Unavailable)
        );
    }

    #[test]
    fn a_refusal_is_told_by_its_status_even_when_the_body_cannot_be_read() {
        // A 401 with a truncated or oversized body is still "the session is
        // over", not a read error that keeps the certificates.
        assert_eq!(
            outcome(StatusCode::UNAUTHORIZED, None),
            Err(NativeError::Unauthorized)
        );
        assert_eq!(
            outcome(StatusCode::TOO_MANY_REQUESTS, None),
            Err(NativeError::Budget)
        );
        assert_eq!(
            outcome(StatusCode::FORBIDDEN, None),
            Err(NativeError::Denied(DenyReason::Other))
        );
        // A success needs its body.
        assert_eq!(outcome(StatusCode::OK, None), Err(NativeError::Response));
        assert_eq!(outcome(StatusCode::OK, Some(b"{}")), Ok(b"{}".to_vec()));
    }

    #[test]
    fn the_envelope_has_the_protocol_field_names_and_hides_nothing_extra() {
        let claim = ProgramClaim {
            path: Some("/Applications/Safari.app".into()),
            ..ProgramClaim::default()
        };
        let envelope = Envelope {
            device_id: "d",
            token: "t",
            timestamp: 5,
            nonce: "n",
            proof: "p",
            route: SignFields {
                certificate_id: "c",
                algorithm: Algorithm::RsaPssSha384,
                digest: "dg",
                program: Some(&claim),
            },
        };
        let value = serde_json::to_value(&envelope).unwrap();
        let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "algorithm",
                "certificate_id",
                "device_id",
                "digest",
                "nonce",
                "program",
                "proof",
                "timestamp",
                "token"
            ]
        );
        assert_eq!(value["algorithm"], "rsa-pss-sha384");
        assert_eq!(value["program"], serde_json::json!({"path": claim.path}));
        let list = serde_json::to_value(Envelope {
            device_id: "d",
            token: "t",
            timestamp: 5,
            nonce: "n",
            proof: "p",
            route: ListFields {},
        })
        .unwrap();
        assert_eq!(list.as_object().unwrap().len(), 5);
    }

    #[test]
    fn the_six_algorithms_have_the_length_of_their_hash() {
        let names: Vec<_> = Algorithm::ALL
            .iter()
            .copied()
            .map(Algorithm::as_str)
            .collect();
        assert_eq!(
            names,
            [
                "rsa-pkcs1-sha256",
                "rsa-pkcs1-sha384",
                "rsa-pkcs1-sha512",
                "rsa-pss-sha256",
                "rsa-pss-sha384",
                "rsa-pss-sha512"
            ]
        );
        let lengths: Vec<_> = Algorithm::ALL
            .iter()
            .copied()
            .map(Algorithm::digest_len)
            .collect();
        assert_eq!(lengths, [32, 48, 64, 32, 48, 64]);
        for algorithm in Algorithm::ALL {
            let json = serde_json::to_string(&algorithm).unwrap();
            assert_eq!(json, format!("\"{}\"", algorithm.as_str()));
        }
    }

    #[test]
    fn debug_never_shows_the_token_the_digest_or_the_key() {
        let key = DeviceKey::generate().unwrap();
        let (session, token) = session();
        let client = NativeClient::new(
            reqwest::Client::new(),
            Url::parse("https://sinete.example.test/agent/native/certificates").unwrap(),
            Url::parse("https://sinete.example.test/agent/native/sign").unwrap(),
            session,
            key,
        );
        let input = SignInput {
            certificate_id: "cert-1".into(),
            algorithm: Algorithm::RsaPkcs1Sha256,
            digest: random::<32>().to_vec(),
            program: None,
        };
        let shown = format!("{client:?} {client:#?} {input:?} {input:#?}");
        assert!(!shown.contains(&token), "{shown}");
        assert!(!shown.contains(&format!("{:?}", input.digest)), "{shown}");
    }
}
