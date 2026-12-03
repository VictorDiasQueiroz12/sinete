//! `WebAuthn` assertion verification for change approvals (ADR 6), with
//! `aws-lc-rs`, and the quorum rule.
//!
//! Each approval is a `WebAuthn` assertion made by an administrator's
//! registered passkey (ES256, ECDSA P-256 with SHA-256) over the challenge
//! [`crate::change::challenge_of`] of the change. [`verify_assertion`] follows the
//! relying-party steps of `WebAuthn` Level 2, section 7.2:
//!
//! 1. the credential id is the registered one;
//! 2. `clientDataJSON` parses, `type` is `webauthn.get`, `challenge` is the
//!    base64url (no padding) of the expected challenge, `origin` is one of
//!    the configured origins, and `crossOrigin` is not `true`;
//! 3. `authenticatorData` starts with SHA-256 of the RP id, has the user
//!    present (UP) and user verified (UV) flags;
//! 4. the signature is a valid ES256 signature by the registered public key
//!    over `authenticatorData || SHA-256(clientDataJSON)`;
//! 5. the signature counter, when the authenticator keeps one, has grown
//!    (otherwise the credential may have been cloned). A stored counter of 0
//!    disables this step: the vault does so, since the console checks and
//!    stores the counter when the administrator approves.
//!
//! [`verify_quorum`] verifies every approval and requires the configured
//! number of distinct administrators. Any invalid approval rejects the whole
//! request: a change is never applied on a partially bogus set.

use std::collections::BTreeSet;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde::Deserialize;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const AUTH_DATA_MIN: usize = 37;

/// Why an approval was rejected. Kept coarse on purpose.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WebAuthnError {
    /// No registered (active) credential with this id.
    #[error("unknown credential")]
    UnknownCredential,
    /// `clientDataJSON` is malformed or has the wrong type, challenge,
    /// origin or `crossOrigin`.
    #[error("client data rejected")]
    ClientData,
    /// `authenticatorData` is malformed, for another RP, or lacks UP/UV.
    #[error("authenticator data rejected")]
    AuthenticatorData,
    /// The signature does not verify.
    #[error("bad signature")]
    Signature,
    /// The signature counter did not increase.
    #[error("signature counter did not increase")]
    Counter,
    /// The same credential approved twice.
    #[error("duplicate approval")]
    Duplicate,
    /// Not enough distinct administrators approved.
    #[error("{have} distinct administrators approved, {need} required")]
    Quorum {
        /// Distinct administrators with valid approvals.
        have: usize,
        /// Required.
        need: usize,
    },
}

/// The relying party the console registers passkeys for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    /// RP id, such as `sinete.example.com`.
    pub id: String,
    /// Accepted origins, such as `https://sinete.example.com`.
    pub origins: Vec<String>,
}

/// A registered administrator passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminCredential {
    /// `WebAuthn` credential id.
    pub credential_id: Vec<u8>,
    /// Administrator who owns it.
    pub admin_id: String,
    /// Uncompressed SEC1 P-256 public key (65 bytes).
    pub public_key: Vec<u8>,
    /// Last signature counter seen.
    pub sign_count: u32,
}

/// One approval, as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    /// `WebAuthn` credential id.
    pub credential_id: Vec<u8>,
    /// Raw `authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// Raw `clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// DER ECDSA signature.
    pub signature: Vec<u8>,
}

/// A verified approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedApproval {
    /// Administrator.
    pub admin_id: String,
    /// Credential used.
    pub credential_id: Vec<u8>,
    /// Counter in this assertion; store it so the next one must exceed it.
    pub sign_count: u32,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}

/// Verifies one assertion against a registered credential and the expected
/// challenge. See the [module docs](self).
///
/// # Errors
///
/// The first failed check.
pub fn verify_assertion(
    rp: &RelyingParty,
    credential: &AdminCredential,
    assertion: &Assertion,
    challenge: &[u8],
) -> Result<VerifiedApproval, WebAuthnError> {
    if assertion.credential_id != credential.credential_id {
        return Err(WebAuthnError::UnknownCredential);
    }

    let client: ClientData = serde_json::from_slice(&assertion.client_data_json)
        .map_err(|_| WebAuthnError::ClientData)?;
    if client.kind != "webauthn.get"
        || client.challenge != base64url(challenge)
        || !rp.origins.contains(&client.origin)
        || client.cross_origin
    {
        return Err(WebAuthnError::ClientData);
    }

    let auth = &assertion.authenticator_data;
    if auth.len() < AUTH_DATA_MIN {
        return Err(WebAuthnError::AuthenticatorData);
    }
    let rp_hash = digest::digest(&digest::SHA256, rp.id.as_bytes());
    let flags = auth[32];
    if auth[..32] != *rp_hash.as_ref() || flags & FLAG_UP == 0 || flags & FLAG_UV == 0 {
        return Err(WebAuthnError::AuthenticatorData);
    }
    let sign_count = u32::from_be_bytes([auth[33], auth[34], auth[35], auth[36]]);

    let client_hash = digest::digest(&digest::SHA256, &assertion.client_data_json);
    let mut signed = Vec::with_capacity(auth.len() + 32);
    signed.extend_from_slice(auth);
    signed.extend_from_slice(client_hash.as_ref());
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &credential.public_key)
        .verify(&signed, &assertion.signature)
        .map_err(|_| WebAuthnError::Signature)?;

    // Counter check after the signature, so an attacker cannot probe it.
    if (sign_count != 0 || credential.sign_count != 0) && sign_count <= credential.sign_count {
        return Err(WebAuthnError::Counter);
    }

    Ok(VerifiedApproval {
        admin_id: credential.admin_id.clone(),
        credential_id: credential.credential_id.clone(),
        sign_count,
    })
}

/// Verifies every assertion over `challenge` and requires at least
/// `required` distinct administrators. `credentials` are the active
/// credentials of the change's organization.
///
/// # Errors
///
/// The first invalid assertion, a duplicate credential, or
/// [`WebAuthnError::Quorum`].
pub fn verify_quorum(
    rp: &RelyingParty,
    credentials: &[AdminCredential],
    assertions: &[Assertion],
    challenge: &[u8],
    required: usize,
) -> Result<Vec<VerifiedApproval>, WebAuthnError> {
    let mut seen = BTreeSet::new();
    let mut verified = Vec::with_capacity(assertions.len());
    for a in assertions {
        if !seen.insert(a.credential_id.as_slice()) {
            return Err(WebAuthnError::Duplicate);
        }
        let credential = credentials
            .iter()
            .find(|c| c.credential_id == a.credential_id)
            .ok_or(WebAuthnError::UnknownCredential)?;
        verified.push(verify_assertion(rp, credential, a, challenge)?);
    }
    let admins: BTreeSet<&str> = verified.iter().map(|v| v.admin_id.as_str()).collect();
    // A quorum of zero would let anything through: at least one approval
    // is always required.
    let need = required.max(1);
    if admins.len() < need {
        return Err(WebAuthnError::Quorum {
            have: admins.len(),
            need,
        });
    }
    Ok(verified)
}

/// Decodes unpadded base64url (the form `WebAuthn` uses for credential ids
/// in JSON). Padding, other alphabets and non-canonical trailing bits are
/// rejected.
#[must_use]
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }))
    };
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value(c)? << (18 - 6 * i);
        }
        let produced = chunk.len() - 1;
        let all = n.to_be_bytes();
        out.extend_from_slice(&all[1..=produced]);
    }
    // Canonical: re-encoding must give the same text.
    (base64url(&out) == text).then_some(out)
}

/// Unpadded base64url.
#[must_use]
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let idx = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(ALPHABET[idx as usize]));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    pub(crate) const RP_ID: &str = "sinete.example.com";
    pub(crate) const ORIGIN: &str = "https://sinete.example.com";

    pub(crate) fn rp() -> RelyingParty {
        RelyingParty {
            id: RP_ID.into(),
            origins: vec![ORIGIN.into()],
        }
    }

    /// A software authenticator for tests.
    pub(crate) struct Authenticator {
        key: EcdsaKeyPair,
        pub(crate) credential: AdminCredential,
    }

    impl Authenticator {
        pub(crate) fn new(admin: &str, id: u8) -> Self {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                    .unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
            let credential = AdminCredential {
                credential_id: vec![id; 16],
                admin_id: admin.into(),
                public_key: key.public_key().as_ref().to_vec(),
                sign_count: 0,
            };
            Self { key, credential }
        }

        pub(crate) fn assert_with(
            &self,
            challenge: &[u8],
            rp_id: &str,
            origin: &str,
            flags: u8,
            count: u32,
        ) -> Assertion {
            let client = format!(
                r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
                base64url(challenge)
            );
            let mut auth = digest::digest(&digest::SHA256, rp_id.as_bytes())
                .as_ref()
                .to_vec();
            auth.push(flags);
            auth.extend_from_slice(&count.to_be_bytes());
            self.sign(auth, client.into_bytes())
        }

        pub(crate) fn sign(&self, auth: Vec<u8>, client: Vec<u8>) -> Assertion {
            let mut signed = auth.clone();
            signed.extend_from_slice(digest::digest(&digest::SHA256, &client).as_ref());
            let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap();
            Assertion {
                credential_id: self.credential.credential_id.clone(),
                authenticator_data: auth,
                client_data_json: client,
                signature: sig.as_ref().to_vec(),
            }
        }

        pub(crate) fn approve(&self, challenge: &[u8], count: u32) -> Assertion {
            self.assert_with(challenge, RP_ID, ORIGIN, FLAG_UP | FLAG_UV, count)
        }
    }

    const CHALLENGE: [u8; 32] = [0xab; 32];

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        for v in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"foob",
            &[0xfb, 0xff, 0x00, 0x7f],
        ] {
            assert_eq!(base64url_decode(&base64url(v)).as_deref(), Some(v));
        }
        assert_eq!(base64url_decode("Zg=="), None);
        assert_eq!(base64url_decode("Zh"), None); // non-canonical bits
        assert_eq!(base64url_decode("Z"), None);
        assert_eq!(base64url_decode("+/8"), None);
    }

    #[test]
    fn valid_assertion_verifies() {
        let a = Authenticator::new("admin:ana", 1);
        let ok =
            verify_assertion(&rp(), &a.credential, &a.approve(&CHALLENGE, 5), &CHALLENGE).unwrap();
        assert_eq!(ok.admin_id, "admin:ana");
        assert_eq!(ok.sign_count, 5);
        // Counter 0 is allowed while the authenticator never counts.
        assert!(
            verify_assertion(&rp(), &a.credential, &a.approve(&CHALLENGE, 0), &CHALLENGE).is_ok()
        );
    }

    #[test]
    fn every_check_rejects() {
        let a = Authenticator::new("admin:ana", 1);
        let other = Authenticator::new("admin:bia", 2);
        let v = |assertion: &Assertion, cred: &AdminCredential| {
            verify_assertion(&rp(), cred, assertion, &CHALLENGE).err()
        };
        // Wrong challenge.
        assert_eq!(
            v(&a.approve(&[0; 32], 1), &a.credential),
            Some(WebAuthnError::ClientData)
        );
        // Wrong origin, wrong RP id, missing UV, missing UP.
        assert_eq!(
            v(
                &a.assert_with(&CHALLENGE, RP_ID, "https://evil.example", 5, 1),
                &a.credential
            ),
            Some(WebAuthnError::ClientData)
        );
        assert_eq!(
            v(
                &a.assert_with(&CHALLENGE, "evil.example", ORIGIN, 5, 1),
                &a.credential
            ),
            Some(WebAuthnError::AuthenticatorData)
        );
        assert_eq!(
            v(
                &a.assert_with(&CHALLENGE, RP_ID, ORIGIN, FLAG_UP, 1),
                &a.credential
            ),
            Some(WebAuthnError::AuthenticatorData)
        );
        assert_eq!(
            v(
                &a.assert_with(&CHALLENGE, RP_ID, ORIGIN, FLAG_UV, 1),
                &a.credential
            ),
            Some(WebAuthnError::AuthenticatorData)
        );
        // Signed by another key but claiming a's credential.
        let mut forged = other.approve(&CHALLENGE, 1);
        forged.credential_id = a.credential.credential_id.clone();
        assert_eq!(v(&forged, &a.credential), Some(WebAuthnError::Signature));
        // Tampered authenticator data or client data.
        let mut bad = a.approve(&CHALLENGE, 1);
        bad.authenticator_data[36] ^= 1;
        assert_eq!(v(&bad, &a.credential), Some(WebAuthnError::Signature));
        let good = a.approve(&CHALLENGE, 1);
        let mut bad = good.clone();
        bad.client_data_json = String::from_utf8(good.client_data_json.clone())
            .unwrap()
            .replace("false", "false ")
            .into_bytes();
        assert_eq!(v(&bad, &a.credential), Some(WebAuthnError::Signature));
        // Wrong type and crossOrigin.
        let client = format!(
            r#"{{"type":"webauthn.create","challenge":"{}","origin":"{ORIGIN}"}}"#,
            base64url(&CHALLENGE)
        );
        let assertion = a.sign(good.authenticator_data.clone(), client.into_bytes());
        assert_eq!(
            v(&assertion, &a.credential),
            Some(WebAuthnError::ClientData)
        );
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}","crossOrigin":true}}"#,
            base64url(&CHALLENGE)
        );
        let assertion = a.sign(good.authenticator_data.clone(), client.into_bytes());
        assert_eq!(
            v(&assertion, &a.credential),
            Some(WebAuthnError::ClientData)
        );
        // Counter replay.
        let mut seen = a.credential.clone();
        seen.sign_count = 7;
        assert_eq!(
            v(&a.approve(&CHALLENGE, 7), &seen),
            Some(WebAuthnError::Counter)
        );
        assert_eq!(
            v(&a.approve(&CHALLENGE, 0), &seen),
            Some(WebAuthnError::Counter)
        );
        // Truncated data.
        let mut bad = a.approve(&CHALLENGE, 1);
        bad.authenticator_data.truncate(36);
        assert_eq!(
            v(&bad, &a.credential),
            Some(WebAuthnError::AuthenticatorData)
        );
    }

    #[test]
    fn quorum_needs_distinct_admins() {
        let ana1 = Authenticator::new("admin:ana", 1);
        let ana2 = Authenticator::new("admin:ana", 2);
        let bia = Authenticator::new("admin:bia", 3);
        let creds = vec![
            ana1.credential.clone(),
            ana2.credential.clone(),
            bia.credential.clone(),
        ];
        let q = |assertions: &[Assertion], need| {
            verify_quorum(&rp(), &creds, assertions, &CHALLENGE, need)
        };
        assert!(
            q(
                &[ana1.approve(&CHALLENGE, 1), bia.approve(&CHALLENGE, 1)],
                2
            )
            .is_ok()
        );
        // Two passkeys of the same admin are one approval.
        assert_eq!(
            q(
                &[ana1.approve(&CHALLENGE, 1), ana2.approve(&CHALLENGE, 1)],
                2
            )
            .err(),
            Some(WebAuthnError::Quorum { have: 1, need: 2 })
        );
        // The same credential twice.
        assert_eq!(
            q(
                &[ana1.approve(&CHALLENGE, 1), ana1.approve(&CHALLENGE, 2)],
                2
            )
            .err(),
            Some(WebAuthnError::Duplicate)
        );
        // One bad approval rejects the request even with enough good ones.
        let stranger = Authenticator::new("admin:eve", 9);
        assert_eq!(
            q(
                &[
                    ana1.approve(&CHALLENGE, 1),
                    bia.approve(&CHALLENGE, 1),
                    stranger.approve(&CHALLENGE, 1)
                ],
                2
            )
            .err(),
            Some(WebAuthnError::UnknownCredential)
        );
        // A quorum of 0 still needs one approval.
        assert_eq!(
            q(&[], 0).err(),
            Some(WebAuthnError::Quorum { have: 0, need: 1 })
        );
    }
}
