//! The messages the provider and the agent's broker exchange.
//!
//! This is the client side of the broker of plan 0006 slice A
//! (`sinete-agent`, `native/broker.rs`): length-prefixed JSON frames (a
//! four-byte big-endian length, then that many bytes of JSON, at most
//! [`MAX_FRAME_LEN`]), a request `{"type": "chain", ...}` or
//! `{"type": "sign", ...}`, one response frame. The digest and the signature
//! travel as unpadded base64url, the chain as standard base64. The types are
//! declared here, not shared with the agent, because the DLL must not depend
//! on it; `tests` below pin the JSON so that a change on either side shows.
//!
//! No debug output of these types holds a digest or a signature.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::scheme::Scheme;

/// The largest frame body either side accepts, as in the agent's codec.
pub const MAX_FRAME_LEN: usize = 64 * 1024;
/// The largest response frame the broker sends, in bytes. Only the answer to
/// a `chain` request can pass [`MAX_FRAME_LEN`]: its DER travels in Base64
/// and the Vault accepts chains of up to 256 KiB of DER.
pub const MAX_RESPONSE_FRAME_LEN: usize = 512 * 1024;

/// What the provider asks of the broker.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// The certificates that are installed and ready.
    List,
    /// The public chain of one certificate.
    Chain {
        /// The Vault's id; the key name in the certificate's provider
        /// information.
        certificate_id: String,
    },
    /// One signature over a digest.
    Sign {
        /// The Vault's id.
        certificate_id: String,
        /// The scheme.
        algorithm: Scheme,
        /// The digest, unpadded base64url.
        digest: String,
        /// Whether the caller forbids prompting for confirmation.
        #[serde(default)]
        silent: bool,
    },
}

impl Request {
    /// A signing request for `digest`.
    #[must_use]
    pub fn sign(certificate_id: &str, algorithm: Scheme, digest: &[u8], silent: bool) -> Self {
        Self::Sign {
            certificate_id: certificate_id.to_owned(),
            algorithm,
            digest: URL_SAFE_NO_PAD.encode(digest),
            silent,
        }
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List => f.write_str("List"),
            Self::Chain { certificate_id } => f
                .debug_struct("Chain")
                .field("certificate_id", certificate_id)
                .finish(),
            Self::Sign {
                certificate_id,
                algorithm,
                ..
            } => f
                .debug_struct("Sign")
                .field("certificate_id", certificate_id)
                .field("algorithm", algorithm)
                .field("digest", &"[redacted]")
                .finish(),
        }
    }
}

/// A certificate the broker offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    /// The Vault's id.
    pub id: String,
    /// The name the person sees.
    pub label: String,
}

/// Why the broker did not answer with what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// No session, or the certificate is not in the store.
    NotReady,
    /// The person said no, or did not answer.
    Declined,
    /// The caller forbids prompting and has no open confirmation window.
    SilentContext,
    /// The Vault decided no.
    Denied,
    /// The signature budget is spent.
    Budget,
    /// The Vault cannot answer now.
    Unavailable,
    /// The request was malformed.
    BadRequest,
    /// The Vault does not accept the session any more.
    SessionEnded,
}

/// What the broker answers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// Answer to [`Request::List`].
    Certificates {
        /// The certificates.
        certificates: Vec<Listed>,
    },
    /// Answer to [`Request::Chain`].
    Chain {
        /// The DER of the leaf, then the intermediates, each in standard
        /// base64.
        chain: Vec<String>,
    },
    /// Answer to [`Request::Sign`].
    Signature {
        /// The signature, unpadded base64url.
        signature: String,
    },
    /// The request failed.
    Error {
        /// Why.
        code: ErrorCode,
        /// A fixed text, never containing a secret.
        message: String,
    },
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificates { certificates } => f
                .debug_struct("Certificates")
                .field("certificates", certificates)
                .finish(),
            Self::Chain { chain } => f.debug_struct("Chain").field("len", &chain.len()).finish(),
            Self::Signature { .. } => f
                .debug_struct("Signature")
                .field("signature", &"[redacted]")
                .finish(),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
}

impl Response {
    /// The DER certificates of a [`Response::Chain`], decoded.
    #[must_use]
    pub fn chain_der(&self) -> Option<Vec<Vec<u8>>> {
        let Self::Chain { chain } = self else {
            return None;
        };
        chain.iter().map(|der| STANDARD.decode(der).ok()).collect()
    }

    /// The bytes of a [`Response::Signature`].
    #[must_use]
    pub fn signature_bytes(&self) -> Option<Vec<u8>> {
        let Self::Signature { signature } = self else {
            return None;
        };
        URL_SAFE_NO_PAD.decode(signature).ok()
    }
}

/// Why a frame could not be built or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// The body is longer than [`MAX_FRAME_LEN`].
    TooLarge,
    /// The body is not a valid message.
    Malformed,
}

/// The bytes to write for `request`: the length prefix and the JSON.
///
/// # Errors
///
/// [`FrameError::TooLarge`] when the JSON is over [`MAX_FRAME_LEN`] and
/// [`FrameError::Malformed`] if it cannot be serialized.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(request).map_err(|_| FrameError::Malformed)?;
    if body.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge);
    }
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge)?;
    let mut frame = Vec::with_capacity(body.len().saturating_add(4));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// The body length a four-byte prefix announces.
///
/// # Errors
///
/// [`FrameError::TooLarge`] when it is over [`MAX_FRAME_LEN`].
pub fn frame_len(prefix: [u8; 4]) -> Result<usize, FrameError> {
    let len = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| FrameError::TooLarge)?;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge);
    }
    Ok(len)
}

/// The body length a four-byte prefix of a response announces.
///
/// # Errors
///
/// [`FrameError::TooLarge`] when it is over [`MAX_RESPONSE_FRAME_LEN`].
pub fn response_frame_len(prefix: [u8; 4]) -> Result<usize, FrameError> {
    let len = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| FrameError::TooLarge)?;
    if len > MAX_RESPONSE_FRAME_LEN {
        return Err(FrameError::TooLarge);
    }
    Ok(len)
}

/// Reads a response from a frame body.
///
/// # Errors
///
/// [`FrameError::Malformed`] for anything that is not exactly one response.
pub fn decode_response(body: &[u8]) -> Result<Response, FrameError> {
    serde_json::from_slice(body).map_err(|_| FrameError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_have_the_json_the_broker_reads() {
        let digest = [0xfb_u8; 32];
        let sign = Request::sign("cert-1", Scheme::PssSha256, &digest, true);
        let json: serde_json::Value = serde_json::to_value(&sign).unwrap();
        assert_eq!(json["type"], "sign");
        assert_eq!(json["certificate_id"], "cert-1");
        assert_eq!(json["algorithm"], "rsa-pss-sha256");
        assert_eq!(json["silent"], true);
        // Unpadded base64url: 32 bytes are 43 characters, no '+', '/' or '='.
        let text = json["digest"].as_str().unwrap();
        assert_eq!(text.len(), 43);
        assert!(!text.contains(['+', '/', '=']));
        assert_eq!(URL_SAFE_NO_PAD.decode(text).unwrap(), digest);
        let chain = serde_json::to_value(Request::Chain {
            certificate_id: "cert-1".into(),
        })
        .unwrap();
        assert_eq!(chain["type"], "chain");
        assert_eq!(serde_json::to_value(Request::List).unwrap()["type"], "list");
    }

    #[test]
    fn responses_of_the_broker_are_read() {
        let chain: Response =
            serde_json::from_str(r#"{"type":"chain","chain":["AQID","BAUG"]}"#).unwrap();
        assert_eq!(chain.chain_der(), Some(vec![vec![1, 2, 3], vec![4, 5, 6]]));
        let signature: Response =
            serde_json::from_str(r#"{"type":"signature","signature":"AQID"}"#).unwrap();
        assert_eq!(signature.signature_bytes(), Some(vec![1, 2, 3]));
        let error: Response = serde_json::from_str(
            r#"{"type":"error","code":"session_ended","message":"the session ended; sign in again"}"#,
        )
        .unwrap();
        assert!(matches!(
            error,
            Response::Error {
                code: ErrorCode::SessionEnded,
                ..
            }
        ));
        assert_eq!(error.signature_bytes(), None);
        assert!(decode_response(br#"{"type":"signature","signature":"AQID","extra":1}"#).is_err());
        assert!(decode_response(b"{").is_err());
    }

    #[test]
    fn frames_are_length_prefixed_and_bounded() {
        let frame = encode_request(&Request::List).unwrap();
        let (prefix, body) = frame.split_at(4);
        let prefix: [u8; 4] = prefix.try_into().unwrap();
        assert_eq!(frame_len(prefix), Ok(body.len()));
        assert_eq!(body, br#"{"type":"list"}"#);
        assert_eq!(frame_len([0, 1, 0, 0]), Ok(65_536));
        assert_eq!(frame_len([0, 1, 0, 1]), Err(FrameError::TooLarge));
        assert_eq!(frame_len([0xff; 4]), Err(FrameError::TooLarge));
        // A response may be larger than a request: a long chain.
        assert_eq!(response_frame_len([0, 1, 0, 1]), Ok(65_537));
        assert_eq!(response_frame_len([0, 8, 0, 0]), Ok(MAX_RESPONSE_FRAME_LEN));
        assert_eq!(response_frame_len([0, 8, 0, 1]), Err(FrameError::TooLarge));
    }

    #[test]
    fn debug_output_holds_no_digest_and_no_signature() {
        let sign = Request::sign("cert-1", Scheme::Pkcs1Sha256, &[7_u8; 32], false);
        let text = format!("{sign:?}");
        assert!(!text.contains(&URL_SAFE_NO_PAD.encode([7_u8; 32])));
        assert!(text.contains("redacted"));
        let signature = Response::Signature {
            signature: "c2VjcmV0LXNpZ25hdHVyZQ".into(),
        };
        assert!(!format!("{signature:?}").contains("c2Vj"));
    }
}
