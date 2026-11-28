//! RFC 3161 time-stamping: request builder and response verifier.
//!
//! The console stamps every ledger checkpoint with a trusted time-stamping
//! authority (TSA). [`TimeStampRequest`] builds the DER request for a
//! SHA-256 digest with a fresh random nonce; [`verify_response`] checks what
//! the TSA sent back and [`verify_token`] re-checks a stored token later.
//!
//! A token is accepted only if all of the following hold:
//!
//! 1. The response status is `granted` or `grantedWithMods`.
//! 2. The token is a CMS `SignedData` whose encapsulated content type is
//!    `id-ct-TSTInfo`, with exactly one signer.
//! 3. The signer has signed attributes with `content-type = id-ct-TSTInfo`
//!    and a `message-digest` equal to the digest of the `TSTInfo` bytes.
//! 4. The signature over the signed attributes verifies (with aws-lc-rs)
//!    under the public key of a trusted signer certificate ([`TsaTrust`]):
//!    either one of the pinned certificates, or a certificate carried in the
//!    token that a configured issuer signed directly.
//! 5. That certificate has the `id-kp-timeStamping` extended key usage and
//!    was valid at the stamped time.
//! 6. `TSTInfo` has version 1, a SHA-256 message imprint equal to the
//!    expected digest, the expected nonce (on a fresh response) and, if
//!    configured, the expected policy.
//!
//! Supported signatures: ECDSA P-256/P-384 with SHA-256/384/512 and RSA
//! PKCS#1 v1.5 (2048 to 8192 bits) with SHA-256/384/512. RSA-PSS and SHA-1
//! are rejected. Revocation of the TSA certificate is not checked here.
//!
//! Parsing uses the `RustCrypto` `der`, `x509-cert` and `cms` crates; no
//! network is involved (the transport lives in `sinete-tasks`).

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::{Any, ObjectIdentifier as Oid, OctetString, SetOfVec, Uint};
use der::{Decode, Encode, Sequence, Tag, Tagged};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectKeyIdentifier};

const ID_SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const ID_CT_TST_INFO: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.4");
const ID_CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const ID_KP_TIME_STAMPING: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.8");

const ID_SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const ID_SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
const ID_SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");

const ID_EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
const ID_P256: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
const ID_P384: Oid = Oid::new_unwrap("1.3.132.0.34");
const ECDSA_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_SHA512: Oid = Oid::new_unwrap("1.2.840.10045.4.3.4");
const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
const RSA_SHA256: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
const RSA_SHA384: Oid = Oid::new_unwrap("1.2.840.113549.1.1.12");
const RSA_SHA512: Oid = Oid::new_unwrap("1.2.840.113549.1.1.13");

/// Why a time-stamp request or token was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TsaError {
    /// The system random number generator failed.
    #[error("random number generator failure")]
    Random,
    /// The bytes are not valid DER for the expected structure.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The TSA refused the request (`PKIStatus` other than granted).
    #[error("TSA rejected the request with status {0}")]
    Rejected(u8),
    /// The response has no token although the status says granted.
    #[error("TSA response has no token")]
    MissingToken,
    /// The token's structure is valid DER but not an RFC 3161 token.
    #[error("not an RFC 3161 token: {0}")]
    NotATimestamp(&'static str),
    /// The signed `message-digest` does not match the `TSTInfo` content.
    #[error("signed content digest mismatch")]
    ContentDigest,
    /// The token was not signed by a trusted TSA certificate.
    #[error("TSA signer is not trusted")]
    UntrustedSigner,
    /// The signer certificate lacks the time-stamping extended key usage.
    #[error("TSA certificate is not authorized for time-stamping")]
    NotTimestampingCert,
    /// The stamped time is outside the signer certificate's validity.
    #[error("stamped time outside the TSA certificate's validity")]
    CertificateNotValidAt,
    /// The signature does not verify.
    #[error("TSA signature does not verify")]
    BadSignature,
    /// An algorithm the verifier does not accept.
    #[error("unsupported algorithm {0}")]
    UnsupportedAlgorithm(String),
    /// The stamped digest is not the one we asked for.
    #[error("message imprint does not match")]
    ImprintMismatch,
    /// The nonce in the token is not the one we sent.
    #[error("nonce does not match")]
    NonceMismatch,
    /// The token's policy is not the configured one.
    #[error("TSA policy does not match")]
    PolicyMismatch,
}

fn malformed(what: &'static str) -> impl Fn(der::Error) -> TsaError {
    move |_| TsaError::Malformed(what)
}

/// `MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage }`.
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
pub struct MessageImprint {
    /// Digest algorithm.
    pub hash_algorithm: AlgorithmIdentifierOwned,
    /// The digest.
    pub hashed_message: OctetString,
}

/// `TimeStampReq` (RFC 3161 section 2.4.1).
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
pub struct TimeStampReq {
    /// Always 1.
    pub version: u8,
    /// What to stamp.
    pub message_imprint: MessageImprint,
    /// Requested policy.
    #[asn1(optional = "true")]
    pub req_policy: Option<Oid>,
    /// Anti-replay nonce.
    #[asn1(optional = "true")]
    pub nonce: Option<Uint>,
    /// Ask the TSA to include its certificate.
    #[asn1(default = "Default::default")]
    pub cert_req: bool,
    /// Extensions (never sent by Sinete).
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub extensions: Option<x509_cert::ext::Extensions>,
}

/// `PKIStatusInfo` (RFC 3161 section 2.4.2).
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
pub struct PkiStatusInfo {
    /// 0 granted, 1 grantedWithMods, 2 rejection, 3 waiting, 4/5 revocation.
    pub status: u8,
    /// Free text from the TSA (`PKIFreeText`), kept raw.
    #[asn1(optional = "true")]
    pub status_string: Option<Any>,
    /// Failure bits.
    #[asn1(optional = "true")]
    pub fail_info: Option<der::asn1::BitString>,
}

/// `TimeStampResp` (RFC 3161 section 2.4.2), with the token kept as raw DER.
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
pub struct TimeStampResp {
    /// Status.
    pub status: PkiStatusInfo,
    /// The token (a CMS `ContentInfo`).
    #[asn1(optional = "true")]
    pub time_stamp_token: Option<Any>,
}

/// `Accuracy` (RFC 3161 section 2.4.2).
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
pub struct Accuracy {
    /// Seconds.
    #[asn1(optional = "true")]
    pub seconds: Option<u64>,
    /// Milliseconds.
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub millis: Option<u16>,
    /// Microseconds.
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub micros: Option<u16>,
}

/// `TSTInfo` (RFC 3161 section 2.4.2). `genTime` is kept as raw
/// `GeneralizedTime` because TSAs commonly add fractional seconds, which
/// strict DER time types reject; [`GenTime::parse`] reads it.
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
pub struct TstInfo {
    /// Always 1.
    pub version: u8,
    /// The TSA policy under which the token was issued.
    pub policy: Oid,
    /// What was stamped.
    pub message_imprint: MessageImprint,
    /// Unique per token for this TSA.
    pub serial_number: Uint,
    /// The stamped time.
    pub gen_time: Any,
    /// Accuracy of `gen_time`.
    #[asn1(optional = "true")]
    pub accuracy: Option<Accuracy>,
    /// Ordering flag.
    #[asn1(default = "Default::default")]
    pub ordering: bool,
    /// The request's nonce, echoed.
    #[asn1(optional = "true")]
    pub nonce: Option<Uint>,
    /// The TSA's name.
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub tsa: Option<Any>,
    /// Extensions.
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub extensions: Option<x509_cert::ext::Extensions>,
}

/// A stamped time: seconds and nanoseconds since the Unix epoch (UTC).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GenTime {
    /// Seconds since 1970-01-01T00:00:00Z.
    pub unix_seconds: i64,
    /// Fraction of a second, in nanoseconds.
    pub nanos: u32,
}

impl GenTime {
    /// Parses a DER `GeneralizedTime` value `YYYYMMDDHHMMSS[.f+]Z`.
    ///
    /// # Errors
    ///
    /// [`TsaError::Malformed`] if the value is not of that form.
    pub fn parse(any: &Any) -> Result<Self, TsaError> {
        const BAD: TsaError = TsaError::Malformed("genTime");
        if any.tag() != Tag::GeneralizedTime {
            return Err(BAD);
        }
        let s = any.value();
        if s.len() < 15 || s.last() != Some(&b'Z') {
            return Err(BAD);
        }
        let num = |range: core::ops::Range<usize>| -> Result<i64, TsaError> {
            s[range].iter().try_fold(0i64, |acc, &c| {
                if c.is_ascii_digit() {
                    Ok(acc * 10 + i64::from(c - b'0'))
                } else {
                    Err(BAD)
                }
            })
        };
        let (year, month, day) = (num(0..4)?, num(4..6)?, num(6..8)?);
        let (hour, minute, second) = (num(8..10)?, num(10..12)?, num(12..14)?);
        if !(1..=12).contains(&month)
            || !(1..=days_in_month(year, month)).contains(&day)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(BAD);
        }
        let frac = &s[14..s.len() - 1];
        let nanos = match frac {
            [] => 0,
            [b'.', digits @ ..] if !digits.is_empty() && digits.len() <= 9 => {
                // DER forbids trailing zeros in the fraction.
                if digits.last() == Some(&b'0') {
                    return Err(BAD);
                }
                let mut n: u32 = 0;
                for (i, &c) in digits.iter().enumerate() {
                    if !c.is_ascii_digit() {
                        return Err(BAD);
                    }
                    n += u32::from(c - b'0') * 10u32.pow(8 - u32::try_from(i).map_err(|_| BAD)?);
                }
                n
            }
            _ => return Err(BAD),
        };
        let days = days_from_civil(year, month, day);
        Ok(Self {
            unix_seconds: days * 86_400 + hour * 3600 + minute * 60 + second,
            nanos,
        })
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A request ready to send, with the nonce needed to check the response.
#[derive(Clone, Debug)]
pub struct TimeStampRequest {
    imprint: [u8; 32],
    nonce: [u8; 8],
    policy: Option<Oid>,
}

impl TimeStampRequest {
    /// A request to stamp the SHA-256 digest `imprint`, with a fresh 63-bit
    /// random nonce and `certReq` set.
    ///
    /// # Errors
    ///
    /// [`TsaError::Random`] if the system random number generator fails.
    pub fn new(imprint: [u8; 32]) -> Result<Self, TsaError> {
        let mut nonce = [0u8; 8];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| TsaError::Random)?;
        // Positive and non-zero, so every TSA encodes it the same way.
        nonce[0] = (nonce[0] & 0x7f) | 0x40;
        Ok(Self {
            imprint,
            nonce,
            policy: None,
        })
    }

    /// Asks for a specific TSA policy.
    #[must_use]
    pub fn with_policy(mut self, policy: Oid) -> Self {
        self.policy = Some(policy);
        self
    }

    /// The nonce sent with this request.
    #[must_use]
    pub fn nonce(&self) -> &[u8; 8] {
        &self.nonce
    }

    /// The digest to be stamped.
    #[must_use]
    pub fn imprint(&self) -> &[u8; 32] {
        &self.imprint
    }

    /// The DER `TimeStampReq`, sent as `application/timestamp-query`.
    ///
    /// # Errors
    ///
    /// [`TsaError::Malformed`] if encoding fails (it cannot for valid input).
    pub fn to_der(&self) -> Result<Vec<u8>, TsaError> {
        TimeStampReq {
            version: 1,
            message_imprint: sha256_imprint(&self.imprint)?,
            req_policy: self.policy,
            nonce: Some(Uint::new(&self.nonce).map_err(malformed("nonce"))?),
            cert_req: true,
            extensions: None,
        }
        .to_der()
        .map_err(malformed("request"))
    }
}

fn sha256_imprint(digest: &[u8; 32]) -> Result<MessageImprint, TsaError> {
    Ok(MessageImprint {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: ID_SHA256,
            parameters: None,
        },
        hashed_message: OctetString::new(digest.as_slice()).map_err(malformed("imprint"))?,
    })
}

/// Which TSA certificates are trusted.
#[derive(Clone, Debug)]
pub struct TsaTrust {
    pinned: Vec<Certificate>,
    issuers: Vec<Certificate>,
    policy: Option<Oid>,
}

impl TsaTrust {
    /// Trust exactly these TSA signing certificates (DER). The token need
    /// not carry them.
    ///
    /// # Errors
    ///
    /// [`TsaError::Malformed`] if a certificate does not parse.
    pub fn pinned<'a>(certs: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, TsaError> {
        Ok(Self {
            pinned: parse_certs(certs)?,
            issuers: Vec::new(),
            policy: None,
        })
    }

    /// Trust any time-stamping certificate carried in the token and signed
    /// directly by one of these issuer certificates (DER). Intermediate
    /// CAs must be listed themselves; no path building is done.
    ///
    /// # Errors
    ///
    /// [`TsaError::Malformed`] if a certificate does not parse.
    pub fn issued_by<'a>(certs: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, TsaError> {
        Ok(Self {
            pinned: Vec::new(),
            issuers: parse_certs(certs)?,
            policy: None,
        })
    }

    /// Additionally requires tokens to carry this policy OID.
    #[must_use]
    pub fn with_policy(mut self, policy: Oid) -> Self {
        self.policy = Some(policy);
        self
    }
}

fn parse_certs<'a>(
    certs: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<Certificate>, TsaError> {
    certs
        .into_iter()
        .map(|der| Certificate::from_der(der).map_err(malformed("TSA certificate")))
        .collect()
}

/// A token that passed verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTimestamp {
    /// The token (CMS `ContentInfo`, DER), to store and re-verify later.
    pub token: Vec<u8>,
    /// The stamped time.
    pub gen_time: GenTime,
    /// The token serial number (big-endian, unsigned).
    pub serial: Vec<u8>,
    /// The TSA policy.
    pub policy: Oid,
}

/// Verifies a fresh `TimeStampResp` for `request`. Checks everything listed
/// in the [module docs](self), including the nonce.
///
/// # Errors
///
/// A [`TsaError`] describing the first check that failed.
pub fn verify_response(
    response: &[u8],
    request: &TimeStampRequest,
    trust: &TsaTrust,
) -> Result<VerifiedTimestamp, TsaError> {
    let resp = TimeStampResp::from_der(response).map_err(malformed("TimeStampResp"))?;
    if resp.status.status > 1 {
        return Err(TsaError::Rejected(resp.status.status));
    }
    let token = resp
        .time_stamp_token
        .ok_or(TsaError::MissingToken)?
        .to_der()
        .map_err(malformed("token"))?;
    verify_inner(&token, &request.imprint, Some(&request.nonce), trust)
}

/// Re-verifies a stored token for `imprint`, without a nonce.
///
/// # Errors
///
/// A [`TsaError`] describing the first check that failed.
pub fn verify_token(
    token: &[u8],
    imprint: &[u8; 32],
    trust: &TsaTrust,
) -> Result<VerifiedTimestamp, TsaError> {
    verify_inner(token, imprint, None, trust)
}

fn verify_inner(
    token: &[u8],
    imprint: &[u8; 32],
    nonce: Option<&[u8; 8]>,
    trust: &TsaTrust,
) -> Result<VerifiedTimestamp, TsaError> {
    let ci = ContentInfo::from_der(token).map_err(malformed("ContentInfo"))?;
    if ci.content_type != ID_SIGNED_DATA {
        return Err(TsaError::NotATimestamp("not SignedData"));
    }
    let sd: SignedData = ci.content.decode_as().map_err(malformed("SignedData"))?;
    if sd.encap_content_info.econtent_type != ID_CT_TST_INFO {
        return Err(TsaError::NotATimestamp("content is not TSTInfo"));
    }
    let econtent: OctetString = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(TsaError::NotATimestamp("no content"))?
        .decode_as()
        .map_err(malformed("eContent"))?;
    let tst_bytes = econtent.as_bytes();
    let tst = TstInfo::from_der(tst_bytes).map_err(malformed("TSTInfo"))?;

    let mut signers = sd.signer_infos.0.iter();
    let (Some(signer), None) = (signers.next(), signers.next()) else {
        return Err(TsaError::NotATimestamp("expected exactly one signer"));
    };

    let digest_alg = digest_algorithm(&signer.digest_alg.oid)?;
    let signed_attrs = check_signed_attributes(signer, digest_alg, tst_bytes)?;

    let embedded: Vec<&Certificate> = sd
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|c| match c {
            CertificateChoices::Certificate(cert) => Some(cert),
            CertificateChoices::Other(_) => None,
        })
        .collect();
    let cert = find_signer_cert(&signer.sid, trust, &embedded)?;

    verify_signature(
        cert.tbs_certificate().subject_public_key_info(),
        &signer.signature_algorithm.oid,
        Some(&signer.digest_alg.oid),
        &signed_attrs,
        signer.signature.as_bytes(),
    )?;

    match cert
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(malformed("extended key usage"))?
    {
        Some((_, eku)) if eku.0.contains(&ID_KP_TIME_STAMPING) => {}
        _ => return Err(TsaError::NotTimestampingCert),
    }

    let gen_time = GenTime::parse(&tst.gen_time)?;
    let validity = cert.tbs_certificate().validity();
    let to_secs = |t: &x509_cert::time::Time| -> i64 {
        i64::try_from(t.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
    };
    if gen_time.unix_seconds < to_secs(&validity.not_before)
        || gen_time.unix_seconds > to_secs(&validity.not_after)
    {
        return Err(TsaError::CertificateNotValidAt);
    }

    if tst.version != 1 {
        return Err(TsaError::NotATimestamp("TSTInfo version"));
    }
    if tst.message_imprint.hash_algorithm.oid != ID_SHA256
        || tst.message_imprint.hashed_message.as_bytes() != imprint.as_slice()
    {
        return Err(TsaError::ImprintMismatch);
    }
    if let Some(expected) = nonce {
        let got = tst.nonce.as_ref().ok_or(TsaError::NonceMismatch)?;
        if got.as_bytes() != strip_zeros(expected) {
            return Err(TsaError::NonceMismatch);
        }
    }
    if let Some(policy) = &trust.policy
        && *policy != tst.policy
    {
        return Err(TsaError::PolicyMismatch);
    }

    Ok(VerifiedTimestamp {
        token: token.to_vec(),
        gen_time,
        serial: tst.serial_number.as_bytes().to_vec(),
        policy: tst.policy,
    })
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[i..]
}

fn digest_algorithm(oid: &Oid) -> Result<&'static digest::Algorithm, TsaError> {
    match *oid {
        ID_SHA256 => Ok(&digest::SHA256),
        ID_SHA384 => Ok(&digest::SHA384),
        ID_SHA512 => Ok(&digest::SHA512),
        other => Err(TsaError::UnsupportedAlgorithm(other.to_string())),
    }
}

/// Checks `content-type` and `message-digest` and returns the DER of the
/// signed attributes as a `SET OF`, which is what the signature covers.
fn check_signed_attributes(
    signer: &SignerInfo,
    alg: &'static digest::Algorithm,
    content: &[u8],
) -> Result<Vec<u8>, TsaError> {
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or(TsaError::NotATimestamp("no signed attributes"))?;
    let single = |oid: Oid| -> Result<&Any, TsaError> {
        let mut found = attrs.iter().filter(|a| a.oid == oid);
        match (found.next(), found.next()) {
            (Some(a), None) if a.values.len() == 1 => a
                .values
                .iter()
                .next()
                .ok_or(TsaError::NotATimestamp("empty attribute")),
            _ => Err(TsaError::NotATimestamp(
                "signed attribute missing or repeated",
            )),
        }
    };
    let ct: Oid = single(ID_CONTENT_TYPE)?
        .decode_as()
        .map_err(malformed("content-type"))?;
    if ct != ID_CT_TST_INFO {
        return Err(TsaError::NotATimestamp("signed content-type"));
    }
    let md: OctetString = single(ID_MESSAGE_DIGEST)?
        .decode_as()
        .map_err(malformed("message-digest"))?;
    if md.as_bytes() != digest::digest(alg, content).as_ref() {
        return Err(TsaError::ContentDigest);
    }
    let set: &SetOfVec<x509_cert::attr::Attribute> = attrs;
    set.to_der().map_err(malformed("signed attributes"))
}

fn find_signer_cert<'a>(
    sid: &SignerIdentifier,
    trust: &'a TsaTrust,
    embedded: &[&'a Certificate],
) -> Result<&'a Certificate, TsaError> {
    if let Some(cert) = trust.pinned.iter().find(|c| matches_sid(c, sid)) {
        return Ok(cert);
    }
    for cert in embedded.iter().copied().filter(|c| matches_sid(c, sid)) {
        for issuer in &trust.issuers {
            if issuer.tbs_certificate().subject() == cert.tbs_certificate().issuer()
                && verify_cert_signature(cert, issuer).is_ok()
            {
                return Ok(cert);
            }
        }
    }
    Err(TsaError::UntrustedSigner)
}

fn matches_sid(cert: &Certificate, sid: &SignerIdentifier) -> bool {
    let tbs = cert.tbs_certificate();
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            ias.issuer == *tbs.issuer() && ias.serial_number == *tbs.serial_number()
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => matches!(
            tbs.get_extension::<SubjectKeyIdentifier>(),
            Ok(Some((_, own))) if own == *ski
        ),
    }
}

fn verify_cert_signature(cert: &Certificate, issuer: &Certificate) -> Result<(), TsaError> {
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(malformed("tbsCertificate"))?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or(TsaError::Malformed("certificate signature"))?;
    verify_signature(
        issuer.tbs_certificate().subject_public_key_info(),
        &cert.signature_algorithm().oid,
        None,
        &tbs,
        sig,
    )
}

/// Verifies `sig` over `msg` with the key in `spki`, choosing the aws-lc-rs
/// algorithm from the signature OID (or, for bare `ecPublicKey` and
/// `rsaEncryption` OIDs as some TSAs send, from `digest_hint`).
fn verify_signature(
    spki: &spki::SubjectPublicKeyInfoOwned,
    sig_alg: &Oid,
    digest_hint: Option<&Oid>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), TsaError> {
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or(TsaError::Malformed("public key"))?;
    let hash = match (*sig_alg, digest_hint) {
        (ECDSA_SHA256 | RSA_SHA256, _) => ID_SHA256,
        (ECDSA_SHA384 | RSA_SHA384, _) => ID_SHA384,
        (ECDSA_SHA512 | RSA_SHA512, _) => ID_SHA512,
        (ID_EC_PUBLIC_KEY | RSA_ENCRYPTION, Some(d)) => *d,
        (other, _) => return Err(TsaError::UnsupportedAlgorithm(other.to_string())),
    };
    let is_ec = matches!(
        *sig_alg,
        ECDSA_SHA256 | ECDSA_SHA384 | ECDSA_SHA512 | ID_EC_PUBLIC_KEY
    );
    let alg: &'static dyn VerificationAlgorithm = if is_ec {
        if spki.algorithm.oid != ID_EC_PUBLIC_KEY {
            return Err(TsaError::BadSignature);
        }
        let curve: Oid = spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or(TsaError::Malformed("curve"))?
            .decode_as()
            .map_err(malformed("curve"))?;
        match (curve, hash) {
            (ID_P256, ID_SHA256) => &signature::ECDSA_P256_SHA256_ASN1,
            (ID_P256, ID_SHA384) => &signature::ECDSA_P256_SHA384_ASN1,
            (ID_P256, ID_SHA512) => &signature::ECDSA_P256_SHA512_ASN1,
            (ID_P384, ID_SHA256) => &signature::ECDSA_P384_SHA256_ASN1,
            (ID_P384, ID_SHA384) => &signature::ECDSA_P384_SHA384_ASN1,
            (ID_P384, ID_SHA512) => &signature::ECDSA_P384_SHA512_ASN1,
            (c, _) => return Err(TsaError::UnsupportedAlgorithm(c.to_string())),
        }
    } else {
        if spki.algorithm.oid != RSA_ENCRYPTION {
            return Err(TsaError::BadSignature);
        }
        match hash {
            ID_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            ID_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            ID_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            h => return Err(TsaError::UnsupportedAlgorithm(h.to_string())),
        }
    };
    UnparsedPublicKey::new(alg, key)
        .verify(msg, sig)
        .map_err(|_| TsaError::BadSignature)
}

#[cfg(test)]
pub(crate) mod tests {
    //! Tests build tokens by hand with a locally generated TSA key, so every
    //! field can be tampered with independently.

    use super::*;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
    use cms::cert::IssuerAndSerialNumber;
    use cms::content_info::CmsVersion;
    use cms::signed_data::{CertificateSet, EncapsulatedContentInfo, SignerInfos};
    use der::asn1::OctetString;
    use rcgen::{
        CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };

    pub(crate) struct Tsa {
        pub(crate) cert_der: Vec<u8>,
        pub(crate) ca_der: Vec<u8>,
        key: EcdsaKeyPair,
        cert: Certificate,
    }

    pub(crate) fn tsa_with(eku: bool) -> Tsa {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Test TSA Root");
        ca_params.distinguished_name = dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Test TSA");
        params.distinguished_name = dn;
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        if eku {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::TimeStamping];
        }
        let cert = params.signed_by(&key, &issuer).unwrap();
        let cert_der = cert.der().to_vec();
        Tsa {
            cert: Certificate::from_der(&cert_der).unwrap(),
            cert_der,
            ca_der: ca_cert.der().to_vec(),
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key.serialize_der())
                .unwrap(),
        }
    }

    pub(crate) fn tsa() -> Tsa {
        tsa_with(true)
    }

    /// Knobs to produce broken tokens.
    #[derive(Default)]
    #[allow(clippy::struct_excessive_bools)]
    pub(crate) struct Forge {
        pub(crate) imprint: Option<[u8; 32]>,
        pub(crate) nonce: Option<Vec<u8>>,
        pub(crate) wrong_md: bool,
        pub(crate) flip_signature: bool,
        pub(crate) flip_content_after_signing: bool,
        pub(crate) gen_time: Option<&'static str>,
        pub(crate) status: u8,
        pub(crate) omit_cert: bool,
    }

    impl Tsa {
        pub(crate) fn respond(&self, req: &TimeStampRequest, f: &Forge) -> Vec<u8> {
            let imprint = f.imprint.unwrap_or(*req.imprint());
            let nonce = f.nonce.clone().unwrap_or_else(|| req.nonce().to_vec());
            let token = self.token(&imprint, Some(&nonce), f);
            let token = if f.status > 1 {
                None
            } else {
                Some(Any::from_der(&token).unwrap())
            };
            TimeStampResp {
                status: PkiStatusInfo {
                    status: f.status,
                    status_string: None,
                    fail_info: None,
                },
                time_stamp_token: token,
            }
            .to_der()
            .unwrap()
        }

        pub(crate) fn token(&self, imprint: &[u8; 32], nonce: Option<&[u8]>, f: &Forge) -> Vec<u8> {
            let gen_str = f.gen_time.unwrap_or("20261128120000.5Z");
            let tst = TstInfo {
                version: 1,
                policy: Oid::new_unwrap("1.3.6.1.4.1.99999.1"),
                message_imprint: sha256_imprint(imprint).unwrap(),
                serial_number: Uint::new(&[0x01, 0x23]).unwrap(),
                gen_time: Any::new(Tag::GeneralizedTime, gen_str.as_bytes()).unwrap(),
                accuracy: Some(Accuracy {
                    seconds: Some(1),
                    millis: None,
                    micros: None,
                }),
                ordering: false,
                nonce: nonce.map(|n| Uint::new(n).unwrap()),
                tsa: None,
                extensions: None,
            };
            let mut tst_der = tst.to_der().unwrap();
            let mut md = digest::digest(&digest::SHA256, &tst_der).as_ref().to_vec();
            if f.wrong_md {
                md[0] ^= 1;
            }
            let attr = |oid: Oid, value: Any| x509_cert::attr::Attribute {
                oid,
                values: SetOfVec::try_from(vec![value]).unwrap(),
            };
            let attrs = SetOfVec::try_from(vec![
                attr(ID_CONTENT_TYPE, Any::encode_from(&ID_CT_TST_INFO).unwrap()),
                attr(
                    ID_MESSAGE_DIGEST,
                    Any::encode_from(&OctetString::new(md).unwrap()).unwrap(),
                ),
            ])
            .unwrap();
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let mut sig = self
                .key
                .sign(&rng, &attrs.to_der().unwrap())
                .unwrap()
                .as_ref()
                .to_vec();
            if f.flip_signature {
                let last = sig.len() - 1;
                sig[last] ^= 1;
            }
            if f.flip_content_after_signing {
                let last = tst_der.len() - 1;
                tst_der[last] ^= 1;
            }
            let tbs = self.cert.tbs_certificate();
            let signer = SignerInfo {
                version: CmsVersion::V1,
                sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                    issuer: tbs.issuer().clone(),
                    serial_number: tbs.serial_number().clone(),
                }),
                digest_alg: AlgorithmIdentifierOwned {
                    oid: ID_SHA256,
                    parameters: None,
                },
                signed_attrs: Some(attrs),
                signature_algorithm: AlgorithmIdentifierOwned {
                    oid: ECDSA_SHA256,
                    parameters: None,
                },
                signature: OctetString::new(sig).unwrap(),
                unsigned_attrs: None,
            };
            let certificates = if f.omit_cert {
                None
            } else {
                Some(
                    CertificateSet::try_from(vec![CertificateChoices::Certificate(
                        self.cert.clone(),
                    )])
                    .unwrap(),
                )
            };
            let sd = SignedData {
                version: CmsVersion::V3,
                digest_algorithms: SetOfVec::try_from(vec![AlgorithmIdentifierOwned {
                    oid: ID_SHA256,
                    parameters: None,
                }])
                .unwrap(),
                encap_content_info: EncapsulatedContentInfo {
                    econtent_type: ID_CT_TST_INFO,
                    econtent: Some(Any::encode_from(&OctetString::new(tst_der).unwrap()).unwrap()),
                },
                certificates,
                crls: None,
                signer_infos: SignerInfos::try_from(vec![signer]).unwrap(),
            };
            ContentInfo {
                content_type: ID_SIGNED_DATA,
                content: Any::encode_from(&sd).unwrap(),
            }
            .to_der()
            .unwrap()
        }
    }

    fn setup() -> (Tsa, TimeStampRequest, TsaTrust) {
        let tsa = tsa();
        let req = TimeStampRequest::new([7; 32]).unwrap();
        let trust = TsaTrust::pinned([tsa.cert_der.as_slice()]).unwrap();
        (tsa, req, trust)
    }

    #[test]
    fn request_encodes_imprint_nonce_and_cert_req() {
        let req = TimeStampRequest::new([9; 32]).unwrap();
        let parsed = TimeStampReq::from_der(&req.to_der().unwrap()).unwrap();
        assert_eq!(parsed.version, 1);
        assert!(parsed.cert_req);
        assert_eq!(parsed.message_imprint.hash_algorithm.oid, ID_SHA256);
        assert_eq!(parsed.message_imprint.hashed_message.as_bytes(), &[9; 32]);
        assert_eq!(parsed.nonce.unwrap().as_bytes(), req.nonce());
        let other = TimeStampRequest::new([9; 32]).unwrap();
        assert_ne!(req.nonce(), other.nonce());
    }

    #[test]
    fn valid_response_verifies_and_token_reverifies() {
        let (tsa, req, trust) = setup();
        let resp = tsa.respond(&req, &Forge::default());
        let v = verify_response(&resp, &req, &trust).unwrap();
        assert_eq!(v.serial, vec![0x01, 0x23]);
        assert_eq!(v.gen_time.nanos, 500_000_000);
        assert_eq!(verify_token(&v.token, &[7; 32], &trust).unwrap(), v);
    }

    #[test]
    fn issuer_trust_accepts_embedded_certificate() {
        let (tsa, req, _) = setup();
        let trust = TsaTrust::issued_by([tsa.ca_der.as_slice()]).unwrap();
        let resp = tsa.respond(&req, &Forge::default());
        assert!(verify_response(&resp, &req, &trust).is_ok());
        // Without the embedded certificate there is nothing to chain.
        let resp = tsa.respond(
            &req,
            &Forge {
                omit_cert: true,
                ..Forge::default()
            },
        );
        assert_eq!(
            verify_response(&resp, &req, &trust),
            Err(TsaError::UntrustedSigner)
        );
        // An unrelated CA does not vouch for it.
        let other = super::tests::tsa();
        let trust = TsaTrust::issued_by([other.ca_der.as_slice()]).unwrap();
        let resp = tsa.respond(&req, &Forge::default());
        assert_eq!(
            verify_response(&resp, &req, &trust),
            Err(TsaError::UntrustedSigner)
        );
    }

    #[test]
    fn tampering_is_rejected() {
        let (tsa, req, trust) = setup();
        let cases: Vec<(Forge, TsaError)> = vec![
            (
                Forge {
                    imprint: Some([8; 32]),
                    ..Forge::default()
                },
                TsaError::ImprintMismatch,
            ),
            (
                Forge {
                    nonce: Some(vec![0x41; 8]),
                    ..Forge::default()
                },
                TsaError::NonceMismatch,
            ),
            (
                Forge {
                    wrong_md: true,
                    ..Forge::default()
                },
                TsaError::ContentDigest,
            ),
            (
                Forge {
                    flip_signature: true,
                    ..Forge::default()
                },
                TsaError::BadSignature,
            ),
            (
                Forge {
                    status: 2,
                    ..Forge::default()
                },
                TsaError::Rejected(2),
            ),
            (
                Forge {
                    gen_time: Some("20990101000000Z"),
                    ..Forge::default()
                },
                TsaError::CertificateNotValidAt,
            ),
            (
                Forge {
                    gen_time: Some("20261128120000.50Z"),
                    ..Forge::default()
                },
                TsaError::Malformed("genTime"),
            ),
        ];
        for (forge, expected) in cases {
            let resp = tsa.respond(&req, &forge);
            assert_eq!(verify_response(&resp, &req, &trust), Err(expected));
        }
        let resp = tsa.respond(
            &req,
            &Forge {
                flip_content_after_signing: true,
                ..Forge::default()
            },
        );
        assert!(verify_response(&resp, &req, &trust).is_err());
    }

    #[test]
    fn wrong_tsa_and_missing_eku_are_rejected() {
        let (tsa, req, _) = setup();
        let other = super::tests::tsa();
        let trust = TsaTrust::pinned([other.cert_der.as_slice()]).unwrap();
        let resp = tsa.respond(&req, &Forge::default());
        assert_eq!(
            verify_response(&resp, &req, &trust),
            Err(TsaError::UntrustedSigner)
        );

        let no_eku = tsa_with(false);
        let trust = TsaTrust::pinned([no_eku.cert_der.as_slice()]).unwrap();
        let resp = no_eku.respond(&req, &Forge::default());
        assert_eq!(
            verify_response(&resp, &req, &trust),
            Err(TsaError::NotTimestampingCert)
        );
    }

    #[test]
    fn policy_is_enforced_when_configured() {
        let (tsa, req, trust) = setup();
        let resp = tsa.respond(&req, &Forge::default());
        let ok = trust
            .clone()
            .with_policy(Oid::new_unwrap("1.3.6.1.4.1.99999.1"));
        assert!(verify_response(&resp, &req, &ok).is_ok());
        let bad = trust.with_policy(Oid::new_unwrap("1.3.6.1.4.1.99999.2"));
        assert_eq!(
            verify_response(&resp, &req, &bad),
            Err(TsaError::PolicyMismatch)
        );
    }

    #[test]
    fn garbage_is_malformed() {
        let (_, req, trust) = setup();
        assert!(matches!(
            verify_response(b"\x30\x03\x02\x01", &req, &trust),
            Err(TsaError::Malformed(_))
        ));
        assert!(verify_token(&[], &[0; 32], &trust).is_err());
    }

    #[test]
    fn gen_time_parsing() {
        let t = |s: &str| GenTime::parse(&Any::new(Tag::GeneralizedTime, s.as_bytes()).unwrap());
        assert_eq!(
            t("19700101000000Z"),
            Ok(GenTime {
                unix_seconds: 0,
                nanos: 0
            })
        );
        assert_eq!(t("20000301000000Z").unwrap().unix_seconds, 951_868_800);
        assert_eq!(t("20240229235959.123Z").unwrap().nanos, 123_000_000);
        assert!(t("20230229000000Z").is_err());
        assert!(t("20240101000000").is_err());
        assert!(t("2024010100000aZ").is_err());
        assert!(t("20240101000000.Z").is_err());
    }
}
