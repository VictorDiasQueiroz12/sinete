//! AWS Signature Version 4 (header-based), as used by S3.
//!
//! Implements exactly what the uploader needs: signing a request whose
//! payload SHA-256 is known, with the `Authorization` header. Every request
//! header present when [`sign`] is called is signed (callers add only the
//! headers they mean to send). [`verify`] recomputes a signature from the
//! receiving side; the tests' fake S3 uses it.
//!
//! Checked against the examples in the S3 API reference ("Signature
//! Calculations for the Authorization Header", examplebucket,
//! 2013-05-24).

use std::fmt;

use aws_lc_rs::{digest, hmac};
use http::{HeaderMap, HeaderValue, Method, Uri};
use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;
use time::macros::format_description;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// SHA-256 of the empty payload, hex.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Why signing or verification failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SigV4Error {
    /// A header value cannot be used (not visible ASCII).
    #[error("header {0} cannot be signed")]
    BadHeader(String),
    /// The `Authorization` header is missing or malformed.
    #[error("missing or malformed authorization")]
    Malformed,
    /// The signature does not match.
    #[error("signature mismatch")]
    Mismatch,
}

/// AWS credentials. The secret and session token are never printed.
#[derive(Clone)]
pub struct Credentials {
    /// Access key id (not secret).
    pub access_key_id: String,
    /// Secret access key.
    pub secret_access_key: SecretString,
    /// Session token, for temporary credentials.
    pub session_token: Option<SecretString>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

/// SHA-256, hex.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

/// `SigV4` URI encoding: everything but `A-Z a-z 0-9 - _ . ~` is
/// percent-encoded (uppercase hex); `/` is kept when `keep_slash`.
#[must_use]
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/')
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEXU[usize::from(b >> 4)] as char);
            out.push(HEXU[usize::from(b & 0x0f)] as char);
        }
    }
    out
}

const HEXU: &[u8; 16] = b"0123456789ABCDEF";

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        // `+` stays literal: S3 paths and our queries never use it for space.
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn canonical_query(query: Option<&str>) -> String {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return String::new();
    };
    let mut pairs: Vec<(String, String)> = q
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (
                uri_encode(&percent_decode(k), false),
                uri_encode(&percent_decode(v), false),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Header names (lowercase, sorted) and the canonical header block.
fn canonical_headers(
    headers: &HeaderMap,
    only: Option<&[&str]>,
) -> Result<(String, String), SigV4Error> {
    let mut names: Vec<String> = headers
        .keys()
        .map(|k| k.as_str().to_ascii_lowercase())
        .filter(|k| only.is_none_or(|o| o.contains(&k.as_str())))
        .collect();
    names.sort();
    names.dedup();
    let mut block = String::new();
    for name in &names {
        let mut values = Vec::new();
        for v in headers.get_all(name.as_str()) {
            let v = v
                .to_str()
                .map_err(|_| SigV4Error::BadHeader(name.clone()))?;
            values.push(v.split_whitespace().collect::<Vec<_>>().join(" "));
        }
        block.push_str(name);
        block.push(':');
        block.push_str(&values.join(","));
        block.push('\n');
    }
    Ok((names.join(";"), block))
}

fn canonical_request(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    only: Option<&[&str]>,
    payload_sha256: &str,
) -> Result<(String, String), SigV4Error> {
    let path = uri_encode(&percent_decode(uri.path()), true);
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };
    let (signed, block) = canonical_headers(headers, only)?;
    let creq = format!(
        "{method}\n{path}\n{}\n{block}\n{signed}\n{payload_sha256}",
        canonical_query(uri.query())
    );
    Ok((signed, creq))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
}

fn signature(
    secret: &SecretString,
    date: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    creq: &str,
) -> String {
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(creq.as_bytes())
    );
    let k_secret = zeroize::Zeroizing::new(format!("AWS4{}", secret.expose_secret()));
    let k_date = hmac_sha256(k_secret.as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(k_date.as_ref(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), service.as_bytes());
    let k_signing = hmac_sha256(k_service.as_ref(), b"aws4_request");
    hex(hmac_sha256(k_signing.as_ref(), sts.as_bytes()).as_ref())
}

fn amz_dates(now: OffsetDateTime) -> (String, String) {
    let now = now.to_offset(time::UtcOffset::UTC);
    let long = now
        .format(format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .unwrap_or_default();
    let short = long.get(..8).unwrap_or_default().to_owned();
    (short, long)
}

/// Signs a request in place: sets `x-amz-date`, `x-amz-content-sha256`,
/// `x-amz-security-token` (if any) and `Authorization`, signing every
/// header present (`host` must be set).
///
/// # Errors
///
/// [`SigV4Error::BadHeader`] if a header value is not visible ASCII.
#[allow(clippy::too_many_arguments)]
pub fn sign(
    method: &Method,
    uri: &Uri,
    headers: &mut HeaderMap,
    payload_sha256: &str,
    creds: &Credentials,
    region: &str,
    service: &str,
    now: OffsetDateTime,
) -> Result<(), SigV4Error> {
    let (date, amz_date) = amz_dates(now);
    let hv = |s: &str, name: &str| {
        HeaderValue::from_str(s).map_err(|_| SigV4Error::BadHeader(name.to_owned()))
    };
    headers.insert("x-amz-date", hv(&amz_date, "x-amz-date")?);
    headers.insert(
        "x-amz-content-sha256",
        hv(payload_sha256, "x-amz-content-sha256")?,
    );
    if let Some(token) = &creds.session_token {
        let mut v = hv(token.expose_secret(), "x-amz-security-token")?;
        v.set_sensitive(true);
        headers.insert("x-amz-security-token", v);
    }
    headers.remove(http::header::AUTHORIZATION);
    let (signed, creq) = canonical_request(method, uri, headers, None, payload_sha256)?;
    let sig = signature(
        &creds.secret_access_key,
        &date,
        &amz_date,
        region,
        service,
        &creq,
    );
    let mut auth = hv(
        &format!(
            "{ALGORITHM} Credential={}/{date}/{region}/{service}/aws4_request, \
             SignedHeaders={signed}, Signature={sig}",
            creds.access_key_id
        ),
        "authorization",
    )?;
    auth.set_sensitive(true);
    headers.insert(http::header::AUTHORIZATION, auth);
    Ok(())
}

/// What [`verify`] found in a valid `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The access key id.
    pub access_key_id: String,
    /// The signed header names.
    pub signed_headers: Vec<String>,
}

/// Verifies a received request's signature with `secret` (receiver side).
/// The payload hash is taken from `x-amz-content-sha256`; checking that it
/// matches the body is the caller's job.
///
/// # Errors
///
/// [`SigV4Error::Malformed`] or [`SigV4Error::Mismatch`].
pub fn verify(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    secret: &SecretString,
) -> Result<Verified, SigV4Error> {
    let auth = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(SigV4Error::Malformed)?;
    let rest = auth
        .strip_prefix(ALGORITHM)
        .and_then(|r| r.strip_prefix(' '))
        .ok_or(SigV4Error::Malformed)?;
    let mut credential = None;
    let mut signed = None;
    let mut sig = None;
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=').ok_or(SigV4Error::Malformed)?;
        match k {
            "Credential" => credential = Some(v),
            "SignedHeaders" => signed = Some(v),
            "Signature" => sig = Some(v),
            _ => return Err(SigV4Error::Malformed),
        }
    }
    let (credential, signed, sig) = (
        credential.ok_or(SigV4Error::Malformed)?,
        signed.ok_or(SigV4Error::Malformed)?,
        sig.ok_or(SigV4Error::Malformed)?,
    );
    let parts: Vec<&str> = credential.split('/').collect();
    let [akid, date, region, service, "aws4_request"] = parts[..] else {
        return Err(SigV4Error::Malformed);
    };
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or(SigV4Error::Malformed)?;
    if !amz_date.starts_with(date) {
        return Err(SigV4Error::Malformed);
    }
    let payload = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .ok_or(SigV4Error::Malformed)?;
    let names: Vec<&str> = signed.split(';').collect();
    if !names.contains(&"host") || names.iter().any(|n| !headers.contains_key(*n)) {
        return Err(SigV4Error::Malformed);
    }
    let (_, creq) = canonical_request(method, uri, headers, Some(&names), payload)?;
    let expected = signature(secret, date, amz_date, region, service, &creq);
    if aws_lc_rs::constant_time::verify_slices_are_equal(expected.as_bytes(), sig.as_bytes())
        .is_err()
    {
        return Err(SigV4Error::Mismatch);
    }
    Ok(Verified {
        access_key_id: akid.to_owned(),
        signed_headers: names.into_iter().map(str::to_owned).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The credentials used throughout the AWS documentation examples.
    fn creds() -> Credentials {
        Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: SecretString::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            session_token: None,
        }
    }

    fn may24() -> OffsetDateTime {
        time::macros::datetime!(2013-05-24 00:00:00 UTC)
    }

    fn signed(method: &Method, uri: &str, extra: &[(&str, &str)], payload: &str) -> HeaderMap {
        let uri: Uri = uri.parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "host",
            HeaderValue::from_static("examplebucket.s3.amazonaws.com"),
        );
        for (k, v) in extra {
            h.insert(
                http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        sign(
            method,
            &uri,
            &mut h,
            payload,
            &creds(),
            "us-east-1",
            "s3",
            may24(),
        )
        .unwrap();
        h
    }

    fn sig_of(h: &HeaderMap) -> String {
        let a = h.get("authorization").unwrap().to_str().unwrap();
        a.rsplit("Signature=").next().unwrap().to_owned()
    }

    #[test]
    fn aws_example_get_object() {
        let h = signed(
            &Method::GET,
            "/test.txt",
            &[("range", "bytes=0-9")],
            EMPTY_SHA256,
        );
        assert_eq!(
            h.get("authorization").unwrap(),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn aws_example_put_object() {
        let payload = sha256_hex(b"Welcome to Amazon S3.");
        assert_eq!(
            payload,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let h = signed(
            &Method::PUT,
            "/test$file.text",
            &[
                ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
            &payload,
        );
        assert_eq!(
            sig_of(&h),
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );
    }

    #[test]
    fn aws_example_get_bucket_lifecycle() {
        let h = signed(&Method::GET, "/?lifecycle", &[], EMPTY_SHA256);
        assert_eq!(
            sig_of(&h),
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        );
    }

    #[test]
    fn aws_example_list_objects() {
        let h = signed(&Method::GET, "/?max-keys=2&prefix=J", &[], EMPTY_SHA256);
        assert_eq!(
            sig_of(&h),
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        );
    }

    #[test]
    fn verify_accepts_own_signatures_and_detects_tampering() {
        let uri: Uri = "/bucket/a%20b?object-lock".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("s3.example"));
        h.insert(
            "x-amz-object-lock-mode",
            HeaderValue::from_static("COMPLIANCE"),
        );
        sign(
            &Method::PUT,
            &uri,
            &mut h,
            EMPTY_SHA256,
            &creds(),
            "sa-east-1",
            "s3",
            may24(),
        )
        .unwrap();
        let secret = creds().secret_access_key;
        let v = verify(&Method::PUT, &uri, &h, &secret).unwrap();
        assert_eq!(v.access_key_id, "AKIAIOSFODNN7EXAMPLE");

        assert_eq!(
            verify(&Method::GET, &uri, &h, &secret),
            Err(SigV4Error::Mismatch)
        );
        let mut t = h.clone();
        t.insert(
            "x-amz-object-lock-mode",
            HeaderValue::from_static("GOVERNANCE"),
        );
        assert_eq!(
            verify(&Method::PUT, &uri, &t, &secret),
            Err(SigV4Error::Mismatch)
        );
        let other: Uri = "/bucket/a%20c?object-lock".parse().unwrap();
        assert_eq!(
            verify(&Method::PUT, &other, &h, &secret),
            Err(SigV4Error::Mismatch)
        );
        let wrong = SecretString::from("nope");
        assert_eq!(
            verify(&Method::PUT, &uri, &h, &wrong),
            Err(SigV4Error::Mismatch)
        );
        let mut t = h.clone();
        t.remove("authorization");
        assert_eq!(
            verify(&Method::PUT, &uri, &t, &secret),
            Err(SigV4Error::Malformed)
        );
    }

    #[test]
    fn session_token_is_signed_and_secrets_are_not_printed() {
        let mut c = creds();
        c.session_token = Some(SecretString::from("TOKEN123"));
        let uri: Uri = "/k".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("s3.example"));
        sign(
            &Method::GET,
            &uri,
            &mut h,
            EMPTY_SHA256,
            &c,
            "us-east-1",
            "s3",
            may24(),
        )
        .unwrap();
        assert!(
            h.get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("x-amz-security-token")
        );
        let shown = format!("{c:?}");
        assert!(
            !shown.contains("EXAMPLEKEY") && !shown.contains("TOKEN123"),
            "{shown}"
        );
    }

    #[test]
    fn encoding() {
        assert_eq!(uri_encode("a b/c~d$", true), "a%20b/c~d%24");
        assert_eq!(uri_encode("a/b", false), "a%2Fb");
        assert_eq!(canonical_query(Some("b=2&a=1&c")), "a=1&b=2&c=");
    }
}
