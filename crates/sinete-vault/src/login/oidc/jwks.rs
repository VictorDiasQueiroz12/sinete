//! The identity provider's signature verification keys.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::DecodingKey;
use serde::Deserialize;

use super::OidcError;

pub(super) const MAX_JWKS_BYTES: usize = 128 * 1024;

const MAX_JWKS_KEYS: usize = 64;

#[derive(Deserialize)]
pub(super) struct KeySet {
    keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    #[serde(rename = "key_ops")]
    operations: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

pub(super) fn verification_key(keys: &KeySet, kid: Option<&str>) -> Result<DecodingKey, OidcError> {
    if keys.keys.len() > MAX_JWKS_KEYS {
        return Err(OidcError::InvalidKeys);
    }
    let mut eligible = keys.keys.iter().filter(|key| {
        kid.is_none_or(|kid| key.kid.as_deref() == Some(kid))
            && key.kty == "RSA"
            && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
            && key.usage.as_deref().is_none_or(|usage| usage == "sig")
            && key
                .operations
                .as_deref()
                .is_none_or(|ops| matches!(ops, [op] if op == "verify"))
    });
    let key = eligible.next().ok_or(OidcError::InvalidKeys)?;
    if eligible.next().is_some() {
        return Err(OidcError::InvalidKeys);
    }
    let n = key.n.as_deref().ok_or(OidcError::InvalidKeys)?;
    let e = key.e.as_deref().ok_or(OidcError::InvalidKeys)?;
    // At most an 8192-bit modulus and a 64-bit public exponent.
    if n.len() > 1366 || e.len() > 11 {
        return Err(OidcError::InvalidKeys);
    }
    let n = URL_SAFE_NO_PAD
        .decode(n)
        .map_err(|_| OidcError::InvalidKeys)?;
    let e = URL_SAFE_NO_PAD
        .decode(e)
        .map_err(|_| OidcError::InvalidKeys)?;
    if n.len() < 256
        || n.first()
            .is_none_or(|byte| *byte == 0 || (n.len() == 256 && *byte < 128))
        || e.first().is_none_or(|byte| *byte == 0)
    {
        return Err(OidcError::InvalidKeys);
    }
    Ok(DecodingKey::from_rsa_raw_components(&n, &e))
}
