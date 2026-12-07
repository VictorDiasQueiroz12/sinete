//! The device key an agent sends when it starts a pairing, and the device id
//! the Vault derives from it (plan 0005, section 4.2).
//!
//! The agent generates a P-256 key and sends only the public half, as a DER
//! `SubjectPublicKeyInfo` in standard padded base64. The Vault, not the agent,
//! names the device: the id is the first 16 bytes of the SHA-256 of that DER,
//! in lower case base32 without padding. One key is therefore always one
//! device, so a release survives a new pairing, and an agent cannot choose an
//! id that belongs to someone else's key.

use aws_lc_rs::agreement;
use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// The bytes that precede the point in the `SubjectPublicKeyInfo` of a P-256
/// key: the outer sequence, the `id-ecPublicKey` and `prime256v1` object
/// identifiers, and the bit string header with no unused bits.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// Length of the DER of a P-256 `SubjectPublicKeyInfo`: the prefix and an
/// uncompressed point.
pub(crate) const SPKI_LEN: usize = 91;
/// Length of the padded standard base64 form of a P-256 `SubjectPublicKeyInfo`.
const ENCODED_LEN: usize = 124;
/// Alphabet of RFC 4648 base32, in lower case.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Why a device key was refused. No variant carries the key.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum DeviceKeyError {
    /// Not the canonical padded standard base64 of 91 bytes.
    #[error("device key is not canonical base64")]
    Encoding,
    /// Not a P-256 `SubjectPublicKeyInfo` holding a point on the curve.
    #[error("device key is not a P-256 public key")]
    NotP256,
}

/// A validated device public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceKey {
    spki: [u8; SPKI_LEN],
    sha256: [u8; 32],
    id: String,
}

impl DeviceKey {
    /// Parses the key as the pairing request carries it.
    ///
    /// # Errors
    /// [`DeviceKeyError::Encoding`] for anything but the canonical padded base64
    /// of 91 bytes; [`DeviceKeyError::NotP256`] when those bytes are not
    /// exactly a P-256 `SubjectPublicKeyInfo` with a valid point.
    pub(crate) fn parse(encoded: &str) -> Result<Self, DeviceKeyError> {
        if encoded.len() != ENCODED_LEN {
            return Err(DeviceKeyError::Encoding);
        }
        let der = STANDARD
            .decode(encoded)
            .map_err(|_| DeviceKeyError::Encoding)?;
        Self::from_der(&der)
    }

    /// Validates a DER `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    /// [`DeviceKeyError::NotP256`] unless it is exactly the canonical encoding
    /// of a P-256 public key whose point is on the curve.
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, DeviceKeyError> {
        let spki: [u8; SPKI_LEN] = der.try_into().map_err(|_| DeviceKeyError::NotP256)?;
        // The point is an uncompressed one: 0x04, then X and Y.
        if spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX
            || spki[P256_SPKI_PREFIX.len()] != 0x04
        {
            return Err(DeviceKeyError::NotP256);
        }
        // The parser of the crypto library rejects a point that is not on the
        // curve; the checks above only fix the shape of the encoding.
        agreement::ParsedPublicKey::try_from(&agreement::UnparsedPublicKey::new(
            &agreement::ECDH_P256,
            &spki[..],
        ))
        .map_err(|_| DeviceKeyError::NotP256)?;
        let sha256: [u8; 32] = digest::digest(&digest::SHA256, &spki)
            .as_ref()
            .try_into()
            .map_err(|_| DeviceKeyError::NotP256)?;
        Ok(Self {
            id: base32_lower(&sha256[..16]),
            sha256,
            spki,
        })
    }

    /// The DER `SubjectPublicKeyInfo`.
    pub(crate) fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// The uncompressed point (65 bytes), the bit string of the
    /// `SubjectPublicKeyInfo`.
    pub(crate) fn point(&self) -> &[u8] {
        &self.spki[P256_SPKI_PREFIX.len()..]
    }

    /// SHA-256 of the DER `SubjectPublicKeyInfo`.
    pub(crate) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// The device id: 26 characters of `[a-z2-7]`.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }
}

/// RFC 4648 base32 in lower case, without padding.
fn base32_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits = 0_u32;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                BASE32[usize::try_from((buffer >> bits) & 31).unwrap_or(0)],
            ));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            BASE32[usize::try_from((buffer << (5 - bits)) & 31).unwrap_or(0)],
        ));
    }
    out
}

#[cfg(test)]
pub(crate) mod testing {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use aws_lc_rs::rand;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::DeviceKey;

    /// A fresh key, generated for the run: the base64 the agent would send
    /// and the parsed key.
    pub(crate) fn fresh_key() -> (String, DeviceKey) {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &rand::SystemRandom::new(),
        )
        .unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let mut spki = super::P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(pair.public_key().as_ref());
        (STANDARD.encode(&spki), DeviceKey::from_der(&spki).unwrap())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::testing::fresh_key;
    use super::*;

    #[test]
    fn the_vault_derives_the_id_from_the_key_and_the_same_key_is_the_same_device() {
        let (encoded, key) = fresh_key();
        let again = DeviceKey::parse(&encoded).unwrap();
        assert_eq!(key.id(), again.id());
        assert_eq!(key.id().len(), 26);
        assert!(
            key.id()
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        );
        assert_eq!(
            key.sha256().as_slice(),
            digest::digest(&digest::SHA256, key.spki()).as_ref()
        );
        assert_eq!(key.point().len(), 65);
        let (_, other) = fresh_key();
        assert_ne!(key.id(), other.id());
    }

    #[test]
    fn a_key_that_is_not_a_canonical_p256_public_key_is_refused() {
        let (encoded, key) = fresh_key();
        // Wrong length, missing padding, a character
        // outside the alphabet and a trailing newline.
        for bad in [
            String::new(),
            encoded[..123].to_owned(),
            encoded.trim_end_matches('=').to_owned(),
            format!("{encoded}="),
            format!("{}\n", &encoded[..123]),
            format!("{}!", &encoded[..123]),
        ] {
            assert_eq!(
                DeviceKey::parse(&bad),
                Err(DeviceKeyError::Encoding),
                "{bad}"
            );
        }
        // The right length with another curve's header, a compressed point, a
        // point that is not on the curve and a private-key shaped value.
        let mut other_curve = key.spki().to_vec();
        other_curve[20] ^= 1;
        let mut compressed = key.spki().to_vec();
        compressed[26] = 0x02;
        let mut off_curve = key.spki().to_vec();
        off_curve[90] ^= 1;
        for bad in [other_curve, compressed, off_curve, vec![0; SPKI_LEN]] {
            assert_eq!(DeviceKey::from_der(&bad), Err(DeviceKeyError::NotP256));
        }
    }

    #[test]
    fn base32_matches_rfc_4648_vectors_in_lower_case() {
        assert_eq!(base32_lower(b""), "");
        assert_eq!(base32_lower(b"f"), "my");
        assert_eq!(base32_lower(b"fo"), "mzxq");
        assert_eq!(base32_lower(b"foo"), "mzxw6");
        assert_eq!(base32_lower(b"foob"), "mzxw6yq");
        assert_eq!(base32_lower(b"fooba"), "mzxw6ytb");
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
    }
}
