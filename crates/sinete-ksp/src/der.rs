//! Just enough DER to read the size of a certificate's RSA key.
//!
//! `NCryptSignHash` first asks how long the signature is. That is the
//! modulus length of the certificate's key, which the provider learns from
//! the leaf the agent returns, without asking the agent to sign anything.
//! Every read is bounds-checked; anything unexpected is `None`.

/// `rsaEncryption`, 1.2.840.113549.1.1.1, as the content of an OID.
const RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const CONTEXT_0: u8 = 0xa0;

/// Splits one element off `input`: its tag, its content and what follows.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let len = bytes
            .iter()
            .fold(0_usize, |acc, byte| (acc << 8) | usize::from(*byte));
        (len, rest)
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// The content of the next element, which must have `tag`.
fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, content, rest) = element(input)?;
    (found == tag).then_some((content, rest))
}

/// The length in bytes of the RSA modulus of the certificate's key, or
/// `None` when `certificate` is not a DER certificate with an RSA key.
#[must_use]
pub fn rsa_modulus_len(certificate: &[u8]) -> Option<usize> {
    let (certificate, _) = expect(certificate, SEQUENCE)?;
    let (tbs, _) = expect(certificate, SEQUENCE)?;
    let mut rest = tbs;
    if let Some((CONTEXT_0, _, after)) = element(rest) {
        rest = after;
    }
    // serial, signature algorithm, issuer, validity, subject
    let (_, rest) = expect(rest, INTEGER)?;
    let (_, rest) = expect(rest, SEQUENCE)?;
    let (_, rest) = expect(rest, SEQUENCE)?;
    let (_, rest) = expect(rest, SEQUENCE)?;
    let (_, rest) = expect(rest, SEQUENCE)?;
    let (spki, _) = expect(rest, SEQUENCE)?;
    let (algorithm, rest) = expect(spki, SEQUENCE)?;
    let (oid, _) = expect(algorithm, OID)?;
    if oid != RSA_ENCRYPTION {
        return None;
    }
    let (bits, _) = expect(rest, BIT_STRING)?;
    let (&unused, key) = bits.split_first()?;
    if unused != 0 {
        return None;
    }
    let (key, _) = expect(key, SEQUENCE)?;
    let (modulus, rest) = expect(key, INTEGER)?;
    let (_, _) = expect(rest, INTEGER)?;
    let modulus = match modulus.split_first() {
        Some((0, tail)) => tail,
        _ => modulus,
    };
    (!modulus.is_empty()).then_some(modulus.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate(algorithm: &'static rcgen::SignatureAlgorithm) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let params = rcgen::CertificateParams::new(vec!["der.test".to_owned()]).unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn reads_the_modulus_length_of_an_rsa_certificate() {
        let der = certificate(&rcgen::PKCS_RSA_SHA256);
        assert_eq!(rsa_modulus_len(&der), Some(256));
    }

    #[test]
    fn refuses_an_ec_certificate_and_garbage() {
        let der = certificate(&rcgen::PKCS_ECDSA_P256_SHA256);
        assert_eq!(rsa_modulus_len(&der), None);
        assert_eq!(rsa_modulus_len(&[]), None);
        assert_eq!(rsa_modulus_len(&[0x30]), None);
        assert_eq!(rsa_modulus_len(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(rsa_modulus_len(b"not a certificate"), None);
    }

    #[test]
    fn every_truncation_of_a_certificate_is_refused_without_panicking() {
        let der = certificate(&rcgen::PKCS_RSA_SHA256);
        for end in 0..der.len() {
            assert_eq!(rsa_modulus_len(der.get(..end).unwrap()), None, "{end}");
        }
    }
}
