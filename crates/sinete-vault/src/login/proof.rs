//! Login tokens: generation and the hash the database stores.

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use super::LoginError;

/// Generates a 256-bit token as 64 lowercase hex characters.
///
/// The database stores only [`proof_hash`] of it.
///
/// # Errors
/// Fails if the system random generator fails.
pub(crate) fn new_proof() -> Result<SecretString, LoginError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut random = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *random)
        .map_err(|_| LoginError::Random)?;
    let mut encoded = String::with_capacity(64);
    for &byte in random.iter() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded.into())
}

/// Hashes a token from [`new_proof`] for storage and lookup.
///
/// # Errors
/// Fails with [`LoginError::Unauthorized`] if the token is not 64 lowercase
/// hex characters.
pub(crate) fn proof_hash(proof: &SecretString) -> Result<Vec<u8>, LoginError> {
    let proof = proof.expose_secret();
    if proof.len() != 64
        || !proof
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(LoginError::Unauthorized);
    }
    Ok(digest::digest(&SHA256, proof.as_bytes()).as_ref().to_vec())
}
