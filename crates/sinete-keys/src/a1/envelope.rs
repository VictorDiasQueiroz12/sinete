use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey};
use aws_lc_rs::rsa::KeyPair;
use aws_lc_rs::{aead, digest, rand};
use zeroize::Zeroizing;

use super::{A1Error, CertificateContext, LocalA1Vault};

pub(super) const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = aead::NONCE_LEN;
const UUID_LEN: usize = 16;
const MAX_PKCS8_LEN: usize = 16 * 1024;
const FORMAT: &[u8; 9] = b"SineteA1\x01";
const HEADER_LEN: usize = FORMAT.len() + UUID_LEN;
const WRAPPED_DEK_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
const OVERHEAD: usize = HEADER_LEN + WRAPPED_DEK_LEN + NONCE_LEN + TAG_LEN;
const WRAP_LABEL: u8 = 1;
const KEY_LABEL: u8 = 2;
const WITNESS_DOMAIN: &[u8] = b"sinete.custody.kek-witness.v1";
const WITNESS_LEN: usize = NONCE_LEN + TAG_LEN;

struct EnvelopeParts<'a> {
    header: &'a [u8; HEADER_LEN],
    wrapped_dek: &'a [u8],
    encrypted_key: &'a [u8],
}

impl LocalA1Vault {
    pub(super) fn seal(
        &self,
        context: CertificateContext,
        fingerprint: digest::Digest,
        pkcs8: &[u8],
    ) -> Result<Vec<u8>, A1Error> {
        if pkcs8.is_empty() || pkcs8.len() > MAX_PKCS8_LEN {
            return Err(A1Error::InvalidPrivateKey);
        }

        let mut header = [0; HEADER_LEN];
        header[..FORMAT.len()].copy_from_slice(FORMAT);
        header[FORMAT.len()..].copy_from_slice(self.kek_id.as_bytes());
        let mut envelope = Vec::with_capacity(OVERHEAD + pkcs8.len());
        envelope.extend_from_slice(&header);

        let mut dek = Zeroizing::new([0_u8; KEY_LEN]);
        rand::fill(dek.as_mut()).map_err(|_| A1Error::Crypto)?;
        let mut aad = associated_data(WRAP_LABEL, &header, context, fingerprint);
        seal_part(&self.kek, dek.as_ref(), &aad, &mut envelope)?;
        aad[0] = KEY_LABEL;
        seal_part(&aead_key(dek.as_ref())?, pkcs8, &aad, &mut envelope)?;
        Ok(envelope)
    }

    pub(super) fn reopen(
        &self,
        context: CertificateContext,
        fingerprint: digest::Digest,
        envelope: &[u8],
    ) -> Result<KeyPair, A1Error> {
        let parts = self.parts(envelope)?;
        let dek = self.unwrap_dek(context, fingerprint, &parts)?;
        let dek_key = aead_key(&dek[..KEY_LEN]).map_err(|_| A1Error::InvalidEnvelope)?;
        let aad = associated_data(KEY_LABEL, parts.header, context, fingerprint);
        let mut pkcs8 = Zeroizing::new(vec![0; parts.encrypted_key.len() - NONCE_LEN]);
        let pkcs8 = open_part(&dek_key, parts.encrypted_key, &aad, pkcs8.as_mut_slice())?;
        KeyPair::from_pkcs8(pkcs8).map_err(|_| A1Error::InvalidEnvelope)
    }

    /// Authenticates an existing envelope's wrapped DEK without decrypting its private key.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed envelope or one that does not authenticate
    /// under this KEK and the supplied context and certificate.
    pub fn authenticate_envelope(
        &self,
        context: CertificateContext,
        certificate_der: &[u8],
        envelope: &[u8],
    ) -> Result<(), A1Error> {
        let parts = self.parts(envelope)?;
        let fingerprint = digest::digest(&digest::SHA256, certificate_der);
        self.unwrap_dek(context, fingerprint, &parts).map(drop)
    }

    /// Creates an authenticated empty payload for this mounted KEK and ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the cryptographic operation fails.
    pub fn create_witness(&self) -> Result<Vec<u8>, A1Error> {
        let mut witness = Vec::with_capacity(WITNESS_LEN);
        seal_part(&self.kek, &[], &self.witness_aad(), &mut witness)?;
        Ok(witness)
    }

    /// Checks possession of the enrolled KEK without retaining its raw bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the witness does not authenticate under this KEK and ID.
    pub fn verify_witness(&self, witness: &[u8]) -> Result<(), A1Error> {
        let mut tag = [0; TAG_LEN];
        open_part(&self.kek, witness, &self.witness_aad(), &mut tag).map(|_| ())
    }

    fn witness_aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(WITNESS_DOMAIN.len() + UUID_LEN);
        aad.extend_from_slice(WITNESS_DOMAIN);
        aad.extend_from_slice(self.kek_id.as_bytes());
        aad
    }

    fn parts<'a>(&self, envelope: &'a [u8]) -> Result<EnvelopeParts<'a>, A1Error> {
        if !(OVERHEAD + 1..=OVERHEAD + MAX_PKCS8_LEN).contains(&envelope.len()) {
            return Err(A1Error::InvalidEnvelope);
        }
        let (header, rest) = envelope
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(A1Error::InvalidEnvelope)?;
        if !header.starts_with(FORMAT) || &header[FORMAT.len()..] != self.kek_id.as_bytes() {
            return Err(A1Error::InvalidEnvelope);
        }
        let (wrapped_dek, encrypted_key) = rest.split_at(WRAPPED_DEK_LEN);
        Ok(EnvelopeParts {
            header,
            wrapped_dek,
            encrypted_key,
        })
    }

    fn unwrap_dek(
        &self,
        context: CertificateContext,
        fingerprint: digest::Digest,
        parts: &EnvelopeParts<'_>,
    ) -> Result<Zeroizing<[u8; KEY_LEN + TAG_LEN]>, A1Error> {
        let aad = associated_data(WRAP_LABEL, parts.header, context, fingerprint);
        let mut dek = Zeroizing::new([0; KEY_LEN + TAG_LEN]);
        open_part(&self.kek, parts.wrapped_dek, &aad, dek.as_mut())?;
        Ok(dek)
    }
}

pub(super) fn aead_key(bytes: &[u8]) -> Result<RandomizedNonceKey, A1Error> {
    RandomizedNonceKey::new(&aead::AES_256_GCM_SIV, bytes).map_err(|_| A1Error::Crypto)
}

fn associated_data(
    label: u8,
    header: &[u8; HEADER_LEN],
    context: CertificateContext,
    fingerprint: digest::Digest,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + HEADER_LEN + 2 * UUID_LEN + 32);
    aad.push(label);
    aad.extend_from_slice(header);
    aad.extend_from_slice(context.organization_id.as_bytes());
    aad.extend_from_slice(context.certificate_id.as_bytes());
    aad.extend_from_slice(fingerprint.as_ref());
    aad
}

fn seal_part(
    key: &RandomizedNonceKey,
    plaintext: &[u8],
    aad: &[u8],
    envelope: &mut Vec<u8>,
) -> Result<(), A1Error> {
    let mut in_out = Zeroizing::new(plaintext.to_vec());
    let (nonce, tag) = key
        .seal_in_place_separate_tag(Aad::from(aad), in_out.as_mut_slice())
        .map_err(|_| A1Error::Crypto)?;
    envelope.extend_from_slice(nonce.as_ref());
    envelope.extend_from_slice(in_out.as_slice());
    envelope.extend_from_slice(tag.as_ref());
    Ok(())
}

fn open_part<'a>(
    key: &RandomizedNonceKey,
    sealed: &[u8],
    aad: &[u8],
    in_out: &'a mut [u8],
) -> Result<&'a [u8], A1Error> {
    let (nonce, ciphertext) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(A1Error::InvalidEnvelope)?;
    if in_out.len() != ciphertext.len() {
        return Err(A1Error::InvalidEnvelope);
    }
    in_out.copy_from_slice(ciphertext);
    key.open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), in_out)
        .map(|plaintext| &*plaintext)
        .map_err(|_| A1Error::InvalidEnvelope)
}
