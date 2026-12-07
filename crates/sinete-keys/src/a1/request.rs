use super::CertificateContext;

/// The RSA signature schemes supported by local A1 credentials.
///
/// Each scheme signs a digest the caller already computed, so the digest must
/// have the length of the scheme's hash ([`SignatureScheme::digest_len`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RsaPkcs1Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RsaPkcs1Sha512,
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt.
    RsaPssSha256,
    /// RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt.
    RsaPssSha384,
    /// RSASSA-PSS with SHA-512, MGF1-SHA-512 and a 64-byte salt.
    RsaPssSha512,
}

impl SignatureScheme {
    /// The length in bytes of the digest this scheme signs.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::RsaPkcs1Sha256 | Self::RsaPssSha256 => 32,
            Self::RsaPkcs1Sha384 | Self::RsaPssSha384 => 48,
            Self::RsaPkcs1Sha512 | Self::RsaPssSha512 => 64,
        }
    }
}

/// The exact operation a trusted vault caller must authorize.
#[derive(Clone, Copy)]
pub struct SignRequest<'a> {
    /// The expected organization and certificate IDs from trusted state.
    pub context: CertificateContext,
    /// The selected signature scheme.
    pub scheme: SignatureScheme,
    /// A digest computed or verified by the trusted caller, exactly
    /// [`SignatureScheme::digest_len`] bytes long for `scheme`.
    pub digest: &'a [u8],
}
