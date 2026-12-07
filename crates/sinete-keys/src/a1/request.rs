use super::CertificateContext;

/// The RSA signature schemes supported by local A1 credentials.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt.
    RsaPssSha256,
}

/// The exact operation a trusted vault caller must authorize.
#[derive(Clone, Copy)]
pub struct SignRequest<'a> {
    /// The expected organization and certificate IDs from trusted state.
    pub context: CertificateContext,
    /// The selected signature scheme.
    pub scheme: SignatureScheme,
    /// A SHA-256 digest computed or verified by the trusted caller.
    pub digest: &'a [u8; 32],
}
