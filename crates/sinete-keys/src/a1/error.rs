/// Errors with fixed messages that omit data from the credential and secret mount.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum A1Error {
    /// The mounted secret could not be opened or read.
    #[error("could not read the mounted A1 wrapping key")]
    ReadKek,
    /// The wrapping-key file was not a regular file of exactly 32 bytes.
    #[error("invalid mounted A1 wrapping key")]
    InvalidKek,
    /// The bundle uses an invalid or unrecognized PKCS#12 structure.
    #[error("invalid or unsupported PKCS#12 bundle")]
    InvalidBundle,
    /// The bundle is missing the integrity check required for import.
    #[error("PKCS#12 bundle is missing its integrity check")]
    MissingBundleIntegrity,
    /// The bundle did not authenticate with the supplied password.
    #[error("PKCS#12 integrity verification failed")]
    BundleIntegrity,
    /// The bundle uses an encryption algorithm unavailable in the allowed profile.
    #[error("unsupported PKCS#12 encryption algorithm")]
    UnsupportedBundleEncryption,
    /// The bundle did not contain exactly one supported RSA private key.
    #[error("expected one supported RSA PKCS#8 private key")]
    InvalidPrivateKey,
    /// No unique certificate matched the key.
    #[error("expected one certificate matching the private key")]
    CertificateMismatch,
    /// The certificate was malformed or unusable for the supported signing schemes.
    #[error("invalid or unsupported signing certificate")]
    InvalidCertificate,
    /// The certificate is expired or is not yet valid.
    #[error("certificate is outside its validity period")]
    CertificateOutsideValidity,
    /// The trusted caller denied the exact signing request.
    #[error("A1 signing request was denied")]
    Denied,
    /// The envelope could not be opened with the supplied context and KEK.
    #[error("invalid or unauthenticated A1 envelope")]
    InvalidEnvelope,
    /// A cryptographic operation failed.
    #[error("A1 cryptographic operation failed")]
    Crypto,
}
