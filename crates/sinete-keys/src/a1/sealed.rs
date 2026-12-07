/// The certificate material and encrypted key to store under a context.
pub struct SealedA1 {
    /// The exact DER encoding of the matching leaf certificate.
    pub certificate_der: Vec<u8>,
    /// DER intermediates carried by the bundle, ordered from the leaf issuer.
    pub certificate_intermediates: Vec<Vec<u8>>,
    /// The versioned, authenticated encrypted private-key envelope.
    pub envelope: Vec<u8>,
}
