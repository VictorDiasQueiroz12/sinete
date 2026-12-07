use uuid::Uuid;

/// The immutable organization and certificate IDs assigned by the vault.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CertificateContext {
    /// The owning organization.
    pub organization_id: Uuid,
    /// The ID of this certificate instance within the organization.
    pub certificate_id: Uuid,
}

impl CertificateContext {
    /// Custody envelopes bind to the immutable version even when the inventory ID is reused.
    #[must_use]
    pub fn for_version(organization_id: Uuid, version_id: Uuid) -> Self {
        Self {
            organization_id,
            certificate_id: version_id,
        }
    }
}
