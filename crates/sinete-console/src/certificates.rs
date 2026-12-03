//! The certificate catalog: what is in the vault, never the keys.

use time::OffsetDateTime;

use crate::store::{BoxFuture, StoreError};
use crate::text;

/// Days before expiry at which a certificate is shown as expiring.
pub const EXPIRING_DAYS: i64 = 30;

/// ICP-Brasil certificate type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateKind {
    /// Company certificate (A1).
    ECnpj,
    /// Personal certificate (A1).
    ECpf,
}

impl CertificateKind {
    /// Label shown on the card.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ECnpj => text::CERT_KIND_ECNPJ,
            Self::ECpf => text::CERT_KIND_ECPF,
        }
    }

    /// Short name, as in "e-CNPJ".
    #[must_use]
    pub fn short(self) -> &'static str {
        match self {
            Self::ECnpj => text::CERTS_ECNPJ,
            Self::ECpf => text::CERTS_ECPF,
        }
    }
}

/// Revocation record.
#[derive(Clone, Debug)]
pub struct Revocation {
    /// When.
    pub at: OffsetDateTime,
    /// Who revoked it.
    pub by: String,
    /// Why.
    pub reason: String,
}

/// A certificate in the vault.
#[derive(Clone, Debug)]
pub struct Certificate {
    /// Stable id.
    pub id: String,
    /// Type.
    pub kind: CertificateKind,
    /// Holder (company or person).
    pub holder: String,
    /// CNPJ, or a masked CPF.
    pub document: String,
    /// Start of validity.
    pub not_before: OffsetDateTime,
    /// End of validity.
    pub not_after: OffsetDateTime,
    /// Set if revoked.
    pub revoked: Option<Revocation>,
    /// Uses in the last 30 days.
    pub uses_30d: u64,
    /// Distinct people who used it in the last 30 days.
    pub people_30d: u32,
    /// Distinct systems (service tokens) that used it.
    pub services_30d: u32,
    /// Ids of the rules that mention it.
    pub rules: Vec<String>,
}

/// Where a certificate is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    /// Valid, more than [`EXPIRING_DAYS`] left.
    Active {
        /// Days left.
        days_left: i64,
    },
    /// Valid, expiring soon.
    Expiring {
        /// Days left.
        days_left: i64,
    },
    /// Past `not_after`.
    Expired,
    /// Revoked.
    Revoked,
}

impl Certificate {
    /// Status at `now`.
    #[must_use]
    pub fn lifecycle(&self, now: OffsetDateTime) -> Lifecycle {
        if self.revoked.is_some() {
            return Lifecycle::Revoked;
        }
        let days_left = (self.not_after - now).whole_days();
        if self.not_after <= now {
            Lifecycle::Expired
        } else if days_left <= EXPIRING_DAYS {
            Lifecycle::Expiring { days_left }
        } else {
            Lifecycle::Active { days_left }
        }
    }

    /// Share of the validity period already elapsed, 0-100.
    #[must_use]
    pub fn elapsed_percent(&self, now: OffsetDateTime) -> u8 {
        let total = (self.not_after - self.not_before).whole_seconds();
        if total <= 0 || self.revoked.is_some() {
            return 100;
        }
        let elapsed = (now - self.not_before).whole_seconds().clamp(0, total);
        u8::try_from(elapsed * 100 / total).unwrap_or(100)
    }
}

/// Lists certificates. Implemented by `sinete-db`.
pub trait CertificateCatalog: Send + Sync {
    /// Every certificate of the organization, revoked ones included.
    fn list(&self) -> BoxFuture<'_, Result<Vec<Certificate>, StoreError>>;
}

/// Fixed [`CertificateCatalog`] for tests and the demo.
#[derive(Clone, Debug, Default)]
pub struct InMemoryCertificates {
    items: Vec<Certificate>,
}

impl InMemoryCertificates {
    /// A catalog with these certificates.
    #[must_use]
    pub fn new(items: Vec<Certificate>) -> Self {
        Self { items }
    }
}

impl CertificateCatalog for InMemoryCertificates {
    fn list(&self) -> BoxFuture<'_, Result<Vec<Certificate>, StoreError>> {
        let items = self.items.clone();
        Box::pin(async move { Ok(items) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn cert(days_left: i64) -> Certificate {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(1000);
        Certificate {
            id: "c".to_owned(),
            kind: CertificateKind::ECnpj,
            holder: "ACME".to_owned(),
            document: String::new(),
            not_before: now - Duration::days(100),
            not_after: now + Duration::days(days_left),
            revoked: None,
            uses_30d: 0,
            people_30d: 0,
            services_30d: 0,
            rules: Vec::new(),
        }
    }

    #[test]
    fn lifecycle_by_days_left() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(1000);
        assert_eq!(
            cert(260).lifecycle(now),
            Lifecycle::Active { days_left: 260 }
        );
        assert_eq!(cert(9).lifecycle(now), Lifecycle::Expiring { days_left: 9 });
        assert_eq!(cert(-1).lifecycle(now), Lifecycle::Expired);
        assert_eq!(cert(100).elapsed_percent(now), 50);
    }
}
