//! What the native list and signature share: the failure type, the id of a
//! certificate, the clock and the order in which a grant is preferred.

use der::Decode as _;
use time::OffsetDateTime;
use uuid::Uuid;
use x509_cert::Certificate;

const CERTIFICATE_PREFIX: &str = "nat.";

/// Why a native request was not served. The route turns each into a status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::custody) enum Failure {
    /// A bad token, device, revocation, proof, timestamp or replay, or a device
    /// nobody released (for a signature). Always the same `401`, with no reason.
    Unauthorized,
    /// The request is well formed JSON the route cannot use: an unknown
    /// scheme, a digest of the wrong length, a malformed certificate id or
    /// program claim. Nothing is recorded.
    Input,
    /// The decision is no. The reason is recorded in the ledger and told to the
    /// caller, who has just proved who they are.
    Denied(&'static str),
    /// A signing budget is spent. Recorded, with seconds until it resets.
    Budget(u32),
    /// The computer's own request budget is spent.
    TooManyRequests,
    /// No active Vault registration, or a storage, ledger or signing key failure.
    Unavailable,
}

/// Maps any error to [`Failure::Unavailable`]: what the caller may learn of a
/// storage, ledger or key failure is that it happened.
pub(super) fn unavailable<E>(_: E) -> Failure {
    Failure::Unavailable
}

/// Seconds since the epoch on the Vault's clock.
pub(super) fn now_seconds() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// Maximum DER bytes produced by the A1 importer for a complete chain.
pub(super) const MAX_CHAIN_BYTES: i64 = 256 * 1024;

/// Both readers reject malformed array shapes and overlarge chains before
/// decoding. The inventory alias is `cert` and the limit parameter is `$4`.
macro_rules! bounded_intermediates {
    () => {
        "CASE WHEN COALESCE(pg_catalog.array_ndims(cert.certificate_intermediates), 1) = 1
                         AND COALESCE(pg_catalog.array_lower(cert.certificate_intermediates, 1), 1) = 1
                         AND (SELECT pg_catalog.octet_length(cert.certificate_der)
                                     + COALESCE(pg_catalog.sum(pg_catalog.octet_length(issuer.der)), 0)
                              FROM pg_catalog.unnest(cert.certificate_intermediates) AS issuer(der)
                              HAVING pg_catalog.count(*) = pg_catalog.count(issuer.der)) <= $4
                         THEN cert.certificate_intermediates END AS certificate_intermediates"
    };
}
pub(super) use bounded_intermediates;

/// The leaf's expiry, provided the leaf and each intermediate are usable now.
pub(super) fn valid_chain_until(leaf: &[u8], intermediates: &[Vec<u8>], now: u64) -> Option<i64> {
    let not_after = valid_until(&Certificate::from_der(leaf).ok()?, now)?;
    for der in intermediates {
        valid_until(&Certificate::from_der(der).ok()?, now)?;
    }
    Some(not_after)
}

fn valid_until(certificate: &Certificate, now: u64) -> Option<i64> {
    let validity = certificate.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    (not_before..=not_after).contains(&now).then_some(())?;
    i64::try_from(not_after).ok()
}

/// Lower case hex of `bytes`.
pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The certificate a signature names: its id, the version the caller saw and
/// the identity and revision of the grant the caller saw.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Selected {
    pub(super) id: Uuid,
    pub(super) version: Uuid,
    pub(super) grant: Uuid,
    pub(super) revision: i64,
}

impl Selected {
    pub(super) fn parse(value: &str) -> Option<Self> {
        let (id, rest) = value.strip_prefix(CERTIFICATE_PREFIX)?.split_once('.')?;
        let (version, rest) = rest.split_once('.')?;
        let (grant, revision) = rest.split_once('.')?;
        if id.len() != 32 || version.len() != 32 || grant.len() != 32 {
            return None;
        }
        let selection = Self {
            id: Uuid::parse_str(id).ok()?,
            version: Uuid::parse_str(version).ok()?,
            grant: Uuid::parse_str(grant).ok()?,
            revision: revision.parse().ok()?,
        };
        (selection.revision > 0 && selection.reference() == value).then_some(selection)
    }

    pub(super) fn reference(self) -> String {
        format!(
            "{CERTIFICATE_PREFIX}{}.{}.{}.{}",
            self.id.simple(),
            self.version.simple(),
            self.grant.simple(),
            self.revision
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn the_leaf_is_valid_through_its_last_second() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let generated = params.self_signed(&key).unwrap();
        let certificate = Certificate::from_der(generated.der()).unwrap();
        let validity = certificate.tbs_certificate().validity();
        let first = validity.not_before.to_unix_duration().as_secs();
        let last = validity.not_after.to_unix_duration().as_secs();
        let end = i64::try_from(last).unwrap();
        assert_eq!(valid_until(&certificate, first - 1), None);
        assert_eq!(valid_until(&certificate, first), Some(end));
        assert_eq!(valid_until(&certificate, last), Some(end));
        assert_eq!(valid_until(&certificate, last + 1), None);
    }

    #[test]
    fn a_certificate_id_round_trips_and_nothing_else_parses() {
        let selected = Selected {
            id: Uuid::now_v7(),
            version: Uuid::now_v7(),
            grant: Uuid::now_v7(),
            revision: 3,
        };
        let reference = selected.reference();
        assert!(reference.starts_with("nat."));
        assert!(Selected::parse(&reference).unwrap() == selected);
        for bad in [
            String::new(),
            reference.replacen("nat.", "ca1.", 1),
            reference.replacen("nat.", "nat.0", 1),
            reference.replace(".3", ".0"),
            reference.replace(".3", ".03"),
            reference.replace(".3", ".-3"),
            format!("{reference}.1"),
            reference.to_uppercase(),
        ] {
            assert!(Selected::parse(&bad).is_none(), "{bad}");
        }
    }
}
