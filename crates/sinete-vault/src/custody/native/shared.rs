//! What the native list and signature share: the failure type, the id of a
//! certificate, the clock and the order in which a grant is preferred.

use time::OffsetDateTime;
use uuid::Uuid;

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
    /// The person's budget on this computer is spent. Recorded.
    Budget,
    /// The computer's own request budget is spent.
    TooManyRequests,
    /// Storage, the ledger or the signing key could not answer.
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

/// The `ORDER BY` that picks which grant covers a certificate for a person: a
/// grant that is ready now first, then the person's own before the
/// organization's, then the newest revision. The list and the signature share
/// it, so they always name the same grant. `$until` is the placeholder of the
/// end of the person's recent identity confirmation and `$now` the clock the
/// caller compares it with.
macro_rules! grant_preference {
    ($until:literal, $now:literal) => {
        concat!(
            "ORDER BY (g.confirmation = 'provider_session' OR COALESCE(",
            $until,
            " > ",
            $now,
            ", FALSE)) DESC, (g.user_id IS NOT NULL) DESC, g.revision DESC"
        )
    };
}
pub(super) use grant_preference;

/// Lower case hex of `bytes`.
pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The certificate a signature names: its id, the version the caller saw and
/// the revision of the grant the caller saw.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Selected {
    pub(super) id: Uuid,
    pub(super) version: Uuid,
    pub(super) revision: i64,
}

impl Selected {
    pub(super) fn parse(value: &str) -> Option<Self> {
        let (id, rest) = value.strip_prefix(CERTIFICATE_PREFIX)?.split_once('.')?;
        let (version, revision) = rest.split_once('.')?;
        if id.len() != 32 || version.len() != 32 {
            return None;
        }
        let selection = Self {
            id: Uuid::parse_str(id).ok()?,
            version: Uuid::parse_str(version).ok()?,
            revision: revision.parse().ok()?,
        };
        (selection.revision > 0 && selection.reference() == value).then_some(selection)
    }

    pub(super) fn reference(self) -> String {
        format!(
            "{CERTIFICATE_PREFIX}{}.{}.{}",
            self.id.simple(),
            self.version.simple(),
            self.revision
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn a_certificate_id_round_trips_and_nothing_else_parses() {
        let selected = Selected {
            id: Uuid::now_v7(),
            version: Uuid::now_v7(),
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
