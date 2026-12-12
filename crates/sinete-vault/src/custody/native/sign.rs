//! One native signature: the checks, the key, the ledger event and the commit.

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sinete_keys::a1::{
    CertificateContext, LocalA1Vault, SignRequest as LocalSignRequest, SignatureScheme,
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::budget;
use super::proof::{self, Access, Proof, Session};
use super::shared::{self, Failure, MAX_CHAIN_BYTES, Selected, bounded_intermediates};

/// Longest program path and publisher the Vault keeps.
const MAX_PROGRAM_PATH: usize = 512;
const MAX_PROGRAM_PUBLISHER: usize = 256;

/// The scheme names on the wire.
fn parse_scheme(name: &str) -> Option<SignatureScheme> {
    Some(match name {
        "rsa-pkcs1-sha256" => SignatureScheme::RsaPkcs1Sha256,
        "rsa-pkcs1-sha384" => SignatureScheme::RsaPkcs1Sha384,
        "rsa-pkcs1-sha512" => SignatureScheme::RsaPkcs1Sha512,
        "rsa-pss-sha256" => SignatureScheme::RsaPssSha256,
        "rsa-pss-sha384" => SignatureScheme::RsaPssSha384,
        "rsa-pss-sha512" => SignatureScheme::RsaPssSha512,
        _ => return None,
    })
}

/// The agent's description of who asked the operating system for a signature.
/// A claim recorded in the ledger. Missing parts are empty in the proof.
pub(in crate::custody) struct Program<'a> {
    /// The program's path.
    pub(in crate::custody) path: &'a str,
    /// Its SHA-256 in lower case hex, if supplied.
    pub(in crate::custody) sha256: Option<&'a str>,
    /// Its publisher, or empty.
    pub(in crate::custody) publisher: &'a str,
}

impl Program<'_> {
    /// Whether the claim fits what the ledger keeps: bounded, printable text and
    /// a hash that is exactly 64 lower case hex digits.
    fn valid(&self) -> bool {
        let text = |value: &str, limit: usize| {
            value.len() <= limit && !value.chars().any(char::is_control)
        };
        text(self.path, MAX_PROGRAM_PATH)
            && text(self.publisher, MAX_PROGRAM_PUBLISHER)
            && self.sha256.is_none_or(|hash| {
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
    }
}

/// What a native signature asks.
pub(in crate::custody) struct SignInput<'a> {
    /// The certificate id `list` gave.
    pub(in crate::custody) certificate_id: &'a str,
    /// One of the six scheme names, such as `rsa-pss-sha256`.
    pub(in crate::custody) algorithm: &'a str,
    /// The digest to sign, base64url without padding.
    pub(in crate::custody) digest: &'a str,
    /// The agent's claim about the caller.
    pub(in crate::custody) program: Program<'a>,
}

/// The answer of [`sign()`].
#[derive(Serialize)]
pub(in crate::custody) struct Signed {
    /// The signature, base64url without padding.
    signature: String,
    /// The ledger sequence of the event that recorded it.
    ledger_seq: u64,
}

#[derive(sqlx::FromRow)]
struct StoredKey {
    certificate_der: Vec<u8>,
    envelope: Vec<u8>,
    certificate_intermediates: Option<Vec<Vec<u8>>>,
}

/// The grant the signature is judged by, read from the locked row.
#[derive(sqlx::FromRow)]
struct Rule {
    /// The identity of the grant, independent of its revision.
    id: Uuid,
    /// Whether the grant names the whole organization rather than the person.
    organization: bool,
    /// The grant's current revision.
    revision: i64,
    /// Whether the grant's confirmation is met now.
    authorized: bool,
}

impl Rule {
    fn audience(&self) -> &'static str {
        if self.organization {
            "organization"
        } else {
            "person"
        }
    }
}

/// Everything the ledger event of a decision records.
struct Facts<'a> {
    session: &'a Session,
    device: &'a str,
    selected: Selected,
    scheme: &'a str,
    digest_sha256: String,
    program: &'a Program<'a>,
}

impl Facts<'_> {
    /// The event of `kind`. It has the person, the device, the certificate,
    /// the scheme, the digest's hash and the time, the agent's claim about the
    /// program, and no host: the Vault never learns one.
    fn event(&self, kind: EventKind, rule: Option<&Rule>) -> AuditEvent {
        let mut event =
            AuditEvent::new(kind, ActorId::new(format!("user:{}", self.session.user_id)))
                .with("action", "native_sign")
                .with("organization_id", self.session.organization_id.to_string())
                .with("session_id", self.session.id.to_string())
                .with("device", self.device)
                .with("certificate_id", self.selected.id.to_string())
                .with("version_id", self.selected.version.to_string())
                .with("scheme", self.scheme)
                .with("digest_sha256", self.digest_sha256.as_str())
                .with("used_at", shared::now_seconds().to_string());
        // The agent's claim, marked as one by its name.
        for (key, value) in [
            ("program_claim_path", self.program.path),
            (
                "program_claim_sha256",
                self.program.sha256.unwrap_or_default(),
            ),
            ("program_claim_publisher", self.program.publisher),
        ] {
            if !value.is_empty() {
                event = event.with(key, value);
            }
        }
        // The grant is the locked row's, never the caller's claim. With no such
        // row, the revision the caller asked for is recorded under its own name.
        match rule {
            Some(rule) => event
                .with("usage_revision", rule.revision.to_string())
                .with("usage_audience", rule.audience()),
            None => event.with("requested_revision", self.selected.revision.to_string()),
        }
    }
}

/// Records a denial and commits it, then answers `failure`. An answer is only
/// given once the denial is recorded: if the ledger fails the caller gets
/// [`Failure::Unavailable`] and nothing is kept.
async fn deny(
    mut tx: Transaction<'_, Postgres>,
    facts: &Facts<'_>,
    rule: Option<&Rule>,
    reason: &'static str,
    failure: Failure,
) -> Failure {
    let event = facts
        .event(EventKind::PolicyDenied, rule)
        .with("reason", reason);
    if sinete_db::custody_ledger::append(&mut tx, &event)
        .await
        .is_err()
        || tx.commit().await.is_err()
    {
        return Failure::Unavailable;
    }
    failure
}

/// Signs one digest for the person behind a session, if every check passes.
///
/// After checking the Vault's registration, the session, the device's release
/// and proof, the following checks record denials in the ledger: the organization's
/// switch; the certificate; the grant; the grant's confirmation; the budget.
/// Then the key signs, the ledger event is written and the transaction
/// commits, and only then is the signature returned.
pub(in crate::custody) async fn sign(
    db: &PgPool,
    vault: &LocalA1Vault,
    registration: &[u8],
    proof: &Proof<'_>,
    input: &SignInput<'_>,
) -> Result<Signed, Failure> {
    // Shape errors cost nothing and leave no trace.
    let scheme = parse_scheme(input.algorithm).ok_or(Failure::Input)?;
    let to_sign = URL_SAFE_NO_PAD
        .decode(input.digest)
        .ok()
        .filter(|bytes| bytes.len() == scheme.digest_len())
        .ok_or(Failure::Input)?;
    let selected = Selected::parse(input.certificate_id).ok_or(Failure::Input)?;
    if !input.program.valid() {
        return Err(Failure::Input);
    }

    let mut tx = db.begin().await.map_err(shared::unavailable)?;
    let fields: [&[u8]; 6] = [
        input.certificate_id.as_bytes(),
        input.algorithm.as_bytes(),
        &to_sign,
        input.program.path.as_bytes(),
        input.program.sha256.unwrap_or_default().as_bytes(),
        input.program.publisher.as_bytes(),
    ];
    let access = proof::authenticate(&mut tx, registration, proof, &fields).await?;
    let within_budget = budget::spend_device(&mut tx, proof.device_id).await?;
    let Access::Released(session) = access else {
        tx.commit().await.map_err(shared::unavailable)?;
        return Err(Failure::Unauthorized);
    };
    if !within_budget {
        tx.commit().await.map_err(shared::unavailable)?;
        return Err(Failure::TooManyRequests);
    }
    let facts = Facts {
        session: &session,
        device: proof.device_id,
        selected,
        scheme: input.algorithm,
        digest_sha256: shared::hex(digest::digest(&SHA256, &to_sign).as_ref()),
        program: &input.program,
    };
    let Allowed {
        mut tx,
        certificate,
        rule,
    } = allow(tx, &facts).await?;

    // The scheme and the digest length were checked above. Sign, write the
    // event, commit, and only then release the signature.
    let context = CertificateContext::for_version(session.organization_id, selected.version);
    let signature = vault
        .sign_authorized(
            LocalSignRequest {
                context,
                scheme,
                digest: &to_sign,
            },
            &certificate.certificate_der,
            &certificate.envelope,
            |operation, _| {
                operation.context == context
                    && operation.scheme == scheme
                    && operation.digest == to_sign.as_slice()
            },
        )
        .map_err(shared::unavailable)?;
    let event = facts.event(EventKind::CertificateUsedNative, Some(&rule));
    let receipt = sinete_db::custody_ledger::append(&mut tx, &event)
        .await
        .map_err(shared::unavailable)?;
    tx.commit().await.map_err(shared::unavailable)?;
    Ok(Signed {
        signature: URL_SAFE_NO_PAD.encode(signature),
        ledger_seq: receipt.seq,
    })
}

/// What the decision checks hand to the signature: the open transaction that
/// holds the locks, the key material and the grant that allowed it.
struct Allowed {
    tx: Transaction<'static, Postgres>,
    certificate: StoredKey,
    rule: Rule,
}

/// The checks after the proof: the organization's switch, the certificate, the
/// grant, its confirmation and the budget. A no is recorded and committed
/// before it is answered.
async fn allow(
    mut tx: Transaction<'static, Postgres>,
    facts: &Facts<'_>,
) -> Result<Allowed, Failure> {
    let session = facts.session;
    let selected = facts.selected;
    // The organization's switch. NULL, an organization that never set it, is off.
    let enabled: Option<bool> = sqlx::query_scalar("SELECT custody.lock_native_use_setting($1)")
        .bind(session.organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(shared::unavailable)?;
    if enabled != Some(true) {
        return Err(deny(tx, facts, None, "native_off", Failure::Denied("native_off")).await);
    }

    let certificate: Option<StoredKey> = sqlx::query_as(concat!(
        "SELECT cert.certificate_der, cert.envelope, ",
        bounded_intermediates!(),
        " FROM custody.vault_a1_inventory AS cert
         WHERE cert.organization_id = $1 AND cert.id = $2 AND cert.version_id = $3
         FOR SHARE OF cert NOWAIT",
    ))
    .bind(session.organization_id)
    .bind(selected.id)
    .bind(selected.version)
    .bind(MAX_CHAIN_BYTES)
    .fetch_optional(&mut *tx)
    .await
    .map_err(shared::unavailable)?;
    let Some(certificate) = certificate else {
        let failure = Failure::Denied("certificate_version");
        return Err(deny(tx, facts, None, "certificate_version", failure).await);
    };

    let now = u64::try_from(shared::now_seconds()).map_err(shared::unavailable)?;
    let usable = certificate
        .certificate_intermediates
        .as_ref()
        .is_some_and(|chain| {
            shared::valid_chain_until(&certificate.certificate_der, chain, now).is_some()
        });
    if !usable {
        let failure = Failure::Denied("certificate_version");
        return Err(deny(tx, facts, None, "certificate_version", failure).await);
    }

    // Judge by the grant the list prefers and hold that row until commit.
    let rule = match locked_rule(&mut tx, session, selected).await? {
        Some(rule) if rule.id == selected.grant && rule.revision == selected.revision => rule,
        _ => {
            let failure = Failure::Denied("native_grant");
            return Err(deny(tx, facts, None, "native_grant", failure).await);
        }
    };
    if !rule.authorized {
        let failure = Failure::Denied("confirmation_required");
        return Err(deny(tx, facts, Some(&rule), "confirmation_required", failure).await);
    }

    // The budget. Nothing is spent unless it covers this signature, and the
    // spend rolls back with the transaction if the signature is not made.
    let retry_after = budget::spend(
        &mut tx,
        session.organization_id,
        session.user_id,
        facts.device,
        selected.id,
    )
    .await?;
    if let Some(seconds) = retry_after {
        return Err(deny(tx, facts, Some(&rule), "budget", Failure::Budget(seconds)).await);
    }
    Ok(Allowed {
        tx,
        certificate,
        rule,
    })
}

/// Returns the same preferred grant as the list, locked until the decision commits.
async fn locked_rule(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    selected: Selected,
) -> Result<Option<Rule>, Failure> {
    sqlx::query_as(
        "SELECT g.id, g.organization, g.revision,
                (g.confirmation = 'provider_session'
                 OR COALESCE($4 > pg_catalog.clock_timestamp(), FALSE)) AS authorized
         FROM custody.lock_preferred_native_use_rule($1, $2, $3) AS g",
    )
    .bind(session.organization_id)
    .bind(session.user_id)
    .bind(selected.id)
    .bind(session.use_confirmed_until)
    .fetch_optional(&mut **tx)
    .await
    .map_err(shared::unavailable)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn the_six_scheme_names_have_the_length_of_their_hash() {
        for (name, length) in [
            ("rsa-pkcs1-sha256", 32),
            ("rsa-pss-sha256", 32),
            ("rsa-pkcs1-sha384", 48),
            ("rsa-pss-sha384", 48),
            ("rsa-pkcs1-sha512", 64),
            ("rsa-pss-sha512", 64),
        ] {
            assert_eq!(parse_scheme(name).unwrap().digest_len(), length, "{name}");
        }
        for bad in [
            "",
            "rsa-pkcs1-sha1",
            "ecdsa-sha256",
            "RSA-PSS-SHA256",
            "rsa-pss-sha256 ",
        ] {
            assert!(parse_scheme(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_program_claim_is_bounded_printable_text_and_a_lower_case_hash() {
        fn claim<'a>(path: &'a str, sha256: Option<&'a str>, publisher: &'a str) -> Program<'a> {
            Program {
                path,
                sha256,
                publisher,
            }
        }
        let hash = "a".repeat(64);
        assert!(claim("", None, "").valid());
        assert!(!claim("", Some(""), "").valid());
        assert!(claim("/Applications/Safari.app", Some(&hash), "Apple Inc.").valid());
        assert!(!claim("bad\npath", None, "").valid());
        assert!(!claim("", None, "bad\u{7}publisher").valid());
        assert!(!claim("", Some(&"A".repeat(64)), "").valid());
        assert!(!claim("", Some(&"a".repeat(63)), "").valid());
        assert!(!claim("", Some(&"g".repeat(64)), "").valid());
        assert!(!claim(&"p".repeat(MAX_PROGRAM_PATH + 1), None, "").valid());
        assert!(!claim("", None, &"p".repeat(MAX_PROGRAM_PUBLISHER + 1)).valid());
    }
}
