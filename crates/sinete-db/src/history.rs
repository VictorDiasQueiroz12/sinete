//! Organization-scoped projections of the canonical audit ledger.

use sqlx::{Postgres, Transaction};
use uuid::Uuid;

const PAGE_SIZE: usize = 25;
const SCAN_LIMIT: i64 = 256;
const MAX_PAYLOAD: i32 = 8192;
const MAX_ATTRIBUTES: u64 = 64;

/// A known ledger action that is safe to display in the console.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Console sign-in.
    Login,
    /// Console sign-out.
    Logout,
    /// The first administrator initialized the organization.
    Bootstrap,
    /// An invitation was issued.
    InviteIssued,
    /// An invitation was revoked.
    InviteRevoked,
    /// A user joined or was provisioned by the identity provider.
    UserJoined,
    /// A local user linked an external identity.
    IdentityLinked,
    /// A user was disabled.
    UserDisabled,
    /// An operator activated a custody SSO policy revision.
    SsoPolicyActivated,
    /// The provider withdrew admission for a previously linked account.
    AdmissionRevoked,
    /// A newly observed role reduced the account's protected access.
    RoleReduced,
    /// A software certificate was imported into custody.
    A1Imported,
    /// A staged software certificate was replaced.
    A1Updated,
    /// A software certificate was removed from custody.
    A1Deleted,
    /// An external certificate reference was registered.
    A3Registered,
    /// An external certificate reference was updated.
    A3Updated,
    /// An external certificate reference was removed.
    A3Deleted,
    /// An administrator proposed a draft certificate usage rule.
    CertificateUsageProposed,
    /// An administrator changed the confirmation for a draft certificate usage rule.
    CertificateUsageConfirmationChanged,
    /// An administrator withdrew a draft certificate usage rule.
    CertificateUsageWithdrawn,
    /// An administrator submitted a publication to the approval quorum.
    A1UsagePublicationRequested,
    /// An administrator requested withdrawal of an active grant.
    A1UsageWithdrawalRequested,
    /// The Vault activated the approved usage grant.
    A1UsagePublished,
    /// The Vault withdrew the approved usage grant.
    A1UsageWithdrawn,
    /// The operator granted local rule approval membership.
    CustodyQuorumGranted,
    /// The operator removed local rule approval membership.
    CustodyQuorumRevoked,
    /// The vault signed with a certificate.
    CertificateUsed,
    /// The vault rejected an operation under its policy.
    PolicyDenied,
    /// A proxied portal session was opened.
    SessionOpened,
}

/// The displayed outcome of a known action.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The action completed.
    Completed,
    /// The request was allowed.
    Allowed,
    /// The request was denied.
    Denied,
}

/// A row stripped of raw ledger data and unrecognized attributes.
pub struct Entry {
    /// UTC time of the event in ISO 8601 notation.
    pub occurred_at: String,
    /// UTC time in the console's display format.
    pub date_label: String,
    /// An internal account identifier that the caller must resolve within the organization.
    pub actor_id: Option<Uuid>,
    /// The recognized action.
    pub action: Action,
    /// The recognized result.
    pub outcome: Outcome,
}

/// One window of history and its continuation cursor.
pub struct Page {
    /// Matching organization records, ordered newest first.
    pub entries: Vec<Entry>,
    /// Exclusive sequence cursor for the next page, when older rows exist.
    pub next_before: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct StoredEvent {
    seq: i64,
    event_id: Uuid,
    occurred_at: String,
    date_label: String,
    payload: Option<Vec<u8>>,
}

/// Reads a bounded window without writing to or rewriting the ledger.
///
/// Events outside the organization's scope, unknown actions, and oversized or
/// malformed payloads are omitted. A page with a continuation can be empty
/// when the scan window contains no visible records.
///
/// # Errors
/// Returns a database error if the query cannot be completed.
pub async fn load(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    before: Option<i64>,
) -> Result<Page, sqlx::Error> {
    let rows: Vec<StoredEvent> = sqlx::query_as(
        r#"SELECT seq, event_id,
             to_char(uuid_extract_timestamp(event_id) AT TIME ZONE 'UTC',
                     'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS occurred_at,
             to_char(uuid_extract_timestamp(event_id) AT TIME ZONE 'UTC',
                     'DD/MM/YYYY HH24:MI:SS') AS date_label,
             CASE WHEN octet_length(payload) <= $3 THEN payload END AS payload
           FROM public.ledger_entries
           WHERE chain = 'main' AND seq <= $1 ORDER BY seq DESC LIMIT $2"#,
    )
    .bind(before.map_or(i64::MAX, |seq| seq.saturating_sub(1)))
    .bind(SCAN_LIMIT + 1)
    .bind(MAX_PAYLOAD)
    .fetch_all(&mut **tx)
    .await?;
    let organization = organization.to_string();
    let mut rows = rows.into_iter().peekable();
    let mut entries = Vec::with_capacity(PAGE_SIZE);
    let mut last_scanned = None;
    for _ in 0..SCAN_LIMIT {
        let Some(row) = rows.next() else { break };
        last_scanned = Some(row.seq);
        let decoded = row
            .payload
            .as_deref()
            .and_then(|bytes| decode(row.event_id, bytes, &organization));
        if let Some((action, outcome, actor_id)) = decoded {
            entries.push(Entry {
                occurred_at: row.occurred_at,
                date_label: row.date_label,
                actor_id,
                action,
                outcome,
            });
        }
        if entries.len() == PAGE_SIZE {
            break;
        }
    }
    Ok(Page {
        entries,
        next_before: last_scanned.filter(|_| rows.peek().is_some()),
    })
}

fn decode(id: Uuid, payload: &[u8], organization: &str) -> Option<(Action, Outcome, Option<Uuid>)> {
    let mut bytes = payload.strip_prefix(id.as_bytes().as_slice())?;
    let kind = string(&mut bytes)?;
    let actor = string(&mut bytes)?;
    let count = number(&mut bytes)?;
    if count > MAX_ATTRIBUTES {
        return None;
    }

    let mut organization_id = None;
    let mut action = None;
    let mut outcome = None;
    let mut previous_key = None;
    for _ in 0..count {
        let key = string(&mut bytes)?;
        let value = string(&mut bytes)?;
        if previous_key.is_some_and(|previous| previous >= key) {
            return None;
        }
        previous_key = Some(key);
        match key {
            "organization_id" => organization_id = Some(value),
            "action" => action = Some(value),
            "outcome" => outcome = Some(value),
            _ => {}
        }
    }
    if !bytes.is_empty() || organization_id != Some(organization) {
        return None;
    }
    let (action, outcome) = displayed_action(kind, action, outcome)?;
    let actor_id = actor
        .strip_prefix("user:")
        .and_then(|id| Uuid::parse_str(id).ok());
    Some((action, outcome, actor_id))
}

fn displayed_action(
    kind: &str,
    action: Option<&str>,
    outcome: Option<&str>,
) -> Option<(Action, Outcome)> {
    let completed = Outcome::Completed;
    match (kind, action, outcome) {
        ("sinete.console.login", Some("console.logout"), None) => Some((Action::Logout, completed)),
        ("sinete.console.login", None, Some("allowed")) => Some((Action::Login, Outcome::Allowed)),
        ("sinete.console.login", None, Some("denied")) => Some((Action::Login, Outcome::Denied)),
        ("sinete.rule.changed", Some(change), _) => {
            rule_change(change).map(|action| (action, completed))
        }
        ("sinete.certificate.used", _, _) => Some((Action::CertificateUsed, completed)),
        ("sinete.policy.denied", _, _) => Some((Action::PolicyDenied, Outcome::Denied)),
        ("sinete.session.opened", _, _) => Some((Action::SessionOpened, completed)),
        _ => None,
    }
}

fn rule_change(action: &str) -> Option<Action> {
    match action {
        "console.bootstrap.claimed" | "console.oidc.bootstrap" => Some(Action::Bootstrap),
        "console.invite.issued" => Some(Action::InviteIssued),
        "console.invite.revoked" => Some(Action::InviteRevoked),
        "console.invite.claimed" | "console.oidc.provisioned" => Some(Action::UserJoined),
        "console.oidc.linked" => Some(Action::IdentityLinked),
        "console.oidc.admission_revoked" => Some(Action::AdmissionRevoked),
        "console.oidc.role_reduced" => Some(Action::RoleReduced),
        "console.user.disabled" => Some(Action::UserDisabled),
        "console.sso_policy.activated" => Some(Action::SsoPolicyActivated),
        "vault.a1.imported" => Some(Action::A1Imported),
        "vault.a1.updated" => Some(Action::A1Updated),
        "vault.a1.deleted" => Some(Action::A1Deleted),
        "console.a3.registered" => Some(Action::A3Registered),
        "console.a3.updated" => Some(Action::A3Updated),
        "console.a3.deleted" => Some(Action::A3Deleted),
        "console.certificate_usage.proposed" => Some(Action::CertificateUsageProposed),
        "console.certificate_usage.confirmation_changed" => {
            Some(Action::CertificateUsageConfirmationChanged)
        }
        "console.certificate_usage.withdrawn" => Some(Action::CertificateUsageWithdrawn),
        "console.a1_usage.publication_requested" => Some(Action::A1UsagePublicationRequested),
        "console.a1_usage.withdrawal_requested" => Some(Action::A1UsageWithdrawalRequested),
        "vault.a1_usage.published" => Some(Action::A1UsagePublished),
        "vault.a1_usage.withdrawn" => Some(Action::A1UsageWithdrawn),
        "console.custody_quorum.granted" => Some(Action::CustodyQuorumGranted),
        "console.custody_quorum.revoked" => Some(Action::CustodyQuorumRevoked),
        _ => None,
    }
}

fn number(bytes: &mut &[u8]) -> Option<u64> {
    let (head, rest) = bytes.split_at_checked(8)?;
    *bytes = rest;
    Some(u64::from_be_bytes(head.try_into().ok()?))
}

fn string<'a>(bytes: &mut &'a [u8]) -> Option<&'a str> {
    let size = usize::try_from(number(bytes)?).ok()?;
    let (head, rest) = bytes.split_at_checked(size)?;
    *bytes = rest;
    std::str::from_utf8(head).ok()
}

#[cfg(test)]
mod tests {
    use sinete_core::{
        audit::{AuditEvent, EventKind},
        id::ActorId,
        ledger::{Head, link},
    };
    #[cfg(sinete_db_tests)]
    use sqlx::PgPool;

    use super::*;

    fn rule_event(organization: Uuid, actor: Uuid, action: &str) -> AuditEvent {
        AuditEvent::new(
            EventKind::RuleChanged,
            ActorId::new(format!("user:{actor}")),
        )
        .with("action", action)
        .with("organization_id", organization.to_string())
    }

    #[test]
    fn canonical_rows_are_scoped_and_allowlisted() {
        let organization = Uuid::now_v7();
        let actor = Uuid::now_v7();
        let event = rule_event(organization, actor, "vault.a1.imported");
        let row = link(Head::EMPTY, &event);
        let id = Uuid::from_bytes(*event.id().as_bytes());
        assert!(matches!(
            decode(id, row.payload(), &organization.to_string()),
            Some((Action::A1Imported, Outcome::Completed, Some(user))) if user == actor
        ));
        assert!(decode(id, row.payload(), &Uuid::now_v7().to_string()).is_none());
        assert!(decode(Uuid::now_v7(), row.payload(), &organization.to_string()).is_none());
        assert!(
            decode(
                id,
                &row.payload()[..row.payload().len() - 1],
                &organization.to_string()
            )
            .is_none()
        );

        for (name, expected) in [
            (
                "console.certificate_usage.proposed",
                Action::CertificateUsageProposed,
            ),
            (
                "console.certificate_usage.withdrawn",
                Action::CertificateUsageWithdrawn,
            ),
        ] {
            let event = rule_event(organization, actor, name);
            let row = link(Head::EMPTY, &event);
            let id = Uuid::from_bytes(*event.id().as_bytes());
            assert!(matches!(
                decode(id, row.payload(), &organization.to_string()),
                Some((action, Outcome::Completed, Some(user))) if action == expected && user == actor
            ));
        }

        let event = rule_event(organization, actor, "unknown.action");
        let row = link(Head::EMPTY, &event);
        assert!(
            decode(
                Uuid::from_bytes(*event.id().as_bytes()),
                row.payload(),
                &organization.to_string()
            )
            .is_none()
        );
    }

    #[cfg(sinete_db_tests)]
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn paging_reads_only_organization_rows(pool: PgPool) {
        let organization = Uuid::now_v7();
        let other_organization = Uuid::now_v7();
        let actor = Uuid::now_v7();
        let mut tx = pool.begin().await.unwrap();
        for _ in 0..=PAGE_SIZE {
            crate::custody_ledger::append(
                &mut tx,
                &rule_event(organization, actor, "vault.a1.imported"),
            )
            .await
            .unwrap();
        }
        crate::custody_ledger::append(
            &mut tx,
            &rule_event(other_organization, actor, "vault.a1.deleted"),
        )
        .await
        .unwrap();
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();
        let first = load(&mut tx, organization, None).await.unwrap();
        assert_eq!(first.entries.len(), PAGE_SIZE);
        assert!(first.next_before.is_some());
        assert!(
            first
                .entries
                .iter()
                .all(|entry| entry.action == Action::A1Imported)
        );

        let second = load(&mut tx, organization, first.next_before)
            .await
            .unwrap();
        assert_eq!(second.entries.len(), 1);
        assert!(second.next_before.is_none());
        assert!(second.entries[0].occurred_at.ends_with('Z'));
    }
}
