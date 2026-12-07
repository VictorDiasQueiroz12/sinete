use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{Application, Confirmation, Scope};
use crate::auth::AuthError;
use crate::store::{self, Session};

pub(super) struct Page {
    /// The certificate of a certificate's page; nil on a person's page.
    pub(super) certificate_id: Uuid,
    pub(super) target_name: String,
    pub(super) target_disabled: bool,
    pub(super) candidates: Vec<Candidate>,
    pub(super) entries: Vec<Entry>,
}

#[derive(sqlx::FromRow)]
pub(super) struct Candidate {
    pub(super) id: Uuid,
    pub(super) label: String,
}

#[derive(sqlx::FromRow)]
pub(super) struct Entry {
    pub(super) id: Uuid,
    /// `None`: the rule is for everyone admitted to the organization.
    pub(super) user_id: Option<Uuid>,
    pub(super) certificate_label: String,
    pub(super) user_label: String,
    pub(super) user_disabled: bool,
    pub(super) application_id: String,
    #[sqlx(try_from = "String")]
    pub(super) confirmation: Confirmation,
    pub(super) active_confirmation: Option<String>,
    pub(super) active_revision: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct Draft {
    id: Uuid,
    certificate_id: Uuid,
    /// `None`: the rule is for everyone admitted to the organization.
    user_id: Option<Uuid>,
    application_id: String,
    confirmation: String,
}

#[derive(sqlx::FromRow)]
struct ActiveGrant {
    confirmation: String,
    active: bool,
    revision: i64,
}

fn scope_ids(scope: Scope) -> (Option<Uuid>, Option<Uuid>) {
    match scope {
        Scope::Certificate(id) => (Some(id), None),
        Scope::User(id) => (None, Some(id)),
    }
}

pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    scope: Scope,
) -> Result<Page, AuthError> {
    let (target_name, target_disabled, candidates) = match scope {
        Scope::Certificate(id) => {
            let name: String = sqlx::query_scalar(
                "SELECT label FROM custody.vault_a1_inventory
                 WHERE organization_id = $1 AND id = $2",
            )
            .bind(organization)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(AuthError::Conflict)?;
            let users = sqlx::query_as(
                "SELECT id, display_name || ' · @' || username AS label FROM custody.console_users
                 WHERE organization_id = $1 AND disabled_at IS NULL ORDER BY display_name, id",
            )
            .bind(organization)
            .fetch_all(&mut **tx)
            .await?;
            (name, false, users)
        }
        Scope::User(id) => {
            let (name, disabled): (String, bool) = sqlx::query_as(
                "SELECT display_name, disabled_at IS NOT NULL FROM custody.console_users
                 WHERE organization_id = $1 AND id = $2",
            )
            .bind(organization)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(AuthError::Conflict)?;
            let certificates = if disabled {
                Vec::new()
            } else {
                sqlx::query_as(
                    "SELECT id, label || ' · …' || right(fingerprint, 8) AS label
                     FROM custody.vault_a1_inventory
                     WHERE organization_id = $1 ORDER BY label, id",
                )
                .bind(organization)
                .fetch_all(&mut **tx)
                .await?
            };
            (name, disabled, certificates)
        }
    };

    let (certificate, user) = scope_ids(scope);
    let entries = sqlx::query_as(
        "SELECT d.id, d.user_id, c.label || ' · …' || right(c.fingerprint, 8) AS certificate_label,
                COALESCE(u.display_name || ' · @' || u.username,
                         'Todos os usuários da organização') AS user_label,
                COALESCE(u.disabled_at IS NOT NULL, FALSE) AS user_disabled,
                d.application_id, d.confirmation,
                CASE WHEN g.active THEN g.confirmation END AS active_confirmation,
                CASE WHEN g.active THEN g.revision END AS active_revision
         FROM custody.console_a1_usage_drafts d
         JOIN custody.vault_a1_inventory c
           ON c.organization_id = d.organization_id AND c.id = d.certificate_id
         LEFT JOIN custody.console_users u
           ON u.organization_id = d.organization_id AND u.id = d.user_id
         LEFT JOIN custody.a1_usage_grants g
           ON g.organization_id = d.organization_id AND g.user_id IS NOT DISTINCT FROM d.user_id
          AND g.certificate_id = d.certificate_id AND g.application_id = d.application_id
          AND g.version_id IS NULL
         WHERE d.organization_id = $1 AND d.version_id IS NULL
           AND ($2::uuid IS NULL OR d.certificate_id = $2)
           AND ($3::uuid IS NULL OR d.user_id = $3)
         ORDER BY c.label, u.display_name, d.application_id, d.id",
    )
    .bind(organization)
    .bind(certificate)
    .bind(user)
    .fetch_all(&mut **tx)
    .await?;

    Ok(Page {
        certificate_id: certificate.unwrap_or_default(),
        target_name,
        target_disabled,
        candidates,
        entries,
    })
}

/// Saves a draft rule for `user` (`None`: everyone admitted to the
/// organization, decision G10) to use `certificate` on `application`. The rule
/// names the certificate: it keeps applying when the certificate is renewed
/// (decision G12).
pub(super) async fn add(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    certificate: Uuid,
    user: Option<Uuid>,
    application: &str,
    confirmation: Confirmation,
) -> Result<(), AuthError> {
    let (scoped_certificate, scoped_user) = scope_ids(scope);
    if scoped_certificate.is_some_and(|expected| expected != certificate)
        || scoped_user.is_some_and(|expected| Some(expected) != user)
    {
        return Err(AuthError::Conflict);
    }

    if let Some(user) = user {
        // Hold the person while the draft is written, so a simultaneous
        // disabling waits for this transaction.
        sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM custody.console_users
             WHERE organization_id = $1 AND id = $2 AND disabled_at IS NULL
             FOR SHARE NOWAIT",
        )
        .bind(actor.organization_id)
        .bind(user)
        .fetch_optional(&mut **tx)
        .await
        .map_err(lock_conflict)?
        .ok_or(AuthError::Conflict)?;
    }

    let draft: Draft = sqlx::query_as(
        "INSERT INTO custody.console_a1_usage_drafts
            (id, organization_id, certificate_id, user_id, application_id, confirmation)
         SELECT $1, c.organization_id, c.id, u.id, $5, $6
         FROM custody.vault_a1_inventory c
         LEFT JOIN custody.console_users u
           ON u.organization_id = c.organization_id AND u.id = $4
         WHERE c.organization_id = $2 AND c.id = $3
           AND ($4::uuid IS NULL OR (u.id IS NOT NULL AND u.disabled_at IS NULL))
         ON CONFLICT DO NOTHING
         RETURNING id, certificate_id, user_id, application_id, confirmation",
    )
    .bind(Uuid::now_v7())
    .bind(actor.organization_id)
    .bind(certificate)
    .bind(user)
    .bind(application)
    .bind(confirmation.value())
    .fetch_optional(&mut **tx)
    .await
    .map_err(lock_conflict)?
    .ok_or(AuthError::Conflict)?;
    record(tx, actor, "console.certificate_usage.proposed", &draft).await
}

/// A lock held by another transaction (`55P03`) or a vanished referenced row
/// (`23503`) is a conflict the person can retry; anything else is an error.
fn lock_conflict(error: sqlx::Error) -> AuthError {
    if error
        .as_database_error()
        .is_some_and(|db| matches!(db.code().as_deref(), Some("55P03" | "23503")))
    {
        return AuthError::Conflict;
    }
    error.into()
}

pub(super) async fn set_confirmation(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    id: Uuid,
    current: Confirmation,
    confirmation: Confirmation,
) -> Result<(), AuthError> {
    let (certificate, user) = scope_ids(scope);
    let draft: Draft = sqlx::query_as(
        "UPDATE custody.console_a1_usage_drafts d SET confirmation = $6
         FROM custody.vault_a1_inventory c
         WHERE d.organization_id = $1 AND d.id = $2 AND d.version_id IS NULL
           AND ($3::uuid IS NULL OR d.certificate_id = $3)
           AND ($4::uuid IS NULL OR d.user_id = $4)
           AND c.organization_id = d.organization_id AND c.id = d.certificate_id
           AND d.confirmation = $5
           AND (d.user_id IS NULL OR EXISTS (
                SELECT 1 FROM custody.console_users u
                WHERE u.organization_id = d.organization_id AND u.id = d.user_id
                  AND u.disabled_at IS NULL))
         RETURNING d.id, d.certificate_id, d.user_id, d.application_id, d.confirmation",
    )
    .bind(actor.organization_id)
    .bind(id)
    .bind(certificate)
    .bind(user)
    .bind(current.value())
    .bind(confirmation.value())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Conflict)?;
    if current != confirmation {
        record(
            tx,
            actor,
            "console.certificate_usage.confirmation_changed",
            &draft,
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn remove(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    draft: Uuid,
) -> Result<(), AuthError> {
    let locked = lock_draft(tx, actor, scope, draft).await?;
    if active_grant(tx, actor, &locked)
        .await?
        .is_some_and(|grant| grant.active)
    {
        return Err(AuthError::Conflict);
    }
    let (certificate, user) = scope_ids(scope);
    let removed: Draft = sqlx::query_as(
        "DELETE FROM custody.console_a1_usage_drafts d USING custody.vault_a1_inventory c
         WHERE d.organization_id = $1 AND d.id = $2 AND d.version_id IS NULL
           AND ($3::uuid IS NULL OR d.certificate_id = $3)
           AND ($4::uuid IS NULL OR d.user_id = $4)
           AND c.organization_id = d.organization_id AND c.id = d.certificate_id
         RETURNING d.id, d.certificate_id, d.user_id, d.application_id, d.confirmation",
    )
    .bind(actor.organization_id)
    .bind(draft)
    .bind(certificate)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Conflict)?;
    record(tx, actor, "console.certificate_usage.withdrawn", &removed).await
}

async fn lock_draft(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    id: Uuid,
) -> Result<Draft, AuthError> {
    let (certificate, user) = scope_ids(scope);
    sqlx::query_as(
        "SELECT d.id, d.certificate_id, d.user_id, d.application_id, d.confirmation
         FROM custody.console_a1_usage_drafts d
         JOIN custody.vault_a1_inventory c ON c.organization_id = d.organization_id
          AND c.id = d.certificate_id
         WHERE d.organization_id = $1 AND d.id = $2 AND d.version_id IS NULL
           AND ($3::uuid IS NULL OR d.certificate_id = $3)
           AND ($4::uuid IS NULL OR d.user_id = $4)
         FOR UPDATE OF d",
    )
    .bind(actor.organization_id)
    .bind(id)
    .bind(certificate)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Conflict)
}

async fn active_grant(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    draft: &Draft,
) -> Result<Option<ActiveGrant>, AuthError> {
    Ok(sqlx::query_as(
        "SELECT confirmation, active, revision FROM custody.a1_usage_grants
         WHERE organization_id = $1 AND user_id IS NOT DISTINCT FROM $2
           AND certificate_id = $3 AND application_id = $4 AND version_id IS NULL",
    )
    .bind(actor.organization_id)
    .bind(draft.user_id)
    .bind(draft.certificate_id)
    .bind(&draft.application_id)
    .fetch_optional(&mut **tx)
    .await?)
}

/// The workspace id of `actor` when they are an administrator allowed to
/// publish rules (a live administrator lease and membership of an
/// administrator group), else `None`.
pub(super) async fn proposer(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
) -> Result<Option<String>, AuthError> {
    Ok(
        sqlx::query_scalar("SELECT custody.a1_usage_proposer($1, $2, $3, $4)")
            .bind(actor.user_id)
            .bind(actor.organization_id)
            .bind(actor.id)
            .bind(&actor.issuer)
            .fetch_one(&mut **tx)
            .await?,
    )
}

/// Publishes (`publish`) or withdraws the rule in draft `id` at once, by the
/// administrator `actor`, with no second approver (decision G11). The grant
/// and its ledger event commit in the caller's transaction.
///
/// `Forbidden` when `actor` is not an administrator or the portal is not
/// available in this environment; `Conflict` when the draft, the user or the
/// certificate changed or the rule is already in the requested state.
pub(super) async fn publish(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    id: Uuid,
    publish: bool,
    applications: &[Application],
) -> Result<(), AuthError> {
    if proposer(tx, actor).await?.is_none() {
        return Err(AuthError::Forbidden);
    }
    let draft = lock_draft(tx, actor, scope, id).await?;
    let available = applications
        .iter()
        .any(|app| app.available && app.id == draft.application_id);
    if publish && !available {
        return Err(AuthError::Forbidden);
    }
    let current = active_grant(tx, actor, &draft).await?;
    // A disabled portal's rule can still be withdrawn.
    let confirmation = match (publish, current.as_ref()) {
        (true, Some(grant)) if grant.active && grant.confirmation == draft.confirmation => {
            return Err(AuthError::Conflict);
        }
        (true, _) => draft.confirmation.as_str(),
        (false, Some(grant)) if grant.active => grant.confirmation.as_str(),
        (false, _) => return Err(AuthError::Conflict),
    };
    let base_revision = current.as_ref().map_or(0, |grant| grant.revision);
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT custody.publish_a1_usage_rule($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(actor.organization_id)
    .bind(actor.user_id)
    .bind(actor.id)
    .bind(&actor.issuer)
    .bind(draft.user_id)
    .bind(draft.certificate_id)
    .bind(&draft.application_id)
    .bind(confirmation)
    .bind(publish)
    .bind(base_revision)
    .fetch_one(&mut **tx)
    .await?;
    let revision = revision.ok_or(AuthError::Conflict)?;
    let action = if publish {
        "console.a1_usage.published_by_administrator"
    } else {
        "console.a1_usage.withdrawn_by_administrator"
    };
    store::audit(
        tx,
        &store::user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", action)
            .with("approval", "administrator_without_second_approver")
            .with("draft_id", draft.id.to_string())
            .with("certificate_id", draft.certificate_id.to_string())
            .with("audience", audience(draft.user_id))
            .with(
                "user_id",
                draft.user_id.map_or_else(String::new, |id| id.to_string()),
            )
            .with("application_id", draft.application_id.as_str())
            .with("confirmation", confirmation)
            .with("revision", revision.to_string()),
    )
    .await
}

/// Who a rule covers, as the ledger words it.
fn audience(user: Option<Uuid>) -> &'static str {
    if user.is_some() {
        "user"
    } else {
        "organization"
    }
}

async fn record(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    action: &'static str,
    draft: &Draft,
) -> Result<(), AuthError> {
    store::audit(
        tx,
        &store::user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", action)
            .with("draft_id", draft.id.to_string())
            .with("certificate_id", draft.certificate_id.to_string())
            .with("audience", audience(draft.user_id))
            .with(
                "user_id",
                draft.user_id.map_or_else(String::new, |id| id.to_string()),
            )
            .with("application_id", draft.application_id.as_str())
            .with("confirmation", draft.confirmation.as_str()),
    )
    .await
}

#[cfg(all(test, sinete_db_tests))]
#[allow(
    clippy::unwrap_used,
    reason = "a failed fixture must fail its database test"
)]
pub(in crate::usage) mod tests {
    use sqlx::PgPool;

    use super::*;

    pub(in crate::usage) const APPLICATION: &str = "br/ecac";

    pub(in crate::usage) struct Fixture {
        pub(in crate::usage) actor: Session,
        pub(in crate::usage) member: Uuid,
        pub(in crate::usage) certificate: Uuid,
    }

    pub(in crate::usage) async fn seed(
        tx: &mut Transaction<'_, Postgres>,
        origin: &str,
    ) -> Fixture {
        let organization = Uuid::now_v7();
        let admin = Uuid::now_v7();
        let member = Uuid::now_v7();
        let certificate = Uuid::now_v7();
        let version = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin)
             VALUES ($1, 'Organization', $2)",
        )
        .bind(organization)
        .bind(origin)
        .execute(&mut **tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'admin', 'Admin', TRUE), ($3, $2, 'member', 'Member', FALSE)",
        )
        .bind(admin)
        .bind(organization)
        .bind(member)
        .execute(&mut **tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.vault_a1_inventory
                (id, organization_id, label, version_id, certificate_der, envelope, fingerprint)
             VALUES ($1, $2, 'Payroll', $3, decode('01', 'hex'), decode('02', 'hex'), repeat('a', 64))",
        )
        .bind(certificate)
        .bind(organization)
        .bind(version)
        .execute(&mut **tx)
        .await
        .unwrap();
        Fixture {
            actor: Session {
                issuer: "https://sso.example.test".to_owned(),
                id: Uuid::now_v7(),
                user_id: admin,
                organization_id: organization,
                is_admin: true,
                is_auditor: false,
                oidc_registration: None,
                expires_at: i64::MAX,
                oidc_privileged_until: None,
                display_name: "Admin".into(),
                organization_name: "Organization".into(),
            },
            member,
            certificate,
        }
    }

    /// Gives the fixture's administrator what `custody.primary_admin_org`
    /// checks: an SSO link, a live session with an administrator lease and
    /// membership of an administrator group of the workspace organization.
    pub(in crate::usage) async fn make_admin(tx: &mut Transaction<'_, Postgres>, local: &Fixture) {
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
                 (issuer, subject, user_id, last_oidc_issued_at, last_oidc_admin)
             VALUES ($1, $2, $3, 1, TRUE)",
        )
        .bind(&local.actor.issuer)
        .bind(format!("admin-{}", local.actor.user_id))
        .bind(local.actor.user_id)
        .execute(&mut **tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_sessions
                 (proof_hash, id, user_id, expires_at, oidc_registration, oidc_admin_issued_at,
                  oidc_privileged_until)
             VALUES (sha256(uuid_send($1)), $1, $2, clock_timestamp() + interval '1 hour',
                     decode(repeat('01', 32), 'hex'), 1, clock_timestamp() + interval '30 minutes')",
        )
        .bind(local.actor.id)
        .bind(local.actor.user_id)
        .execute(&mut **tx)
        .await
        .unwrap();
        let group = format!("admins-{}", local.actor.organization_id);
        sqlx::query(
            "INSERT INTO public.console_groups (id, org_id, name, admin)
             SELECT $1, o.primary_id, 'Administrators', TRUE FROM custody.primary_organizations o
             WHERE o.custody_id = $2",
        )
        .bind(&group)
        .bind(local.actor.organization_id)
        .execute(&mut **tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO public.console_group_members (group_id, user_id, source)
             SELECT $1, u.primary_id, 'local' FROM custody.primary_users u WHERE u.custody_id = $2",
        )
        .bind(&group)
        .bind(local.actor.user_id)
        .execute(&mut **tx)
        .await
        .unwrap();
    }

    async fn rule(tx: &mut Transaction<'_, Postgres>, local: &Fixture) -> Option<(bool, i64)> {
        sqlx::query_as(
            "SELECT active, revision FROM custody.a1_usage_grants
             WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(local.actor.organization_id)
        .bind(local.member)
        .fetch_optional(&mut **tx)
        .await
        .unwrap()
    }

    pub(in crate::usage) async fn ledger_mentions(
        tx: &mut Transaction<'_, Postgres>,
        text: &str,
    ) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM public.ledger_entries
             WHERE position(convert_to($1, 'UTF8') in payload) > 0",
        )
        .bind(text)
        .fetch_one(&mut **tx)
        .await
        .unwrap()
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn an_admin_publishes_a_rule_alone_and_the_ledger_says_so(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();
        let scope = Scope::Certificate(local.certificate);
        add(
            &mut tx,
            &local.actor,
            scope,
            local.certificate,
            Some(local.member),
            APPLICATION,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let draft = load(&mut tx, local.actor.organization_id, scope)
            .await
            .unwrap()
            .entries[0]
            .id;
        assert_eq!(rule(&mut tx, &local).await, None);
        let applications = super::super::applications(None, None).unwrap();
        publish(&mut tx, &local.actor, scope, draft, true, &applications)
            .await
            .unwrap();
        assert_eq!(rule(&mut tx, &local).await, Some((true, 1)));
        assert_eq!(
            ledger_mentions(&mut tx, "administrator_without_second_approver").await,
            1
        );
        assert_eq!(
            ledger_mentions(&mut tx, "console.a1_usage.published_by_administrator").await,
            1
        );
        let proposals: i64 = sqlx::query_scalar("SELECT count(*) FROM public.console_proposals")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(proposals, 0, "no proposal is queued for a second approver");

        // Withdrawing is as immediate, and stays on the ledger.
        publish(&mut tx, &local.actor, scope, draft, false, &applications)
            .await
            .unwrap();
        assert_eq!(rule(&mut tx, &local).await, Some((false, 2)));
        assert_eq!(
            ledger_mentions(&mut tx, "console.a1_usage.withdrawn_by_administrator").await,
            1
        );
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_non_admin_cannot_publish_a_rule(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        // The member holds a session of their own but no administrator group.
        let member = Session {
            issuer: local.actor.issuer.clone(),
            id: Uuid::now_v7(),
            user_id: local.member,
            organization_id: local.actor.organization_id,
            is_admin: false,
            is_auditor: false,
            oidc_registration: None,
            expires_at: i64::MAX,
            oidc_privileged_until: None,
            display_name: "Member".into(),
            organization_name: "Organization".into(),
        };
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();
        let scope = Scope::Certificate(local.certificate);
        add(
            &mut tx,
            &local.actor,
            scope,
            local.certificate,
            Some(local.member),
            APPLICATION,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let draft = load(&mut tx, local.actor.organization_id, scope)
            .await
            .unwrap()
            .entries[0]
            .id;
        let applications = super::super::applications(None, None).unwrap();
        assert!(matches!(
            publish(&mut tx, &member, scope, draft, true, &applications).await,
            Err(AuthError::Forbidden)
        ));
        // The database refuses it too, whatever the Console checked: the
        // function runs as the Console role and finds no administrator.
        let direct: Option<i64> = sqlx::query_scalar(
            "SELECT custody.publish_a1_usage_rule($1, $2, $3, $4, $5, $6, $7, $8, TRUE, 0)",
        )
        .bind(member.organization_id)
        .bind(member.user_id)
        .bind(member.id)
        .bind(&member.issuer)
        .bind(local.member)
        .bind(local.certificate)
        .bind(APPLICATION)
        .bind("provider_session")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(direct, None);
        assert_eq!(rule(&mut tx, &local).await, None);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_disabled_portal_remains_withdrawable(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        sqlx::query(
            "INSERT INTO custody.a1_usage_grants
                (organization_id, user_id, certificate_id, application_id,
                 confirmation, active, revision)
             VALUES ($1, $2, $3, $4, 'provider_session', TRUE, 1)",
        )
        .bind(local.actor.organization_id)
        .bind(local.member)
        .bind(local.certificate)
        .bind(APPLICATION)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();
        let scope = Scope::Certificate(local.certificate);
        add(
            &mut tx,
            &local.actor,
            scope,
            local.certificate,
            Some(local.member),
            APPLICATION,
            Confirmation::VerifiedMfa,
        )
        .await
        .unwrap();
        let draft = load(&mut tx, local.actor.organization_id, scope)
            .await
            .unwrap()
            .entries[0]
            .id;
        let enabled = super::super::applications(None, None).unwrap();
        let disabled = super::super::applications(None, Some(&[])).unwrap();
        publish(&mut tx, &local.actor, scope, draft, true, &enabled)
            .await
            .unwrap();
        assert_eq!(rule(&mut tx, &local).await, Some((true, 2)));
        assert!(matches!(
            publish(&mut tx, &local.actor, scope, draft, true, &disabled).await,
            Err(AuthError::Forbidden)
        ));
        publish(&mut tx, &local.actor, scope, draft, false, &disabled)
            .await
            .unwrap();
        assert!(matches!(
            publish(&mut tx, &local.actor, scope, draft, false, &disabled).await,
            Err(AuthError::Conflict)
        ));
        let page = load(&mut tx, local.actor.organization_id, scope)
            .await
            .unwrap();
        assert_eq!(page.entries[0].active_revision, None);
        assert_eq!(rule(&mut tx, &local).await, Some((false, 3)));
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn an_admin_publishes_a_rule_for_the_whole_organization(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();
        let scope = Scope::Certificate(local.certificate);
        add(
            &mut tx,
            &local.actor,
            scope,
            local.certificate,
            None,
            APPLICATION,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let page = load(&mut tx, local.actor.organization_id, scope)
            .await
            .unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(
            page.entries[0].user_label,
            "Todos os usuários da organização"
        );
        let draft = page.entries[0].id;
        let applications = super::super::applications(None, None).unwrap();
        publish(&mut tx, &local.actor, scope, draft, true, &applications)
            .await
            .unwrap();
        let rule: (Option<Uuid>, bool, i64) = sqlx::query_as(
            "SELECT user_id, active, revision FROM custody.a1_usage_grants
             WHERE organization_id = $1",
        )
        .bind(local.actor.organization_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(rule, (None, true, 1));
        assert_eq!(
            ledger_mentions(&mut tx, "console.a1_usage.published_by_administrator").await,
            1
        );
        // A second identical draft is refused, and a person's page cannot
        // draft the organization's rule.
        assert!(matches!(
            add(
                &mut tx,
                &local.actor,
                scope,
                local.certificate,
                None,
                APPLICATION,
                Confirmation::ProviderSession,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        assert!(matches!(
            add(
                &mut tx,
                &local.actor,
                Scope::User(local.member),
                local.certificate,
                None,
                APPLICATION,
                Confirmation::ProviderSession,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        publish(&mut tx, &local.actor, scope, draft, false, &applications)
            .await
            .unwrap();
        let active: bool =
            sqlx::query_scalar("SELECT active FROM custody.a1_usage_grants WHERE user_id IS NULL")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert!(!active);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    #[allow(
        clippy::too_many_lines,
        reason = "the scenario follows one certificate-scoped draft across tenants and revocations"
    )]
    async fn drafts_are_scoped_to_the_certificate_and_follow_its_renewals(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        let other = seed(&mut tx, "https://other.example.test").await;
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();

        let certificate = Scope::Certificate(local.certificate);
        let member = Scope::User(local.member);
        let organization = local.actor.organization_id;
        add(
            &mut tx,
            &local.actor,
            certificate,
            local.certificate,
            Some(local.member),
            APPLICATION,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let page = load(&mut tx, organization, certificate).await.unwrap();
        assert!(page.candidates.iter().any(|candidate| {
            candidate.id == local.member && candidate.label == "Member · @member"
        }));
        assert_eq!(page.entries.len(), 1);
        let original = page.entries[0].id;
        assert_eq!(page.entries[0].user_label, "Member · @member");
        assert_eq!(page.entries[0].certificate_label, "Payroll · …aaaaaaaa");

        for (scope, certificate_id, user) in [
            (member, local.certificate, Some(local.member)),
            (
                Scope::User(local.actor.user_id),
                local.certificate,
                Some(local.member),
            ),
            (certificate, other.certificate, Some(local.member)),
            (certificate, local.certificate, Some(other.member)),
            // A person's page cannot draft the organization's rule.
            (member, local.certificate, None),
        ] {
            assert!(matches!(
                add(
                    &mut tx,
                    &local.actor,
                    scope,
                    certificate_id,
                    user,
                    APPLICATION,
                    Confirmation::ProviderSession,
                )
                .await,
                Err(AuthError::Conflict)
            ));
        }
        assert!(matches!(
            load(&mut tx, organization, Scope::Certificate(other.certificate)).await,
            Err(AuthError::Conflict)
        ));
        assert!(matches!(
            remove(&mut tx, &other.actor, certificate, original).await,
            Err(AuthError::Conflict)
        ));
        assert!(matches!(
            remove(
                &mut tx,
                &local.actor,
                Scope::User(local.actor.user_id),
                original
            )
            .await,
            Err(AuthError::Conflict)
        ));

        sqlx::query(
            "UPDATE custody.console_users SET disabled_at = clock_timestamp() WHERE id = $1",
        )
        .bind(local.member)
        .execute(&mut *tx)
        .await
        .unwrap();
        assert!(matches!(
            add(
                &mut tx,
                &local.actor,
                member,
                local.certificate,
                Some(local.member),
                "br/test",
                Confirmation::ProviderSession,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        let disabled = load(&mut tx, organization, member).await.unwrap();
        assert!(disabled.target_disabled);
        assert!(disabled.candidates.is_empty());
        assert_eq!(disabled.entries.len(), 1);
        assert!(disabled.entries[0].user_disabled);
        remove(&mut tx, &local.actor, member, original)
            .await
            .unwrap();
        assert!(
            load(&mut tx, organization, member)
                .await
                .unwrap()
                .entries
                .is_empty()
        );

        assert_drafts_follow_a_renewal(&mut tx, &local).await;
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM public.ledger_entries")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(audited, 4);
    }

    /// A draft names the certificate, so a renewal (a new version of the same
    /// certificate) neither hides it nor needs a new one (decision G12).
    async fn assert_drafts_follow_a_renewal(tx: &mut Transaction<'_, Postgres>, local: &Fixture) {
        let certificate = Scope::Certificate(local.certificate);
        let member = Scope::User(local.member);
        let organization = local.actor.organization_id;
        sqlx::query("UPDATE custody.console_users SET disabled_at = NULL WHERE id = $1")
            .bind(local.member)
            .execute(&mut **tx)
            .await
            .unwrap();
        add(
            tx,
            &local.actor,
            member,
            local.certificate,
            Some(local.member),
            APPLICATION,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let draft = load(tx, organization, member).await.unwrap().entries[0].id;
        let replacement = Uuid::now_v7();
        sqlx::query("SET LOCAL ROLE sinete_vault")
            .execute(&mut **tx)
            .await
            .unwrap();
        sqlx::query("UPDATE custody.vault_a1_inventory SET version_id = $1 WHERE id = $2")
            .bind(replacement)
            .bind(local.certificate)
            .execute(&mut **tx)
            .await
            .unwrap();
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut **tx)
            .await
            .unwrap();

        let current = load(tx, organization, member).await.unwrap();
        assert_eq!(current.entries.len(), 1);
        assert_eq!(current.entries[0].id, draft);
        assert!(current.candidates.iter().any(|candidate| {
            candidate.id == local.certificate && candidate.label == "Payroll · …aaaaaaaa"
        }));
        // The same rule cannot be drafted twice, before or after the renewal.
        assert!(matches!(
            add(
                tx,
                &local.actor,
                certificate,
                local.certificate,
                Some(local.member),
                APPLICATION,
                Confirmation::ProviderSession,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        set_confirmation(
            tx,
            &local.actor,
            certificate,
            draft,
            Confirmation::ProviderSession,
            Confirmation::VerifiedMfa,
        )
        .await
        .unwrap();
        let current = load(tx, organization, certificate).await.unwrap();
        assert_eq!(current.entries.len(), 1);
        assert_eq!(current.entries[0].confirmation, Confirmation::VerifiedMfa);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn draft_confirmation_defaults_to_sso_and_is_editable_from_both_scopes(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://console.example.test").await;
        let certificate = Scope::Certificate(local.certificate);
        let member = Scope::User(local.member);
        let organization = local.actor.organization_id;
        let id = Uuid::now_v7();

        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();
        // An alpha.2 insert does not supply the new column.
        sqlx::query(
            "INSERT INTO custody.console_a1_usage_drafts
                (id, organization_id, certificate_id, user_id, application_id)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(organization)
        .bind(local.certificate)
        .bind(local.member)
        .bind(APPLICATION)
        .execute(&mut *tx)
        .await
        .unwrap();
        let page = load(&mut tx, organization, member).await.unwrap();
        assert_eq!(page.entries[0].confirmation, Confirmation::ProviderSession);

        set_confirmation(
            &mut tx,
            &local.actor,
            certificate,
            id,
            Confirmation::ProviderSession,
            Confirmation::VerifiedMfa,
        )
        .await
        .unwrap();
        let page = load(&mut tx, organization, member).await.unwrap();
        assert_eq!(page.entries[0].confirmation, Confirmation::VerifiedMfa);

        for (scope, expected) in [
            (certificate, Confirmation::ProviderSession),
            (Scope::User(local.actor.user_id), Confirmation::VerifiedMfa),
        ] {
            assert!(matches!(
                set_confirmation(
                    &mut tx,
                    &local.actor,
                    scope,
                    id,
                    expected,
                    Confirmation::ProviderSession,
                )
                .await,
                Err(AuthError::Conflict)
            ));
        }
        set_confirmation(
            &mut tx,
            &local.actor,
            member,
            id,
            Confirmation::VerifiedMfa,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let page = load(&mut tx, organization, certificate).await.unwrap();
        assert_eq!(page.entries[0].confirmation, Confirmation::ProviderSession);
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM public.ledger_entries")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(audited, 2);
    }
}
