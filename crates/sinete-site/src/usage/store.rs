use sinete_core::{
    audit::EventKind,
    change::{A1UsageChange, A1UsageConfirmation, challenge_of},
};
use sinete_db::console_store::{ConsoleStore, NewProposal};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{Application, Confirmation, Scope};
use crate::{
    auth::AuthError,
    store::{Session, audit, user_event},
};

pub(super) struct Page {
    pub(super) target_name: String,
    pub(super) target_disabled: bool,
    pub(super) certificate_version: Option<Uuid>,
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
    pub(super) certificate_label: String,
    pub(super) user_label: String,
    pub(super) user_disabled: bool,
    pub(super) application_id: String,
    #[sqlx(try_from = "String")]
    pub(super) confirmation: Confirmation,
    pub(super) active_confirmation: Option<String>,
    pub(super) active_revision: Option<i64>,
    pub(super) approval_status: Option<String>,
    pub(super) approval_active: Option<bool>,
}

#[derive(sqlx::FromRow)]
struct Draft {
    id: Uuid,
    certificate_id: Uuid,
    version_id: Uuid,
    user_id: Uuid,
    application_id: String,
    confirmation: String,
}

#[derive(sqlx::FromRow)]
struct ActiveGrant {
    confirmation: String,
    active: bool,
    revision: i64,
}

pub(super) struct Submission<'a> {
    pub(super) issuer: &'a str,
    pub(super) author: &'a str,
    pub(super) quorum: u8,
    pub(super) applications: &'a [Application],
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
    let (target_name, target_disabled, certificate_version, candidates) = match scope {
        Scope::Certificate(id) => {
            let (name, version): (String, Uuid) = sqlx::query_as(
                "SELECT label, version_id FROM custody.vault_a1_inventory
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
            (name, false, Some(version), users)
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
            let versions = if disabled {
                Vec::new()
            } else {
                sqlx::query_as(
                    "SELECT version_id AS id, label || ' · …' || right(fingerprint, 8) AS label
                     FROM custody.vault_a1_inventory
                     WHERE organization_id = $1 ORDER BY label, id",
                )
                .bind(organization)
                .fetch_all(&mut **tx)
                .await?
            };
            (name, disabled, None, versions)
        }
    };

    let (certificate, user) = scope_ids(scope);
    let entries = sqlx::query_as(
        "SELECT d.id, c.label || ' · …' || right(c.fingerprint, 8) AS certificate_label,
                u.display_name || ' · @' || u.username AS user_label,
                u.disabled_at IS NOT NULL AS user_disabled, d.application_id, d.confirmation,
                CASE WHEN g.active THEN g.confirmation END AS active_confirmation,
                CASE WHEN g.active THEN g.revision END AS active_revision,
                CASE WHEN p.stale THEN 'superseded'
                     WHEN p.last_error IS NOT NULL THEN 'failed' ELSE p.status END AS approval_status,
                p.active AS approval_active
         FROM custody.console_a1_usage_drafts d
         JOIN custody.vault_a1_inventory c
           ON c.organization_id = d.organization_id AND c.id = d.certificate_id
          AND c.version_id = d.version_id
         JOIN custody.console_users u ON u.organization_id = d.organization_id AND u.id = d.user_id
         LEFT JOIN custody.a1_usage_grants g
           ON g.organization_id = d.organization_id AND g.user_id = d.user_id
          AND g.certificate_id = d.certificate_id AND g.version_id = d.version_id
          AND g.application_id = d.application_id
         LEFT JOIN LATERAL (
             SELECT q.status, q.last_error, bridge.active,
                    (q.status IN ('pending', 'quorum') AND bridge.sso_revision <> policy.revision) AS stale
             FROM custody.a1_usage_proposals AS bridge
             JOIN public.console_proposals q ON q.id = bridge.proposal_id
             CROSS JOIN custody.sso_policy AS policy
             WHERE bridge.draft_id = d.id
             ORDER BY q.proposed_at DESC, q.id DESC LIMIT 1
         ) AS p ON TRUE
         WHERE d.organization_id = $1
           AND ($2::uuid IS NULL OR d.certificate_id = $2)
           AND ($3::uuid IS NULL OR d.user_id = $3)
           AND ($4::uuid IS NULL OR d.version_id = $4)
         ORDER BY c.label, u.display_name, d.application_id, d.id",
    )
    .bind(organization)
    .bind(certificate)
    .bind(user)
    .bind(certificate_version)
    .fetch_all(&mut **tx)
    .await?;

    Ok(Page {
        target_name,
        target_disabled,
        certificate_version,
        candidates,
        entries,
    })
}

pub(super) async fn add(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    version: Uuid,
    user: Uuid,
    application: &str,
    confirmation: Confirmation,
) -> Result<(), AuthError> {
    let (certificate, scoped_user) = scope_ids(scope);
    if scoped_user.is_some_and(|expected| expected != user) {
        return Err(AuthError::Conflict);
    }

    let draft: Draft = sqlx::query_as(
        "INSERT INTO custody.console_a1_usage_drafts
            (id, organization_id, certificate_id, version_id, user_id, application_id, confirmation)
         SELECT $1, c.organization_id, c.id, c.version_id, u.id, $6, $7
         FROM custody.vault_a1_inventory c
         JOIN custody.console_users u ON u.organization_id = c.organization_id
         WHERE c.organization_id = $2 AND c.version_id = $3
           AND ($4::uuid IS NULL OR c.id = $4)
           AND u.id = $5 AND u.disabled_at IS NULL
         FOR SHARE OF u NOWAIT
         ON CONFLICT DO NOTHING
         RETURNING id, certificate_id, version_id, user_id, application_id, confirmation",
    )
    .bind(Uuid::now_v7())
    .bind(actor.organization_id)
    .bind(version)
    .bind(certificate)
    .bind(user)
    .bind(application)
    .bind(confirmation.value())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .is_some_and(|db| matches!(db.code().as_deref(), Some("55P03" | "23503")))
        {
            return AuthError::Conflict;
        }
        error.into()
    })?
    .ok_or(AuthError::Conflict)?;
    record(tx, actor, "console.certificate_usage.proposed", &draft).await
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
         FROM custody.vault_a1_inventory c, custody.console_users u
         WHERE d.organization_id = $1 AND d.id = $2
           AND ($3::uuid IS NULL OR d.certificate_id = $3)
           AND ($4::uuid IS NULL OR d.user_id = $4)
           AND c.organization_id = d.organization_id AND c.id = d.certificate_id
           AND c.version_id = d.version_id AND d.confirmation = $5
           AND u.organization_id = d.organization_id AND u.id = d.user_id
           AND u.disabled_at IS NULL
         RETURNING d.id, d.certificate_id, d.version_id, d.user_id, d.application_id, d.confirmation",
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
    if proposal_open(tx, locked.id, true, true).await?
        || active_grant(tx, actor, &locked)
            .await?
            .is_some_and(|grant| grant.active)
    {
        return Err(AuthError::Conflict);
    }
    let (certificate, user) = scope_ids(scope);
    let removed: Draft = sqlx::query_as(
        "DELETE FROM custody.console_a1_usage_drafts d USING custody.vault_a1_inventory c
         WHERE d.organization_id = $1 AND d.id = $2
           AND ($3::uuid IS NULL OR d.certificate_id = $3)
           AND ($4::uuid IS NULL OR d.user_id = $4)
           AND c.organization_id = d.organization_id AND c.id = d.certificate_id
           AND c.version_id = d.version_id
         RETURNING d.id, d.certificate_id, d.version_id, d.user_id, d.application_id, d.confirmation",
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
        "SELECT d.id, d.certificate_id, d.version_id, d.user_id, d.application_id, d.confirmation
         FROM custody.console_a1_usage_drafts d
         JOIN custody.vault_a1_inventory c ON c.organization_id = d.organization_id
          AND c.id = d.certificate_id AND c.version_id = d.version_id
         WHERE d.organization_id = $1 AND d.id = $2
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

async fn proposal_open(
    tx: &mut Transaction<'_, Postgres>,
    draft: Uuid,
    include_failed: bool,
    include_publication: bool,
) -> Result<bool, AuthError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM custody.a1_usage_proposals AS bridge
            JOIN public.console_proposals AS q ON q.id = bridge.proposal_id
            JOIN custody.sso_policy AS policy ON policy.revision = bridge.sso_revision
            WHERE bridge.draft_id = $1 AND q.status IN ('pending', 'quorum')
              AND ($2 OR q.last_error IS NULL)
              AND ($3 OR NOT bridge.active)
         )",
    )
    .bind(draft)
    .bind(include_failed)
    .bind(include_publication)
    .fetch_one(&mut **tx)
    .await?)
}

async fn active_grant(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    draft: &Draft,
) -> Result<Option<ActiveGrant>, AuthError> {
    Ok(sqlx::query_as(
        "SELECT confirmation, active, revision FROM custody.a1_usage_grants
         WHERE organization_id = $1 AND user_id = $2 AND certificate_id = $3
           AND version_id = $4 AND application_id = $5",
    )
    .bind(actor.organization_id)
    .bind(draft.user_id)
    .bind(draft.certificate_id)
    .bind(draft.version_id)
    .bind(&draft.application_id)
    .fetch_optional(&mut **tx)
    .await?)
}

pub(super) async fn proposer(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    issuer: &str,
) -> Result<Option<String>, AuthError> {
    Ok(
        sqlx::query_scalar("SELECT custody.a1_usage_proposer($1, $2, $3, $4)")
            .bind(actor.user_id)
            .bind(actor.organization_id)
            .bind(actor.id)
            .bind(issuer)
            .fetch_one(&mut **tx)
            .await?,
    )
}

pub(super) async fn submit(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    id: Uuid,
    publish: bool,
    submission: Submission<'_>,
) -> Result<(), AuthError> {
    let draft = lock_draft(tx, actor, scope, id).await?;
    let available = submission
        .applications
        .iter()
        .any(|app| app.available && app.id == draft.application_id);
    if publish && !available {
        return Err(AuthError::Forbidden);
    }
    // A disabled portal's stalled publication must not strand an existing grant.
    if proposal_open(tx, draft.id, false, available).await? {
        return Err(AuthError::Conflict);
    }
    let current = active_grant(tx, actor, &draft).await?;
    let confirmation = match (publish, current.as_ref()) {
        (true, Some(grant)) if grant.active && grant.confirmation == draft.confirmation => {
            return Err(AuthError::Conflict);
        }
        (true, _) => &draft.confirmation,
        (false, Some(grant)) if grant.active => &grant.confirmation,
        (false, _) => return Err(AuthError::Conflict),
    };
    let base_revision = current.as_ref().map_or(0, |grant| grant.revision);
    let grant = A1UsageChange {
        organization_id: actor.organization_id,
        user_id: draft.user_id,
        certificate_id: draft.certificate_id,
        version_id: draft.version_id,
        application_id: draft.application_id.clone(),
        confirmation: A1UsageConfirmation::from_name(confirmation).ok_or(AuthError::Data)?,
        active: publish,
        base_revision: u64::try_from(base_revision).map_err(|_| AuthError::Data)?,
    };
    queue(tx, actor, &draft, &grant, submission).await
}

async fn queue(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    draft: &Draft,
    grant: &A1UsageChange,
    submission: Submission<'_>,
) -> Result<(), AuthError> {
    let proposal = Uuid::now_v7();
    let change = grant
        .proposal(&proposal.to_string(), submission.author)
        .canonical_bytes();
    let hash = challenge_of(&change);
    let title = if grant.active {
        "Publicar permissão de uso do A1"
    } else {
        "Retirar permissão de uso do A1"
    };
    let diff = format!(
        " Organização: {}\n Usuário: {}\n Certificado: {}\n Versão: {}\n Aplicação: {}\n Ação: tls_client_auth\n Confirmação: {}\n Revisão anterior: {}\n",
        grant.organization_id,
        grant.user_id,
        grant.certificate_id,
        grant.version_id,
        grant.application_id,
        grant.confirmation.name(),
        grant.base_revision,
    );
    let row = NewProposal {
        id: proposal,
        kind: "rule-change",
        applies_in: "vault",
        title,
        target: Some(&grant.application_id),
        subject: None,
        diff: &diff,
        impact: "[]",
        proposed_by: submission.author,
        required: i16::from(submission.quorum),
        change_plain: Some(change.as_slice()),
        change_sealed: None,
        change_sha256: &hash,
        grant_user: None,
        grant_target: None,
    };
    ConsoleStore::insert_proposal_in(tx, &row)
        .await
        .map_err(|_| AuthError::Storage)?;
    sqlx::query(
        "INSERT INTO custody.a1_usage_proposals (proposal_id, draft_id, active, issuer, sso_revision)
         SELECT $1, $2, $3, $4, revision FROM custody.sso_policy WHERE singleton",
    )
        .bind(proposal)
        .bind(draft.id)
        .bind(grant.active)
        .bind(submission.issuer)
        .execute(&mut **tx)
        .await?;
    let action = if grant.active {
        "console.a1_usage.publication_requested"
    } else {
        "console.a1_usage.withdrawal_requested"
    };
    audit(
        tx,
        &user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", action)
            .with("proposal_id", proposal.to_string())
            .with("draft_id", draft.id.to_string()),
    )
    .await
}

async fn record(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    action: &'static str,
    draft: &Draft,
) -> Result<(), AuthError> {
    audit(
        tx,
        &user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", action)
            .with("draft_id", draft.id.to_string())
            .with("certificate_id", draft.certificate_id.to_string())
            .with("version_id", draft.version_id.to_string())
            .with("user_id", draft.user_id.to_string())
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
mod tests {
    use sqlx::PgPool;

    use super::*;

    const APPLICATION: &str = "br/ecac";

    struct Fixture {
        actor: Session,
        member: Uuid,
        certificate: Uuid,
        version: Uuid,
    }

    async fn seed(tx: &mut Transaction<'_, Postgres>, origin: &str) -> Fixture {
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
                oidc_admin_issued_at: None,
                oidc_auditor_issued_at: None,
                expires_at: i64::MAX,
                oidc_privileged_until: None,
                display_name: "Admin".into(),
                organization_name: "Organization".into(),
            },
            member,
            certificate,
            version,
        }
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_disabled_portal_remains_withdrawable_while_its_publication_is_pending(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        sqlx::query("INSERT INTO public.console_organizations (id, name) VALUES ('test', 'Test')")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO public.console_users (id, org_id, email, display_name, origin,
                                               webauthn_user_handle)
             VALUES ('user:admin', 'test', 'admin@example.test', 'Admin', 'sso',
                     decode(repeat('01', 32), 'hex'))",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.a1_usage_grants
                (organization_id, user_id, certificate_id, version_id, application_id,
                 confirmation, active, revision)
             VALUES ($1, $2, $3, $4, $5, 'provider_session', TRUE, 1)",
        )
        .bind(local.actor.organization_id)
        .bind(local.member)
        .bind(local.certificate)
        .bind(local.version)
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
            local.version,
            local.member,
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
        let request = |applications| Submission {
            issuer: "https://sso.example.test",
            author: "user:admin",
            quorum: 1,
            applications,
        };
        submit(&mut tx, &local.actor, scope, draft, true, request(&enabled))
            .await
            .unwrap();
        assert!(matches!(
            submit(
                &mut tx,
                &local.actor,
                scope,
                draft,
                true,
                request(&disabled)
            )
            .await,
            Err(AuthError::Forbidden)
        ));
        submit(
            &mut tx,
            &local.actor,
            scope,
            draft,
            false,
            request(&disabled),
        )
        .await
        .unwrap();
        assert!(matches!(
            submit(
                &mut tx,
                &local.actor,
                scope,
                draft,
                false,
                request(&disabled)
            )
            .await,
            Err(AuthError::Conflict)
        ));
        let page = load(&mut tx, local.actor.organization_id, scope)
            .await
            .unwrap();
        assert_eq!(page.entries[0].approval_active, Some(false));
        assert_eq!(page.entries[0].active_revision, Some(1));
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    #[allow(
        clippy::too_many_lines,
        reason = "the scenario follows one version-scoped draft across tenants and revocations"
    )]
    async fn drafts_are_scoped_and_bound_to_the_current_a1_version(pool: PgPool) {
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
            local.version,
            local.member,
            APPLICATION,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let page = load(&mut tx, organization, certificate).await.unwrap();
        assert_eq!(page.certificate_version, Some(local.version));
        assert!(page.candidates.iter().any(|candidate| {
            candidate.id == local.member && candidate.label == "Member · @member"
        }));
        assert_eq!(page.entries.len(), 1);
        let original = page.entries[0].id;
        assert_eq!(page.entries[0].user_label, "Member · @member");
        assert_eq!(page.entries[0].certificate_label, "Payroll · …aaaaaaaa");

        for (scope, version, user) in [
            (member, local.version, local.member),
            (
                Scope::User(local.actor.user_id),
                local.version,
                local.member,
            ),
            (certificate, other.version, local.member),
            (certificate, local.version, other.member),
        ] {
            assert!(matches!(
                add(
                    &mut tx,
                    &local.actor,
                    scope,
                    version,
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
                local.version,
                local.member,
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

        assert_replacement_hides_old_drafts(&mut tx, &local).await;
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM public.ledger_entries")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(audited, 4);
    }

    async fn assert_replacement_hides_old_drafts(
        tx: &mut Transaction<'_, Postgres>,
        local: &Fixture,
    ) {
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
            local.version,
            local.member,
            APPLICATION,
            Confirmation::ProviderSession,
        )
        .await
        .unwrap();
        let stale = load(tx, organization, member).await.unwrap().entries[0].id;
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
        assert!(current.entries.is_empty());
        assert!(current.candidates.iter().any(|candidate| {
            candidate.id == replacement && candidate.label == "Payroll · …aaaaaaaa"
        }));
        assert!(matches!(
            remove(tx, &local.actor, certificate, stale).await,
            Err(AuthError::Conflict)
        ));
        assert!(matches!(
            add(
                tx,
                &local.actor,
                certificate,
                local.version,
                local.member,
                APPLICATION,
                Confirmation::ProviderSession,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        add(
            tx,
            &local.actor,
            certificate,
            replacement,
            local.member,
            APPLICATION,
            Confirmation::VerifiedMfa,
        )
        .await
        .unwrap();
        let current = load(tx, organization, certificate).await.unwrap();
        assert_eq!(current.certificate_version, Some(replacement));
        assert_eq!(current.entries.len(), 1);
        assert_eq!(current.entries[0].confirmation, Confirmation::VerifiedMfa);
        assert_ne!(current.entries[0].id, stale);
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
                (id, organization_id, certificate_id, version_id, user_id, application_id)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(organization)
        .bind(local.certificate)
        .bind(local.version)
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
