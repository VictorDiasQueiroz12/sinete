use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::Scope;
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
}

#[derive(sqlx::FromRow)]
struct Draft {
    id: Uuid,
    certificate_id: Uuid,
    version_id: Uuid,
    user_id: Uuid,
    application_id: String,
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
                u.disabled_at IS NOT NULL AS user_disabled, d.application_id
         FROM custody.console_a1_usage_drafts d
         JOIN custody.vault_a1_inventory c
           ON c.organization_id = d.organization_id AND c.id = d.certificate_id
          AND c.version_id = d.version_id
         JOIN custody.console_users u ON u.organization_id = d.organization_id AND u.id = d.user_id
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
) -> Result<(), AuthError> {
    let (certificate, scoped_user) = scope_ids(scope);
    if scoped_user.is_some_and(|expected| expected != user) {
        return Err(AuthError::Conflict);
    }

    let draft: Draft = sqlx::query_as(
        "INSERT INTO custody.console_a1_usage_drafts
            (id, organization_id, certificate_id, version_id, user_id, application_id)
         SELECT $1, c.organization_id, c.id, c.version_id, u.id, $6
         FROM custody.vault_a1_inventory c
         JOIN custody.console_users u ON u.organization_id = c.organization_id
         WHERE c.organization_id = $2 AND c.version_id = $3
           AND ($4::uuid IS NULL OR c.id = $4)
           AND u.id = $5 AND u.disabled_at IS NULL
         FOR SHARE OF u NOWAIT
         ON CONFLICT DO NOTHING
         RETURNING id, certificate_id, version_id, user_id, application_id",
    )
    .bind(Uuid::now_v7())
    .bind(actor.organization_id)
    .bind(version)
    .bind(certificate)
    .bind(user)
    .bind(application)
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

pub(super) async fn remove(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    scope: Scope,
    draft: Uuid,
) -> Result<(), AuthError> {
    let (certificate, user) = scope_ids(scope);
    let removed: Draft = sqlx::query_as(
        "DELETE FROM custody.console_a1_usage_drafts d USING custody.vault_a1_inventory c
         WHERE d.organization_id = $1 AND d.id = $2
           AND ($3::uuid IS NULL OR d.certificate_id = $3)
           AND ($4::uuid IS NULL OR d.user_id = $4)
           AND c.organization_id = d.organization_id AND c.id = d.certificate_id
           AND c.version_id = d.version_id
         RETURNING d.id, d.certificate_id, d.version_id, d.user_id, d.application_id",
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
            .with("application_id", draft.application_id.as_str()),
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
                add(&mut tx, &local.actor, scope, version, user, APPLICATION).await,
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
                "br/test"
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
                APPLICATION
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
        )
        .await
        .unwrap();
        let current = load(tx, organization, certificate).await.unwrap();
        assert_eq!(current.certificate_version, Some(replacement));
        assert_eq!(current.entries.len(), 1);
        assert_ne!(current.entries[0].id, stale);
    }
}
