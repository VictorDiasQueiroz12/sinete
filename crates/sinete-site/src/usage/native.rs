//! Native use of a certificate (plan 0006): the organization's setting, the
//! grants that let a person or the whole organization use a certificate
//! through the operating system's own certificate store, and the explicit
//! conversion of an old portal rule into such a grant.
//!
//! An administrator publishes and withdraws at once, with no second approver
//! (decision G11). Every change commits with its ledger event in the caller's
//! transaction. The database functions check the administrator again, so a
//! caller that skipped the check here is still refused.

use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::Confirmation;
use super::routes::ORGANIZATION;
use super::store as usage_store;
use crate::auth::AuthError;
use crate::store::{self, Session};

/// The organization's switch for native use. No row in the database is off.
pub(super) struct Setting {
    pub(super) enabled: bool,
    /// The revision to send back with a change; 0 while nothing was set.
    pub(super) revision: i64,
}

/// A live native grant of the certificate on the page.
#[derive(sqlx::FromRow)]
pub(super) struct Grant {
    /// `None`: everyone admitted to the organization.
    pub(super) user_id: Option<Uuid>,
    pub(super) user_label: String,
    pub(super) user_disabled: bool,
    #[sqlx(try_from = "String")]
    pub(super) confirmation: Confirmation,
    pub(super) revision: i64,
    /// The portal application whose rule the grant was converted from.
    pub(super) converted_from: Option<String>,
}

/// What the page shows about native use.
pub(super) struct Native {
    pub(super) setting: Setting,
    pub(super) grants: Vec<Grant>,
}

/// Why the publish controls are or are not on the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Publisher {
    /// The administrator may publish and withdraw.
    Allowed,
    /// The administrator needs a recent identity confirmation.
    NeedsRecentConfirmation,
    /// The confirmation is recent, but the administrator is not a member of a
    /// local administrator group (`sinete quorum-member`), which the database
    /// requires to publish.
    NeedsLocalAdminGroup,
}

/// Tells why `session` cannot publish when `can_submit` is false. The check
/// itself is the database's; this only explains its refusal.
pub(super) fn publisher(can_submit: bool, session: &Session, now: i64) -> Publisher {
    if can_submit {
        Publisher::Allowed
    } else if session
        .oidc_privileged_until
        .is_some_and(|until| until > now)
    {
        Publisher::NeedsLocalAdminGroup
    } else {
        Publisher::NeedsRecentConfirmation
    }
}

/// What a change to a grant does.
#[derive(Clone, Copy)]
pub(super) enum Step {
    /// Publish a grant, or change the confirmation of the live one.
    Grant(Confirmation),
    /// Withdraw the live grant.
    Withdraw,
}

#[derive(sqlx::FromRow)]
struct Current {
    confirmation: String,
    active: bool,
    revision: i64,
}

/// A person's id, or `organization` for everyone admitted to it.
pub(super) fn subject(user: &str) -> Result<Option<Uuid>, AuthError> {
    match user {
        ORGANIZATION => Ok(None),
        id => Uuid::parse_str(id).map(Some).map_err(|_| AuthError::Input),
    }
}

fn audience(user: Option<Uuid>) -> &'static str {
    if user.is_some() {
        "user"
    } else {
        "organization"
    }
}

/// The setting and the live grants of `certificate` in `organization`.
pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    certificate: Uuid,
) -> Result<Native, AuthError> {
    let setting: Option<(bool, i64)> = sqlx::query_as(
        "SELECT enabled, revision FROM custody.native_use_settings WHERE organization_id = $1",
    )
    .bind(organization)
    .fetch_optional(&mut **tx)
    .await?;
    let grants = sqlx::query_as(
        "SELECT g.user_id,
                COALESCE(u.display_name || ' · @' || u.username,
                         'Todos os usuários da organização') AS user_label,
                COALESCE(u.disabled_at IS NOT NULL, FALSE) AS user_disabled,
                g.confirmation, g.revision,
                g.converted_from_application AS converted_from
         FROM custody.native_use_grants g
         LEFT JOIN custody.console_users u
           ON u.organization_id = g.organization_id AND u.id = g.user_id
         WHERE g.organization_id = $1 AND g.certificate_id = $2 AND g.active
         ORDER BY (g.user_id IS NOT NULL), u.display_name, g.id",
    )
    .bind(organization)
    .bind(certificate)
    .fetch_all(&mut **tx)
    .await?;
    let (enabled, revision) = setting.unwrap_or((false, 0));
    Ok(Native {
        setting: Setting { enabled, revision },
        grants,
    })
}

/// Turns native use on or off for the organization, at once, by the
/// administrator `actor`.
///
/// `Forbidden` when `actor` may not publish; `Conflict` when `base_revision`
/// is no longer the setting's revision or the setting already says `enabled`.
pub(super) async fn set(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    enabled: bool,
    base_revision: i64,
) -> Result<(), AuthError> {
    if usage_store::proposer(tx, actor).await?.is_none() {
        return Err(AuthError::Forbidden);
    }
    let current: Option<(bool, i64)> = sqlx::query_as(
        "SELECT enabled, revision FROM custody.native_use_settings WHERE organization_id = $1",
    )
    .bind(actor.organization_id)
    .fetch_optional(&mut **tx)
    .await?;
    if current.unwrap_or((false, 0)).0 == enabled {
        return Err(AuthError::Conflict);
    }
    let revision: Option<i64> =
        sqlx::query_scalar("SELECT custody.set_native_use($1, $2, $3, $4, $5, $6)")
            .bind(actor.organization_id)
            .bind(actor.user_id)
            .bind(actor.id)
            .bind(&actor.issuer)
            .bind(enabled)
            .bind(base_revision)
            .fetch_one(&mut **tx)
            .await?;
    let revision = revision.ok_or(AuthError::Conflict)?;
    let action = if enabled {
        "console.native_use.enabled"
    } else {
        "console.native_use.disabled"
    };
    store::audit(
        tx,
        &store::user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", action)
            .with("approval", "administrator_without_second_approver")
            .with("revision", revision.to_string()),
    )
    .await
}

async fn current(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    certificate: Uuid,
    user: Option<Uuid>,
) -> Result<Option<Current>, AuthError> {
    Ok(sqlx::query_as(
        "SELECT confirmation, active, revision FROM custody.native_use_grants
         WHERE organization_id = $1 AND user_id IS NOT DISTINCT FROM $2 AND certificate_id = $3",
    )
    .bind(organization)
    .bind(user)
    .bind(certificate)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Gives native use of `certificate` to `user` (`None`: everyone admitted to
/// the organization), changes the confirmation of a live grant, or withdraws
/// it, at once, by the administrator `actor`. The grant names the certificate,
/// so it keeps applying when the certificate is renewed (decision G12).
/// `converted_from` is the portal application of the rule being converted.
///
/// `Forbidden` when `actor` may not publish; `Conflict` when the person or the
/// certificate is gone or the grant is already in the requested state.
pub(super) async fn publish(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    certificate: Uuid,
    user: Option<Uuid>,
    step: Step,
    converted_from: Option<&str>,
) -> Result<(), AuthError> {
    if usage_store::proposer(tx, actor).await?.is_none() {
        return Err(AuthError::Forbidden);
    }
    let found = current(tx, actor.organization_id, certificate, user).await?;
    let (confirmation, active) = match (step, found.as_ref()) {
        (Step::Grant(wanted), Some(grant))
            if grant.active && grant.confirmation == wanted.value() =>
        {
            return Err(AuthError::Conflict);
        }
        (Step::Grant(wanted), _) => (wanted.value(), true),
        (Step::Withdraw, Some(grant)) if grant.active => (grant.confirmation.as_str(), false),
        (Step::Withdraw, _) => return Err(AuthError::Conflict),
    };
    let base_revision = found.as_ref().map_or(0, |grant| grant.revision);
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT custody.publish_native_use_rule($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(actor.organization_id)
    .bind(actor.user_id)
    .bind(actor.id)
    .bind(&actor.issuer)
    .bind(user)
    .bind(certificate)
    .bind(confirmation)
    .bind(active)
    .bind(base_revision)
    .bind(converted_from)
    .fetch_one(&mut **tx)
    .await?;
    let revision = revision.ok_or(AuthError::Conflict)?;
    let action = match (active, converted_from) {
        (false, _) => "console.native_use.withdrawn",
        (true, Some(_)) => "console.native_use.converted_from_portal_rule",
        (true, None) => "console.native_use.granted",
    };
    store::audit(
        tx,
        &store::user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", action)
            .with("approval", "administrator_without_second_approver")
            .with("certificate_id", certificate.to_string())
            .with("audience", audience(user))
            .with(
                "user_id",
                user.map_or_else(String::new, |id| id.to_string()),
            )
            .with("confirmation", confirmation)
            .with("converted_from_application", converted_from.unwrap_or(""))
            .with("revision", revision.to_string()),
    )
    .await
}

/// Converts the live portal rule behind draft `draft` of `certificate` into a
/// native grant for the same person (or organization) and the same
/// confirmation. The portal rule stays, inert. Native use is broader than a
/// portal rule (every site, not one), so this is an explicit act of the
/// administrator, never a side effect of anything else.
///
/// `Conflict` when the draft has no published rule, or the subject already has
/// a live native grant.
pub(super) async fn convert(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    certificate: Uuid,
    draft: Uuid,
) -> Result<(), AuthError> {
    if usage_store::proposer(tx, actor).await?.is_none() {
        return Err(AuthError::Forbidden);
    }
    let rule: Option<(Option<Uuid>, String, String)> = sqlx::query_as(
        "SELECT d.user_id, d.application_id, g.confirmation
         FROM custody.console_a1_usage_drafts d
         JOIN custody.a1_usage_grants g
           ON g.organization_id = d.organization_id AND g.user_id IS NOT DISTINCT FROM d.user_id
          AND g.certificate_id = d.certificate_id AND g.application_id = d.application_id
          AND g.version_id IS NULL AND g.active
         WHERE d.organization_id = $1 AND d.id = $2 AND d.version_id IS NULL
           AND d.certificate_id = $3",
    )
    .bind(actor.organization_id)
    .bind(draft)
    .bind(certificate)
    .fetch_optional(&mut **tx)
    .await?;
    let (user, application, confirmation) = rule.ok_or(AuthError::Conflict)?;
    if current(tx, actor.organization_id, certificate, user)
        .await?
        .is_some_and(|grant| grant.active)
    {
        return Err(AuthError::Conflict);
    }
    publish(
        tx,
        actor,
        certificate,
        user,
        Step::Grant(Confirmation::try_from(confirmation)?),
        Some(&application),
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

    use super::super::Scope;
    use super::super::store::tests::{APPLICATION, Fixture, ledger_mentions, make_admin, seed};
    use super::super::view;
    use super::*;

    async fn as_console(tx: &mut Transaction<'_, Postgres>) {
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut **tx)
            .await
            .unwrap();
    }

    async fn grants(
        tx: &mut Transaction<'_, Postgres>,
        local: &Fixture,
    ) -> Vec<(Option<Uuid>, String, bool, i64)> {
        sqlx::query_as(
            "SELECT user_id, confirmation, active, revision FROM custody.native_use_grants
             WHERE organization_id = $1 ORDER BY user_id NULLS FIRST",
        )
        .bind(local.actor.organization_id)
        .fetch_all(&mut **tx)
        .await
        .unwrap()
    }

    async fn render(
        tx: &mut Transaction<'_, Postgres>,
        local: &Fixture,
        publisher: Publisher,
    ) -> String {
        let scope = Scope::Certificate(local.certificate);
        let page = usage_store::load(tx, local.actor.organization_id, scope)
            .await
            .unwrap();
        let native = load(tx, local.actor.organization_id, local.certificate)
            .await
            .unwrap();
        let applications = super::super::applications(None, None).unwrap();
        view::panel(scope, &page, &applications, publisher, Some(&native)).into_string()
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    #[allow(
        clippy::too_many_lines,
        reason = "the scenario follows one certificate through grants, conversions and refusals"
    )]
    async fn usage_page_creates_a_native_grant_for_a_person_or_the_organization(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        as_console(&mut tx).await;

        // A person, with the default confirmation.
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            Some(local.member),
            Step::Grant(Confirmation::ProviderSession),
            None,
        )
        .await
        .unwrap();
        // The whole organization, with the stronger confirmation.
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            None,
            Step::Grant(Confirmation::VerifiedMfa),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            grants(&mut tx, &local).await,
            [
                (None, "verified_mfa".to_owned(), true, 1),
                (Some(local.member), "provider_session".to_owned(), true, 1),
            ]
        );
        assert_eq!(
            ledger_mentions(&mut tx, "console.native_use.granted").await,
            2
        );
        assert_eq!(
            ledger_mentions(&mut tx, "administrator_without_second_approver").await,
            2
        );

        let native = load(&mut tx, local.actor.organization_id, local.certificate)
            .await
            .unwrap();
        assert_eq!(native.grants.len(), 2);
        assert_eq!(
            native.grants[0].user_label,
            "Todos os usuários da organização"
        );
        assert_eq!(native.grants[0].confirmation, Confirmation::VerifiedMfa);
        assert_eq!(native.grants[1].user_label, "Member · @member");
        let page = render(&mut tx, &local, Publisher::Allowed).await;
        assert!(page.contains("Todos os usuários da organização"));
        assert!(page.contains("Member · @member"));
        assert!(page.contains("withdraw_native"));

        // The same grant twice is refused; a new confirmation revises it.
        assert!(matches!(
            publish(
                &mut tx,
                &local.actor,
                local.certificate,
                Some(local.member),
                Step::Grant(Confirmation::ProviderSession),
                None,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            Some(local.member),
            Step::Grant(Confirmation::VerifiedMfa),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            grants(&mut tx, &local).await[1],
            (Some(local.member), "verified_mfa".to_owned(), true, 2)
        );

        // A certificate that is not the organization's is refused, and no
        // portal rule was written.
        assert!(matches!(
            publish(
                &mut tx,
                &local.actor,
                Uuid::now_v7(),
                None,
                Step::Grant(Confirmation::ProviderSession),
                None,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        let portal: i64 = sqlx::query_scalar("SELECT count(*) FROM custody.a1_usage_grants")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(portal, 0);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    #[allow(
        clippy::too_many_lines,
        reason = "the scenario follows one certificate through grants, conversions and refusals"
    )]
    async fn usage_page_shows_inert_portal_rules_and_the_convert_action(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        sqlx::query(
            "INSERT INTO custody.a1_usage_grants
                (organization_id, user_id, certificate_id, application_id,
                 confirmation, active, revision)
             VALUES ($1, $2, $3, $4, 'verified_mfa', TRUE, 1)",
        )
        .bind(local.actor.organization_id)
        .bind(local.member)
        .bind(local.certificate)
        .bind(APPLICATION)
        .execute(&mut *tx)
        .await
        .unwrap();
        as_console(&mut tx).await;
        let scope = Scope::Certificate(local.certificate);
        for application in [APPLICATION, "br/other"] {
            usage_store::add(
                &mut tx,
                &local.actor,
                scope,
                local.certificate,
                Some(local.member),
                application,
                Confirmation::VerifiedMfa,
            )
            .await
            .unwrap();
        }
        let drafts = usage_store::load(&mut tx, local.actor.organization_id, scope)
            .await
            .unwrap()
            .entries;
        let published = drafts
            .iter()
            .find(|entry| entry.application_id == APPLICATION)
            .unwrap()
            .id;
        let unpublished = drafts
            .iter()
            .find(|entry| entry.application_id == "br/other")
            .unwrap()
            .id;

        // The portal rule is listed as inert, with the conversion beside it,
        // and nothing native exists yet.
        let before = render(&mut tx, &local, Publisher::Allowed).await;
        assert!(before.contains("Regras antigas de portal (sem efeito)"));
        assert!(before.contains("convert_to_native"));
        assert_eq!(before.matches("convert_to_native").count(), 1);
        assert!(before.contains("Converter em uso nativo"));
        assert!(grants(&mut tx, &local).await.is_empty());

        // A draft that was never published has nothing to convert.
        assert!(matches!(
            convert(&mut tx, &local.actor, local.certificate, unpublished).await,
            Err(AuthError::Conflict)
        ));
        convert(&mut tx, &local.actor, local.certificate, published)
            .await
            .unwrap();
        // The same person and the same confirmation, with where it came from.
        let converted: (Option<Uuid>, String, bool, Option<String>) = sqlx::query_as(
            "SELECT user_id, confirmation, active, converted_from_application
             FROM custody.native_use_grants WHERE organization_id = $1",
        )
        .bind(local.actor.organization_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            converted,
            (
                Some(local.member),
                "verified_mfa".to_owned(),
                true,
                Some(APPLICATION.to_owned())
            )
        );
        assert_eq!(
            ledger_mentions(&mut tx, "console.native_use.converted_from_portal_rule").await,
            1
        );
        // The portal rule is untouched.
        let portal: (bool, i64) = sqlx::query_as(
            "SELECT active, revision FROM custody.a1_usage_grants WHERE organization_id = $1",
        )
        .bind(local.actor.organization_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(portal, (true, 1));

        let after = render(&mut tx, &local, Publisher::Allowed).await;
        assert!(after.contains("Regras antigas de portal (sem efeito)"));
        assert!(!after.contains("convert_to_native"));
        // Converting twice is refused.
        assert!(matches!(
            convert(&mut tx, &local.actor, local.certificate, published).await,
            Err(AuthError::Conflict)
        ));
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn converting_again_records_the_new_source_on_the_same_grant(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        as_console(&mut tx).await;
        let grant = Step::Grant(Confirmation::ProviderSession);
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            None,
            grant,
            Some(APPLICATION),
        )
        .await
        .unwrap();
        let original: Uuid = sqlx::query_scalar(
            "SELECT id FROM custody.native_use_grants WHERE certificate_id = $1",
        )
        .bind(local.certificate)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            None,
            Step::Withdraw,
            None,
        )
        .await
        .unwrap();
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            None,
            Step::Grant(Confirmation::ProviderSession),
            Some("br/other"),
        )
        .await
        .unwrap();
        let row: (Uuid, String, bool, i64) = sqlx::query_as(
            "SELECT id, converted_from_application, active, revision
             FROM custody.native_use_grants WHERE certificate_id = $1",
        )
        .bind(local.certificate)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(row, (original, "br/other".to_owned(), true, 3));
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn grant_withdrawal_is_published_by_an_administrator_alone(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        as_console(&mut tx).await;
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            Some(local.member),
            Step::Grant(Confirmation::ProviderSession),
            None,
        )
        .await
        .unwrap();
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            Some(local.member),
            Step::Withdraw,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            grants(&mut tx, &local).await,
            [(Some(local.member), "provider_session".to_owned(), false, 2)]
        );
        assert!(
            load(&mut tx, local.actor.organization_id, local.certificate)
                .await
                .unwrap()
                .grants
                .is_empty()
        );
        assert_eq!(
            ledger_mentions(&mut tx, "console.native_use.withdrawn").await,
            1
        );
        assert_eq!(
            ledger_mentions(&mut tx, "administrator_without_second_approver").await,
            2
        );
        let proposals: i64 = sqlx::query_scalar("SELECT count(*) FROM public.console_proposals")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(proposals, 0, "no proposal is queued for a second approver");

        // Withdrawing again is refused; giving it again revises the same row.
        assert!(matches!(
            publish(
                &mut tx,
                &local.actor,
                local.certificate,
                Some(local.member),
                Step::Withdraw,
                None,
            )
            .await,
            Err(AuthError::Conflict)
        ));
        publish(
            &mut tx,
            &local.actor,
            local.certificate,
            Some(local.member),
            Step::Grant(Confirmation::ProviderSession),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            grants(&mut tx, &local).await,
            [(Some(local.member), "provider_session".to_owned(), true, 3)]
        );
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn set_native_use_turns_the_organization_setting_on_and_off(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
        as_console(&mut tx).await;
        let organization = local.actor.organization_id;

        let initial = load(&mut tx, organization, local.certificate)
            .await
            .unwrap();
        assert!(!initial.setting.enabled, "no row is off");
        assert_eq!(initial.setting.revision, 0);
        assert!(matches!(
            set(&mut tx, &local.actor, false, 0).await,
            Err(AuthError::Conflict)
        ));

        set(&mut tx, &local.actor, true, 0).await.unwrap();
        let on = load(&mut tx, organization, local.certificate)
            .await
            .unwrap();
        assert!(on.setting.enabled);
        assert_eq!(on.setting.revision, 1);
        // A stale revision, and a request that changes nothing, are refused.
        assert!(matches!(
            set(&mut tx, &local.actor, false, 0).await,
            Err(AuthError::Conflict)
        ));
        assert!(matches!(
            set(&mut tx, &local.actor, true, 1).await,
            Err(AuthError::Conflict)
        ));

        set(&mut tx, &local.actor, false, 1).await.unwrap();
        let off = load(&mut tx, organization, local.certificate)
            .await
            .unwrap();
        assert!(!off.setting.enabled);
        assert_eq!(off.setting.revision, 2);
        assert_eq!(
            ledger_mentions(&mut tx, "console.native_use.enabled").await,
            1
        );
        assert_eq!(
            ledger_mentions(&mut tx, "console.native_use.disabled").await,
            1
        );
        let page = render(&mut tx, &local, Publisher::Allowed).await;
        assert!(page.contains("set_native_use"));
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_non_administrator_sees_no_controls_and_the_server_refuses(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        let local = seed(&mut tx, "https://local.example.test").await;
        make_admin(&mut tx, &local).await;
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
        as_console(&mut tx).await;

        // No controls on the page of someone who may not publish.
        for publisher in [
            Publisher::NeedsRecentConfirmation,
            Publisher::NeedsLocalAdminGroup,
        ] {
            let page = render(&mut tx, &local, publisher).await;
            for operation in [
                "set_native_use",
                "grant_native",
                "withdraw_native",
                "convert_to_native",
            ] {
                assert!(!page.contains(operation), "{publisher:?} shows {operation}");
            }
        }

        // The server refuses each operation.
        assert!(matches!(
            set(&mut tx, &member, true, 0).await,
            Err(AuthError::Forbidden)
        ));
        assert!(matches!(
            publish(
                &mut tx,
                &member,
                local.certificate,
                None,
                Step::Grant(Confirmation::ProviderSession),
                None,
            )
            .await,
            Err(AuthError::Forbidden)
        ));
        assert!(matches!(
            convert(&mut tx, &member, local.certificate, Uuid::now_v7()).await,
            Err(AuthError::Forbidden)
        ));

        // The database refuses too, whatever the Console checked.
        let setting: Option<i64> =
            sqlx::query_scalar("SELECT custody.set_native_use($1, $2, $3, $4, TRUE, 0)")
                .bind(member.organization_id)
                .bind(member.user_id)
                .bind(member.id)
                .bind(&member.issuer)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(setting, None);
        let rule: Option<i64> = sqlx::query_scalar(
            "SELECT custody.publish_native_use_rule($1, $2, $3, $4, NULL, $5, 'provider_session', TRUE, 0, NULL)",
        )
        .bind(member.organization_id)
        .bind(member.user_id)
        .bind(member.id)
        .bind(&member.issuer)
        .bind(local.certificate)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(rule, None);
        assert!(grants(&mut tx, &local).await.is_empty());
        let settings: i64 = sqlx::query_scalar("SELECT count(*) FROM custody.native_use_settings")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(settings, 0);
    }
}

#[cfg(test)]
mod publisher_tests {
    use super::*;

    #[test]
    fn publisher_tells_a_missing_confirmation_from_a_missing_group() {
        let session = |privileged_until| Session {
            issuer: "https://sso.example.test".to_owned(),
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            organization_id: Uuid::nil(),
            is_admin: true,
            is_auditor: false,
            oidc_registration: None,
            expires_at: i64::MAX,
            oidc_privileged_until: privileged_until,
            display_name: "Admin".into(),
            organization_name: "Organization".into(),
        };
        assert_eq!(publisher(true, &session(None), 100), Publisher::Allowed);
        assert_eq!(
            publisher(false, &session(None), 100),
            Publisher::NeedsRecentConfirmation
        );
        assert_eq!(
            publisher(false, &session(Some(50)), 100),
            Publisher::NeedsRecentConfirmation
        );
        assert_eq!(
            publisher(false, &session(Some(500)), 100),
            Publisher::NeedsLocalAdminGroup
        );
    }
}
