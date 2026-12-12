//! First-install and seeded alpha.9 bootstrap journeys through the Vault.

use super::*;
use crate::login::admin::{self, PolicyAction, PolicyCheck, PolicyError, PolicyInputs};

fn inputs(h: &Harness, policy_file: PathBuf) -> PolicyInputs {
    PolicyInputs::from_installation(&crate::Installation {
        public_origin: Some(ORIGIN.to_owned()),
        login: Some(crate::LoginConfig {
            policy_file,
            ca_file: h.files.ca.clone(),
        }),
        ..crate::Installation::default()
    })
    .unwrap()
    .with_test_fetch(guard())
}

async fn prepare(h: &Harness, inputs: &PolicyInputs, subject: &str) -> Result<i64, PolicyError> {
    admin::write_policy(
        inputs,
        &h.pool,
        PolicyAction::Prepare { subject },
        "fixture",
    )
    .await
}

async fn activate(
    h: &Harness,
    inputs: &PolicyInputs,
    expected_revision: i64,
    subject: Option<&str>,
) -> Result<i64, PolicyError> {
    admin::write_policy(
        inputs,
        &h.pool,
        PolicyAction::Activate {
            expected_revision,
            subject,
        },
        "fixture",
    )
    .await
}

async fn installed(h: &Harness) -> Option<String> {
    sqlx::query_scalar("SELECT custody.installed_primary_organization()")
        .fetch_one(&h.vault)
        .await
        .unwrap()
}

async fn sign_in(h: &Harness, app: &Replica) -> Seeded {
    let mut jar = Jar::default();
    h.sign_in(app, &mut jar).await;
    let cookie = jar.value(SESSION_COOKIE).unwrap();
    let id = h.session_row(&cookie).await.unwrap().id;
    Seeded { cookie, id }
}

async fn check_first_pair(h: &Harness, app: &Replica, person: &Seeded) {
    let _token = pairing::pair_unreleased(h, app, person, "first-pc").await;
    let device: (bool, bool) =
        sqlx::query_as("SELECT released_at IS NULL, revoked_at IS NULL FROM custody.devices")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(device, (true, true));
    assert_eq!(h.count("custody.agent_sessions").await, 1);
    assert_eq!(h.count("custody.a1_usage_grants").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn clean_bootstrap_checks_the_policy_and_only_the_bound_admin_can_pair_first(pool: PgPool) {
    let h = Harness::new(pool, false).await;
    let valid = inputs(&h, h.files.policy.clone());
    let missing = inputs(&h, h.mount.0.join("missing.toml"));
    assert!(prepare(&h, &missing, ADMIN_SUBJECT).await.is_err());
    let app = h.replica().await;
    assert_eq!(
        h.post(&app, LOGIN, &Jar::default()).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(installed(&h).await.is_none());
    assert!(h.events().await.is_empty());

    let (first, retry) = tokio::join!(
        prepare(&h, &valid, ADMIN_SUBJECT),
        prepare(&h, &valid, ADMIN_SUBJECT),
    );
    assert_eq!(first.unwrap(), 1);
    assert_eq!(retry.unwrap(), 1);
    assert!(matches!(
        admin::write_policy(
            &valid,
            &h.vault,
            PolicyAction::Prepare {
                subject: ADMIN_SUBJECT
            },
            "fixture"
        )
        .await,
        Err(PolicyError::Storage)
    ));
    assert!(matches!(
        prepare(&h, &valid, "other-subject").await,
        Err(PolicyError::Bootstrap(custody_sso::Error::AlreadyPrepared))
    ));
    assert_eq!(h.events().await.len(), 1);
    assert_eq!(
        h.events().await[0].get("initial_admin_subject"),
        Some(ADMIN_SUBJECT)
    );
    assert_eq!(h.count("custody.console_users").await, 0);
    assert!(installed(&h).await.is_none());

    let app = h.replica().await;
    for claims in [
        json!({"sub": "other-subject", "roles": ["sinete-access", "sinete-admin"]}),
        json!({"sub": ADMIN_SUBJECT, "roles": ["sinete-access"]}),
        json!({"sub": ADMIN_SUBJECT, "roles": ["sinete-admin"]}),
    ] {
        h.idp.set_claims(claims);
        let mut jar = Jar::default();
        let (target, _) = h.begin(&app, &mut jar, LOGIN).await;
        assert_eq!(
            h.callback(&app, &mut jar, &target).await.status,
            StatusCode::FORBIDDEN
        );
        assert!(jar.value(SESSION_COOKIE).is_none());
    }
    assert_eq!(h.count("custody.console_users").await, 0);
    h.idp.set_claims(admin_claims());
    let person = sign_in(&h, &app).await;
    assert!(installed(&h).await.is_some());
    check_first_pair(&h, &app, &person).await;
    assert_eq!(prepare(&h, &valid, ADMIN_SUBJECT).await.unwrap(), 1);
    assert_eq!(h.count("custody.console_organizations").await, 1);
    assert_eq!(h.count("public.console_group_members").await, 0);
    assert_eq!(h.count("public.console_webauthn_credentials").await, 0);
    sinete_db::custody_ledger::verify(&h.pool).await.unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn activation_requires_and_can_correct_the_pending_administrator(pool: PgPool) {
    let h = Harness::new_with(pool, false, "verified_mfa").await;
    let valid = inputs(&h, h.files.policy.clone());
    assert!(matches!(
        activate(&h, &valid, 0, None).await,
        Err(PolicyError::Bootstrap(
            custody_sso::Error::PendingBindingRequired
        ))
    ));
    assert_eq!(custody_sso::active_revision(&h.pool).await.unwrap(), 0);
    assert!(h.events().await.is_empty());

    let previous = "previous-subject";
    assert_eq!(activate(&h, &valid, 0, Some(previous)).await.unwrap(), 1);
    assert_eq!(activate(&h, &valid, 1, None).await.unwrap(), 2);
    // A change of policy must explicitly confirm who the initial subject names.
    fs::write(&h.files.policy, h.idp.policy("provider_session")).unwrap();
    assert!(matches!(
        activate(&h, &valid, 2, None).await,
        Err(PolicyError::Bootstrap(
            custody_sso::Error::PendingBindingRequired
        ))
    ));
    assert_eq!(custody_sso::active_revision(&h.pool).await.unwrap(), 2);
    assert_eq!(h.events().await.len(), 2);
    assert_eq!(
        activate(&h, &valid, 2, Some(ADMIN_SUBJECT)).await.unwrap(),
        3
    );
    assert_eq!(
        h.events().await[2].get("initial_admin_subject"),
        Some(ADMIN_SUBJECT)
    );

    let app = h.replica().await;
    let mut jar = Jar::default();
    h.idp
        .set_claims(json!({"sub": previous, "roles": ["sinete-access", "sinete-admin"]}));
    let (target, _) = h.begin(&app, &mut jar, LOGIN).await;
    assert_eq!(
        h.callback(&app, &mut jar, &target).await.status,
        StatusCode::FORBIDDEN
    );
    assert!(installed(&h).await.is_none());
    h.idp.set_claims(admin_claims());
    let person = sign_in(&h, &app).await;
    assert!(installed(&h).await.is_some());
    let event_count = h.events().await.len();
    assert!(matches!(
        activate(&h, &valid, 3, Some(previous)).await,
        Err(PolicyError::Bootstrap(custody_sso::Error::AlreadyInstalled))
    ));
    assert_eq!(custody_sso::active_revision(&h.pool).await.unwrap(), 3);
    assert_eq!(h.events().await.len(), event_count);
    assert!(h.session_row(&person.cookie).await.is_some());
}

#[sqlx::test(migrations = false)]
async fn an_uninstalled_alpha_nine_policy_does_not_allow_unbound_bootstrap(pool: PgPool) {
    let h = alpha_nine_with_active_policy(pool).await;
    sinete_db::migrate_with_custody(&h.pool).await.unwrap();
    let app = h.replica().await;
    let mut jar = Jar::default();
    let (target, _) = h.begin(&app, &mut jar, LOGIN).await;
    assert_eq!(
        h.callback(&app, &mut jar, &target).await.status,
        StatusCode::FORBIDDEN
    );
    assert!(jar.value(SESSION_COOKIE).is_none());
    assert!(installed(&h).await.is_none());
}

async fn alpha_nine_with_active_policy(pool: PgPool) -> Harness {
    const ALPHA_NINE: i64 = 20_261_207_300_005;
    sinete_db::MIGRATOR.run_to(ALPHA_NINE, &pool).await.unwrap();
    let h = Harness::new(pool, false).await;
    sqlx::query(
        "UPDATE custody.sso_policy SET revision = 1, fingerprint = $1, registration = $1
         WHERE singleton",
    )
    .bind(&h.fingerprint[..])
    .execute(&h.pool)
    .await
    .unwrap();
    h
}

#[sqlx::test(migrations = false)]
async fn bootstrap_preserves_a_seeded_alpha_nine_installation_and_its_first_pair(pool: PgPool) {
    let h = alpha_nine_with_active_policy(pool).await;
    let first = h.seed(&Seed::new()).await;
    let organization = h.session_row(&first.cookie).await.unwrap().organization_id;
    sinete_db::migrate_with_custody(&h.pool).await.unwrap();
    sinete_db::migrate_with_custody(&h.pool).await.unwrap();

    let valid = inputs(&h, h.files.policy.clone());
    let another = h.mount.0.join("different.toml");
    fs::write(&another, h.idp.policy("verified_mfa")).unwrap();
    let wrong = inputs(&h, another.clone());
    assert!(matches!(
        admin::check_policy(&wrong, Some(&h.vault)).await,
        Err(PolicyError::NotActive)
    ));
    assert!(matches!(
        prepare(&h, &wrong, ADMIN_SUBJECT).await,
        Err(PolicyError::Bootstrap(custody_sso::Error::AlreadyPrepared))
    ));
    assert_eq!(prepare(&h, &valid, ADMIN_SUBJECT).await.unwrap(), 1);
    assert_eq!(prepare(&h, &valid, ADMIN_SUBJECT).await.unwrap(), 1);
    assert!(h.events().await.is_empty());
    assert_eq!(
        admin::check_policy(&valid, Some(&h.vault)).await.unwrap(),
        PolicyCheck::Active { revision: 1 }
    );
    assert_eq!(installed(&h).await, Some(organization.to_string()));
    assert!(h.session_row(&first.cookie).await.is_some());

    let missing = h.replica_without_login();
    let ready = call("GET", READY, Some(&h.console), &[], "");
    assert_eq!(
        missing.send(ready).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let app = h.replica().await;
    check_first_pair(&h, &app, &first).await;
    assert_eq!(h.count("custody.console_organizations").await, 1);
}
