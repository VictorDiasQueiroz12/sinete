//! Database tests moved from the console's `oidc_routes.rs` (plan 0003, slice
//! L11): the account provisioning, role observation, rotation and revocation
//! scenarios, run against the Vault's store functions as the `sinete_vault`
//! database role. The fixtures that the Vault role cannot write (a grant row,
//! a shortened lease) go through the owner pool of the test.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "fixture setup must fail the test on error; the scenarios follow competing observations of one account"
)]

use secrecy::SecretString;
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

use super::{
    LoginError, new_proof,
    oidc::{FederatedIdentity, FederatedRole, PrivilegedLease, VerifiedObservation},
    store::{
        Restriction, issue_session, oidc_role_is_current, provision_sso_account, restrict,
        rotate_session, session,
    },
};

const ORIGIN: &str = "https://sinete.example.invalid";
const ORGANIZATION: &str = "Sample Org";
const ISSUER: &str = "https://idp.example.invalid";
const REGISTRATION: [u8; 32] = [1; 32];

/// A pool whose connections all act as `sinete_vault`, so no `SET ROLE` can
/// leak onto the pool the test fixture owns.
async fn vault_pool(pool: &PgPool) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE sinete_vault")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap()
}

async fn bind_admin(pool: &PgPool, subject: &str) {
    sqlx::query(
        "UPDATE custody.console_installation SET bootstrap_issuer = $1, bootstrap_subject = $2
         WHERE singleton",
    )
    .bind(ISSUER)
    .bind(subject)
    .execute(pool)
    .await
    .unwrap();
}

fn identity(
    subject: &str,
    issued_at: i64,
    role: FederatedRole,
    privilege: Option<PrivilegedLease>,
) -> FederatedIdentity {
    FederatedIdentity {
        issuer: ISSUER.to_owned(),
        subject: subject.to_owned(),
        display_name: None,
        issued_at,
        role,
        privilege,
        use_confirmed_until: None,
    }
}

fn verified(until: i64) -> Option<PrivilegedLease> {
    Some(PrivilegedLease::VerifiedUntil(until))
}

fn observation(subject: &str, issued_at: i64) -> VerifiedObservation {
    VerifiedObservation {
        issuer: ISSUER.to_owned(),
        subject: subject.to_owned(),
        issued_at,
    }
}

async fn read(vault: &PgPool, proof: &SecretString) -> Option<super::store::Session> {
    session(vault, ORIGIN, proof, false).await.unwrap()
}

/// The console test `reauth_rejects_a_different_subject_and_rotates_without_extending`.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn reauth_rejects_a_different_subject_and_rotates_without_extending(pool: PgPool) {
    bind_admin(&pool, "admin").await;
    let vault = vault_pool(&pool).await;
    let admin = identity(
        "admin",
        1,
        FederatedRole::Administrator,
        verified(i64::from(u32::MAX)),
    );
    let mut other = identity("other", 2, FederatedRole::Member, None);
    let mut tx = vault.begin().await.unwrap();
    let (user, _) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin)
        .await
        .unwrap();
    provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &other)
        .await
        .unwrap();
    let old_proof = new_proof().unwrap();
    let old = issue_session(&mut tx, &REGISTRATION, &admin, user, &old_proof)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let expires_at: String = sqlx::query_scalar(
        "UPDATE custody.console_sessions
         SET expires_at = clock_timestamp() + interval '10 minutes',
             oidc_privileged_until = clock_timestamp() + interval '2 minutes'
         WHERE id = $1 RETURNING expires_at::text",
    )
    .bind(old)
    .fetch_one(&pool)
    .await
    .unwrap();

    let new_proof = new_proof().unwrap();
    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        rotate_session(&mut tx, ORIGIN, &REGISTRATION, old, &other, &new_proof).await,
        Err(LoginError::AccountMismatch)
    ));
    tx.rollback().await.unwrap();
    assert!(read(&vault, &old_proof).await.is_some());

    // A fresh response for the same subject may remove privilege.
    other.subject.clone_from(&admin.subject);
    other.use_confirmed_until = Some(i64::from(u32::MAX));
    let mut tx = vault.begin().await.unwrap();
    let (new, had_privileged_role) =
        rotate_session(&mut tx, ORIGIN, &REGISTRATION, old, &other, &new_proof)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_ne!(old, new);
    assert!(had_privileged_role);
    assert!(read(&vault, &old_proof).await.is_none());
    let (new_user, new_expiry, privileged, use_expiry): (Uuid, String, bool, String) =
        sqlx::query_as(
            "SELECT user_id, expires_at::text, oidc_privileged_until IS NOT NULL,
                    oidc_use_confirmed_until::text
             FROM custody.console_sessions WHERE id = $1",
        )
        .bind(new)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (new_user, new_expiry, privileged, use_expiry),
        (user, expires_at.clone(), false, expires_at)
    );
}

/// The console test `a_session_without_a_privileged_lease_never_bootstraps_or_elevates`.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_session_without_a_privileged_lease_never_bootstraps_or_elevates(pool: PgPool) {
    bind_admin(&pool, "admin").await;
    let vault = vault_pool(&pool).await;
    let mut admin = identity("admin", 1, FederatedRole::Administrator, None);
    admin.display_name = Some("Administrator".into());
    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin).await,
        Err(LoginError::LoginAssuranceRequired)
    ));
    admin.privilege = verified(1);
    assert!(matches!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin).await,
        Err(LoginError::LoginAssuranceRequired)
    ));
    tx.rollback().await.unwrap();

    admin.privilege = verified(i64::from(u32::MAX));
    let mut tx = vault.begin().await.unwrap();
    let (user, _) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    admin.privilege = None;
    admin.issued_at += 1;
    let proof = new_proof().unwrap();
    let mut tx = vault.begin().await.unwrap();
    let (returning, _) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin)
        .await
        .unwrap();
    assert_eq!(user, returning);
    issue_session(&mut tx, &REGISTRATION, &admin, user, &proof)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let found = read(&vault, &proof).await.unwrap();
    assert!(found.oidc_privileged_until.is_none());
    assert!(
        !oidc_role_is_current(&vault, found.id, &admin.issuer, admin.issued_at, true)
            .await
            .unwrap()
    );
}

/// The console test `provider_session_bootstrap_and_same_second_demotion`.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn provider_session_bootstrap_and_same_second_demotion(pool: PgPool) {
    bind_admin(&pool, "admin").await;
    sqlx::query(
        "UPDATE custody.sso_policy SET revision = 1, fingerprint = $1, registration = $1 WHERE singleton",
    )
    .bind(&REGISTRATION[..])
    .execute(&pool)
    .await
    .unwrap();
    let vault = vault_pool(&pool).await;
    let lease = Some(PrivilegedLease::ProviderSession);
    let mut member = identity("member", 1, FederatedRole::Member, None);
    member.display_name = Some("Member".into());
    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &member).await,
        Err(LoginError::BootstrapRoleRequired)
    ));
    tx.rollback().await.unwrap();

    let auditor = identity("admin", 2, FederatedRole::Auditor, lease);
    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &auditor).await,
        Err(LoginError::BootstrapRoleRequired)
    ));
    tx.rollback().await.unwrap();

    let mut admin = identity("admin", 1, FederatedRole::Administrator, lease);
    let mut tx = vault.begin().await.unwrap();
    let (admin_user, organization) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin)
        .await
        .unwrap();
    let proof = new_proof().unwrap();
    let session_id = issue_session(&mut tx, &REGISTRATION, &admin, admin_user, &proof)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (full_session, use_unconfirmed): (bool, bool) = sqlx::query_as(
        "SELECT oidc_privileged_until = expires_at, oidc_use_confirmed_until IS NULL
         FROM custody.console_sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(full_session && use_unconfirmed);

    let first = read(&vault, &proof).await.unwrap();
    assert!(!first.is_admin);
    assert_eq!(first.oidc_admin_issued_at, Some(admin.issued_at));
    assert!(
        oidc_role_is_current(&vault, first.id, &admin.issuer, admin.issued_at, true)
            .await
            .unwrap()
    );

    admin.issued_at += 1;
    let mut tx = vault.begin().await.unwrap();
    assert_eq!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin)
            .await
            .unwrap(),
        (admin_user, organization)
    );
    tx.commit().await.unwrap();
    let mut tx = vault.begin().await.unwrap();
    let maintained = session(&mut *tx, ORIGIN, &proof, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(maintained.oidc_admin_issued_at, Some(admin.issued_at));
    assert_eq!(
        maintained.oidc_privileged_until,
        first.oidc_privileged_until
    );
    assert_eq!(maintained.expires_at, first.expires_at);
    tx.commit().await.unwrap();

    let mut tx = vault.begin().await.unwrap();
    let (_, member_org) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &member)
        .await
        .unwrap();
    assert_eq!(member_org, organization);
    tx.commit().await.unwrap();

    let mut tx = vault.begin().await.unwrap();
    let (audit_user, audit_org) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &auditor)
        .await
        .unwrap();
    assert_eq!((audit_user, audit_org), (admin_user, organization));
    let auditor_proof = new_proof().unwrap();
    issue_session(&mut tx, &REGISTRATION, &auditor, audit_user, &auditor_proof)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let audit_session = read(&vault, &auditor_proof).await.unwrap();
    assert_eq!(
        audit_session.oidc_auditor_issued_at,
        Some(auditor.issued_at)
    );
    assert!(audit_session.oidc_admin_issued_at.is_none());
    assert!(
        oidc_role_is_current(
            &vault,
            audit_session.id,
            &auditor.issuer,
            auditor.issued_at,
            false
        )
        .await
        .unwrap()
    );
    assert!(
        !oidc_role_is_current(&vault, maintained.id, &admin.issuer, admin.issued_at, true)
            .await
            .unwrap()
    );

    member.subject.clone_from(&admin.subject);
    member.issued_at = auditor.issued_at;
    let mut tx = vault.begin().await.unwrap();
    let (returning, _) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &member)
        .await
        .unwrap();
    assert_eq!(returning, admin_user);
    tx.commit().await.unwrap();
    assert!(
        !oidc_role_is_current(
            &vault,
            audit_session.id,
            &auditor.issuer,
            auditor.issued_at,
            false
        )
        .await
        .unwrap()
    );

    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin).await,
        Err(LoginError::Unauthorized)
    ));
    tx.rollback().await.unwrap();

    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &auditor).await,
        Err(LoginError::Unauthorized)
    ));
    tx.rollback().await.unwrap();

    admin.issued_at += 1;
    let mut tx = vault.begin().await.unwrap();
    assert!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &admin)
            .await
            .is_ok()
    );
    tx.commit().await.unwrap();
    assert!(
        !oidc_role_is_current(
            &vault,
            maintained.id,
            &admin.issuer,
            auditor.issued_at,
            true
        )
        .await
        .unwrap()
    );
}

struct Account {
    identity: FederatedIdentity,
    user: Uuid,
    organization: Uuid,
    session: Uuid,
}

async fn account(vault: &PgPool, subject: &str) -> Account {
    let identity = identity(
        subject,
        10,
        FederatedRole::Administrator,
        verified(i64::from(u32::MAX)),
    );
    let mut tx = vault.begin().await.unwrap();
    let (user, organization) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &identity)
        .await
        .unwrap();
    let session = issue_session(
        &mut tx,
        &REGISTRATION,
        &identity,
        user,
        &new_proof().unwrap(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    Account {
        identity,
        user,
        organization,
        session,
    }
}

async fn restricted(
    vault: &PgPool,
    initiator: Option<Uuid>,
    subject: &str,
    issued_at: i64,
    restriction: Restriction,
) -> bool {
    let mut tx = vault.begin().await.unwrap();
    let changed = restrict(
        &mut tx,
        ORIGIN,
        initiator,
        &observation(subject, issued_at),
        restriction,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    changed
}

async fn has_session(pool: &PgPool, session: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM custody.console_sessions WHERE id = $1)")
        .bind(session)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn can_administer_vault(pool: &PgPool, account: &Account) -> bool {
    sqlx::query_scalar("SELECT custody.vault_a1_authorize($1, $2, $3, $4)")
        .bind(account.organization)
        .bind(account.user)
        .bind(account.session)
        .bind(ISSUER)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn recorded(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM public.ledger_entries
         WHERE kind = 'sinete.rule.changed' AND position(convert_to($1, 'UTF8') IN payload) > 0",
    )
    .bind(action)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The console test `signed_denial_revokes_only_its_linked_identity_and_wins_a_timestamp_tie`.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn signed_denial_revokes_only_its_linked_identity_and_wins_a_timestamp_tie(pool: PgPool) {
    bind_admin(&pool, "subject-1").await;
    let vault = vault_pool(&pool).await;
    let mut primary = account(&vault, "subject-1").await;
    let other = account(&vault, "subject-2").await;
    let deny = Restriction::Admission;
    assert!(!restricted(&vault, Some(primary.user), "subject-2", 11, deny).await);
    assert!(!restricted(&vault, Some(primary.user), "subject-1", 9, deny).await);
    assert!(!restricted(&vault, None, "unknown-subject", 11, deny).await);
    assert!(can_administer_vault(&pool, &primary).await);
    assert!(can_administer_vault(&pool, &other).await);
    assert_eq!(recorded(&pool, "console.oidc.admission_revoked").await, 0);

    let mut tx = vault.begin().await.unwrap();
    let second = issue_session(
        &mut tx,
        &REGISTRATION,
        &primary.identity,
        primary.user,
        &new_proof().unwrap(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sqlx::query(
        "INSERT INTO custody.vault_a1_grants
            (proof_hash, organization_id, actor_user_id, actor_session_id,
             actor_issuer, operation, label, expires_at)
         VALUES (sha256(convert_to($5, 'UTF8')), $1, $2, $3, $4,
                 'create', 'Test fixture', clock_timestamp() + interval '60 seconds')",
    )
    .bind(primary.organization)
    .bind(primary.user)
    .bind(second)
    .bind(ISSUER)
    .bind(Uuid::now_v7().to_string())
    .execute(&pool)
    .await
    .unwrap();

    // A Login observation can revoke the same linked identity without a
    // current cookie. The denial also wins at the previously seen iat.
    assert!(restricted(&vault, None, "subject-1", 10, deny).await);
    assert!(!has_session(&pool, primary.session).await);
    assert!(!has_session(&pool, second).await);
    assert!(has_session(&pool, other.session).await);
    assert!(!can_administer_vault(&pool, &primary).await);
    let grant_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custody.vault_a1_grants WHERE actor_session_id = $1",
    )
    .bind(second)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(grant_count, 0);
    assert_eq!(recorded(&pool, "console.oidc.admission_revoked").await, 1);

    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &primary.identity).await,
        Err(LoginError::Unauthorized)
    ));
    tx.rollback().await.unwrap();
    primary.identity.issued_at = 11;
    let mut tx = vault.begin().await.unwrap();
    let (restored, _) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &primary.identity)
        .await
        .unwrap();
    assert_eq!(restored, primary.user);
    let restored_session = issue_session(
        &mut tx,
        &REGISTRATION,
        &primary.identity,
        restored,
        &new_proof().unwrap(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert!(restricted(&vault, Some(primary.user), "subject-1", 12, deny).await);
    assert!(!has_session(&pool, restored_session).await);
    assert!(has_session(&pool, other.session).await);
    assert_eq!(recorded(&pool, "console.oidc.admission_revoked").await, 2);
}

/// The console test `insufficient_assurance_only_reduces_observed_roles_and_preserves_basic_session`.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn insufficient_assurance_only_reduces_observed_roles_and_preserves_basic_session(
    pool: PgPool,
) {
    bind_admin(&pool, "subject-1").await;
    let vault = vault_pool(&pool).await;
    let primary = account(&vault, "subject-1").await;
    let initiator = Some(primary.user);
    let admin = Restriction::Role(FederatedRole::Administrator);
    let auditor = Restriction::Role(FederatedRole::Auditor);
    let member = Restriction::Role(FederatedRole::Member);
    assert!(!restricted(&vault, initiator, "subject-1", 12, admin).await);
    assert!(!restricted(&vault, initiator, "subject-1", 9, member).await);
    assert!(!restricted(&vault, Some(Uuid::now_v7()), "subject-1", 11, member).await);
    assert!(can_administer_vault(&pool, &primary).await);

    assert!(restricted(&vault, initiator, "subject-1", 11, auditor).await);
    assert!(!restricted(&vault, initiator, "subject-1", 12, auditor).await);
    assert!(!restricted(&vault, initiator, "subject-1", 13, admin).await);
    assert!(!can_administer_vault(&pool, &primary).await);
    assert!(has_session(&pool, primary.session).await);
    let link: (Option<i64>, bool, bool, bool) = sqlx::query_as(
        "SELECT last_oidc_issued_at, last_oidc_admitted, last_oidc_admin, last_oidc_auditor
         FROM custody.console_oidc_links WHERE issuer = $1 AND subject = 'subject-1'",
    )
    .bind(ISSUER)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(link, (Some(11), true, false, true));
    assert_eq!(recorded(&pool, "console.oidc.role_reduced").await, 1);
}

/// What the handler's `persist_restriction` does: one `restrict` by the
/// initiating user, committed on its own.
async fn persist(
    vault: &PgPool,
    user: Uuid,
    observation: &VerifiedObservation,
    restriction: Restriction,
) -> bool {
    let mut tx = vault.begin().await.unwrap();
    let changed = restrict(&mut tx, ORIGIN, Some(user), observation, restriction)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    changed
}

/// The store half of the console test
/// `later_demotion_applies_after_a_concurrent_confirmation_rotates_the_session`.
/// The handler's `persist_restriction` is `require_current` plus `restrict` in
/// one transaction, which is what this runs.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn later_demotion_applies_after_a_concurrent_confirmation_rotates_the_session(pool: PgPool) {
    bind_admin(&pool, "subject-1").await;
    let vault = vault_pool(&pool).await;
    let mut account = account(&vault, "subject-1").await;
    let original_session = account.session;
    let initiating_user = account.user;
    account.identity.issued_at = 20;

    // Both callbacks captured the same initiating user before contacting the
    // provider. The administrator response completes first.
    let mut tx = vault.begin().await.unwrap();
    let (replacement, _) = rotate_session(
        &mut tx,
        ORIGIN,
        &REGISTRATION,
        original_session,
        &account.identity,
        &new_proof().unwrap(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    account.session = replacement;
    assert!(can_administer_vault(&pool, &account).await);

    let member = identity("subject-1", 20, FederatedRole::Member, None);
    // A stale result for the browser request cannot supply an observation.
    assert!(member.recent_observation(26).is_none());
    let seen = member.recent_observation(20).unwrap();
    let demotion = Restriction::Role(member.role);
    assert!(persist(&vault, initiating_user, &seen, demotion).await);
    let mut tx = vault.begin().await.unwrap();
    assert!(matches!(
        rotate_session(
            &mut tx,
            ORIGIN,
            &REGISTRATION,
            original_session,
            &member,
            &new_proof().unwrap(),
        )
        .await,
        Err(LoginError::Unauthorized)
    ));
    tx.rollback().await.unwrap();
    assert!(has_session(&pool, replacement).await);
    assert!(!can_administer_vault(&pool, &account).await);
    assert!(!persist(&vault, initiating_user, &seen, demotion).await);
    assert_eq!(recorded(&pool, "console.oidc.role_reduced").await, 1);
}

/// `oidc_role_is_current` has no other direct test: it is true for the issuance
/// the session and the link both hold, and false once either moved on.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_role_is_current_only_while_the_session_and_the_link_agree_on_the_issuance(pool: PgPool) {
    bind_admin(&pool, "subject-1").await;
    let vault = vault_pool(&pool).await;
    let primary = account(&vault, "subject-1").await;
    for (issued_at, is_admin, expected) in [
        (10, true, true),
        (11, true, false),
        (10, false, false),
        (9, true, false),
    ] {
        assert_eq!(
            oidc_role_is_current(&vault, primary.session, ISSUER, issued_at, is_admin)
                .await
                .unwrap(),
            expected,
            "issued at {issued_at}, admin {is_admin}"
        );
    }
    // The link moves on to a later observation: the session's lease is stale.
    sqlx::query(
        "UPDATE custody.console_oidc_links SET last_oidc_issued_at = 11 WHERE user_id = $1",
    )
    .bind(primary.user)
    .execute(&pool)
    .await
    .unwrap();
    for issued_at in [10, 11] {
        assert!(
            !oidc_role_is_current(&vault, primary.session, ISSUER, issued_at, true)
                .await
                .unwrap(),
            "issued at {issued_at}"
        );
    }
}
