//! Database tests of passkey registration and approval verification under the
//! Vault's own role (plan 0003, slice L8): the counter rules through
//! [`approval::verify`], the registration steps, and the apply-time check that
//! keeps the registry's counter of 0.
//!
//! The world is built the way production builds it: an OIDC link projects the
//! Workspace user, the owner's quorum command makes it a local administrator, and
//! the Vault registers the passkey itself.
#![allow(
    clippy::too_many_lines,
    reason = "test code; the fixtures read better unsplit"
)]

use std::{net::IpAddr, sync::Arc};

use secrecy::SecretString;
use sinete_core::{
    change::{ApprovedChange, PasskeyChange, challenge_of},
    crypto::LocalKekProvider,
    id::ActorId,
    policy::{EXAMPLE_POLICIES, PolicyEngine},
    webauthn::{
        AdminCredential, Assertion, RelyingParty as CoreRelyingParty, WebAuthnError, verify_quorum,
    },
};
use sinete_db::{
    Db,
    certificates::{CertificateError, ImportSealer, SealedCertificate},
    changes::{AdminStore, ChangeApplyError, apply_change},
    custody_quorum::{self, Passkeys},
    ledger::LedgerStore,
};
use sinete_keys::kek::KekSlot;
use sinete_proto::sinete::{ApplySignedChangeRequest, WebAuthnAssertion, vault_server::Vault};
use sqlx::{PgPool, postgres::PgPoolOptions};
use time::{OffsetDateTime, UtcOffset};
use tonic::{Code, Request};
use uuid::Uuid;

use crate::{
    audit::InMemoryAuditSink,
    changes::ApprovalSettings,
    pg::PostgresChangeStore,
    policy::PolicyHandle,
    service::{Clock, GeoIp, Parts, VaultService},
    session::InMemorySessions,
    store::InMemoryCertificateStore,
};

use super::{
    approval::{self, ApprovalError, Approved},
    passkeys,
    store::Session,
    webauthn::{Challenge, NewCredential, RelyingParty, b64, unb64, verify_registration},
    webauthn_test_support::{FLAG_UP, FLAG_UV, SoftAuthenticator},
};

const ISSUER: &str = "https://mfa.example.invalid";
const ORIGIN: &str = "https://console.example.test";
const RP_ID: &str = "console.example.test";

/// A pool whose connections all act as `sinete_vault`.
async fn vault_pool(pool: &PgPool) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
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

struct World {
    owner: PgPool,
    vault: PgPool,
    session: Session,
    user_handle: Vec<u8>,
    primary_id: String,
    workspace_org: String,
    rp: CoreRelyingParty,
    auth: SoftAuthenticator,
}

/// The session row as the Vault reads it after `session::resolve`.
fn session_of(id: Uuid, user: Uuid, organization: Uuid) -> Session {
    Session {
        id,
        user_id: user,
        organization_id: organization,
        is_admin: true,
        is_auditor: false,
        oidc_registration: Some(vec![7; 32]),
        oidc_admin_issued_at: Some(42),
        oidc_auditor_issued_at: None,
        expires_at: 0,
        oidc_privileged_until: None,
        display_name: "Approver".to_owned(),
        organization_name: "Passkeys".to_owned(),
    }
}

impl World {
    /// An administrator session, a local quorum member, and one registered
    /// passkey (counter 1).
    async fn new(owner: PgPool) -> Self {
        let organization = Uuid::now_v7();
        let user = Uuid::now_v7();
        let session = Uuid::now_v7();
        let subject = format!("subject-{}", Uuid::now_v7());
        sqlx::query("INSERT INTO custody.console_organizations VALUES ($1, 'Passkeys', $2)")
            .bind(organization)
            .bind(ORIGIN)
            .execute(&owner)
            .await
            .unwrap();
        sqlx::query("UPDATE custody.console_installation SET organization_id = $1")
            .bind(organization)
            .execute(&owner)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'approver', 'Approver', FALSE)",
        )
        .bind(user)
        .bind(organization)
        .execute(&owner)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
                 (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
             VALUES ($1, $2, $3, TRUE, 42)",
        )
        .bind(ISSUER)
        .bind(&subject)
        .bind(user)
        .execute(&owner)
        .await
        .unwrap();
        custody_quorum::set_membership(
            &owner,
            ISSUER,
            &subject,
            true,
            &ActorId::new("operator:fixture"),
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
             VALUES (sha256(uuid_send($1)), $1, $2, clock_timestamp() + interval '1 hour')",
        )
        .bind(session)
        .bind(user)
        .execute(&owner)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE custody.console_sessions
             SET oidc_registration = decode(repeat('07', 32), 'hex'), oidc_admin_issued_at = 42,
                 oidc_privileged_until = expires_at
             WHERE id = $1",
        )
        .bind(session)
        .execute(&owner)
        .await
        .unwrap();

        let vault = vault_pool(&owner).await;
        let session = session_of(session, user, organization);
        let mut tx = vault.begin().await.unwrap();
        let approver = passkeys::approver(&mut tx, &session, ISSUER)
            .await
            .unwrap()
            .unwrap();
        let options = passkeys::start(&mut tx, &session, &approver).await.unwrap();
        tx.commit().await.unwrap();

        let auth = SoftAuthenticator::new();
        let mut tx = vault.begin().await.unwrap();
        let challenge = passkeys::take_challenge(&mut tx, &session, &approver)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(challenge.to_b64(), options.challenge);
        let rp = RelyingParty::from_origin(ORIGIN).unwrap();
        let response = auth.register(&rp.id, ORIGIN, &challenge.to_b64());
        let credential = verify_registration(&rp, &challenge, &response).unwrap();
        passkeys::register(&mut tx, &session, &approver, &credential)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        // A passkey registered through a session does not count by itself. The
        // owner path (`sinete quorum-member --all-passkeys`, run again after
        // registration) marks it: this fixture is a member whose passkey counts.
        custody_quorum::set_membership_with_passkeys(
            &owner,
            ISSUER,
            &subject,
            true,
            &ActorId::new("operator:fixture"),
            &Passkeys::All,
        )
        .await
        .unwrap();

        let workspace_org: String =
            sqlx::query_scalar("SELECT org_id FROM public.console_users WHERE id = $1")
                .bind(&approver.primary_id)
                .fetch_one(&owner)
                .await
                .unwrap();
        Self {
            owner,
            vault,
            session,
            user_handle: approver.user_handle,
            primary_id: approver.primary_id,
            workspace_org,
            rp: CoreRelyingParty {
                id: RP_ID.to_owned(),
                origins: vec![ORIGIN.to_owned()],
            },
            auth,
        }
    }

    /// A new assertion over `challenge` (the counter moves forward first).
    fn assertion(&mut self, challenge: &[u8; 32]) -> Assertion {
        self.auth.assert(RP_ID, ORIGIN, &b64(challenge))
    }

    /// Runs the approval in its own transaction and commits it only on success,
    /// as the endpoint does.
    async fn approve(
        &self,
        challenge: &[u8; 32],
        assertion: &Assertion,
        user_handle: Option<&[u8]>,
    ) -> Result<Approved, ApprovalError> {
        let mut tx = self.vault.begin().await.unwrap();
        let approved = approval::verify(
            &mut tx,
            &self.session,
            ISSUER,
            &self.rp,
            challenge,
            assertion,
            user_handle,
        )
        .await?;
        tx.commit().await.unwrap();
        Ok(approved)
    }

    async fn stored_count(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT sign_count FROM public.console_webauthn_credentials WHERE credential_id = $1",
        )
        .bind(&self.auth.credential_id)
        .fetch_one(&self.owner)
        .await
        .unwrap()
    }

    async fn ledger_head(&self) -> u64 {
        sinete_db::custody_ledger::verify(&self.owner)
            .await
            .unwrap()
            .seq
    }
}

fn challenge() -> [u8; 32] {
    Challenge::random().unwrap().0
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn registration_takes_the_challenge_once_and_stores_the_credential(pool: PgPool) {
    let world = World::new(pool).await;
    assert_eq!(world.stored_count().await, 1);
    let (label, aaguid_len, used): (String, i32, bool) = sqlx::query_as(
        "SELECT label, octet_length(aaguid), last_used_at IS NOT NULL
         FROM public.console_webauthn_credentials WHERE user_id = $1",
    )
    .bind(&world.primary_id)
    .fetch_one(&world.owner)
    .await
    .unwrap();
    assert_eq!(
        (label.as_str(), aaguid_len, used),
        ("Passkey de aprovação", 16, false)
    );

    // The challenge was consumed by `World::new`; a second take finds nothing.
    let mut tx = world.vault.begin().await.unwrap();
    let approver = passkeys::approver(&mut tx, &world.session, ISSUER)
        .await
        .unwrap()
        .unwrap();
    assert!(
        passkeys::take_challenge(&mut tx, &world.session, &approver)
            .await
            .unwrap()
            .is_none()
    );
    // A new start lists the credential to exclude and replaces the challenge.
    let options = passkeys::start(&mut tx, &world.session, &approver)
        .await
        .unwrap();
    assert_eq!(options.exclude, [b64(&world.auth.credential_id)]);
    assert_eq!(unb64(&options.user_handle).unwrap(), world.user_handle);
    // The same credential id cannot be registered twice.
    let rp = RelyingParty::from_origin(ORIGIN).unwrap();
    let again = Challenge(unb64(&options.challenge).unwrap().try_into().unwrap());
    let response = world.auth.register(&rp.id, ORIGIN, &again.to_b64());
    let credential = verify_registration(&rp, &again, &response).unwrap();
    assert!(
        passkeys::register(&mut tx, &world.session, &approver, &credential)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_expired_registration_challenge_is_not_taken(pool: PgPool) {
    let world = World::new(pool).await;
    let mut tx = world.vault.begin().await.unwrap();
    let approver = passkeys::approver(&mut tx, &world.session, ISSUER)
        .await
        .unwrap()
        .unwrap();
    passkeys::start(&mut tx, &world.session, &approver)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query(
        "UPDATE custody.approval_registrations
         SET created_at = created_at - interval '3 minutes',
             expires_at = created_at - interval '1 minute'",
    )
    .execute(&world.owner)
    .await
    .unwrap();
    let mut tx = world.vault.begin().await.unwrap();
    assert!(
        passkeys::take_challenge(&mut tx, &world.session, &approver)
            .await
            .unwrap()
            .is_none()
    );
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_valid_assertion_advances_the_counter_and_the_same_one_is_refused(pool: PgPool) {
    let mut world = World::new(pool).await;
    let before = world.ledger_head().await;
    let challenge = challenge();
    let assertion = world.assertion(&challenge);
    let approved = world
        .approve(&challenge, &assertion, Some(world.user_handle.as_slice()))
        .await
        .unwrap();
    assert_eq!(approved.sign_count, 2);
    assert_eq!(approved.user_id, world.primary_id);
    assert_eq!(approved.credential_id, world.auth.credential_id);
    assert_eq!(world.stored_count().await, 2);
    let used: bool = sqlx::query_scalar(
        "SELECT last_used_at IS NOT NULL FROM public.console_webauthn_credentials
         WHERE credential_id = $1",
    )
    .bind(&world.auth.credential_id)
    .fetch_one(&world.owner)
    .await
    .unwrap();
    assert!(used);
    assert_eq!(world.ledger_head().await, before + 1, "one ledger event");

    // The very same assertion again: its counter no longer advances.
    assert_eq!(
        world.approve(&challenge, &assertion, None).await,
        Err(ApprovalError::Refused)
    );
    assert_eq!(world.stored_count().await, 2);
    assert_eq!(
        world.ledger_head().await,
        before + 1,
        "a refusal writes nothing"
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_assertion_whose_counter_does_not_advance_is_refused_and_changes_nothing(pool: PgPool) {
    let mut world = World::new(pool).await;
    let challenge = challenge();
    let first = world.assertion(&challenge);
    world.approve(&challenge, &first, None).await.unwrap();
    let stored = world.stored_count().await;
    let before = world.ledger_head().await;

    // Equal to the stored counter, and lower than it: both are a clone's.
    for counter in [u32::try_from(stored).unwrap(), 1] {
        world.auth.counter = counter;
        let stale = world.auth.sign_assertion(RP_ID, ORIGIN, &b64(&challenge));
        assert_eq!(
            world.approve(&challenge, &stale, None).await,
            Err(ApprovalError::Refused)
        );
        assert_eq!(world.stored_count().await, stored);
    }
    assert_eq!(world.ledger_head().await, before);

    // A fresh assertion with a higher counter is accepted.
    world.auth.counter = u32::try_from(stored).unwrap();
    let fresh = world.assertion(&challenge);
    assert_eq!(
        world
            .approve(&challenge, &fresh, None)
            .await
            .unwrap()
            .sign_count,
        3
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn every_refusal_is_the_same_refusal_and_leaves_the_counter_alone(pool: PgPool) {
    let mut world = World::new(pool).await;
    let challenge = challenge();
    let good = world.assertion(&challenge);
    world.auth.counter -= 1;

    let mut wrong_challenge = world.assertion(&challenge);
    wrong_challenge.client_data_json =
        SoftAuthenticator::client_data("webauthn.get", &b64(&self::challenge()), ORIGIN);
    let mut unknown_credential = good.clone();
    unknown_credential.credential_id = vec![9; 32];
    let mut bad_signature = good.clone();
    let last = bad_signature.signature.len() - 1;
    bad_signature.signature[last] ^= 1;
    let mut truncated = good.clone();
    truncated.authenticator_data.truncate(36);
    let other_origin =
        world
            .auth
            .sign_assertion(RP_ID, "https://evil.example.test", &b64(&challenge));
    let other_handle = vec![5_u8; 16];
    // The enrolled authenticator with a flag cleared: these reach the flag check.
    world.auth.flags = FLAG_UP;
    let no_verification = world.auth.sign_assertion(RP_ID, ORIGIN, &b64(&challenge));
    world.auth.flags = FLAG_UV;
    let no_presence = world.auth.sign_assertion(RP_ID, ORIGIN, &b64(&challenge));
    world.auth.flags = FLAG_UP | FLAG_UV;
    // An authenticator that was never enrolled.
    let stranger = SoftAuthenticator::new().sign_assertion(RP_ID, ORIGIN, &b64(&challenge));

    let cases: Vec<(&str, &Assertion, Option<&[u8]>)> = vec![
        ("wrong challenge", &wrong_challenge, None),
        ("unknown credential", &unknown_credential, None),
        ("bad signature", &bad_signature, None),
        ("truncated data", &truncated, None),
        ("another origin", &other_origin, None),
        ("another user handle", &good, Some(other_handle.as_slice())),
        ("no user verification", &no_verification, None),
        ("no user presence", &no_presence, None),
        ("a credential that was never enrolled", &stranger, None),
    ];
    let stored = world.stored_count().await;
    for (name, assertion, handle) in cases {
        assert_eq!(
            world.approve(&challenge, assertion, handle).await,
            Err(ApprovalError::Refused),
            "{name}"
        );
        assert_eq!(world.stored_count().await, stored, "{name}");
    }
    // The good assertion was never spent by the refusals.
    assert_eq!(
        world
            .approve(&challenge, &good, None)
            .await
            .unwrap()
            .sign_count,
        2
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_lease_that_ended_or_a_lost_quorum_membership_is_refused(pool: PgPool) {
    let mut world = World::new(pool).await;
    let challenge = challenge();
    let assertion = world.assertion(&challenge);
    // The lease ended.
    sqlx::query("UPDATE custody.console_sessions SET oidc_privileged_until = clock_timestamp() - interval '1 second'")
        .execute(&world.owner)
        .await
        .unwrap();
    assert_eq!(
        world.approve(&challenge, &assertion, None).await,
        Err(ApprovalError::Refused)
    );
    // The lease is back, but the user lost the local quorum membership.
    sqlx::query("UPDATE custody.console_sessions SET oidc_privileged_until = expires_at")
        .execute(&world.owner)
        .await
        .unwrap();
    sqlx::query("DELETE FROM public.console_group_members")
        .execute(&world.owner)
        .await
        .unwrap();
    assert_eq!(
        world.approve(&challenge, &assertion, None).await,
        Err(ApprovalError::Refused)
    );
    assert_eq!(world.stored_count().await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn after_a_vault_commit_without_a_site_record_the_counter_stays_advanced_and_a_fresh_assertion_passes(
    pool: PgPool,
) {
    let mut world = World::new(pool).await;
    let challenge = challenge();
    let assertion = world.assertion(&challenge);
    // This models the Vault half only: the Vault commits and nothing follows, as
    // when the site's insert of the approval row fails afterwards. The site's own
    // insert is not exercised here.
    world.approve(&challenge, &assertion, None).await.unwrap();
    assert_eq!(world.stored_count().await, 2);
    // The same assertion cannot be replayed to retry the site's insert...
    assert_eq!(
        world.approve(&challenge, &assertion, None).await,
        Err(ApprovalError::Refused)
    );
    // ...and the approver signs again: a fresh assertion is accepted.
    let fresh = world.assertion(&challenge);
    assert_eq!(
        world
            .approve(&challenge, &fresh, None)
            .await
            .unwrap()
            .sign_count,
        3
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_credential_with_sign_count_5_still_passes_verify_quorum_at_apply(pool: PgPool) {
    let mut world = World::new(pool).await;
    sqlx::query("UPDATE public.console_webauthn_credentials SET sign_count = 5")
        .execute(&world.owner)
        .await
        .unwrap();
    // The registry reports 0 whatever the stored counter is.
    let mut connection = world.vault.acquire().await.unwrap();
    let credentials = AdminStore
        .credentials(&mut connection, &world.workspace_org)
        .await
        .unwrap();
    drop(connection);
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].credential_id, world.auth.credential_id);
    assert_eq!(credentials[0].sign_count, 0);

    // An approval made at counter 3, before later approvals moved the stored
    // counter to 5, passes at apply. Comparing with the stored counter would
    // refuse it, which is why the apply-time check stays at 0.
    world.auth.counter = 2;
    let challenge = challenge();
    let assertion = world.assertion(&challenge);
    assert_eq!(
        verify_quorum(
            &world.rp,
            &credentials,
            std::slice::from_ref(&assertion),
            &challenge,
            1
        )
        .unwrap()
        .len(),
        1
    );
    let stored = AdminCredential {
        sign_count: 5,
        ..credentials[0].clone()
    };
    assert_eq!(
        sinete_core::webauthn::verify_assertion(&world.rp, &stored, &assertion, &challenge)
            .map(|_| ()),
        Err(WebAuthnError::Counter)
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_same_assertion_is_accepted_once_for_a_credential_whose_counter_stays_zero(
    pool: PgPool,
) {
    let mut world = World::new(pool).await;
    // A synced passkey: the counter is and stays 0.
    sqlx::query("UPDATE public.console_webauthn_credentials SET sign_count = 0")
        .execute(&world.owner)
        .await
        .unwrap();
    world.auth.counter = 0;
    let before = world.ledger_head().await;
    let challenge = challenge();
    let assertion = world.auth.sign_assertion(RP_ID, ORIGIN, &b64(&challenge));
    let approved = world.approve(&challenge, &assertion, None).await.unwrap();
    assert_eq!(approved.sign_count, 0);
    assert_eq!(world.ledger_head().await, before + 1);

    // Presenting it again, however many times, is refused and writes nothing.
    for _ in 0..3 {
        assert_eq!(
            world.approve(&challenge, &assertion, None).await,
            Err(ApprovalError::Refused)
        );
    }
    assert_eq!(world.ledger_head().await, before + 1, "one ledger event");
    assert_eq!(world.stored_count().await, 0);

    // A fresh assertion by the same credential is another assertion, whatever
    // challenge it covers: signing again after a failed record must work.
    let again = world.auth.sign_assertion(RP_ID, ORIGIN, &b64(&challenge));
    world.approve(&challenge, &again, None).await.unwrap();
    assert_eq!(world.ledger_head().await, before + 2);
    let other = self::challenge();
    let second = world.auth.sign_assertion(RP_ID, ORIGIN, &b64(&other));
    world.approve(&other, &second, None).await.unwrap();
    assert_eq!(world.ledger_head().await, before + 3);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn two_valid_assertions_read_at_the_same_counter_both_succeed_and_a_replay_does_not(
    pool: PgPool,
) {
    let mut world = World::new(pool).await;
    let (first, second) = (challenge(), challenge());
    let early = world.assertion(&first); // counter 2
    let late = world.assertion(&second); // counter 3

    // Another approval of the same credential commits between the moment the
    // late assertion is checked against counter 1 and the moment it is applied:
    // an open transaction holds the credential's row, as that approval would,
    // and commits once the late one is waiting for it.
    let mut open = world.vault.begin().await.unwrap();
    let advanced: bool =
        sqlx::query_scalar("SELECT custody.vault_advance_passkey_counter($1, $2, 1, 2, $3)")
            .bind(&world.auth.credential_id)
            .bind(&world.primary_id)
            .bind(approval::assertion_fingerprint(&early))
            .fetch_one(&mut *open)
            .await
            .unwrap();
    assert!(advanced);
    let (outcome, ()) = tokio::join!(world.approve(&second, &late, None), async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        open.commit().await.unwrap();
    });
    assert_eq!(outcome.unwrap().sign_count, 3);
    assert_eq!(world.stored_count().await, 3);

    // The assertions that were accepted cannot be replayed.
    for (challenge, assertion) in [(&first, &early), (&second, &late)] {
        assert_eq!(
            world.approve(challenge, assertion, None).await,
            Err(ApprovalError::Refused)
        );
    }
    assert_eq!(world.stored_count().await, 3);
}

/// Passkey changes never import a certificate; sealing is refused if one tries.
struct NoImport;

impl ImportSealer for NoImport {
    fn seal_import(
        &self,
        _pfx: &[u8],
        _password: &SecretString,
    ) -> Result<SealedCertificate, CertificateError> {
        Err(CertificateError::Corrupt("import"))
    }
}

impl World {
    /// Registers one more passkey for the signed-in member through the
    /// session path (the Vault's own `passkeys` steps), as the endpoint does.
    async fn register_another(&self, auth: &SoftAuthenticator) -> NewCredential {
        let mut tx = self.vault.begin().await.unwrap();
        let approver = passkeys::approver(&mut tx, &self.session, ISSUER)
            .await
            .unwrap()
            .unwrap();
        passkeys::start(&mut tx, &self.session, &approver)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let mut tx = self.vault.begin().await.unwrap();
        let challenge = passkeys::take_challenge(&mut tx, &self.session, &approver)
            .await
            .unwrap()
            .unwrap();
        let rp = RelyingParty::from_origin(ORIGIN).unwrap();
        let response = auth.register(&rp.id, ORIGIN, &challenge.to_b64());
        let credential = verify_registration(&rp, &challenge, &response).unwrap();
        passkeys::register(&mut tx, &self.session, &approver, &credential)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        credential
    }

    /// A second quorum member of the organization, with no passkey. Returns
    /// its Workspace user id.
    async fn add_member(&self) -> String {
        let user = Uuid::now_v7();
        let subject = format!("subject-{user}");
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, $3, 'Proposer', FALSE)",
        )
        .bind(user)
        .bind(self.session.organization_id)
        .bind(format!("member-{user}"))
        .execute(&self.owner)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
                 (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
             VALUES ($1, $2, $3, TRUE, 42)",
        )
        .bind(ISSUER)
        .bind(&subject)
        .bind(user)
        .execute(&self.owner)
        .await
        .unwrap();
        custody_quorum::set_membership(
            &self.owner,
            ISSUER,
            &subject,
            true,
            &ActorId::new("operator:fixture"),
        )
        .await
        .unwrap();
        sqlx::query_scalar("SELECT primary_id FROM custody.primary_users WHERE custody_id = $1")
            .bind(user)
            .fetch_one(&self.owner)
            .await
            .unwrap()
    }

    /// What the quorum query hands `verify_quorum`, read under the Vault role.
    async fn counting(&self) -> Vec<AdminCredential> {
        let mut connection = self.vault.acquire().await.unwrap();
        AdminStore
            .credentials(&mut connection, &self.workspace_org)
            .await
            .unwrap()
    }

    /// The change that lets `credential` count, proposed by `proposer`.
    fn enrolment(&self, credential: &NewCredential, proposer: &str) -> (ApprovedChange, [u8; 32]) {
        let bytes = self.enrolment_bytes(credential, proposer);
        (ApprovedChange::parse(&bytes).unwrap(), challenge_of(&bytes))
    }

    /// The canonical bytes of the same change.
    fn enrolment_bytes(&self, credential: &NewCredential, proposer: &str) -> Vec<u8> {
        let passkey = PasskeyChange {
            organization_id: self.session.organization_id,
            user_id: self.session.user_id,
            credential_id: credential.id.clone(),
            public_key_sha256: challenge_of(&credential.public_key),
        };
        passkey
            .enrol(&Uuid::now_v7().to_string(), proposer)
            .canonical_bytes()
            .to_vec()
    }
}

/// The acceptance test of plan 0003, L10 (threat T-sso-3): a session alone
/// registers a passkey, but it counts toward a quorum only after the existing
/// quorum approved it and the Vault applied the change.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn passkey_enrolment_after_setup_needs_existing_quorum(pool: PgPool) {
    let mut world = World::new(pool).await;
    let proposer = world.add_member().await;
    let mut second = SoftAuthenticator::new();
    let credential = world.register_another(&second).await;

    // Registered through the member's session, the second passkey is stored
    // but the quorum query returns the first one only.
    let counting = world.counting().await;
    assert_eq!(counting.len(), 1);
    assert_eq!(counting[0].credential_id, world.auth.credential_id);
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.console_webauthn_credentials")
            .fetch_one(&world.owner)
            .await
            .unwrap();
    assert_eq!(stored, 2);

    // An assertion by the non-counting passkey does not satisfy verify_quorum.
    let probe = challenge();
    let assertion = second.assert(RP_ID, ORIGIN, &b64(&probe));
    assert_eq!(
        verify_quorum(&world.rp, &counting, &[assertion], &probe, 1).map(|_| ()),
        Err(WebAuthnError::UnknownCredential)
    );

    // Another member proposes the enrolment, and the member's first passkey
    // approves it.
    let (change, hash) = world.enrolment(&credential, &proposer);
    let approval = world.assertion(&hash);
    let approvals = verify_quorum(&world.rp, &counting, &[approval], &hash, 1).unwrap();
    let db = Db::from_pool(world.vault.clone());
    let ledger = LedgerStore::main();
    let before = world.ledger_head().await;
    apply_change(
        &db,
        &ledger,
        &NoImport,
        &world.workspace_org,
        &change,
        &hash,
        &approvals,
    )
    .await
    .unwrap();
    assert_eq!(world.ledger_head().await, before + 1, "one ledger event");
    let mut counting: Vec<Vec<u8>> = world
        .counting()
        .await
        .into_iter()
        .map(|c| c.credential_id)
        .collect();
    counting.sort();
    let mut both = vec![world.auth.credential_id.clone(), credential.id.clone()];
    both.sort();
    assert_eq!(counting, both);

    // The same change cannot be applied twice.
    assert!(matches!(
        apply_change(
            &db,
            &ledger,
            &NoImport,
            &world.workspace_org,
            &change,
            &hash,
            &approvals
        )
        .await,
        Err(ChangeApplyError::AlreadyApplied)
    ));
    assert_eq!(world.ledger_head().await, before + 1);

    // Now the second passkey can approve.
    let confirmed = challenge();
    let assertion = second.assert(RP_ID, ORIGIN, &b64(&confirmed));
    let credentials = world.counting().await;
    assert_eq!(
        verify_quorum(&world.rp, &credentials, &[assertion], &confirmed, 1)
            .unwrap()
            .len(),
        1
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_passkey_that_does_not_count_cannot_record_an_approval(pool: PgPool) {
    let mut world = World::new(pool).await;
    let mut second = SoftAuthenticator::new();
    world.register_another(&second).await;
    let before = world.ledger_head().await;
    let proposal = challenge();
    let assertion = second.assert(RP_ID, ORIGIN, &b64(&proposal));
    assert_eq!(
        world.approve(&proposal, &assertion, None).await,
        Err(ApprovalError::Refused)
    );
    assert_eq!(world.ledger_head().await, before, "nothing recorded");
    let assertion = world.assertion(&proposal);
    world.approve(&proposal, &assertion, None).await.unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_session_path_cannot_register_a_counting_passkey(pool: PgPool) {
    let world = World::new(pool).await;
    let second = SoftAuthenticator::new();
    let credential = world.register_another(&second).await;
    let counts: bool = sqlx::query_scalar(
        "SELECT counts FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(&credential.id)
    .fetch_one(&world.owner)
    .await
    .unwrap();
    assert!(!counts);
    // The Vault's own role cannot write the column either.
    for statement in [
        "UPDATE public.console_webauthn_credentials SET counts = TRUE",
        "INSERT INTO public.console_webauthn_credentials
         (credential_id, user_id, public_key_cose, public_key_sec1, aaguid, label, counts)
         VALUES (decode(repeat('0b', 16), 'hex'), 'user:nobody', decode(repeat('01', 64), 'hex'),
                 decode(repeat('02', 65), 'hex'), decode(repeat('00', 16), 'hex'), 'Key', TRUE)",
    ] {
        let denied = sqlx::query(statement).execute(&world.vault).await;
        assert_eq!(
            denied
                .err()
                .and_then(|e| e
                    .as_database_error()
                    .and_then(|d| d.code().map(|c| c.to_string())))
                .as_deref(),
            Some("42501"),
            "{statement}"
        );
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }
}

struct NoGeoIp;

impl GeoIp for NoGeoIp {
    fn country(&self, _ip: IpAddr) -> Option<String> {
        None
    }
}

fn proto_assertion(assertion: &Assertion) -> WebAuthnAssertion {
    WebAuthnAssertion {
        credential_id: b64(&assertion.credential_id),
        authenticator_data: assertion.authenticator_data.clone(),
        client_data_json: assertion.client_data_json.clone(),
        signature: assertion.signature.clone(),
    }
}

/// The whole path of `ApplySignedChange` over the Postgres store, which reads
/// `counts` (the in-memory store of the service tests ignores it): a valid
/// signature by a passkey that does not count is refused, the same change
/// signed by one that counts is applied.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_service_over_postgres_refuses_a_signature_by_a_passkey_that_does_not_count(
    pool: PgPool,
) {
    let mut world = World::new(pool).await;
    let proposer = world.add_member().await;
    let mut second = SoftAuthenticator::new();
    let credential = world.register_another(&second).await;
    let kek = LocalKekProvider::generate("local:test").unwrap();
    let service = VaultService::new(Parts {
        store: InMemoryCertificateStore::new(),
        audit: InMemoryAuditSink::new(),
        sessions: InMemorySessions::new(),
        changes: PostgresChangeStore::new(
            Db::from_pool(world.vault.clone()),
            world.workspace_org.clone(),
        ),
        approvals: ApprovalSettings {
            org: world.workspace_org.clone(),
            rp: world.rp.clone(),
            required: 1,
        },
        policy: Arc::new(PolicyHandle::fixed(
            0,
            PolicyEngine::new(EXAMPLE_POLICIES).unwrap(),
        )),
        kek: Arc::new(KekSlot::unsealed(Arc::new(kek))),
        clock: Arc::new(FixedClock),
        geoip: Arc::new(NoGeoIp),
        utc_offset: UtcOffset::UTC,
    });
    let change = world.enrolment_bytes(&credential, &proposer);
    let hash = challenge_of(&change);

    let by_the_new_passkey = second.assert(RP_ID, ORIGIN, &b64(&hash));
    let refused = service
        .apply_signed_change(Request::new(ApplySignedChangeRequest {
            change: change.clone(),
            approvals: vec![proto_assertion(&by_the_new_passkey)],
        }))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied);
    assert_eq!(world.counting().await.len(), 1);

    let by_a_member = world.assertion(&hash);
    service
        .apply_signed_change(Request::new(ApplySignedChangeRequest {
            change,
            approvals: vec![proto_assertion(&by_a_member)],
        }))
        .await
        .unwrap();
    assert_eq!(world.counting().await.len(), 2);
}
