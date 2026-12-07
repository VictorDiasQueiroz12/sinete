//! Which passkeys count toward a quorum (plan 0003, slice L10): the `counts`
//! column, the owner path, the applied `custody.passkey.*` changes and the
//! roles that must not be able to set the column.
#![cfg(sinete_db_tests)]
#![allow(
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "a malformed fixture must fail its test; the scenarios read better unsplit"
)]

use secrecy::SecretString;
use sinete_core::{
    change::{ApprovedChange, PasskeyChange, challenge_of, hex_lower},
    id::ActorId,
    webauthn::VerifiedApproval,
};
use sinete_db::{
    Db,
    certificates::{CertificateError, ImportSealer, SealedCertificate},
    changes::{
        AdminStore, AppliedChange, ChangeApplyError, apply_change, apply_change_with_quorum,
    },
    custody_quorum::{self, Passkeys},
    ledger::LedgerStore,
};
use sqlx::{AssertSqlSafe, PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const ISSUER: &str = "https://mfa.example.invalid";
const INSUFFICIENT_PRIVILEGE: &str = "42501";
const APPLY_FUNCTION: &str =
    "custody.apply_passkey_change(text, uuid, uuid, bytea, bytea, boolean, text, text[], integer)";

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

/// A pool whose connections all act as `role`.
async fn pool_as(pool: &PgPool, role: &'static str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |connection, _| {
            Box::pin(async move {
                sqlx::query(AssertSqlSafe(format!("SET ROLE {role}")))
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(pool.connect_options().as_ref().clone())
        .await
}

fn sqlstate<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    result.err().and_then(|error| {
        error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned)
    })
}

/// A quorum member: its browser custody id, its Workspace user id and
/// subject at the identity provider.
struct Member {
    custody: Uuid,
    workspace: String,
}

/// A registered passkey: id and public key.
#[derive(Clone)]
struct Passkey {
    id: Vec<u8>,
    key: Vec<u8>,
}

struct World {
    owner: PgPool,
    vault: PgPool,
    organization: Uuid,
    workspace_org: String,
}

impl World {
    async fn new(owner: PgPool) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let organization = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations VALUES ($1, 'Passkeys', 'https://console.example.invalid')",
        )
        .bind(organization)
        .execute(&owner)
        .await?;
        sqlx::query("UPDATE custody.console_installation SET organization_id = $1")
            .bind(organization)
            .execute(&owner)
            .await?;
        let workspace_org = sqlx::query_scalar(
            "SELECT primary_id FROM custody.primary_organizations WHERE custody_id = $1",
        )
        .bind(organization)
        .fetch_optional(&owner)
        .await?
        .unwrap_or_else(|| organization.to_string());
        let vault = pool_as(&owner, "sinete_vault").await?;
        Ok(Self {
            owner,
            vault,
            organization,
            workspace_org,
        })
    }

    /// An admitted SSO administrator who has signed in, optionally made a
    /// local quorum member by the owner command.
    async fn person(
        &self,
        member: bool,
    ) -> Result<Member, Box<dyn std::error::Error + Send + Sync>> {
        let custody = Uuid::now_v7();
        let subject = format!("subject-{custody}");
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, $3, 'Person', FALSE)",
        )
        .bind(custody)
        .bind(self.organization)
        .bind(format!("person-{custody}"))
        .execute(&self.owner)
        .await?;
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
                 (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
             VALUES ($1, $2, $3, TRUE, 42)",
        )
        .bind(ISSUER)
        .bind(&subject)
        .bind(custody)
        .execute(&self.owner)
        .await?;
        let workspace = sqlx::query_scalar(
            "SELECT primary_id FROM custody.primary_users WHERE custody_id = $1",
        )
        .bind(custody)
        .fetch_one(&self.owner)
        .await?;
        if member {
            self.make_member(&subject).await?;
        }
        Ok(Member { custody, workspace })
    }

    async fn make_member(&self, subject: &str) -> Result<bool, custody_quorum::Error> {
        custody_quorum::set_membership(
            &self.owner,
            ISSUER,
            subject,
            true,
            &ActorId::new("operator:fixture"),
        )
        .await
    }

    /// The subject `person` signed in with.
    async fn subject(&self, person: &Member) -> Result<String, sqlx::Error> {
        sqlx::query_scalar("SELECT subject FROM custody.console_oidc_links WHERE user_id = $1")
            .bind(person.custody)
            .fetch_one(&self.owner)
            .await
    }

    /// Registers a passkey for `holder` the way both registration paths do:
    /// without naming `counts`.
    async fn register(&self, holder: &str) -> Result<Passkey, sqlx::Error> {
        let id = Uuid::now_v7().as_bytes().to_vec();
        let mut key = vec![4u8];
        for _ in 0..4 {
            key.extend_from_slice(Uuid::now_v7().as_bytes());
        }
        sqlx::query(
            "INSERT INTO public.console_webauthn_credentials
             (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
             VALUES ($1, $2, decode(repeat('01', 64), 'hex'), $3, 0, decode(repeat('00', 16), 'hex'), 'Key')",
        )
        .bind(&id)
        .bind(holder)
        .bind(&key)
        .execute(&self.owner)
        .await?;
        Ok(Passkey { id, key })
    }

    async fn counts(&self, passkey: &Passkey) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT counts FROM public.console_webauthn_credentials WHERE credential_id = $1",
        )
        .bind(&passkey.id)
        .fetch_one(&self.owner)
        .await
    }

    /// The credential ids the quorum query returns for the organization,
    /// read under the Vault role.
    async fn counting(&self) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let mut connection = self.vault.acquire().await?;
        let mut ids: Vec<Vec<u8>> = AdminStore
            .credentials(&mut connection, &self.workspace_org)
            .await?
            .into_iter()
            .map(|c| c.credential_id)
            .collect();
        ids.sort();
        Ok(ids)
    }

    /// A passkey of `holder` that counts, as the owner command leaves it.
    async fn anchor(&self, holder: &Member) -> Result<Passkey, sqlx::Error> {
        let passkey = self.register(&holder.workspace).await?;
        sqlx::query(
            "UPDATE public.console_webauthn_credentials SET counts = TRUE WHERE credential_id = $1",
        )
        .bind(&passkey.id)
        .execute(&self.owner)
        .await?;
        Ok(passkey)
    }

    /// Calls the definer function directly under the Vault role, as anyone
    /// holding that role could: the database alone decides.
    async fn direct(
        &self,
        holder: &Member,
        passkey: &Passkey,
        enrol: bool,
        proposer: &str,
        approvers: Vec<String>,
        required: i32,
    ) -> Result<Option<bool>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT custody.apply_passkey_change($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&self.workspace_org)
        .bind(self.organization)
        .bind(holder.custody)
        .bind(&passkey.id)
        .bind(challenge_of(&passkey.key).as_slice())
        .bind(enrol)
        .bind(proposer)
        .bind(approvers)
        .bind(required)
        .fetch_one(&self.vault)
        .await
    }

    /// As [`World::apply`], with the number of approvals the organization
    /// requires.
    async fn apply_requiring(
        &self,
        change: &(ApprovedChange, [u8; 32]),
        approvers: &[&str],
        required: usize,
    ) -> Result<AppliedChange, ChangeApplyError> {
        let approvals: Vec<VerifiedApproval> = approvers
            .iter()
            .map(|admin| VerifiedApproval {
                admin_id: (*admin).to_owned(),
                credential_id: vec![7; 32],
                sign_count: 1,
            })
            .collect();
        apply_change_with_quorum(
            &Db::from_pool(self.vault.clone()),
            &LedgerStore::main(),
            &NoImport,
            &self.workspace_org,
            &change.0,
            &change.1,
            &approvals,
            required,
        )
        .await
    }

    fn change(
        &self,
        holder: &Member,
        passkey: &Passkey,
        proposer: &str,
        enrol: bool,
    ) -> (ApprovedChange, [u8; 32]) {
        self.change_of(
            PasskeyChange {
                organization_id: self.organization,
                user_id: holder.custody,
                credential_id: passkey.id.clone(),
                public_key_sha256: challenge_of(&passkey.key),
            },
            proposer,
            enrol,
        )
    }

    fn change_of(
        &self,
        passkey: PasskeyChange,
        proposer: &str,
        enrol: bool,
    ) -> (ApprovedChange, [u8; 32]) {
        let id = Uuid::now_v7().to_string();
        let bytes = if enrol {
            passkey.enrol(&id, proposer)
        } else {
            passkey.remove(&id, proposer)
        }
        .canonical_bytes();
        let parsed = ApprovedChange::parse(&bytes).expect("a well-formed passkey change");
        (parsed, challenge_of(&bytes))
    }

    /// Applies under the Vault role, as `ApplySignedChange` does after it has
    /// verified the quorum. `approvers` are the Workspace ids of the people
    /// whose passkeys signed.
    async fn apply(
        &self,
        change: &(ApprovedChange, [u8; 32]),
        approvers: &[&str],
    ) -> Result<AppliedChange, ChangeApplyError> {
        self.apply_for(&self.workspace_org, change, approvers).await
    }

    async fn apply_for(
        &self,
        workspace_org: &str,
        change: &(ApprovedChange, [u8; 32]),
        approvers: &[&str],
    ) -> Result<AppliedChange, ChangeApplyError> {
        let approvals: Vec<VerifiedApproval> = approvers
            .iter()
            .map(|admin| VerifiedApproval {
                admin_id: (*admin).to_owned(),
                credential_id: vec![7; 32],
                sign_count: 1,
            })
            .collect();
        apply_change(
            &Db::from_pool(self.vault.clone()),
            &LedgerStore::main(),
            &NoImport,
            workspace_org,
            &change.0,
            &change.1,
            &approvals,
        )
        .await
    }

    async fn ledger_head(&self) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        Ok(sinete_db::custody_ledger::verify(&self.owner).await?.seq)
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_registered_passkey_does_not_count_until_marked(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let member = world.person(true).await?;
    let first = world.register(&member.workspace).await?;
    // Registered after the membership, as a session does: not counting.
    assert!(!world.counts(&first).await?);
    assert!(world.counting().await?.is_empty());
    sqlx::query("UPDATE public.console_webauthn_credentials SET counts = TRUE")
        .execute(&world.owner)
        .await?;
    assert_eq!(world.counting().await?, vec![first.id]);
    Ok(())
}

async fn grant(
    world: &World,
    subject: &str,
    passkeys: &Passkeys,
) -> Result<custody_quorum::MembershipReport, custody_quorum::Error> {
    custody_quorum::set_membership_with_passkeys(
        &world.owner,
        ISSUER,
        subject,
        true,
        &ActorId::new("operator:fixture"),
        passkeys,
    )
    .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn quorum_member_marks_only_the_passkeys_the_operator_names(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let person = world.person(false).await?;
    let subject = world.subject(&person).await?;
    let first = world.register(&person.workspace).await?;
    let second = world.register(&person.workspace).await?;
    let stranger = world.person(false).await?;
    let theirs = world.register(&stranger.workspace).await?;

    // Without a flag the command changes the membership only, and lists
    // every passkey with its fingerprint and whether it counts.
    let head = world.ledger_head().await?;
    let report = grant(&world, &subject, &Passkeys::None).await?;
    assert!(report.changed);
    assert_eq!(report.passkeys.len(), 2);
    assert!(report.passkeys.iter().all(|p| !p.counts && !p.marked));
    assert_eq!(report.passkeys[0].credential_id, first.id);
    assert_eq!(report.passkeys[0].key_sha256, challenge_of(&first.key));
    assert!(world.counting().await?.is_empty());
    assert_eq!(world.ledger_head().await?, head + 1);

    // A named passkey is marked and nothing else; the event carries its id
    // and key hash, and the other passkey's id is not in it.
    let report = grant(&world, &subject, &Passkeys::Only(vec![first.id.clone()])).await?;
    assert!(report.changed);
    assert!(report.passkeys[0].marked && report.passkeys[0].counts);
    assert!(!report.passkeys[1].marked && !report.passkeys[1].counts);
    assert_eq!(world.counting().await?, vec![first.id.clone()]);
    assert_eq!(world.ledger_head().await?, head + 2);
    let payload: Vec<u8> =
        sqlx::query_scalar("SELECT payload FROM public.ledger_entries ORDER BY seq DESC LIMIT 1")
            .fetch_one(&world.owner)
            .await?;
    let payload = String::from_utf8_lossy(&payload).into_owned();
    assert!(payload.contains(&hex_lower(&first.id)));
    assert!(payload.contains(&hex_lower(&challenge_of(&first.key))));
    assert!(!payload.contains(&hex_lower(&second.id)));

    // Naming it again changes nothing and writes nothing; a passkey the
    // account does not hold (another person's, or made up) is refused and
    // leaves everything as it was.
    assert!(
        !grant(&world, &subject, &Passkeys::Only(vec![first.id.clone()]))
            .await?
            .changed
    );
    assert_eq!(world.ledger_head().await?, head + 2);
    for id in [theirs.id.clone(), vec![9u8; 16]] {
        assert!(matches!(
            grant(
                &world,
                &subject,
                &Passkeys::Only(vec![second.id.clone(), id])
            )
            .await,
            Err(custody_quorum::Error::Passkey)
        ));
    }
    assert!(!world.counts(&second).await?);
    assert!(!world.counts(&theirs).await?);

    // Marking everything is explicit too.
    let report = grant(&world, &subject, &Passkeys::All).await?;
    assert!(report.changed && report.passkeys[1].marked);
    assert_eq!(world.counting().await?.len(), 2);
    assert!(!world.counts(&theirs).await?);

    // Revoking clears the mark on all of the account's passkeys and the event
    // lists them.
    let revoked = custody_quorum::set_membership_with_passkeys(
        &world.owner,
        ISSUER,
        &subject,
        false,
        &ActorId::new("operator:fixture"),
        &Passkeys::None,
    )
    .await?;
    assert!(revoked.changed && revoked.passkeys.iter().all(|p| p.unmarked && !p.counts));
    assert!(world.counting().await?.is_empty());
    let payload: Vec<u8> =
        sqlx::query_scalar("SELECT payload FROM public.ledger_entries ORDER BY seq DESC LIMIT 1")
            .fetch_one(&world.owner)
            .await?;
    let payload = String::from_utf8_lossy(&payload).into_owned();
    assert!(payload.contains(&hex_lower(&first.id)) && payload.contains(&hex_lower(&second.id)));
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_applied_enrolment_counts_the_passkey_once(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let holder = world.person(true).await?;
    let proposer = world.person(true).await?;
    let first = world.register(&holder.workspace).await?;
    let second = world.register(&holder.workspace).await?;
    sqlx::query(
        "UPDATE public.console_webauthn_credentials SET counts = TRUE WHERE credential_id = $1",
    )
    .bind(&first.id)
    .execute(&world.owner)
    .await?;

    let change = world.change(&holder, &second, &proposer.workspace, true);
    assert_eq!(world.counting().await?, vec![first.id.clone()]);
    let head = world.ledger_head().await?;
    let applied = world.apply(&change, &[&holder.workspace]).await?;
    assert_eq!(applied.ledger_seq, head + 1);
    assert!(world.counts(&second).await?);
    let mut both = vec![first.id.clone(), second.id.clone()];
    both.sort();
    assert_eq!(world.counting().await?, both);
    let recorded: (String, i64) = sqlx::query_as(
        "SELECT kind, ledger_seq FROM public.applied_changes WHERE change_sha256 = $1",
    )
    .bind(change.1.as_slice())
    .fetch_one(&world.owner)
    .await?;
    assert_eq!(
        recorded,
        (
            "custody.passkey.enrol".to_owned(),
            i64::try_from(applied.ledger_seq)?
        )
    );

    // Once only: the second application is refused and writes nothing.
    assert!(matches!(
        world.apply(&change, &[&holder.workspace]).await,
        Err(ChangeApplyError::AlreadyApplied)
    ));
    assert_eq!(world.ledger_head().await?, head + 1);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_applied_removal_stops_the_passkey_counting(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let holder = world.person(true).await?;
    let proposer = world.person(true).await?;
    let first = world.register(&holder.workspace).await?;
    let second = world.register(&holder.workspace).await?;
    sqlx::query("UPDATE public.console_webauthn_credentials SET counts = TRUE")
        .execute(&world.owner)
        .await?;
    let change = world.change(&holder, &second, &proposer.workspace, false);
    world.apply(&change, &[&holder.workspace]).await?;
    assert!(!world.counts(&second).await?);
    assert!(world.counts(&first).await?);
    assert_eq!(world.counting().await?, vec![first.id.clone()]);
    // Removing it again changes nothing, so it is refused.
    let again = world.change(&holder, &second, &proposer.workspace, false);
    assert!(matches!(
        world.apply(&again, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    // A removal does not need its holder to be a member any more.
    let gone = world.person(false).await?;
    let orphan = world.register(&gone.workspace).await?;
    sqlx::query(
        "UPDATE public.console_webauthn_credentials SET counts = TRUE WHERE credential_id = $1",
    )
    .bind(&orphan.id)
    .execute(&world.owner)
    .await?;
    let cleanup = world.change(&gone, &orphan, &proposer.workspace, false);
    world.apply(&cleanup, &[&holder.workspace]).await?;
    assert!(!world.counts(&orphan).await?);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_enrolment_approved_for_one_key_does_not_apply_to_another(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let holder = world.person(true).await?;
    let proposer = world.person(true).await?;
    let _anchor = world.anchor(&holder).await?;
    let reviewed = world.register(&holder.workspace).await?;

    // The approved hash names a different key than the one stored.
    let other_key = Passkey {
        id: reviewed.id.clone(),
        key: [vec![4u8], vec![9u8; 64]].concat(),
    };
    let wrong = world.change(&holder, &other_key, &proposer.workspace, true);
    assert!(matches!(
        world.apply(&wrong, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(!world.counts(&reviewed).await?);

    // The right hash applies; a credential whose key was replaced after the
    // review no longer matches it.
    let right = world.change(&holder, &reviewed, &proposer.workspace, true);
    sqlx::query("UPDATE public.console_webauthn_credentials SET public_key_sec1 = $2 WHERE credential_id = $1")
        .bind(&reviewed.id)
        .bind([vec![4u8], vec![8u8; 64]].concat())
        .execute(&world.owner)
        .await?;
    assert!(matches!(
        world.apply(&right, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(!world.counts(&reviewed).await?);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn another_organization_or_user_cannot_be_enrolled_by_this_quorum(
    pool: PgPool,
) -> TestResult {
    let world = World::new(pool.clone()).await?;
    let holder = world.person(true).await?;
    let proposer = world.person(true).await?;
    let _anchor = world.anchor(&holder).await?;
    let mine = world.register(&holder.workspace).await?;
    let bystander = world.person(true).await?;
    let theirs = world.register(&bystander.workspace).await?;

    // Another user's credential under this user's id: not the holder's.
    let swapped = world.change(&holder, &theirs, &proposer.workspace, true);
    assert!(matches!(
        world.apply(&swapped, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(!world.counts(&theirs).await?);

    // A user and credential of another organization, named by this
    // organization's change.
    let elsewhere = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_organizations VALUES ($1, 'Elsewhere', 'https://other.example.invalid')",
    )
    .bind(elsewhere)
    .execute(&pool)
    .await?;
    let stranger = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'stranger', 'Stranger', FALSE)",
    )
    .bind(stranger)
    .bind(elsewhere)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
         VALUES ($1, 'stranger', $2, TRUE, 42)",
    )
    .bind(ISSUER)
    .bind(stranger)
    .execute(&pool)
    .await?;
    let foreign_workspace: String =
        sqlx::query_scalar("SELECT primary_id FROM custody.primary_users WHERE custody_id = $1")
            .bind(stranger)
            .fetch_one(&pool)
            .await?;
    let foreign = world.register(&foreign_workspace).await?;
    let stranger_change = world.change_of(
        PasskeyChange {
            organization_id: world.organization,
            user_id: stranger,
            credential_id: foreign.id.clone(),
            public_key_sha256: challenge_of(&foreign.key),
        },
        &proposer.workspace,
        true,
    );
    assert!(matches!(
        world.apply(&stranger_change, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    // The same change naming the other organization: its quorum is not ours.
    let their_change = world.change_of(
        PasskeyChange {
            organization_id: elsewhere,
            user_id: stranger,
            credential_id: foreign.id.clone(),
            public_key_sha256: challenge_of(&foreign.key),
        },
        &proposer.workspace,
        true,
    );
    assert!(matches!(
        world.apply(&their_change, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    // And a Workspace organization that is not the mapped one.
    let right = world.change(&holder, &mine, &proposer.workspace, true);
    assert!(matches!(
        world
            .apply_for("another-org", &right, &[&holder.workspace])
            .await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(!world.counts(&foreign).await? && !world.counts(&mine).await?);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_proposer_and_every_approver_must_still_be_quorum_members(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let holder = world.person(true).await?;
    let proposer = world.person(true).await?;
    let outsider = world.person(false).await?;
    let _anchor = world.anchor(&holder).await?;
    let wanted = world.register(&holder.workspace).await?;

    // The proposer never approves their own change.
    let own = world.change(&holder, &wanted, &holder.workspace, true);
    assert!(matches!(
        world.apply(&own, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    // An approver who is not a quorum member is refused, and so is a
    // proposer who is not one, and an enrolment for a holder who is not.
    let change = world.change(&holder, &wanted, &proposer.workspace, true);
    assert!(matches!(
        world.apply(&change, &[&outsider.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    let by_outsider = world.change(&holder, &wanted, &outsider.workspace, true);
    assert!(matches!(
        world.apply(&by_outsider, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    let loose = world.register(&outsider.workspace).await?;
    let for_outsider = world.change(&outsider, &loose, &proposer.workspace, true);
    assert!(matches!(
        world.apply(&for_outsider, &[&holder.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(!world.counts(&wanted).await? && !world.counts(&loose).await?);
    // With real members on both sides it applies.
    world.apply(&change, &[&holder.workspace]).await?;
    assert!(world.counts(&wanted).await?);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_site_and_the_vault_cannot_set_counts(pool: PgPool) -> TestResult {
    let world = World::new(pool.clone()).await?;
    let member = world.person(true).await?;
    let column = "public.console_webauthn_credentials";
    for role in ["sinete_console", "sinete_vault", "sinete_edge"] {
        for privilege in ["INSERT", "UPDATE"] {
            let granted: bool =
                sqlx::query_scalar("SELECT has_column_privilege($1::name, $2, 'counts', $3)")
                    .bind(role)
                    .bind(column)
                    .bind(privilege)
                    .fetch_one(&pool)
                    .await?;
            assert!(!granted, "{role} {privilege} on counts");
        }
        let may_execute: bool =
            sqlx::query_scalar("SELECT has_function_privilege($1::name, $2, 'EXECUTE')")
                .bind(role)
                .bind(APPLY_FUNCTION)
                .fetch_one(&pool)
                .await?;
        assert_eq!(may_execute, role == "sinete_vault", "{role} apply function");
    }

    // The site still registers a passkey with the statement it always had:
    // the column list names no `counts`, and the row does not count.
    let console = pool_as(&pool, "sinete_console").await?;
    let register = "INSERT INTO public.console_webauthn_credentials
         (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
         VALUES ($1, $2, decode(repeat('01', 64), 'hex'), decode(repeat('02', 65), 'hex'), 0,
                 decode(repeat('00', 16), 'hex'), 'Key')";
    let id = Uuid::now_v7().as_bytes().to_vec();
    sqlx::query(register)
        .bind(&id)
        .bind(&member.workspace)
        .execute(&console)
        .await?;
    let counts: bool = sqlx::query_scalar(
        "SELECT counts FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(&id)
    .fetch_one(&console)
    .await?;
    assert!(!counts);
    // It can still move the counters, label and delete, as before.
    sqlx::query("UPDATE public.console_webauthn_credentials SET sign_count = 1, last_used_at = now(), label = 'Renamed' WHERE credential_id = $1")
        .bind(&id)
        .execute(&console)
        .await?;

    // It cannot say that a passkey counts: not on insert, not on update, not
    // by calling the apply function.
    for role_pool in [&console, &world.vault] {
        let insert = sqlx::query(
            "INSERT INTO public.console_webauthn_credentials
             (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label, counts)
             VALUES ($1, $2, decode(repeat('01', 64), 'hex'), decode(repeat('02', 65), 'hex'), 0,
                     decode(repeat('00', 16), 'hex'), 'Key', TRUE)",
        )
        .bind(Uuid::now_v7().as_bytes().to_vec())
        .bind(&member.workspace)
        .execute(role_pool)
        .await;
        assert_eq!(sqlstate(insert).as_deref(), Some(INSUFFICIENT_PRIVILEGE));
        let update = sqlx::query("UPDATE public.console_webauthn_credentials SET counts = TRUE")
            .execute(role_pool)
            .await;
        assert_eq!(sqlstate(update).as_deref(), Some(INSUFFICIENT_PRIVILEGE));
    }
    let call = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT custody.apply_passkey_change($1, $2, $3, $4, $5, TRUE, $6, ARRAY[$7], 1)",
    )
    .bind(&world.workspace_org)
    .bind(world.organization)
    .bind(member.custody)
    .bind(&id)
    .bind(challenge_of(&[2; 65]).as_slice())
    .bind("user:proposer")
    .bind("user:approver")
    .fetch_one(&console)
    .await;
    assert_eq!(sqlstate(call).as_deref(), Some(INSUFFICIENT_PRIVILEGE));
    assert!(
        !world
            .counts(&Passkey {
                id,
                key: Vec::new()
            })
            .await?
    );
    Ok(())
}

/// Guard (threat model item 39): an administrator who signed in through the
/// identity provider and registered a passkey is not a quorum member, and no
/// role of the application can make them one: membership is the owner's.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn sso_only_assurance_cannot_create_quorum_member(pool: PgPool) -> TestResult {
    let world = World::new(pool.clone()).await?;
    let person = world.person(false).await?;
    let subject = world.subject(&person).await?;
    let passkey = world.register(&person.workspace).await?;
    sqlx::query("UPDATE public.console_webauthn_credentials SET counts = TRUE")
        .execute(&world.owner)
        .await?;
    // Even a passkey marked as counting does nothing without membership.
    assert!(world.counting().await?.is_empty());
    assert!(world.counts(&passkey).await?);

    let operator = ActorId::new("operator:fixture");
    for role in ["sinete_console", "sinete_vault"] {
        let application = pool_as(&pool, role).await?;
        assert!(matches!(
            custody_quorum::set_membership(&application, ISSUER, &subject, true, &operator).await,
            Err(custody_quorum::Error::Storage)
        ));
    }
    let vault = sqlx::query(
        "INSERT INTO public.console_group_members (group_id, user_id, source)
         VALUES ('custody-quorum', $1, 'local')",
    )
    .bind(&person.workspace)
    .execute(&world.vault)
    .await;
    assert_eq!(sqlstate(vault).as_deref(), Some(INSUFFICIENT_PRIVILEGE));
    assert!(world.counting().await?.is_empty());
    Ok(())
}

/// Pins what the database alone refuses and accepts when the function is
/// called directly under the Vault role, as anyone holding that role could.
/// The cryptographic quorum is the Vault code's job: the function trusts the
/// approver names it is given, so a named member who never signed passes.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn calling_the_function_directly_pins_what_only_the_database_checks(
    pool: PgPool,
) -> TestResult {
    let world = World::new(pool).await?;
    let holder = world.person(true).await?;
    let proposer = world.person(true).await?;
    let signer = world.person(true).await?;
    let loose = world.person(false).await?;
    let silent = world.person(true).await?;
    let _holder_anchor = world.anchor(&holder).await?;
    let _signer_anchor = world.anchor(&signer).await?;
    let _silent_key = world.register(&silent.workspace).await?;
    let wanted = world.register(&holder.workspace).await?;
    let call = |approvers: &[&str]| {
        let names: Vec<String> = approvers.iter().map(ToString::to_string).collect();
        world.direct(&holder, &wanted, true, &proposer.workspace, names, 1)
    };

    // Names that are not members, or hold no counting passkey, are refused.
    assert_eq!(call(&["user:made-up"]).await?, Some(false));
    assert_eq!(call(&[&loose.workspace]).await?, Some(false));
    assert_eq!(call(&[&silent.workspace]).await?, Some(false));
    assert_eq!(call(&[&proposer.workspace]).await?, Some(false));
    assert_eq!(call(&[]).await?, Some(false));
    assert_eq!(
        world
            .direct(
                &holder,
                &wanted,
                true,
                &proposer.workspace,
                vec![signer.workspace.clone()],
                0
            )
            .await?,
        Some(false)
    );
    assert!(!world.counts(&wanted).await?);
    // A member with a counting passkey who never signed anything is accepted:
    // signatures are not this function's business.
    assert_eq!(call(&[&signer.workspace]).await?, Some(true));
    assert!(world.counts(&wanted).await?);
    // Asking again finds nothing to do.
    assert_eq!(call(&[&signer.workspace]).await?, Some(false));
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_last_counting_passkeys_cannot_be_removed(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let holder = world.person(true).await?;
    let proposer = world.person(true).await?;
    let only = world.anchor(&holder).await?;

    // One approval required, one member holding a counting passkey: removing
    // it would leave nobody to approve.
    let removal = world.change(&holder, &only, &proposer.workspace, false);
    assert!(matches!(
        world
            .apply_requiring(&removal, &[&holder.workspace], 1)
            .await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(world.counts(&only).await?);

    // With a second member holding one, one approval is still possible; two
    // are not.
    let other = world.person(true).await?;
    world.anchor(&other).await?;
    assert!(matches!(
        world
            .apply_requiring(&removal, &[&other.workspace], 2)
            .await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(world.counts(&only).await?);
    let again = world.change(&holder, &only, &proposer.workspace, false);
    world
        .apply_requiring(&again, &[&other.workspace], 1)
        .await?;
    assert!(!world.counts(&only).await?);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_disabled_person_cannot_be_named_by_a_passkey_change(pool: PgPool) -> TestResult {
    let world = World::new(pool).await?;
    let holder = world.person(true).await?;
    let approver = world.person(true).await?;
    let proposer = world.person(true).await?;
    world.anchor(&holder).await?;
    world.anchor(&approver).await?;
    let wanted = world.register(&holder.workspace).await?;
    sqlx::query("UPDATE custody.console_users SET disabled_at = clock_timestamp() WHERE id = $1")
        .bind(approver.custody)
        .execute(&world.owner)
        .await?;
    let change = world.change(&holder, &wanted, &proposer.workspace, true);
    assert!(matches!(
        world.apply(&change, &[&approver.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    sqlx::query("UPDATE custody.console_users SET disabled_at = clock_timestamp() WHERE id = $1")
        .bind(holder.custody)
        .execute(&world.owner)
        .await?;
    let other = world.person(true).await?;
    world.anchor(&other).await?;
    let change = world.change(&holder, &wanted, &proposer.workspace, true);
    assert!(matches!(
        world.apply(&change, &[&other.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    let removal = world.change(&holder, &wanted, &proposer.workspace, false);
    assert!(matches!(
        world.apply(&removal, &[&other.workspace]).await,
        Err(ChangeApplyError::StalePasskey)
    ));
    assert!(!world.counts(&wanted).await?);
    Ok(())
}

async fn insert_default(pool: &PgPool, id: &[u8], user: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO public.console_webauthn_credentials
         (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
         VALUES ($1, $2, decode(repeat('01', 64), 'hex'), decode(repeat('02', 65), 'hex'), 0,
                 decode(repeat('00', 16), 'hex'), 'Key')",
    )
    .bind(id)
    .bind(user)
    .execute(pool)
    .await?;
    Ok(())
}

async fn counts_of(pool: &PgPool, id: &[u8]) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT counts FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
}

/// A passkey deleted and registered again under the same id does not inherit
/// the mark, whichever role does it.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn deleting_and_registering_a_passkey_again_leaves_it_not_counting(
    pool: PgPool,
) -> TestResult {
    let world = World::new(pool.clone()).await?;
    let member = world.person(true).await?;
    for role in ["sinete_console", "sinete_vault"] {
        let application = pool_as(&pool, role).await?;
        let id = Uuid::now_v7().as_bytes().to_vec();
        // The default insert of the role itself: not counting.
        insert_default(&application, &id, &member.workspace).await?;
        assert!(!counts_of(&world.owner, &id).await?, "{role} insert");
        sqlx::query(
            "UPDATE public.console_webauthn_credentials SET counts = TRUE WHERE credential_id = $1",
        )
        .bind(&id)
        .execute(&world.owner)
        .await?;
        sqlx::query("DELETE FROM public.console_webauthn_credentials WHERE credential_id = $1")
            .bind(&id)
            .execute(&application)
            .await?;
        insert_default(&application, &id, &member.workspace).await?;
        assert!(
            !counts_of(&world.owner, &id).await?,
            "{role} re-registration"
        );
    }
    Ok(())
}

/// The statement that backfills `counts` in the migration, run over seeded
/// rows. The harness creates each database with every migration applied, so
/// the rows are seeded afterwards and the statement between the
/// `backfill:begin` and `backfill:end` markers is extracted from the
/// migration file and run as it is.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_backfill_marks_exactly_what_counted_before(pool: PgPool) -> TestResult {
    let migration = include_str!("../migrations/20261206000010_passkey_counts.sql");
    let backfill = migration
        .split("-- backfill:begin\n")
        .nth(1)
        .and_then(|rest| rest.split("-- backfill:end").next())
        .ok_or("the migration has no backfill markers")?;
    for sql in [
        "INSERT INTO console_organizations (id, name) VALUES ('acme', 'Acme'), ('other', 'Other')",
        "INSERT INTO console_groups (id, org_id, name, admin) VALUES
         ('acme-admins', 'acme', 'Admins', true), ('acme-fiscal', 'acme', 'Fiscal', false),
         ('other-admins', 'other', 'Admins', true)",
    ] {
        sqlx::query(sql).execute(&pool).await?;
    }
    // (user, organization, enabled, group, source, counted before)
    let people = [
        (
            "user:member",
            "acme",
            true,
            Some("acme-admins"),
            "local",
            true,
        ),
        (
            "user:sso-only",
            "acme",
            true,
            Some("acme-admins"),
            "sso",
            false,
        ),
        (
            "user:disabled",
            "acme",
            false,
            Some("acme-admins"),
            "local",
            false,
        ),
        (
            "user:fiscal",
            "acme",
            true,
            Some("acme-fiscal"),
            "local",
            false,
        ),
        ("user:former", "acme", true, None, "local", false),
        (
            "user:elsewhere",
            "other",
            true,
            Some("other-admins"),
            "local",
            true,
        ),
    ];
    for (n, (user, org, enabled, group, source, _)) in people.iter().enumerate() {
        let n = u8::try_from(n)? + 2;
        sqlx::query(
            "INSERT INTO console_users (id, org_id, email, display_name, origin, enabled,
             webauthn_user_handle) VALUES ($1, $2, $3, $1, 'local', $4, $5)",
        )
        .bind(user)
        .bind(org)
        .bind(format!("{n}@example.com"))
        .bind(enabled)
        .bind(vec![n; 16])
        .execute(&pool)
        .await?;
        if let Some(group) = group {
            sqlx::query(
                "INSERT INTO console_group_members (group_id, user_id, source) VALUES ($1, $2, $3)",
            )
            .bind(group)
            .bind(user)
            .bind(source)
            .execute(&pool)
            .await?;
        }
        sqlx::query(
            "INSERT INTO console_webauthn_credentials
             (credential_id, user_id, public_key_cose, public_key_sec1, aaguid, label)
             VALUES ($1, $2, decode(repeat('01', 64), 'hex'), decode(repeat('02', 65), 'hex'),
                     decode(repeat('00', 16), 'hex'), 'Key')",
        )
        .bind(vec![n; 16])
        .bind(user)
        .execute(&pool)
        .await?;
    }
    // Rows registered before the column existed read as not counting here,
    // the column's default; the statement then decides.
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_webauthn_credentials WHERE counts")
            .fetch_one(&pool)
            .await?;
    assert_eq!(before, 0);
    sqlx::query(backfill).execute(&pool).await?;
    let marked: Vec<String> = sqlx::query_scalar(
        "SELECT user_id FROM console_webauthn_credentials WHERE counts ORDER BY user_id",
    )
    .fetch_all(&pool)
    .await?;
    let mut expected: Vec<String> = people
        .iter()
        .filter(|person| person.5)
        .map(|person| person.0.to_owned())
        .collect();
    expected.sort();
    assert_eq!(marked, expected);
    Ok(())
}
