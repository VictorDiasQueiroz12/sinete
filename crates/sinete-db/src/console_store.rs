//! Storage of the console: users, second factors, sessions, rate limits,
//! OIDC pre-auth state, proposals, and the read side of the ledger.
//!
//! Every method that records an audit event takes the [`AuditEvent`] and
//! appends it with [`LedgerStore::append`] inside the same transaction as
//! the write it describes, right before the commit. If anything fails the
//! transaction is rolled back and the caller must not go on with the action
//! (fail closed): no session, no search results, no content.
//!
//! Row types are plain data; `sinete-console` maps them to its own types.
//! None of them derives `Debug` when it carries a secret (password hash,
//! sealed TOTP secret, sealed change).
//!
//! Needs the `sinete_console` role (see the migrations `20261128020`..).

use sinete_core::audit::AuditEvent;
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ledger::{LedgerStore, Receipt};
use crate::{Db, Error};

/// Largest number of ledger rows read by one history or overview query.
pub const MAX_SCAN: i64 = 10_000;

const USER_COLUMNS: &str = "u.id, u.org_id, u.email, u.display_name, u.origin, u.password_hash, \
     u.enabled, u.webauthn_user_handle, \
     ARRAY(SELECT DISTINCT g.name FROM console_group_members m \
           JOIN console_groups g ON g.id = m.group_id \
           WHERE m.user_id = u.id ORDER BY g.name) AS groups, \
     EXISTS(SELECT 1 FROM console_group_members m \
            JOIN console_groups g ON g.id = m.group_id \
            WHERE m.user_id = u.id AND m.source = 'local' AND g.admin) AS admin";

/// A console user.
#[derive(Clone, FromRow)]
pub struct UserRow {
    /// `user:...`.
    pub id: String,
    /// Organization id.
    pub org_id: String,
    /// Normalized e-mail.
    pub email: String,
    /// Name shown in the UI.
    pub display_name: String,
    /// `local` or `sso`.
    pub origin: String,
    /// Argon2id PHC string, for local users with a password.
    pub password_hash: Option<String>,
    /// Disabled users cannot sign in.
    pub enabled: bool,
    /// `WebAuthn` user handle.
    pub webauthn_user_handle: Vec<u8>,
    /// Names of the groups the user belongs to.
    pub groups: Vec<String>,
    /// Member of an administrators' group through a local (never SSO)
    /// membership.
    pub admin: bool,
}

/// A user to create.
pub struct NewUser<'a> {
    /// `user:...`.
    pub id: &'a str,
    /// Organization id (must exist).
    pub org_id: &'a str,
    /// Normalized e-mail.
    pub email: &'a str,
    /// Name shown in the UI.
    pub display_name: &'a str,
    /// Argon2id PHC string (local users only).
    pub password_hash: Option<&'a str>,
    /// Random `WebAuthn` user handle (16 to 64 bytes).
    pub webauthn_user_handle: &'a [u8],
}

/// A stored TOTP secret.
#[derive(Clone, FromRow)]
pub struct TotpRow {
    /// `serde_json` of a `sinete_core::crypto::Envelope`.
    pub secret_envelope: Vec<u8>,
    /// Whether enrollment was confirmed with a valid code.
    pub confirmed: bool,
    /// Highest time step accepted so far.
    pub last_step: i64,
}

/// A registered passkey (public data only).
#[derive(Clone, Debug, FromRow)]
pub struct CredentialRow {
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// Owner.
    pub user_id: String,
    /// COSE key as registered.
    pub public_key_cose: Vec<u8>,
    /// Uncompressed SEC1 P-256 point.
    pub public_key_sec1: Vec<u8>,
    /// Last signature counter seen.
    pub sign_count: i64,
    /// Authenticator model id.
    pub aaguid: Vec<u8>,
    /// Name given by the user.
    pub label: String,
    /// Registration time.
    pub created_at: OffsetDateTime,
    /// Last successful use.
    pub last_used_at: Option<OffsetDateTime>,
}

/// A stored session.
#[derive(Clone, FromRow)]
pub struct SessionRow {
    /// SHA-256 of the cookie id.
    pub key: Vec<u8>,
    /// CSRF token.
    pub csrf: String,
    /// `anonymous`, `pending_second_factor` or `authenticated`.
    pub state: String,
    /// The user, unless anonymous.
    pub user_id: Option<String>,
    /// `password` or `sso`, while a second factor is pending.
    pub first_factor: Option<String>,
    /// When the first factor was accepted.
    pub pending_started_at: Option<OffsetDateTime>,
    /// Wrong second factors so far.
    pub failed_attempts: i32,
    /// How the session was authenticated.
    pub method: Option<String>,
    /// Pending `WebAuthn` challenge.
    pub challenge: Option<Vec<u8>>,
    /// What the challenge is for.
    pub challenge_purpose: Option<String>,
    /// When the challenge was issued.
    pub challenge_at: Option<OffsetDateTime>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last request.
    pub last_seen_at: OffsetDateTime,
}

/// OIDC state kept between the redirect and the callback.
#[derive(Clone, FromRow)]
pub struct PreauthRow {
    /// SHA-256 of the pre-auth cookie.
    pub key: Vec<u8>,
    /// Provider id.
    pub provider: String,
    /// `state` sent to the provider.
    pub state: Vec<u8>,
    /// `nonce` expected in the ID token.
    pub nonce: Vec<u8>,
    /// PKCE verifier.
    pub code_verifier: String,
}

/// One ledger entry as stored.
#[derive(Clone, FromRow)]
pub struct LedgerRow {
    /// Position in the chain.
    pub seq: i64,
    /// Event id.
    pub event_id: Uuid,
    /// Kind name.
    pub kind: String,
    /// Entry hash.
    pub hash: Vec<u8>,
    /// Canonical event bytes (decode with `sinete_core::audit::decode`).
    pub payload: Vec<u8>,
    /// When it was stored (informational, not hashed).
    pub recorded_at: OffsetDateTime,
}

/// The chain head and whether the most recent entries link up.
#[derive(Clone, Copy, Debug)]
pub struct LedgerStatus {
    /// Head sequence number.
    pub seq: u64,
    /// When the head last moved.
    pub updated_at: OffsetDateTime,
    /// Whether the last [`TAIL_CHECK`] entries verify and end at the head.
    pub tail_intact: bool,
}

/// Entries checked by [`ConsoleStore::ledger_status`].
pub const TAIL_CHECK: u64 = 1000;

/// A proposal to store.
pub struct NewProposal<'a> {
    /// Id.
    pub id: Uuid,
    /// `rule-change`, `access-grant` or `certificate`.
    pub kind: &'a str,
    /// `vault` or `console`.
    pub applies_in: &'a str,
    /// Title.
    pub title: &'a str,
    /// Object and versions.
    pub target: Option<&'a str>,
    /// Person concerned.
    pub subject: Option<&'a str>,
    /// Diff lines with markers.
    pub diff: &'a str,
    /// JSON array of [label, value].
    pub impact: &'a str,
    /// Proposer.
    pub proposed_by: &'a str,
    /// Approvals needed.
    pub required: i16,
    /// The change, in clear (exactly one of plain and sealed).
    pub change_plain: Option<&'a [u8]>,
    /// The change, sealed with the KEK.
    pub change_sealed: Option<&'a [u8]>,
    /// SHA-256 of the canonical change bytes.
    pub change_sha256: &'a [u8; 32],
    /// For access grants: who gets access.
    pub grant_user: Option<&'a str>,
    /// For access grants: to what.
    pub grant_target: Option<&'a str>,
}

/// A stored proposal.
#[derive(Clone, FromRow)]
pub struct ProposalRow {
    /// Id.
    pub id: Uuid,
    /// Kind.
    pub kind: String,
    /// Where it is applied.
    pub applies_in: String,
    /// Title.
    pub title: String,
    /// Object and versions.
    pub target: Option<String>,
    /// Person concerned.
    pub subject: Option<String>,
    /// Diff lines with markers.
    pub diff: String,
    /// JSON array of [label, value].
    pub impact: String,
    /// Proposer.
    pub proposed_by: String,
    /// Proposer's name.
    pub proposed_by_name: String,
    /// When.
    pub proposed_at: OffsetDateTime,
    /// Approvals needed.
    pub required: i16,
    /// The change in clear.
    pub change_plain: Option<Vec<u8>>,
    /// The change sealed.
    pub change_sealed: Option<Vec<u8>>,
    /// SHA-256 of the change.
    pub change_sha256: Vec<u8>,
    /// `pending`, `quorum`, `applied` or `refused`.
    pub status: String,
    /// Last error applying it.
    pub last_error: Option<String>,
    /// Access grant: grantee.
    pub grant_user: Option<String>,
    /// Access grant: target.
    pub grant_target: Option<String>,
}

/// One approval.
#[derive(Clone, FromRow)]
pub struct ApprovalRow {
    /// Proposal.
    pub proposal_id: Uuid,
    /// Approver.
    pub approver: String,
    /// Approver's name.
    pub approver_name: String,
    /// Credential used.
    pub credential_id: Vec<u8>,
    /// `WebAuthn` authenticator data.
    pub authenticator_data: Vec<u8>,
    /// `WebAuthn` client data JSON.
    pub client_data_json: Vec<u8>,
    /// Signature.
    pub signature: Vec<u8>,
    /// When.
    pub approved_at: OffsetDateTime,
}

/// An approval to store.
pub struct NewApproval<'a> {
    /// Approver.
    pub approver: &'a str,
    /// Credential used.
    pub credential_id: &'a [u8],
    /// `WebAuthn` authenticator data.
    pub authenticator_data: &'a [u8],
    /// `WebAuthn` client data JSON.
    pub client_data_json: &'a [u8],
    /// Signature.
    pub signature: &'a [u8],
}

/// Result of [`ConsoleStore::approve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApproveOutcome {
    /// Recorded; the quorum is not met yet.
    Recorded {
        /// Approvals so far.
        count: i64,
    },
    /// Recorded, and the quorum is now met.
    QuorumMet,
    /// The proposal does not exist or is no longer pending.
    NotOpen,
    /// This user already approved it, or proposed it.
    NotAllowed,
}

/// The console's Postgres storage.
#[derive(Clone, Debug)]
pub struct ConsoleStore {
    db: Db,
    ledger: LedgerStore,
}

impl ConsoleStore {
    /// Storage on `db`, recording events in the main chain.
    #[must_use]
    pub fn new(db: Db) -> Self {
        Self {
            db,
            ledger: LedgerStore::main(),
        }
    }

    /// The pool.
    #[must_use]
    pub fn db(&self) -> &Db {
        &self.db
    }

    async fn conn(&self) -> Result<sqlx::pool::PoolConnection<Postgres>, Error> {
        Ok(self.db.pool().acquire().await?)
    }

    async fn record(
        &self,
        mut tx: Transaction<'static, Postgres>,
        event: &AuditEvent,
    ) -> Result<Receipt, Error> {
        let receipt = self.ledger.append(&mut tx, event).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    // ----- organizations, users and groups ---------------------------------

    /// Creates an organization if it does not exist yet.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn ensure_organization(&self, id: &str, name: &str) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO console_organizations (id, name) VALUES ($1, $2) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .bind(name)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Name of the oldest organization (the deployment's own).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn organization_name(&self) -> Result<Option<String>, Error> {
        Ok(sqlx::query_scalar(
            "SELECT name FROM console_organizations ORDER BY created_at, id LIMIT 1",
        )
        .fetch_optional(self.db.pool())
        .await?)
    }

    async fn user_where(
        &self,
        condition: &'static str,
        arg: &str,
    ) -> Result<Option<UserRow>, Error> {
        let sql = format!("SELECT {USER_COLUMNS} FROM console_users u WHERE {condition}");
        Ok(sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
            .bind(arg)
            .fetch_optional(self.db.pool())
            .await?)
    }

    /// The user with this normalized e-mail.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn user_by_email(&self, email: &str) -> Result<Option<UserRow>, Error> {
        self.user_where("u.email = $1", email).await
    }

    /// The user with this id.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn user_by_id(&self, id: &str) -> Result<Option<UserRow>, Error> {
        self.user_where("u.id = $1", id).await
    }

    /// The user linked to this SSO identity.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn user_by_sso(&self, issuer: &str, subject: &str) -> Result<Option<UserRow>, Error> {
        let sql = format!(
            "SELECT {USER_COLUMNS} FROM console_users u \
             JOIN console_sso_identities i ON i.user_id = u.id \
             WHERE i.issuer = $1 AND i.subject = $2"
        );
        Ok(sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
            .bind(issuer)
            .bind(subject)
            .fetch_optional(self.db.pool())
            .await?)
    }

    /// Display names of the given user ids (unknown ids are left out).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn display_names(&self, ids: &[String]) -> Result<Vec<(String, String)>, Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(
            sqlx::query_as("SELECT id, display_name FROM console_users WHERE id = ANY($1::text[])")
                .bind(ids)
                .fetch_all(self.db.pool())
                .await?,
        )
    }

    async fn insert_user(
        conn: &mut PgConnection,
        user: &NewUser<'_>,
        origin: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO console_users \
             (id, org_id, email, display_name, origin, password_hash, webauthn_user_handle) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(user.id)
        .bind(user.org_id)
        .bind(user.email)
        .bind(user.display_name)
        .bind(origin)
        .bind(user.password_hash)
        .bind(user.webauthn_user_handle)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Creates a local user and records `event`.
    ///
    /// # Errors
    ///
    /// Database errors (including a duplicate e-mail).
    pub async fn create_local_user(
        &self,
        user: &NewUser<'_>,
        event: &AuditEvent,
    ) -> Result<(), Error> {
        let mut tx = self.db.begin().await?;
        Self::insert_user(&mut tx, user, "local").await?;
        self.record(tx, event).await?;
        Ok(())
    }

    /// Creates an SSO user linked to `(issuer, subject)` (just-in-time
    /// provisioning) and records `event`.
    ///
    /// # Errors
    ///
    /// Database errors, including an e-mail already used by another user:
    /// accounts are never linked by e-mail.
    pub async fn provision_sso_user(
        &self,
        user: &NewUser<'_>,
        issuer: &str,
        subject: &str,
        event: &AuditEvent,
    ) -> Result<(), Error> {
        let mut tx = self.db.begin().await?;
        Self::insert_user(&mut tx, user, "sso").await?;
        sqlx::query(
            "INSERT INTO console_sso_identities (issuer, subject, user_id) VALUES ($1, $2, $3)",
        )
        .bind(issuer)
        .bind(subject)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        self.record(tx, event).await?;
        Ok(())
    }

    /// Creates a group if it does not exist.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn ensure_group(
        &self,
        id: &str,
        org_id: &str,
        name: &str,
        admin: bool,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO console_groups (id, org_id, name, admin) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .bind(org_id)
        .bind(name)
        .bind(admin)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Adds a local membership and records `event`.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn add_local_member(
        &self,
        group_id: &str,
        user_id: &str,
        event: &AuditEvent,
    ) -> Result<(), Error> {
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO console_group_members (group_id, user_id, source) VALUES ($1, $2, 'local') \
             ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        self.record(tx, event).await?;
        Ok(())
    }

    /// Replaces the SSO memberships of `user_id` with `group_ids` (groups
    /// that do not exist are created in `org_id`, never as administrators).
    /// Local memberships are untouched.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn set_sso_groups(
        &self,
        user_id: &str,
        org_id: &str,
        groups: &[(String, String)],
    ) -> Result<(), Error> {
        let ids: Vec<&str> = groups.iter().map(|(id, _)| id.as_str()).collect();
        let names: Vec<&str> = groups.iter().map(|(_, n)| n.as_str()).collect();
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO console_groups (id, org_id, name) \
             SELECT t.id, $1, t.name FROM UNNEST($2::text[], $3::text[]) AS t (id, name) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(org_id)
        .bind(&ids)
        .bind(&names)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM console_group_members \
             WHERE user_id = $1 AND source = 'sso' AND NOT (group_id = ANY($2::text[]))",
        )
        .bind(user_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO console_group_members (group_id, user_id, source) \
             SELECT t.id, $1, 'sso' FROM UNNEST($2::text[]) AS t (id) \
             ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // ----- TOTP --------------------------------------------------------------

    /// The TOTP secret of `user_id`, if any.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn totp(&self, user_id: &str) -> Result<Option<TotpRow>, Error> {
        Ok(sqlx::query_as(
            "SELECT secret_envelope, confirmed, last_step FROM console_totp WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(self.db.pool())
        .await?)
    }

    /// Stores a new, unconfirmed TOTP secret, replacing an unconfirmed one.
    /// A confirmed secret is never replaced here (returns `false`).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn set_pending_totp(&self, user_id: &str, envelope: &[u8]) -> Result<bool, Error> {
        let done = sqlx::query(
            "INSERT INTO console_totp (user_id, secret_envelope) VALUES ($1, $2) \
             ON CONFLICT (user_id) DO UPDATE SET secret_envelope = EXCLUDED.secret_envelope, \
                 last_step = 0 \
             WHERE NOT console_totp.confirmed",
        )
        .bind(user_id)
        .bind(envelope)
        .execute(self.db.pool())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Confirms a pending TOTP secret with the step of a valid code, and
    /// records `event`. Returns `false` (and records nothing) if there was
    /// no pending secret.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn confirm_totp(
        &self,
        user_id: &str,
        step: i64,
        event: &AuditEvent,
    ) -> Result<bool, Error> {
        let mut tx = self.db.begin().await?;
        let done = sqlx::query(
            "UPDATE console_totp SET confirmed = true, confirmed_at = now(), last_step = $2 \
             WHERE user_id = $1 AND NOT confirmed",
        )
        .bind(user_id)
        .bind(step)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        self.record(tx, event).await?;
        Ok(true)
    }

    /// Consumes time step `step` of a confirmed secret: succeeds only if it
    /// is later than every step accepted before (replay protection, atomic
    /// under concurrency).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn consume_totp_step(&self, user_id: &str, step: i64) -> Result<bool, Error> {
        let done = sqlx::query(
            "UPDATE console_totp SET last_step = $2 \
             WHERE user_id = $1 AND confirmed AND last_step < $2",
        )
        .bind(user_id)
        .bind(step)
        .execute(self.db.pool())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    // ----- passkeys ------------------------------------------------------------

    const CREDENTIAL_COLUMNS: &'static str = "credential_id, user_id, public_key_cose, \
         public_key_sec1, sign_count, aaguid, label, created_at, last_used_at";

    /// Passkeys of `user_id`, oldest first.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn credentials_for_user(&self, user_id: &str) -> Result<Vec<CredentialRow>, Error> {
        let sql = format!(
            "SELECT {} FROM console_webauthn_credentials WHERE user_id = $1 ORDER BY created_at",
            Self::CREDENTIAL_COLUMNS
        );
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(user_id)
            .fetch_all(self.db.pool())
            .await?)
    }

    /// The passkey with this credential id.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn credential(&self, credential_id: &[u8]) -> Result<Option<CredentialRow>, Error> {
        let sql = format!(
            "SELECT {} FROM console_webauthn_credentials WHERE credential_id = $1",
            Self::CREDENTIAL_COLUMNS
        );
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(credential_id)
            .fetch_optional(self.db.pool())
            .await?)
    }

    /// Registers a passkey and records `event`.
    ///
    /// # Errors
    ///
    /// Database errors (including a credential id already registered).
    pub async fn add_credential(&self, c: &CredentialRow, event: &AuditEvent) -> Result<(), Error> {
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO console_webauthn_credentials \
             (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&c.credential_id)
        .bind(&c.user_id)
        .bind(&c.public_key_cose)
        .bind(&c.public_key_sec1)
        .bind(c.sign_count)
        .bind(&c.aaguid)
        .bind(&c.label)
        .execute(&mut *tx)
        .await?;
        self.record(tx, event).await?;
        Ok(())
    }

    /// Moves a passkey's signature counter from `seen` to `new` (compare and
    /// set, so two concurrent uses of one assertion cannot both pass).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn update_sign_count(
        &self,
        credential_id: &[u8],
        seen: i64,
        new: i64,
    ) -> Result<bool, Error> {
        let done = sqlx::query(
            "UPDATE console_webauthn_credentials SET sign_count = $3, last_used_at = now() \
             WHERE credential_id = $1 AND sign_count = $2",
        )
        .bind(credential_id)
        .bind(seen)
        .bind(new)
        .execute(self.db.pool())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    // ----- sessions ------------------------------------------------------------

    async fn insert_session_on(conn: &mut PgConnection, s: &SessionRow) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO console_sessions \
             (key, csrf, state, user_id, first_factor, pending_started_at, failed_attempts, method, \
              challenge, challenge_purpose, challenge_at, created_at, last_seen_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(&s.key)
        .bind(&s.csrf)
        .bind(&s.state)
        .bind(&s.user_id)
        .bind(&s.first_factor)
        .bind(s.pending_started_at)
        .bind(s.failed_attempts)
        .bind(&s.method)
        .bind(&s.challenge)
        .bind(&s.challenge_purpose)
        .bind(s.challenge_at)
        .bind(s.created_at)
        .bind(s.last_seen_at)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Inserts a session.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn insert_session(&self, s: &SessionRow) -> Result<(), Error> {
        Self::insert_session_on(&mut *self.conn().await?, s).await
    }

    /// Loads a session that is neither idle for longer than `idle_secs` nor
    /// older than `absolute_secs` (checked by the database clock as well as
    /// by the console).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn session(
        &self,
        key: &[u8],
        idle_secs: i64,
        absolute_secs: i64,
    ) -> Result<Option<SessionRow>, Error> {
        Ok(sqlx::query_as(
            "SELECT key, csrf, state, user_id, first_factor, pending_started_at, failed_attempts, \
                    method, challenge, challenge_purpose, challenge_at, created_at, last_seen_at \
             FROM console_sessions \
             WHERE key = $1 \
               AND last_seen_at > now() - make_interval(secs => $2::bigint::double precision) \
               AND created_at > now() - make_interval(secs => $3::bigint::double precision)",
        )
        .bind(key)
        .bind(idle_secs)
        .bind(absolute_secs)
        .fetch_optional(self.db.pool())
        .await?)
    }

    /// Updates the mutable columns of a stored session.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn update_session(&self, s: &SessionRow) -> Result<(), Error> {
        sqlx::query(
            "UPDATE console_sessions SET state = $2, user_id = $3, first_factor = $4, \
                 pending_started_at = $5, failed_attempts = $6, method = $7, challenge = $8, \
                 challenge_purpose = $9, challenge_at = $10, last_seen_at = $11 \
             WHERE key = $1",
        )
        .bind(&s.key)
        .bind(&s.state)
        .bind(&s.user_id)
        .bind(&s.first_factor)
        .bind(s.pending_started_at)
        .bind(s.failed_attempts)
        .bind(&s.method)
        .bind(&s.challenge)
        .bind(&s.challenge_purpose)
        .bind(s.challenge_at)
        .bind(s.last_seen_at)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Deletes a session.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn delete_session(&self, key: &[u8]) -> Result<(), Error> {
        sqlx::query("DELETE FROM console_sessions WHERE key = $1")
            .bind(key)
            .execute(self.db.pool())
            .await?;
        Ok(())
    }

    /// Deletes every session of `user_id` (sign out everywhere). Returns how
    /// many were removed.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn delete_sessions_for_user(&self, user_id: &str) -> Result<u64, Error> {
        let done = sqlx::query("DELETE FROM console_sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(self.db.pool())
            .await?;
        Ok(done.rows_affected())
    }

    /// Replaces session `old` by `new` and records `event`, in one
    /// transaction: a sign-in is recorded if and only if its session exists.
    ///
    /// # Errors
    ///
    /// Database errors; nothing is changed then.
    pub async fn rotate_session(
        &self,
        old: Option<&[u8]>,
        new: &SessionRow,
        event: Option<&AuditEvent>,
    ) -> Result<(), Error> {
        let mut tx = self.db.begin().await?;
        if let Some(old) = old {
            sqlx::query("DELETE FROM console_sessions WHERE key = $1")
                .bind(old)
                .execute(&mut *tx)
                .await?;
        }
        Self::insert_session_on(&mut tx, new).await?;
        match event {
            Some(event) => {
                self.record(tx, event).await?;
            }
            None => tx.commit().await?,
        }
        Ok(())
    }

    /// Deletes expired sessions and pre-auth rows. Returns the sessions
    /// removed.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn purge_expired(
        &self,
        idle_secs: i64,
        absolute_secs: i64,
        preauth_secs: i64,
    ) -> Result<u64, Error> {
        let done = sqlx::query(
            "DELETE FROM console_sessions \
             WHERE last_seen_at <= now() - make_interval(secs => $1::bigint::double precision) \
                OR created_at <= now() - make_interval(secs => $2::bigint::double precision)",
        )
        .bind(idle_secs)
        .bind(absolute_secs)
        .execute(self.db.pool())
        .await?;
        sqlx::query(
            "DELETE FROM console_oidc_preauth WHERE created_at <= now() - make_interval(secs => $1::bigint::double precision)",
        )
        .bind(preauth_secs)
        .execute(self.db.pool())
        .await?;
        Ok(done.rows_affected())
    }

    // ----- OIDC pre-auth -----------------------------------------------------

    /// Stores OIDC state for a pre-auth cookie.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn insert_preauth(&self, p: &PreauthRow) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO console_oidc_preauth (key, provider, state, nonce, code_verifier) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&p.key)
        .bind(&p.provider)
        .bind(&p.state)
        .bind(&p.nonce)
        .bind(&p.code_verifier)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Removes and returns the OIDC state of a pre-auth cookie, if it is
    /// younger than `max_age_secs`. One use only.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn take_preauth(
        &self,
        key: &[u8],
        max_age_secs: i64,
    ) -> Result<Option<PreauthRow>, Error> {
        let row: Option<(PreauthRow, bool)> =
            sqlx::query_as::<_, (Vec<u8>, String, Vec<u8>, Vec<u8>, String, bool)>(
                "DELETE FROM console_oidc_preauth WHERE key = $1 \
             RETURNING key, provider, state, nonce, code_verifier, \
                       created_at > now() - make_interval(secs => $2::bigint::double precision)",
            )
            .bind(key)
            .bind(max_age_secs)
            .fetch_optional(self.db.pool())
            .await?
            .map(|(key, provider, state, nonce, code_verifier, fresh)| {
                (
                    PreauthRow {
                        key,
                        provider,
                        state,
                        nonce,
                        code_verifier,
                    },
                    fresh,
                )
            });
        Ok(row.and_then(|(p, fresh)| fresh.then_some(p)))
    }

    // ----- login rate limiting -------------------------------------------------

    /// Failures recorded for `key_hash` in the current window.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn login_failures(
        &self,
        key_hash: &[u8; 32],
        window_secs: i64,
    ) -> Result<i32, Error> {
        let n: Option<i32> = sqlx::query_scalar(
            "SELECT failures FROM console_login_failures \
             WHERE key_hash = $1 AND window_start > now() - make_interval(secs => $2::bigint::double precision)",
        )
        .bind(&key_hash[..])
        .bind(window_secs)
        .fetch_optional(self.db.pool())
        .await?;
        Ok(n.unwrap_or(0))
    }

    /// Counts a failure for `key_hash` (starting a new window if the last one
    /// is over) and records `event`, in one transaction.
    ///
    /// # Errors
    ///
    /// Database errors; nothing is changed then.
    pub async fn record_login_failure(
        &self,
        key_hash: &[u8; 32],
        window_secs: i64,
        event: &AuditEvent,
    ) -> Result<(), Error> {
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO console_login_failures AS f (key_hash, failures, window_start) \
             VALUES ($1, 1, now()) \
             ON CONFLICT (key_hash) DO UPDATE SET \
                 failures = CASE WHEN f.window_start > now() - make_interval(secs => $2::bigint::double precision) \
                                 THEN f.failures + 1 ELSE 1 END, \
                 window_start = CASE WHEN f.window_start > now() - make_interval(secs => $2::bigint::double precision) \
                                     THEN f.window_start ELSE now() END",
        )
        .bind(&key_hash[..])
        .bind(window_secs)
        .execute(&mut *tx)
        .await?;
        self.record(tx, event).await?;
        Ok(())
    }

    /// Clears the failures of `key_hash`.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn clear_login_failures(&self, key_hash: &[u8; 32]) -> Result<(), Error> {
        sqlx::query("DELETE FROM console_login_failures WHERE key_hash = $1")
            .bind(&key_hash[..])
            .execute(self.db.pool())
            .await?;
        Ok(())
    }

    // ----- ledger (read side) ----------------------------------------------------

    async fn entries_on(
        conn: &mut PgConnection,
        chain: &str,
        kinds: Option<&[&str]>,
        since: Option<OffsetDateTime>,
        limit: i64,
    ) -> Result<Vec<LedgerRow>, Error> {
        Ok(sqlx::query_as(
            "SELECT seq, event_id, kind, hash, payload, recorded_at FROM ledger_entries \
             WHERE chain = $1 \
               AND ($2::text[] IS NULL OR kind = ANY($2::text[])) \
               AND ($3::timestamptz IS NULL OR recorded_at >= $3) \
             ORDER BY seq DESC \
             LIMIT $4",
        )
        .bind(chain)
        .bind(kinds)
        .bind(since)
        .bind(limit.clamp(1, MAX_SCAN))
        .fetch_all(&mut *conn)
        .await?)
    }

    /// The newest ledger entries (at most `limit`, capped at [`MAX_SCAN`]),
    /// optionally only of `kinds` and since `since`. With `event`, the read
    /// is recorded in the same transaction and nothing is returned unless
    /// that record commits.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn entries(
        &self,
        kinds: Option<&[&str]>,
        since: Option<OffsetDateTime>,
        limit: i64,
        event: Option<&AuditEvent>,
    ) -> Result<Vec<LedgerRow>, Error> {
        let chain = self.ledger.chain();
        match event {
            None => Self::entries_on(&mut *self.conn().await?, chain, kinds, since, limit).await,
            Some(event) => {
                let mut tx = self.db.begin().await?;
                let rows = Self::entries_on(&mut tx, chain, kinds, since, limit).await?;
                self.record(tx, event).await?;
                Ok(rows)
            }
        }
    }

    /// The entry of event `event_id`, optionally recording the read.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn entry(
        &self,
        event_id: Uuid,
        event: Option<&AuditEvent>,
    ) -> Result<Option<LedgerRow>, Error> {
        const SQL: &str = "SELECT seq, event_id, kind, hash, payload, recorded_at \
                           FROM ledger_entries WHERE chain = $1 AND event_id = $2";
        let chain = self.ledger.chain();
        match event {
            None => Ok(sqlx::query_as(SQL)
                .bind(chain)
                .bind(event_id)
                .fetch_optional(self.db.pool())
                .await?),
            Some(event) => {
                let mut tx = self.db.begin().await?;
                let row = sqlx::query_as(SQL)
                    .bind(chain)
                    .bind(event_id)
                    .fetch_optional(&mut *tx)
                    .await?;
                self.record(tx, event).await?;
                Ok(row)
            }
        }
    }

    /// The head and a check that the last [`TAIL_CHECK`] entries link up
    /// and end at it. This is a consistency check, not a proof: the full
    /// proof is the stamped checkpoints.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn ledger_status(&self) -> Result<LedgerStatus, Error> {
        let mut conn = self.conn().await?;
        let (seq, hash, updated_at): (i64, Vec<u8>, OffsetDateTime) =
            sqlx::query_as("SELECT seq, hash, updated_at FROM ledger_head WHERE chain = $1")
                .bind(self.ledger.chain())
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| Error::UnknownChain(self.ledger.chain().to_owned()))?;
        let head_seq = u64::try_from(seq).map_err(|_| Error::Corrupt { seq, column: "seq" })?;
        if head_seq == 0 {
            return Ok(LedgerStatus {
                seq: 0,
                updated_at,
                tail_intact: true,
            });
        }
        let first = head_seq.saturating_sub(TAIL_CHECK) + 1;
        let first_i64 = i64::try_from(first).map_err(|_| Error::SeqOutOfRange)?;
        let prev: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT prev_hash FROM ledger_entries WHERE chain = $1 AND seq = $2",
        )
        .bind(self.ledger.chain())
        .bind(first_i64)
        .fetch_optional(&mut *conn)
        .await?;
        let tail_intact = match prev.map(<[u8; 32]>::try_from) {
            Some(Ok(prev)) => {
                let from = sinete_core::ledger::Head {
                    seq: first - 1,
                    hash: sinete_core::ledger::Hash(prev),
                };
                match self.ledger.verify_range(&mut conn, from, head_seq).await {
                    Ok(end) => end.hash.0[..] == hash[..],
                    Err(Error::Verify(_) | Error::Truncated { .. } | Error::Corrupt { .. }) => {
                        false
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => false,
        };
        Ok(LedgerStatus {
            seq: head_seq,
            updated_at,
            tail_intact,
        })
    }

    // ----- proposals ---------------------------------------------------------------

    const PROPOSAL_COLUMNS: &'static str = "p.id, p.kind, p.applies_in, p.title, p.target, \
         p.subject, p.diff, p.impact, p.proposed_by, u.display_name AS proposed_by_name, \
         p.proposed_at, p.required, p.change_plain, p.change_sealed, p.change_sha256, p.status, \
         p.last_error, p.grant_user, p.grant_target";

    /// Stores a proposal and records `event`.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn insert_proposal(
        &self,
        p: &NewProposal<'_>,
        event: &AuditEvent,
    ) -> Result<(), Error> {
        let mut tx = self.db.begin().await?;
        Self::insert_proposal_in(&mut tx, p).await?;
        self.record(tx, event).await?;
        Ok(())
    }

    /// Inserts immutable canonical bytes into an existing proposal transaction.
    /// The caller must record the audit event before committing.
    ///
    /// # Errors
    ///
    /// Returns an error when the proposal violates a constraint or storage fails.
    pub async fn insert_proposal_in(
        tx: &mut Transaction<'_, Postgres>,
        p: &NewProposal<'_>,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO console_proposals \
             (id, kind, applies_in, title, target, subject, diff, impact, proposed_by, required, \
              change_plain, change_sealed, change_sha256, grant_user, grant_target) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(p.id)
        .bind(p.kind)
        .bind(p.applies_in)
        .bind(p.title)
        .bind(p.target)
        .bind(p.subject)
        .bind(p.diff)
        .bind(p.impact)
        .bind(p.proposed_by)
        .bind(p.required)
        .bind(p.change_plain)
        .bind(p.change_sealed)
        .bind(&p.change_sha256[..])
        .bind(p.grant_user)
        .bind(p.grant_target)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Proposals still pending or waiting to be applied, oldest first.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn open_proposals(&self) -> Result<Vec<ProposalRow>, Error> {
        let sql = format!(
            "SELECT {} FROM console_proposals p JOIN console_users u ON u.id = p.proposed_by \
             WHERE p.status IN ('pending', 'quorum') ORDER BY p.proposed_at, p.id",
            Self::PROPOSAL_COLUMNS
        );
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(self.db.pool())
            .await?)
    }

    /// One proposal.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn proposal(&self, id: Uuid) -> Result<Option<ProposalRow>, Error> {
        let sql = format!(
            "SELECT {} FROM console_proposals p JOIN console_users u ON u.id = p.proposed_by \
             WHERE p.id = $1",
            Self::PROPOSAL_COLUMNS
        );
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(self.db.pool())
            .await?)
    }

    /// Approvals of the given proposals, oldest first.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn approvals(&self, ids: &[Uuid]) -> Result<Vec<ApprovalRow>, Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(sqlx::query_as(
            "SELECT a.proposal_id, a.approver, u.display_name AS approver_name, a.credential_id, \
                    a.authenticator_data, a.client_data_json, a.signature, a.approved_at \
             FROM console_proposal_approvals a JOIN console_users u ON u.id = a.approver \
             WHERE a.proposal_id = ANY($1::uuid[]) ORDER BY a.approved_at, a.approver",
        )
        .bind(ids)
        .fetch_all(self.db.pool())
        .await?)
    }

    /// Records an approval of a pending proposal and `event`, and moves the
    /// proposal to `quorum` when enough approvals are in. The proposal row
    /// is locked, so concurrent approvals are counted one at a time.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn approve(
        &self,
        id: Uuid,
        a: &NewApproval<'_>,
        event: &AuditEvent,
    ) -> Result<ApproveOutcome, Error> {
        let mut tx = self.db.begin().await?;
        let row: Option<(String, String, i16)> = sqlx::query_as(
            "SELECT status, proposed_by, required FROM console_proposals WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((status, proposed_by, required)) = row else {
            return Ok(ApproveOutcome::NotOpen);
        };
        if status != "pending" {
            return Ok(ApproveOutcome::NotOpen);
        }
        if proposed_by == a.approver {
            return Ok(ApproveOutcome::NotAllowed);
        }
        let inserted = sqlx::query(
            "INSERT INTO console_proposal_approvals \
             (proposal_id, approver, credential_id, authenticator_data, client_data_json, signature) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(a.approver)
        .bind(a.credential_id)
        .bind(a.authenticator_data)
        .bind(a.client_data_json)
        .bind(a.signature)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() != 1 {
            return Ok(ApproveOutcome::NotAllowed);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM console_proposal_approvals WHERE proposal_id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        let met = count >= i64::from(required);
        if met {
            sqlx::query("UPDATE console_proposals SET status = 'quorum' WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        self.record(tx, event).await?;
        Ok(if met {
            ApproveOutcome::QuorumMet
        } else {
            ApproveOutcome::Recorded { count }
        })
    }

    /// Refuses an open proposal and records `event`. Returns `false` (and
    /// records nothing) if it was not open.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn refuse(&self, id: Uuid, by: &str, event: &AuditEvent) -> Result<bool, Error> {
        let mut tx = self.db.begin().await?;
        let done = sqlx::query(
            "UPDATE console_proposals SET status = 'refused', decided_by = $2, decided_at = now() \
             WHERE id = $1 AND status IN ('pending', 'quorum')",
        )
        .bind(id)
        .bind(by)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        self.record(tx, event).await?;
        Ok(true)
    }

    /// Marks a proposal that reached its quorum as applied: by the vault
    /// (with its policy version and ledger position) or, for an access
    /// grant, by the console (valid until `grant_expires_at`). With `event`,
    /// the change is recorded in the same transaction.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn mark_applied(
        &self,
        id: Uuid,
        policy_version: Option<i64>,
        vault_seq: Option<i64>,
        grant_expires_at: Option<OffsetDateTime>,
        event: Option<&AuditEvent>,
    ) -> Result<bool, Error> {
        let mut tx = self.db.begin().await?;
        let done = sqlx::query(
            "UPDATE console_proposals SET status = 'applied', decided_at = now(), \
                 policy_version = $2, vault_seq = $3, grant_expires_at = $4, last_error = NULL \
             WHERE id = $1 AND status = 'quorum'",
        )
        .bind(id)
        .bind(policy_version)
        .bind(vault_seq)
        .bind(grant_expires_at)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        match event {
            Some(event) => {
                self.record(tx, event).await?;
            }
            None => tx.commit().await?,
        }
        Ok(true)
    }

    /// Notes why applying a proposal failed (operator-facing, no secrets).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn mark_apply_failed(&self, id: Uuid, error: &str) -> Result<(), Error> {
        let error: String = error.chars().take(500).collect();
        sqlx::query(
            "UPDATE console_proposals SET last_error = $2 WHERE id = $1 AND status = 'quorum'",
        )
        .bind(id)
        .bind(error)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Status of the newest access grant of `user_id` to `target`:
    /// `Some((id, active))`, where `active` means applied and not expired.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn grant(
        &self,
        user_id: &str,
        target: &str,
    ) -> Result<Option<(Uuid, String, bool)>, Error> {
        Ok(sqlx::query_as(
            "SELECT id, status, coalesce(status = 'applied' AND grant_expires_at > now(), false) \
             FROM console_proposals \
             WHERE kind = 'access-grant' AND grant_user = $1 AND grant_target = $2 \
               AND status <> 'refused' \
             ORDER BY proposed_at DESC LIMIT 1",
        )
        .bind(user_id)
        .bind(target)
        .fetch_optional(self.db.pool())
        .await?)
    }

    /// Records that the grantee opened the content of an active grant, in the
    /// same transaction that checks the grant. Returns `false` (and records
    /// nothing) if the grant is not active for `user_id`.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn open_grant(
        &self,
        id: Uuid,
        user_id: &str,
        event: &AuditEvent,
    ) -> Result<bool, Error> {
        let mut tx = self.db.begin().await?;
        let done = sqlx::query(
            "UPDATE console_proposals SET grant_opened_at = coalesce(grant_opened_at, now()) \
             WHERE id = $1 AND kind = 'access-grant' AND grant_user = $2 \
               AND status = 'applied' AND grant_expires_at > now()",
        )
        .bind(id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        self.record(tx, event).await?;
        Ok(true)
    }
}
