//! The console's storage traits on Postgres, over
//! [`sinete_db::console_store::ConsoleStore`].
//!
//! [`PgConsole`] implements [`SessionStore`], [`UserDirectory`],
//! [`PasskeyStore`], [`SecondFactor`] (TOTP), [`LoginRateLimiter`],
//! [`HistoryLog`], [`OverviewStats`] and [`ApprovalQueue`]. Methods that
//! take an [`AuditEvent`] append it in the same transaction as their write
//! (see `sinete_db::console_store`).
//!
//! Secrets at rest are sealed with the KEK through
//! [`sinete_core::crypto::seal`]: TOTP secrets bound to `totp:<user id>`,
//! changes that carry a `.pfx` bound to `proposal:<id>`. The KEK provider
//! may be network-backed, so sealing and opening run on blocking threads.
//!
//! The certificate catalog, rules and the session archive belong to the
//! vault and edge teams' tables; until they exist the console shows them
//! empty.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use secrecy::{ExposeSecret, SecretString};
use sinete_core::audit::{self as core_audit, AuditEvent, DecodedEvent, EventKind};
use sinete_core::crypto::{self, Envelope, KekProvider};
use sinete_db::console_store::{
    ApproveOutcome as DbApprove, ConsoleStore, CredentialRow, LedgerRow, NewApproval,
    NewProposal as DbProposal, NewUser, ProposalRow, SessionRow, UserRow,
};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::approvals::{
    Approval, ApprovalQueue, ApproveOutcome, DiffLine, GrantStatus, NewProposal, Proposal,
    ProposalKind, ProposalStatus, SignedApproval,
};
use crate::auth::second_factor::current_step;
use crate::auth::totp::{self, TotpSecret};
use crate::auth::webauthn::{Assertion, Challenge};
use crate::auth::{
    LoginRateLimiter, PasskeyStore, PasswordHash, SecondFactor, SsoProfile, StoredPasskey,
    TotpStatus, UserDirectory, UserId, UserOrigin, UserRecord,
};
use crate::history::{
    BlockReason, ChainProof, EventDetail, HistoryAction, HistoryEntry, HistoryFilter, HistoryLog,
    MAX_ROWS, Outcome, RecordedFile,
};
use crate::overview::{Attention, HourCount, LedgerStatus, Overview, OverviewStats, Shell};
use crate::session::{
    AuthState, ChallengePurpose, CsrfToken, FirstFactor, OidcPending, PendingChallenge, Session,
    SessionKey, SessionPolicy, SessionStore,
};
use crate::store::{BoxFuture, StoreError, fill_random, hex, sha256};

/// The console's backends on Postgres.
pub struct PgConsole {
    store: ConsoleStore,
    kek: Arc<dyn KekProvider>,
    policy: SessionPolicy,
    max_failures: u32,
    window: Duration,
    sso_organization: Option<String>,
}

impl std::fmt::Debug for PgConsole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConsole").finish_non_exhaustive()
    }
}

#[expect(clippy::needless_pass_by_value, reason = "used as `map_err(db)`")]
fn db(e: sinete_db::Error) -> StoreError {
    // sinete_db errors carry no data (no values, no URLs).
    StoreError::new(e.to_string())
}

fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

fn to_odt(t: SystemTime) -> OffsetDateTime {
    OffsetDateTime::from(t)
}

fn to_sys(t: OffsetDateTime) -> SystemTime {
    SystemTime::from(t)
}

impl PgConsole {
    /// Backends over `store`, sealing secrets with `kek`. Sessions follow
    /// `policy`; logins allow `max_failures` per `window`. SSO users are
    /// provisioned in `sso_organization`.
    #[must_use]
    pub fn new(
        store: ConsoleStore,
        kek: Arc<dyn KekProvider>,
        policy: SessionPolicy,
        max_failures: u32,
        window: Duration,
        sso_organization: Option<String>,
    ) -> Self {
        Self {
            store,
            kek,
            policy,
            max_failures,
            window,
            sso_organization,
        }
    }

    /// The underlying store.
    #[must_use]
    pub fn store(&self) -> &ConsoleStore {
        &self.store
    }

    /// Deletes expired sessions and OIDC state. Run periodically.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn purge_expired(&self) -> Result<u64, StoreError> {
        self.store
            .purge_expired(
                secs(self.policy.idle_timeout),
                secs(self.policy.absolute_timeout),
                secs(crate::session::PREAUTH_TTL),
            )
            .await
            .map_err(db)
    }

    async fn seal(&self, aad: String, plain: Zeroizing<Vec<u8>>) -> Result<Vec<u8>, StoreError> {
        let kek = Arc::clone(&self.kek);
        tokio::task::spawn_blocking(move || {
            let envelope = crypto::seal(kek.as_ref(), &aad, &plain)
                .map_err(|e| StoreError::new(e.to_string()))?;
            serde_json::to_vec(&envelope).map_err(|_| StoreError::new("envelope encoding failed"))
        })
        .await
        .map_err(|_| StoreError::new("sealing task failed"))?
    }

    async fn open(&self, aad: String, sealed: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let kek = Arc::clone(&self.kek);
        tokio::task::spawn_blocking(move || {
            let envelope: Envelope = serde_json::from_slice(&sealed)
                .map_err(|_| StoreError::new("stored envelope is malformed"))?;
            let plain = crypto::open(kek.as_ref(), &aad, &envelope)
                .map_err(|e| StoreError::new(e.to_string()))?;
            Ok(Zeroizing::new(plain.expose_secret().to_vec()))
        })
        .await
        .map_err(|_| StoreError::new("unsealing task failed"))?
    }

    /// Creates the organization and a local administrator with a password
    /// and a TOTP secret, for bootstrapping a deployment (the binary's
    /// `console create-admin`). Records the creation in the ledger. Returns
    /// the TOTP secret, to show once.
    ///
    /// # Errors
    ///
    /// Database or KEK errors, or an e-mail already in use.
    pub async fn bootstrap_admin(
        &self,
        org: (&str, &str),
        email: &str,
        display_name: &str,
        password: &PasswordHash,
    ) -> Result<TotpSecret, StoreError> {
        let (org_id, org_name) = org;
        self.store
            .ensure_organization(org_id, org_name)
            .await
            .map_err(db)?;
        self.store
            .ensure_group("admins", org_id, "Administradores", true)
            .await
            .map_err(db)?;
        let id = format!("user:{}", Uuid::now_v7().simple());
        let mut handle = [0u8; 16];
        fill_random(&mut handle).map_err(|_| StoreError::new("random number generator failed"))?;
        let phc = password.to_phc();
        let user = NewUser {
            id: &id,
            org_id,
            email: &crate::auth::normalize_email(email),
            display_name,
            password_hash: Some(&phc),
            webauthn_user_handle: &handle,
        };
        let actor = sinete_core::id::ActorId::new("process:console");
        let created = AuditEvent::new(EventKind::RuleChanged, actor.clone())
            .with("stage", "user-created")
            .with("user", id.clone());
        self.store
            .create_local_user(&user, &created)
            .await
            .map_err(db)?;
        let member = AuditEvent::new(EventKind::RuleChanged, actor)
            .with("stage", "admin-granted")
            .with("user", id.clone());
        self.store
            .add_local_member("admins", &id, &member)
            .await
            .map_err(db)?;
        let secret = TotpSecret::generate()
            .map_err(|_| StoreError::new("random number generator failed"))?;
        let sealed = self
            .seal(
                format!("totp:{id}"),
                Zeroizing::new(secret.expose().to_vec()),
            )
            .await?;
        self.store
            .set_pending_totp(&id, &sealed)
            .await
            .map_err(db)?;
        Ok(secret)
    }
}

// ----- sessions -----------------------------------------------------------------

fn session_to_row(s: &Session) -> SessionRow {
    let (state, user, first, started, failed, method) = match &s.state {
        AuthState::Anonymous => ("anonymous", None, None, None, 0, None),
        AuthState::PendingSecondFactor {
            user,
            first_factor,
            started_at,
            failed_attempts,
        } => (
            "pending_second_factor",
            Some(user.as_str().to_owned()),
            Some(first_factor.as_str().to_owned()),
            Some(to_odt(*started_at)),
            i32::try_from(*failed_attempts).unwrap_or(i32::MAX),
            None,
        ),
        AuthState::Authenticated { user, method } => (
            "authenticated",
            Some(user.as_str().to_owned()),
            None,
            None,
            0,
            Some(method.clone()),
        ),
    };
    SessionRow {
        key: s.key.as_bytes().to_vec(),
        csrf: s.csrf.expose().to_owned(),
        state: state.to_owned(),
        user_id: user,
        first_factor: first,
        pending_started_at: started,
        failed_attempts: failed,
        method,
        challenge: s.challenge.map(|c| c.challenge.0.to_vec()),
        challenge_purpose: s.challenge.map(|c| c.purpose.as_str().to_owned()),
        challenge_at: s.challenge.map(|c| to_odt(c.issued_at)),
        created_at: to_odt(s.created_at),
        last_seen_at: to_odt(s.last_seen_at),
    }
}

fn session_from_row(r: SessionRow) -> Option<Session> {
    let key = SessionKey::from_bytes(<[u8; 32]>::try_from(r.key.as_slice()).ok()?);
    let state = match (r.state.as_str(), r.user_id) {
        ("anonymous", None) => AuthState::Anonymous,
        ("pending_second_factor", Some(u)) => AuthState::PendingSecondFactor {
            user: UserId::new(u),
            first_factor: FirstFactor::parse(r.first_factor.as_deref()?)?,
            started_at: to_sys(r.pending_started_at?),
            failed_attempts: u32::try_from(r.failed_attempts).ok()?,
        },
        ("authenticated", Some(u)) => AuthState::Authenticated {
            user: UserId::new(u),
            method: r.method.unwrap_or_default(),
        },
        _ => return None,
    };
    let challenge = match (r.challenge, r.challenge_purpose, r.challenge_at) {
        (Some(c), Some(p), Some(at)) => Some(PendingChallenge {
            challenge: Challenge(<[u8; 32]>::try_from(c.as_slice()).ok()?),
            purpose: ChallengePurpose::parse(&p)?,
            issued_at: to_sys(at),
        }),
        _ => None,
    };
    Some(Session {
        key,
        csrf: CsrfToken::from_stored(r.csrf),
        state,
        created_at: to_sys(r.created_at),
        last_seen_at: to_sys(r.last_seen_at),
        challenge,
    })
}

impl SessionStore for PgConsole {
    fn insert(&self, session: Session) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            self.store
                .insert_session(&session_to_row(&session))
                .await
                .map_err(db)
        })
    }

    fn get(&self, key: SessionKey) -> BoxFuture<'_, Result<Option<Session>, StoreError>> {
        Box::pin(async move {
            let row = self
                .store
                .session(
                    key.as_bytes(),
                    secs(self.policy.idle_timeout),
                    secs(self.policy.absolute_timeout),
                )
                .await
                .map_err(db)?;
            Ok(row.and_then(session_from_row))
        })
    }

    fn update(&self, session: Session) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            self.store
                .update_session(&session_to_row(&session))
                .await
                .map_err(db)
        })
    }

    fn remove(&self, key: SessionKey) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move { self.store.delete_session(key.as_bytes()).await.map_err(db) })
    }

    fn rotate(
        &self,
        old: Option<SessionKey>,
        new: Session,
        event: Option<AuditEvent>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let old = old.map(|k| *k.as_bytes());
            self.store
                .rotate_session(
                    old.as_ref().map(<[u8; 32]>::as_slice),
                    &session_to_row(&new),
                    event.as_ref(),
                )
                .await
                .map_err(db)
        })
    }

    fn remove_for_user<'a>(&'a self, user: &'a UserId) -> BoxFuture<'a, Result<u64, StoreError>> {
        Box::pin(async move {
            self.store
                .delete_sessions_for_user(user.as_str())
                .await
                .map_err(db)
        })
    }

    fn put_preauth(
        &self,
        key: [u8; 32],
        pending: OidcPending,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let row = sinete_db::console_store::PreauthRow {
                key: key.to_vec(),
                provider: "default".to_owned(),
                state: pending.state.to_vec(),
                nonce: pending.nonce.to_vec(),
                code_verifier: pending.code_verifier.expose_secret().to_owned(),
            };
            self.store.insert_preauth(&row).await.map_err(db)
        })
    }

    fn take_preauth(
        &self,
        key: [u8; 32],
        max_age: Duration,
    ) -> BoxFuture<'_, Result<Option<OidcPending>, StoreError>> {
        Box::pin(async move {
            let row = self
                .store
                .take_preauth(&key, secs(max_age))
                .await
                .map_err(db)?;
            Ok(row.and_then(|r| {
                Some(OidcPending {
                    state: r.state.as_slice().try_into().ok()?,
                    nonce: r.nonce.as_slice().try_into().ok()?,
                    code_verifier: SecretString::from(r.code_verifier),
                    created_at: SystemTime::now(),
                })
            }))
        })
    }
}

// ----- users ---------------------------------------------------------------------

fn user_from_row(r: UserRow) -> UserRecord {
    UserRecord {
        id: UserId::new(r.id),
        email: r.email,
        display_name: r.display_name,
        password: r.password_hash.as_deref().and_then(PasswordHash::from_phc),
        enabled: r.enabled,
        origin: if r.origin == "sso" {
            UserOrigin::Sso
        } else {
            UserOrigin::Local
        },
        admin: r.admin,
        groups: r.groups,
        webauthn_handle: r.webauthn_user_handle,
    }
}

/// Group id for an SSO group name: `sso-` and a slug.
fn sso_group_id(name: &str) -> String {
    let mut slug = String::from("sso-");
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let mut slug: String = slug.trim_end_matches('-').chars().take(55).collect();
    // Distinct names that slug alike stay distinct.
    slug.push('-');
    slug.push_str(&hex(&sha256(name.as_bytes()))[..6]);
    slug
}

impl UserDirectory for PgConsole {
    fn find_by_email<'a>(
        &'a self,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .store
                .user_by_email(email)
                .await
                .map_err(db)?
                .map(user_from_row))
        })
    }

    fn find_by_id<'a>(
        &'a self,
        id: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .store
                .user_by_id(id.as_str())
                .await
                .map_err(db)?
                .map(user_from_row))
        })
    }

    fn find_by_sso<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .store
                .user_by_sso(issuer, subject)
                .await
                .map_err(db)?
                .map(user_from_row))
        })
    }

    fn provision_sso<'a>(
        &'a self,
        profile: &'a SsoProfile,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<UserRecord, StoreError>> {
        Box::pin(async move {
            let org = self.sso_organization.as_deref().ok_or_else(|| {
                StoreError::new("no organization configured for SSO provisioning")
            })?;
            let id = format!("user:{}", Uuid::now_v7().simple());
            let mut handle = [0u8; 16];
            fill_random(&mut handle)
                .map_err(|_| StoreError::new("random number generator failed"))?;
            let user = NewUser {
                id: &id,
                org_id: org,
                email: &profile.email,
                display_name: &profile.display_name,
                password_hash: None,
                webauthn_user_handle: &handle,
            };
            self.store
                .provision_sso_user(&user, &profile.issuer, &profile.subject, &event)
                .await
                .map_err(db)?;
            self.store
                .user_by_id(&id)
                .await
                .map_err(db)?
                .map(user_from_row)
                .ok_or_else(|| StoreError::new("provisioned user vanished"))
        })
    }

    fn sync_sso_groups<'a>(
        &'a self,
        user: &'a UserId,
        groups: &'a [String],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let Some(row) = self.store.user_by_id(user.as_str()).await.map_err(db)? else {
                return Ok(());
            };
            let pairs: Vec<(String, String)> = groups
                .iter()
                .map(|g| (sso_group_id(g), g.chars().take(200).collect()))
                .collect();
            self.store
                .set_sso_groups(user.as_str(), &row.org_id, &pairs)
                .await
                .map_err(db)
        })
    }
}

// ----- passkeys --------------------------------------------------------------------

fn passkey_from_row(r: CredentialRow) -> StoredPasskey {
    StoredPasskey {
        credential_id: r.credential_id,
        user: UserId::new(r.user_id),
        cose_key: r.public_key_cose,
        public_key: r.public_key_sec1,
        sign_count: u32::try_from(r.sign_count).unwrap_or(u32::MAX),
        aaguid: r.aaguid.as_slice().try_into().unwrap_or([0; 16]),
        label: r.label,
        created_at: r.created_at,
        last_used_at: r.last_used_at,
    }
}

impl PasskeyStore for PgConsole {
    fn for_user<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<Vec<StoredPasskey>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .store
                .credentials_for_user(user.as_str())
                .await
                .map_err(db)?
                .into_iter()
                .map(passkey_from_row)
                .collect())
        })
    }

    fn get<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .store
                .credential(credential_id)
                .await
                .map_err(db)?
                .map(passkey_from_row))
        })
    }

    fn register(
        &self,
        p: StoredPasskey,
        event: AuditEvent,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let row = CredentialRow {
                credential_id: p.credential_id,
                user_id: p.user.as_str().to_owned(),
                public_key_cose: p.cose_key,
                public_key_sec1: p.public_key,
                sign_count: i64::from(p.sign_count),
                aaguid: p.aaguid.to_vec(),
                label: p.label,
                created_at: p.created_at,
                last_used_at: None,
            };
            self.store.add_credential(&row, &event).await.map_err(db)
        })
    }

    fn advance_counter<'a>(
        &'a self,
        credential_id: &'a [u8],
        seen: u32,
        new: u32,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            self.store
                .update_sign_count(credential_id, i64::from(seen), i64::from(new))
                .await
                .map_err(db)
        })
    }
}

// ----- TOTP --------------------------------------------------------------------------

impl PgConsole {
    async fn totp_secret(
        &self,
        user: &UserId,
    ) -> Result<Option<(TotpSecret, bool, u64)>, StoreError> {
        let Some(row) = self.store.totp(user.as_str()).await.map_err(db)? else {
            return Ok(None);
        };
        let bytes = self
            .open(format!("totp:{}", user.as_str()), row.secret_envelope)
            .await?;
        Ok(Some((
            TotpSecret::from_bytes(bytes),
            row.confirmed,
            u64::try_from(row.last_step).unwrap_or(0),
        )))
    }
}

fn step_i64(step: u64) -> i64 {
    i64::try_from(step).unwrap_or(i64::MAX)
}

impl SecondFactor for PgConsole {
    fn verify_code<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let Some((secret, true, last)) = self.totp_secret(user).await? else {
                return Ok(false);
            };
            match totp::verify(&secret, code, current_step()) {
                // The conditional update is the replay check (atomic).
                Some(step) if step > last => self
                    .store
                    .consume_totp_step(user.as_str(), step_i64(step))
                    .await
                    .map_err(db),
                _ => Ok(false),
            }
        })
    }

    fn totp_status<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<TotpStatus, StoreError>> {
        Box::pin(async move {
            Ok(match self.store.totp(user.as_str()).await.map_err(db)? {
                None => TotpStatus::None,
                Some(r) if r.confirmed => TotpStatus::Active,
                Some(_) => TotpStatus::Pending,
            })
        })
    }

    fn start_totp<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<TotpSecret>, StoreError>> {
        Box::pin(async move {
            let secret = TotpSecret::generate()
                .map_err(|_| StoreError::new("random number generator failed"))?;
            let sealed = self
                .seal(
                    format!("totp:{}", user.as_str()),
                    Zeroizing::new(secret.expose().to_vec()),
                )
                .await?;
            if self
                .store
                .set_pending_totp(user.as_str(), &sealed)
                .await
                .map_err(db)?
            {
                Ok(Some(secret))
            } else {
                Ok(None)
            }
        })
    }

    fn confirm_totp<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let Some((secret, false, _)) = self.totp_secret(user).await? else {
                return Ok(false);
            };
            match totp::verify(&secret, code, current_step()) {
                Some(step) => self
                    .store
                    .confirm_totp(user.as_str(), step_i64(step), &event)
                    .await
                    .map_err(db),
                None => Ok(false),
            }
        })
    }
}

// ----- rate limiting ------------------------------------------------------------------

impl LoginRateLimiter for PgConsole {
    fn allow<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            // Fail closed: a database error denies the attempt.
            match self
                .store
                .login_failures(&sha256(key.as_bytes()), secs(self.window))
                .await
            {
                Ok(n) => u32::try_from(n).is_ok_and(|n| n < self.max_failures),
                Err(e) => {
                    tracing::error!(error = %e, "rate limiter unavailable");
                    false
                }
            }
        })
    }

    fn record_failure<'a>(
        &'a self,
        key: &'a str,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.store
                .record_login_failure(&sha256(key.as_bytes()), secs(self.window), &event)
                .await
                .map_err(db)
        })
    }

    fn record_success<'a>(&'a self, key: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(e) = self
                .store
                .clear_login_failures(&sha256(key.as_bytes()))
                .await
            {
                tracing::warn!(error = %e, "could not clear login failures");
            }
        })
    }
}

// ----- history -------------------------------------------------------------------------

fn kinds_for(action: HistoryAction) -> &'static [&'static str] {
    const SIGN: [&str; 2] = [
        EventKind::CertificateUsed.name(),
        EventKind::PolicyDenied.name(),
    ];
    const PROXY: [&str; 2] = [
        EventKind::SessionOpened.name(),
        EventKind::RequestForwarded.name(),
    ];
    const POLICY: [&str; 1] = [EventKind::RuleChanged.name()];
    const LOGIN: [&str; 1] = [EventKind::ConsoleLogin.name()];
    const AUDIT: [&str; 4] = [
        EventKind::HistorySearched.name(),
        EventKind::ContentRead.name(),
        EventKind::ReportExported.name(),
        EventKind::ProcessStarted.name(),
    ];
    match action {
        HistoryAction::Sign => &SIGN,
        HistoryAction::Proxy => &PROXY,
        HistoryAction::Policy => &POLICY,
        HistoryAction::Login => &LOGIN,
        HistoryAction::Audit => &AUDIT,
    }
}

fn action_of(e: &DecodedEvent) -> HistoryAction {
    match e.kind {
        Some(EventKind::CertificateUsed) if e.get("mode") == Some("proxy") => HistoryAction::Proxy,
        Some(EventKind::CertificateUsed | EventKind::PolicyDenied) => HistoryAction::Sign,
        Some(EventKind::SessionOpened | EventKind::RequestForwarded) => HistoryAction::Proxy,
        Some(EventKind::RuleChanged) => HistoryAction::Policy,
        Some(EventKind::ConsoleLogin) => HistoryAction::Login,
        _ => HistoryAction::Audit,
    }
}

fn outcome_of(e: &DecodedEvent) -> Outcome {
    match e.kind {
        Some(EventKind::PolicyDenied) => Outcome::Blocked(match e.get("reason") {
            Some("outside-hours") => BlockReason::OutsideHours,
            Some("app") => BlockReason::AppNotAllowed,
            Some("device") => BlockReason::DeviceNotAllowed,
            _ => BlockReason::Forbidden,
        }),
        Some(EventKind::ConsoleLogin) if e.get("outcome") == Some("failure") => {
            Outcome::Blocked(BlockReason::Forbidden)
        }
        Some(
            EventKind::CertificateUsed
            | EventKind::SessionOpened
            | EventKind::RequestForwarded
            | EventKind::ConsoleLogin,
        ) => Outcome::Allowed,
        _ => Outcome::Audit,
    }
}

/// Attributes shown in the detail column, as `key=value` code spans. Values
/// come from the ledger and are escaped when rendered.
const HIDDEN_ATTRS: [&str; 2] = ["certificate", "account"];

fn describe(e: &DecodedEvent) -> String {
    let mut parts = vec![format!("`{}`", e.kind_name)];
    for (k, v) in &e.attributes {
        if HIDDEN_ATTRS.contains(&k.as_str()) {
            continue;
        }
        let v: String = v.chars().take(80).filter(|c| *c != '`').collect();
        parts.push(format!("`{k}={v}`"));
    }
    parts.join(" ")
}

struct Decoded {
    row: LedgerRow,
    event: DecodedEvent,
}

impl PgConsole {
    async fn names(&self, events: &[Decoded]) -> Result<HashMap<String, String>, StoreError> {
        let ids: Vec<String> = events
            .iter()
            .map(|d| d.event.actor.as_str().to_owned())
            .filter(|a| a.starts_with("user:"))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(self
            .store
            .display_names(&ids)
            .await
            .map_err(db)?
            .into_iter()
            .collect())
    }

    fn entry(d: &Decoded, names: &HashMap<String, String>) -> HistoryEntry {
        let actor = d.event.actor.as_str();
        HistoryEntry {
            id: d.row.event_id.to_string(),
            at: d.row.recorded_at,
            actor: names
                .get(actor)
                .cloned()
                .unwrap_or_else(|| actor.to_owned()),
            certificate: d.event.get("certificate").unwrap_or_default().to_owned(),
            action: action_of(&d.event),
            detail: describe(&d.event),
            outcome: outcome_of(&d.event),
        }
    }
}

fn decode_rows(rows: Vec<LedgerRow>) -> Vec<Decoded> {
    rows.into_iter()
        .filter_map(|row| {
            if let Ok(event) = core_audit::decode(&row.payload) {
                Some(Decoded { row, event })
            } else {
                tracing::error!(seq = row.seq, "ledger payload does not decode");
                None
            }
        })
        .collect()
}

impl HistoryLog for PgConsole {
    fn search<'a>(
        &'a self,
        filter: &'a HistoryFilter,
        audit: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<Vec<HistoryEntry>, StoreError>> {
        Box::pin(async move {
            let kinds = filter.action.map(kinds_for);
            let rows = self
                .store
                .entries(
                    kinds,
                    filter.since,
                    sinete_db::console_store::MAX_SCAN,
                    audit.as_ref(),
                )
                .await
                .map_err(db)?;
            let decoded = decode_rows(rows);
            let names = self.names(&decoded).await?;
            let mut out: Vec<HistoryEntry> = decoded
                .iter()
                .map(|d| Self::entry(d, &names))
                .filter(|e| filter.matches(e))
                .collect();
            out.truncate(MAX_ROWS);
            Ok(out)
        })
    }

    fn event<'a>(
        &'a self,
        id: &'a str,
        audit: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<Option<EventDetail>, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(None);
            };
            let Some(row) = self.store.entry(uuid, audit.as_ref()).await.map_err(db)? else {
                return Ok(None);
            };
            let decoded = decode_rows(vec![row]);
            let Some(d) = decoded.first() else {
                return Ok(None);
            };
            let names = self.names(&decoded).await?;
            let entry = Self::entry(d, &names);
            let e = &d.event;
            let file = match (
                e.get("content_size").and_then(|s| s.parse().ok()),
                e.get("content_sha256"),
            ) {
                (Some(size), Some(sha)) => Some(RecordedFile {
                    size,
                    sha256: sha.to_owned(),
                }),
                _ => None,
            };
            Ok(Some(EventDetail {
                summary: entry.detail.replace('`', ""),
                context: entry.certificate.clone(),
                rule: e.get("rule").map(str::to_owned),
                login: e.get("login").map(str::to_owned),
                device: e.get("device").map(str::to_owned),
                origin: e.get("source_ip").map(str::to_owned),
                file,
                chain: ChainProof {
                    seq: u64::try_from(d.row.seq).unwrap_or(0),
                    hash: hex(&d.row.hash),
                    checkpoint: None,
                },
                session: e.get("session").map(str::to_owned),
                entry,
            }))
        })
    }
}

// ----- overview ----------------------------------------------------------------------------

impl OverviewStats for PgConsole {
    fn overview(&self) -> BoxFuture<'_, Result<Overview, StoreError>> {
        Box::pin(async move {
            let now = OffsetDateTime::now_utc();
            let rows = self
                .store
                .entries(
                    None,
                    Some(now - time::Duration::days(1)),
                    sinete_db::console_store::MAX_SCAN,
                    None,
                )
                .await
                .map_err(db)?;
            let decoded = decode_rows(rows);
            let mut overview = Overview::empty(now);
            let mut certs = BTreeSet::new();
            let mut people = BTreeSet::new();
            let mut blocked: BTreeMap<u8, (BlockReason, u32)> = BTreeMap::new();
            let mut hourly = [0u32; 24];
            for d in &decoded {
                match d.event.kind {
                    Some(EventKind::CertificateUsed) => {
                        overview.uses_today += 1;
                        certs.insert(d.event.get("certificate").unwrap_or_default().to_owned());
                        people.insert(d.event.actor.as_str().to_owned());
                        hourly[usize::from(d.row.recorded_at.hour())] += 1;
                    }
                    Some(EventKind::PolicyDenied) => {
                        if let Outcome::Blocked(reason) = outcome_of(&d.event) {
                            let slot = blocked.entry(reason as u8).or_insert((reason, 0));
                            slot.1 += 1;
                        }
                    }
                    _ => {}
                }
            }
            overview.certificates_used = u32::try_from(certs.len()).unwrap_or(u32::MAX);
            overview.people = u32::try_from(people.len()).unwrap_or(u32::MAX);
            overview.blocked = blocked.into_values().collect();
            overview.hourly = hourly
                .iter()
                .enumerate()
                .map(|(h, &count)| HourCount {
                    hour: u8::try_from(h).unwrap_or(0),
                    count,
                })
                .collect();
            let open = self.store.open_proposals().await.map_err(db)?;
            if !open.is_empty() {
                overview.attention.push(Attention::PendingApprovals {
                    count: open.len(),
                    summary: open
                        .iter()
                        .take(3)
                        .map(|p| p.title.clone())
                        .collect::<Vec<_>>()
                        .join(" · "),
                });
            }
            Ok(overview)
        })
    }

    fn shell(&self) -> BoxFuture<'_, Result<Shell, StoreError>> {
        Box::pin(async move {
            let organization = self.store.organization_name().await.map_err(db)?;
            let status = self.store.ledger_status().await.map_err(db)?;
            Ok(Shell {
                organization,
                ledger: Some(LedgerStatus {
                    intact: status.tail_intact,
                    seq: status.seq,
                    checkpoint: status.updated_at,
                }),
            })
        })
    }
}

// ----- approvals --------------------------------------------------------------------------

fn proposal_from_row(r: &ProposalRow, approvals: Vec<Approval>) -> Option<Proposal> {
    let impact: Vec<(String, String)> = serde_json::from_str(&r.impact).unwrap_or_default();
    Some(Proposal {
        id: r.id.to_string(),
        kind: ProposalKind::parse(&r.kind)?,
        title: r.title.clone(),
        proposed_by: UserId::new(r.proposed_by.clone()),
        proposed_by_name: r.proposed_by_name.clone(),
        proposed_at: r.proposed_at,
        target: r.target.clone(),
        subject: r.subject.clone(),
        diff: DiffLine::parse_all(&r.diff),
        impact,
        required: u8::try_from(r.required).ok()?,
        approvals,
        status: ProposalStatus::parse(&r.status)?,
        change_sha256: r.change_sha256.as_slice().try_into().ok()?,
        last_error: r.last_error.clone(),
    })
}

impl PgConsole {
    async fn with_approvals(&self, rows: Vec<ProposalRow>) -> Result<Vec<Proposal>, StoreError> {
        let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let approvals = self.store.approvals(&ids).await.map_err(db)?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                let mine = approvals
                    .iter()
                    .filter(|a| a.proposal_id == r.id)
                    .map(|a| Approval {
                        by: UserId::new(a.approver.clone()),
                        by_name: a.approver_name.clone(),
                        at: a.approved_at,
                    })
                    .collect();
                proposal_from_row(r, mine)
            })
            .collect())
    }
}

impl ApprovalQueue for PgConsole {
    fn pending(&self) -> BoxFuture<'_, Result<Vec<Proposal>, StoreError>> {
        Box::pin(async move {
            let rows = self.store.open_proposals().await.map_err(db)?;
            self.with_approvals(rows).await
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Proposal>, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(None);
            };
            let Some(row) = self.store.proposal(uuid).await.map_err(db)? else {
                return Ok(None);
            };
            Ok(self.with_approvals(vec![row]).await?.pop())
        })
    }

    fn propose(&self, p: NewProposal, event: AuditEvent) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let uuid =
                Uuid::parse_str(&p.id).map_err(|_| StoreError::new("proposal id is not a UUID"))?;
            let hash = sha256(&p.change);
            let sealed = if p.secret {
                Some(
                    self.seal(format!("proposal:{}", p.id), p.change.clone())
                        .await?,
                )
            } else {
                None
            };
            let diff = DiffLine::format_all(&p.diff);
            let impact = serde_json::to_string(&p.impact)
                .map_err(|_| StoreError::new("impact encoding failed"))?;
            let grant_user = p.grant.as_ref().map(|(u, _)| u.as_str().to_owned());
            let grant_target = p.grant.as_ref().map(|(_, t)| t.clone());
            let row = DbProposal {
                id: uuid,
                kind: p.kind.as_str(),
                applies_in: if p.kind.applied_by_vault() {
                    "vault"
                } else {
                    "console"
                },
                title: &p.title,
                target: p.target.as_deref(),
                subject: p.subject.as_deref(),
                diff: &diff,
                impact: &impact,
                proposed_by: p.proposed_by.as_str(),
                required: i16::from(p.required),
                change_plain: if p.secret {
                    None
                } else {
                    Some(p.change.as_slice())
                },
                change_sealed: sealed.as_deref(),
                change_sha256: &hash,
                grant_user: grant_user.as_deref(),
                grant_target: grant_target.as_deref(),
            };
            self.store.insert_proposal(&row, &event).await.map_err(db)
        })
    }

    fn change<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Zeroizing<Vec<u8>>>, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(None);
            };
            let Some(row) = self.store.proposal(uuid).await.map_err(db)? else {
                return Ok(None);
            };
            match (row.change_plain, row.change_sealed) {
                (Some(plain), _) => Ok(Some(Zeroizing::new(plain))),
                (None, Some(sealed)) => {
                    Ok(Some(self.open(format!("proposal:{id}"), sealed).await?))
                }
                (None, None) => Ok(None),
            }
        })
    }

    fn approve<'a>(
        &'a self,
        id: &'a str,
        a: SignedApproval,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<ApproveOutcome, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(ApproveOutcome::Refused);
            };
            let row = NewApproval {
                approver: a.approver.as_str(),
                credential_id: &a.assertion.credential_id,
                authenticator_data: &a.assertion.authenticator_data,
                client_data_json: &a.assertion.client_data_json,
                signature: &a.assertion.signature,
            };
            Ok(
                match self.store.approve(uuid, &row, &event).await.map_err(db)? {
                    DbApprove::Recorded { .. } => ApproveOutcome::Recorded,
                    DbApprove::QuorumMet => ApproveOutcome::QuorumMet,
                    DbApprove::NotOpen | DbApprove::NotAllowed => ApproveOutcome::Refused,
                },
            )
        })
    }

    fn signatures<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<SignedApproval>, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(Vec::new());
            };
            Ok(self
                .store
                .approvals(&[uuid])
                .await
                .map_err(db)?
                .into_iter()
                .map(|a| SignedApproval {
                    approver: UserId::new(a.approver),
                    assertion: Assertion {
                        credential_id: a.credential_id,
                        authenticator_data: a.authenticator_data,
                        client_data_json: a.client_data_json,
                        signature: a.signature,
                        user_handle: None,
                    },
                })
                .collect())
        })
    }

    fn refuse<'a>(
        &'a self,
        id: &'a str,
        by: &'a UserId,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(false);
            };
            self.store
                .refuse(uuid, by.as_str(), &event)
                .await
                .map_err(db)
        })
    }

    fn mark_applied<'a>(
        &'a self,
        id: &'a str,
        vault: Option<(u64, u64)>,
        grant_until: Option<OffsetDateTime>,
        event: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(false);
            };
            let to_i64 = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
            self.store
                .mark_applied(
                    uuid,
                    vault.map(|(p, _)| to_i64(p)),
                    vault.map(|(_, s)| to_i64(s)),
                    grant_until,
                    event.as_ref(),
                )
                .await
                .map_err(db)
        })
    }

    fn mark_failed<'a>(
        &'a self,
        id: &'a str,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(());
            };
            self.store.mark_apply_failed(uuid, error).await.map_err(db)
        })
    }

    fn grant<'a>(
        &'a self,
        user: &'a UserId,
        target: &'a str,
    ) -> BoxFuture<'a, Result<Option<GrantStatus>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .store
                .grant(user.as_str(), target)
                .await
                .map_err(db)?
                .and_then(|(id, status, active)| {
                    Some(GrantStatus {
                        id: id.to_string(),
                        status: ProposalStatus::parse(&status)?,
                        active,
                    })
                }))
        })
    }

    fn open_grant<'a>(
        &'a self,
        id: &'a str,
        user: &'a UserId,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let Ok(uuid) = Uuid::parse_str(id) else {
                return Ok(false);
            };
            self.store
                .open_grant(uuid, user.as_str(), &event)
                .await
                .map_err(db)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_round_trip_through_rows() {
        let (_, mut s) = Session::create(
            AuthState::PendingSecondFactor {
                user: UserId::new("user:a"),
                first_factor: FirstFactor::Sso,
                started_at: SystemTime::now(),
                failed_attempts: 2,
            },
            SystemTime::now(),
        )
        .unwrap();
        s.challenge = Some(PendingChallenge {
            challenge: Challenge([7; 32]),
            purpose: ChallengePurpose::SecondFactor,
            issued_at: SystemTime::now(),
        });
        let back = session_from_row(session_to_row(&s)).unwrap();
        assert_eq!(back.state, s.state);
        assert_eq!(back.key, s.key);
        assert_eq!(
            back.challenge.map(|c| c.purpose),
            Some(ChallengePurpose::SecondFactor)
        );
        assert!(back.csrf.verify(s.csrf.expose()));
    }

    #[test]
    fn sso_group_ids_are_slugs() {
        let id = sso_group_id("Contabilidade / Fiscal");
        assert!(id.starts_with("sso-contabilidade-fiscal-"), "{id}");
        assert_ne!(sso_group_id("a b"), sso_group_id("a-b"));
        assert!(sso_group_id(&"x".repeat(500)).len() <= 63);
    }
}
