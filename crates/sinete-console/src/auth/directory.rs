//! Console users, as seen by the login flows.

use std::fmt;
use std::sync::{Mutex, RwLock};

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;

use crate::auth::password::PasswordHash;
use crate::store::{BoxFuture, StoreError, fill_random};

/// Stable id of a console user, such as `user:maria.souza`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UserId(String);

impl UserId {
    /// Wraps a user id.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The ledger actor for this user.
    #[must_use]
    pub fn to_actor(&self) -> ActorId {
        ActorId::new(self.0.clone())
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UserId").field(&self.0).finish()
    }
}

/// Where a user's identity comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserOrigin {
    /// Created in Sinete; may have a password.
    Local,
    /// Provisioned from an OIDC identity provider; never has a password.
    Sso,
}

/// A console user.
#[derive(Clone, Debug)]
pub struct UserRecord {
    /// Stable id.
    pub id: UserId,
    /// Login e-mail, normalized with [`normalize_email`].
    pub email: String,
    /// Name shown in the UI.
    pub display_name: String,
    /// Argon2id hash, if the user may sign in with a password.
    pub password: Option<PasswordHash>,
    /// Disabled users cannot sign in.
    pub enabled: bool,
    /// Local or SSO.
    pub origin: UserOrigin,
    /// May approve changes. Only a local group membership grants it, never
    /// an identity provider's claims.
    pub admin: bool,
    /// Group names.
    pub groups: Vec<String>,
    /// Opaque `WebAuthn` user handle.
    pub webauthn_handle: Vec<u8>,
}

impl UserRecord {
    /// A local, enabled user without groups and with a random user handle.
    ///
    /// # Errors
    ///
    /// Fails if the random number generator fails.
    pub fn local(
        id: UserId,
        email: impl Into<String>,
        display_name: impl Into<String>,
        password: Option<PasswordHash>,
    ) -> Result<Self, crate::store::RandomError> {
        let mut handle = vec![0u8; 16];
        fill_random(&mut handle)?;
        Ok(Self {
            id,
            email: normalize_email(&email.into()),
            display_name: display_name.into(),
            password,
            enabled: true,
            origin: UserOrigin::Local,
            admin: false,
            groups: Vec::new(),
            webauthn_handle: handle,
        })
    }
}

/// What an identity provider says about a person, after the ID token was
/// validated.
#[derive(Clone, Debug)]
pub struct SsoProfile {
    /// `iss`.
    pub issuer: String,
    /// `sub`.
    pub subject: String,
    /// `email`, normalized.
    pub email: String,
    /// `name`, or the e-mail.
    pub display_name: String,
    /// Sinete group names mapped from the token's group claim.
    pub groups: Vec<String>,
}

/// Normalizes an e-mail for lookup: trimmed, ASCII lower-case.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Access to console users. Implemented on Postgres by
/// [`crate::postgres`].
pub trait UserDirectory: Send + Sync {
    /// Finds a user by normalized e-mail.
    fn find_by_email<'a>(
        &'a self,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>>;

    /// Finds a user by id.
    fn find_by_id<'a>(
        &'a self,
        id: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>>;

    /// Finds the user linked to an SSO identity (by issuer and subject,
    /// never by e-mail).
    fn find_by_sso<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        let _ = (issuer, subject);
        Box::pin(async { Ok(None) })
    }

    /// Creates an SSO user (just-in-time provisioning) and records `event`
    /// in the same transaction. Fails if the e-mail belongs to another user:
    /// accounts are never linked by e-mail.
    fn provision_sso<'a>(
        &'a self,
        profile: &'a SsoProfile,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<UserRecord, StoreError>> {
        let _ = (profile, event);
        Box::pin(async { Err(StoreError::new("SSO provisioning is not supported")) })
    }

    /// Replaces the user's SSO group memberships (local ones stay).
    fn sync_sso_groups<'a>(
        &'a self,
        user: &'a UserId,
        groups: &'a [String],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let _ = (user, groups);
        Box::pin(async { Ok(()) })
    }
}

/// In-memory [`UserDirectory`] for tests and development.
#[derive(Default)]
pub struct InMemoryUserDirectory {
    users: RwLock<Vec<UserRecord>>,
    sso: RwLock<Vec<(String, String, UserId)>>,
    recorded: Mutex<Vec<EventKind>>,
}

impl InMemoryUserDirectory {
    /// Creates an empty directory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a user (matched by id).
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn insert(&self, mut user: UserRecord) -> Result<(), StoreError> {
        user.email = normalize_email(&user.email);
        let mut users = self.users.write().map_err(|_| StoreError::poisoned())?;
        users.retain(|u| u.id != user.id);
        users.push(user);
        Ok(())
    }

    /// Links an SSO identity to an existing user.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn link_sso(&self, issuer: &str, subject: &str, user: UserId) -> Result<(), StoreError> {
        self.sso.write().map_err(|_| StoreError::poisoned())?.push((
            issuer.to_owned(),
            subject.to_owned(),
            user,
        ));
        Ok(())
    }

    /// Kinds of the events recorded so far (there is no ledger in memory).
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn recorded(&self) -> Result<Vec<EventKind>, StoreError> {
        Ok(self
            .recorded
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .clone())
    }

    fn find(&self, pred: impl Fn(&UserRecord) -> bool) -> Result<Option<UserRecord>, StoreError> {
        let users = self.users.read().map_err(|_| StoreError::poisoned())?;
        Ok(users.iter().find(|u| pred(u)).cloned())
    }

    fn provision(
        &self,
        profile: &SsoProfile,
        event: &AuditEvent,
    ) -> Result<UserRecord, StoreError> {
        if self.find(|u| u.email == profile.email)?.is_some() {
            return Err(StoreError::new("e-mail already in use"));
        }
        let mut handle = vec![0u8; 16];
        fill_random(&mut handle).map_err(|_| StoreError::new("random number generator failed"))?;
        let user = UserRecord {
            id: UserId::new(format!("user:{}", uuid::Uuid::now_v7().simple())),
            email: profile.email.clone(),
            display_name: profile.display_name.clone(),
            password: None,
            enabled: true,
            origin: UserOrigin::Sso,
            admin: false,
            groups: profile.groups.clone(),
            webauthn_handle: handle,
        };
        self.insert(user.clone())?;
        self.link_sso(&profile.issuer, &profile.subject, user.id.clone())?;
        self.recorded
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .push(event.kind());
        Ok(user)
    }
}

impl UserDirectory for InMemoryUserDirectory {
    fn find_by_email<'a>(
        &'a self,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        let result = self.find(|u| u.email == email);
        Box::pin(async move { result })
    }

    fn find_by_id<'a>(
        &'a self,
        id: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        let result = self.find(|u| &u.id == id);
        Box::pin(async move { result })
    }

    fn find_by_sso<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        let result = self
            .sso
            .read()
            .map_err(|_| StoreError::poisoned())
            .map(|links| {
                links
                    .iter()
                    .find(|(i, s, _)| i == issuer && s == subject)
                    .map(|(_, _, u)| u.clone())
            })
            .and_then(|id| match id {
                Some(id) => self.find(|u| u.id == id),
                None => Ok(None),
            });
        Box::pin(async move { result })
    }

    fn provision_sso<'a>(
        &'a self,
        profile: &'a SsoProfile,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<UserRecord, StoreError>> {
        let result = self.provision(profile, &event);
        Box::pin(async move { result })
    }

    fn sync_sso_groups<'a>(
        &'a self,
        user: &'a UserId,
        groups: &'a [String],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let result = self
            .users
            .write()
            .map_err(|_| StoreError::poisoned())
            .map(|mut users| {
                if let Some(u) = users.iter_mut().find(|u| &u.id == user) {
                    u.groups = groups.to_vec();
                }
            });
        Box::pin(async move { result })
    }
}
