use aws_lc_rs::digest::{SHA256, digest};
use axum::{
    Router,
    extract::{RawQuery, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use secrecy::{ExposeSecret, SecretString};
use sinete_core::audit::EventKind;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::{AuthError, CookieKind, Origin, new_proof, proof_hash},
    http::{Console, ConsoleState, read_session, required_cookie, with_cookie},
    oidc::{
        CALLBACK_PATH, Callback, FederatedIdentity, FederatedRole, OidcClient, OidcError,
        PrivilegedLease, VerifiedObservation,
    },
    policy_revision,
    store::{self, audit, user_event},
    ui,
};

pub(crate) const LOGIN_PATH: &str = "/auth/oidc/login";
pub(crate) const LINK_PATH: &str = "/auth/oidc/link";
pub(crate) const REAUTH_PATH: &str = "/auth/oidc/reauth";

enum Flow {
    Login,
    Link(Uuid),
    Reauthenticate(Uuid),
}

pub(crate) fn routes(sso_only: bool) -> Router<std::sync::Arc<Console>> {
    let router = Router::new()
        .route(LOGIN_PATH, post(login_start))
        .route(CALLBACK_PATH, get(callback));
    if sso_only {
        router.route(REAUTH_PATH, post(reauth_start))
    } else {
        router.route(LINK_PATH, post(link_start))
    }
}

async fn login_start(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    if read_session(&state, &headers).await?.is_some() {
        return Err(AuthError::Forbidden);
    }
    start(&state, Flow::Login).await
}

async fn link_start(State(state): ConsoleState, headers: HeaderMap) -> Result<Response, AuthError> {
    let (session, local) = read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if !local {
        return Err(AuthError::Forbidden);
    }
    start(&state, Flow::Link(session.id)).await
}

async fn reauth_start(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let (session, local) = read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if local || !state.sso_only {
        return Err(AuthError::Forbidden);
    }
    start(&state, Flow::Reauthenticate(session.id)).await
}

async fn start(state: &Console, flow: Flow) -> Result<Response, AuthError> {
    let client = state.oidc.as_ref().ok_or(AuthError::Forbidden)?;
    let mut tx = state.pool.begin().await?;
    policy_revision::require_current(&mut tx, client.registration()).await?;
    let (link_session, reauth_session) = match flow {
        Flow::Login => (None, None),
        Flow::Link(id) => (Some(id), None),
        Flow::Reauthenticate(id) => (None, Some(id)),
    };
    let require_fresh_auth = match flow {
        Flow::Login if state.sso_only && client.privileged_requires_mfa() => {
            sqlx::query_scalar::<_, bool>(
                "SELECT organization_id IS NULL FROM custody.console_installation WHERE singleton",
            )
            .fetch_one(&mut *tx)
            .await?
        }
        Flow::Reauthenticate(_) => client.has_accepted_acr(),
        Flow::Link(_) => true,
        Flow::Login => false,
    };
    let request = client
        .begin(link_session.is_some(), require_fresh_auth)
        .map_err(|_| AuthError::Data)?;
    let browser = new_proof()?;
    let response = with_cookie(
        ui::oidc_continue(request.location.expose_secret(), link_session.is_some()),
        &state.origin,
        CookieKind::Oidc,
        Some(&browser),
    )?;

    sqlx::query("DELETE FROM custody.console_oidc_pending WHERE expires_at <= clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_pending
         (state_hash, browser_hash, link_session_id, pending, expires_at, reauth_session_id)
         VALUES ($1, $2, $3, $4, to_timestamp($5::bigint::double precision), $6)",
    )
    .bind(digest(&SHA256, request.pending.state().as_bytes()).as_ref())
    .bind(proof_hash(browser.expose_secret())?)
    .bind(link_session)
    .bind(
        client
            .seal_pending(&request.pending)
            .map_err(|_| AuthError::Data)?,
    )
    .bind(i64::try_from(request.pending.expires_at()).map_err(|_| AuthError::Data)?)
    .bind(reauth_session)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(response)
}

#[derive(sqlx::FromRow)]
struct TakenLogin {
    pending: Vec<u8>,
    link_session_id: Option<Uuid>,
    reauth_session_id: Option<Uuid>,
    reauth_user_id: Option<Uuid>,
}

async fn callback(
    State(state): ConsoleState,
    method: Method,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, AuthError> {
    if method != Method::GET {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")]).into_response());
    }
    let client = state.oidc.as_ref().ok_or(AuthError::Forbidden)?;
    let browser = required_cookie(&state.origin, &headers, CookieKind::Oidc)
        .map_err(|_| AuthError::OidcAttemptExpired)?;
    let callback = Callback::parse(query.as_deref().ok_or(AuthError::OidcFailed)?)
        .map_err(|_| AuthError::OidcFailed)?;
    let mut tx = state.pool.begin().await?;
    policy_revision::require_current(&mut tx, client.registration()).await?;
    // Commit the one-time take before contacting the IdP. Keep the initiating
    // user so a concurrent session rotation cannot hide a later denial.
    let taken: TakenLogin = sqlx::query_as(
        "WITH taken AS (
             DELETE FROM custody.console_oidc_pending
             WHERE state_hash = $1 AND browser_hash = $2 AND expires_at > clock_timestamp()
             RETURNING pending, link_session_id, reauth_session_id
         )
         SELECT taken.*, s.user_id AS reauth_user_id
         FROM taken LEFT JOIN custody.console_sessions s ON s.id = taken.reauth_session_id
           AND s.oidc_registration = $3 AND s.expires_at > clock_timestamp()",
    )
    .bind(digest(&SHA256, callback.state().as_bytes()).as_ref())
    .bind(browser)
    .bind(client.registration())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::OidcAttemptExpired)?;
    tx.commit().await?;

    let result = complete(&state, client, taken, callback).await;
    let mut response = result.into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        state.origin.cookie(CookieKind::Oidc, None)?,
    );
    Ok(response)
}

async fn complete(
    state: &Console,
    client: &OidcClient,
    taken: TakenLogin,
    callback: Callback,
) -> Result<Response, AuthError> {
    let flow = match (
        taken.link_session_id,
        taken.reauth_session_id,
        state.sso_only,
    ) {
        (None, None, _) => Flow::Login,
        (Some(id), None, false) => Flow::Link(id),
        (None, Some(id), true) => Flow::Reauthenticate(id),
        _ => return Err(AuthError::Forbidden),
    };
    let uri = format!("{}{CALLBACK_PATH}", state.origin.value);
    let pending = client
        .open_pending(callback.state(), taken.pending)
        .map_err(|error| callback_error(&error, false))?;
    let requested_at = pending.requested_at();
    let confirming_user = match flow {
        Flow::Reauthenticate(_) => Some(taken.reauth_user_id.ok_or(AuthError::OidcAttemptExpired)?),
        _ => None,
    };
    let identity = match client
        .complete(
            &uri,
            pending,
            callback,
            confirming_user.is_some() && client.has_accepted_acr(),
        )
        .await
    {
        Ok(identity) => identity,
        Err(error) => return complete_rejected(state, client, confirming_user, &error).await,
    };

    let role_reduced =
        persist_returned_demotion(state, client, confirming_user, &identity, requested_at).await?;

    let mut tx = state.pool.begin().await?;
    policy_revision::require_current(&mut tx, client.registration()).await?;
    let response = match flow {
        Flow::Login => login(state, &mut tx, client, &identity).await?,
        Flow::Link(session_id) => {
            link(state, &mut tx, session_id, &identity).await?;
            ui::oidc_success(true).into_response()
        }
        Flow::Reauthenticate(session_id) => {
            let proof = new_proof()?;
            let rotation = rotate_session(
                &mut tx,
                &state.origin,
                client.registration(),
                session_id,
                &identity,
                &proof,
            )
            .await;
            let (_, had_privileged_role) = match rotation {
                Err(AuthError::Unauthorized) if role_reduced => {
                    tx.rollback().await?;
                    return Ok(demotion_response());
                }
                result => result?,
            };
            let (status, outcome) = match (
                matches!(identity.privilege, Some(PrivilegedLease::VerifiedUntil(_))),
                identity.use_confirmed_until.is_some(),
                role_reduced || (had_privileged_role && identity.role == FederatedRole::Member),
            ) {
                (true, _, _) => (StatusCode::OK, ui::ConfirmationOutcome::Privileged),
                (false, true, true) => (StatusCode::OK, ui::ConfirmationOutcome::UseAfterDemotion),
                (false, true, false) => (StatusCode::OK, ui::ConfirmationOutcome::Use),
                (false, false, _) if !client.is_versioned() => {
                    (StatusCode::OK, ui::ConfirmationOutcome::Session)
                }
                (false, false, true) => (StatusCode::FORBIDDEN, ui::ConfirmationOutcome::Demoted),
                (false, false, false) if !client.has_accepted_acr() => (
                    StatusCode::FORBIDDEN,
                    ui::ConfirmationOutcome::UseUnavailable,
                ),
                (false, false, false) => {
                    (StatusCode::FORBIDDEN, ui::ConfirmationOutcome::NeedsProof)
                }
            };
            let mut response = with_cookie(
                (status, ui::reauth_result(outcome)),
                &state.origin,
                CookieKind::Session,
                Some(&proof),
            )?;
            if status == StatusCode::FORBIDDEN {
                response
                    .extensions_mut()
                    .insert(ui::AccessPage::Confirmation(outcome));
            }
            response
        }
    };
    tx.commit().await?;
    Ok(response)
}

fn callback_error(error: &OidcError, confirming: bool) -> AuthError {
    match error {
        OidcError::AdmissionDenied(_) => AuthError::AdmissionDenied,
        OidcError::AssuranceRequired { .. } if confirming => AuthError::AssuranceRequired,
        OidcError::AssuranceRequired { .. } => AuthError::LoginAssuranceRequired,
        OidcError::InvalidTransaction => AuthError::OidcAttemptExpired,
        _ => {
            // OidcError contains fixed categories. Never log callback parameters or claims.
            tracing::warn!(reason = %error, "console SSO response rejected");
            AuthError::OidcFailed
        }
    }
}

async fn complete_rejected(
    state: &Console,
    client: &OidcClient,
    confirming_user: Option<Uuid>,
    error: &OidcError,
) -> Result<Response, AuthError> {
    let confirming = confirming_user.is_some();
    let (identity, restriction) = match error {
        OidcError::AdmissionDenied(identity) => (identity, Restriction::Admission),
        OidcError::AssuranceRequired { observation, role } => {
            (observation, Restriction::Role(*role))
        }
        _ => return Err(callback_error(error, confirming)),
    };
    let changed = persist_restriction(
        &state.pool,
        &state.origin,
        client.registration(),
        confirming_user,
        identity,
        restriction,
    )
    .await?;

    if changed && confirming && matches!(restriction, Restriction::Role(_)) {
        return Ok(demotion_response());
    }
    Err(callback_error(error, confirming))
}

fn demotion_response() -> Response {
    let outcome = ui::ConfirmationOutcome::Demoted;
    let mut response = (StatusCode::FORBIDDEN, ui::reauth_result(outcome)).into_response();
    response
        .extensions_mut()
        .insert(ui::AccessPage::Confirmation(outcome));
    response
}

async fn persist_returned_demotion(
    state: &Console,
    client: &OidcClient,
    confirming_user: Option<Uuid>,
    identity: &FederatedIdentity,
    requested_at: u64,
) -> Result<bool, AuthError> {
    // A different callback may replace the starting session while the IdP
    // responds. Commit any restriction for its verified owner before rotation.
    if !client.is_versioned()
        || identity.role == FederatedRole::Administrator
        || confirming_user.is_none()
    {
        return Ok(false);
    }
    let Some(observation) = identity.recent_observation(requested_at) else {
        return Ok(false);
    };
    persist_restriction(
        &state.pool,
        &state.origin,
        client.registration(),
        confirming_user,
        &observation,
        Restriction::Role(identity.role),
    )
    .await
}

#[derive(Clone, Copy)]
enum Restriction {
    Admission,
    Role(FederatedRole),
}

async fn persist_restriction(
    pool: &PgPool,
    origin: &Origin,
    registration: &[u8],
    confirming_user: Option<Uuid>,
    identity: &VerifiedObservation,
    restriction: Restriction,
) -> Result<bool, AuthError> {
    let mut tx = pool.begin().await?;
    policy_revision::require_current(&mut tx, registration).await?;
    let changed =
        record_restriction(&mut tx, origin, confirming_user, identity, restriction).await?;
    tx.commit().await?;
    Ok(changed)
}

async fn record_restriction(
    tx: &mut Transaction<'_, Postgres>,
    origin: &Origin,
    confirming_user: Option<Uuid>,
    identity: &VerifiedObservation,
    restriction: Restriction,
) -> Result<bool, AuthError> {
    if matches!(restriction, Restriction::Role(FederatedRole::Administrator)) {
        return Ok(false);
    }
    let Some(organization) = store::lock_installation(tx).await? else {
        return Ok(false);
    };
    let Some(user) = sqlx::query_scalar::<_, Uuid>(
        "SELECT u.id
         FROM custody.console_oidc_links l JOIN custody.console_users u ON u.id = l.user_id
         JOIN custody.console_organizations o ON o.id = u.organization_id
         WHERE l.issuer = $1 AND l.subject = $2 AND u.organization_id = $3
           AND o.origin = $4 AND u.disabled_at IS NULL
           AND ($5::uuid IS NULL OR u.id = $5)
         FOR UPDATE OF u",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(organization)
    .bind(&origin.value)
    .bind(confirming_user)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(false);
    };
    match restriction {
        Restriction::Admission => revoke_admission(tx, identity, user, organization).await,
        Restriction::Role(role) => reduce_role(tx, identity, user, organization, role).await,
    }
}

async fn revoke_admission(
    tx: &mut Transaction<'_, Postgres>,
    identity: &VerifiedObservation,
    user: Uuid,
    organization: Uuid,
) -> Result<bool, AuthError> {
    // A denial takes precedence at equal issuance time. A newer observation
    // of this exact identity is required to restore admission.
    let observed = sqlx::query(
        "UPDATE custody.console_oidc_links
         SET last_oidc_issued_at = $3, last_oidc_admitted = FALSE,
             last_oidc_admin = FALSE, last_oidc_auditor = FALSE
         WHERE issuer = $1 AND subject = $2 AND user_id = $4
           AND (last_oidc_issued_at IS NULL OR last_oidc_issued_at < $3
                OR (last_oidc_issued_at = $3 AND last_oidc_admitted))",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(identity.issued_at)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    if observed.rows_affected() == 0 {
        return Ok(false);
    }

    // The session foreign keys cascade to pending reauthentication and to
    // any outstanding Vault authorizations associated with those sessions.
    let revoked = sqlx::query(
        "DELETE FROM custody.console_sessions WHERE user_id = $1 AND oidc_registration IS NOT NULL",
    )
    .bind(user)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        &user_event(EventKind::RuleChanged, user, organization)
            .with("action", "console.oidc.admission_revoked")
            .with("revoked_sessions", revoked.rows_affected().to_string()),
    )
    .await?;
    Ok(true)
}

async fn reduce_role(
    tx: &mut Transaction<'_, Postgres>,
    identity: &VerifiedObservation,
    user: Uuid,
    organization: Uuid,
    role: FederatedRole,
) -> Result<bool, AuthError> {
    let auditor = role == FederatedRole::Auditor;
    // Apply strict reductions even when the callback lacks MFA or cannot
    // rotate its initiating session. Equal roles preserve earlier leases.
    let reduced = sqlx::query(
        "UPDATE custody.console_oidc_links
         SET last_oidc_issued_at = $3, last_oidc_admin = FALSE, last_oidc_auditor = $5
         WHERE issuer = $1 AND subject = $2 AND user_id = $4
           AND last_oidc_admitted AND last_oidc_issued_at <= $3
           AND (last_oidc_admin OR (last_oidc_auditor AND NOT $5))",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(identity.issued_at)
    .bind(user)
    .bind(auditor)
    .execute(&mut **tx)
    .await?;
    if reduced.rows_affected() == 0 {
        return Ok(false);
    }

    audit(
        tx,
        &user_event(EventKind::RuleChanged, user, organization)
            .with("action", "console.oidc.role_reduced")
            .with("role", if auditor { "auditor" } else { "member" }),
    )
    .await?;
    Ok(true)
}

async fn link(
    state: &Console,
    tx: &mut Transaction<'_, Postgres>,
    session_id: Uuid,
    identity: &FederatedIdentity,
) -> Result<(), AuthError> {
    // The cross-site callback carries only the browser proof. Revalidate
    // the exact passkey session that initiated the link while locking its user.
    let (user, organization): (Uuid, Uuid) = sqlx::query_as(
        "SELECT u.id, u.organization_id
         FROM custody.console_sessions s JOIN custody.console_users u ON u.id = s.user_id
         JOIN custody.console_organizations o ON o.id = u.organization_id
         WHERE s.id = $1 AND o.origin = $2 AND u.disabled_at IS NULL
           AND s.oidc_registration IS NULL AND s.expires_at > clock_timestamp()
         FOR UPDATE OF s, u",
    )
    .bind(session_id)
    .bind(&state.origin.value)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Unauthorized)?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links (issuer, subject, user_id) VALUES ($1, $2, $3)",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        &user_event(EventKind::RuleChanged, user, organization)
            .with("action", "console.oidc.linked")
            .with("session_id", session_id.to_string()),
    )
    .await
}

async fn login(
    state: &Console,
    tx: &mut Transaction<'_, Postgres>,
    client: &OidcClient,
    identity: &FederatedIdentity,
) -> Result<Response, AuthError> {
    let (user, organization) = match client.admin_policy() {
        Some(admin) => {
            provision_sso_account(tx, &state.origin, &admin.organization, identity).await?
        }
        None => find_linked_account(tx, &state.origin, identity).await?,
    };
    let proof = new_proof()?;
    let response = with_cookie(
        ui::oidc_success(false),
        &state.origin,
        CookieKind::Session,
        Some(&proof),
    )?;
    let id = issue_session(tx, client.registration(), identity, user, &proof).await?;
    record_session(tx, identity.role, user, organization, id, None).await?;
    Ok(response)
}

async fn rotate_session(
    tx: &mut Transaction<'_, Postgres>,
    origin: &Origin,
    registration: &[u8],
    previous: Uuid,
    identity: &FederatedIdentity,
    proof: &SecretString,
) -> Result<(Uuid, bool), AuthError> {
    // The callback cannot rely on the Strict session cookie. Revalidate the
    // initiating session from the same browser-bound pending flow and require
    // that the signed identity is already linked to its exact user.
    let organization = store::lock_installation(tx)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    let (user, same_account, had_privileged_role): (Uuid, bool, bool) = sqlx::query_as(
        "WITH locked_user AS MATERIALIZED (
             SELECT u.id FROM custody.console_sessions s
             JOIN custody.console_users u ON u.id = s.user_id
             JOIN custody.console_organizations o ON o.id = u.organization_id
             WHERE s.id = $1 AND o.origin = $2 AND s.oidc_registration = $3
               AND u.organization_id = $6
               AND u.disabled_at IS NULL AND s.expires_at > clock_timestamp()
             FOR UPDATE OF u
         )
         SELECT u.id, EXISTS (
             SELECT 1 FROM custody.console_oidc_links l
             WHERE l.user_id = u.id AND l.issuer = $4 AND l.subject = $5
         ), (s.oidc_admin_issued_at IS NOT NULL OR s.oidc_auditor_issued_at IS NOT NULL)
         FROM custody.console_sessions s JOIN locked_user u ON u.id = s.user_id
         WHERE s.id = $1 AND s.oidc_registration = $3 AND s.expires_at > clock_timestamp()
         FOR UPDATE OF s",
    )
    .bind(previous)
    .bind(&origin.value)
    .bind(registration)
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(organization)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Unauthorized)?;
    if !same_account {
        return Err(AuthError::OidcAccountMismatch);
    }
    observe_role(tx, user, identity).await?;

    let id = Uuid::now_v7();
    let inserted = sqlx::query(
        "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
         SELECT $1, $2, user_id, expires_at FROM custody.console_sessions
         WHERE id = $3 AND expires_at > clock_timestamp()",
    )
    .bind(proof_hash(proof.expose_secret())?)
    .bind(id)
    .bind(previous)
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    set_federated_session(tx, id, registration, identity).await?;
    crate::device_pair::transfer(tx, previous, id).await?;
    let deleted = sqlx::query(
        "DELETE FROM custody.console_sessions WHERE id = $1 AND expires_at > clock_timestamp()",
    )
    .bind(previous)
    .execute(&mut **tx)
    .await?;
    if deleted.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    record_session(tx, identity.role, user, organization, id, Some(previous)).await?;
    Ok((id, had_privileged_role))
}

async fn record_session(
    tx: &mut Transaction<'_, Postgres>,
    role: FederatedRole,
    user: Uuid,
    organization: Uuid,
    id: Uuid,
    previous: Option<Uuid>,
) -> Result<(), AuthError> {
    let mut event = user_event(EventKind::ConsoleLogin, user, organization)
        .with("outcome", "allowed")
        .with("session_id", id.to_string())
        .with("admin", (role == FederatedRole::Administrator).to_string())
        .with("auditor", (role == FederatedRole::Auditor).to_string());
    if let Some(previous) = previous {
        event = event
            .with("method", "oidc.reauth")
            .with("previous_session_id", previous.to_string());
    } else {
        event = event.with("method", "oidc");
    }
    audit(tx, &event).await
}

async fn find_linked_account(
    tx: &mut Transaction<'_, Postgres>,
    origin: &Origin,
    identity: &FederatedIdentity,
) -> Result<(Uuid, Uuid), AuthError> {
    let (user, organization): (Uuid, Uuid) = sqlx::query_as(
        "SELECT u.id, u.organization_id
         FROM custody.console_oidc_links l JOIN custody.console_users u ON u.id = l.user_id
         JOIN custody.console_organizations o ON o.id = u.organization_id
         WHERE l.issuer = $1 AND l.subject = $2 AND o.origin = $3 AND u.disabled_at IS NULL
         FOR UPDATE OF u",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(&origin.value)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Unauthorized)?;
    Ok((user, organization))
}

async fn require_bootstrap_admin(
    tx: &mut Transaction<'_, Postgres>,
    identity: &FederatedIdentity,
) -> Result<(), AuthError> {
    if identity.role != FederatedRole::Administrator {
        return Err(AuthError::BootstrapRoleRequired);
    }
    let can_bootstrap = match identity.privilege {
        Some(PrivilegedLease::ProviderSession) => true,
        Some(PrivilegedLease::VerifiedUntil(deadline)) => {
            sqlx::query_scalar(
                "SELECT to_timestamp($1::bigint::double precision) > clock_timestamp()",
            )
            .bind(deadline)
            .fetch_one(&mut **tx)
            .await?
        }
        None => false,
    };
    can_bootstrap
        .then_some(())
        .ok_or(AuthError::LoginAssuranceRequired)
}

async fn provision_sso_account(
    tx: &mut Transaction<'_, Postgres>,
    origin: &Origin,
    organization_name: &str,
    identity: &FederatedIdentity,
) -> Result<(Uuid, Uuid), AuthError> {
    // Serialize the first login and concurrent session replacement. An earlier
    // token response must not reintroduce a privilege removed by a newer one.
    let installed = store::lock_installation(tx).await?;
    let organization = if let Some(id) = installed {
        sqlx::query_scalar(
            "SELECT id FROM custody.console_organizations WHERE id = $1 AND origin = $2 AND name = $3",
        )
        .bind(id)
        .bind(&origin.value)
        .bind(organization_name)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AuthError::Conflict)?
    } else {
        require_bootstrap_admin(tx, identity).await?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(organization_name)
        .bind(&origin.value)
        .execute(&mut **tx)
        .await?;
        sqlx::query("UPDATE custody.console_installation SET organization_id = $1 WHERE singleton")
            .bind(id)
            .execute(&mut **tx)
            .await?;
        id
    };

    let linked = sqlx::query_as::<_, (Uuid, Uuid, bool)>(
        "SELECT u.id, u.organization_id, u.disabled_at IS NOT NULL
         FROM custody.console_oidc_links l JOIN custody.console_users u ON u.id = l.user_id
         WHERE l.issuer = $1 AND l.subject = $2 FOR UPDATE OF u",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .fetch_optional(&mut **tx)
    .await?;
    let user = match linked {
        Some((user, scoped, false)) if scoped == organization => user,
        Some(_) => return Err(AuthError::AdmissionDenied),
        None => {
            let user = Uuid::now_v7();
            let username = format!("oidc-{}", user.simple());
            sqlx::query(
                "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
                 VALUES ($1, $2, $3, $4, FALSE)",
            )
            .bind(user)
            .bind(organization)
            .bind(&username)
            .bind(identity.display_name.as_deref().unwrap_or(&username))
            .execute(&mut **tx)
            .await?;
            sqlx::query(
                "INSERT INTO custody.console_oidc_links (issuer, subject, user_id) VALUES ($1, $2, $3)",
            )
            .bind(&identity.issuer)
            .bind(&identity.subject)
            .bind(user)
            .execute(&mut **tx)
            .await?;
            // The identity projection can disable this account when it
            // matches a previously disabled account in the primary schema.
            let enabled = sqlx::query_scalar::<_, bool>(
                "SELECT disabled_at IS NULL FROM custody.console_users WHERE id = $1",
            )
            .bind(user)
            .fetch_one(&mut **tx)
            .await?;
            if !enabled {
                return Err(AuthError::AdmissionDenied);
            }
            let action = if installed.is_none() {
                "console.oidc.bootstrap"
            } else {
                "console.oidc.provisioned"
            };
            audit(
                tx,
                &user_event(EventKind::RuleChanged, user, organization).with("action", action),
            )
            .await?;
            user
        }
    };

    observe_role(tx, user, identity).await?;
    Ok((user, organization))
}

async fn observe_role(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    identity: &FederatedIdentity,
) -> Result<(), AuthError> {
    // OIDC timestamps have second precision. An admission denial wins a tie;
    // within admitted observations, only an equal or more restricted role wins.
    // Retain existing provider-session leases only across observations of the
    // same role. Never extend their deadlines or revive an earlier role.
    let updated: bool = sqlx::query_scalar(
        "WITH previous_role AS (
             SELECT last_oidc_issued_at FROM custody.console_oidc_links
             WHERE issuer = $1 AND subject = $2 AND user_id = $6
               AND last_oidc_admitted AND last_oidc_admin = $4 AND last_oidc_auditor = $5
               AND last_oidc_issued_at < $3 AND $7
         ), observation AS (
             UPDATE custody.console_oidc_links
             SET last_oidc_issued_at = $3, last_oidc_admin = $4, last_oidc_auditor = $5,
                 last_oidc_admitted = TRUE
             WHERE issuer = $1 AND subject = $2 AND user_id = $6
               AND (last_oidc_issued_at IS NULL OR last_oidc_issued_at < $3
                    OR (last_oidc_issued_at = $3 AND last_oidc_admitted
                        AND CASE WHEN $4 THEN 2 WHEN $5 THEN 1 ELSE 0 END
                            <= CASE WHEN last_oidc_admin THEN 2 WHEN last_oidc_auditor THEN 1 ELSE 0 END))
             RETURNING user_id
         ), maintained_sessions AS (
             UPDATE custody.console_sessions AS s
             SET oidc_admin_issued_at = CASE WHEN $4 THEN $3 ELSE NULL END,
                 oidc_auditor_issued_at = CASE WHEN $5 THEN $3 ELSE NULL END
             FROM previous_role, observation, custody.sso_policy AS policy
             WHERE s.user_id = observation.user_id
               AND policy.revision > 0 AND s.oidc_registration = policy.registration
               AND s.oidc_privileged_until = s.expires_at AND s.expires_at > clock_timestamp()
               AND (($4 AND s.oidc_admin_issued_at = previous_role.last_oidc_issued_at)
                 OR ($5 AND s.oidc_auditor_issued_at = previous_role.last_oidc_issued_at))
         )
         SELECT EXISTS (SELECT 1 FROM observation)",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(identity.issued_at)
    .bind(identity.role == FederatedRole::Administrator)
    .bind(identity.role == FederatedRole::Auditor)
    .bind(user)
    .bind(identity.privilege == Some(PrivilegedLease::ProviderSession))
    .fetch_one(&mut **tx)
    .await?;
    if !updated {
        return Err(AuthError::Unauthorized);
    }
    Ok(())
}

async fn issue_session(
    tx: &mut Transaction<'_, Postgres>,
    registration: &[u8],
    identity: &FederatedIdentity,
    user: Uuid,
    proof: &SecretString,
) -> Result<Uuid, AuthError> {
    let id = store::create_session(tx, user, proof).await?;
    set_federated_session(tx, id, registration, identity).await?;
    Ok(id)
}

async fn set_federated_session(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    registration: &[u8],
    identity: &FederatedIdentity,
) -> Result<(), AuthError> {
    let verified_until = match identity.privilege {
        Some(PrivilegedLease::VerifiedUntil(deadline)) => Some(deadline),
        _ => None,
    };
    sqlx::query(
        "UPDATE custody.console_sessions
         SET oidc_registration = $1, oidc_admin_issued_at = $4, oidc_auditor_issued_at = $5,
             oidc_privileged_until = CASE
                 WHEN $7 THEN expires_at
                 WHEN $3::bigint IS NOT NULL
                     THEN LEAST(expires_at, to_timestamp($3::bigint::double precision))
                 ELSE NULL END,
             oidc_use_confirmed_until = CASE WHEN $6::bigint IS NOT NULL
                 THEN LEAST(expires_at, to_timestamp($6::bigint::double precision))
                 ELSE NULL END
         WHERE id = $2",
    )
    .bind(registration)
    .bind(id)
    .bind(verified_until)
    .bind((identity.role == FederatedRole::Administrator).then_some(identity.issued_at))
    .bind((identity.role == FederatedRole::Auditor).then_some(identity.issued_at))
    .bind(identity.use_confirmed_until)
    .bind(identity.privilege == Some(PrivilegedLease::ProviderSession))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod responses {
    use axum::body::to_bytes;

    use super::*;
    use crate::ui::AccessPage;

    #[tokio::test]
    async fn reports_distinct_callback_failures_and_a_step_up_that_preserves_the_session() {
        for (failure, confirming, status, title, target) in [
            (
                OidcError::AdmissionDenied(VerifiedObservation {
                    issuer: "https://idp.example.test".into(),
                    subject: "sample".into(),
                    issued_at: 1,
                }),
                true,
                StatusCode::FORBIDDEN,
                "Acesso ao Sinete recusado",
                "/",
            ),
            (
                OidcError::AssuranceRequired {
                    observation: VerifiedObservation {
                        issuer: "https://idp.example.test".into(),
                        subject: "sample".into(),
                        issued_at: 1,
                    },
                    role: FederatedRole::Member,
                },
                false,
                StatusCode::FORBIDDEN,
                "Confirmação exigida para entrar",
                "/",
            ),
            (
                OidcError::AssuranceRequired {
                    observation: VerifiedObservation {
                        issuer: "https://idp.example.test".into(),
                        subject: "sample".into(),
                        issued_at: 1,
                    },
                    role: FederatedRole::Member,
                },
                true,
                StatusCode::FORBIDDEN,
                "Confirme sua identidade",
                "/auth/reauth",
            ),
            (
                OidcError::InvalidTransaction,
                false,
                StatusCode::UNAUTHORIZED,
                "Tentativa de login expirada",
                "/",
            ),
            (
                OidcError::AuthorizationFailed,
                false,
                StatusCode::BAD_REQUEST,
                "Falha na entrada pelo SSO",
                "/",
            ),
        ] {
            let response = callback_error(&failure, confirming).into_response();
            assert_eq!(response.status(), status);
            assert!(!response.headers().contains_key(header::SET_COOKIE));
            let page = *response.extensions().get::<AccessPage>().unwrap();
            let rendered = page.render().into_response();
            let body = to_bytes(rendered.into_body(), 64 * 1024).await.unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(html.contains(title));
            assert!(html.contains(&format!("href=\"{target}\"")));
        }
    }
}

#[cfg(all(test, sinete_db_tests))]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::Config;

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn reauth_rejects_a_different_subject_and_rotates_without_extending(pool: PgPool) {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".into()),
            sso_only: true,
            ..Config::default()
        })
        .unwrap();
        let registration = &[1; 32];
        let admin = FederatedIdentity {
            issuer: "https://idp.example.test".into(),
            subject: "admin".into(),
            display_name: None,
            issued_at: 1,
            role: FederatedRole::Administrator,
            privilege: Some(PrivilegedLease::VerifiedUntil(i64::from(u32::MAX))),
            use_confirmed_until: None,
        };
        let mut other = FederatedIdentity {
            issuer: admin.issuer.clone(),
            subject: "other".into(),
            display_name: None,
            issued_at: 2,
            role: FederatedRole::Member,
            privilege: None,
            use_confirmed_until: None,
        };
        let mut tx = pool.begin().await.unwrap();
        let (user, _) = provision_sso_account(&mut tx, &origin, "Sample Org", &admin)
            .await
            .unwrap();
        provision_sso_account(&mut tx, &origin, "Sample Org", &other)
            .await
            .unwrap();
        let old_proof = new_proof().unwrap();
        let old = issue_session(&mut tx, registration, &admin, user, &old_proof)
            .await
            .unwrap();
        let expires_at: String = sqlx::query_scalar(
            "UPDATE custody.console_sessions
             SET expires_at = clock_timestamp() + interval '10 minutes',
                 oidc_privileged_until = clock_timestamp() + interval '2 minutes'
             WHERE id = $1 RETURNING expires_at::text",
        )
        .bind(old)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let new_proof = new_proof().unwrap();
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            rotate_session(&mut tx, &origin, registration, old, &other, &new_proof).await,
            Err(AuthError::OidcAccountMismatch)
        ));
        tx.rollback().await.unwrap();
        assert!(
            store::session(
                &pool,
                &origin,
                proof_hash(old_proof.expose_secret()).unwrap(),
                false
            )
            .await
            .unwrap()
            .is_some()
        );

        // A fresh response for the same subject may remove privilege.
        other.subject.clone_from(&admin.subject);
        other.use_confirmed_until = Some(i64::from(u32::MAX));
        let mut tx = pool.begin().await.unwrap();
        let (new, had_privileged_role) =
            rotate_session(&mut tx, &origin, registration, old, &other, &new_proof)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        assert_ne!(old, new);
        assert!(had_privileged_role);
        assert!(
            store::session(
                &pool,
                &origin,
                proof_hash(old_proof.expose_secret()).unwrap(),
                false
            )
            .await
            .unwrap()
            .is_none()
        );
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

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_session_without_a_privileged_lease_never_bootstraps_or_elevates(pool: PgPool) {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".into()),
            ..Config::default()
        })
        .unwrap();
        let mut admin = FederatedIdentity {
            issuer: "https://idp.example.test".into(),
            subject: "admin".into(),
            display_name: Some("Administrator".into()),
            issued_at: 1,
            role: FederatedRole::Administrator,
            privilege: None,
            use_confirmed_until: None,
        };
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &admin).await,
            Err(AuthError::LoginAssuranceRequired)
        ));
        admin.privilege = Some(PrivilegedLease::VerifiedUntil(1));
        assert!(matches!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &admin).await,
            Err(AuthError::LoginAssuranceRequired)
        ));
        tx.rollback().await.unwrap();

        admin.privilege = Some(PrivilegedLease::VerifiedUntil(i64::from(u32::MAX)));
        let mut tx = pool.begin().await.unwrap();
        let (user, _) = provision_sso_account(&mut tx, &origin, "Sample Org", &admin)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        admin.privilege = None;
        admin.issued_at += 1;
        let proof = new_proof().unwrap();
        let mut tx = pool.begin().await.unwrap();
        let (returning, _) = provision_sso_account(&mut tx, &origin, "Sample Org", &admin)
            .await
            .unwrap();
        assert_eq!(user, returning);
        issue_session(&mut tx, &[1; 32], &admin, user, &proof)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let session = store::session(
            &pool,
            &origin,
            proof_hash(proof.expose_secret()).unwrap(),
            false,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(session.oidc_privileged_until.is_none());
        assert!(
            !store::oidc_role_is_current(&pool, &session, &admin.issuer, admin.issued_at, true)
                .await
                .unwrap()
        );
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    #[allow(
        clippy::too_many_lines,
        reason = "the scenario follows competing role observations on the same account"
    )]
    async fn provider_session_bootstrap_and_same_second_demotion(pool: PgPool) {
        sqlx::query(
            "UPDATE custody.sso_policy SET revision = 1, fingerprint = $1, registration = $1 WHERE singleton",
        )
        .bind(&[1_u8; 32][..])
        .execute(&pool)
        .await
        .unwrap();
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".into()),
            sso_only: true,
            ..Config::default()
        })
        .unwrap();
        let mut member = FederatedIdentity {
            issuer: "https://idp.example.test".into(),
            subject: "member".into(),
            display_name: Some("Member".into()),
            issued_at: 1,
            role: FederatedRole::Member,
            privilege: None,
            use_confirmed_until: None,
        };
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &member).await,
            Err(AuthError::BootstrapRoleRequired)
        ));
        tx.rollback().await.unwrap();

        let auditor = FederatedIdentity {
            issuer: member.issuer.clone(),
            subject: "admin".into(),
            display_name: Some("Auditor".into()),
            issued_at: 2,
            role: FederatedRole::Auditor,
            privilege: Some(PrivilegedLease::ProviderSession),
            use_confirmed_until: None,
        };
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &auditor).await,
            Err(AuthError::BootstrapRoleRequired)
        ));
        tx.rollback().await.unwrap();

        let mut admin = FederatedIdentity {
            issuer: member.issuer.clone(),
            subject: "admin".into(),
            display_name: Some("Administrator".into()),
            issued_at: 1,
            role: FederatedRole::Administrator,
            privilege: Some(PrivilegedLease::ProviderSession),
            use_confirmed_until: None,
        };
        let mut tx = pool.begin().await.unwrap();
        let (admin_user, organization) =
            provision_sso_account(&mut tx, &origin, "Sample Org", &admin)
                .await
                .unwrap();
        let proof = new_proof().unwrap();
        let admin_proof_hash = proof_hash(proof.expose_secret()).unwrap();
        let session_id = issue_session(&mut tx, &[1; 32], &admin, admin_user, &proof)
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

        let session = store::session(&pool, &origin, admin_proof_hash.clone(), false)
            .await
            .unwrap()
            .unwrap();
        assert!(!session.is_admin);
        assert_eq!(session.oidc_admin_issued_at, Some(admin.issued_at));
        assert!(
            store::oidc_role_is_current(&pool, &session, &admin.issuer, admin.issued_at, true)
                .await
                .unwrap()
        );

        admin.issued_at += 1;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE sinete_console")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &admin)
                .await
                .unwrap(),
            (admin_user, organization)
        );
        tx.commit().await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        let maintained = store::session(&mut *tx, &origin, admin_proof_hash, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(maintained.oidc_admin_issued_at, Some(admin.issued_at));
        assert_eq!(
            maintained.oidc_privileged_until,
            session.oidc_privileged_until
        );
        assert_eq!(maintained.expires_at, session.expires_at);
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        let (_, member_org) = provision_sso_account(&mut tx, &origin, "Sample Org", &member)
            .await
            .unwrap();
        assert_eq!(member_org, organization);
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        let (audit_user, audit_org) =
            provision_sso_account(&mut tx, &origin, "Sample Org", &auditor)
                .await
                .unwrap();
        assert_eq!((audit_user, audit_org), (admin_user, organization));
        let proof = new_proof().unwrap();
        let auditor_proof_hash = proof_hash(proof.expose_secret()).unwrap();
        issue_session(&mut tx, &[1; 32], &auditor, audit_user, &proof)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let audit_session = store::session(&pool, &origin, auditor_proof_hash, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            audit_session.oidc_auditor_issued_at,
            Some(auditor.issued_at)
        );
        assert!(audit_session.oidc_admin_issued_at.is_none());
        assert!(
            store::oidc_role_is_current(
                &pool,
                &audit_session,
                &auditor.issuer,
                auditor.issued_at,
                false
            )
            .await
            .unwrap()
        );
        assert!(
            !store::oidc_role_is_current(&pool, &maintained, &admin.issuer, admin.issued_at, true)
                .await
                .unwrap()
        );

        member.subject.clone_from(&admin.subject);
        member.issued_at = auditor.issued_at;
        let mut tx = pool.begin().await.unwrap();
        let (returning, _) = provision_sso_account(&mut tx, &origin, "Sample Org", &member)
            .await
            .unwrap();
        assert_eq!(returning, admin_user);
        tx.commit().await.unwrap();
        assert!(
            !store::oidc_role_is_current(
                &pool,
                &audit_session,
                &auditor.issuer,
                auditor.issued_at,
                false
            )
            .await
            .unwrap()
        );

        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &admin).await,
            Err(AuthError::Unauthorized)
        ));
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &auditor).await,
            Err(AuthError::Unauthorized)
        ));
        tx.rollback().await.unwrap();

        admin.issued_at += 1;
        let mut tx = pool.begin().await.unwrap();
        assert!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &admin)
                .await
                .is_ok()
        );
        tx.commit().await.unwrap();
        assert!(
            !store::oidc_role_is_current(
                &pool,
                &maintained,
                &admin.issuer,
                auditor.issued_at,
                true,
            )
            .await
            .unwrap()
        );
    }
}

#[cfg(all(test, sinete_db_tests))]
mod revocation_tests {
    #![allow(
        clippy::unwrap_used,
        reason = "fixture setup must fail the test on error"
    )]

    use sqlx::PgPool;

    use super::*;
    use crate::Config;

    const ISSUER: &str = "https://idp.example.test";
    const REGISTRATION: &[u8; 32] = &[1; 32];

    struct Account {
        identity: FederatedIdentity,
        user: Uuid,
        organization: Uuid,
        session: Uuid,
    }

    fn origin() -> Origin {
        Origin::from_config(&Config {
            origin: Some("https://console.example.test".into()),
            sso_only: true,
            ..Config::default()
        })
        .unwrap()
    }

    async fn account(pool: &PgPool, origin: &Origin, subject: &str) -> Account {
        let identity = FederatedIdentity {
            issuer: ISSUER.into(),
            subject: subject.into(),
            display_name: None,
            issued_at: 10,
            role: FederatedRole::Administrator,
            privilege: Some(PrivilegedLease::VerifiedUntil(i64::from(u32::MAX))),
            use_confirmed_until: None,
        };
        let mut tx = pool.begin().await.unwrap();
        let (user, organization) = provision_sso_account(&mut tx, origin, "Sample Org", &identity)
            .await
            .unwrap();
        let session = issue_session(
            &mut tx,
            REGISTRATION,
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

    async fn restrict(
        pool: &PgPool,
        origin: &Origin,
        initiator: Option<Uuid>,
        subject: &str,
        issued_at: i64,
        restriction: Restriction,
    ) -> bool {
        let mut tx = pool.begin().await.unwrap();
        let changed = record_restriction(
            &mut tx,
            origin,
            initiator,
            &VerifiedObservation {
                issuer: ISSUER.into(),
                subject: subject.into(),
                issued_at,
            },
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

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn signed_denial_revokes_only_its_linked_identity_and_wins_a_timestamp_tie(pool: PgPool) {
        let origin = origin();
        let mut primary = account(&pool, &origin, "subject-1").await;
        let other = account(&pool, &origin, "subject-2").await;
        let deny = Restriction::Admission;
        assert!(!restrict(&pool, &origin, Some(primary.user), "subject-2", 11, deny).await);
        assert!(!restrict(&pool, &origin, Some(primary.user), "subject-1", 9, deny).await);
        assert!(!restrict(&pool, &origin, None, "unknown-subject", 11, deny).await);
        assert!(can_administer_vault(&pool, &primary).await);
        assert!(can_administer_vault(&pool, &other).await);
        assert_eq!(recorded(&pool, "console.oidc.admission_revoked").await, 0);

        let mut tx = pool.begin().await.unwrap();
        let second = issue_session(
            &mut tx,
            REGISTRATION,
            &primary.identity,
            primary.user,
            &new_proof().unwrap(),
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.vault_a1_grants
                (proof_hash, organization_id, actor_user_id, actor_session_id,
                 actor_issuer, operation, label, expires_at)
             VALUES (decode(repeat('7f', 32), 'hex'), $1, $2, $3, $4,
                     'create', 'Test fixture', clock_timestamp() + interval '60 seconds')",
        )
        .bind(primary.organization)
        .bind(primary.user)
        .bind(second)
        .bind(ISSUER)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // A Login observation can revoke the same linked identity without a
        // current cookie. The denial also wins at the previously seen iat.
        assert!(restrict(&pool, &origin, None, "subject-1", 10, deny).await);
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

        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, &origin, "Sample Org", &primary.identity).await,
            Err(AuthError::Unauthorized)
        ));
        tx.rollback().await.unwrap();
        primary.identity.issued_at = 11;
        let mut tx = pool.begin().await.unwrap();
        let (restored, _) =
            provision_sso_account(&mut tx, &origin, "Sample Org", &primary.identity)
                .await
                .unwrap();
        assert_eq!(restored, primary.user);
        let restored_session = issue_session(
            &mut tx,
            REGISTRATION,
            &primary.identity,
            restored,
            &new_proof().unwrap(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        assert!(restrict(&pool, &origin, Some(primary.user), "subject-1", 12, deny).await);
        assert!(!has_session(&pool, restored_session).await);
        assert!(has_session(&pool, other.session).await);
        assert_eq!(recorded(&pool, "console.oidc.admission_revoked").await, 2);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn insufficient_assurance_only_reduces_observed_roles_and_preserves_basic_session(
        pool: PgPool,
    ) {
        let origin = origin();
        let primary = account(&pool, &origin, "subject-1").await;
        let initiator = Some(primary.user);
        let admin = Restriction::Role(FederatedRole::Administrator);
        let auditor = Restriction::Role(FederatedRole::Auditor);
        let member = Restriction::Role(FederatedRole::Member);
        assert!(!restrict(&pool, &origin, initiator, "subject-1", 12, admin).await);
        assert!(!restrict(&pool, &origin, initiator, "subject-1", 9, member).await);
        assert!(
            !restrict(
                &pool,
                &origin,
                Some(Uuid::now_v7()),
                "subject-1",
                11,
                member
            )
            .await
        );
        assert!(can_administer_vault(&pool, &primary).await);

        assert!(restrict(&pool, &origin, initiator, "subject-1", 11, auditor).await);
        assert!(!restrict(&pool, &origin, initiator, "subject-1", 12, auditor).await);
        assert!(!restrict(&pool, &origin, initiator, "subject-1", 13, admin).await);
        assert!(!can_administer_vault(&pool, &primary).await);
        assert!(has_session(&pool, primary.session).await);
        let observation: (Option<i64>, bool, bool, bool) = sqlx::query_as(
            "SELECT last_oidc_issued_at, last_oidc_admitted, last_oidc_admin, last_oidc_auditor
             FROM custody.console_oidc_links WHERE issuer = $1 AND subject = 'subject-1'",
        )
        .bind(ISSUER)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(observation, (Some(11), true, false, true));
        assert_eq!(recorded(&pool, "console.oidc.role_reduced").await, 1);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn later_demotion_applies_after_a_concurrent_confirmation_rotates_the_session(
        pool: PgPool,
    ) {
        let origin = origin();
        let mut account = account(&pool, &origin, "subject-1").await;
        let original_session = account.session;
        let initiating_user = account.user;
        account.identity.issued_at = 20;

        // Both callbacks captured the same initiating user before contacting
        // the provider. The administrator response completes first.
        let mut tx = pool.begin().await.unwrap();
        let (replacement, _) = rotate_session(
            &mut tx,
            &origin,
            REGISTRATION,
            original_session,
            &account.identity,
            &new_proof().unwrap(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        account.session = replacement;
        assert!(can_administer_vault(&pool, &account).await);

        let member = FederatedIdentity {
            issuer: ISSUER.into(),
            subject: "subject-1".into(),
            issued_at: 20,
            display_name: None,
            role: FederatedRole::Member,
            privilege: None,
            use_confirmed_until: None,
        };
        // A stale result for the browser request cannot supply an observation.
        assert!(member.recent_observation(26).is_none());
        let observation = member.recent_observation(20).unwrap();
        let demotion = Restriction::Role(member.role);
        assert!(
            persist_restriction(
                &pool,
                &origin,
                REGISTRATION,
                Some(initiating_user),
                &observation,
                demotion,
            )
            .await
            .unwrap()
        );
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            rotate_session(
                &mut tx,
                &origin,
                REGISTRATION,
                original_session,
                &member,
                &new_proof().unwrap(),
            )
            .await,
            Err(AuthError::Unauthorized)
        ));
        tx.rollback().await.unwrap();
        assert!(has_session(&pool, replacement).await);
        assert!(!can_administer_vault(&pool, &account).await);
        assert!(
            !persist_restriction(
                &pool,
                &origin,
                REGISTRATION,
                Some(initiating_user),
                &observation,
                demotion,
            )
            .await
            .unwrap()
        );
        assert_eq!(recorded(&pool, "console.oidc.role_reduced").await, 1);
    }
}
