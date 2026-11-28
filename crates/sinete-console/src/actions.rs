//! State-changing actions behind sign-in: the account's factors, proposals
//! (rule changes, certificate imports, access to recorded content), their
//! approval with a passkey over the change, and applying them.
//!
//! The CSRF layer has already checked the token and the origin of every
//! request that reaches these handlers.

use std::time::{Duration, SystemTime};

use axum::Form;
use axum::extract::{FromRequest, Multipart, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sinete_core::policy::PolicyEngine;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::app::AppState;
use crate::approvals::{
    ApproveOutcome, DiffKind, DiffLine, NewProposal, ProposalKind, ProposalStatus, SignedApproval,
};
use crate::auth::StoredPasskey;
use crate::auth::webauthn::{self, Challenge, RegistrationResponse, b64, unb64};
use crate::changes::{self, Change};
use crate::html::{self, Nav};
use crate::login::{AssertionForm, verify_passkey};
use crate::pages::{Ctx, ctx, fetch, not_found};
use crate::routes::{
    CurrentSession, issue_challenge, passkey_form, redirect, take_challenge, with_cookie,
};
use crate::session::{ChallengePurpose, clear_cookie};
use crate::store::{hex, sha256};
use crate::vault::VaultError;
use crate::{audit, text};

/// Factor changes need a session this young (a recent sign-in).
pub(crate) const FRESH_SESSION: Duration = Duration::from_mins(15);

fn fresh(ctx: &Ctx) -> bool {
    SystemTime::now()
        .duration_since(ctx.session.created_at)
        .is_ok_and(|age| age <= FRESH_SESSION)
}

fn notice(
    ctx: &Ctx,
    status: StatusCode,
    nav: Nav,
    title: &str,
    message: &str,
    back: &str,
) -> Response {
    (
        status,
        html::actions::notice(&ctx.chrome(), nav, title, message, back),
    )
        .into_response()
}

fn forbidden(ctx: &Ctx, nav: Nav, back: &str) -> Response {
    notice(
        ctx,
        StatusCode::FORBIDDEN,
        nav,
        text::ADMIN_ONLY_TITLE,
        text::ADMIN_ONLY_TEXT,
        back,
    )
}

// ----- account ---------------------------------------------------------------

/// `GET /account`: passkeys and TOTP of the signed-in user.
pub(crate) async fn account(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    let mut ctx = ctx!(app, session, headers);
    let services = app.services();
    let passkeys = fetch!(services.passkeys.for_user(&ctx.user.id));
    let totp = fetch!(services.second_factor.totp_status(&ctx.user.id));
    let challenge = fetch!(issue_challenge(
        &app,
        &mut ctx.session,
        ChallengePurpose::Register
    ));
    let exclude: Vec<String> = passkeys.iter().map(|p| b64(&p.credential_id)).collect();
    let form = passkey_form(&app, &challenge, exclude);
    let view = html::account::AccountView {
        passkeys: &passkeys,
        totp,
        register: &form,
        user_handle: b64(&ctx.user.webauthn_handle),
        rp_name: &app.rp().name,
        fresh: fresh(&ctx),
    };
    html::account::page(&ctx.chrome(), &view).into_response()
}

/// Body of `POST /account/passkeys`.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct RegisterForm {
    client_data_json: String,
    attestation_object: String,
    #[serde(default)]
    label: String,
}

/// `POST /account/passkeys`: registers a passkey.
pub(crate) async fn register_passkey(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> Response {
    let mut ctx = ctx!(app, session, headers);
    let challenge = fetch!(take_challenge(
        &app,
        &mut ctx.session,
        ChallengePurpose::Register
    ));
    if !fresh(&ctx) {
        return notice(
            &ctx,
            StatusCode::FORBIDDEN,
            Nav::Account,
            text::STALE_TITLE,
            text::STALE_TEXT,
            "/account",
        );
    }
    let response = match (
        unb64(&form.client_data_json),
        unb64(&form.attestation_object),
    ) {
        (Ok(client_data_json), Ok(attestation_object))
            if client_data_json.len() < 8192 && attestation_object.len() < 16384 =>
        {
            RegistrationResponse {
                client_data_json,
                attestation_object,
            }
        }
        _ => {
            return notice(
                &ctx,
                StatusCode::BAD_REQUEST,
                Nav::Account,
                text::PASSKEY_FAILED_TITLE,
                text::PASSKEY_FAILED_TEXT,
                "/account",
            );
        }
    };
    let verified = challenge
        .ok_or(webauthn::WebauthnError::ClientData)
        .and_then(|c| webauthn::verify_registration(app.rp(), &c, &response));
    let credential = match verified {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(reason = %e, "passkey registration refused");
            return notice(
                &ctx,
                StatusCode::BAD_REQUEST,
                Nav::Account,
                text::PASSKEY_FAILED_TITLE,
                text::PASSKEY_FAILED_TEXT,
                "/account",
            );
        }
    };
    let label: String = form.label.trim().chars().take(100).collect();
    let label = if label.is_empty() {
        text::PASSKEY_DEFAULT_LABEL.to_owned()
    } else {
        label
    };
    let event = audit::change(&ctx.user.id, "passkey-registered")
        .with("credential", hex(&sha256(&credential.id)));
    let passkey = StoredPasskey {
        credential_id: credential.id,
        user: ctx.user.id.clone(),
        cose_key: credential.cose_key,
        public_key: credential.public_key.to_vec(),
        sign_count: credential.sign_count,
        aaguid: credential.aaguid,
        label,
        created_at: OffsetDateTime::now_utc(),
        last_used_at: None,
    };
    fetch!(app.services().passkeys.register(passkey, event));
    redirect(&headers, "/account")
}

/// `POST /account/totp`: issues a TOTP secret and shows it once.
pub(crate) async fn start_totp(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    let ctx = ctx!(app, session, headers);
    if !fresh(&ctx) {
        return notice(
            &ctx,
            StatusCode::FORBIDDEN,
            Nav::Account,
            text::STALE_TITLE,
            text::STALE_TEXT,
            "/account",
        );
    }
    let Some(secret) = fetch!(app.services().second_factor.start_totp(&ctx.user.id)) else {
        return notice(
            &ctx,
            StatusCode::CONFLICT,
            Nav::Account,
            text::TOTP_EXISTS_TITLE,
            text::TOTP_EXISTS_TEXT,
            "/account",
        );
    };
    let b32 = secret.to_base32();
    let uri = secret.otpauth_uri(&app.rp().name, &ctx.user.email);
    html::account::totp_enroll(
        &ctx.chrome(),
        b32.expose_secret(),
        uri.expose_secret(),
        None,
    )
    .into_response()
}

/// Body of `POST /account/totp/confirm`.
#[derive(Deserialize)]
pub(crate) struct CodeForm {
    code: SecretString,
}

/// `POST /account/totp/confirm`: activates the pending secret.
pub(crate) async fn confirm_totp(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let event = audit::change(&ctx.user.id, "totp-enrolled");
    let ok = form.code.expose_secret().len() <= 16
        && fetch!(
            app.services()
                .second_factor
                .confirm_totp(&ctx.user.id, &form.code, event)
        );
    if ok {
        redirect(&headers, "/account")
    } else {
        notice(
            &ctx,
            StatusCode::BAD_REQUEST,
            Nav::Account,
            text::TOTP_FAILED_TITLE,
            text::TOTP_FAILED_TEXT,
            "/account",
        )
    }
}

/// `POST /account/sessions/revoke`: signs the user out everywhere.
pub(crate) async fn revoke_sessions(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    let ctx = ctx!(app, session, headers);
    fetch!(app.services().sessions.remove_for_user(&ctx.user.id));
    with_cookie(clear_cookie(), redirect(&headers, "/login"))
}

// ----- proposals ---------------------------------------------------------------

fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

/// A line diff: common prefix and suffix as context, the middle as removed
/// and added lines.
fn diff(old: &str, new: &str) -> Vec<DiffLine> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let line = |kind, text: &&str| DiffLine {
        kind,
        text: (*text).to_owned(),
    };
    let mut out: Vec<DiffLine> = a[..prefix]
        .iter()
        .map(|t| line(DiffKind::Context, t))
        .collect();
    out.extend(
        a[prefix..a.len() - suffix]
            .iter()
            .map(|t| line(DiffKind::Removed, t)),
    );
    out.extend(
        b[prefix..b.len() - suffix]
            .iter()
            .map(|t| line(DiffKind::Added, t)),
    );
    out.extend(
        a[a.len() - suffix..]
            .iter()
            .map(|t| line(DiffKind::Context, t)),
    );
    out
}

async fn store_proposal(
    app: &AppState,
    ctx: &Ctx,
    p: NewProposal,
) -> Result<(), crate::store::StoreError> {
    let hash = sha256(&p.change);
    let event = audit::proposal(&ctx.user.id, "proposed", &p.id, p.kind.as_str(), &hash);
    app.services().approvals.propose(p, event).await
}

/// Body of the rule proposal forms.
#[derive(Deserialize)]
pub(crate) struct RuleForm {
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    cedar: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

const MAX_CEDAR: usize = 32 * 1024;

fn valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && id.as_bytes()[0].is_ascii_alphanumeric()
}

async fn propose_rule_inner(
    app: &AppState,
    ctx: Ctx,
    headers: &HeaderMap,
    existing: Option<String>,
    form: RuleForm,
) -> Response {
    if !ctx.user.admin {
        return forbidden(&ctx, Nav::Rules, "/rules");
    }
    let book = &app.services().rules;
    let current = match &existing {
        Some(id) => match fetch!(book.get(id)) {
            Some(r) => Some(r),
            None => return not_found(),
        },
        None => None,
    };
    let rule_id = existing
        .clone()
        .or(form.rule_id.map(|s| s.trim().to_owned()));
    let Some(cedar) = form.cedar else {
        // First step: the editor, prefilled with the current text.
        let cedar = current
            .as_ref()
            .map(|r| r.cedar.clone())
            .unwrap_or_default();
        return html::actions::rule_editor(&ctx.chrome(), existing.as_deref(), &cedar, None)
            .into_response();
    };
    let error = if cedar.len() > MAX_CEDAR || cedar.trim().is_empty() {
        Some(text::RULE_NOT_VALID)
    } else if !rule_id.as_deref().is_some_and(valid_rule_id) {
        Some(text::RULE_ID_INVALID)
    } else if PolicyEngine::new(&cedar).is_err() {
        Some(text::RULE_NOT_VALID)
    } else {
        None
    };
    let Some(rule_id) = rule_id.filter(|_| error.is_none()) else {
        return (
            StatusCode::BAD_REQUEST,
            html::actions::rule_editor(&ctx.chrome(), existing.as_deref(), &cedar, error),
        )
            .into_response();
    };
    let id = new_id();
    let base = current.as_ref().map_or(0, |r| r.version);
    let change = Change::new(changes::RULE_SET, &id, ctx.user.id.as_str())
        .with("rule_id", rule_id.as_bytes())
        .with("cedar", cedar.as_bytes())
        .with("base_version", base.to_string().as_bytes())
        .canonical_bytes();
    let old = current.as_ref().map_or("", |r| r.cedar.as_str());
    let note: Option<String> = form
        .note
        .map(|n| n.trim().chars().take(300).collect())
        .filter(|n: &String| !n.is_empty());
    let title = note
        .clone()
        .unwrap_or_else(|| text::rule_proposal_title(&rule_id));
    let target = Some(match &current {
        Some(r) => format!("{} v{} → v{}", r.id, r.version, r.version + 1),
        None => format!("{rule_id} v1"),
    });
    let proposal = NewProposal {
        id,
        kind: ProposalKind::RuleChange,
        title,
        target,
        subject: None,
        diff: diff(old, &cedar),
        impact: Vec::new(),
        proposed_by: ctx.user.id.clone(),
        required: app.limits().approval_quorum,
        change,
        secret: false,
        grant: None,
    };
    fetch!(store_proposal(app, &ctx, proposal));
    redirect(headers, "/approvals")
}

/// `POST /rules/new`: the editor, or a proposal for a new rule.
pub(crate) async fn propose_rule(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<RuleForm>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    propose_rule_inner(&app, ctx, &headers, None, form).await
}

/// `POST /rules/{id}/proposals`: the editor, or a proposal to change rule
/// `id`.
pub(crate) async fn propose_rule_change(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<RuleForm>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    propose_rule_inner(
        &app,
        ctx,
        &headers,
        Some(id),
        RuleForm {
            rule_id: None,
            ..form
        },
    )
    .await
}

/// `POST /certificates/import`: without a file, the upload form; with a
/// `multipart/form-data` body (`pfx`, `password`), a proposal that the vault
/// applies once approved. The `.pfx` and its password are sealed with the
/// KEK at rest and never parsed here: the console holds no keys.
pub(crate) async fn import_certificate(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    req: Request,
) -> Response {
    let ctx = ctx!(app, session, headers);
    if !ctx.user.admin {
        return forbidden(&ctx, Nav::Certificates, "/certificates");
    }
    let multipart = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("multipart/form-data"));
    if !multipart {
        return html::actions::import_form(&ctx.chrome(), app.limits().max_pfx_bytes)
            .into_response();
    }
    let fail = |msg: &'static str| {
        (StatusCode::BAD_REQUEST, html::actions::import_result(msg)).into_response()
    };
    let Ok(mut parts) = Multipart::from_request(req, &app).await else {
        return fail(text::IMPORT_INVALID);
    };
    let max = app.limits().max_pfx_bytes;
    let mut pfx: Option<Zeroizing<Vec<u8>>> = None;
    let mut file_name = String::new();
    let mut password: Option<SecretString> = None;
    loop {
        let field = match parts.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return fail(text::IMPORT_TOO_LARGE),
        };
        match field.name() {
            Some("pfx") => {
                file_name = field
                    .file_name()
                    .unwrap_or("certificado.pfx")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(120)
                    .collect();
                let Ok(bytes) = field.bytes().await else {
                    return fail(text::IMPORT_TOO_LARGE);
                };
                if bytes.len() > max {
                    return fail(text::IMPORT_TOO_LARGE);
                }
                pfx = Some(Zeroizing::new(bytes.to_vec()));
            }
            Some("password") => {
                let Ok(value) = field.text().await else {
                    return fail(text::IMPORT_INVALID);
                };
                if value.len() > 1024 {
                    return fail(text::IMPORT_INVALID);
                }
                password = Some(SecretString::from(value));
            }
            // `_csrf` and anything else is ignored (CSRF came in the header).
            _ => {}
        }
    }
    let (Some(pfx), Some(password)) = (pfx.filter(|p| !p.is_empty()), password) else {
        return fail(text::IMPORT_INVALID);
    };
    let id = new_id();
    let digest = hex(&sha256(&pfx));
    let change = Change::new(changes::CERTIFICATE_IMPORT, &id, ctx.user.id.as_str())
        .with("pfx", &pfx)
        .with("password", password.expose_secret().as_bytes())
        .with("file_name", file_name.as_bytes())
        .canonical_bytes();
    let proposal = NewProposal {
        id,
        kind: ProposalKind::Certificate,
        title: text::import_title(&file_name),
        target: Some(file_name.clone()),
        subject: None,
        diff: Vec::new(),
        impact: vec![
            (text::IMPORT_FILE.to_owned(), file_name),
            (text::IMPORT_SIZE.to_owned(), text::bytes(pfx.len() as u64)),
            ("SHA-256".to_owned(), text::short_hash(&digest)),
        ],
        proposed_by: ctx.user.id.clone(),
        required: app.limits().approval_quorum,
        change,
        secret: true,
        grant: None,
    };
    fetch!(store_proposal(&app, &ctx, proposal));
    redirect(&headers, "/approvals")
}

// ----- recorded content ------------------------------------------------------------

async fn content_access(
    app: &AppState,
    ctx: Ctx,
    headers: &HeaderMap,
    nav: Nav,
    back: String,
    target: String,
    label: String,
) -> Response {
    let services = app.services();
    match fetch!(services.approvals.grant(&ctx.user.id, &target)) {
        Some(g) if g.active => {
            let event = audit::content(&ctx.user.id, "opened", &target, &g.id);
            if fetch!(services.approvals.open_grant(&g.id, &ctx.user.id, event)) {
                return html::actions::content_opened(&ctx.chrome(), nav, &label, &back)
                    .into_response();
            }
            notice(
                &ctx,
                StatusCode::FORBIDDEN,
                nav,
                text::ACCESS_EXPIRED_TITLE,
                text::ACCESS_EXPIRED_TEXT,
                &back,
            )
        }
        Some(g) if matches!(g.status, ProposalStatus::Pending | ProposalStatus::Quorum) => notice(
            &ctx,
            StatusCode::ACCEPTED,
            nav,
            text::ACCESS_WAITING_TITLE,
            text::ACCESS_WAITING_TEXT,
            &back,
        ),
        _ => {
            let id = new_id();
            let valid = app.limits().content_access_secs;
            let change = Change::new(changes::CONTENT_ACCESS, &id, ctx.user.id.as_str())
                .with("grantee", ctx.user.id.as_str().as_bytes())
                .with("target", target.as_bytes())
                .with("valid_secs", valid.to_string().as_bytes())
                .canonical_bytes();
            let proposal = NewProposal {
                id,
                kind: ProposalKind::AccessGrant,
                title: text::access_title(&label),
                target: Some(target.clone()),
                subject: Some(ctx.user.display_name.clone()),
                diff: Vec::new(),
                impact: vec![(
                    text::ACCESS_VALID.to_owned(),
                    text::duration(i64::try_from(valid / 60).unwrap_or(0)),
                )],
                proposed_by: ctx.user.id.clone(),
                required: app.limits().content_access_quorum,
                change,
                secret: false,
                grant: Some((ctx.user.id.clone(), target)),
            };
            fetch!(store_proposal(app, &ctx, proposal));
            let _ = headers;
            notice(
                &ctx,
                StatusCode::ACCEPTED,
                nav,
                text::ACCESS_REQUESTED_TITLE,
                text::ACCESS_REQUESTED_TEXT,
                &back,
            )
        }
    }
}

/// `POST /history/{event}/content`: asks for, or opens, the content
/// recorded with an event.
pub(crate) async fn history_content(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(event): Path<String>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let Some(detail) = fetch!(app.services().history.event(&event, None)) else {
        return not_found();
    };
    if detail.file.is_none() {
        return not_found();
    }
    let back = format!("/history/{}", detail.entry.id);
    content_access(
        &app,
        ctx,
        &headers,
        Nav::History,
        back,
        format!("event:{}", detail.entry.id),
        detail.summary,
    )
    .await
}

/// `POST /sessions/{id}/requests/{request}/access`: asks for, or opens, the
/// body of a recorded request.
pub(crate) async fn request_content(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path((id, request)): Path<(String, String)>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let Some(recorded) = fetch!(app.services().archive.get(&id)) else {
        return not_found();
    };
    let Some(payload) = recorded
        .requests
        .iter()
        .find(|r| r.id == request)
        .and_then(|r| r.payload.clone())
    else {
        return not_found();
    };
    let back = format!("/sessions/{}?request={}", recorded.id, request);
    let target = format!("session:{}/{}", recorded.id, request);
    content_access(
        &app,
        ctx,
        &headers,
        Nav::Sessions,
        back,
        target,
        payload.name,
    )
    .await
}

// ----- approvals -------------------------------------------------------------------

/// Applies a proposal whose quorum is met: through the vault, or (access
/// grants) in the console. Failures are stored on the proposal and shown.
async fn apply_proposal(
    app: &AppState,
    ctx: &Ctx,
    id: &str,
) -> Result<Option<String>, crate::store::StoreError> {
    let services = app.services();
    let Some(p) = services.approvals.get(id).await? else {
        return Ok(Some(text::APPLY_NOT_READY.to_owned()));
    };
    if p.status != ProposalStatus::Quorum {
        return Ok(Some(text::APPLY_NOT_READY.to_owned()));
    }
    let Some(change) = services.approvals.change(id).await? else {
        return Ok(Some(text::APPLY_NOT_READY.to_owned()));
    };
    if sha256(&change) != p.change_sha256 {
        services
            .approvals
            .mark_failed(id, "stored change does not match its hash")
            .await?;
        return Ok(Some(text::APPLY_FAILED.to_owned()));
    }
    let event = audit::proposal(
        &ctx.user.id,
        "applied",
        id,
        p.kind.as_str(),
        &p.change_sha256,
    );
    if p.kind.applied_by_vault() {
        let signatures = services.approvals.signatures(id).await?;
        match services
            .vault
            .apply_signed_change(change.to_vec(), signatures)
            .await
        {
            Ok(applied) => {
                services
                    .approvals
                    .mark_applied(
                        id,
                        Some((applied.policy_version, applied.ledger_seq)),
                        None,
                        Some(event.with("vault_seq", applied.ledger_seq.to_string())),
                    )
                    .await?;
                Ok(None)
            }
            Err(e) => {
                tracing::warn!(error = %e, "vault did not apply a change");
                let message = match &e {
                    VaultError::Unavailable(_) => text::APPLY_UNAVAILABLE,
                    VaultError::Rejected(_) => text::APPLY_REJECTED,
                };
                services.approvals.mark_failed(id, &e.to_string()).await?;
                Ok(Some(message.to_owned()))
            }
        }
    } else {
        let secs = i64::try_from(app.limits().content_access_secs).unwrap_or(3600);
        let until = OffsetDateTime::now_utc() + time::Duration::seconds(secs);
        services
            .approvals
            .mark_applied(id, None, Some(until), Some(event))
            .await?;
        Ok(None)
    }
}

/// `POST /approvals/{id}/approve`: a passkey assertion whose challenge is
/// the SHA-256 of the change. Applies the change when the quorum is met.
pub(crate) async fn approve(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<AssertionForm>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    if !ctx.user.admin {
        return forbidden(&ctx, Nav::Approvals, "/approvals");
    }
    let services = app.services();
    let Some(p) = fetch!(services.approvals.get(&id)) else {
        return not_found();
    };
    if !p.can_approve(&ctx.user.id) {
        return notice(
            &ctx,
            StatusCode::CONFLICT,
            Nav::Approvals,
            text::APPROVE_NOT_ALLOWED_TITLE,
            text::APPROVE_NOT_ALLOWED_TEXT,
            "/approvals",
        );
    }
    let challenge = Challenge(p.change_sha256);
    let verified = match form.decode() {
        Ok(assertion) => fetch!(verify_passkey(
            &app,
            &challenge,
            &assertion,
            Some(&ctx.user.id)
        ))
        .map(|_| assertion),
        Err(_) => None,
    };
    let Some(assertion) = verified else {
        return notice(
            &ctx,
            StatusCode::BAD_REQUEST,
            Nav::Approvals,
            text::PASSKEY_FAILED_TITLE,
            text::PASSKEY_FAILED_TEXT,
            "/approvals",
        );
    };
    let event = audit::proposal(
        &ctx.user.id,
        "approved",
        &id,
        p.kind.as_str(),
        &p.change_sha256,
    );
    let approval = SignedApproval {
        approver: ctx.user.id.clone(),
        assertion,
    };
    match fetch!(services.approvals.approve(&id, approval, event)) {
        ApproveOutcome::Refused => notice(
            &ctx,
            StatusCode::CONFLICT,
            Nav::Approvals,
            text::APPROVE_NOT_ALLOWED_TITLE,
            text::APPROVE_NOT_ALLOWED_TEXT,
            "/approvals",
        ),
        ApproveOutcome::Recorded => redirect(&headers, "/approvals"),
        ApproveOutcome::QuorumMet => match fetch!(apply_proposal(&app, &ctx, &id)) {
            None => redirect(&headers, "/approvals"),
            Some(message) => notice(
                &ctx,
                StatusCode::BAD_GATEWAY,
                Nav::Approvals,
                text::APPLY_FAILED_TITLE,
                &message,
                "/approvals",
            ),
        },
    }
}

/// `POST /approvals/{id}/apply`: retries applying a proposal whose quorum
/// is met.
pub(crate) async fn apply(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    if !ctx.user.admin {
        return forbidden(&ctx, Nav::Approvals, "/approvals");
    }
    match fetch!(apply_proposal(&app, &ctx, &id)) {
        None => redirect(&headers, "/approvals"),
        Some(message) => notice(
            &ctx,
            StatusCode::BAD_GATEWAY,
            Nav::Approvals,
            text::APPLY_FAILED_TITLE,
            &message,
            "/approvals",
        ),
    }
}

/// `POST /approvals/{id}/refuse`: an administrator, or the proposer
/// withdrawing it, refuses an open proposal.
pub(crate) async fn refuse(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let services = app.services();
    let Some(p) = fetch!(services.approvals.get(&id)) else {
        return not_found();
    };
    if !ctx.user.admin && p.proposed_by != ctx.user.id {
        return forbidden(&ctx, Nav::Approvals, "/approvals");
    }
    let event = audit::proposal(
        &ctx.user.id,
        "refused",
        &id,
        p.kind.as_str(),
        &p.change_sha256,
    );
    if fetch!(services.approvals.refuse(&id, &ctx.user.id, event)) {
        redirect(&headers, "/approvals")
    } else {
        notice(
            &ctx,
            StatusCode::CONFLICT,
            Nav::Approvals,
            text::APPROVE_NOT_ALLOWED_TITLE,
            text::APPROVE_NOT_ALLOWED_TEXT,
            "/approvals",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_diff() {
        let d = diff("a\nb\nc\n", "a\nx\nc\n");
        let shape: Vec<(DiffKind, &str)> = d.iter().map(|l| (l.kind, l.text.as_str())).collect();
        assert_eq!(
            shape,
            [
                (DiffKind::Context, "a"),
                (DiffKind::Removed, "b"),
                (DiffKind::Added, "x"),
                (DiffKind::Context, "c")
            ]
        );
        assert_eq!(diff("", "a").len(), 1);
        assert_eq!(diff("a\na", "a").len(), 2);
    }

    #[test]
    fn rule_ids() {
        assert!(valid_rule_id("fiscal-carteira-a"));
        assert!(!valid_rule_id("-x"));
        assert!(!valid_rule_id("Fiscal"));
        assert!(!valid_rule_id(""));
    }
}
