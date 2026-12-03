//! Handlers of the console pages behind sign-in.
//!
//! Every handler starts with [`signed_in`], which sends anyone without an
//! authenticated session to the login. The few actions not implemented yet
//! (export, renew, notify) post (with CSRF) to [`stub`] handlers that answer
//! 501 and change nothing; the others are in [`crate::actions`].

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use maud::Markup;
use serde::Deserialize;
use time::OffsetDateTime;

use crate::app::{AppError, AppState};
use crate::auth::{UserId, UserRecord};
use crate::history::{HistoryFilter, HistoryQuery};
use crate::html::certificates::CertFilter;
use crate::html::{self, Chrome, Nav};
use crate::overview::Shell;
use crate::routes::{CurrentSession, require_user, wants_fragment};
use crate::session::Session;
use crate::{audit, downloads as release_catalog};

/// Entries shown in "Agora há pouco" on the overview.
const RECENT_ITEMS: usize = 4;

/// What every console page needs about the request.
pub(crate) struct Ctx {
    pub(crate) session: Session,
    pub(crate) user: UserRecord,
    pub(crate) shell: Shell,
    pub(crate) pending: usize,
}

impl Ctx {
    pub(crate) fn chrome(&self) -> Chrome<'_> {
        Chrome {
            csrf: &self.session.csrf,
            user_name: &self.user.display_name,
            user_email: &self.user.email,
            shell: &self.shell,
            pending_approvals: self.pending,
        }
    }

    fn user_id(&self) -> &UserId {
        &self.user.id
    }
}

/// The signed-in user and the page chrome, or the response to send instead
/// (a redirect to the login, or an error).
pub(crate) async fn signed_in(
    app: &AppState,
    session: CurrentSession,
    headers: &HeaderMap,
) -> Result<Ctx, Box<Response>> {
    let (session, user) = require_user(app, session, headers).await?;
    let services = app.services();
    let shell = services.overview.shell().await.map_err(boxed_internal)?;
    let pending = services
        .approvals
        .pending()
        .await
        .map_err(boxed_internal)?
        .len();
    Ok(Ctx {
        session,
        user,
        shell,
        pending,
    })
}

pub(crate) fn internal(e: impl Into<AppError>) -> Response {
    e.into().into_response()
}

fn boxed_internal(e: crate::store::StoreError) -> Box<Response> {
    Box::new(internal(e))
}

/// A full page or an htmx fragment; caches must key on the htmx headers.
pub(crate) fn vary(body: Markup) -> Response {
    (
        [(
            header::VARY,
            HeaderValue::from_static("HX-Request, HX-History-Restore-Request"),
        )],
        body,
    )
        .into_response()
}

pub(crate) fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        html::error(crate::text::NOT_FOUND_TITLE, crate::text::NOT_FOUND_TEXT),
    )
        .into_response()
}

macro_rules! ctx {
    ($app:expr, $session:expr, $headers:expr) => {
        match $crate::pages::signed_in(&$app, $session, &$headers).await {
            Ok(ctx) => ctx,
            Err(res) => return *res,
        }
    };
}

macro_rules! fetch {
    ($e:expr) => {
        match $e.await {
            Ok(v) => v,
            Err(e) => return $crate::pages::internal(e),
        }
    };
}

pub(crate) use {ctx, fetch};

/// The audit event of a history search.
fn search_event(
    user: &crate::auth::UserId,
    filter: &HistoryFilter,
) -> sinete_core::audit::AuditEvent {
    let mut e = audit::history(user).with("period", filter.period.slug());
    if !filter.text.is_empty() {
        e = e.with("query", filter.text.clone());
    }
    if let Some(a) = filter.action {
        e = e.with("action", a.slug());
    }
    if let Some(o) = filter.outcome {
        e = e.with("outcome", o.slug());
    }
    e
}

/// `GET /`: the overview.
pub(crate) async fn overview(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let services = app.services();
    let overview = fetch!(services.overview.overview());
    let filter = HistoryFilter::default();
    let mut recent = fetch!(services.history.search(&filter, None));
    recent.truncate(RECENT_ITEMS);
    recent.reverse();
    html::overview::page(&ctx.chrome(), &overview, &recent).into_response()
}

/// `GET /downloads`: desktop client installer availability.
pub(crate) async fn downloads(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let catalog = release_catalog::read_catalog(app.release_cache()).await;
    html::downloads::page(&ctx.chrome(), catalog.as_ref()).into_response()
}

/// Delivers the currently listed asset after authenticating the session and
/// verifying the cached file against the release digest and size.
pub(crate) async fn download_asset(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path((platform, sha256)): Path<(String, String)>,
) -> Response {
    if let Err(response) = require_user(&app, session, &headers).await {
        return *response;
    }
    release_catalog::open_asset(app.release_cache(), &platform, sha256)
        .await
        .unwrap_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                html::error(
                    crate::text::NOT_FOUND_TITLE,
                    crate::text::DOWNLOADS_ASSET_MISSING,
                ),
            )
                .into_response()
        })
}

async fn history_view(
    app: &AppState,
    session: CurrentSession,
    headers: &HeaderMap,
    query: HistoryQuery,
    event: Option<&str>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let services = app.services();
    let now = OffsetDateTime::now_utc();
    let detail = match event {
        Some(id) => match fetch!(services.history.event(
            id,
            Some(audit::history(ctx.user_id()).with("event", id.to_owned()))
        )) {
            Some(d) => Some(d),
            None => return not_found(),
        },
        None => None,
    };
    if event.is_some() && wants_fragment(headers) {
        return vary(html::history::detail(&ctx.session.csrf, detail.as_ref()));
    }
    let filter = HistoryFilter::from_query(query, now);
    let entries = fetch!(
        services
            .history
            .search(&filter, Some(search_event(ctx.user_id(), &filter)))
    );
    let selected = detail.as_ref().map(|d| d.entry.id.as_str());
    if wants_fragment(headers) {
        return vary(html::history::rows(&entries, selected, now));
    }
    vary(html::history::page(
        &ctx.chrome(),
        &filter,
        &entries,
        detail.as_ref(),
        now,
    ))
}

/// `GET /history`: the full page, or only the table rows for htmx.
pub(crate) async fn history(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> Response {
    history_view(&app, session, &headers, query, None).await
}

/// `GET /history/{event}`: the page with the event open, or only the detail
/// panel for htmx.
pub(crate) async fn history_event(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(event): Path<String>,
    Query(query): Query<HistoryQuery>,
) -> Response {
    history_view(&app, session, &headers, query, Some(&event)).await
}

/// `GET /sessions`.
pub(crate) async fn sessions(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let list = fetch!(app.services().archive.recent());
    html::replay::list(&ctx.chrome(), &list).into_response()
}

/// Query of `GET /sessions/{id}`.
#[derive(Deserialize)]
pub(crate) struct ReplayQuery {
    #[serde(default)]
    request: Option<String>,
}

/// `GET /sessions/{id}`: the replay, or the timeline and request panes for
/// htmx.
pub(crate) async fn session_replay(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<ReplayQuery>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let Some(recorded) = fetch!(app.services().archive.get(&id)) else {
        return not_found();
    };
    let selected = match query.request.as_deref() {
        Some(rid) => match recorded.requests.iter().find(|r| r.id == rid) {
            Some(r) => Some(r),
            None => return not_found(),
        },
        // Default: the first request that carried content, else the first.
        None => recorded
            .requests
            .iter()
            .find(|r| r.payload.is_some())
            .or_else(|| recorded.requests.first()),
    };
    if wants_fragment(&headers) {
        return vary(html::replay::split(&ctx.session.csrf, &recorded, selected));
    }
    vary(html::replay::page(&ctx.chrome(), &recorded, selected))
}

/// Query of `GET /certificates`.
#[derive(Deserialize)]
pub(crate) struct CertQuery {
    #[serde(default)]
    filter: Option<String>,
}

/// `GET /certificates`.
pub(crate) async fn certificates(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Query(query): Query<CertQuery>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let all = fetch!(app.services().certificates.list());
    let filter = CertFilter::from_slug(query.filter.as_deref());
    html::certificates::page(&ctx.chrome(), &all, filter, OffsetDateTime::now_utc()).into_response()
}

async fn rules_view(
    app: &AppState,
    session: CurrentSession,
    headers: &HeaderMap,
    id: Option<&str>,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let book = &app.services().rules;
    let rules = fetch!(book.list());
    let selected = match id {
        Some(id) => match fetch!(book.get(id)) {
            Some(r) => Some(r),
            None => return not_found(),
        },
        None => rules.first().cloned(),
    };
    html::rules::page(&ctx.chrome(), &rules, selected.as_ref()).into_response()
}

/// `GET /rules`: the table with the first rule open.
pub(crate) async fn rules(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    rules_view(&app, session, &headers, None).await
}

/// `GET /rules/{id}`.
pub(crate) async fn rule(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    rules_view(&app, session, &headers, Some(&id)).await
}

/// `GET /approvals`.
pub(crate) async fn approvals(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    let ctx = ctx!(app, session, headers);
    let pending = fetch!(app.services().approvals.pending());
    let now = fetch!(app.services().overview.overview()).now;
    let allow: Vec<String> = fetch!(app.services().passkeys.for_user(ctx.user_id()))
        .iter()
        .map(|p| crate::auth::webauthn::b64(&p.credential_id))
        .collect();
    let signer = html::approvals::Signer {
        user: ctx.user_id(),
        admin: ctx.user.admin,
        rp_id: &app.rp().id,
        allow: &allow,
    };
    html::approvals::page(&ctx.chrome(), &signer, &pending, now).into_response()
}

/// Answers a state-changing form that is not implemented yet: 501, nothing
/// changed. Still requires a signed-in user (and the CSRF layer already
/// checked the token).
async fn stub(
    app: &AppState,
    session: CurrentSession,
    headers: &HeaderMap,
    nav: Nav,
    back: &str,
) -> Response {
    let ctx = ctx!(app, session, headers);
    (
        StatusCode::NOT_IMPLEMENTED,
        html::not_implemented(&ctx.chrome(), nav, back),
    )
        .into_response()
}

macro_rules! stubs {
    ($($name:ident => $nav:expr, $back:literal;)*) => {
        $(
            #[doc = concat!("Not implemented yet (501); back to `", $back, "`.")]
            pub(crate) async fn $name(
                State(app): State<AppState>,
                session: CurrentSession,
                headers: HeaderMap,
            ) -> Response {
                stub(&app, session, &headers, $nav, $back).await
            }
        )*
    };
}

stubs! {
    stub_history => Nav::History, "/history";

    stub_certificates => Nav::Certificates, "/certificates";


}
