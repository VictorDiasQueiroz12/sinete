//! Fixtures for tests of pages behind SSO. OIDC itself is tested in oidc.rs.

use std::time::SystemTime;

use sinete_console::auth::UserId;
use sinete_console::session::{AuthState, CsrfToken, Session, SessionId, SessionStore};

pub(super) async fn signed_in(sessions: &dyn SessionStore, user: UserId) -> (String, String) {
    session(
        sessions,
        AuthState::Authenticated {
            user,
            method: "sso+mfa".to_owned(),
        },
    )
    .await
}

pub(super) async fn session(sessions: &dyn SessionStore, state: AuthState) -> (String, String) {
    let cookie = CsrfToken::generate().unwrap().expose().to_owned();
    let (_, mut session) = Session::create(state, SystemTime::now()).unwrap();
    session.key = SessionId::parse(&cookie).unwrap().key();
    let csrf = session.csrf.expose().to_owned();
    sessions.insert(session).await.unwrap();
    (cookie, csrf)
}
