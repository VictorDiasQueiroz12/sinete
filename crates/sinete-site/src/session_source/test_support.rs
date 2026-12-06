//! Fixtures for tests that need a signed-in person: a stub of the Vault's
//! internal session endpoint, and a router that reads sessions from it.
#![allow(
    clippy::unwrap_used,
    reason = "test code; a failed fixture must fail its test"
)]

use std::{net::SocketAddr, time::Duration};

use axum::Router;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Url};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::net::TcpListener;
use uuid::Uuid;

use super::VaultSessions;
use crate::{
    Config,
    auth::{Origin, new_proof},
    custody_gateway::SESSION_PATH,
    http::{console_router, new_console},
};

/// The console origin of every test.
pub(crate) const ORIGIN: &str = "https://console.example.test";

/// The issuer the stub Vault names in its answers: the configured client's.
pub(crate) const ISSUER: &str = "https://sso.example.test";

/// Serves `router` on a loopback port and returns the address.
pub(crate) async fn serve(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    address
}

/// A client of a stub Vault at `address`.
pub(crate) fn sessions_at(address: SocketAddr, timeout: Duration) -> VaultSessions {
    VaultSessions::new(
        Client::builder().no_proxy().build().unwrap(),
        Url::parse(&format!("http://{address}{SESSION_PATH}")).unwrap(),
        ORIGIN.to_owned(),
        timeout,
    )
}

/// An address nothing listens on.
pub(crate) async fn closed_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

/// A client of a Vault that cannot be reached. A request without a session
/// cookie never calls it.
pub(crate) fn unreachable_sessions() -> VaultSessions {
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    sessions_at(address, Duration::from_millis(200))
}

/// The origin of every test.
pub(crate) fn origin() -> Origin {
    Origin::from_config(&Config {
        origin: Some(ORIGIN.to_owned()),
        ..Config::default()
    })
    .unwrap()
}

/// A pool that connects to nothing: for tests that never reach the database.
pub(crate) fn lazy_pool() -> sqlx::PgPool {
    PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1))
}

/// A registration value the stub Vault returns. The console does not compare it.
pub(crate) fn registration() -> Vec<u8> {
    vec![7; 32]
}

/// The Vault's `active` answer for a member or an administrator.
pub(crate) fn active(registration: &[u8], may_elevate: bool, is_admin: bool) -> Value {
    json!({
        "status": "active",
        "session": {
            "issuer": ISSUER,
            "id": Uuid::now_v7(),
            "user_id": Uuid::now_v7(),
            "organization_id": Uuid::now_v7(),
            "is_admin": is_admin,
            "is_auditor": false,
            "oidc_registration": URL_SAFE_NO_PAD.encode(registration),
            "oidc_admin_issued_at": null,
            "oidc_auditor_issued_at": null,
            "expires_at": 4_102_444_800_i64,
            "oidc_privileged_until": null,
            "display_name": "Member",
            "organization_name": "Example",
        },
        "local": false,
        "may_elevate": may_elevate,
        "may_elevate_admin": false,
        "server_now": 1,
        "a_field_added_later": { "ignored": true },
    })
}

/// A cookie generated per run, and the header carrying it.
pub(crate) fn cookie() -> (String, String) {
    let value = new_proof().unwrap().expose_secret().to_owned();
    let header = format!("__Host-sinete-session={value}");
    (value, header)
}

/// A console router that reads sessions from `sessions`.
pub(crate) fn router_with(pool: sqlx::PgPool, sessions: VaultSessions) -> Router {
    console_router(new_console(pool, origin(), None, None, sessions, None, None).unwrap())
}

#[cfg(sinete_db_tests)]
pub(crate) use database::database_backed;

#[cfg(sinete_db_tests)]
mod database {
    use std::time::Duration;

    use axum::{
        Json, Router,
        extract::State,
        routing::{get, post},
    };
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use reqwest::StatusCode;
    use serde::Deserialize;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{ISSUER, VaultSessions, serve, sessions_at};
    use crate::custody_gateway::{READY_PATH, SESSION_PATH};

    /// A Vault whose answers are read from the session rows of `pool`, so a test
    /// can seed a session and change it under a running router. It names
    /// [`ISSUER`] as the issuer, whatever other link rows a person has, and
    /// derives the roles from the link of that issuer the way the Vault does: an
    /// administrator or auditor only while the session's lease is current and
    /// the person's link last observed that role.
    pub(crate) async fn database_backed(pool: sqlx::PgPool) -> VaultSessions {
        #[derive(Deserialize)]
        struct Request {
            proof: String,
            origin: String,
        }

        #[derive(sqlx::FromRow)]
        struct Found {
            id: Uuid,
            user_id: Uuid,
            organization_id: Uuid,
            display_name: String,
            organization_name: String,
            oidc_registration: Option<Vec<u8>>,
            oidc_admin_issued_at: Option<i64>,
            oidc_auditor_issued_at: Option<i64>,
            expires_at: i64,
            oidc_privileged_until: Option<i64>,
            current_admin: bool,
            current_auditor: bool,
        }

        async fn answer(
            State(pool): State<sqlx::PgPool>,
            Json(request): Json<Request>,
        ) -> Json<Value> {
            let proof = URL_SAFE_NO_PAD.decode(&request.proof).unwrap();
            let found: Option<Found> = sqlx::query_as(
                "SELECT s.id, u.id AS user_id, u.organization_id, u.display_name,
                        o.name AS organization_name, s.oidc_registration,
                        s.oidc_admin_issued_at, s.oidc_auditor_issued_at,
                        trunc(extract(epoch FROM s.expires_at))::bigint AS expires_at,
                        trunc(extract(epoch FROM s.oidc_privileged_until))::bigint
                            AS oidc_privileged_until,
                        COALESCE(s.oidc_admin_issued_at IS NOT NULL
                                 AND s.oidc_privileged_until > clock_timestamp()
                                 AND l.last_oidc_admitted AND l.last_oidc_admin
                                 AND l.last_oidc_issued_at = s.oidc_admin_issued_at, FALSE)
                            AS current_admin,
                        COALESCE(s.oidc_auditor_issued_at IS NOT NULL
                                 AND s.oidc_privileged_until > clock_timestamp()
                                 AND l.last_oidc_admitted AND l.last_oidc_auditor
                                 AND l.last_oidc_issued_at = s.oidc_auditor_issued_at, FALSE)
                            AS current_auditor
                 FROM custody.console_sessions s
                 JOIN custody.console_users u ON u.id = s.user_id
                 JOIN custody.console_organizations o ON o.id = u.organization_id
                 LEFT JOIN custody.console_oidc_links l
                        ON l.user_id = u.id AND l.issuer = $3
                 WHERE s.proof_hash = $1 AND o.origin = $2
                   AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL
                   AND s.oidc_registration IS NOT NULL",
            )
            .bind(proof)
            .bind(&request.origin)
            .bind(ISSUER)
            .fetch_optional(&pool)
            .await
            .unwrap();
            let Some(found) = found else {
                return Json(json!({ "status": "none" }));
            };
            Json(json!({
                "status": "active",
                "session": {
                    "issuer": ISSUER,
                    "id": found.id,
                    "user_id": found.user_id,
                    "organization_id": found.organization_id,
                    "is_admin": found.current_admin,
                    "is_auditor": found.current_auditor,
                    "oidc_registration": found.oidc_registration.as_deref()
                        .map(|value| URL_SAFE_NO_PAD.encode(value)),
                    "oidc_admin_issued_at": found.oidc_admin_issued_at,
                    "oidc_auditor_issued_at": found.oidc_auditor_issued_at,
                    "expires_at": found.expires_at,
                    "oidc_privileged_until": found
                        .oidc_privileged_until
                        .filter(|_| found.current_admin || found.current_auditor),
                    "display_name": found.display_name,
                    "organization_name": found.organization_name,
                },
                "local": false,
                "may_elevate": false,
                "may_elevate_admin": false,
                "server_now": 0,
            }))
        }

        let address = serve(
            Router::new()
                .route(SESSION_PATH, post(answer))
                .route(READY_PATH, get(|| async { StatusCode::OK }))
                .with_state(pool),
        )
        .await;
        sessions_at(address, Duration::from_secs(5))
    }
}
