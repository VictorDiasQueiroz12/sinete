//! Owner-only quorum membership on PostgreSQL. (Certificate usage rules are
//! not applied by the quorum any more: decision G11.)
#![cfg(sinete_db_tests)]

use sinete_core::id::ActorId;
use sinete_db::custody_quorum::{self, Error};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
const ISSUER: &str = "https://mfa.example.invalid";

/// One organization with one linked owner, as the membership calls need.
async fn fixture(pool: &PgPool) -> Result<(), sqlx::Error> {
    let organization = Uuid::now_v7();
    let user = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_organizations VALUES ($1, 'Grants', 'https://console.example.invalid')",
    )
    .bind(organization)
    .execute(pool)
    .await?;
    sqlx::query("UPDATE custody.console_installation SET organization_id = $1")
        .bind(organization)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'operator', 'Operator', FALSE)",
    )
    .bind(user)
    .bind(organization)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
         VALUES ($1, 'fixture-owner', $2, TRUE, 42)",
    )
    .bind(ISSUER)
    .bind(user)
    .execute(pool)
    .await?;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn owner_enrolls_and_removes_exact_quorum_member(pool: PgPool) -> TestResult {
    fixture(&pool).await?;
    let operator = ActorId::new("operator:fixture");
    assert!(matches!(
        custody_quorum::set_membership(&pool, ISSUER, "wrong-subject", true, &operator).await,
        Err(Error::Ineligible)
    ));
    let console = PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE sinete_console").execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(pool.connect_options().as_ref().clone())
        .await?;
    assert!(matches!(
        custody_quorum::set_membership(&console, ISSUER, "fixture-owner", true, &operator).await,
        Err(Error::Storage)
    ));
    assert!(custody_quorum::set_membership(&pool, ISSUER, "fixture-owner", true, &operator).await?);
    assert!(
        !custody_quorum::set_membership(&pool, ISSUER, "fixture-owner", true, &operator).await?
    );
    assert!(
        custody_quorum::set_membership(&pool, ISSUER, "fixture-owner", false, &operator).await?
    );
    assert_eq!(sinete_db::custody_ledger::verify(&pool).await?.seq, 2);
    Ok(())
}
