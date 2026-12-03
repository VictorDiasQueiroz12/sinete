//! The unified console recognizes the same OIDC account in both schemas.
#![cfg(sinete_db_tests)]

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

async fn add_organization(pool: &PgPool) -> Result<Uuid, sqlx::Error> {
    let organization = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_organizations (id, name, origin)
         VALUES ($1, 'Browser', 'https://browser.example.invalid')",
    )
    .bind(organization)
    .execute(pool)
    .await?;
    Ok(organization)
}

async fn add_user(pool: &PgPool, organization: Uuid) -> Result<Uuid, sqlx::Error> {
    let user = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_users
             (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, $3, 'Same display name', true)",
    )
    .bind(user)
    .bind(organization)
    .bind(format!("oidc-{user}"))
    .execute(pool)
    .await?;
    Ok(user)
}

async fn add_link(
    connection: &mut PgConnection,
    issuer: &str,
    subject: &str,
    user: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
         VALUES ($1, $2, $3, true, 100)",
    )
    .bind(issuer)
    .bind(subject)
    .bind(user)
    .execute(connection)
    .await?;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn app_role_projects_exact_claims_without_grants_and_syncs_disablement(
    pool: PgPool,
) -> TestResult {
    let organization = add_organization(&pool).await?;
    let first = add_user(&pool, organization).await?;
    let second = add_user(&pool, organization).await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;
    add_link(&mut tx, "https://idp.example.invalid", "Then", first).await?;
    add_link(&mut tx, "https://peer.example.invalid", "Alias", first).await?;
    add_link(&mut tx, "https://idp.example.invalid", "then", second).await?;
    tx.commit().await?;

    let primary_first = format!("user:{first}");
    let primary_second = format!("user:{second}");
    sqlx::query("SELECT custody.project_oidc_user($1)")
        .bind(first)
        .execute(&pool)
        .await?;

    let projection: Vec<(String, String)> = sqlx::query_as(
        "SELECT subject, user_id FROM public.console_sso_identities ORDER BY subject",
    )
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        projection,
        [
            ("Alias".to_owned(), primary_first.clone()),
            ("Then".to_owned(), primary_first.clone()),
            ("then".to_owned(), primary_second.clone()),
        ]
    );

    let privileges: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.console_users WHERE password_hash IS NOT NULL),
                (SELECT count(*) FROM public.console_group_members)",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(privileges, (0, 0));

    sqlx::query("UPDATE public.console_users SET enabled = false WHERE id = $1")
        .bind(&primary_first)
        .execute(&pool)
        .await?;
    sqlx::query("UPDATE custody.console_users SET disabled_at = clock_timestamp() WHERE id = $1")
        .bind(second)
        .execute(&pool)
        .await?;
    let disabled: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.console_users WHERE NOT enabled),
                (SELECT count(*) FROM custody.console_users WHERE disabled_at IS NOT NULL)",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(disabled, (2, 2));
    assert!(
        sqlx::query("UPDATE public.console_users SET enabled = true WHERE id = $1")
            .bind(&primary_first)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE custody.console_users SET disabled_at = NULL WHERE id = $1")
            .bind(second)
            .execute(&pool)
            .await
            .is_err()
    );
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn existing_identity_cannot_cross_an_organization_or_link_by_label(
    pool: PgPool,
) -> TestResult {
    let organization = add_organization(&pool).await?;
    let browser_user = add_user(&pool, organization).await?;
    sqlx::raw_sql(
        "INSERT INTO public.console_organizations (id, name) VALUES ('foreign', 'Browser');
         INSERT INTO public.console_users (id, org_id, email, display_name, origin, webauthn_user_handle)
         VALUES ('user:existing', 'foreign', 'existing@example.invalid', 'Same display name',
                 'sso', uuid_send(gen_random_uuid()));
         INSERT INTO public.console_sso_identities (issuer, subject, user_id)
         VALUES ('https://idp.example.invalid', 'existing-subject', 'user:existing');",
    )
    .execute(&pool)
    .await?;

    let mut connection = pool.acquire().await?;
    assert!(
        add_link(
            &mut connection,
            "https://idp.example.invalid",
            "existing-subject",
            browser_user
        )
        .await
        .is_err()
    );
    let unmapped: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM custody.console_oidc_links)
             AND NOT EXISTS (SELECT 1 FROM custody.primary_users)
             AND NOT EXISTS (SELECT 1 FROM custody.primary_organizations)",
    )
    .fetch_one(&mut *connection)
    .await?;
    assert!(unmapped);

    // An operator-confirmed organization mapping permits reuse of an exact
    // identity and retains the pre-existing primary account's id and label.
    sqlx::query("INSERT INTO custody.primary_organizations VALUES ($1, 'foreign')")
        .bind(organization)
        .execute(&mut *connection)
        .await?;
    add_link(
        &mut connection,
        "https://idp.example.invalid",
        "existing-subject",
        browser_user,
    )
    .await?;
    let projection: (String, String) = sqlx::query_as(
        "SELECT m.primary_id, u.email FROM custody.primary_users AS m
             JOIN public.console_users AS u ON u.id = m.primary_id",
    )
    .fetch_one(&mut *connection)
    .await?;
    assert_eq!(
        projection,
        (
            "user:existing".to_owned(),
            "existing@example.invalid".to_owned()
        )
    );
    Ok(())
}
