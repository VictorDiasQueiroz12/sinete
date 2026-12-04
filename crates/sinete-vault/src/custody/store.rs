use aws_lc_rs::digest::{SHA256, digest};
use sinete_core::{
    audit::{AuditEvent, EventKind},
    id::ActorId,
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::a1::SealedA1;

#[derive(sqlx::FromRow)]
pub(super) struct Grant {
    pub(super) organization_id: Uuid,
    pub(super) actor_user_id: Uuid,
    actor_session_id: Uuid,
    actor_issuer: Option<String>,
    pub(super) operation: String,
    pub(super) certificate_id: Option<Uuid>,
    version_id: Option<Uuid>,
    label: Option<String>,
}

pub(super) struct Staged {
    pub(super) version: Uuid,
    pub(super) sealed: SealedA1,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("custody grant is missing or no longer valid")]
    Unauthorized,
    #[error("the selected certificate version is no longer current")]
    Conflict,
    #[error("custody persistence failed")]
    Internal,
}

pub(super) async fn consume(db: &PgPool, hash: &[u8]) -> Result<Grant, Error> {
    // An invalid upload burns its grant, so a retry must be authorized by the
    // console again. This is a separate commit from the inventory mutation.
    let mut tx = db.begin().await.map_err(|_| Error::Internal)?;
    let candidate = sqlx::query_as(
        "SELECT organization_id, actor_user_id, actor_session_id, actor_issuer,
                operation, certificate_id, version_id, label
         FROM custody.vault_a1_grants
         WHERE proof_hash = $1 AND expires_at > clock_timestamp()",
    )
    .bind(hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Internal)?
    .ok_or(Error::Unauthorized)?;
    authorize(&mut tx, &candidate).await?;
    let consumed = sqlx::query_as(
        "DELETE FROM custody.vault_a1_grants
         WHERE proof_hash = $1 AND expires_at > clock_timestamp()
           AND organization_id = $2 AND actor_user_id = $3 AND actor_session_id = $4
           AND actor_issuer IS NOT DISTINCT FROM $5
         RETURNING organization_id, actor_user_id, actor_session_id, actor_issuer,
                   operation, certificate_id, version_id, label",
    )
    .bind(hash)
    .bind(candidate.organization_id)
    .bind(candidate.actor_user_id)
    .bind(candidate.actor_session_id)
    .bind(&candidate.actor_issuer)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Internal)?
    .ok_or(Error::Unauthorized)?;
    tx.commit().await.map_err(|_| Error::Internal)?;
    Ok(consumed)
}

async fn authorize(tx: &mut Transaction<'_, Postgres>, grant: &Grant) -> Result<(), Error> {
    let active: bool = sqlx::query_scalar("SELECT custody.vault_a1_authorize($1, $2, $3, $4)")
        .bind(grant.organization_id)
        .bind(grant.actor_user_id)
        .bind(grant.actor_session_id)
        .bind(&grant.actor_issuer)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .is_some_and(|db| db.code().as_deref() == Some("55P03"))
            {
                Error::Unauthorized
            } else {
                Error::Internal
            }
        })?;
    active.then_some(()).ok_or(Error::Unauthorized)
}

pub(super) async fn prune(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM custody.vault_a1_grants WHERE expires_at <= clock_timestamp()")
        .execute(db)
        .await?;
    Ok(())
}

pub(super) async fn ready(db: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "SELECT i.envelope, g.actor_session_id
         FROM custody.vault_a1_inventory i, custody.vault_a1_grants g
         WHERE i.organization_id = g.organization_id LIMIT 0",
    )
    .execute(db)
    .await?;
    sqlx::query("SELECT custody.vault_a1_authorize(NULL, NULL, NULL, NULL)")
        .execute(db)
        .await?;
    sqlx::query_scalar(
        "SELECT has_function_privilege('custody.ledger_lock_head()', 'EXECUTE')
            AND has_function_privilege(
                'custody.ledger_append(bigint, uuid, bytea, bytea, bytea)', 'EXECUTE'
            )",
    )
    .fetch_one(db)
    .await
}

pub(super) async fn write(
    db: &PgPool,
    grant: &Grant,
    certificate_id: Uuid,
    staged: Option<Staged>,
) -> Result<(), Error> {
    let mut tx = db.begin().await.map_err(|_| Error::Internal)?;
    authorize(&mut tx, grant).await?;

    let (result, action) = match (grant.operation.as_str(), staged) {
        ("create", Some(staged)) => {
            let fingerprint = fingerprint(&staged.sealed.certificate_der);
            let result = sqlx::query(
                "INSERT INTO custody.vault_a1_inventory
                    (id, organization_id, label, version_id, certificate_der, envelope, fingerprint)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(certificate_id)
            .bind(grant.organization_id)
            .bind(&grant.label)
            .bind(staged.version)
            .bind(staged.sealed.certificate_der)
            .bind(staged.sealed.envelope)
            .bind(fingerprint)
            .execute(&mut *tx)
            .await;
            (result, "vault.a1.imported")
        }
        ("update", Some(staged)) => {
            let fingerprint = fingerprint(&staged.sealed.certificate_der);
            let result = sqlx::query(
                "UPDATE custody.vault_a1_inventory
                 SET label = $4, version_id = $5, certificate_der = $6,
                     envelope = $7, fingerprint = $8, updated_at = clock_timestamp()
                 WHERE id = $1 AND organization_id = $2 AND version_id = $3",
            )
            .bind(certificate_id)
            .bind(grant.organization_id)
            .bind(grant.version_id)
            .bind(&grant.label)
            .bind(staged.version)
            .bind(staged.sealed.certificate_der)
            .bind(staged.sealed.envelope)
            .bind(fingerprint)
            .execute(&mut *tx)
            .await;
            (result, "vault.a1.updated")
        }
        ("delete", None) => {
            let result = sqlx::query(
                "DELETE FROM custody.vault_a1_inventory
                 WHERE id = $1 AND organization_id = $2 AND version_id = $3",
            )
            .bind(certificate_id)
            .bind(grant.organization_id)
            .bind(grant.version_id)
            .execute(&mut *tx)
            .await;
            (result, "vault.a1.deleted")
        }
        _ => return Err(Error::Internal),
    };
    if result.map_err(|_| Error::Internal)?.rows_affected() != 1 {
        return Err(Error::Conflict);
    }

    let event = AuditEvent::new(
        EventKind::RuleChanged,
        ActorId::new(format!("user:{}", grant.actor_user_id)),
    )
    .with("action", action)
    .with("organization_id", grant.organization_id.to_string())
    .with("certificate_id", certificate_id.to_string());
    sinete_db::custody_ledger::append(&mut tx, &event)
        .await
        .map_err(|_| Error::Internal)?;
    tx.commit().await.map_err(|_| Error::Internal)
}

fn fingerprint(certificate_der: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hash = digest(&SHA256, certificate_der);
    let mut encoded = String::with_capacity(64);
    for &byte in hash.as_ref() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

#[cfg(all(test, sinete_db_tests))]
#[allow(
    clippy::unwrap_used,
    reason = "a failed fixture must fail its database test"
)]
pub(super) mod tests {
    use sinete_core::audit::decode;
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    const ISSUER: &str = "https://sso.example.test";
    const PROOF_HASH: [u8; 32] = [1; 32];

    pub(in crate::custody) struct CreateGrant {
        pub(in crate::custody) organization: Uuid,
        pub(in crate::custody) user: Uuid,
        session: Uuid,
    }

    pub(in crate::custody) async fn seed_create_grant(
        db: &PgPool,
        proof_hash: &[u8],
    ) -> CreateGrant {
        let organization = Uuid::now_v7();
        let user = Uuid::now_v7();
        let session = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin)
             VALUES ($1, 'Test organization', 'https://console.example.test')",
        )
        .bind(organization)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'operator', 'Operator', FALSE)",
        )
        .bind(user)
        .bind(organization)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
                (issuer, subject, user_id, last_oidc_issued_at, last_oidc_admin)
             VALUES ($1, 'operator-subject', $2, 42, TRUE)",
        )
        .bind(ISSUER)
        .bind(user)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_sessions
                (proof_hash, id, user_id, expires_at, oidc_registration, oidc_admin_issued_at,
                 oidc_privileged_until)
             VALUES ($1, $2, $3, clock_timestamp() + interval '8 hours', $4, 42,
                     clock_timestamp() + interval '5 minutes')",
        )
        .bind([2_u8; 32].as_slice())
        .bind(session)
        .bind(user)
        .bind([3_u8; 32].as_slice())
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.vault_a1_grants
                (proof_hash, organization_id, actor_user_id, actor_session_id, actor_issuer,
                 operation, label, expires_at)
             VALUES ($1, $2, $3, $4, $5, 'create', 'Test credential',
                     clock_timestamp() + interval '1 minute')",
        )
        .bind(proof_hash)
        .bind(organization)
        .bind(user)
        .bind(session)
        .bind(ISSUER)
        .execute(db)
        .await
        .unwrap();
        CreateGrant {
            organization,
            user,
            session,
        }
    }

    fn staged_fixture() -> Staged {
        Staged {
            version: Uuid::now_v7(),
            sealed: SealedA1 {
                certificate_der: vec![1, 2],
                envelope: vec![3, 4],
            },
        }
    }

    pub(in crate::custody) async fn vault_pool(pool: &PgPool) -> PgPool {
        PgPoolOptions::new()
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE sinete_vault")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("SET search_path TO pg_catalog, custody")
                        .execute(&mut *connection)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap()
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn custody_write_uses_effective_sso_privilege_and_main_ledger(pool: PgPool) {
        let session = seed_create_grant(&pool, &PROOF_HASH).await.session;
        let runtime = vault_pool(&pool).await;
        assert!(ready(&runtime).await.unwrap());
        let grant = consume(&runtime, &PROOF_HASH).await.unwrap();
        assert!(matches!(
            consume(&runtime, &PROOF_HASH).await,
            Err(Error::Unauthorized)
        ));
        let certificate = Uuid::now_v7();
        write(&runtime, &grant, certificate, Some(staged_fixture()))
            .await
            .unwrap();

        let payload: Vec<u8> =
            sqlx::query_scalar("SELECT payload FROM public.ledger_entries WHERE chain = 'main'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let event = decode(&payload).unwrap();
        assert_eq!(event.kind, Some(EventKind::RuleChanged));
        let certificate_id = certificate.to_string();
        assert!(
            event
                .attributes
                .iter()
                .any(|(key, value)| { key == "certificate_id" && value == &certificate_id })
        );
        assert!(
            event
                .attributes
                .iter()
                .any(|(key, value)| { key == "action" && value == "vault.a1.imported" })
        );

        sqlx::query(
            "REVOKE EXECUTE ON FUNCTION custody.ledger_append(bigint, uuid, bytea, bytea, bytea)
             FROM sinete_vault",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(!ready(&runtime).await.unwrap());
        assert!(matches!(
            write(&runtime, &grant, Uuid::now_v7(), Some(staged_fixture())).await,
            Err(Error::Internal)
        ));
        let inventory: i64 = sqlx::query_scalar("SELECT count(*) FROM custody.vault_a1_inventory")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(inventory, 1);

        sqlx::query(
            "UPDATE custody.console_sessions SET oidc_privileged_until = NULL WHERE id = $1",
        )
        .bind(session)
        .execute(&pool)
        .await
        .unwrap();
        assert!(matches!(
            write(&runtime, &grant, Uuid::now_v7(), Some(staged_fixture())).await,
            Err(Error::Unauthorized)
        ));
    }
}
