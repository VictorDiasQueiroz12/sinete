use aws_lc_rs::digest::{self, SHA256};
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use sinete_keys::a1::{CertificateContext, LocalA1Vault, SealedA1};

#[derive(sqlx::FromRow)]
struct KekWitness {
    kek_id: Uuid,
    witness: Vec<u8>,
}

impl KekWitness {
    fn matches(&self, vault: &LocalA1Vault) -> bool {
        self.kek_id == vault.kek_id() && vault.verify_witness(&self.witness).is_ok()
    }
}

#[derive(sqlx::FromRow)]
struct ExistingEnvelope {
    id: Uuid,
    organization_id: Uuid,
    version_id: Uuid,
    certificate_der: Vec<u8>,
    envelope: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum KekError {
    #[error("custody KEK witness storage or audit failed")]
    Storage,
    #[error("the mounted custody KEK does not match the installed witness")]
    Witness,
    #[error("the mounted custody KEK cannot authenticate existing A1 envelopes")]
    Inventory,
    #[error("could not create a custody KEK witness")]
    Crypto,
}

impl From<sqlx::Error> for KekError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

async fn get_witness<'e>(db: impl PgExecutor<'e>) -> Result<Option<KekWitness>, sqlx::Error> {
    sqlx::query_as("SELECT kek_id, witness FROM custody.vault_kek_witness WHERE singleton")
        .fetch_optional(db)
        .await
}

pub(super) async fn establish_kek(db: &PgPool, vault: &LocalA1Vault) -> Result<(), KekError> {
    if let Some(witness) = get_witness(db).await? {
        return witness
            .matches(vault)
            .then_some(())
            .ok_or(KekError::Witness);
    }

    let mut tx = db.begin().await?;
    // The lock is self-conflicting and blocks every inventory write until the
    // initial scan and witness commit. Another replica may have won the race.
    sqlx::query("LOCK TABLE custody.vault_a1_inventory IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    if let Some(witness) = get_witness(&mut *tx).await? {
        if !witness.matches(vault) {
            return Err(KekError::Witness);
        }
        tx.commit().await?;
        return Ok(());
    }

    authenticate_inventory(&mut tx, vault).await?;
    let witness = vault.create_witness().map_err(|_| KekError::Crypto)?;
    sqlx::query("INSERT INTO custody.vault_kek_witness (kek_id, witness) VALUES ($1, $2)")
        .bind(vault.kek_id())
        .bind(witness)
        .execute(&mut *tx)
        .await?;
    let event = AuditEvent::new(EventKind::RuleChanged, ActorId::new("process:vault"))
        .with("action", "vault.a1.kek_registered")
        .with("kek_id", vault.kek_id().to_string());
    sinete_db::custody_ledger::append(&mut tx, &event)
        .await
        .map_err(|_| KekError::Storage)?;
    tx.commit().await?;
    Ok(())
}

async fn authenticate_inventory(
    tx: &mut Transaction<'_, Postgres>,
    vault: &LocalA1Vault,
) -> Result<(), KekError> {
    let mut after: Option<Uuid> = None;
    loop {
        let rows: Vec<ExistingEnvelope> = sqlx::query_as(
            "SELECT id, organization_id, version_id, certificate_der, envelope
             FROM custody.vault_a1_inventory
             WHERE ($1::uuid IS NULL OR id > $1) ORDER BY id LIMIT 16",
        )
        .bind(after)
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            return Ok(());
        }
        for row in rows {
            vault
                .authenticate_envelope(
                    CertificateContext::for_version(row.organization_id, row.version_id),
                    &row.certificate_der,
                    &row.envelope,
                )
                .map_err(|_| KekError::Inventory)?;
            after = Some(row.id);
        }
    }
}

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

pub(super) async fn consume(
    db: &PgPool,
    registration: &[u8; 32],
    hash: &[u8],
) -> Result<Grant, Error> {
    // An invalid upload burns its grant, so a retry must be authorized by the
    // console again. This is a separate commit from the inventory mutation.
    let mut tx = db.begin().await.map_err(|_| Error::Internal)?;
    require_policy(&mut tx, registration).await?;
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
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM custody.console_installation WHERE singleton AND organization_id = $1
         ) AND custody.vault_a1_authorize($1, $2, $3, $4)",
    )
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

async fn require_policy(
    tx: &mut Transaction<'_, Postgres>,
    registration: &[u8; 32],
) -> Result<(), Error> {
    sinete_db::custody_sso::require_current(tx, registration)
        .await
        .map_err(|error| match error {
            sinete_db::custody_sso::Error::Inactive | sinete_db::custody_sso::Error::Conflict => {
                Error::Unauthorized
            }
            _ => Error::Internal,
        })
}

pub(super) async fn prune(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM custody.vault_a1_grants WHERE expires_at <= clock_timestamp()")
        .execute(db)
        .await?;
    Ok(())
}

pub(super) async fn ready(
    db: &PgPool,
    vault: &LocalA1Vault,
    agent_mode: bool,
) -> Result<bool, sqlx::Error> {
    if !get_witness(db)
        .await?
        .is_some_and(|witness| witness.matches(vault))
    {
        return Ok(false);
    }
    sqlx::query(
        "SELECT i.envelope, i.certificate_intermediates, g.actor_session_id
         FROM custody.vault_a1_inventory i, custody.vault_a1_grants g
         WHERE i.organization_id = g.organization_id LIMIT 0",
    )
    .execute(db)
    .await?;
    sqlx::query(
        "SELECT bootstrap_issuer, bootstrap_subject FROM custody.console_installation LIMIT 0",
    )
    .execute(db)
    .await?;
    let base_ready: bool = sqlx::query_scalar(
        "SELECT COALESCE(NOT custody.vault_a1_authorize(NULL, NULL, NULL, NULL), false)
            AND has_table_privilege('custody.vault_a1_inventory', 'INSERT')
            AND has_table_privilege('custody.vault_a1_inventory', 'UPDATE')
            AND has_table_privilege('custody.vault_a1_inventory', 'DELETE')
            AND has_table_privilege('custody.vault_a1_grants', 'DELETE')
            AND has_function_privilege('custody.ledger_lock_head()', 'EXECUTE')
            AND has_function_privilege(
                'custody.ledger_append(bigint, uuid, bytea, bytea, bytea)', 'EXECUTE'
            )",
    )
    .fetch_one(db)
    .await?;
    if !base_ready || !agent_mode {
        return Ok(base_ready);
    }
    ready_for_agent(db).await
}

async fn ready_for_agent(db: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "SELECT id, organization_id, user_id, certificate_id, application_id,
                revision, confirmation, active
         FROM custody.a1_usage_grants LIMIT 0",
    )
    .execute(db)
    .await?;
    let privileges: bool = sqlx::query_scalar(
        "SELECT to_regclass('custody.agent_sessions') IS NOT NULL
            AND has_function_privilege('custody.agent_session(bytea, text)', 'EXECUTE')
            AND has_function_privilege('custody.installed_primary_organization()', 'EXECUTE')
            AND has_function_privilege(
                'custody.lock_a1_usage_rule(uuid, uuid, uuid, text)', 'EXECUTE'
            )",
    )
    .fetch_one(db)
    .await?;
    if !privileges {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT NOT EXISTS (
            SELECT s.session_id, s.user_id, s.organization_id, s.use_confirmed_until
            FROM custody.agent_session(decode(repeat('00', 32), 'hex'), 'readiness-probe') AS s
        ) AND NOT EXISTS (
            SELECT g.revision, g.confirmation FROM custody.lock_a1_usage_rule(
                '00000000-0000-0000-0000-000000000000',
                '00000000-0000-0000-0000-000000000000',
                '00000000-0000-0000-0000-000000000000', 'readiness-probe'
            ) AS g
        )",
    )
    .fetch_one(db)
    .await
}

pub(super) async fn write(
    db: &PgPool,
    registration: &[u8; 32],
    grant: &Grant,
    certificate_id: Uuid,
    staged: Option<Staged>,
) -> Result<(), Error> {
    let mut tx = db.begin().await.map_err(|_| Error::Internal)?;
    require_policy(&mut tx, registration).await?;
    authorize(&mut tx, grant).await?;

    let (result, action) = match (grant.operation.as_str(), staged) {
        ("create", Some(staged)) => {
            let fingerprint = fingerprint(&staged.sealed.certificate_der);
            let result = sqlx::query(
                "INSERT INTO custody.vault_a1_inventory
                    (id, organization_id, label, version_id, certificate_der, envelope, fingerprint,
                     certificate_intermediates)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(certificate_id)
            .bind(grant.organization_id)
            .bind(&grant.label)
            .bind(staged.version)
            .bind(staged.sealed.certificate_der)
            .bind(staged.sealed.envelope)
            .bind(fingerprint)
            .bind(staged.sealed.certificate_intermediates)
            .execute(&mut *tx)
            .await;
            (result, "vault.a1.imported")
        }
        ("update", Some(staged)) => {
            let fingerprint = fingerprint(&staged.sealed.certificate_der);
            let result = sqlx::query(
                "UPDATE custody.vault_a1_inventory
                 SET label = $4, version_id = $5, certificate_der = $6,
                     envelope = $7, fingerprint = $8, certificate_intermediates = $9,
                     updated_at = clock_timestamp()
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
            .bind(staged.sealed.certificate_intermediates)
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
    let hash = digest::digest(&SHA256, certificate_der);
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
    use std::fs;

    use secrecy::SecretString;
    use sinete_core::audit::decode;
    use sqlx::postgres::PgPoolOptions;
    use zeroize::Zeroizing;

    use super::*;
    use crate::custody::tests::TestMount;
    use sinete_keys::a1::synthetic_pkcs12;

    const ISSUER: &str = "https://sso.example.test";
    const PROOF_HASH: [u8; 32] = [1; 32];
    pub(in crate::custody) const REGISTRATION: [u8; 32] = [3; 32];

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
        sqlx::query("UPDATE custody.console_installation SET organization_id = $1 WHERE singleton")
            .bind(organization)
            .execute(db)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE custody.sso_policy SET revision = 1, fingerprint = $1, registration = $1
             WHERE singleton",
        )
        .bind(&REGISTRATION[..])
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
        .bind(&REGISTRATION[..])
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
                certificate_intermediates: Vec::new(),
                envelope: vec![3, 4],
            },
        }
    }

    fn test_kek(id: Uuid, byte: u8) -> LocalA1Vault {
        let directory = TestMount::new();
        let file = directory.0.join("kek");
        fs::write(&file, [byte; 32]).unwrap();
        LocalA1Vault::from_mounted_kek(id, &file).unwrap()
    }

    async fn witness_events(pool: &PgPool) -> usize {
        let payloads: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT payload FROM public.ledger_entries WHERE chain = 'main'")
                .fetch_all(pool)
                .await
                .unwrap();
        payloads
            .iter()
            .filter(|payload| {
                decode(payload)
                    .unwrap()
                    .attributes
                    .iter()
                    .any(|(key, value)| key == "action" && value == "vault.a1.kek_registered")
            })
            .count()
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
        let vault = test_kek(Uuid::now_v7(), 7);
        establish_kek(&runtime, &vault).await.unwrap();
        assert!(ready(&runtime, &vault, false).await.unwrap());
        let grant = consume(&runtime, &REGISTRATION, &PROOF_HASH).await.unwrap();
        assert!(matches!(
            consume(&runtime, &REGISTRATION, &PROOF_HASH).await,
            Err(Error::Unauthorized)
        ));
        let certificate = Uuid::now_v7();
        write(
            &runtime,
            &REGISTRATION,
            &grant,
            certificate,
            Some(staged_fixture()),
        )
        .await
        .unwrap();

        let payload: Vec<u8> = sqlx::query_scalar(
            "SELECT payload FROM public.ledger_entries WHERE chain = 'main'
                 ORDER BY seq DESC LIMIT 1",
        )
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
        assert!(!ready(&runtime, &vault, false).await.unwrap());
        assert!(matches!(
            write(
                &runtime,
                &REGISTRATION,
                &grant,
                Uuid::now_v7(),
                Some(staged_fixture())
            )
            .await,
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
            write(
                &runtime,
                &REGISTRATION,
                &grant,
                Uuid::now_v7(),
                Some(staged_fixture())
            )
            .await,
            Err(Error::Unauthorized)
        ));
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn witness_requires_authenticating_every_old_envelope(pool: PgPool) {
        let seed = seed_create_grant(&pool, &PROOF_HASH).await;
        let runtime = vault_pool(&pool).await;
        let kek_id = Uuid::now_v7();
        let current = test_kek(kek_id, 7);
        let wrong_key = test_kek(kek_id, 8);
        let wrong_id = test_kek(Uuid::now_v7(), 7);
        let grant = consume(&runtime, &REGISTRATION, &PROOF_HASH).await.unwrap();
        let (bundle, password) = synthetic_pkcs12();
        let bundle = Zeroizing::new(bundle.to_vec());
        let password = SecretString::from(password);
        let old_id = Uuid::from_u128(1);
        let incompatible_id = Uuid::from_u128(2);
        for (certificate_id, version_id, vault) in [
            (old_id, Uuid::from_u128(101), &current),
            (incompatible_id, Uuid::from_u128(102), &wrong_key),
        ] {
            let sealed = vault
                .import_pkcs12(
                    CertificateContext {
                        organization_id: seed.organization,
                        certificate_id: version_id,
                    },
                    &bundle,
                    &password,
                )
                .unwrap();
            write(
                &runtime,
                &REGISTRATION,
                &grant,
                certificate_id,
                Some(Staged {
                    version: version_id,
                    sealed,
                }),
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            establish_kek(&runtime, &current).await,
            Err(KekError::Inventory)
        ));
        assert!(matches!(
            establish_kek(&runtime, &wrong_key).await,
            Err(KekError::Inventory)
        ));
        assert!(get_witness(&runtime).await.unwrap().is_none());
        assert_eq!(witness_events(&pool).await, 0);
        sqlx::query("DELETE FROM custody.vault_a1_inventory WHERE id = $1")
            .bind(incompatible_id)
            .execute(&pool)
            .await
            .unwrap();
        establish_kek(&runtime, &current).await.unwrap();
        assert_eq!(witness_events(&pool).await, 1);

        // An empty inventory still has an installed KEK. It is not initialized again.
        sqlx::query("DELETE FROM custody.vault_a1_inventory")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            establish_kek(&runtime, &wrong_key).await,
            Err(KekError::Witness)
        ));
        assert!(matches!(
            establish_kek(&runtime, &wrong_id).await,
            Err(KekError::Witness)
        ));
        establish_kek(&runtime, &current).await.unwrap();
        assert_eq!(witness_events(&pool).await, 1);
        assert!(
            sqlx::query("DELETE FROM custody.vault_kek_witness")
                .execute(&runtime)
                .await
                .is_err()
        );
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn only_one_concurrent_vault_can_register_a_kek(pool: PgPool) {
        let runtime = vault_pool(&pool).await;
        let kek_id = Uuid::now_v7();
        let first = test_kek(kek_id, 7);
        let second = test_kek(kek_id, 8);
        let outcomes = tokio::join!(
            establish_kek(&runtime, &first),
            establish_kek(&runtime, &second),
        );
        assert!(matches!(
            outcomes,
            (Ok(()), Err(KekError::Witness)) | (Err(KekError::Witness), Ok(()))
        ));
        assert_eq!(witness_events(&pool).await, 1);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn agent_readiness_requires_kek_and_authorization_negatives(pool: PgPool) {
        let runtime = vault_pool(&pool).await;
        let kek_id = Uuid::now_v7();
        let vault = test_kek(kek_id, 7);
        let wrong_key = test_kek(kek_id, 8);
        assert!(!ready(&runtime, &vault, true).await.unwrap());
        establish_kek(&runtime, &vault).await.unwrap();
        assert!(ready(&runtime, &vault, true).await.unwrap());
        assert!(!ready(&runtime, &wrong_key, true).await.unwrap());

        sqlx::query(
            "REVOKE EXECUTE ON FUNCTION custody.agent_session(bytea, text) FROM sinete_vault",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(!ready(&runtime, &vault, true).await.unwrap());
        assert!(ready(&runtime, &vault, false).await.unwrap());
        sqlx::query("GRANT EXECUTE ON FUNCTION custody.agent_session(bytea, text) TO sinete_vault")
            .execute(&pool)
            .await
            .unwrap();
        assert!(ready(&runtime, &vault, true).await.unwrap());

        sqlx::query(
            "CREATE OR REPLACE FUNCTION custody.lock_a1_usage_rule(
                p_org uuid, p_user uuid, p_certificate uuid, p_application text
            ) RETURNS TABLE (revision bigint, confirmation text)
            LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
            AS $$ SELECT 1::bigint, 'provider_session'::text $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(!ready(&runtime, &vault, true).await.unwrap());
        assert!(ready(&runtime, &vault, false).await.unwrap());
    }
}
