//! Certificates, policy sets and approved changes against a real Postgres.
//!
//! Compiled only when `DATABASE_URL` is set at build time (see `build.rs`).
//! The `DATABASE_URL` user must be a superuser, so tests can `SET ROLE` to
//! the process roles.
#![cfg(sinete_db_tests)]
// Test helpers outside `#[test]` functions: unwrap is fine here.
#![allow(clippy::unwrap_used)]

use p12_keystore::{
    EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey, PrivateKeyChain,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use secrecy::{ExposeSecret, SecretString};
use sinete_core::change::{Change, ChangeKind};
use sinete_core::crypto::{self, KekProvider, LocalKekProvider};
use sinete_core::id::ActorId;
use sinete_core::ledger::Head;
use sinete_core::policy::EXAMPLE_POLICIES;
use sinete_core::webauthn::VerifiedApproval;
use sinete_db::Db;
use sinete_db::certificates::{CertificateError, CertificateRepo, ImportRequest};
use sinete_db::changes::{AdminStore, ChangeApplyError, apply_change};
use sinete_db::ledger::LedgerStore;
use sinete_db::policies::{PolicyListener, PolicyNotice, PolicyStore, PolicyStoreError};
use sqlx::{AssertSqlSafe, PgPool};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const PASSWORD: &str = "correct horse battery staple";
const INSUFFICIENT_PRIVILEGE: &str = "42501";
const RESTRICT_VIOLATION: &str = "23001";

fn pfx(cn: &str) -> Vec<u8> {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name.push(DnType::CommonName, "AC Teste");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    let leaf = params.signed_by(&key, &issuer).unwrap();
    let chain = PrivateKeyChain::new(
        b"k".as_slice(),
        PrivateKey::from_der(&key.serialize_der()).unwrap(),
        [
            p12_keystore::Certificate::from_der(leaf.der()).unwrap(),
            p12_keystore::Certificate::from_der(ca_cert.der()).unwrap(),
        ],
    );
    let mut store = KeyStore::new();
    store.add_entry("c", KeyStoreEntry::PrivateKeyChain(chain));
    store
        .writer(PASSWORD)
        .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
        .mac_algorithm(MacAlgorithm::HmacSha256)
        .encryption_iterations(2048)
        .mac_iterations(2048)
        .write()
        .unwrap()
}

fn sqlstate<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    match result {
        Ok(_) => None,
        Err(e) => e
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned),
    }
}

async fn sqlstate_as(pool: &PgPool, role: &str, sql: &str) -> Result<Option<String>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .execute(&mut *tx)
        .await?;
    let state = sqlstate(
        sqlx::query(AssertSqlSafe(sql.to_owned()))
            .execute(&mut *tx)
            .await,
    );
    tx.rollback().await?;
    Ok(state)
}

async fn import(
    db: &Db,
    kek: &dyn KekProvider,
    org: &str,
    cn: &str,
) -> Result<sinete_db::certificates::ImportReceipt, CertificateError> {
    let password = SecretString::from(PASSWORD);
    let actor = ActorId::new("process:vault");
    let file = pfx(cn);
    CertificateRepo::default()
        .import_pkcs12(
            db,
            kek,
            &ImportRequest {
                org,
                groups: &["company".to_owned()],
                pfx: &file,
                password: &password,
                actor: &actor,
            },
        )
        .await
}

#[sqlx::test]
async fn import_seals_stores_and_records_in_one_transaction(pool: PgPool) -> TestResult {
    let db = Db::from_pool(pool.clone());
    let kek = LocalKekProvider::generate("local:test")?;
    let receipt = import(&db, &kek, "acme", "EMPRESA TESTE LTDA:12345678000199").await?;
    assert_eq!(receipt.ledger_seq, 1);

    let repo = CertificateRepo::default();
    let mut conn = pool.acquire().await?;
    let record = repo
        .get_active(&mut conn, "acme", receipt.id)
        .await?
        .ok_or("missing")?;
    assert_eq!(record.metadata.holder_document, "12345678000199");
    assert_eq!(record.metadata.kek, kek.current());
    assert_eq!(record.chain.len(), 2);
    // The envelope opens with the row id as AAD, and only with it.
    let key = crypto::open(&kek, &record.id_string(), &record.envelope)?;
    assert!(!key.expose_secret().is_empty());
    assert!(crypto::open(&kek, "other", &record.envelope).is_err());
    // Not visible to another organization.
    assert!(
        repo.get_active(&mut conn, "other", receipt.id)
            .await?
            .is_none()
    );

    // The import event is in the chain.
    let head = LedgerStore::main().head(&mut conn).await?;
    assert_eq!(head.seq, 1);
    LedgerStore::main()
        .verify_range(&mut conn, Head::EMPTY, 1)
        .await?;
    Ok(())
}

#[sqlx::test]
async fn duplicate_import_and_wrong_password_store_nothing(pool: PgPool) -> TestResult {
    let db = Db::from_pool(pool.clone());
    let kek = LocalKekProvider::generate("local:test")?;
    let file = pfx("FULANO:12345678901");
    let actor = ActorId::new("process:vault");
    let repo = CertificateRepo::default();
    let good = SecretString::from(PASSWORD);
    let req = |password| ImportRequest {
        org: "acme",
        groups: &[],
        pfx: &file,
        password,
        actor: &actor,
    };
    repo.import_pkcs12(&db, &kek, &req(&good)).await?;
    assert!(matches!(
        repo.import_pkcs12(&db, &kek, &req(&good)).await,
        Err(CertificateError::Duplicate)
    ));
    let bad = SecretString::from("wrong");
    assert!(matches!(
        repo.import_pkcs12(&db, &kek, &req(&bad)).await,
        Err(CertificateError::Pkcs12(_))
    ));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM certificates")
        .fetch_one(&pool)
        .await?;
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM ledger_entries")
        .fetch_one(&pool)
        .await?;
    assert_eq!((rows, events), (1, 1));
    Ok(())
}

#[sqlx::test]
async fn console_reads_metadata_but_never_envelopes(pool: PgPool) -> TestResult {
    let db = Db::from_pool(pool.clone());
    let kek = LocalKekProvider::generate("local:test")?;
    import(&db, &kek, "acme", "A:12345678901").await?;

    for column in [
        "envelope_ciphertext",
        "envelope_dek",
        "envelope_nonce",
        "envelope_format",
        "*",
    ] {
        let sql = format!("SELECT {column} FROM certificates");
        assert_eq!(
            sqlstate_as(&pool, "sinete_console", &sql).await?.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "{column}"
        );
    }
    // The metadata query the repo uses works for the console.
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;
    let list = CertificateRepo::default()
        .list_metadata(&mut tx, "acme")
        .await?;
    assert_eq!(list.len(), 1);
    tx.rollback().await?;

    // The edge sees nothing; no role can delete or write metadata.
    assert_eq!(
        sqlstate_as(&pool, "sinete_edge", "SELECT id FROM certificates")
            .await?
            .as_deref(),
        Some(INSUFFICIENT_PRIVILEGE)
    );
    for role in ["sinete_vault", "sinete_console", "sinete_edge"] {
        for sql in [
            "DELETE FROM certificates",
            "UPDATE certificates SET holder_name = 'x'",
            "UPDATE certificates SET envelope_ciphertext = '\\x00'",
        ] {
            assert_eq!(
                sqlstate_as(&pool, role, sql).await?.as_deref(),
                Some(INSUFFICIENT_PRIVILEGE),
                "{role}: {sql}"
            );
        }
    }
    for sql in [
        "UPDATE certificates SET status = 'revoked', revoked_at = now()",
        "UPDATE certificates SET kek_version = 7",
    ] {
        assert_eq!(
            sqlstate_as(&pool, "sinete_console", sql).await?.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "{sql}"
        );
    }
    Ok(())
}

#[sqlx::test]
async fn key_material_is_immutable_and_revocation_one_way(pool: PgPool) -> TestResult {
    let db = Db::from_pool(pool.clone());
    let kek = LocalKekProvider::generate("local:test")?;
    let receipt = import(&db, &kek, "acme", "A:12345678901").await?;
    for sql in [
        "UPDATE certificates SET envelope_ciphertext = '\\x00'",
        "UPDATE certificates SET chain_der = '{}'",
        "UPDATE certificates SET org = 'other'",
        "DELETE FROM certificates",
    ] {
        // Even the owner role hits the trigger.
        let state = sqlstate(sqlx::query(AssertSqlSafe(sql)).execute(&pool).await);
        assert_eq!(state.as_deref(), Some(RESTRICT_VIOLATION), "{sql}");
    }

    let repo = CertificateRepo::default();
    let actor = ActorId::new("user:ana");
    repo.revoke(&db, "acme", receipt.id, &actor, "lost").await?;
    let mut conn = pool.acquire().await?;
    assert!(
        repo.get_active(&mut conn, "acme", receipt.id)
            .await?
            .is_none()
    );
    assert!(matches!(
        repo.revoke(&db, "acme", receipt.id, &actor, "again").await,
        Err(CertificateError::NotFound)
    ));
    let state = sqlstate(
        sqlx::query("UPDATE certificates SET status = 'active', revoked_at = NULL")
            .execute(&pool)
            .await,
    );
    assert_eq!(state.as_deref(), Some(RESTRICT_VIOLATION));
    Ok(())
}

#[sqlx::test]
async fn rewrap_moves_every_envelope_to_the_current_kek(pool: PgPool) -> TestResult {
    let db = Db::from_pool(pool.clone());
    let mut kek = LocalKekProvider::generate("local:test")?;
    let a = import(&db, &kek, "acme", "A:12345678901").await?;
    let b = import(&db, &kek, "beta", "B:12345678901").await?;
    let old: Vec<u8> =
        sqlx::query_scalar("SELECT envelope_ciphertext FROM certificates WHERE id = $1")
            .bind(a.id)
            .fetch_one(&pool)
            .await?;
    let v2 = kek.rotate()?;
    let repo = CertificateRepo::default();
    let actor = ActorId::new("user:ops");
    let report = repo.rewrap_all(&db, &kek, &actor, 1).await?;
    assert_eq!(report.rewrapped, 2);
    assert_eq!(report.kek, v2);
    let mut conn = pool.acquire().await?;
    assert_eq!(repo.count_not_wrapped_by(&mut conn, &v2).await?, 0);
    // Ciphertext unchanged; still opens after the old version is retired.
    kek.retire(1);
    for (org, id) in [("acme", a.id), ("beta", b.id)] {
        let r = repo
            .get_active(&mut conn, org, id)
            .await?
            .ok_or("missing")?;
        assert_eq!(r.metadata.kek, v2);
        crypto::open(&kek, &r.id_string(), &r.envelope)?;
    }
    let now: Vec<u8> =
        sqlx::query_scalar("SELECT envelope_ciphertext FROM certificates WHERE id = $1")
            .bind(a.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(old, now);
    // A second run has nothing to do.
    assert_eq!(repo.rewrap_all(&db, &kek, &actor, 10).await?.rewrapped, 0);
    Ok(())
}

#[sqlx::test]
async fn policy_versions_validate_cas_and_never_change(pool: PgPool) -> TestResult {
    let store = PolicyStore;
    let mut tx = pool.begin().await?;
    assert!(matches!(
        store
            .insert(
                &mut tx,
                "acme",
                "permit(principal, action, resource) when { nonsense };",
                "admin:ana",
                None,
                None
            )
            .await,
        Err(PolicyStoreError::Invalid(_))
    ));
    tx.rollback().await?;

    let mut tx = pool.begin().await?;
    let v1 = store
        .insert(
            &mut tx,
            "acme",
            EXAMPLE_POLICIES,
            "admin:ana",
            Some(0),
            None,
        )
        .await?;
    tx.commit().await?;
    assert_eq!(v1, 1);

    let mut tx = pool.begin().await?;
    assert!(matches!(
        store
            .insert(&mut tx, "acme", "", "admin:ana", Some(0), None)
            .await,
        Err(PolicyStoreError::Conflict {
            current: 1,
            base: 0
        })
    ));
    tx.rollback().await?;

    // Inserting text that bypasses Rust validation (owner role) is skipped
    // by the loader, which falls back to the newest valid version.
    sqlx::query(
        "INSERT INTO policy_sets (org, version, policies, sha256, created_by) \
         VALUES ('acme', 2, 'not cedar', decode(repeat('00', 32), 'hex'), 'owner')",
    )
    .execute(&pool)
    .await?;
    let mut conn = pool.acquire().await?;
    let loaded = store
        .load_latest_valid(&mut conn, "acme")
        .await?
        .ok_or("none")?;
    assert_eq!(loaded.version, 1);
    assert_eq!(loaded.skipped_invalid, vec![2]);
    assert!(store.load_latest_valid(&mut conn, "other").await?.is_none());

    for sql in [
        "UPDATE policy_sets SET policies = ''",
        "DELETE FROM policy_sets",
        "INSERT INTO policy_sets (org, version, policies, sha256, created_by) \
         VALUES ('acme', 9, '', decode(repeat('00', 32), 'hex'), 'owner')",
    ] {
        let state = sqlstate(sqlx::query(AssertSqlSafe(sql)).execute(&pool).await);
        assert_eq!(state.as_deref(), Some(RESTRICT_VIOLATION), "{sql}");
    }
    assert_eq!(
        sqlstate_as(
            &pool,
            "sinete_console",
            "INSERT INTO policy_sets (org, version, policies, sha256, created_by) \
             VALUES ('acme', 3, '', decode(repeat('00', 32), 'hex'), 'console')"
        )
        .await?
        .as_deref(),
        Some(INSUFFICIENT_PRIVILEGE)
    );
    Ok(())
}

#[sqlx::test]
async fn committed_policy_versions_are_notified(pool: PgPool) -> TestResult {
    let db = Db::from_pool(pool.clone());
    let mut listener = PolicyListener::connect(&db).await?;
    let mut tx = pool.begin().await?;
    PolicyStore
        .insert(&mut tx, "acme", EXAMPLE_POLICIES, "admin:ana", None, None)
        .await?;
    tx.commit().await?;
    let notice = tokio::time::timeout(std::time::Duration::from_secs(5), listener.next()).await??;
    assert_eq!(
        notice,
        PolicyNotice::Changed {
            org: "acme".into(),
            version: Some(1)
        }
    );
    Ok(())
}

fn change(kind: ChangeKind) -> Change {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::fill(&mut nonce).unwrap();
    Change {
        org: "acme".into(),
        proposed_by: "admin:ana".into(),
        nonce,
        issued_at: now,
        expires_at: now + 600,
        kind,
    }
}

fn approval(admin: &str, id: u8, count: u32) -> VerifiedApproval {
    VerifiedApproval {
        admin_id: admin.into(),
        credential_id: vec![id; 16],
        sign_count: count,
    }
}

async fn bootstrap_admins(pool: &PgPool) -> TestResult {
    let mut conn = pool.acquire().await?;
    let key = [vec![4u8], vec![1u8; 64]].concat();
    AdminStore
        .bootstrap(&mut conn, "acme", "admin:ana", &[1; 16], &key)
        .await?;
    AdminStore
        .bootstrap(&mut conn, "acme", "admin:bia", &[2; 16], &key)
        .await?;
    Ok(())
}

#[sqlx::test]
async fn approved_changes_apply_once_and_counters_only_grow(pool: PgPool) -> TestResult {
    bootstrap_admins(&pool).await?;
    let db = Db::from_pool(pool.clone());
    let ledger = LedgerStore::main();
    let c = change(ChangeKind::PolicySet {
        base_version: 0,
        policies: EXAMPLE_POLICIES.into(),
    });
    let bytes = c.encode()?;
    let approvals = [approval("admin:ana", 1, 5), approval("admin:bia", 2, 9)];
    let applied = apply_change(&db, &ledger, &c, &bytes, &approvals, 2).await?;
    assert_eq!(applied.policy_version, Some(1));

    // Replay of the same bytes is refused.
    assert!(matches!(
        apply_change(&db, &ledger, &c, &bytes, &approvals, 2).await,
        Err(ChangeApplyError::AlreadyApplied)
    ));
    // A new change reusing the old counters is refused.
    let c2 = change(ChangeKind::PolicySet {
        base_version: 1,
        policies: EXAMPLE_POLICIES.into(),
    });
    assert!(matches!(
        apply_change(&db, &ledger, &c2, &c2.encode()?, &approvals, 2).await,
        Err(ChangeApplyError::StaleApproval)
    ));
    // Stale base version.
    let c3 = change(ChangeKind::PolicySet {
        base_version: 0,
        policies: EXAMPLE_POLICIES.into(),
    });
    let fresh = [approval("admin:ana", 1, 6), approval("admin:bia", 2, 10)];
    assert!(matches!(
        apply_change(&db, &ledger, &c3, &c3.encode()?, &fresh, 2).await,
        Err(ChangeApplyError::Policy(PolicyStoreError::Conflict { .. }))
    ));
    // Nothing of the failed attempts stuck: counters are as after the first.
    let counts: Vec<i64> =
        sqlx::query_scalar("SELECT sign_count FROM admin_credentials ORDER BY credential_id")
            .fetch_all(&pool)
            .await?;
    assert_eq!(counts, vec![5, 9]);
    let applied_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM applied_changes")
        .fetch_one(&pool)
        .await?;
    assert_eq!(applied_rows, 1);

    // Removing a credential that would leave one admin breaks the quorum.
    let c4 = change(ChangeKind::RemoveAdminCredential {
        credential_id: vec![2; 16],
    });
    assert!(matches!(
        apply_change(&db, &ledger, &c4, &c4.encode()?, &fresh, 2).await,
        Err(ChangeApplyError::WouldBreakQuorum)
    ));

    // Neither console nor edge can register credentials or record changes.
    for role in ["sinete_console", "sinete_edge"] {
        for sql in [
            "INSERT INTO admin_credentials (credential_id, org, admin_id, public_key) \
             VALUES ('\\x09', 'acme', 'x', '\\x04')",
            "UPDATE admin_credentials SET sign_count = 0",
            "INSERT INTO applied_changes (change_sha256, org, kind, proposed_by, approved_by, change, ledger_seq) \
             VALUES (decode(repeat('00', 32), 'hex'), 'acme', 'k', 'p', '{a}', '\\x00', 1)",
        ] {
            assert_eq!(
                sqlstate_as(&pool, role, sql).await?.as_deref(),
                Some(INSUFFICIENT_PRIVILEGE),
                "{role}: {sql}"
            );
        }
    }
    // Counters cannot go back, even for the owner.
    let state = sqlstate(
        sqlx::query("UPDATE admin_credentials SET sign_count = 0")
            .execute(&pool)
            .await,
    );
    assert_eq!(state.as_deref(), Some(RESTRICT_VIOLATION));
    Ok(())
}
