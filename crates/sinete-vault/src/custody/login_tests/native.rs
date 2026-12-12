//! Tests of the native routes (plan 0006, slice V): the list of certificates a
//! person may use natively on a computer, and one signature, at router level
//! against the database.
//!
//! What this proves: the Vault's own checks (session, release, device-key
//! proof and replay, the organization's switch, the grant and its
//! confirmation, the budget), the signature of all six schemes against the
//! certificate's public key, and that the ledger event is written in the
//! transaction that releases the signature. What it does not prove: that the
//! gateway forwards these paths with the right headers (the gateway tests do),
//! or that the real agent signs the proof as written in
//! `docs/protocol/protocol.md`.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "test code; the assertions never print tokens, proofs or signatures"
)]

use std::time::Duration;

use aws_lc_rs::digest::{
    Algorithm, SHA256 as HASH_SHA256, SHA384 as HASH_SHA384, SHA512 as HASH_SHA512,
};
use aws_lc_rs::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
    UnparsedPublicKey, VerificationAlgorithm,
};
use sinete_keys::a1::CertificateContext;
use zeroize::Zeroizing;

use super::pairing::{dev, machine, pair, pair_unreleased};
use super::*;
use crate::login::device_key::{proof_message, testing::sign_as};

const CERTIFICATES: &str = "/agent/native/certificates";
const SIGN: &str = "/agent/native/sign";

/// A person with a released computer, an organization that may or may not have
/// native use on, and one certificate in the Vault.
struct Fixture {
    h: Harness,
    app: Replica,
    person: Seeded,
    token: String,
    organization: Uuid,
    user: Uuid,
    cert: Uuid,
    version: Uuid,
}

/// Seals the synthetic A1 for `version`, with the harness's wrapping key.
fn sealed(h: &Harness, organization: Uuid, version: Uuid) -> sinete_keys::a1::SealedA1 {
    let vault = LocalA1Vault::from_mounted_kek(h.kek_id, &h.kek_path).unwrap();
    let (bundle, password) = sinete_keys::a1::synthetic_pkcs12();
    vault
        .import_pkcs12(
            CertificateContext {
                organization_id: organization,
                certificate_id: version,
            },
            &Zeroizing::new(bundle.to_vec()),
            &SecretString::from(password.to_owned()),
        )
        .unwrap()
}

/// Puts one certificate in the inventory and returns its id and version.
async fn add_certificate(h: &Harness, organization: Uuid, label: &str) -> (Uuid, Uuid) {
    let (id, version) = (Uuid::now_v7(), Uuid::now_v7());
    let sealed = sealed(h, organization, version);
    sqlx::query(
        "INSERT INTO custody.vault_a1_inventory
            (id, organization_id, label, version_id, certificate_der, envelope, fingerprint)
         VALUES ($1, $2, $3, $4, $5, $6, repeat('a', 64))",
    )
    .bind(id)
    .bind(organization)
    .bind(label)
    .bind(version)
    .bind(sealed.certificate_der)
    .bind(sealed.envelope)
    .execute(&h.pool)
    .await
    .unwrap();
    (id, version)
}

async fn fixture(pool: PgPool) -> Fixture {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let token = pair(&h, &app, &person, "PC-1").await;
    let organization = h.seed_organization().await;
    let user: Uuid =
        sqlx::query_scalar("SELECT user_id FROM custody.console_sessions WHERE id = $1")
            .bind(person.id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    let (cert, version) = add_certificate(&h, organization, "Fixture A1").await;
    Fixture {
        h,
        app,
        person,
        token,
        organization,
        user,
        cert,
        version,
    }
}

impl Fixture {
    /// Native use on or off for the organization.
    async fn set_native_use(&self, enabled: bool) {
        sqlx::query(
            "INSERT INTO custody.native_use_settings (organization_id, enabled, revision, updated_by)
             VALUES ($1, $2, 1, $3)
             ON CONFLICT (organization_id) DO UPDATE SET enabled = EXCLUDED.enabled",
        )
        .bind(self.organization)
        .bind(enabled)
        .bind(self.user)
        .execute(&self.h.pool)
        .await
        .unwrap();
    }

    /// A native grant for `certificate`, for the person or, with `None`, the
    /// whole organization.
    async fn grant(&self, certificate: Uuid, person: Option<Uuid>, confirmation: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO custody.native_use_grants
               (organization_id, user_id, certificate_id, confirmation, active, revision)
             VALUES ($1, $2, $3, $4, TRUE, 1) RETURNING id",
        )
        .bind(self.organization)
        .bind(person)
        .bind(certificate)
        .bind(confirmation)
        .fetch_one(&self.h.pool)
        .await
        .unwrap()
    }

    /// A selection for this certificate at the requested revision, including
    /// when there is no grant and the Vault must reject it.
    async fn id_at(&self, revision: i64) -> String {
        let grant = sqlx::query_scalar(
            "SELECT id FROM custody.native_use_grants
             WHERE certificate_id = $1 AND (user_id = $2 OR user_id IS NULL)
             ORDER BY active DESC, (user_id IS NOT NULL) DESC LIMIT 1",
        )
        .bind(self.cert)
        .bind(self.user)
        .fetch_optional(&self.h.pool)
        .await
        .unwrap()
        .unwrap_or_else(Uuid::now_v7);
        native_id(self.cert, self.version, grant, revision)
    }

    /// The person's confirmation of their identity, valid for five minutes.
    async fn confirm_identity(&self) {
        sqlx::query(
            "UPDATE custody.console_sessions
             SET oidc_use_confirmed_until = clock_timestamp() + interval '5 minutes'
             WHERE id = $1",
        )
        .bind(self.person.id)
        .execute(&self.h.pool)
        .await
        .unwrap();
    }

    async fn events_of(&self, kind: EventKind) -> Vec<DecodedEvent> {
        self.h
            .events()
            .await
            .into_iter()
            .filter(|event| event.kind == Some(kind))
            .collect()
    }

    /// The list as the agent would ask it, with a proof by `PC-1`.
    async fn list(&self) -> Reply {
        let body = list_body(&self.token, "PC-1", "PC-1", unix_now(), &new_nonce());
        let request = call(
            "POST",
            CERTIFICATES,
            Some(&self.h.gateway),
            &[("content-type", "application/json")],
            &body.to_string(),
        );
        // The 3 MiB DER limit allows a little over 4 MiB of JSON.
        self.app.send_with_limit(request, 5 << 20).await
    }

    /// One signature as the agent would ask it, with a proof by `PC-1`.
    async fn sign(&self, certificate_id: &str, algorithm: &str, digest: &[u8]) -> Reply {
        let body = Signing::new(&self.token, "PC-1", certificate_id, algorithm, digest).body();
        machine(&self.h, &self.app, SIGN, &body).await
    }
}

fn native_id(cert: Uuid, version: Uuid, grant: Uuid, revision: i64) -> String {
    format!(
        "nat.{}.{}.{}.{revision}",
        cert.simple(),
        version.simple(),
        grant.simple()
    )
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn new_nonce() -> String {
    let mut bytes = [0_u8; 16];
    rand::fill(&mut bytes).unwrap();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The proof the agent writes: the device key's signature over the route, the
/// device, the token's hash, the timestamp, the nonce and the route's fields.
fn proof(
    signer: &str,
    path: &str,
    device_id: &str,
    token: &str,
    timestamp: i64,
    nonce: &str,
    fields: &[&[u8]],
) -> String {
    let hash = digest(&SHA256, token.as_bytes());
    let token_hash: &[u8] = hash.as_ref();
    let timestamp = timestamp.to_string();
    let nonce = URL_SAFE_NO_PAD.decode(nonce).unwrap();
    let mut parts: Vec<&[u8]> = vec![
        path.as_bytes(),
        device_id.as_bytes(),
        token_hash,
        timestamp.as_bytes(),
        &nonce,
    ];
    parts.extend_from_slice(fields);
    URL_SAFE_NO_PAD.encode(sign_as(&dev(signer), &proof_message(&parts)))
}

/// A list request of the computer `label`, signed by the key of `signer`.
fn list_body(token: &str, label: &str, signer: &str, timestamp: i64, nonce: &str) -> Value {
    let device = dev(label);
    json!({
        "device_id": device,
        "token": token,
        "timestamp": timestamp,
        "nonce": nonce,
        "proof": proof(signer, CERTIFICATES, &device, token, timestamp, nonce, &[]),
    })
}

/// A signature request, every field open to change before it is signed.
struct Signing<'a> {
    token: &'a str,
    label: &'a str,
    signer: &'a str,
    timestamp: i64,
    nonce: String,
    certificate_id: &'a str,
    algorithm: &'a str,
    digest: &'a [u8],
    program: Option<[&'a str; 3]>,
}

impl<'a> Signing<'a> {
    fn new(
        token: &'a str,
        label: &'a str,
        certificate_id: &'a str,
        algorithm: &'a str,
        digest: &'a [u8],
    ) -> Self {
        Self {
            token,
            label,
            signer: label,
            timestamp: unix_now(),
            nonce: new_nonce(),
            certificate_id,
            algorithm,
            digest,
            program: None,
        }
    }

    fn body(&self) -> Value {
        let device = dev(self.label);
        let [path, sha256, publisher] = self.program.unwrap_or_default();
        let fields: [&[u8]; 6] = [
            self.certificate_id.as_bytes(),
            self.algorithm.as_bytes(),
            self.digest,
            path.as_bytes(),
            sha256.as_bytes(),
            publisher.as_bytes(),
        ];
        let mut body = json!({
            "device_id": device,
            "token": self.token,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "proof": proof(
                self.signer, SIGN, &device, self.token, self.timestamp, &self.nonce, &fields,
            ),
            "certificate_id": self.certificate_id,
            "algorithm": self.algorithm,
            "digest": URL_SAFE_NO_PAD.encode(self.digest),
        });
        if self.program.is_some() {
            body["program"] = json!({"path": path, "sha256": sha256, "publisher": publisher});
        }
        body
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

fn sha256_of(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

fn denied_reason(reply: &Reply) -> String {
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    reply.json()["denied"].as_str().unwrap().to_owned()
}

// ---------------------------------------------------------------------------
// The list.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_list_names_the_organization_and_the_person_when_printable(pool: PgPool) {
    let f = fixture(pool).await;
    let list = f.list().await.json();
    assert_eq!(list["organization"], "Fixture Org");
    assert_eq!(list["person"], "Seeded");

    // A name with a control character is left out, not repaired.
    sqlx::query("UPDATE custody.console_users SET display_name = E'Ana\\x07Lima' WHERE id = $1")
        .bind(f.user)
        .execute(&f.h.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE custody.console_organizations SET name = E'Org\\x1bX' WHERE id = $1")
        .bind(f.organization)
        .execute(&f.h.pool)
        .await
        .unwrap();
    let list = f.list().await.json();
    assert_eq!(list["released"], true);
    assert!(list.get("person").is_none() && list.get("organization").is_none());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_list_returns_only_certificates_with_a_native_grant(pool: PgPool) {
    let f = fixture(pool).await;
    // Native use is off for an organization that never turned it on.
    let reply = f.list().await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["released"], true);
    assert!(reply.json()["certificates"].as_array().unwrap().is_empty());

    // On, but no grant names the certificate.
    f.set_native_use(true).await;
    assert!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // A portal rule is not a native grant: the native path never reads it.
    sqlx::query(
        "INSERT INTO custody.a1_usage_grants
           (organization_id, user_id, certificate_id, application_id, confirmation, active, revision)
         VALUES ($1, $2, $3, 'br/ecac', 'provider_session', TRUE, 1)",
    )
    .bind(f.organization)
    .bind(f.user)
    .bind(f.cert)
    .execute(&f.h.pool)
    .await
    .unwrap();
    assert!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Another person's grant is not this person's.
    let other = f.h.seed(&Seed::new()).await;
    let other_user: Uuid =
        sqlx::query_scalar("SELECT user_id FROM custody.console_sessions WHERE id = $1")
            .bind(other.id)
            .fetch_one(&f.h.pool)
            .await
            .unwrap();
    f.grant(f.cert, Some(other_user), "provider_session").await;
    assert!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // The person's own grant lists it; the organization's grant lists another.
    sqlx::query("UPDATE custody.native_use_grants SET user_id = $1 WHERE user_id = $2")
        .bind(f.user)
        .bind(other_user)
        .execute(&f.h.pool)
        .await
        .unwrap();
    let (second, second_version) = add_certificate(&f.h, f.organization, "Second A1").await;
    let second_grant = f.grant(second, None, "verified_mfa").await;
    let first_list = f.list().await.json();
    let certificates = first_list["certificates"].as_array().unwrap();
    assert_eq!(certificates.len(), 2);
    let expected = f.id_at(1).await;
    let first = certificates.iter().find(|c| c["id"] == expected).unwrap();
    assert_eq!(first["label"], "Fixture A1");
    assert_eq!(first["ready"], true);
    assert!(first["not_after"].as_i64().unwrap() > unix_now());
    let der = base64::engine::general_purpose::STANDARD
        .decode(first["chain"][0].as_str().unwrap())
        .unwrap();
    assert_eq!(
        der,
        sealed(&f.h, f.organization, f.version).certificate_der,
        "the leaf is the certificate in the inventory"
    );
    let org_wide = certificates
        .iter()
        .find(|c| c["id"] == native_id(second, second_version, second_grant, 1))
        .unwrap();
    // `verified_mfa` is not met until the person confirmed their identity.
    assert_eq!(org_wide["ready"], false);
    assert_eq!(first_list["list_revision"].as_str().unwrap().len(), 64);
    f.confirm_identity().await;
    let confirmed = f.list().await.json();
    assert_ne!(confirmed["list_revision"], first_list["list_revision"]);
    assert!(
        confirmed["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["ready"] == true)
    );

    // Withdrawing the grants empties the list again.
    sqlx::query("UPDATE custody.native_use_grants SET active = FALSE")
        .execute(&f.h.pool)
        .await
        .unwrap();
    assert!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_list_does_not_read_grants_while_the_setting_is_being_disabled(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;

    let mut change = f.h.pool.begin().await.unwrap();
    sqlx::query("UPDATE custody.native_use_settings SET enabled = FALSE")
        .execute(&mut *change)
        .await
        .unwrap();
    assert_eq!(f.list().await.status, StatusCode::SERVICE_UNAVAILABLE);
    change.commit().await.unwrap();

    let reply = f.list().await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.json()["certificates"].as_array().unwrap().is_empty());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_list_pages_past_unusable_candidates(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let expected = f.id_at(1).await;
    sqlx::query(
        "WITH earlier AS (
             INSERT INTO custody.vault_a1_inventory
                 (id, organization_id, label, version_id, certificate_der, envelope, fingerprint)
             SELECT ('00000000-0000-0000-0000-' || lpad(n::text, 12, '0'))::uuid,
                    $1, 'Unusable', gen_random_uuid(), decode('00', 'hex'), source.envelope,
                    source.fingerprint
             FROM generate_series(1, 129) AS n
             CROSS JOIN custody.vault_a1_inventory AS source WHERE source.id = $2
             RETURNING id
         )
         INSERT INTO custody.native_use_grants
             (organization_id, user_id, certificate_id, confirmation, active, revision)
         SELECT $1, $3, id, 'provider_session', TRUE, 1 FROM earlier",
    )
    .bind(f.organization)
    .bind(f.cert)
    .bind(f.user)
    .execute(&f.h.pool)
    .await
    .unwrap();

    let reply = f.list().await;
    assert_eq!(reply.status, StatusCode::OK);
    let listing = reply.json();
    let certificates = listing["certificates"].as_array().unwrap();
    assert_eq!(certificates.len(), 1);
    assert_eq!(certificates[0]["id"], expected);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_list_counts_chain_der_bytes_before_base64(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 99999, 1],
            vec![0; 48 * 1024],
        ));
    let key = rcgen::KeyPair::generate().unwrap();
    let issuer = params.self_signed(&key).unwrap();

    for (number, expected) in [(13, StatusCode::OK), (4, StatusCode::SERVICE_UNAVAILABLE)] {
        sqlx::query(
            "WITH added AS (
                 INSERT INTO custody.vault_a1_inventory
                     (id, organization_id, label, version_id, certificate_der, envelope, fingerprint,
                      certificate_intermediates)
                 SELECT gen_random_uuid(), $1, 'Long chain', gen_random_uuid(),
                        source.certificate_der, source.envelope, source.fingerprint,
                        array_fill($3::bytea, ARRAY[4])
                 FROM generate_series(1, $4::integer)
                 CROSS JOIN custody.vault_a1_inventory AS source WHERE source.id = $2
                 RETURNING id
             )
             INSERT INTO custody.native_use_grants
                 (organization_id, user_id, certificate_id, confirmation, active, revision)
             SELECT $1, $5, id, 'provider_session', TRUE, 1 FROM added",
        )
        .bind(f.organization)
        .bind(f.cert)
        .bind(issuer.der().as_ref())
        .bind(number)
        .bind(f.user)
        .execute(&f.h.pool)
        .await
        .unwrap();

        let reply = f.list().await;
        assert_eq!(reply.status, expected);
        if expected == StatusCode::OK {
            assert!(reply.body.len() > 3 * 1024 * 1024);
            assert_eq!(reply.json()["certificates"].as_array().unwrap().len(), 13);
        }
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_routes_refuse_a_stale_replica_even_with_a_current_session(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    let grant = f.grant(f.cert, None, "provider_session").await;
    let id = native_id(f.cert, f.version, grant, 1);
    Harness::activate(&f.h.pool, &f.h.fingerprint, 1).await;
    let current = f.h.replica().await;
    let person = f.h.seed(&Seed::new()).await;
    let token = pair(&f.h, &current, &person, "PC-2").await;
    let listing = list_body(&token, "PC-2", "PC-2", unix_now(), &new_nonce());
    let digest = sha256_of(b"active registration only");
    let signing = Signing::new(&token, "PC-2", &id, "rsa-pss-sha256", &digest).body();

    for (path, body) in [(CERTIFICATES, listing), (SIGN, signing)] {
        let stale = machine(&f.h, &f.app, path, &body).await;
        assert_eq!(stale.status, StatusCode::SERVICE_UNAVAILABLE);
        // The same proof is still usable on the current replica.
        assert_eq!(
            machine(&f.h, &current, path, &body).await.status,
            StatusCode::OK
        );
    }
    assert_eq!(f.events_of(EventKind::CertificateUsedNative).await.len(), 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_list_of_an_unreleased_or_revoked_device_is_empty_or_401(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    assert_eq!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // A computer nobody released proves itself and is told it is not released.
    let waiting = pair_unreleased(&f.h, &f.app, &f.person, "PC-2").await;
    let body = list_body(&waiting, "PC-2", "PC-2", unix_now(), &new_nonce());
    let reply = machine(&f.h, &f.app, CERTIFICATES, &body).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["released"], false);
    assert!(reply.json()["certificates"].as_array().unwrap().is_empty());

    // A revoked computer, a revoked session and an unknown token are all the
    // same 401.
    sqlx::query(
        "UPDATE custody.devices SET revoked_at = clock_timestamp(), revoked_by = first_paired_by
         WHERE device_id = $1",
    )
    .bind(dev("PC-1"))
    .execute(&f.h.pool)
    .await
    .unwrap();
    let revoked = f.list().await;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED);
    assert!(!revoked.body.contains("certificates"));
    let unknown = format!("sat.{}", "A".repeat(43));
    let body = list_body(&unknown, "PC-2", "PC-2", unix_now(), &new_nonce());
    assert_eq!(
        machine(&f.h, &f.app, CERTIFICATES, &body).await.status,
        StatusCode::UNAUTHORIZED
    );
    sqlx::query("UPDATE custody.agent_sessions SET revoked_at = clock_timestamp()")
        .execute(&f.h.pool)
        .await
        .unwrap();
    let body = list_body(&waiting, "PC-2", "PC-2", unix_now(), &new_nonce());
    assert_eq!(
        machine(&f.h, &f.app, CERTIFICATES, &body).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_valid_proof_from_an_unreleased_device_consumes_its_nonce(pool: PgPool) {
    let f = fixture(pool).await;
    let waiting = pair_unreleased(&f.h, &f.app, &f.person, "PC-2").await;
    let id = f.id_at(1).await;
    let digest = sha256_of(b"unreleased computer");
    let signing = Signing::new(&waiting, "PC-2", &id, "rsa-pss-sha256", &digest);
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &signing.body()).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.h.count("custody.native_proof_nonces").await, 1);
    let spent: i32 = sqlx::query_scalar(
        "SELECT used FROM custody.native_http_counters WHERE dimension = 'device' AND client_key = $1",
    )
    .bind(dev("PC-2"))
    .fetch_one(&f.h.pool)
    .await
    .unwrap();
    assert_eq!(spent, 1);
    assert!(f.events_of(EventKind::PolicyDenied).await.is_empty());
}

async fn native_request_from(
    h: &Harness,
    app: &Replica,
    path: &str,
    address: &str,
    body: &Value,
) -> Reply {
    app.send(call(
        "POST",
        path,
        Some(&h.gateway),
        &[
            ("content-type", "application/json"),
            ("x-sinete-client-address", address),
        ],
        &body.to_string(),
    ))
    .await
}

/// Leave one request in a budget so the test exercises the boundary at the router.
async fn one_native_request_left(pool: &PgPool, dimension: &str, client: &str) {
    sqlx::query(
        "INSERT INTO custody.native_http_counters (dimension, client_key, window_start, used)
         VALUES ($1, $2, date_trunc('minute', clock_timestamp()), 119)",
    )
    .bind(dimension)
    .bind(client)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_http_budgets_are_shared_by_routes_and_replicas(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let replica = f.h.replica().await;
    let id = f.id_at(1).await;
    let digest = sha256_of(b"shared HTTP allowance");
    let list = || list_body(&f.token, "PC-1", "PC-1", unix_now(), &new_nonce());
    let sign = || Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest).body();

    room_in_the_minute().await;
    one_native_request_left(&f.h.pool, "address", "203.0.113.1").await;
    assert_eq!(
        native_request_from(&f.h, &f.app, CERTIFICATES, "203.0.113.1", &list())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        native_request_from(&f.h, &replica, SIGN, "203.0.113.1", &sign())
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        native_request_from(&f.h, &replica, SIGN, "203.0.113.2", &sign())
            .await
            .status,
        StatusCode::OK
    );

    sqlx::query("DELETE FROM custody.native_http_counters WHERE dimension = 'device'")
        .execute(&f.h.pool)
        .await
        .unwrap();
    one_native_request_left(&f.h.pool, "device", &dev("PC-1")).await;
    assert_eq!(
        native_request_from(&f.h, &replica, SIGN, "203.0.113.2", &sign())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        native_request_from(&f.h, &f.app, CERTIFICATES, "203.0.113.3", &list())
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_routes_refuse_a_browser_and_other_methods(pool: PgPool) {
    let f = fixture(pool).await;
    let body = list_body(&f.token, "PC-1", "PC-1", unix_now(), &new_nonce()).to_string();
    for path in [CERTIFICATES, SIGN] {
        for extra in [
            ("origin", ORIGIN),
            ("cookie", "a=b"),
            ("sec-fetch-site", "cross-site"),
        ] {
            let reply = f
                .app
                .send(call(
                    "POST",
                    path,
                    Some(&f.h.gateway),
                    &[("content-type", "application/json"), extra],
                    &body,
                ))
                .await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} {}", extra.0);
        }
        let not_json = f
            .app
            .send(call(
                "POST",
                path,
                Some(&f.h.gateway),
                &[("content-type", "text/plain")],
                &body,
            ))
            .await;
        assert_eq!(not_json.status, StatusCode::BAD_REQUEST, "{path}");
    }
}

// ---------------------------------------------------------------------------
// Signing.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_signs_all_six_schemes_and_verifies_with_the_public_key(pool: PgPool) {
    use x509_cert::{Certificate, der::Decode};
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let leaf =
        Certificate::from_der(&sealed(&f.h, f.organization, f.version).certificate_der).unwrap();
    let public_key = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap()
        .to_vec();
    let message = b"synthetic native operation";
    let cases: [(&str, &'static Algorithm, &'static dyn VerificationAlgorithm); 6] = [
        (
            "rsa-pkcs1-sha256",
            &HASH_SHA256,
            &RSA_PKCS1_2048_8192_SHA256,
        ),
        (
            "rsa-pkcs1-sha384",
            &HASH_SHA384,
            &RSA_PKCS1_2048_8192_SHA384,
        ),
        (
            "rsa-pkcs1-sha512",
            &HASH_SHA512,
            &RSA_PKCS1_2048_8192_SHA512,
        ),
        ("rsa-pss-sha256", &HASH_SHA256, &RSA_PSS_2048_8192_SHA256),
        ("rsa-pss-sha384", &HASH_SHA384, &RSA_PSS_2048_8192_SHA384),
        ("rsa-pss-sha512", &HASH_SHA512, &RSA_PSS_2048_8192_SHA512),
    ];
    for (algorithm, hash, verify_as) in cases {
        let to_sign = aws_lc_rs::digest::digest(hash, message);
        let reply = f.sign(&f.id_at(1).await, algorithm, to_sign.as_ref()).await;
        assert_eq!(reply.status, StatusCode::OK, "{algorithm}");
        let signature = URL_SAFE_NO_PAD
            .decode(reply.json()["signature"].as_str().unwrap())
            .unwrap();
        let verifier = UnparsedPublicKey::new(verify_as, &public_key);
        verifier.verify(message, &signature).unwrap();
        assert!(
            verifier.verify(b"another operation", &signature).is_err(),
            "{algorithm}"
        );
    }
    assert_eq!(f.events_of(EventKind::CertificateUsedNative).await.len(), 6);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_expired_intermediate_removes_the_certificate_and_denies_signing(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let listing = f.list().await.json();
    let id = listing["certificates"][0]["id"].as_str().unwrap();

    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let expired = params.self_signed(&key).unwrap();
    sqlx::query(
        "UPDATE custody.vault_a1_inventory SET certificate_intermediates = $1 WHERE id = $2",
    )
    .bind(vec![expired.der().to_vec()])
    .bind(f.cert)
    .execute(&f.h.pool)
    .await
    .unwrap();

    assert!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let reply = f
        .sign(id, "rsa-pss-sha256", &sha256_of(b"expired issuer"))
        .await;
    assert_eq!(denied_reason(&reply), "certificate_version");
    let denials = f.events_of(EventKind::PolicyDenied).await;
    assert_eq!(denials[0].get("reason"), Some("certificate_version"));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_refuses_wrong_digest_length_and_unknown_scheme(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let id = f.id_at(1).await;
    for (algorithm, length) in [
        ("rsa-pss-sha384", 32),
        ("rsa-pkcs1-sha256", 48),
        ("rsa-pkcs1-sha512", 32),
        ("rsa-pss-sha256", 64),
        ("rsa-pss-sha256", 0),
        ("rsa-pkcs1-sha1", 20),
        ("ecdsa-sha256", 32),
        ("RSA-PSS-SHA256", 32),
        ("", 32),
    ] {
        let reply = f.sign(&id, algorithm, &vec![7_u8; length]).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{algorithm} {length}"
        );
        assert!(!reply.body.contains("signature"));
    }
    // A certificate id that is not one is refused the same way.
    let reply = f.sign("nat.garbage", "rsa-pss-sha256", &[7; 32]).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    // A refusal of shape records nothing: no event, no nonce, no budget.
    assert!(
        f.h.events()
            .await
            .iter()
            .all(|e| e.kind != Some(EventKind::PolicyDenied))
    );
    assert_eq!(f.h.count("custody.native_proof_nonces").await, 0);
    assert_eq!(f.h.count("custody.native_use_counters").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_rejects_an_explicitly_empty_program_hash(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let id = f.id_at(1).await;
    let digest = sha256_of(b"optional program hash");
    let mut request = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
    request.program = Some(["", "", ""]);
    let mut body = request.body();
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &body).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(f.h.count("custody.native_proof_nonces").await, 0);

    body["program"].as_object_mut().unwrap().remove("sha256");
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &body).await.status,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_without_grant_is_denied_and_recorded(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    let digest = sha256_of(b"no grant");
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "native_grant");
    assert!(!reply.body.contains("signature"));

    // A portal rule does not authorize it either.
    sqlx::query(
        "INSERT INTO custody.a1_usage_grants
           (organization_id, user_id, certificate_id, application_id, confirmation, active, revision)
         VALUES ($1, $2, $3, 'br/ecac', 'provider_session', TRUE, 1)",
    )
    .bind(f.organization)
    .bind(f.user)
    .bind(f.cert)
    .execute(&f.h.pool)
    .await
    .unwrap();
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "native_grant");

    // A grant of the wrong revision, and a withdrawn one, are refused too.
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let reply = f.sign(&f.id_at(2).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "native_grant");
    sqlx::query("UPDATE custody.native_use_grants SET active = FALSE")
        .execute(&f.h.pool)
        .await
        .unwrap();
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "native_grant");

    // Each denial is a ledger event with its reason and no host.
    let denials = f.events_of(EventKind::PolicyDenied).await;
    assert_eq!(denials.len(), 4);
    for denial in &denials {
        assert_eq!(denial.get("reason"), Some("native_grant"));
        assert_eq!(denial.get("action"), Some("native_sign"));
        assert_eq!(denial.get("device"), Some(dev("PC-1").as_str()));
        assert!(denial.get("host").is_none() && denial.get("application_id").is_none());
    }
    assert!(
        f.events_of(EventKind::CertificateUsedNative)
            .await
            .is_empty()
    );
    // A certificate version that is not the current one is its own reason.
    let stale = native_id(f.cert, Uuid::now_v7(), Uuid::now_v7(), 1);
    let reply = f.sign(&stale, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "certificate_version");
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_applies_the_confirmation_of_the_grant(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "verified_mfa").await;
    let digest = sha256_of(b"needs confirmation");
    assert_eq!(f.list().await.json()["certificates"][0]["ready"], false);
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "confirmation_required");
    let denials = f.events_of(EventKind::PolicyDenied).await;
    let denial = &denials[0];
    assert_eq!(denial.get("reason"), Some("confirmation_required"));
    assert_eq!(denial.get("usage_revision"), Some("1"));
    assert_eq!(denial.get("usage_audience"), Some("person"));

    f.confirm_identity().await;
    assert_eq!(f.list().await.json()["certificates"][0]["ready"], true);
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(reply.status, StatusCode::OK);

    // The confirmation lapses, and the grant is refused again.
    sqlx::query(
        "UPDATE custody.console_sessions
         SET oidc_use_confirmed_until = clock_timestamp() - interval '1 second'
         WHERE id = $1",
    )
    .bind(f.person.id)
    .execute(&f.h.pool)
    .await
    .unwrap();
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "confirmation_required");

    assert_eq!(f.list().await.json()["certificates"][0]["ready"], false);

    // A live session suffices for provider_session even after MFA expires.
    sqlx::query("UPDATE custody.native_use_grants SET confirmation = 'provider_session'")
        .execute(&f.h.pool)
        .await
        .unwrap();
    assert_eq!(f.list().await.json()["certificates"][0]["ready"], true);
    assert_eq!(
        f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest)
            .await
            .status,
        StatusCode::OK
    );
    sqlx::query("UPDATE custody.agent_sessions SET revoked_at = clock_timestamp()")
        .execute(&f.h.pool)
        .await
        .unwrap();
    assert_eq!(
        f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_personal_grant_wins_even_when_only_the_organization_grant_is_ready(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "verified_mfa").await;
    f.grant(f.cert, None, "provider_session").await;

    let listing = f.list().await.json();
    let certificate = &listing["certificates"][0];
    assert_eq!(certificate["ready"], false);
    let id = certificate["id"].as_str().unwrap();
    let reply = f
        .sign(id, "rsa-pss-sha256", &sha256_of(b"personal grant"))
        .await;
    assert_eq!(denied_reason(&reply), "confirmation_required");
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_locks_only_the_preferred_grant(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    f.grant(f.cert, None, "provider_session").await;

    let listing = f.list().await.json();
    let id = listing["certificates"][0]["id"].as_str().unwrap();
    let mut edit = f.h.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM custody.native_use_grants WHERE user_id IS NULL FOR UPDATE")
        .fetch_one(&mut *edit)
        .await
        .unwrap();
    let digest = sha256_of(b"only the selected grant is locked");
    assert_eq!(
        f.sign(id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::OK
    );
    sqlx::query("SELECT id FROM custody.native_use_grants WHERE user_id IS NOT NULL FOR UPDATE")
        .fetch_one(&mut *edit)
        .await
        .unwrap();
    assert_eq!(
        f.sign(id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    edit.rollback().await.unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn withdrawing_a_grant_invalidates_its_id_even_at_the_same_effective_revision(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    f.grant(f.cert, None, "provider_session").await;

    let before = f.list().await.json();
    let id = before["certificates"][0]["id"].as_str().unwrap();
    sqlx::query("UPDATE custody.native_use_grants SET active = FALSE WHERE user_id = $1")
        .bind(f.user)
        .execute(&f.h.pool)
        .await
        .unwrap();
    let after = f.list().await.json();
    assert_ne!(before["list_revision"], after["list_revision"]);
    let new_id = after["certificates"][0]["id"].as_str().unwrap();
    assert_ne!(id, new_id);
    let digest = sha256_of(b"grant identity");
    assert_eq!(
        denied_reason(&f.sign(id, "rsa-pss-sha256", &digest).await),
        "native_grant"
    );
    assert_eq!(
        f.sign(new_id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_refuses_a_replayed_or_stale_proof(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let digest = sha256_of(b"replay");
    let id = f.id_at(1).await;

    // The same request twice: the second is a replay.
    let signing = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
    let first = machine(&f.h, &f.app, SIGN, &signing.body()).await;
    assert_eq!(first.status, StatusCode::OK);
    let replay = machine(&f.h, &f.app, SIGN, &signing.body()).await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert!(!replay.body.contains("signature"));

    // A proof outside the minute, in either direction, even with a fresh nonce.
    for offset in [-300, -65, 65, 300] {
        let mut signing = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
        signing.timestamp += offset;
        let reply = machine(&f.h, &f.app, SIGN, &signing.body()).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{offset}");
    }

    // A request changed after it was signed: another digest, scheme, certificate
    // or program claim, and a proof whose fields were left out.
    let other_digest = sha256_of(b"another");
    for tamper in 0..4 {
        let signing = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
        let mut body = signing.body();
        match tamper {
            0 => body["digest"] = json!(URL_SAFE_NO_PAD.encode(&other_digest)),
            1 => body["algorithm"] = json!("rsa-pkcs1-sha256"),
            2 => body["certificate_id"] = json!(f.id_at(2).await),
            _ => {
                body["program"] = json!({
                    "path": "/bin/other",
                    "sha256": hex(&other_digest),
                    "publisher": "",
                });
            }
        }
        let reply = machine(&f.h, &f.app, SIGN, &body).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "tamper {tamper}");
    }
    // A list proof is not a signature proof: the path is signed.
    let mut body = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest).body();
    body["proof"] = list_body(
        &f.token,
        "PC-1",
        "PC-1",
        unix_now(),
        body["nonce"].as_str().unwrap(),
    )["proof"]
        .clone();
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &body).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Only the one signature was ever made.
    assert_eq!(f.events_of(EventKind::CertificateUsedNative).await.len(), 1);

    // A proof that is not 64 bytes, and a nonce that is too short, are refused.
    let mut body = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest).body();
    body["proof"] = json!(URL_SAFE_NO_PAD.encode([1_u8; 63]));
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &body).await.status,
        StatusCode::UNAUTHORIZED
    );
    let mut short = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
    short.nonce = URL_SAFE_NO_PAD.encode([3_u8; 8]);
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &short.body()).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_refuses_a_proof_by_another_devices_key(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let second_token = pair(&f.h, &f.app, &f.person, "PC-2").await;
    let digest = sha256_of(b"another key");
    let id = f.id_at(1).await;

    // PC-1's session and name, PC-2's key.
    let mut signing = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
    signing.signer = "PC-2";
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &signing.body()).await.status,
        StatusCode::UNAUTHORIZED
    );
    // PC-2's name and key with PC-1's token: a session is for one device.
    let signing = Signing::new(&f.token, "PC-2", &id, "rsa-pss-sha256", &digest);
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &signing.body()).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Each computer with its own key and token is fine.
    for (token, label) in [(&f.token, "PC-1"), (&second_token, "PC-2")] {
        let signing = Signing::new(token, label, &id, "rsa-pss-sha256", &digest);
        assert_eq!(
            machine(&f.h, &f.app, SIGN, &signing.body()).await.status,
            StatusCode::OK,
            "{label}"
        );
    }
    // A device that has no key on record cannot prove anything.
    sqlx::query("UPDATE custody.devices SET public_key = NULL WHERE device_id = $1")
        .bind(dev("PC-1"))
        .execute(&f.h.pool)
        .await
        .unwrap();
    let signing = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &signing.body()).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_is_refused_when_the_organization_has_native_off(pool: PgPool) {
    let f = fixture(pool).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let digest = sha256_of(b"off");
    // No setting at all.
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "native_off");
    // Explicitly off.
    f.set_native_use(false).await;
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "native_off");
    assert!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Both denials are recorded, and nothing was signed.
    let denials = f.events_of(EventKind::PolicyDenied).await;
    assert_eq!(denials.len(), 2);
    assert!(
        denials
            .iter()
            .all(|e| e.get("reason") == Some("native_off"))
    );
    // On: the same grant signs.
    f.set_native_use(true).await;
    assert_eq!(
        f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest)
            .await
            .status,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn ledger_event_has_person_device_certificate_scheme_digest_hash_time_and_no_host(
    pool: PgPool,
) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, None, "provider_session").await;
    let digest = sha256_of(b"audited");
    let before = unix_now();
    let id = f.id_at(1).await;
    let mut signing = Signing::new(&f.token, "PC-1", &id, "rsa-pss-sha256", &digest);
    let program_hash = "b".repeat(64);
    signing.program = Some([
        "C:/Program Files/Browser/browser.exe",
        program_hash.as_str(),
        "Example Corp",
    ]);
    let reply = machine(&f.h, &f.app, SIGN, &signing.body()).await;
    assert_eq!(reply.status, StatusCode::OK);
    let events = f.events_of(EventKind::CertificateUsedNative).await;
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.kind_name, "sinete.certificate.used_native");
    assert_eq!(event.actor.as_str(), format!("user:{}", f.user));
    assert_eq!(
        event.get("organization_id"),
        Some(f.organization.to_string().as_str())
    );
    assert_eq!(event.get("device"), Some(dev("PC-1").as_str()));
    assert_eq!(
        event.get("certificate_id"),
        Some(f.cert.to_string().as_str())
    );
    assert_eq!(
        event.get("version_id"),
        Some(f.version.to_string().as_str())
    );
    assert_eq!(event.get("scheme"), Some("rsa-pss-sha256"));
    let expected_hash = hex(&sha256_of(&digest));
    assert_eq!(event.get("digest_sha256"), Some(expected_hash.as_str()));
    let at: i64 = event.get("used_at").unwrap().parse().unwrap();
    assert!((before..=unix_now() + 1).contains(&at));
    assert_eq!(event.get("usage_revision"), Some("1"));
    assert_eq!(event.get("usage_audience"), Some("organization"));
    // The agent's claim about the program is recorded under names that say it
    // is a claim.
    assert_eq!(
        event.get("program_claim_path"),
        Some("C:/Program Files/Browser/browser.exe")
    );
    assert_eq!(
        event.get("program_claim_sha256"),
        Some(program_hash.as_str())
    );
    assert_eq!(event.get("program_claim_publisher"), Some("Example Corp"));
    // No host, no portal, no URL, and not the digest itself.
    for (key, value) in &event.attributes {
        assert!(
            !["host", "app", "url", "portal", "application"]
                .iter()
                .any(|word| key.contains(word)),
            "{key}"
        );
        assert!(!value.contains(&URL_SAFE_NO_PAD.encode(&digest)), "{key}");
    }
    // The answer names the ledger entry that holds it.
    assert!(reply.json()["ledger_seq"].as_u64().is_some());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn signature_is_released_only_after_commit(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    sqlx::query(
        "ALTER TABLE public.ledger_entries ADD CONSTRAINT fixture_reject_native
         CHECK (kind <> 'sinete.certificate.used_native')",
    )
    .execute(&f.h.pool)
    .await
    .unwrap();
    let digest = sha256_of(b"no event, no signature");
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    // The ledger refused the event: no signature left, and nothing of the
    // signature's transaction stayed behind (not the budget, not the nonce).
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!reply.body.contains("signature"));
    assert!(
        f.events_of(EventKind::CertificateUsedNative)
            .await
            .is_empty()
    );
    assert_eq!(f.h.count("custody.native_use_counters").await, 0);
    assert_eq!(f.h.count("custody.native_proof_nonces").await, 0);
}

/// Waits for the start of a minute if fewer than ten seconds of this one are
/// left, so the counters a test fills are the ones the Vault reads.
async fn room_in_the_minute() {
    let second = u64::try_from(unix_now()).unwrap() % 60;
    if second >= 50 {
        tokio::time::sleep(Duration::from_secs(61 - second)).await;
    }
}

/// Retry-After should name the boundary of the exhausted UTC window.
fn assert_budget_reset(reply: &Reply, before: i64, window: i64) {
    let delay: i64 = reply.headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=window).contains(&delay));
    let reset = (before.div_euclid(window) + 1) * window;
    assert!((before..=unix_now()).contains(&(reset - delay)));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn budget_denies_after_the_limit_and_records_it(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    room_in_the_minute().await;
    let device = dev("PC-1");
    let fill = |minute: i32, day: i32| {
        let device = device.clone();
        let pool = f.h.pool.clone();
        let (organization, user, cert) = (f.organization, f.user, f.cert);
        async move {
            sqlx::query("DELETE FROM custody.native_certificate_counters")
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("DELETE FROM custody.native_use_counters")
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO custody.native_use_counters
                   (organization_id, user_id, device_id, span, window_start, used)
                 VALUES ($1, $2, $3, 'minute',
                         to_timestamp(floor(extract(epoch FROM clock_timestamp()) / 60) * 60), $4),
                        ($1, $2, $3, 'day',
                         to_timestamp(floor(extract(epoch FROM clock_timestamp()) / 86400) * 86400), $5)",
            )
            .bind(organization)
            .bind(user)
            .bind(&device)
            .bind(minute)
            .bind(day)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO custody.native_certificate_counters
                   (organization_id, user_id, certificate_id, span, window_start, used)
                 SELECT organization_id, user_id, $1, span, window_start, used
                 FROM custody.native_use_counters",
            )
            .bind(cert)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let digest = sha256_of(b"budget");
    let id = f.id_at(1).await;

    // Sixty a minute: the sixtieth is the last.
    fill(59, 0).await;
    assert_eq!(
        f.sign(&id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::OK
    );
    let before = unix_now();
    let refused = f.sign(&id, "rsa-pss-sha256", &digest).await;
    assert_budget_reset(&refused, before, 60);
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(!refused.body.contains("signature"));
    let used: i32 =
        sqlx::query_scalar("SELECT used FROM custody.native_use_counters WHERE span = 'minute'")
            .fetch_one(&f.h.pool)
            .await
            .unwrap();
    assert_eq!(used, 60, "a refused signature spends nothing");
    let denials = f.events_of(EventKind::PolicyDenied).await;
    let denial = &denials[0];
    assert_eq!(denial.get("reason"), Some("budget"));
    assert_eq!(denial.get("device"), Some(device.as_str()));

    // Two thousand a day.
    fill(0, 1_999).await;
    assert_eq!(
        f.sign(&id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::OK
    );
    let before = unix_now();
    let refused = f.sign(&id, "rsa-pss-sha256", &digest).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_budget_reset(&refused, before, 86_400);
    assert_eq!(f.events_of(EventKind::PolicyDenied).await.len(), 2);

    // A second computer shares the same certificate allowance.
    let second = pair(&f.h, &f.app, &f.person, "PC-2").await;
    let signing = Signing::new(&second, "PC-2", &id, "rsa-pss-sha256", &digest);
    assert_eq!(
        machine(&f.h, &f.app, SIGN, &signing.body()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn native_sign_enforces_both_certificate_and_device_allowances(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    let (other, version) = add_certificate(&f.h, f.organization, "Second A1").await;
    let other_grant = f.grant(other, Some(f.user), "provider_session").await;
    let second = pair(&f.h, &f.app, &f.person, "PC-2").await;
    let id = f.id_at(1).await;
    let other_id = native_id(other, version, other_grant, 1);
    let digest = sha256_of(b"two signing allowances");

    sqlx::query(
        "INSERT INTO custody.native_certificate_counters
           (organization_id, user_id, certificate_id, span, window_start, used)
         VALUES ($1, $2, $3, 'day',
                 to_timestamp(floor(extract(epoch FROM clock_timestamp()) / 86400) * 86400), 2000)",
    )
    .bind(f.organization)
    .bind(f.user)
    .bind(f.cert)
    .execute(&f.h.pool)
    .await
    .unwrap();
    for (token, device) in [(&f.token, "PC-1"), (&second, "PC-2")] {
        let request = Signing::new(token, device, &id, "rsa-pss-sha256", &digest);
        assert_eq!(
            machine(&f.h, &f.app, SIGN, &request.body()).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        f.sign(&other_id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::OK
    );
    sqlx::query(
        "UPDATE custody.native_use_counters SET used = 2000 WHERE span = 'day' AND device_id = $1",
    )
    .bind(dev("PC-1"))
    .execute(&f.h.pool)
    .await
    .unwrap();
    assert_eq!(
        f.sign(&other_id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn rule_follows_the_certificate_across_renewal(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    let grant = f.grant(f.cert, Some(f.user), "provider_session").await;
    let digest = sha256_of(b"renewal");
    assert_eq!(
        f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest)
            .await
            .status,
        StatusCode::OK
    );

    // The certificate is renewed: a new version under the same id.
    let renewed = Uuid::now_v7();
    let new_seal = sealed(&f.h, f.organization, renewed);
    sqlx::query(
        "UPDATE custody.vault_a1_inventory
         SET version_id = $1, certificate_der = $2, envelope = $3 WHERE id = $4",
    )
    .bind(renewed)
    .bind(new_seal.certificate_der)
    .bind(new_seal.envelope)
    .bind(f.cert)
    .execute(&f.h.pool)
    .await
    .unwrap();

    // The old selection names a version that is gone.
    let reply = f.sign(&f.id_at(1).await, "rsa-pss-sha256", &digest).await;
    assert_eq!(denied_reason(&reply), "certificate_version");
    // The list names the new version under the same grant, with no new grant,
    // and the new selection signs.
    let listed = f.list().await.json();
    let certificates = listed["certificates"].as_array().unwrap();
    assert_eq!(certificates.len(), 1);
    let new_id = certificates[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(new_id, native_id(f.cert, renewed, grant, 1));
    assert_eq!(
        f.sign(&new_id, "rsa-pss-sha256", &digest).await.status,
        StatusCode::OK
    );
    let signed = f.events_of(EventKind::CertificateUsedNative).await;
    assert_eq!(signed.len(), 2);
    assert!(
        signed
            .iter()
            .any(|e| e.get("version_id") == Some(renewed.to_string().as_str()))
    );

    // Deleting the certificate deletes its grants (importing it again is a new
    // certificate with none).
    sqlx::query("DELETE FROM custody.vault_a1_inventory WHERE id = $1")
        .bind(f.cert)
        .execute(&f.h.pool)
        .await
        .unwrap();
    assert_eq!(f.h.count("custody.native_use_grants").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn migration_converts_or_marks_portal_rules_as_decided(pool: PgPool) {
    // The decision (plan 0006, section 7, recommended): the migration does not
    // widen a portal rule into native use. Portal rules stay as they are, inert
    // for the native path, and the Console converts them by an explicit act.
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    sqlx::query(
        "INSERT INTO custody.a1_usage_grants
           (organization_id, user_id, certificate_id, application_id, confirmation, active, revision)
         VALUES ($1, NULL, $2, 'br/ecac', 'provider_session', TRUE, 1),
                ($1, $3, $2, 'br/sefaz', 'verified_mfa', TRUE, 4)",
    )
    .bind(f.organization)
    .bind(f.cert)
    .bind(f.user)
    .execute(&f.h.pool)
    .await
    .unwrap();
    assert_eq!(f.h.count("custody.native_use_grants").await, 0);
    assert!(
        f.list().await.json()["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let reply = f
        .sign(&f.id_at(1).await, "rsa-pss-sha256", &sha256_of(b"inert"))
        .await;
    assert_eq!(denied_reason(&reply), "native_grant");
    let rules: Vec<(String, i64, bool)> = sqlx::query_as(
        "SELECT application_id, revision, active FROM custody.a1_usage_grants ORDER BY application_id",
    )
    .fetch_all(&f.h.pool)
    .await
    .unwrap();
    assert_eq!(
        rules,
        [
            ("br/ecac".to_owned(), 1, true),
            ("br/sefaz".to_owned(), 4, true)
        ]
    );
}

// ---------------------------------------------------------------------------
// The tables and functions are reachable only the way they were meant to be.
// ---------------------------------------------------------------------------

/// Whether `sql` run as `role` is refused for lack of privilege. The role is
/// set inside a transaction that is rolled back, so it never leaks to the pool.
async fn refused_as(pool: &PgPool, role: &str, sql: &str) -> bool {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .execute(&mut *tx)
        .await
        .unwrap();
    let outcome = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut *tx)
        .await;
    tx.rollback().await.unwrap();
    matches!(outcome, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("42501"))
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_native_tables_and_functions_are_reachable_only_as_designed(pool: PgPool) {
    let f = fixture(pool).await;
    let pool = &f.h.pool;
    for table in [
        "custody.native_use_settings",
        "custody.native_use_grants",
        "custody.native_proof_nonces",
        "custody.native_use_counters",
    ] {
        for role in ["sinete_vault", "sinete_console", "sinete_edge"] {
            for sql in [
                format!("DELETE FROM {table}"),
                format!("UPDATE {table} SET organization_id = organization_id"),
                format!("INSERT INTO {table} DEFAULT VALUES"),
            ] {
                assert!(refused_as(pool, role, &sql).await, "{role}: {sql}");
            }
        }
        assert!(refused_as(pool, "sinete_edge", &format!("SELECT 1 FROM {table}")).await);
    }
    for table in ["custody.native_proof_nonces", "custody.native_use_counters"] {
        for role in ["sinete_vault", "sinete_console"] {
            assert!(refused_as(pool, role, &format!("SELECT 1 FROM {table}")).await);
        }
    }
    // The grants and the setting may be read by the Vault and the Console.
    for table in ["custody.native_use_settings", "custody.native_use_grants"] {
        for role in ["sinete_vault", "sinete_console"] {
            assert!(!refused_as(pool, role, &format!("SELECT 1 FROM {table}")).await);
        }
    }
    // The Vault runs the proof, nonce, budget and lock functions; the Console
    // runs the two that publish. Neither can run the other's.
    for (function, vault, console) in [
        ("custody.native_device_key(bytea, text)", true, false),
        (
            "custody.native_proof_accept(uuid, text, bytea, interval)",
            true,
            false,
        ),
        (
            "custody.native_use_spend(uuid, uuid, text, integer, integer)",
            true,
            false,
        ),
        ("custody.prune_native_use()", true, false),
        ("custody.lock_native_use_setting(uuid)", true, false),
        (
            "custody.lock_native_use_rule(uuid, uuid, uuid)",
            true,
            false,
        ),
        (
            "custody.set_native_use(uuid, uuid, uuid, text, boolean, bigint)",
            false,
            true,
        ),
        (
            "custody.publish_native_use_rule(uuid, uuid, uuid, text, uuid, uuid, text, boolean, bigint, text)",
            false,
            true,
        ),
    ] {
        for (role, allowed) in [
            ("sinete_vault", vault),
            ("sinete_console", console),
            ("sinete_edge", false),
        ] {
            let can: bool =
                sqlx::query_scalar("SELECT has_function_privilege($1::name, $2, 'EXECUTE')")
                    .bind(role)
                    .bind(function)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(can, allowed, "{role} {function}");
        }
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn pruning_removes_spent_nonces_and_old_counters_only(pool: PgPool) {
    let f = fixture(pool).await;
    f.set_native_use(true).await;
    f.grant(f.cert, Some(f.user), "provider_session").await;
    assert_eq!(
        f.sign(&f.id_at(1).await, "rsa-pss-sha256", &sha256_of(b"prune"))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(f.h.count("custody.native_proof_nonces").await, 1);
    // Nothing the last hour used is removed.
    crate::login::prune::prune_once(&f.h.vault).await.unwrap();
    assert_eq!(f.h.count("custody.native_proof_nonces").await, 1);
    assert_eq!(f.h.count("custody.native_use_counters").await, 2);
    sqlx::query("UPDATE custody.native_proof_nonces SET seen_at = seen_at - interval '2 hours'")
        .execute(&f.h.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE custody.native_use_counters SET window_start = window_start - interval '4 days'",
    )
    .execute(&f.h.pool)
    .await
    .unwrap();
    crate::login::prune::prune_once(&f.h.vault).await.unwrap();
    assert_eq!(f.h.count("custody.native_proof_nonces").await, 0);
    assert_eq!(f.h.count("custody.native_use_counters").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_pairing_stores_the_device_key_the_proof_is_checked_against(pool: PgPool) {
    let f = fixture(pool).await;
    // The pairing stored the key the agent sent, and it is the one the device
    // id was derived from.
    let stored: (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT public_key, public_key_sha256 FROM custody.devices WHERE device_id = $1",
    )
    .bind(dev("PC-1"))
    .fetch_one(&f.h.pool)
    .await
    .unwrap();
    assert_eq!(stored.0.len(), 91);
    assert_eq!(sha256_of(&stored.0), stored.1);
}
