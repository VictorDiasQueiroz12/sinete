//! Internal Edge operations for credentials imported by the custody listener.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    sync::Arc,
    time::Duration,
};

use aws_lc_rs::digest::{SHA256, digest};
use der::Decode;
use serde::Deserialize;
use sinete_core::{
    audit::{AuditEvent, EventKind},
    id::ActorId,
};
use sinete_proto::v1::{
    CertificateSummary, ListAllowedCertificatesResponse, RequestContext, SignPurpose, SignRequest,
    SignResponse,
};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use tonic::Status;
use uuid::Uuid;
use x509_cert::Certificate;

use super::{CustodyConfig, Storage};
use crate::a1::{
    CertificateContext, LocalA1Vault, SignRequest as LocalSignRequest, SignatureScheme,
};

#[cfg(all(test, sinete_db_tests))]
mod tests;

pub(crate) const TOKEN_PREFIX: &str = "sat1.";
const CERTIFICATE_PREFIX: &str = "ca1.";
const MAX_CERTIFICATES: usize = 128;
const MAX_RESPONSE_CERTIFICATE_BYTES: usize = 3 * 1024 * 1024;
const LIST_PAGE_ROWS: usize = 16;
const MAX_LIST_PAGES: usize = 64;
const LIST_TIMEOUT: Duration = Duration::from_secs(5);
// Match the maximum chain produced by the A1 importer, including the leaf.
const MAX_LIST_CHAIN_BYTES: i64 = 256 * 1024;
const MAX_PACK_BYTES: usize = 256 * 1024;
const AUTH_RESULT: &str = "x-sinete-auth-result";
const ASSURANCE_REQUIRED: &str = "assurance-required";

#[derive(Deserialize)]
struct Pack {
    #[serde(rename = "application")]
    applications: Vec<Application>,
}

#[derive(Deserialize)]
struct Application {
    id: String,
    hosts: Vec<String>,
    status: ReleaseStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReleaseStatus {
    Confirmed,
    Active,
    Draft,
}

struct PortalHosts(HashMap<String, String>);

impl PortalHosts {
    fn parse(input: &str, application_ids: Option<&[String]>) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid custody application pack",
            )
        };
        if input.len() > MAX_PACK_BYTES {
            return Err(invalid());
        }
        let pack: Pack = toml::from_str(input).map_err(|_| invalid())?;
        let mut selected = application_ids.map(|_| HashSet::new());
        if let (Some(application_ids), Some(selected)) = (application_ids, &mut selected)
            && application_ids
                .iter()
                .any(|id| !selected.insert(id.as_str()))
        {
            return Err(invalid());
        }
        let mut hosts = HashMap::new();
        let mut known_hosts = HashSet::new();
        let mut ids = HashSet::new();
        for app in pack.applications {
            let valid_part = |part: &str| {
                !part.is_empty()
                    && part.len() <= 64
                    && part.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
                    && !part.starts_with('-')
                    && !part.ends_with('-')
            };
            if !app
                .id
                .split_once('/')
                .is_some_and(|(ns, app)| valid_part(ns) && valid_part(app))
                || !ids.insert(app.id.clone())
                || app.hosts.is_empty()
            {
                return Err(invalid());
            }
            let exposed = !matches!(app.status, ReleaseStatus::Draft)
                && selected
                    .as_mut()
                    .is_none_or(|selected| selected.remove(app.id.as_str()));
            for host in app.hosts {
                let host = host.strip_suffix('.').unwrap_or(&host).to_ascii_lowercase();
                if !host.contains('.')
                    || host.len() > 253
                    || !host
                        .split('.')
                        .all(|label| label.len() <= 63 && valid_part(label))
                    || host
                        .rsplit('.')
                        .next()
                        .is_none_or(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
                    || !known_hosts.insert(host.clone())
                {
                    return Err(invalid());
                }
                if exposed {
                    hosts.insert(host, app.id.clone());
                }
            }
        }
        if selected.is_some_and(|remaining| !remaining.is_empty()) {
            return Err(invalid());
        }
        Ok(Self(hosts))
    }

    fn exposes_application(&self, app: &str) -> bool {
        self.0.values().any(|id| id == app)
    }

    fn allows(&self, app: &str, host: &str) -> bool {
        self.0.get(host).is_some_and(|id| id == app)
    }
}

#[derive(sqlx::FromRow)]
struct AgentSession {
    session_id: Uuid,
    organization_id: Uuid,
    user_id: Uuid,
    use_confirmed_until: Option<OffsetDateTime>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SelectedCertificate {
    id: Uuid,
    version: Uuid,
    revision: i64,
}

impl SelectedCertificate {
    fn parse(value: &str) -> Option<Self> {
        let (id, rest) = value.strip_prefix(CERTIFICATE_PREFIX)?.split_once('.')?;
        let (version, revision) = rest.split_once('.')?;
        if id.len() != 32 || version.len() != 32 {
            return None;
        }
        let selection = Self {
            id: Uuid::parse_str(id).ok()?,
            version: Uuid::parse_str(version).ok()?,
            revision: revision.parse().ok()?,
        };
        (selection.revision > 0 && selection.reference() == value).then_some(selection)
    }

    fn reference(self) -> String {
        format!(
            "{CERTIFICATE_PREFIX}{}.{}.{}",
            self.id.simple(),
            self.version.simple(),
            self.revision
        )
    }
}

#[derive(sqlx::FromRow)]
struct ListedCertificate {
    id: Uuid,
    version_id: Uuid,
    revision: i64,
    eligible: bool,
    label: String,
    certificate_der: Vec<u8>,
    certificate_intermediates: Option<Vec<Vec<u8>>>,
}

impl ListedCertificate {
    fn summary(self, now: u64) -> Option<CertificateSummary> {
        let cert = Certificate::from_der(&self.certificate_der).ok()?;
        let not_after_unix = valid_until(&cert, now)?;
        let intermediates = self.certificate_intermediates?;
        for der in &intermediates {
            valid_until(&Certificate::from_der(der).ok()?, now)?;
        }
        let info = cert.tbs_certificate();
        let chain = std::iter::once(self.certificate_der)
            .chain(intermediates)
            .collect();
        Some(CertificateSummary {
            id: SelectedCertificate {
                id: self.id,
                version: self.version_id,
                revision: self.revision,
            }
            .reference(),
            holder_name: self.label,
            holder_document: String::new(),
            serial: info.serial_number().to_string(),
            not_after_unix,
            chain,
        })
    }
}

fn valid_until(certificate: &Certificate, now: u64) -> Option<i64> {
    let validity = certificate.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    (not_before..not_after).contains(&now).then_some(())?;
    i64::try_from(not_after).ok()
}

#[derive(sqlx::FromRow)]
struct StoredKey {
    certificate_der: Vec<u8>,
    envelope: Vec<u8>,
}

pub(crate) struct CustodySigner {
    db: PgPool,
    vault: Arc<LocalA1Vault>,
    portals: PortalHosts,
}

impl CustodySigner {
    pub(crate) fn new(storage: &Storage, config: &CustodyConfig) -> io::Result<Self> {
        let selection = config.application_ids.as_deref();
        let portals = match &config.application_pack {
            Some(path) => {
                let mut input = String::new();
                fs::File::open(path)
                    .and_then(|file| {
                        file.take((MAX_PACK_BYTES + 1) as u64)
                            .read_to_string(&mut input)
                    })
                    .map_err(|_| io::Error::other("unable to read custody application pack"))?;
                PortalHosts::parse(&input, selection)?
            }
            None => PortalHosts::parse(
                include_str!("../../../../packs/br-icp/pack.toml"),
                selection,
            )?,
        };
        Ok(Self {
            db: storage.db.clone(),
            vault: Arc::clone(&storage.vault),
            portals,
        })
    }

    pub(crate) fn exposes_application(&self, app: &str) -> bool {
        self.portals.exposes_application(app)
    }

    pub(crate) async fn list(
        &self,
        ctx: &RequestContext,
    ) -> Result<ListAllowedCertificatesResponse, Status> {
        let mut tx = self.db.begin().await.map_err(|_| unavailable())?;
        let session = agent_session(&mut tx, ctx).await?;
        if !self.portals.allows(&ctx.app_id, &ctx.host) {
            return Err(Status::permission_denied("portal not allowed"));
        }
        let (response, confirmation_required) = tokio::time::timeout(
            LIST_TIMEOUT,
            list_certificates(&mut tx, &session, &ctx.app_id),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("certificate listing timed out"))??;
        tx.commit().await.map_err(|_| unavailable())?;
        if confirmation_required {
            let mut status = Status::permission_denied("recent identity confirmation required");
            status.metadata_mut().insert(
                AUTH_RESULT,
                tonic::metadata::MetadataValue::from_static(ASSURANCE_REQUIRED),
            );
            return Err(status);
        }
        Ok(response)
    }

    pub(crate) async fn sign(
        &self,
        req: &SignRequest,
        ctx: &RequestContext,
    ) -> Result<SignResponse, Status> {
        if req.purpose != i32::from(SignPurpose::TlsClientAuth) || req.process.is_some() {
            return Err(Status::permission_denied(
                "only portal TLS client authentication is allowed",
            ));
        }
        let scheme = match req.algorithm.as_str() {
            "rsa-pkcs1-sha256" => SignatureScheme::RsaPkcs1Sha256,
            "rsa-pss-sha256" => SignatureScheme::RsaPssSha256,
            _ => {
                return Err(Status::invalid_argument(
                    "unsupported custody signature algorithm",
                ));
            }
        };
        let digest = <&[u8; 32]>::try_from(req.digest.as_slice())
            .map_err(|_| Status::invalid_argument("SHA-256 digest is required"))?;
        let selected = SelectedCertificate::parse(&req.certificate_id)
            .ok_or_else(|| Status::permission_denied("certificate use is not allowed"))?;
        let mut tx = self.db.begin().await.map_err(|_| unavailable())?;
        let session = agent_session(&mut tx, ctx).await?;
        if !self.portals.allows(&ctx.app_id, &ctx.host) {
            return Err(Status::permission_denied("portal not allowed"));
        }

        let certificate: Option<StoredKey> = sqlx::query_as(
            "SELECT certificate_der, envelope FROM custody.vault_a1_inventory
             WHERE organization_id = $1 AND id = $2 AND version_id = $3
             FOR SHARE NOWAIT",
        )
        .bind(session.organization_id)
        .bind(selected.id)
        .bind(selected.version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
        let Some(certificate) = certificate else {
            return Err(deny(tx, &session, selected, ctx, "certificate_version").await);
        };
        let authorized: Option<bool> = sqlx::query_scalar(
            "SELECT confirmation = 'provider_session' OR
                    (confirmation = 'verified_mfa' AND COALESCE($6 > pg_catalog.clock_timestamp(), FALSE))
             FROM custody.lock_a1_usage_grant($1,$2,$3,$4,$5) WHERE revision = $7",
        )
        .bind(session.organization_id)
        .bind(session.user_id)
        .bind(selected.id)
        .bind(selected.version)
        .bind(&ctx.app_id)
        .bind(session.use_confirmed_until)
        .bind(selected.revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
        match authorized {
            Some(true) => {}
            Some(false) => return Err(deny(tx, &session, selected, ctx, "mfa_required").await),
            None => return Err(deny(tx, &session, selected, ctx, "usage_grant").await),
        }

        let context = CertificateContext::for_version(session.organization_id, selected.version);
        let signature = self
            .vault
            .sign_authorized(
                LocalSignRequest {
                    context,
                    scheme,
                    digest,
                },
                &certificate.certificate_der,
                &certificate.envelope,
                |operation, _| {
                    operation.context == context
                        && operation.scheme == scheme
                        && operation.digest == digest
                },
            )
            .map_err(|_| Status::failed_precondition("custody signing key is unavailable"))?;

        let event = event(EventKind::CertificateUsed, &session, selected, ctx)
            .with("algorithm", req.algorithm.as_str());
        let receipt = sinete_db::custody_ledger::append(&mut tx, &event)
            .await
            .map_err(|_| unavailable())?;
        tx.commit().await.map_err(|_| unavailable())?;
        Ok(SignResponse {
            signature,
            ledger_seq: receipt.seq,
        })
    }
}

async fn list_certificates(
    tx: &mut Transaction<'_, Postgres>,
    session: &AgentSession,
    application: &str,
) -> Result<(ListAllowedCertificatesResponse, bool), Status> {
    let now =
        u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).map_err(|_| unavailable())?;
    let mut response = ListAllowedCertificatesResponse::default();
    let mut chain_bytes = 0;
    let mut waiting_for_confirmation = false;
    let mut skipped = false;
    let mut after = None;
    for _ in 0..MAX_LIST_PAGES {
        let mut batch = list_certificate_page(tx, session, application, after).await?;
        let complete = batch.len() <= LIST_PAGE_ROWS;
        batch.truncate(LIST_PAGE_ROWS);
        for certificate in batch {
            after = Some(certificate.id);
            let eligible = certificate.eligible;
            let Some(summary) = certificate.summary(now) else {
                skipped = true;
                continue;
            };
            if !eligible {
                waiting_for_confirmation = true;
                continue;
            }
            if response.certificates.len() == MAX_CERTIFICATES {
                return Err(Status::resource_exhausted(
                    "too many authorized certificates",
                ));
            }
            chain_bytes += summary.chain.iter().map(Vec::len).sum::<usize>();
            if chain_bytes > MAX_RESPONSE_CERTIFICATE_BYTES {
                return Err(Status::resource_exhausted(
                    "certificate chain limit exceeded",
                ));
            }
            response.certificates.push(summary);
        }
        if complete {
            if skipped {
                tracing::debug!("ignored unusable certificate material during custody listing");
            }
            let confirmation_required =
                response.certificates.is_empty() && waiting_for_confirmation;
            return Ok((response, confirmation_required));
        }
    }
    Err(Status::resource_exhausted(
        "certificate listing scan limit exceeded",
    ))
}

async fn list_certificate_page(
    tx: &mut Transaction<'_, Postgres>,
    session: &AgentSession,
    application: &str,
    after: Option<Uuid>,
) -> Result<Vec<ListedCertificate>, Status> {
    sqlx::query_as(
        "SELECT cert.id, cert.version_id, grant_row.revision, cert.label, cert.certificate_der,
                CASE WHEN COALESCE(pg_catalog.array_ndims(cert.certificate_intermediates), 1) = 1
                     AND COALESCE(pg_catalog.array_lower(cert.certificate_intermediates, 1), 1) = 1
                     AND (SELECT pg_catalog.octet_length(cert.certificate_der)
                                 + COALESCE(pg_catalog.sum(pg_catalog.octet_length(issuer.der)), 0)
                          FROM pg_catalog.unnest(cert.certificate_intermediates) AS issuer(der)
                          HAVING pg_catalog.count(*) = pg_catalog.count(issuer.der)) <= $6
                     THEN cert.certificate_intermediates END AS certificate_intermediates,
                (grant_row.confirmation = 'provider_session'
                 OR COALESCE($5 > pg_catalog.transaction_timestamp(), FALSE)) AS eligible
         FROM custody.a1_usage_grants AS grant_row
         JOIN custody.vault_a1_inventory AS cert
           ON cert.organization_id = grant_row.organization_id
          AND cert.id = grant_row.certificate_id AND cert.version_id = grant_row.version_id
         WHERE grant_row.organization_id = $1 AND grant_row.user_id = $2
           AND grant_row.application_id = $3 AND grant_row.active AND grant_row.revision > 0
           AND ($4::uuid IS NULL OR grant_row.certificate_id > $4)
         ORDER BY grant_row.certificate_id LIMIT $7",
    )
    .bind(session.organization_id)
    .bind(session.user_id)
    .bind(application)
    .bind(after)
    .bind(session.use_confirmed_until)
    .bind(MAX_LIST_CHAIN_BYTES)
    .bind(i64::try_from(LIST_PAGE_ROWS + 1).map_err(|_| unavailable())?)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| unavailable())
}

async fn agent_session(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &RequestContext,
) -> Result<AgentSession, Status> {
    let token = ctx
        .session_token
        .strip_prefix(TOKEN_PREFIX)
        .ok_or_else(invalid_session)?;
    if token.len() != 43
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || ctx.device_id.is_empty()
        || ctx.device_id.len() > 128
        || ctx.device_id.starts_with('.')
        || !ctx
            .device_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(invalid_session());
    }
    let hash = digest(&SHA256, ctx.session_token.as_bytes());
    sqlx::query_as(
        "SELECT session_id, organization_id, user_id, use_confirmed_until
         FROM custody.agent_session($1,$2)",
    )
    .bind(hash.as_ref())
    .bind(&ctx.device_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(invalid_session)
}

fn invalid_session() -> Status {
    Status::unauthenticated("invalid agent session")
}

fn unavailable() -> Status {
    Status::unavailable("custody authorization is unavailable")
}

fn event(
    kind: EventKind,
    session: &AgentSession,
    selected: SelectedCertificate,
    ctx: &RequestContext,
) -> AuditEvent {
    AuditEvent::new(kind, ActorId::new(format!("user:{}", session.user_id)))
        .with("action", "tls_client_auth")
        .with("organization_id", session.organization_id.to_string())
        .with("session_id", session.session_id.to_string())
        .with("certificate_id", selected.id.to_string())
        .with("version_id", selected.version.to_string())
        .with("usage_revision", selected.revision.to_string())
        .with("application_id", ctx.app_id.as_str())
        .with("host", ctx.host.as_str())
        .with("device", ctx.device_id.as_str())
}

async fn deny(
    mut tx: Transaction<'_, Postgres>,
    session: &AgentSession,
    selected: SelectedCertificate,
    ctx: &RequestContext,
    reason: &'static str,
) -> Status {
    let event = event(EventKind::PolicyDenied, session, selected, ctx).with("reason", reason);
    if sinete_db::custody_ledger::append(&mut tx, &event)
        .await
        .is_err()
        || tx.commit().await.is_err()
    {
        return unavailable();
    }
    let mut status = Status::permission_denied("certificate use is not allowed");
    if reason == "mfa_required" {
        status.metadata_mut().insert_bin(
            "sinete-denial-title-bin",
            tonic::metadata::MetadataValue::from_bytes("Confirme sua identidade".as_bytes()),
        );
        status.metadata_mut().insert_bin(
            "sinete-denial-detail-bin",
            tonic::metadata::MetadataValue::from_bytes(
                "A regra deste certificado exige uma confirmação recente pelo SSO.".as_bytes(),
            ),
        );
    }
    status
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "invalid fixture data fails the catalog test"
)]
mod catalog_tests {
    use super::*;

    const BRAZIL: &str = include_str!("../../../../packs/br-icp/pack.toml");

    #[test]
    fn grants_and_hosts_use_only_the_active_pack_selection() {
        let default = PortalHosts::parse(BRAZIL, None).unwrap();
        assert!(default.exposes_application("br/ecac"));
        assert!(!default.exposes_application("br/govbr-certificado"));
        assert!(!default.allows("br/govbr-certificado", "certificado.sso.acesso.gov.br"));

        let selected = PortalHosts::parse(BRAZIL, Some(&["br/ecac".into()])).unwrap();
        assert!(selected.exposes_application("br/ecac"));
        assert!(selected.allows("br/ecac", "cav.receita.fazenda.gov.br"));
        assert!(!selected.exposes_application("br/govbr"));
        assert!(!selected.allows("br/govbr", "sso.acesso.gov.br"));
        assert!(
            !PortalHosts::parse(BRAZIL, Some(&[]))
                .unwrap()
                .exposes_application("br/ecac")
        );
    }

    #[test]
    fn the_vault_rejects_duplicate_unknown_and_draft_selections() {
        for invalid in [
            vec!["br/ecac".into(), "br/ecac".into()],
            vec!["br/missing".into()],
            vec!["br/govbr-certificado".into()],
        ] {
            assert_eq!(
                PortalHosts::parse(BRAZIL, Some(&invalid))
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
