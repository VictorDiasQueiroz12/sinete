//! The production recorder: metadata into the ledger, content encrypted
//! into `content_staging`, each record in its own Postgres transaction.
//!
//! [`LedgerRecorder`] builds the audit events and the encrypted objects;
//! an [`AuditStore`] commits them atomically. [`PgAuditStore`] (with
//! [`PostgresRecorder`]) inserts the staged objects and then links the
//! events with [`LedgerStore::append`] in one transaction, and only returns
//! once it committed, so a request is forwarded only after its record is
//! durable. [`MemoryAuditStore`] links into an in-memory chain for tests.
//!
//! # What is recorded where
//!
//! | Record | Ledger event (clear, exported) | Staged object (encrypted) |
//! |---|---|---|
//! | Tunnel opened | `SessionOpened`, `phase = opened`: app, host, listed, observation, device, attestation, source IP, trace id, content KEK | — |
//! | Request | `RequestForwarded`, `phase = request`: sequence, method, path **without query**, certificate, body length and SHA-256, object key and ciphertext SHA-256 | full target, headers (credentials hashed), body |
//! | Response | `RequestForwarded`, `phase = response`: sequence, status, body length and SHA-256, truncated, complete, object key and ciphertext SHA-256 | headers (`Set-Cookie` hashed), captured body |
//! | Tunnel closed | `SessionOpened`, `phase = closed`: request count | — |
//!
//! The query string, headers and bodies can hold personal data and stay out
//! of the clear ledger (which is exported to the customer's collector); the
//! ciphertext hash in the event makes any substitution of the staged object
//! detectable. `sinete-core` has no `SessionClosed` kind yet, hence the
//! `phase` attribute on `SessionOpened` for the close event.
//!
//! The edge's database role may only `INSERT` the four content columns and
//! append to the ledger (migrations `..._ledger.sql`, `..._content_staging.sql`).

use std::fmt;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::crypto::KekProvider;
use sinete_core::id::ActorId;
use sinete_core::ledger::{self, Head};
use sinete_db::Db;
use sinete_db::ledger::LedgerStore;
use uuid::Uuid;

use crate::content::{self, SessionKey};
use crate::recorder::{
    self, RecordError, RecordedHeader, RecordedValue, RequestRecord, RequestRecorder,
    ResponseBodyRecord, ResponseRecord, SessionInfo, SessionRecorder, SessionSummary,
};
use crate::signer::BoxFuture;
use sinete_packs::apps::CertificateId;

/// One encrypted object for `content_staging`.
#[derive(Clone)]
pub struct StagedObject {
    /// Row id.
    pub id: Uuid,
    /// S3 object key the uploader will use.
    pub object_key: String,
    /// The encrypted object ([`crate::content`] layout).
    pub ciphertext: Vec<u8>,
    /// SHA-256 of `ciphertext`.
    pub ciphertext_sha256: [u8; 32],
}

impl StagedObject {
    fn new(object_key: String, ciphertext: Vec<u8>) -> Self {
        let mut sha = [0u8; 32];
        sha.copy_from_slice(digest::digest(&digest::SHA256, &ciphertext).as_ref());
        Self {
            id: Uuid::now_v7(),
            object_key,
            ciphertext,
            ciphertext_sha256: sha,
        }
    }
}

/// Commits audit events and staged objects atomically, and only returns
/// `Ok` once they are durable.
pub trait AuditStore: Send + Sync + 'static {
    /// Commits `staged` and `events` in one transaction.
    fn commit(
        &self,
        events: Vec<AuditEvent>,
        staged: Vec<StagedObject>,
    ) -> BoxFuture<'_, Result<(), RecordError>>;
}

/// Postgres: `content_staging` inserts and ledger appends in one
/// transaction per record.
#[derive(Clone, Debug)]
pub struct PgAuditStore {
    db: Db,
    ledger: LedgerStore,
}

impl PgAuditStore {
    /// A store on `db` (connected as the edge role) and the main chain.
    #[must_use]
    pub fn new(db: Db) -> Self {
        Self::with_ledger(db, LedgerStore::main())
    }

    /// A store on another chain.
    #[must_use]
    pub fn with_ledger(db: Db, ledger: LedgerStore) -> Self {
        Self { db, ledger }
    }

    async fn commit_inner(
        &self,
        events: Vec<AuditEvent>,
        staged: Vec<StagedObject>,
    ) -> Result<(), sinete_db::Error> {
        let mut tx = self.db.begin().await?;
        {
            let conn: &mut sqlx::PgConnection = &mut tx;
            for object in &staged {
                sqlx::query(
                    "INSERT INTO content_staging (id, object_key, ciphertext, ciphertext_sha256) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(object.id)
                .bind(object.object_key.as_str())
                .bind(object.ciphertext.as_slice())
                .bind(&object.ciphertext_sha256[..])
                .execute(&mut *conn)
                .await?;
            }
        }
        // Last, so the chain head lock is held only until the commit.
        for event in &events {
            self.ledger.append(&mut tx, event).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

impl AuditStore for PgAuditStore {
    fn commit(
        &self,
        events: Vec<AuditEvent>,
        staged: Vec<StagedObject>,
    ) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            self.commit_inner(events, staged).await.map_err(|e| {
                // The error names no event data; dropping the transaction
                // rolls it back.
                RecordError(format!("ledger commit failed: {e}"))
            })
        })
    }
}

/// **Tests and development only.** Links events into an in-memory chain and
/// keeps staged objects in memory.
#[derive(Default)]
pub struct MemoryAuditStore {
    inner: Mutex<MemoryLedger>,
    fail: std::sync::atomic::AtomicBool,
}

struct MemoryLedger {
    head: Head,
    entries: Vec<(EventKind, Vec<u8>)>,
    staged: Vec<StagedObject>,
}

impl Default for MemoryLedger {
    fn default() -> Self {
        Self {
            head: Head::EMPTY,
            entries: Vec::new(),
            staged: Vec::new(),
        }
    }
}

impl fmt::Debug for MemoryAuditStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryAuditStore")
    }
}

impl MemoryAuditStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes every further commit fail (to test fail-closed paths).
    pub fn fail_commits(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    /// Kinds and canonical payloads of the linked events, in order.
    #[must_use]
    pub fn entries(&self) -> Vec<(EventKind, Vec<u8>)> {
        self.inner
            .lock()
            .map(|l| l.entries.clone())
            .unwrap_or_default()
    }

    /// Staged objects, in order.
    #[must_use]
    pub fn staged(&self) -> Vec<StagedObject> {
        self.inner
            .lock()
            .map(|l| l.staged.clone())
            .unwrap_or_default()
    }
}

impl AuditStore for MemoryAuditStore {
    fn commit(
        &self,
        events: Vec<AuditEvent>,
        staged: Vec<StagedObject>,
    ) -> BoxFuture<'_, Result<(), RecordError>> {
        let result = if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            Err(RecordError("ledger unavailable".into()))
        } else {
            self.inner
                .lock()
                .map_err(|_| RecordError("lock poisoned".into()))
                .map(|mut l| {
                    for event in &events {
                        let entry = ledger::link(l.head, event);
                        l.head = entry.head();
                        l.entries.push((event.kind(), entry.payload().to_vec()));
                    }
                    l.staged.extend(staged);
                })
        };
        Box::pin(async move { result })
    }
}

/// The production [`RequestRecorder`] over Postgres.
pub type PostgresRecorder = LedgerRecorder<PgAuditStore>;

/// Records sessions into an [`AuditStore`], encrypting content with a
/// per-session DEK wrapped by the audit KEK.
pub struct LedgerRecorder<S> {
    store: Arc<S>,
    kek: Arc<dyn KekProvider>,
}

impl<S> fmt::Debug for LedgerRecorder<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerRecorder").finish_non_exhaustive()
    }
}

impl<S: AuditStore> LedgerRecorder<S> {
    /// A recorder committing to `store`, sealing content under `kek` (the
    /// audit KEK, not the certificates' KEK).
    #[must_use]
    pub fn new(store: Arc<S>, kek: Arc<dyn KekProvider>) -> Self {
        Self { store, kek }
    }
}

impl PostgresRecorder {
    /// The production recorder on `db`.
    #[must_use]
    pub fn postgres(db: Db, kek: Arc<dyn KekProvider>) -> Self {
        Self::new(Arc::new(PgAuditStore::new(db)), kek)
    }
}

struct LedgerSession<S> {
    store: Arc<S>,
    key: SessionKey,
    info: SessionInfo,
}

fn object_key(info: &SessionInfo, sequence: u64, part: &str) -> String {
    format!(
        "sessions/{}/{sequence:016}-{part}",
        info.session.as_uuid().as_hyphenated()
    )
}

fn headers_json(headers: &[RecordedHeader]) -> serde_json::Value {
    headers
        .iter()
        .map(|h| match &h.value {
            RecordedValue::Plain(v) => serde_json::json!({"name": h.name, "value": v}),
            RecordedValue::Sha256(v) => serde_json::json!({"name": h.name, "sha256": v}),
        })
        .collect()
}

fn session_event(kind: EventKind, info: &SessionInfo) -> AuditEvent {
    AuditEvent::new(kind, ActorId::new(info.actor.as_str()))
        .with("session", info.session.as_uuid().to_string())
        .with("app", info.app.as_str())
        .with("host", info.host.as_str())
        .with("device", info.device.id.as_str())
        .with("trace_id", info.trace_id.as_str())
}

impl<S: AuditStore> RequestRecorder for LedgerRecorder<S> {
    fn open_session<'a>(
        &'a self,
        info: &'a SessionInfo,
    ) -> BoxFuture<'a, Result<Arc<dyn SessionRecorder>, RecordError>> {
        Box::pin(async move {
            let kek = Arc::clone(&self.kek);
            let session = info.session;
            // KEK providers may be network-backed and are synchronous.
            let key =
                tokio::task::spawn_blocking(move || SessionKey::generate(kek.as_ref(), session))
                    .await
                    .map_err(|_| RecordError("content key task failed".into()))?
                    .map_err(|e| RecordError(e.to_string()))?;
            let event = session_event(EventKind::SessionOpened, info)
                .with("phase", "opened")
                .with("listed", info.listed.to_string())
                .with("observation", info.observation.to_string())
                .with("device_attested", info.device.attested.to_string())
                .with(
                    "source_ip",
                    info.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                )
                .with("content.kek", key.kek().to_string());
            self.store.commit(vec![event], Vec::new()).await?;
            Ok(Arc::new(LedgerSession {
                store: Arc::clone(&self.store),
                key,
                info: info.clone(),
            }) as Arc<dyn SessionRecorder>)
        })
    }
}

impl<S: AuditStore> LedgerSession<S> {
    fn seal(
        &self,
        key: &str,
        meta: &serde_json::Value,
        body: &[u8],
    ) -> Result<StagedObject, RecordError> {
        let ciphertext = content::seal_exchange(&self.key, key, meta, body)
            .map_err(|e| RecordError(e.to_string()))?;
        Ok(StagedObject::new(key.to_owned(), ciphertext))
    }
}

impl<S: AuditStore> SessionRecorder for LedgerSession<S> {
    fn record_request<'a>(
        &'a self,
        r: &'a RequestRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        Box::pin(async move {
            let key = object_key(&self.info, r.sequence, "request");
            let meta = serde_json::json!({
                "v": 1,
                "kind": "request",
                "session": r.session.as_uuid().to_string(),
                "sequence": r.sequence,
                "app": r.app.as_str(),
                "host": r.host,
                "method": r.method,
                "target": r.target,
                "headers": headers_json(&r.headers),
                "body_len": r.body_len,
                "body_sha256": r.body_sha256,
            });
            let object = self.seal(&key, &meta, &r.body)?;
            let path = r.target.split('?').next().unwrap_or("/");
            let event = session_event(EventKind::RequestForwarded, &self.info)
                .with("phase", "request")
                .with("sequence", r.sequence.to_string())
                .with("method", r.method.as_str())
                .with("path", path)
                .with(
                    "certificate",
                    r.certificate
                        .as_ref()
                        .map(CertificateId::as_str)
                        .unwrap_or_default(),
                )
                .with("body_len", r.body_len.to_string())
                .with("body_sha256", r.body_sha256.as_str())
                .with("content.object", key)
                .with("content.sha256", recorder::hex(&object.ciphertext_sha256));
            self.store.commit(vec![event], vec![object]).await
        })
    }

    fn record_response<'a>(
        &'a self,
        _record: &'a ResponseRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        // The head is recorded with the body, once its hash is known.
        Box::pin(async { Ok(()) })
    }

    fn record_response_body(
        &self,
        b: ResponseBodyRecord,
    ) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            let r = &b.response;
            let key = object_key(&self.info, r.sequence, "response");
            let meta = serde_json::json!({
                "v": 1,
                "kind": "response",
                "session": r.session.as_uuid().to_string(),
                "sequence": r.sequence,
                "status": r.status,
                "headers": headers_json(&r.headers),
                "body_len": b.body_len,
                "body_sha256": b.body_sha256,
                "captured_len": b.captured.len(),
                "truncated": b.truncated,
                "complete": b.complete,
            });
            let object = self.seal(&key, &meta, &b.captured)?;
            let event = session_event(EventKind::RequestForwarded, &self.info)
                .with("phase", "response")
                .with("sequence", r.sequence.to_string())
                .with("status", r.status.to_string())
                .with("body_len", b.body_len.to_string())
                .with("body_sha256", b.body_sha256.as_str())
                .with("truncated", b.truncated.to_string())
                .with("complete", b.complete.to_string())
                .with("content.object", key)
                .with("content.sha256", recorder::hex(&object.ciphertext_sha256));
            self.store.commit(vec![event], vec![object]).await
        })
    }

    fn close(&self, summary: SessionSummary) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            let event = session_event(EventKind::SessionOpened, &self.info)
                .with("phase", "closed")
                .with("requests", summary.requests.to_string());
            self.store.commit(vec![event], Vec::new()).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::open_exchange;
    use crate::identity::DeviceIdentity;
    use crate::recorder::{SessionId, hex};
    use bytes::Bytes;
    use sinete_core::crypto::LocalKekProvider;
    use sinete_packs::apps::AppId;

    fn info() -> SessionInfo {
        SessionInfo {
            session: SessionId::new(),
            app: AppId::new("br/test"),
            host: "portal.example".into(),
            listed: true,
            observation: false,
            actor: "user:maria".into(),
            device: DeviceIdentity {
                id: "pc-1".into(),
                attested: true,
            },
            source_ip: Some("10.0.0.7".parse().unwrap()),
            trace_id: "trace-1".into(),
        }
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    }

    #[tokio::test]
    async fn records_metadata_in_the_ledger_and_content_encrypted() {
        let store = Arc::new(MemoryAuditStore::new());
        let kek = Arc::new(LocalKekProvider::generate("local:audit").unwrap());
        let recorder = LedgerRecorder::new(Arc::clone(&store), kek.clone());
        let info = info();
        let session = recorder.open_session(&info).await.unwrap();
        let request = RequestRecord {
            session: info.session,
            sequence: 0,
            app: info.app.clone(),
            host: info.host.clone(),
            method: "POST".into(),
            target: "/login?cpf=12345678909".into(),
            headers: vec![RecordedHeader {
                name: "cookie".into(),
                value: RecordedValue::Sha256("ab".repeat(32)),
            }],
            body: Bytes::from_static(b"senha=hunter2"),
            body_sha256: crate::recorder::sha256_hex(b"senha=hunter2"),
            body_len: 13,
            certificate: Some(CertificateId::new("cert-1")),
        };
        session.record_request(&request).await.unwrap();
        session.close(SessionSummary { requests: 1 }).await.unwrap();

        let entries = store.entries();
        let kinds: Vec<EventKind> = entries.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            kinds,
            vec![
                EventKind::SessionOpened,
                EventKind::RequestForwarded,
                EventKind::SessionOpened
            ]
        );
        assert!(contains(&entries[0].1, "local:audit#1"));
        assert!(contains(&entries[1].1, "/login"));
        assert!(contains(&entries[2].1, "closed"));
        for (_, payload) in &entries {
            assert!(
                !contains(payload, "12345678909"),
                "query in the clear ledger"
            );
            assert!(!contains(payload, "hunter2"), "body in the clear ledger");
        }

        let staged = store.staged();
        assert_eq!(staged.len(), 1);
        assert!(!contains(&staged[0].ciphertext, "hunter2"));
        let (meta, body) =
            open_exchange(kek.as_ref(), &staged[0].object_key, &staged[0].ciphertext).unwrap();
        assert_eq!(body.as_slice(), b"senha=hunter2");
        assert_eq!(meta["target"], "/login?cpf=12345678909");
        assert!(contains(&entries[1].1, &hex(&staged[0].ciphertext_sha256)));
    }

    #[tokio::test]
    async fn a_failed_commit_is_an_error() {
        let store = Arc::new(MemoryAuditStore::new());
        let kek = Arc::new(LocalKekProvider::generate("local:audit").unwrap());
        let recorder = LedgerRecorder::new(Arc::clone(&store), kek);
        store.fail_commits(true);
        assert!(recorder.open_session(&info()).await.is_err());
    }
}
