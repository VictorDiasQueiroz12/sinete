//! The production recorder: one ledger event per record, each in its own
//! Postgres transaction.
//!
//! [`LedgerRecorder`] builds the audit events; an [`AuditStore`] links them
//! into the chain atomically. [`PgAuditStore`] (with [`PostgresRecorder`])
//! appends with [`LedgerStore::append`] in one transaction and only returns
//! once it committed, so a request is forwarded only after its record is
//! durable. [`MemoryAuditStore`] links into an in-memory chain for tests.
//!
//! # What is recorded
//!
//! Metadata only (decision record G13): no header, no query string and no
//! body is stored, hashed or kept in any form. Every event carries the
//! session, the person (actor), the device, the application, the host and
//! the trace id. A session on a third-party pass-through host (a captcha
//! script, for example) also carries `passthrough_for`, the application host
//! it serves, on every event; the application's own hosts do not.
//!
//! | Record | Ledger event | Attributes besides the common ones |
//! |---|---|---|
//! | Tunnel opened | `SessionOpened`, `phase = opened` | listed, observation, device attestation, source IP |
//! | Request, before it is forwarded | `RequestForwarded`, `phase = request` | sequence, method, path **without query or path parameters**, certificate (the Vault's id, which binds the certificate version), start time |
//! | Exchange outcome, after the response body | `RequestForwarded`, `phase = response` | sequence, status, request and response byte counts, start time, duration, complete |
//! | Tunnel closed | `SessionOpened`, `phase = closed` | request count |
//!
//! `sinete-core` has no `SessionClosed` kind yet, hence the `phase`
//! attribute on `SessionOpened` for the close event.
//!
//! The edge's database role may only append to the ledger (migration
//! `..._ledger.sql`).

use std::fmt;
use std::sync::{Arc, Mutex};

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sinete_core::ledger::{self, Head};
use sinete_db::Db;
use sinete_db::ledger::LedgerStore;

use crate::recorder::{
    ExchangeRecord, RecordError, RequestRecord, RequestRecorder, SessionInfo, SessionRecorder,
    SessionSummary,
};
use crate::signer::BoxFuture;
use sinete_packs::apps::CertificateId;

/// Commits audit events atomically, and only returns `Ok` once they are
/// durable.
pub trait AuditStore: Send + Sync + 'static {
    /// Links `events` into the chain in one transaction.
    fn commit(&self, events: Vec<AuditEvent>) -> BoxFuture<'_, Result<(), RecordError>>;
}

/// Postgres: ledger appends in one transaction per record.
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

    async fn commit_inner(&self, events: Vec<AuditEvent>) -> Result<(), sinete_db::Error> {
        let mut tx = self.db.begin().await?;
        for event in &events {
            self.ledger.append(&mut tx, event).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

impl AuditStore for PgAuditStore {
    fn commit(&self, events: Vec<AuditEvent>) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            self.commit_inner(events).await.map_err(|e| {
                // The error names no event data; dropping the transaction
                // rolls it back.
                RecordError(format!("ledger commit failed: {e}"))
            })
        })
    }
}

/// **Tests and development only.** Links events into an in-memory chain.
#[derive(Default)]
pub struct MemoryAuditStore {
    inner: Mutex<MemoryLedger>,
    fail: std::sync::atomic::AtomicBool,
}

struct MemoryLedger {
    head: Head,
    entries: Vec<(EventKind, Vec<u8>)>,
}

impl Default for MemoryLedger {
    fn default() -> Self {
        Self {
            head: Head::EMPTY,
            entries: Vec::new(),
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
}

impl AuditStore for MemoryAuditStore {
    fn commit(&self, events: Vec<AuditEvent>) -> BoxFuture<'_, Result<(), RecordError>> {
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
                })
        };
        Box::pin(async move { result })
    }
}

/// The production [`RequestRecorder`] over Postgres.
pub type PostgresRecorder = LedgerRecorder<PgAuditStore>;

/// Records sessions into an [`AuditStore`].
pub struct LedgerRecorder<S> {
    store: Arc<S>,
}

impl<S> fmt::Debug for LedgerRecorder<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerRecorder").finish_non_exhaustive()
    }
}

impl<S: AuditStore> LedgerRecorder<S> {
    /// A recorder committing to `store`.
    #[must_use]
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }
}

impl PostgresRecorder {
    /// The production recorder on `db`.
    #[must_use]
    pub fn postgres(db: Db) -> Self {
        Self::new(Arc::new(PgAuditStore::new(db)))
    }
}

struct LedgerSession<S> {
    store: Arc<S>,
    info: SessionInfo,
}

fn session_event(kind: EventKind, info: &SessionInfo) -> AuditEvent {
    let event = AuditEvent::new(kind, ActorId::new(info.actor.as_str()))
        .with("session", info.session.as_uuid().to_string())
        .with("app", info.app.as_str())
        .with("host", info.host.as_str())
        .with("device", info.device.id.as_str())
        .with("trace_id", info.trace_id.as_str());
    // A third-party host (a captcha, say) names the application host it
    // serves; the application's own hosts carry no such attribute.
    match info.passthrough_for.as_deref() {
        Some(owner) => event.with("passthrough_for", owner),
        None => event,
    }
}

impl<S: AuditStore> RequestRecorder for LedgerRecorder<S> {
    fn open_session<'a>(
        &'a self,
        info: &'a SessionInfo,
    ) -> BoxFuture<'a, Result<Arc<dyn SessionRecorder>, RecordError>> {
        Box::pin(async move {
            let event = session_event(EventKind::SessionOpened, info)
                .with("phase", "opened")
                .with("listed", info.listed.to_string())
                .with("observation", info.observation.to_string())
                .with("device_attested", info.device.attested.to_string())
                .with(
                    "source_ip",
                    info.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                );
            self.store.commit(vec![event]).await?;
            Ok(Arc::new(LedgerSession {
                store: Arc::clone(&self.store),
                info: info.clone(),
            }) as Arc<dyn SessionRecorder>)
        })
    }
}

impl<S: AuditStore> SessionRecorder for LedgerSession<S> {
    fn record_request<'a>(
        &'a self,
        r: &'a RequestRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        Box::pin(async move {
            let event = session_event(EventKind::RequestForwarded, &self.info)
                .with("phase", "request")
                .with("sequence", r.sequence.to_string())
                .with("method", r.method.as_str())
                .with("path", r.path.as_str())
                .with(
                    "certificate",
                    r.certificate
                        .as_ref()
                        .map(CertificateId::as_str)
                        .unwrap_or_default(),
                )
                .with("started_unix_ms", r.started_unix_ms.to_string());
            self.store.commit(vec![event]).await
        })
    }

    fn record_exchange(&self, r: ExchangeRecord) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            let event = session_event(EventKind::RequestForwarded, &self.info)
                .with("phase", "response")
                .with("sequence", r.sequence.to_string())
                .with("status", r.status.to_string())
                .with("request_bytes", r.request_bytes.to_string())
                .with("response_bytes", r.response_bytes.to_string())
                .with("started_unix_ms", r.started_unix_ms.to_string())
                .with("duration_ms", r.duration_ms.to_string())
                .with("complete", r.complete.to_string());
            self.store.commit(vec![event]).await
        })
    }

    fn close(&self, summary: SessionSummary) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            let event = session_event(EventKind::SessionOpened, &self.info)
                .with("phase", "closed")
                .with("requests", summary.requests.to_string());
            self.store.commit(vec![event]).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;
    use crate::recorder::SessionId;
    use sinete_packs::apps::AppId;

    fn info() -> SessionInfo {
        SessionInfo {
            session: SessionId::new(),
            app: AppId::new("br/test"),
            host: "portal.example".into(),
            listed: true,
            observation: false,
            passthrough_for: None,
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
    async fn records_each_exchange_as_metadata_in_the_ledger() {
        let store = Arc::new(MemoryAuditStore::new());
        let recorder = LedgerRecorder::new(Arc::clone(&store));
        let info = info();
        let session = recorder.open_session(&info).await.unwrap();
        let request = RequestRecord {
            session: info.session,
            sequence: 0,
            app: info.app.clone(),
            host: info.host.clone(),
            method: "POST".into(),
            path: "/login".into(),
            certificate: Some(CertificateId::new("cert-1")),
            started_unix_ms: 1_700_000_000_123,
        };
        session.record_request(&request).await.unwrap();
        session
            .record_exchange(ExchangeRecord {
                session: info.session,
                sequence: 0,
                status: 302,
                request_bytes: 13,
                response_bytes: 4096,
                started_unix_ms: 1_700_000_000_123,
                duration_ms: 87,
                complete: true,
            })
            .await
            .unwrap();
        session.close(SessionSummary { requests: 1 }).await.unwrap();

        let entries = store.entries();
        let kinds: Vec<EventKind> = entries.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            kinds,
            vec![
                EventKind::SessionOpened,
                EventKind::RequestForwarded,
                EventKind::RequestForwarded,
                EventKind::SessionOpened
            ]
        );
        assert!(contains(&entries[1].1, "/login"));
        assert!(contains(&entries[1].1, "cert-1"));
        assert!(contains(&entries[1].1, "user:maria"));
        assert!(contains(&entries[1].1, "pc-1"));
        assert!(contains(&entries[2].1, "4096"));
        assert!(contains(&entries[2].1, "302"));
        assert!(contains(&entries[3].1, "closed"));
    }

    #[tokio::test]
    async fn a_third_party_host_is_marked_on_every_event_of_its_session() {
        let store = Arc::new(MemoryAuditStore::new());
        let recorder = LedgerRecorder::new(Arc::clone(&store));
        let mut third = info();
        third.host = "captcha.third.example".into();
        third.passthrough_for = Some("portal.example".into());
        let session = recorder.open_session(&third).await.unwrap();
        session
            .record_request(&RequestRecord {
                session: third.session,
                sequence: 0,
                app: third.app.clone(),
                host: third.host.clone(),
                method: "GET".into(),
                path: "/api.js".into(),
                certificate: None,
                started_unix_ms: 1,
            })
            .await
            .unwrap();
        session
            .record_exchange(ExchangeRecord {
                session: third.session,
                sequence: 0,
                status: 200,
                request_bytes: 0,
                response_bytes: 1,
                started_unix_ms: 1,
                duration_ms: 1,
                complete: true,
            })
            .await
            .unwrap();
        session.close(SessionSummary { requests: 1 }).await.unwrap();
        let entries = store.entries();
        assert_eq!(entries.len(), 4);
        for (_, payload) in &entries {
            assert!(contains(payload, "passthrough_for"));
        }

        // The application's own host carries no marker.
        let own = info();
        recorder.open_session(&own).await.unwrap();
        let entries = store.entries();
        assert!(!contains(&entries[4].1, "passthrough_for"));
    }

    #[tokio::test]
    async fn a_failed_commit_is_an_error() {
        let store = Arc::new(MemoryAuditStore::new());
        let recorder = LedgerRecorder::new(Arc::clone(&store));
        store.fail_commits(true);
        assert!(recorder.open_session(&info()).await.is_err());
    }
}
