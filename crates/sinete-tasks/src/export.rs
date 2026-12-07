//! Export of ledger entries to an OpenTelemetry collector (OTLP/HTTP,
//! protobuf), one [`Exporter`] per destination.
//!
//! Each entry becomes one OTLP log record:
//!
//! | Field | Value |
//! |---|---|
//! | `event_name`, attribute `event.name` | the `EventKind` name, e.g. `sinete.certificate.used` |
//! | `time_unix_nano` | when the entry was stored |
//! | `severity` | `INFO` (9) |
//! | `sinete.ledger.chain`, `sinete.ledger.seq`, `sinete.ledger.hash`, `sinete.ledger.prev_hash` | position and hashes, never masked |
//! | `sinete.event.id` | the event id |
//! | `sinete.actor` | the actor, masked |
//! | `sinete.event.<key>` | each event attribute, masked |
//!
//! A payload that does not decode is still exported (with
//! `sinete.payload.invalid = true` and no event fields) so the cursor never
//! stalls on it; `sinete ledger verify` reports the entry.
//!
//! Delivery is at least once: the cursor ([`sinete_db::export`]) advances
//! only after the collector answered 2xx with no rejected records; any
//! failure resends the same batch after a backoff. Collectors can
//! de-duplicate on `sinete.ledger.seq` and `sinete.ledger.hash`. Masking
//! ([`crate::mask`]) is applied per destination.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, Uri, header};
use prost::Message as _;
use secrecy::{ExposeSecret, SecretString};
use sinete_core::audit::decode;
use sinete_db::Db;
use sinete_db::export::{ExportRow, ExportStore};
use sinete_db::lock::LockClass;
use sqlx::PgConnection;
use time::OffsetDateTime;

use crate::TaskError;
use crate::backoff::Backoff;
use crate::http::HttpClient;
use crate::mask::MaskingProfile;
use crate::otlp::{self, KeyValue, LogRecord};

/// One OTLP destination.
#[derive(Clone)]
pub struct OtlpDestination {
    /// Name, also the cursor and lock name (`^[a-z0-9][a-z0-9_.-]{0,62}$`).
    pub name: String,
    /// Full URL of the logs endpoint, e.g. `https://otel.example:4318/v1/logs`.
    pub endpoint: Uri,
    /// Extra headers (API keys); values are secrets.
    pub headers: Vec<(HeaderName, SecretString)>,
    /// Masking applied to this destination.
    pub masking: MaskingProfile,
    /// Records per request.
    pub batch: u32,
    /// Time between polls when caught up.
    pub interval: Duration,
    /// Delays after failures.
    pub backoff: Backoff,
}

impl fmt::Debug for OtlpDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpDestination")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field(
                "headers",
                &self.headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("masking", &self.masking)
            .field("batch", &self.batch)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl OtlpDestination {
    /// A destination with standard masking, 500 records per request, a 5 s
    /// poll interval and default backoff.
    #[must_use]
    pub fn new(name: impl Into<String>, endpoint: Uri) -> Self {
        Self {
            name: name.into(),
            endpoint,
            headers: Vec::new(),
            masking: MaskingProfile::standard(),
            batch: 500,
            interval: Duration::from_secs(5),
            backoff: Backoff::default(),
        }
    }
}

/// The export task for one destination.
pub struct Exporter {
    db: Db,
    http: HttpClient,
    destination: OtlpDestination,
    store: ExportStore,
    all_destinations: Vec<String>,
    failures: AtomicU32,
}

impl fmt::Debug for Exporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exporter")
            .field("destination", &self.destination)
            .field("chain", &self.store.chain())
            .finish_non_exhaustive()
    }
}

impl Exporter {
    /// An exporter for `destination` on `chain`. `all_destinations` lists
    /// every configured destination name, so outbox rows are pruned only
    /// once all of them acknowledged.
    #[must_use]
    pub fn new(
        db: Db,
        http: HttpClient,
        destination: OtlpDestination,
        chain: impl Into<String>,
        all_destinations: Vec<String>,
    ) -> Self {
        let store = ExportStore::new(destination.name.clone(), chain);
        Self {
            db,
            http,
            destination,
            store,
            all_destinations,
            failures: AtomicU32::new(0),
        }
    }

    /// Exports until `shutdown`, holding the destination's lock.
    ///
    /// # Errors
    ///
    /// None in practice: failures are logged and retried.
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send) -> Result<(), TaskError> {
        let name = self.destination.name.clone();
        let interval = self.destination.interval;
        crate::owned_loop(
            &self.db,
            LockClass::Exporter,
            &name,
            interval,
            shutdown,
            &self,
        )
        .await
    }

    /// Sends every pending batch. Returns the number of records delivered.
    /// The caller must hold the destination's lock.
    ///
    /// # Errors
    ///
    /// The first database or delivery failure; the cursor stays at the last
    /// delivered batch.
    pub async fn export_once(&self, conn: &mut PgConnection) -> Result<u64, TaskError> {
        let mut cursor = self.store.ensure_cursor(conn).await?;
        let mut sent = 0u64;
        loop {
            let rows = self
                .store
                .fetch(conn, cursor, self.destination.batch.max(1))
                .await?;
            let Some(last) = rows.last().map(|r| r.seq) else {
                break;
            };
            self.deliver(&rows).await?;
            if self.store.advance(conn, cursor, last).await? {
                sent += rows.len() as u64;
                cursor = last;
            } else {
                // Someone else moved the cursor (should not happen while we
                // hold the lock); continue from where it is now.
                cursor = self.store.cursor(conn).await?;
            }
        }
        if sent > 0 {
            sinete_db::export::prune_outbox(conn, self.store.chain(), &self.all_destinations)
                .await?;
        }
        Ok(sent)
    }

    pub(crate) async fn deliver(&self, rows: &[ExportRow]) -> Result<(), TaskError> {
        let body = encode_request(rows, &self.destination.masking, OffsetDateTime::now_utc());
        let mut req = Request::post(self.destination.endpoint.clone())
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .body(Bytes::from(body))
            .map_err(|_| TaskError::Format("OTLP endpoint"))?;
        for (name, value) in &self.destination.headers {
            let mut v = HeaderValue::from_str(value.expose_secret())
                .map_err(|_| TaskError::Format("OTLP header value"))?;
            v.set_sensitive(true);
            req.headers_mut().append(name.clone(), v);
        }
        let resp = self.http.send(req).await?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            return Err(TaskError::Otlp { status });
        }
        let parsed =
            otlp::ExportLogsServiceResponse::decode(resp.body().clone()).unwrap_or_default();
        match parsed.partial_success {
            Some(p) if p.rejected_log_records > 0 => Err(TaskError::Otlp { status }),
            _ => Ok(()),
        }
    }
}

impl crate::Tick for Exporter {
    async fn tick(&self, conn: &mut PgConnection) -> Result<(), TaskError> {
        match self.export_once(conn).await {
            Ok(_) => {
                self.failures.store(0, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                let n = self
                    .failures
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                tokio::time::sleep(self.destination.backoff.delay(n)).await;
                Err(e)
            }
        }
    }
}

fn unix_nanos(t: OffsetDateTime) -> u64 {
    u64::try_from(t.unix_timestamp_nanos()).unwrap_or(0)
}

/// Encodes `rows` as an `ExportLogsServiceRequest` (protobuf), applying
/// `masking`. Public for tests and tooling.
#[must_use]
pub fn encode_request(
    rows: &[ExportRow],
    masking: &MaskingProfile,
    now: OffsetDateTime,
) -> Vec<u8> {
    let observed = unix_nanos(now);
    let records: Vec<LogRecord> = rows
        .iter()
        .map(|r| log_record(r, *masking, observed))
        .collect();
    otlp::ExportLogsServiceRequest {
        resource_logs: vec![otlp::ResourceLogs {
            resource: Some(otlp::Resource {
                attributes: vec![otlp::kv_str("service.name", "sinete")],
                dropped_attributes_count: 0,
            }),
            scope_logs: vec![otlp::ScopeLogs {
                scope: Some(otlp::InstrumentationScope {
                    name: "sinete.ledger".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    attributes: Vec::new(),
                    dropped_attributes_count: 0,
                }),
                log_records: records,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
    .encode_to_vec()
}

fn log_record(row: &ExportRow, masking: MaskingProfile, observed: u64) -> LogRecord {
    let mut attributes: Vec<KeyValue> = vec![
        otlp::kv_str("sinete.ledger.chain", row.chain.clone()),
        otlp::kv_int(
            "sinete.ledger.seq",
            i64::try_from(row.seq).unwrap_or(i64::MAX),
        ),
        otlp::kv_str("sinete.ledger.hash", row.hash.to_hex()),
        otlp::kv_str("sinete.ledger.prev_hash", row.prev_hash.to_hex()),
    ];
    let event_name = if let Ok(event) = decode::decode(&row.payload) {
        attributes.push(otlp::kv_str(
            "sinete.event.id",
            event.id.as_uuid().to_string(),
        ));
        attributes.push(otlp::kv_str(
            "sinete.actor",
            masking.apply(event.actor.as_str()),
        ));
        for (key, value) in &event.attributes {
            attributes.push(otlp::kv_str(
                &format!("sinete.event.{key}"),
                masking.apply(value),
            ));
        }
        event.kind
    } else {
        attributes.push(KeyValue {
            key: "sinete.payload.invalid".to_owned(),
            value: Some(otlp::AnyValue {
                value: Some(otlp::any_value::Value::BoolValue(true)),
            }),
        });
        row.kind.clone()
    };
    attributes.insert(0, otlp::kv_str("event.name", event_name.clone()));
    LogRecord {
        time_unix_nano: unix_nanos(row.recorded_at),
        observed_time_unix_nano: observed,
        severity_number: otlp::SEVERITY_INFO,
        severity_text: "INFO".to_owned(),
        body: None,
        attributes,
        dropped_attributes_count: 0,
        flags: 0,
        trace_id: Vec::new(),
        span_id: Vec::new(),
        event_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sinete_core::audit::{AuditEvent, EventKind};
    use sinete_core::id::ActorId;
    use sinete_core::ledger::{Head, link};

    fn row(attrs: &[(&'static str, &str)]) -> ExportRow {
        let mut e = AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:12345678909"));
        for (k, v) in attrs {
            e = e.with(k, *v);
        }
        let entry = link(Head::EMPTY, &e);
        ExportRow {
            chain: "main".into(),
            seq: entry.seq,
            event_id: entry.id,
            kind: e.kind().name().into(),
            prev_hash: entry.prev,
            hash: entry.hash,
            payload: entry.payload().to_vec(),
            recorded_at: OffsetDateTime::UNIX_EPOCH + Duration::from_secs(10),
        }
    }

    fn attr<'a>(r: &'a LogRecord, key: &str) -> Option<&'a otlp::any_value::Value> {
        r.attributes
            .iter()
            .find(|kv| kv.key == key)
            .and_then(|kv| kv.value.as_ref())
            .and_then(|v| v.value.as_ref())
    }

    fn s(v: Option<&otlp::any_value::Value>) -> &str {
        match v {
            Some(otlp::any_value::Value::StringValue(s)) => s,
            _ => "",
        }
    }

    #[test]
    fn maps_entries_to_log_records_with_masking() {
        let rows = [row(&[
            ("file", "C:\\Users\\maria\\a.xml"),
            ("cnpj", "12.345.678/0001-95"),
        ])];
        let bytes = encode_request(&rows, &MaskingProfile::strict(), OffsetDateTime::UNIX_EPOCH);
        let req = otlp::ExportLogsServiceRequest::decode(bytes.as_slice()).unwrap();
        let r = &req.resource_logs[0].scope_logs[0].log_records[0];
        assert_eq!(r.event_name, "sinete.certificate.used");
        assert_eq!(s(attr(r, "event.name")), "sinete.certificate.used");
        assert_eq!(r.time_unix_nano, 10_000_000_000);
        assert!(matches!(
            attr(r, "sinete.ledger.seq"),
            Some(otlp::any_value::Value::IntValue(1))
        ));
        assert_eq!(s(attr(r, "sinete.ledger.hash")), rows[0].hash.to_hex());
        assert_eq!(s(attr(r, "sinete.actor")), "user:[cpf]");
        assert_eq!(s(attr(r, "sinete.event.file")), "a.xml");
        assert_eq!(s(attr(r, "sinete.event.cnpj")), "[cnpj]");

        let plain = encode_request(&rows, &MaskingProfile::none(), OffsetDateTime::UNIX_EPOCH);
        let req = otlp::ExportLogsServiceRequest::decode(plain.as_slice()).unwrap();
        let r = &req.resource_logs[0].scope_logs[0].log_records[0];
        assert_eq!(s(attr(r, "sinete.actor")), "user:12345678909");
    }

    #[test]
    fn undecodable_payload_is_flagged_not_dropped() {
        let mut r = row(&[]);
        r.payload.push(0);
        let bytes = encode_request(
            &[r],
            &MaskingProfile::standard(),
            OffsetDateTime::UNIX_EPOCH,
        );
        let req = otlp::ExportLogsServiceRequest::decode(bytes.as_slice()).unwrap();
        let rec = &req.resource_logs[0].scope_logs[0].log_records[0];
        assert!(matches!(
            attr(rec, "sinete.payload.invalid"),
            Some(otlp::any_value::Value::BoolValue(true))
        ));
        assert!(attr(rec, "sinete.actor").is_none());
    }

    #[test]
    fn destination_debug_hides_header_values() {
        let mut d = OtlpDestination::new("siem", "https://otel.example/v1/logs".parse().unwrap());
        d.headers.push((
            HeaderName::from_static("x-api-key"),
            SecretString::from("TOPSECRET"),
        ));
        let shown = format!("{d:?}");
        assert!(
            shown.contains("x-api-key") && !shown.contains("TOPSECRET"),
            "{shown}"
        );
    }
}
