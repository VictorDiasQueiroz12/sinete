//! Byte counting for the bodies of an exchange.
//!
//! The Edge keeps no part of a body (decision record G13). Both bodies
//! stream through unchanged and are only counted:
//!
//! - [`CountBody`] wraps the request body on its way to the portal and adds
//!   the data bytes it passes to the exchange's request counter. Nothing is
//!   buffered: a request of any size streams, with memory use independent of
//!   its length.
//! - [`ResponseMeter`] wraps the response body on its way to the browser,
//!   counts it, and when the body ends, fails, or is dropped (browser gone)
//!   hands one [`ExchangeRecord`] to the session recorder exactly once.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::Notify;

use crate::recorder::{self, ExchangeRecord, SessionId, SessionRecorder};

/// A byte counter shared between a body and the exchange that reads it.
#[derive(Clone, Debug, Default)]
pub(super) struct ByteCount(Arc<AtomicU64>);

impl ByteCount {
    fn add(&self, bytes: usize) {
        self.0.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// What the proxy knows about one exchange while it runs: its identity, when
/// it started and how many request bytes went to the portal.
#[derive(Clone, Debug)]
pub(super) struct Exchange {
    session: SessionId,
    sequence: u64,
    started_unix_ms: u64,
    started: Instant,
    request: ByteCount,
}

impl Exchange {
    /// Starts timing the exchange `sequence` of `session`.
    pub(super) fn begin(session: SessionId, sequence: u64) -> Self {
        Self {
            session,
            sequence,
            started_unix_ms: recorder::unix_millis(),
            started: Instant::now(),
            request: ByteCount::default(),
        }
    }

    /// When the request arrived, in milliseconds since the Unix epoch.
    pub(super) fn started_unix_ms(&self) -> u64 {
        self.started_unix_ms
    }

    /// Wraps the request body so that the bytes sent to the portal are
    /// counted.
    pub(super) fn count_request<B>(&self, body: B) -> CountBody<B> {
        CountBody {
            inner: body,
            count: self.request.clone(),
        }
    }

    /// The outcome of the exchange as of now.
    pub(super) fn outcome(
        &self,
        status: u16,
        response_bytes: u64,
        complete: bool,
    ) -> ExchangeRecord {
        ExchangeRecord {
            session: self.session,
            sequence: self.sequence,
            status,
            request_bytes: self.request.get(),
            response_bytes,
            started_unix_ms: self.started_unix_ms,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            complete,
        }
    }
}

/// Streams `inner` unchanged and counts its data bytes.
pub(super) struct CountBody<B> {
    inner: B,
    count: ByteCount,
}

impl<B> Body for CountBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            this.count.add(data.len());
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The outcome writes of one tunnel that are still running. The tunnel waits
/// for them before it records its own close, so the ledger shows every
/// exchange outcome before the session `closed` event.
#[derive(Clone, Debug, Default)]
pub(super) struct OutcomeWrites(Arc<OutcomeInner>);

#[derive(Debug, Default)]
struct OutcomeInner {
    running: AtomicUsize,
    idle: Notify,
}

impl OutcomeWrites {
    fn started(&self) {
        self.0.running.fetch_add(1, Ordering::SeqCst);
    }

    fn finished(&self) {
        if self.0.running.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }

    /// Waits until every write started so far has ended.
    pub(super) async fn drained(&self) {
        loop {
            let notified = self.0.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.running.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct Pending {
    recorder: Arc<dyn SessionRecorder>,
    exchange: Exchange,
    status: u16,
    writes: OutcomeWrites,
}

/// Streams a response body unchanged, counts it, and records the exchange's
/// outcome once the body is done.
pub(super) struct ResponseMeter<B: Body> {
    inner: B,
    total: u64,
    pending: Option<Pending>,
}

impl<B: Body> ResponseMeter<B> {
    /// Meters `inner`, the response with `status` to `exchange`.
    pub(super) fn new(
        inner: B,
        recorder: Arc<dyn SessionRecorder>,
        exchange: Exchange,
        status: u16,
        writes: OutcomeWrites,
    ) -> Self {
        Self {
            inner,
            total: 0,
            pending: Some(Pending {
                recorder,
                exchange,
                status,
                writes,
            }),
        }
    }

    fn finish(&mut self, complete: bool) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let record = pending
            .exchange
            .outcome(pending.status, self.total, complete);
        let recorder = pending.recorder;
        let writes = pending.writes;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            writes.started();
            handle.spawn(async move {
                if let Err(e) = recorder.record_exchange(record).await {
                    tracing::error!(error = %e, "exchange outcome not recorded");
                }
                writes.finished();
            });
        } else {
            tracing::error!("exchange outcome not recorded: no runtime");
        }
    }
}

impl<B> Body for ResponseMeter<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.total = this.total.saturating_add(data.len() as u64);
                }
                // hyper stops polling once a sized body says it has ended.
                if this.inner.is_end_stream() {
                    this.finish(true);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.finish(false);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.finish(true);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<B: Body> Drop for ResponseMeter<B> {
    fn drop(&mut self) {
        // A body that was already at its end (HEAD, 204, 304) was complete
        // from the start; any other ended without being read to the end.
        let complete = self.inner.is_end_stream();
        self.finish(complete);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;
    use crate::recorder::{MemoryRecorder, RequestRecorder, SessionInfo};
    use http_body_util::BodyExt;
    use sinete_packs::apps::AppId;

    async fn session() -> (Arc<MemoryRecorder>, Arc<dyn SessionRecorder>, Exchange) {
        let recorder = Arc::new(MemoryRecorder::new());
        let info = SessionInfo {
            session: SessionId::new(),
            app: AppId::new("a/b"),
            host: "h.example".into(),
            listed: true,
            observation: false,
            passthrough_for: None,
            actor: "user:x".into(),
            device: DeviceIdentity {
                id: "d".into(),
                attested: false,
            },
            source_ip: None,
            trace_id: "t".into(),
        };
        let s = recorder.open_session(&info).await.unwrap();
        (recorder, s, Exchange::begin(info.session, 0))
    }

    struct Chunks(std::collections::VecDeque<Bytes>);

    impl Body for Chunks {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.pop_front().map(|b| Ok(Frame::data(b))))
        }
    }

    fn chunks(parts: &[&'static [u8]]) -> Chunks {
        Chunks(parts.iter().map(|p| Bytes::from_static(p)).collect())
    }

    async fn wait_for_exchange(recorder: &MemoryRecorder) -> ExchangeRecord {
        for _ in 0..100 {
            if let Some(e) = recorder.exchanges().pop() {
                return e;
            }
            tokio::task::yield_now().await;
        }
        panic!("exchange not recorded");
    }

    #[tokio::test]
    async fn streams_everything_and_counts_both_bodies() {
        let (recorder, s, exchange) = session().await;
        let request = exchange
            .count_request(chunks(&[b"abc", b"defg"]))
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&request[..], b"abcdefg");
        let meter = ResponseMeter::new(
            chunks(&[b"hello ", b"wonderful ", b"world"]),
            s,
            exchange,
            201,
            OutcomeWrites::default(),
        );
        let out = meter.collect().await.unwrap().to_bytes();
        assert_eq!(&out[..], b"hello wonderful world");
        let e = wait_for_exchange(&recorder).await;
        assert_eq!((e.status, e.request_bytes, e.response_bytes), (201, 7, 21));
        assert!(e.complete);
        assert_eq!(recorder.exchanges().len(), 1);
    }

    #[tokio::test]
    async fn a_body_dropped_unread_records_once_as_incomplete() {
        let (recorder, s, exchange) = session().await;
        drop(ResponseMeter::new(
            chunks(&[b"never read"]),
            s,
            exchange,
            200,
            OutcomeWrites::default(),
        ));
        let e = wait_for_exchange(&recorder).await;
        assert!(!e.complete);
        assert_eq!(e.response_bytes, 0);
        assert_eq!(recorder.exchanges().len(), 1);
    }

    /// A body that is at its end from the start, like a 204 or a HEAD reply.
    struct Empty;

    impl Body for Empty {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(None)
        }

        fn is_end_stream(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn an_empty_body_is_recorded_as_complete_even_if_never_polled() {
        let (recorder, s, exchange) = session().await;
        // hyper does not poll a body that says it is at its end (204, 304,
        // HEAD): it just drops it.
        drop(ResponseMeter::new(
            Empty,
            s,
            exchange,
            204,
            OutcomeWrites::default(),
        ));
        let e = wait_for_exchange(&recorder).await;
        assert_eq!((e.status, e.response_bytes), (204, 0));
        assert!(e.complete);
    }

    #[tokio::test]
    async fn waiting_for_the_writes_orders_the_outcome_before_what_follows() {
        let (recorder, s, exchange) = session().await;
        let writes = OutcomeWrites::default();
        drop(ResponseMeter::new(
            chunks(&[b"x"]),
            s,
            exchange,
            200,
            writes.clone(),
        ));
        // No yield between the drop and the wait: only the tracker, not
        // scheduling luck, makes the outcome visible.
        writes.drained().await;
        assert_eq!(recorder.exchanges().len(), 1);
        // Nothing running: returns at once.
        writes.drained().await;
    }
}
