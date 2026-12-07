//! A bounded tee for response bodies.
//!
//! [`TeeBody`] streams the upstream body to the browser unchanged, hashes
//! every byte, and keeps a copy of at most `max` bytes. When the body ends,
//! fails, or is dropped (browser gone), it hands what it captured to the
//! session recorder exactly once, with `truncated` set if more than `max`
//! bytes went through. Memory per response is bounded by `max`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aws_lc_rs::digest;
use bytes::{Bytes, BytesMut};
use hyper::body::{Body, Frame, SizeHint};

use crate::recorder::{self, ResponseBodyRecord, ResponseRecord, SessionRecorder};

struct Pending {
    recorder: Arc<dyn SessionRecorder>,
    response: ResponseRecord,
}

/// Streams `inner` and records a bounded copy of it.
pub struct TeeBody<B> {
    inner: B,
    max: usize,
    captured: BytesMut,
    total: u64,
    truncated: bool,
    hasher: Option<digest::Context>,
    pending: Option<Pending>,
}

impl<B> TeeBody<B> {
    /// Tees `inner`, keeping at most `max` bytes for `recorder`.
    pub fn new(
        inner: B,
        max: usize,
        recorder: Arc<dyn SessionRecorder>,
        response: ResponseRecord,
    ) -> Self {
        Self {
            inner,
            max,
            captured: BytesMut::new(),
            total: 0,
            truncated: false,
            hasher: Some(digest::Context::new(&digest::SHA256)),
            pending: Some(Pending { recorder, response }),
        }
    }

    fn observe(&mut self, data: &Bytes) {
        self.total = self.total.saturating_add(data.len() as u64);
        if let Some(h) = self.hasher.as_mut() {
            h.update(data);
        }
        let room = self.max.saturating_sub(self.captured.len());
        if data.len() > room {
            self.truncated = true;
        }
        self.captured
            .extend_from_slice(&data[..data.len().min(room)]);
    }

    fn finish(&mut self, complete: bool) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let sha = self
            .hasher
            .take()
            .map(|h| recorder::hex(h.finish().as_ref()))
            .unwrap_or_default();
        let record = ResponseBodyRecord {
            response: pending.response,
            captured: std::mem::take(&mut self.captured).freeze(),
            body_len: self.total,
            body_sha256: sha,
            truncated: self.truncated,
            complete,
        };
        let recorder = pending.recorder;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(e) = recorder.record_response_body(record).await {
                    tracing::error!(error = %e, "response body not recorded");
                }
            });
        } else {
            tracing::error!("response body not recorded: no runtime");
        }
    }
}

impl<B> Body for TeeBody<B>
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
                    this.observe(data);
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

impl<B> Drop for TeeBody<B> {
    fn drop(&mut self) {
        // Ended without being read to the end: record what went through.
        self.finish(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;
    use crate::recorder::{MemoryRecorder, RequestRecorder, SessionId, SessionInfo, sha256_hex};
    use http_body_util::BodyExt;
    use sinete_packs::apps::AppId;

    async fn session() -> (
        Arc<MemoryRecorder>,
        Arc<dyn SessionRecorder>,
        ResponseRecord,
    ) {
        let recorder = Arc::new(MemoryRecorder::new());
        let info = SessionInfo {
            session: SessionId::new(),
            app: AppId::new("a/b"),
            host: "h.example".into(),
            listed: true,
            observation: false,
            actor: "user:x".into(),
            device: DeviceIdentity {
                id: "d".into(),
                attested: false,
            },
            source_ip: None,
            trace_id: "t".into(),
        };
        let s = recorder.open_session(&info).await.unwrap();
        let response = ResponseRecord {
            session: info.session,
            sequence: 0,
            app: info.app,
            status: 200,
            headers: Vec::new(),
        };
        (recorder, s, response)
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

    async fn wait_for_body(recorder: &MemoryRecorder) -> ResponseBodyRecord {
        for _ in 0..100 {
            if let Some(b) = recorder.bodies().pop() {
                return b;
            }
            tokio::task::yield_now().await;
        }
        panic!("body not recorded");
    }

    #[tokio::test]
    async fn streams_everything_and_truncates_the_copy() {
        let (recorder, s, response) = session().await;
        let tee = TeeBody::new(
            chunks(&[b"hello ", b"wonderful ", b"world"]),
            8,
            s,
            response,
        );
        let out = tee.collect().await.unwrap().to_bytes();
        assert_eq!(&out[..], b"hello wonderful world");
        let b = wait_for_body(&recorder).await;
        assert_eq!(&b.captured[..], b"hello wo");
        assert!(b.truncated && b.complete);
        assert_eq!(b.body_len, 21);
        assert_eq!(b.body_sha256, sha256_hex(b"hello wonderful world"));
    }

    #[tokio::test]
    async fn short_bodies_are_not_truncated_and_drop_records_once() {
        let (recorder, s, response) = session().await;
        let tee = TeeBody::new(chunks(&[b"ok"]), 8, s, response);
        let out = tee.collect().await.unwrap().to_bytes();
        assert_eq!(&out[..], b"ok");
        let b = wait_for_body(&recorder).await;
        assert!(!b.truncated);
        assert_eq!(recorder.bodies().len(), 1);

        let (recorder, s, response) = session().await;
        drop(TeeBody::new(chunks(&[b"never read"]), 8, s, response));
        let b = wait_for_body(&recorder).await;
        assert!(!b.complete);
        assert_eq!(b.body_len, 0);
    }
}
