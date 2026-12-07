//! Capture of every `tracing` line a test binary writes.

use std::{
    io,
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError},
};

use tracing_subscriber::fmt::MakeWriter;

use crate::random;

/// The captured log lines of this process. The capture is global, so it
/// holds the lines of every test that runs in the binary, which only
/// makes a "no secret in the logs" check stricter.
#[derive(Clone)]
pub struct Capture {
    buffer: Arc<Mutex<Vec<u8>>>,
}

/// Writer handed out by [`Capture`]; appends to the shared buffer.
pub struct Lines(Arc<Mutex<Vec<u8>>>);

impl io::Write for Lines {
    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Lines;

    fn make_writer(&'a self) -> Lines {
        Lines(Arc::clone(&self.buffer))
    }
}

impl Capture {
    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn lock(&self) -> MutexGuard<'_, Vec<u8>> {
        self.buffer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything captured so far.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.lock()).into_owned()
    }
}

/// Starts capturing (once per process) and proves it works by writing a
/// probe line and finding it. Panics if another subscriber was installed
/// first or the probe is missing.
pub fn capture() -> Capture {
    static CAPTURE: OnceLock<Capture> = OnceLock::new();
    let capture = CAPTURE
        .get_or_init(|| {
            let capture = Capture {
                buffer: Arc::new(Mutex::new(Vec::new())),
            };
            tracing_subscriber::fmt()
                .with_writer(capture.clone())
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .try_init()
                .expect("another tracing subscriber is installed");
            capture
        })
        .clone();
    let nonce = random::hex(8);
    tracing::info!(probe = %nonce, "testkit log capture probe");
    assert!(
        capture.text().contains(&nonce),
        "the log capture does not see the probe line"
    );
    capture
}
