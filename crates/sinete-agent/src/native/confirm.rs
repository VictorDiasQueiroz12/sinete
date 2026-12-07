//! The confirmation window: the person allows the use of a certificate once
//! per window, and every signature inside the window goes through.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{broadcast, oneshot};
use tokio::time::{self, Instant};

use crate::ipc::protocol::{
    ConfirmRequest, ConfirmRequestId, ConfirmUseAnswer, Event, ProgramInfo,
};

/// How long an allowed use of one certificate stays open: 10 minutes.
pub const CONFIRM_WINDOW: Duration = Duration::from_secs(10 * 60);
/// How long the agent waits for the person's answer before it refuses.
pub const CONFIRM_ASK_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    next_id: u64,
    /// Certificate id to the end of its open window.
    open: HashMap<String, Instant>,
    /// Certificate id to the question the person has not answered.
    pending: HashMap<String, Pending>,
}

struct Pending {
    id: u64,
    waiters: Vec<oneshot::Sender<bool>>,
}

/// The confirmation windows, one per certificate. The question reaches the
/// app as [`Event::ConfirmUse`]; the answer comes back through
/// [`Confirm::answer`]. Callers that ask while a question is open share its
/// answer.
pub struct Confirm {
    window: Duration,
    ask_timeout: Duration,
    events: broadcast::Sender<Event>,
    state: Mutex<State>,
}

impl fmt::Debug for Confirm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Confirm")
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

impl Confirm {
    /// The window of [`CONFIRM_WINDOW`] and the patience of
    /// [`CONFIRM_ASK_TIMEOUT`]; questions go to `events`.
    #[must_use]
    pub fn new(events: broadcast::Sender<Event>) -> Self {
        Self::with_times(events, CONFIRM_WINDOW, CONFIRM_ASK_TIMEOUT)
    }

    /// As [`Confirm::new`] with other durations (tests).
    #[must_use]
    pub fn with_times(
        events: broadcast::Sender<Event>,
        window: Duration,
        ask_timeout: Duration,
    ) -> Self {
        Self {
            window,
            ask_timeout,
            events,
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> Option<MutexGuard<'_, State>> {
        self.state.lock().ok()
    }

    fn emit(&self, event: Event) {
        // No subscriber is fine: nobody is listening for events.
        let _ = self.events.send(event);
    }

    /// Whether the use of the certificate `certificate_id` (shown as
    /// `label`) is allowed now: at once inside an open window, otherwise
    /// after the person answers. A "no", a timeout and a failure are all
    /// `false`.
    pub async fn ask(
        &self,
        certificate_id: &str,
        label: &str,
        program: Option<ProgramInfo>,
    ) -> bool {
        let (answer, request) = {
            let Some(mut state) = self.state() else {
                return false;
            };
            if state
                .open
                .get(certificate_id)
                .is_some_and(|until| *until > Instant::now())
            {
                return true;
            }
            let (sender, receiver) = oneshot::channel();
            if let Some(pending) = state.pending.get_mut(certificate_id) {
                pending.waiters.push(sender);
                (receiver, pending.id)
            } else {
                state.next_id += 1;
                let id = state.next_id;
                state.pending.insert(
                    certificate_id.to_owned(),
                    Pending {
                        id,
                        waiters: vec![sender],
                    },
                );
                self.emit(Event::ConfirmUse(ConfirmRequest {
                    id: ConfirmRequestId(id),
                    certificate: label.to_owned(),
                    program,
                    window_secs: u32::try_from(self.window.as_secs()).unwrap_or(u32::MAX),
                }));
                (receiver, id)
            }
        };
        if let Ok(Ok(allowed)) = time::timeout(self.ask_timeout, answer).await {
            return allowed;
        }
        self.close(certificate_id, request);
        false
    }

    /// Records the person's answer. `false` when no such question is open.
    #[must_use]
    pub fn answer(&self, answer: ConfirmUseAnswer) -> bool {
        let Some(mut state) = self.state() else {
            return false;
        };
        let Some(key) = state
            .pending
            .iter()
            .find(|(_, pending)| pending.id == answer.request.0)
            .map(|(key, _)| key.clone())
        else {
            return false;
        };
        let Some(pending) = state.pending.remove(&key) else {
            return false;
        };
        if answer.allow {
            state.open.insert(key, Instant::now() + self.window);
        }
        drop(state);
        for waiter in pending.waiters {
            let _ = waiter.send(answer.allow);
        }
        self.emit(Event::ConfirmUseClosed {
            request: answer.request,
        });
        true
    }

    /// Closes every window and every open question: the session is over.
    pub fn reset(&self) {
        let Some(mut state) = self.state() else {
            return;
        };
        state.open.clear();
        let pending = std::mem::take(&mut state.pending);
        drop(state);
        for (_, pending) in pending {
            // The waiters' senders drop, which they read as a refusal.
            self.emit(Event::ConfirmUseClosed {
                request: ConfirmRequestId(pending.id),
            });
        }
    }

    /// Drops the question `request` of the certificate if it is still the
    /// open one (a timeout), and tells the app.
    fn close(&self, certificate_id: &str, request: u64) {
        let Some(mut state) = self.state() else {
            return;
        };
        if state
            .pending
            .get(certificate_id)
            .is_some_and(|pending| pending.id == request)
        {
            state.pending.remove(certificate_id);
            drop(state);
            self.emit(Event::ConfirmUseClosed {
                request: ConfirmRequestId(request),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn confirm(window: Duration, patience: Duration) -> (Arc<Confirm>, broadcast::Receiver<Event>) {
        let (events, received) = broadcast::channel(16);
        (
            Arc::new(Confirm::with_times(events, window, patience)),
            received,
        )
    }

    async fn the_question(received: &mut broadcast::Receiver<Event>) -> ConfirmRequest {
        loop {
            if let Event::ConfirmUse(request) = received.recv().await.unwrap() {
                return request;
            }
        }
    }

    #[tokio::test]
    async fn the_person_is_asked_once_per_window_and_per_certificate() {
        let (confirm, mut received) = confirm(Duration::from_secs(600), Duration::from_secs(5));
        let asking = {
            let confirm = Arc::clone(&confirm);
            tokio::spawn(async move { confirm.ask("cert-1", "ACME", None).await })
        };
        let question = the_question(&mut received).await;
        assert_eq!(question.certificate, "ACME");
        assert_eq!(question.window_secs, 600);
        assert!(confirm.answer(ConfirmUseAnswer {
            request: question.id,
            allow: true,
        }));
        assert!(asking.await.unwrap());
        // Inside the window the same certificate goes through without a
        // question; another certificate is asked.
        assert!(confirm.ask("cert-1", "ACME", None).await);
        assert!(confirm.ask("cert-1", "ACME", None).await);
        let other = {
            let confirm = Arc::clone(&confirm);
            tokio::spawn(async move { confirm.ask("cert-2", "OTHER", None).await })
        };
        let second = the_question(&mut received).await;
        assert_eq!(second.certificate, "OTHER");
        assert!(confirm.answer(ConfirmUseAnswer {
            request: second.id,
            allow: false,
        }));
        assert!(!other.await.unwrap());
        // No more questions were sent for the first certificate.
        while let Ok(event) = received.try_recv() {
            assert!(
                !matches!(&event, Event::ConfirmUse(request) if request.certificate == "ACME"),
                "{event:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_expired_window_asks_again() {
        let (confirm, mut received) = confirm(Duration::from_millis(30), Duration::from_secs(5));
        for round in 0..2 {
            let asking = {
                let confirm = Arc::clone(&confirm);
                tokio::spawn(async move { confirm.ask("cert-1", "ACME", None).await })
            };
            let question = the_question(&mut received).await;
            assert!(confirm.answer(ConfirmUseAnswer {
                request: question.id,
                allow: true,
            }));
            assert!(asking.await.unwrap(), "round {round}");
            time::sleep(Duration::from_millis(60)).await;
        }
    }

    #[tokio::test]
    async fn callers_during_one_question_share_its_answer_and_silence_is_a_refusal() {
        let (confirm, mut received) = confirm(Duration::from_secs(600), Duration::from_millis(80));
        let first = {
            let confirm = Arc::clone(&confirm);
            tokio::spawn(async move { confirm.ask("cert-1", "ACME", None).await })
        };
        let _question = the_question(&mut received).await;
        let second = {
            let confirm = Arc::clone(&confirm);
            tokio::spawn(async move { confirm.ask("cert-1", "ACME", None).await })
        };
        assert!(!first.await.unwrap());
        assert!(!second.await.unwrap());
        assert!(!confirm.answer(ConfirmUseAnswer {
            request: ConfirmRequestId(1),
            allow: true,
        }));
    }

    #[tokio::test]
    async fn reset_closes_windows_and_questions() {
        let (confirm, mut received) = confirm(Duration::from_secs(600), Duration::from_secs(5));
        let asking = {
            let confirm = Arc::clone(&confirm);
            tokio::spawn(async move { confirm.ask("cert-1", "ACME", None).await })
        };
        let question = the_question(&mut received).await;
        confirm.reset();
        assert!(!asking.await.unwrap());
        assert!(!confirm.answer(ConfirmUseAnswer {
            request: question.id,
            allow: true,
        }));
    }
}
