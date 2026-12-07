//! The confirmation window: the person allows the use of a certificate once
//! per window, and every signature inside the window goes through.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{broadcast, oneshot};
use tokio::time::{self, Instant};

use super::peer::Caller;
use crate::ipc::protocol::{
    ConfirmRequest, ConfirmRequestId, ConfirmUseAnswer, Event, ProgramInfo,
};

/// How long an allowed use of one certificate stays open: 10 minutes.
pub const CONFIRM_WINDOW: Duration = Duration::from_mins(10);
/// How long the agent waits for the person's answer before it refuses.
pub const CONFIRM_ASK_TIMEOUT: Duration = Duration::from_mins(1);

/// What a window or a question belongs to: one certificate and one caller.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Slot {
    certificate_id: String,
    caller: Caller,
}

impl Slot {
    /// Whether callers of this slot share windows and questions. A program
    /// that is not a verified browser ([`Caller::Program`]) shares nothing.
    fn shared(&self) -> bool {
        self.caller != Caller::Program
    }
}

#[derive(Default)]
struct State {
    next_id: u64,
    /// The end of each open window.
    open: HashMap<Slot, Instant>,
    /// The questions the person has not answered, by id.
    pending: HashMap<u64, Pending>,
}

struct Pending {
    slot: Slot,
    waiters: Vec<oneshot::Sender<bool>>,
}

/// The confirmation windows, one per certificate and caller (decision H6):
/// the person's "yes" opens a window for that certificate and that caller
/// only. Browsers with a verified publisher share the window of their own
/// browser; every other program asks each time. The question reaches the app
/// as [`Event::ConfirmUse`]; the answer comes back through
/// [`Confirm::answer`]. Callers of one slot that ask while a question is
/// open share its answer.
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

    /// As [`Confirm::ask_as`] for a caller the system does not name
    /// ([`Caller::Anonymous`]): the window is per certificate.
    pub async fn ask(
        &self,
        certificate_id: &str,
        label: &str,
        program: Option<ProgramInfo>,
    ) -> bool {
        self.ask_as(certificate_id, label, program, Caller::Anonymous)
            .await
    }

    /// Checks for an open window without creating or joining a question.
    #[must_use]
    pub fn is_open(&self, certificate_id: &str, caller: &Caller) -> bool {
        let slot = Slot {
            certificate_id: certificate_id.to_owned(),
            caller: caller.clone(),
        };
        slot.shared()
            && self.state().is_some_and(|state| {
                state
                    .open
                    .get(&slot)
                    .is_some_and(|until| *until > Instant::now())
            })
    }

    /// Whether the use of the certificate `certificate_id` (shown as
    /// `label`) by `caller` is allowed now: at once inside the open window
    /// of that certificate and caller, otherwise after the person answers.
    /// A "no", a timeout and a failure are all `false`.
    pub async fn ask_as(
        &self,
        certificate_id: &str,
        label: &str,
        program: Option<ProgramInfo>,
        caller: Caller,
    ) -> bool {
        let slot = Slot {
            certificate_id: certificate_id.to_owned(),
            caller,
        };
        let (answer, request) = {
            let Some(mut state) = self.state() else {
                return false;
            };
            let now = Instant::now();
            if slot.shared() && state.open.get(&slot).is_some_and(|until| *until > now) {
                return true;
            }
            let (sender, receiver) = oneshot::channel();
            let joined = if slot.shared() {
                state
                    .pending
                    .iter()
                    .find(|(_, pending)| pending.slot == slot)
                    .map(|(id, _)| *id)
            } else {
                None
            };
            if let Some(id) = joined {
                if let Some(pending) = state.pending.get_mut(&id) {
                    pending.waiters.push(sender);
                }
                (receiver, id)
            } else {
                state.next_id += 1;
                let id = state.next_id;
                state.pending.insert(
                    id,
                    Pending {
                        slot,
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
        self.close(request);
        false
    }

    /// Records the person's answer. `false` when no such question is open.
    #[must_use]
    pub fn answer(&self, answer: ConfirmUseAnswer) -> bool {
        let Some(mut state) = self.state() else {
            return false;
        };
        let Some(pending) = state.pending.remove(&answer.request.0) else {
            return false;
        };
        if answer.allow && pending.slot.shared() {
            let now = Instant::now();
            state.open.retain(|_, until| *until > now);
            state.open.insert(pending.slot, now + self.window);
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
        for id in pending.into_keys() {
            // The waiters' senders drop, which they read as a refusal.
            self.emit(Event::ConfirmUseClosed {
                request: ConfirmRequestId(id),
            });
        }
    }

    /// Drops the question `request` if it is still open (a timeout), and
    /// tells the app.
    fn close(&self, request: u64) {
        let Some(mut state) = self.state() else {
            return;
        };
        if state.pending.remove(&request).is_some() {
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
        let (confirm, mut received) = confirm(Duration::from_mins(10), Duration::from_secs(5));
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
        let (confirm, mut received) = confirm(Duration::from_mins(10), Duration::from_millis(80));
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
        let (confirm, mut received) = confirm(Duration::from_mins(10), Duration::from_secs(5));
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

    fn chrome() -> Caller {
        Caller::Browser {
            publisher: "Google LLC".into(),
            executable: "chrome.exe".into(),
        }
    }

    fn spawn_ask(
        confirm: &Arc<Confirm>,
        label: &'static str,
        caller: Caller,
    ) -> tokio::task::JoinHandle<bool> {
        let confirm = Arc::clone(confirm);
        tokio::spawn(async move { confirm.ask_as("cert-1", label, None, caller).await })
    }

    #[tokio::test]
    async fn a_browsers_window_is_not_shared_with_another_program_or_browser() {
        let (confirm, mut received) = confirm(Duration::from_mins(10), Duration::from_secs(5));
        let first = spawn_ask(&confirm, "ACME", chrome());
        let question = the_question(&mut received).await;
        assert!(confirm.answer(ConfirmUseAnswer {
            request: question.id,
            allow: true,
        }));
        assert!(first.await.unwrap());
        // The browser goes through inside its window.
        assert!(confirm.ask_as("cert-1", "ACME", None, chrome()).await);
        // Another program with the same certificate is asked, and so is
        // another browser; neither is let through by the window.
        for caller in [
            Caller::Program,
            Caller::Browser {
                publisher: "Microsoft Corporation".into(),
                executable: "msedge.exe".into(),
            },
        ] {
            let asking = spawn_ask(&confirm, "ACME", caller);
            let other = the_question(&mut received).await;
            assert_ne!(other.id, question.id);
            assert!(!asking.is_finished());
            assert!(confirm.answer(ConfirmUseAnswer {
                request: other.id,
                allow: false,
            }));
            assert!(!asking.await.unwrap());
        }
    }

    #[tokio::test]
    async fn a_program_that_asks_while_a_browser_is_asked_gets_its_own_question() {
        let (confirm, mut received) = confirm(Duration::from_mins(10), Duration::from_secs(5));
        let browser = spawn_ask(&confirm, "ACME", chrome());
        let browser_question = the_question(&mut received).await;
        let program = spawn_ask(&confirm, "ACME", Caller::Program);
        let program_question = the_question(&mut received).await;
        assert_ne!(program_question.id, browser_question.id);
        // The browser's "yes" does not release the program.
        assert!(confirm.answer(ConfirmUseAnswer {
            request: browser_question.id,
            allow: true,
        }));
        assert!(browser.await.unwrap());
        assert!(!program.is_finished());
        assert!(confirm.answer(ConfirmUseAnswer {
            request: program_question.id,
            allow: true,
        }));
        assert!(program.await.unwrap());
        // An allowed program opens no window: it is asked again.
        let again = spawn_ask(&confirm, "ACME", Caller::Program);
        let third = the_question(&mut received).await;
        assert_ne!(third.id, program_question.id);
        assert!(confirm.answer(ConfirmUseAnswer {
            request: third.id,
            allow: false,
        }));
        assert!(!again.await.unwrap());
        // Two programs asking at once are two questions, not one shared.
        let one = spawn_ask(&confirm, "ACME", Caller::Program);
        let two = spawn_ask(&confirm, "ACME", Caller::Program);
        let a = the_question(&mut received).await;
        let b = the_question(&mut received).await;
        assert_ne!(a.id, b.id);
        assert!(confirm.answer(ConfirmUseAnswer {
            request: a.id,
            allow: true,
        }));
        assert!(confirm.answer(ConfirmUseAnswer {
            request: b.id,
            allow: false,
        }));
        let results = [one.await.unwrap(), two.await.unwrap()];
        assert_eq!(results.iter().filter(|allowed| **allowed).count(), 1);
    }
}
