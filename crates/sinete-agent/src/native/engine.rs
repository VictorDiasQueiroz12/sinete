//! [`Native`]: keeps the operating system's store equal to the Vault's list.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::sync::{Notify, broadcast};
use tokio::task::AbortHandle;
use tokio::time;

use super::broker::{BrokerCertificate, Gateway, GatewayError, GatewaySign};
use super::confirm::Confirm;
use super::installer::{Certificate, InstallError, Installer};
use super::peer;
use super::vault::{BoxFuture, NativeVault};
use crate::ipc::protocol::{
    CertificateId, Event, NativeCertificateInfo, NativeInfo, NativeState, SessionEndReason,
};
use crate::portal::{NativeCertificate, NativeError, NativeList, SignInput, clean_name};
use crate::store::Record;

/// What the engine calls when the session ends by itself (the Vault does not
/// accept it any more): the owner of the session drops it and tells the app.
pub type EndCallback = Arc<dyn Fn(SessionEndReason) + Send + Sync>;

/// How often the list is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Time between two lists: 60 seconds.
    pub interval: Duration,
    /// Up to this much is added to each wait, at random: 10 seconds.
    pub jitter: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            interval: Duration::from_mins(1),
            jitter: Duration::from_secs(10),
        }
    }
}

/// What one reconciliation did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Certificates installed that no installed one replaced.
    pub added: usize,
    /// Certificates installed in place of one with the same label (a
    /// renewal or a new grant revision).
    pub replaced: usize,
    /// Certificates removed that nothing replaced.
    pub removed: usize,
}

/// Why a reconciliation did not complete.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SyncError {
    /// There is no open session.
    #[error("there is no open session")]
    NoSession,
    /// The Vault no longer accepts the session: everything was removed and
    /// the session's owner was told.
    #[error("the session ended")]
    Ended(SessionEndReason),
    /// The Vault could not be reached; what is installed stays.
    #[error("the Sinete cannot be reached")]
    Unreachable,
    /// The operating system's store failed.
    #[error("the operating system's certificate store failed")]
    Store,
}

struct Active {
    generation: u64,
    vault: Arc<dyn NativeVault>,
    on_end: EndCallback,
}

struct State {
    generation: u64,
    /// The owner's id of the session that is open, if it was begun with
    /// [`Native::begin_session`].
    owner: Option<u64>,
    /// Owner ids below this were ended: they cannot begin any more.
    first_open_owner: u64,
    active: Option<Active>,
    task: Option<AbortHandle>,
    info: NativeInfo,
    /// The certificates that are installed and ready: what the broker
    /// offers and signs with.
    ready: Vec<NativeCertificate>,
}

/// The native engine: one per agent. Share it behind an [`Arc`].
pub struct Native {
    installer: Arc<dyn Installer>,
    record: Record,
    events: broadcast::Sender<Event>,
    confirm: Confirm,
    timing: Timing,
    state: Mutex<State>,
    wake: Notify,
}

impl fmt::Debug for Native {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Native")
            .field("timing", &self.timing)
            .finish_non_exhaustive()
    }
}

fn off() -> NativeInfo {
    NativeInfo {
        state: NativeState::Off,
        certificates: Vec::new(),
        organization: None,
        person: None,
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

fn jitter(most: Duration) -> Duration {
    let mut bytes = [0_u8; 2];
    if most.is_zero() || rand::fill(&mut bytes).is_err() {
        return Duration::ZERO;
    }
    most.mul_f64(f64::from(u16::from_be_bytes(bytes)) / f64::from(u16::MAX))
}

/// The installer's form of a listed certificate, or `None` if its chain is
/// empty or is not Base64.
fn certificate_of(listed: &NativeCertificate) -> Option<Certificate> {
    let chain: Option<Vec<Vec<u8>>> = listed
        .chain
        .iter()
        .map(|der| STANDARD.decode(der).ok().filter(|der| !der.is_empty()))
        .collect();
    let chain = chain.filter(|chain| !chain.is_empty())?;
    Some(Certificate {
        id: listed.id.clone(),
        label: listed.label.clone(),
        not_after: listed.not_after,
        chain,
    })
}

impl Native {
    /// An engine that installs through `installer`, keeps its record of
    /// installed ids in `data_dir`, polls at the default [`Timing`] and
    /// reports to `events`.
    #[must_use]
    pub fn new(
        installer: Arc<dyn Installer>,
        data_dir: &Path,
        events: broadcast::Sender<Event>,
    ) -> Arc<Self> {
        let confirm = Confirm::new(events.clone());
        Self::with_parts(installer, data_dir, events, Timing::default(), confirm)
    }

    /// As [`Native::new`] with another [`Timing`] and [`Confirm`] (tests).
    #[must_use]
    pub fn with_parts(
        installer: Arc<dyn Installer>,
        data_dir: &Path,
        events: broadcast::Sender<Event>,
        timing: Timing,
        confirm: Confirm,
    ) -> Arc<Self> {
        Arc::new(Self {
            installer,
            record: Record::new(data_dir),
            events,
            confirm,
            timing,
            state: Mutex::new(State {
                generation: 0,
                owner: None,
                first_open_owner: 0,
                active: None,
                task: None,
                info: off(),
                ready: Vec::new(),
            }),
            wake: Notify::new(),
        })
    }

    /// The confirmation windows, for the app's answers.
    #[must_use]
    pub fn confirm(&self) -> &Confirm {
        &self.confirm
    }

    /// What the store holds now.
    #[must_use]
    pub fn info(&self) -> NativeInfo {
        self.lock().map_or_else(off, |state| state.info.clone())
    }

    fn lock(&self) -> Option<MutexGuard<'_, State>> {
        self.state.lock().ok()
    }

    /// Removes what a crash left behind: everything the record names and
    /// everything the installer holds. Call it once at start, before the
    /// first session. Returns how many certificates were removed.
    ///
    /// # Errors
    ///
    /// [`InstallError`] when something could not be removed; the record keeps
    /// those ids for the next start.
    pub fn recover(&self) -> Result<usize, InstallError> {
        let _state = self.lock().ok_or(InstallError::Change)?;
        self.remove_everything()
    }

    /// Opens the native side of a session: polls the Vault's list at the
    /// [`Timing`] and installs to match it. `on_end` is called if the Vault
    /// stops accepting the session. A session already open is replaced, and
    /// nothing of it carries over: its certificates are removed, its
    /// questions and windows closed, and the broker offers nothing until the
    /// new session's first list. Another person's confirmation is never
    /// another person's.
    pub fn begin(self: &Arc<Self>, vault: Arc<dyn NativeVault>, on_end: EndCallback) {
        let Some(mut state) = self.lock() else {
            return;
        };
        // What is left of a store that refuses stays in the record; the new
        // session's first list removes what it does not want.
        let _ = self.finish(&mut state);
        state.owner = None;
        self.start(&mut state, vault, on_end);
    }

    /// As [`Native::begin`] for the session of the owner `session`, an id
    /// that grows with every pairing. It refuses (`false`) when
    /// [`Native::end_session`] already ended that id: a pairing that
    /// finishes after the person signed out must not turn the engine back
    /// on. The start and the end of a session are bound to its id and run
    /// under one lock, so they cannot interleave.
    pub fn begin_session(
        self: &Arc<Self>,
        session: u64,
        vault: Arc<dyn NativeVault>,
        on_end: EndCallback,
    ) -> bool {
        let Some(mut state) = self.lock() else {
            return false;
        };
        if session < state.first_open_owner {
            return false;
        }
        let _ = self.finish(&mut state);
        state.owner = Some(session);
        self.start(&mut state, vault, on_end);
        true
    }

    /// Ends the session of owner `through` and every earlier one, and
    /// refuses their later [`Native::begin_session`]. A session of a later
    /// owner is left alone (an old session's expiry cannot end the new
    /// one). Returns how many certificates were removed.
    ///
    /// # Errors
    ///
    /// As [`Native::end`].
    pub fn end_session(&self, through: u64) -> Result<usize, InstallError> {
        let mut state = self.lock().ok_or(InstallError::Change)?;
        state.first_open_owner = state.first_open_owner.max(through.saturating_add(1));
        if state.owner.is_some_and(|owner| owner > through) {
            return Ok(0);
        }
        self.finish(&mut state)
    }

    fn start(
        self: &Arc<Self>,
        state: &mut State,
        vault: Arc<dyn NativeVault>,
        on_end: EndCallback,
    ) {
        state.generation += 1;
        state.active = Some(Active {
            generation: state.generation,
            vault,
            on_end,
        });
        let engine = Arc::clone(self);
        let task = tokio::spawn(async move { engine.run().await });
        state.task = Some(task.abort_handle());
    }

    /// Asks for the list now: after the computer wakes, or after the Vault
    /// refused a signature.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Ends the native side: stops the polling, removes every certificate
    /// from the operating system, closes the confirmations and tells the app.
    /// Sign-out, the end of the session and the end of the agent call it.
    /// Returns how many certificates were removed.
    ///
    /// # Errors
    ///
    /// [`InstallError`] when something could not be removed; the record keeps
    /// those ids for the next start.
    pub fn end(&self) -> Result<usize, InstallError> {
        let mut state = self.lock().ok_or(InstallError::Change)?;
        self.finish(&mut state)
    }

    async fn run(self: Arc<Self>) {
        loop {
            if let Err(SyncError::NoSession | SyncError::Ended(_)) = self.sync_now().await {
                return;
            }
            let wait = self.timing.interval + jitter(self.timing.jitter);
            tokio::select! {
                () = time::sleep(wait) => {}
                () = self.wake.notified() => {}
            }
        }
    }

    /// Asks the Vault for the list and makes the store match it: installs
    /// what is new, replaces what was renewed, removes what is not listed
    /// (or expired, or not ready). A computer that is not released, or a
    /// session the Vault does not accept, empties the store.
    ///
    /// # Errors
    ///
    /// See [`SyncError`].
    pub async fn sync_now(&self) -> Result<SyncReport, SyncError> {
        let (generation, vault) = {
            let state = self.lock().ok_or(SyncError::Store)?;
            let active = state.active.as_ref().ok_or(SyncError::NoSession)?;
            (active.generation, Arc::clone(&active.vault))
        };
        match vault.list().await {
            Ok(list) => self.apply(generation, &list),
            Err(NativeError::Unauthorized) => {
                self.over(generation, SessionEndReason::Invalid);
                Err(SyncError::Ended(SessionEndReason::Invalid))
            }
            Err(_) => {
                self.unreachable(generation);
                Err(SyncError::Unreachable)
            }
        }
    }

    /// Removes everything and reports `reason` as the state, with no
    /// certificates.
    fn withhold(&self, state: &mut State, reason: NativeState) -> Result<SyncReport, SyncError> {
        let removed = self.remove_everything();
        state.ready.clear();
        self.set_info(
            state,
            NativeInfo {
                state: reason,
                certificates: Vec::new(),
                organization: None,
                person: None,
            },
        );
        removed
            .map(|removed| SyncReport {
                removed,
                ..SyncReport::default()
            })
            .map_err(|_| SyncError::Store)
    }

    /// Leftovers the installer does not list: ids the record kept after a
    /// refused change and that nothing wants now.
    fn remove_leftovers(
        &self,
        current: &mut BTreeSet<String>,
        held: &BTreeSet<String>,
        wanted_ids: &BTreeSet<&str>,
    ) {
        let leftovers: Vec<String> = current
            .iter()
            .filter(|id| !held.contains(*id) && !wanted_ids.contains(id.as_str()))
            .cloned()
            .collect();
        for id in leftovers {
            if self.installer.remove(&id).is_ok() {
                current.remove(&id);
                self.write_record(current);
            }
        }
    }

    fn apply(&self, generation: u64, list: &NativeList) -> Result<SyncReport, SyncError> {
        let mut state = self.lock().ok_or(SyncError::Store)?;
        if state.generation != generation || state.active.is_none() {
            return Err(SyncError::NoSession);
        }
        if !list.released {
            return self.withhold(&mut state, NativeState::NotReleased);
        }
        if !self.installer.component_ready() {
            // Nothing can be used without the component: do not put
            // certificates in the store that would fail to sign.
            return self.withhold(&mut state, NativeState::ComponentMissing);
        }
        let installed = self.installer.installed().map_err(|_| SyncError::Store)?;
        let today = now();
        let wanted: Vec<(&NativeCertificate, Certificate)> = list
            .certificates
            .iter()
            .filter(|listed| listed.ready && listed.not_after > today)
            .filter_map(|listed| Some((listed, certificate_of(listed)?)))
            .collect();
        let held: BTreeSet<String> = installed.iter().map(|item| item.id.clone()).collect();
        let wanted_ids: BTreeSet<&str> = wanted
            .iter()
            .map(|(listed, _)| listed.id.as_str())
            .collect();
        // What the record names is what may be in the store: the ids held now
        // plus the leftovers of a change the system refused. `usable` is the
        // part that is really installed and wanted, and only that is offered.
        let mut current = held.clone();
        current.extend(self.record.read());
        let mut usable = held.clone();
        let mut added_labels: Vec<&str> = Vec::new();
        let mut removed_labels: Vec<&str> = Vec::new();
        // The new certificates first, so a renewal never leaves a gap.
        for (listed, certificate) in &wanted {
            if held.contains(&listed.id) {
                continue;
            }
            // Recorded before it is installed, and only installed if the
            // record was written: a crash in between is cleaned up at the
            // next start, and nothing may be in the store that the record
            // does not name.
            let was_recorded = !current.insert(listed.id.clone());
            if !self.write_record(&current) {
                if !was_recorded {
                    current.remove(&listed.id);
                }
                continue;
            }
            if self.installer.install(certificate).is_ok() {
                usable.insert(listed.id.clone());
                added_labels.push(listed.label.as_str());
            } else if self.installer.remove(&listed.id).is_ok() {
                current.remove(&listed.id);
                self.write_record(&current);
            }
            // A removal the system refused leaves the id in the record: part
            // of the chain may be in the store, and only the id can find it.
        }
        for item in &installed {
            if wanted_ids.contains(item.id.as_str()) {
                continue;
            }
            // Not usable from now on, whether or not the system lets go of it.
            usable.remove(&item.id);
            if self.installer.remove(&item.id).is_ok() {
                current.remove(&item.id);
                self.write_record(&current);
                removed_labels.push(item.label.as_str());
            }
        }
        self.remove_leftovers(&mut current, &held, &wanted_ids);
        let replaced = removed_labels
            .iter()
            .filter(|label| added_labels.contains(label))
            .count();
        let report = SyncReport {
            added: added_labels.len().saturating_sub(replaced),
            replaced,
            removed: removed_labels.len().saturating_sub(replaced),
        };
        // What the broker offers: eligible (ready, not expired, a good
        // chain) and installed. A certificate the Vault no longer lists as
        // ready whose removal the system refused is not offered.
        state.ready = list
            .certificates
            .iter()
            .filter(|listed| wanted_ids.contains(listed.id.as_str()) && usable.contains(&listed.id))
            .cloned()
            .collect();
        let info = NativeInfo {
            state: NativeState::Ready,
            certificates: list
                .certificates
                .iter()
                .map(|listed| NativeCertificateInfo {
                    id: CertificateId(listed.id.clone()),
                    label: listed.label.clone(),
                    not_after_unix: listed.not_after,
                    ready: listed.ready,
                    installed: usable.contains(&listed.id),
                })
                .collect(),
            organization: list.organization.as_deref().and_then(clean_name),
            person: list.person.as_deref().and_then(clean_name),
        };
        self.set_info(&mut state, info);
        Ok(report)
    }

    /// Writes the record; `false` when it could not be written.
    fn write_record(&self, ids: &BTreeSet<String>) -> bool {
        let written = if ids.is_empty() {
            self.record.clear();
            Ok(())
        } else {
            self.record.write(ids)
        };
        if written.is_err() {
            tracing::warn!("cannot write the record of installed certificates");
        }
        written.is_ok()
    }

    /// Everything the record names and the installer holds goes. Ids that
    /// stay (the system refused) stay in the record for the next start.
    fn remove_everything(&self) -> Result<usize, InstallError> {
        let mut ids = self.record.read();
        let mut unread = false;
        match self.installer.installed() {
            Ok(items) => ids.extend(items.into_iter().map(|item| item.id)),
            Err(_) => unread = true,
        }
        let mut left = BTreeSet::new();
        let mut removed = 0;
        for id in ids {
            if self.installer.remove(&id).is_ok() {
                removed += 1;
            } else {
                left.insert(id);
            }
        }
        if !left.is_empty() {
            self.write_record(&left);
        } else if !unread {
            self.record.clear();
        }
        if unread || !left.is_empty() {
            tracing::warn!("some certificates could not be removed; the next start retries");
            Err(InstallError::Change)
        } else {
            Ok(removed)
        }
    }

    /// Makes the engine idle: no session, nothing installed, no question
    /// open. The caller holds the state.
    fn finish(&self, state: &mut State) -> Result<usize, InstallError> {
        state.generation += 1;
        state.active = None;
        state.owner = None;
        if let Some(task) = state.task.take() {
            task.abort();
        }
        let removed = self.remove_everything();
        state.ready.clear();
        self.confirm.reset();
        self.set_info(state, off());
        removed
    }

    fn set_info(&self, state: &mut State, info: NativeInfo) {
        if state.info != info {
            state.info.clone_from(&info);
            // No subscriber is fine: nobody is listening for events.
            let _ = self.events.send(Event::NativeChanged(info));
        }
    }

    fn unreachable(&self, generation: u64) {
        let Some(mut state) = self.lock() else {
            return;
        };
        if state.generation == generation && state.info.state != NativeState::Unreachable {
            let mut info = state.info.clone();
            info.state = NativeState::Unreachable;
            self.set_info(&mut state, info);
        }
    }

    /// The Vault stopped accepting the session of `generation`: remove
    /// everything and tell its owner.
    fn over(&self, generation: u64, reason: SessionEndReason) {
        let callback = {
            let Some(mut state) = self.lock() else {
                return;
            };
            if state.generation != generation {
                return;
            }
            let Some(on_end) = state
                .active
                .as_ref()
                .map(|active| Arc::clone(&active.on_end))
            else {
                return;
            };
            let _ = self.finish(&mut state);
            on_end
        };
        callback(reason);
    }

    /// Whether session `generation` is still the open one.
    fn is_current(&self, generation: u64) -> bool {
        self.lock()
            .is_some_and(|state| state.generation == generation && state.active.is_some())
    }

    /// Hands out a signature the Vault made for session `generation`, if
    /// that session is still the open one. The check and the end of a
    /// session ([`Native::end`], a new session, the Vault's refusal) take
    /// the same lock, so a signature is either handed out before the end
    /// completes or dropped here: a sign-out that has answered can no
    /// longer be followed by a delivery.
    fn deliver(&self, generation: u64, signature: Vec<u8>) -> Result<Vec<u8>, GatewayError> {
        if self.is_current(generation) {
            Ok(signature)
        } else {
            Err(GatewayError::SessionEnded)
        }
    }

    async fn sign_one(&self, request: GatewaySign) -> Result<Vec<u8>, GatewayError> {
        let (generation, vault, label) = {
            let state = self.lock().ok_or(GatewayError::Unavailable)?;
            let active = state.active.as_ref().ok_or(GatewayError::NotReady)?;
            let listed = state
                .ready
                .iter()
                .find(|listed| listed.id == request.certificate_id)
                .ok_or(GatewayError::NotReady)?;
            (
                active.generation,
                Arc::clone(&active.vault),
                listed.label.clone(),
            )
        };
        if request.silent {
            if !self
                .confirm
                .is_open(&request.certificate_id, &request.caller)
            {
                return Err(GatewayError::SilentContext);
            }
        } else {
            let program = peer::program_info(request.program.as_ref());
            if !self
                .confirm
                .ask_as(&request.certificate_id, &label, program, request.caller)
                .await
            {
                return Err(GatewayError::Declined);
            }
        }
        // The person may have answered after the session ended: nothing of
        // that generation goes to the Vault.
        if !self.is_current(generation) {
            return Err(GatewayError::SessionEnded);
        }
        let input = SignInput {
            certificate_id: request.certificate_id,
            algorithm: request.algorithm,
            digest: request.digest,
            program: request.program,
        };
        match vault.sign(input).await {
            Ok(signature) => self.deliver(generation, signature),
            Err(NativeError::Unauthorized) => {
                self.over(generation, SessionEndReason::Invalid);
                Err(GatewayError::SessionEnded)
            }
            Err(NativeError::Denied(reason)) => {
                // What the person may use changed: look again at once.
                self.wake();
                Err(GatewayError::Denied(reason))
            }
            Err(NativeError::Budget) => Err(GatewayError::Budget),
            Err(NativeError::Input) => Err(GatewayError::BadRequest),
            Err(_) => Err(GatewayError::Unavailable),
        }
    }
}

impl Gateway for Native {
    fn certificates(&self) -> Vec<BrokerCertificate> {
        self.lock()
            .map(|state| {
                state
                    .ready
                    .iter()
                    .map(|listed| BrokerCertificate {
                        id: listed.id.clone(),
                        label: listed.label.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn chain(&self, certificate_id: &str) -> Option<Vec<String>> {
        self.lock()?
            .ready
            .iter()
            .find(|listed| listed.id == certificate_id)
            .map(|listed| listed.chain.clone())
    }

    fn sign(&self, request: GatewaySign) -> BoxFuture<'_, Result<Vec<u8>, GatewayError>> {
        Box::pin(self.sign_one(request))
    }
}
