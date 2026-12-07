//! Native sync, the local broker and the confirmation window (plan 0006,
//! slice A), against a fake store and a fake Vault.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sinete_agent::ipc::codec;
use sinete_agent::ipc::protocol::{
    ConfirmUseAnswer, Event, NativeInfo, NativeState, SessionEndReason,
};
use sinete_agent::native::BoxFuture;
use sinete_agent::native::{
    Broker, BrokerCertificate, BrokerErrorCode, BrokerRequest, BrokerResponse, BrowserRule, Caller,
    Certificate, CodeIdentity, CodeRequirement, Confirm, EndCallback, Gateway, GatewayError,
    GatewaySign, InstallError, Installer, MAX_BROKER_RESPONSE_LEN, MemoryInstaller, Native,
    NativeVault, PeerError, PeerIdentity, PeerPolicy, PeerUser, SyncError, SyncReport, Timing,
};
use sinete_agent::portal::{
    Algorithm, DenyReason, NativeCertificate, NativeError, NativeList, ProgramClaim, SignInput,
};
use sinete_agent::store::Record;
use sinete_agent_testkit::{logs, random, secrets, tempdir::TempDir, wait};
use tokio::io::DuplexStream;
use tokio::sync::{Semaphore, broadcast};

/// 2100-01-01: every certificate here is valid.
const FAR: i64 = 4_102_444_800;

fn bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    rand::fill(&mut bytes).unwrap();
    bytes
}

fn cert(id: &str, label: &str, ready: bool) -> NativeCertificate {
    NativeCertificate {
        id: id.into(),
        label: label.into(),
        not_after: FAR,
        chain: vec![
            STANDARD.encode(bytes::<48>()),
            STANDARD.encode(bytes::<48>()),
        ],
        ready,
    }
}

fn list(released: bool, certificates: Vec<NativeCertificate>) -> NativeList {
    NativeList {
        released,
        list_revision: random::hex(8),
        certificates,
        organization: None,
        person: None,
    }
}

struct Signed {
    certificate_id: String,
    algorithm: Algorithm,
    digest: Vec<u8>,
    program: Option<ProgramClaim>,
}

/// A Vault that answers what the test tells it to.
struct FakeVault {
    list: Mutex<Result<NativeList, NativeError>>,
    signature: Mutex<Result<Vec<u8>, NativeError>>,
    signs: Mutex<Vec<Signed>>,
    /// While set, a signature waits for a permit before it answers.
    gate: Mutex<Option<Arc<Semaphore>>>,
}

impl FakeVault {
    fn new(first: NativeList) -> Arc<Self> {
        Arc::new(Self {
            list: Mutex::new(Ok(first)),
            signature: Mutex::new(Ok(bytes::<256>().to_vec())),
            signs: Mutex::new(Vec::new()),
            gate: Mutex::new(None),
        })
    }

    /// Makes every signature wait until the returned semaphore has a
    /// permit.
    fn hold_signatures(&self) -> Arc<Semaphore> {
        let gate = Arc::new(Semaphore::new(0));
        *self.gate.lock().unwrap() = Some(Arc::clone(&gate));
        gate
    }

    fn answer(&self, answer: Result<NativeList, NativeError>) {
        *self.list.lock().unwrap() = answer;
    }

    fn sign_with(&self, answer: Result<Vec<u8>, NativeError>) {
        *self.signature.lock().unwrap() = answer;
    }

    fn signed(&self) -> usize {
        self.signs.lock().unwrap().len()
    }
}

impl NativeVault for FakeVault {
    fn list(&self) -> BoxFuture<'_, Result<NativeList, NativeError>> {
        let answer = self.list.lock().unwrap().clone();
        Box::pin(async move { answer })
    }

    fn sign(&self, input: SignInput) -> BoxFuture<'_, Result<Vec<u8>, NativeError>> {
        self.signs.lock().unwrap().push(Signed {
            certificate_id: input.certificate_id,
            algorithm: input.algorithm,
            digest: input.digest,
            program: input.program,
        });
        let answer = self.signature.lock().unwrap().clone();
        let gate = self.gate.lock().unwrap().clone();
        Box::pin(async move {
            if let Some(gate) = gate {
                gate.acquire().await.unwrap().forget();
            }
            answer
        })
    }
}

/// An engine with a session open on a fake Vault and a fake store.
struct Harness {
    native: Arc<Native>,
    installer: Arc<MemoryInstaller>,
    vault: Arc<FakeVault>,
    events: broadcast::Sender<Event>,
    received: broadcast::Receiver<Event>,
    ended: Arc<Mutex<Vec<SessionEndReason>>>,
    dir: TempDir,
    first: NativeInfo,
}

impl Harness {
    async fn start(first: NativeList) -> Self {
        Self::start_with(first, Duration::from_mins(10)).await
    }

    async fn start_with(first: NativeList, window: Duration) -> Self {
        let dir = TempDir::new("native");
        let installer = Arc::new(MemoryInstaller::new());
        let vault = FakeVault::new(first);
        let (events, mut received) = broadcast::channel(256);
        let native = Native::with_parts(
            Arc::clone(&installer) as Arc<dyn Installer>,
            dir.path(),
            events.clone(),
            // The loop must not poll again during a test.
            Timing {
                interval: Duration::from_hours(1),
                jitter: Duration::ZERO,
            },
            Confirm::with_times(events.clone(), window, Duration::from_secs(20)),
        );
        let ended = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&ended);
        let on_end: EndCallback = Arc::new(move |reason| record.lock().unwrap().push(reason));
        native.begin(Arc::clone(&vault) as Arc<dyn NativeVault>, on_end);
        let first = wait::bounded("the first sync", async {
            loop {
                if let Event::NativeChanged(info) = received.recv().await.unwrap() {
                    break info;
                }
            }
        })
        .await;
        Self {
            native,
            installer,
            vault,
            events,
            received,
            ended,
            dir,
            first,
        }
    }

    fn ended(&self) -> Vec<SessionEndReason> {
        self.ended.lock().unwrap().clone()
    }

    /// Answers every confirmation with `allow`; counts the questions.
    fn answer_confirmations(&self, allow: bool) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let native = Arc::clone(&self.native);
        let mut events = self.events.subscribe();
        let task = tokio::spawn(async move {
            while let Ok(event) = events.recv().await {
                if let Event::ConfirmUse(question) = event {
                    count.fetch_add(1, Ordering::SeqCst);
                    let _ = native.confirm().answer(ConfirmUseAnswer {
                        request: question.id,
                        allow,
                    });
                }
            }
        });
        (asked, task)
    }
}

/// `data` as lower case hex, the form a log line would carry it in.
fn hex_of(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn ids(items: &[&str]) -> Vec<String> {
    items.iter().map(|id| (*id).to_owned()).collect()
}

#[tokio::test]
async fn sync_installs_adds_replaces_and_removes_to_match_the_list() {
    let harness = Harness::start(list(
        true,
        vec![
            cert("a1", "ACME", true),
            cert("b1", "BETA", true),
            cert("c1", "CHARLIE", false),
        ],
    ))
    .await;
    // A certificate that is not ready is listed for the person but is not
    // installed.
    assert_eq!(harness.installer.ids(), ids(&["a1", "b1"]));
    assert_eq!(harness.first.state, NativeState::Ready);
    let flags: Vec<(String, bool, bool)> = harness
        .first
        .certificates
        .iter()
        .map(|info| (info.id.0.clone(), info.ready, info.installed))
        .collect();
    assert_eq!(
        flags,
        [
            ("a1".to_owned(), true, true),
            ("b1".to_owned(), true, true),
            ("c1".to_owned(), false, false)
        ]
    );
    // The installer gets the public chain, decoded, and the label.
    let installed = harness.installer.get("a1").unwrap();
    assert_eq!(installed.label, "ACME");
    assert_eq!(installed.chain.len(), 2);

    // ACME was renewed (a new id, same name), BETA is gone, CHARLIE is ready.
    harness.vault.answer(Ok(list(
        true,
        vec![cert("a2", "ACME", true), cert("c1", "CHARLIE", true)],
    )));
    let report = harness.native.sync_now().await.unwrap();
    assert_eq!(
        report,
        SyncReport {
            added: 1,
            replaced: 1,
            removed: 1
        }
    );
    assert_eq!(harness.installer.ids(), ids(&["a2", "c1"]));

    // The same list again changes nothing.
    assert_eq!(
        harness.native.sync_now().await.unwrap(),
        SyncReport::default()
    );

    // A certificate past its end is not installed even if listed.
    let mut expired = cert("old", "OLD", true);
    expired.not_after = 1;
    harness.vault.answer(Ok(list(
        true,
        vec![
            cert("a2", "ACME", true),
            cert("c1", "CHARLIE", true),
            expired,
        ],
    )));
    harness.native.sync_now().await.unwrap();
    assert_eq!(harness.installer.ids(), ids(&["a2", "c1"]));

    // A store that refuses leaves what is there; the next look retries.
    harness.vault.answer(Ok(list(
        true,
        vec![
            cert("a2", "ACME", true),
            cert("c1", "CHARLIE", true),
            cert("d1", "DELTA", true),
        ],
    )));
    harness.installer.refuse_changes(true);
    harness.native.sync_now().await.unwrap();
    assert_eq!(harness.installer.ids(), ids(&["a2", "c1"]));
    let info = harness.native.info();
    assert!(
        info.certificates
            .iter()
            .any(|info| info.id.0 == "d1" && !info.installed)
    );
    harness.installer.refuse_changes(false);
    harness.native.sync_now().await.unwrap();
    assert_eq!(harness.installer.ids(), ids(&["a2", "c1", "d1"]));
}

#[tokio::test]
async fn sign_out_session_end_and_revocation_remove_everything() {
    // Sign-out and the end of the agent: `end`.
    let harness = Harness::start(list(
        true,
        vec![cert("a1", "ACME", true), cert("b1", "BETA", true)],
    ))
    .await;
    assert_eq!(harness.installer.ids().len(), 2);
    assert_eq!(harness.native.end().unwrap(), 2);
    assert!(harness.installer.ids().is_empty());
    assert_eq!(harness.native.info().state, NativeState::Off);
    assert!(!harness.dir.path().join("native-installed.json").exists());
    assert_eq!(
        harness.native.sync_now().await,
        Err(SyncError::NoSession),
        "an ended session syncs no more"
    );

    // Revocation: the Vault answers the plain refusal of an unknown session.
    let harness = Harness::start(list(true, vec![cert("a1", "ACME", true)])).await;
    assert_eq!(harness.installer.ids().len(), 1);
    harness.vault.answer(Err(NativeError::Unauthorized));
    assert_eq!(
        harness.native.sync_now().await,
        Err(SyncError::Ended(SessionEndReason::Invalid))
    );
    assert!(harness.installer.ids().is_empty());
    assert_eq!(harness.ended(), [SessionEndReason::Invalid]);
    assert_eq!(harness.native.info().state, NativeState::Off);

    // A computer an administrator has not released: nothing stays.
    let harness = Harness::start(list(true, vec![cert("a1", "ACME", true)])).await;
    harness.vault.answer(Ok(list(false, Vec::new())));
    harness.native.sync_now().await.unwrap();
    assert!(harness.installer.ids().is_empty());
    assert_eq!(harness.native.info().state, NativeState::NotReleased);

    // The Vault cannot be reached: what is installed stays, the state says so.
    let harness = Harness::start(list(true, vec![cert("a1", "ACME", true)])).await;
    harness.vault.answer(Err(NativeError::Network));
    assert_eq!(harness.native.sync_now().await, Err(SyncError::Unreachable));
    assert_eq!(harness.installer.ids(), ids(&["a1"]));
    assert_eq!(harness.native.info().state, NativeState::Unreachable);
}

#[tokio::test]
async fn a_missing_system_component_is_reported_and_nothing_is_installed() {
    let harness = Harness::start(list(true, vec![cert("a1", "ACME", true)])).await;
    assert_eq!(harness.installer.ids().len(), 1);
    // The provider is gone (the MSI was removed): nothing stays, the state says
    // why, and the certificates are not offered.
    harness.installer.set_component_missing(true);
    harness.native.sync_now().await.unwrap();
    assert!(harness.installer.ids().is_empty());
    let info = harness.native.info();
    assert_eq!(info.state, NativeState::ComponentMissing);
    assert!(info.certificates.is_empty());
    // It comes back: the next sync installs again.
    harness.installer.set_component_missing(false);
    harness.native.sync_now().await.unwrap();
    assert_eq!(harness.installer.ids(), ids(&["a1"]));
    assert_eq!(harness.native.info().state, NativeState::Ready);
}

#[tokio::test]
async fn crash_leftovers_are_removed_on_next_start() {
    let dir = TempDir::new("native-crash");
    let leftover = |id: &str| Certificate {
        id: id.into(),
        label: "ACME".into(),
        not_after: FAR,
        chain: vec![bytes::<32>().to_vec()],
    };
    // One id the record names and the installer holds, one only the
    // installer holds.
    let installer = Arc::new(MemoryInstaller::holding(vec![
        leftover("old1"),
        leftover("old2"),
    ]));
    Record::new(dir.path())
        .write(&BTreeSet::from(["old1".to_owned()]))
        .unwrap();
    let (events, _received) = broadcast::channel(16);
    let native = Native::new(
        Arc::clone(&installer) as Arc<dyn Installer>,
        dir.path(),
        events,
    );
    // A store that refuses keeps the record for the next start.
    installer.refuse_changes(true);
    assert_eq!(native.recover(), Err(InstallError::Change));
    assert_eq!(installer.ids(), ids(&["old1", "old2"]));
    assert!(!Record::new(dir.path()).read().is_empty());
    installer.refuse_changes(false);
    assert_eq!(native.recover(), Ok(2));
    assert!(installer.ids().is_empty());
    assert!(Record::new(dir.path()).read().is_empty());
    // Nothing left: nothing to do.
    assert_eq!(native.recover(), Ok(0));
}

#[tokio::test]
async fn a_crash_between_the_record_and_the_install_leaves_nothing_behind() {
    // The sync writes the id before it installs. A new engine over the same
    // folder and store finds the id in the record and removes it.
    let dir = TempDir::new("native-record");
    let installer = Arc::new(MemoryInstaller::new());
    let (events, _received) = broadcast::channel(16);
    let native = Native::new(
        Arc::clone(&installer) as Arc<dyn Installer>,
        dir.path(),
        events.clone(),
    );
    let vault = FakeVault::new(list(true, vec![cert("a1", "ACME", true)]));
    native.begin(Arc::clone(&vault) as Arc<dyn NativeVault>, Arc::new(|_| {}));
    wait::until("the certificate to be installed", || {
        installer.ids() == ids(&["a1"])
    })
    .await;
    assert_eq!(
        Record::new(dir.path()).read(),
        BTreeSet::from(["a1".to_owned()])
    );
    // The process dies here: no `end`, nothing removed.
    let restarted = Native::new(
        Arc::clone(&installer) as Arc<dyn Installer>,
        dir.path(),
        events,
    );
    assert_eq!(restarted.recover(), Ok(1));
    assert!(installer.ids().is_empty());
}

/// What a broker test needs: a gateway that records what it is asked.
#[derive(Default)]
struct FakeGateway {
    signs: AtomicUsize,
}

impl Gateway for FakeGateway {
    fn certificates(&self) -> Vec<BrokerCertificate> {
        vec![BrokerCertificate {
            id: "c1".into(),
            label: "ACME".into(),
        }]
    }

    fn chain(&self, certificate_id: &str) -> Option<Vec<String>> {
        (certificate_id == "c1").then(|| vec![STANDARD.encode(bytes::<32>())])
    }

    fn sign(&self, _request: GatewaySign) -> BoxFuture<'_, Result<Vec<u8>, GatewayError>> {
        self.signs.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(bytes::<16>().to_vec()) })
    }
}

fn extension_policy() -> PeerPolicy {
    PeerPolicy::Extension {
        user: PeerUser::Uid(501),
        allowed: vec![CodeRequirement {
            team_id: Some("TEAM123456".into()),
            bundle_id: Some("br.com.sinete.token".into()),
        }],
    }
}

fn identity(uid: u32, team: Option<&str>, bundle: Option<&str>) -> PeerIdentity {
    PeerIdentity {
        user: PeerUser::Uid(uid),
        code: Some(CodeIdentity {
            team_id: team.map(str::to_owned),
            bundle_id: bundle.map(str::to_owned),
            ..CodeIdentity::default()
        }),
    }
}

async fn call(stream: &mut DuplexStream, request: &BrokerRequest) -> BrokerResponse {
    codec::send(stream, request).await.unwrap();
    let body = wait::bounded("a broker answer", codec::read_frame(stream))
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("the broker closed the connection"));
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn broker_refuses_a_peer_that_is_not_the_extension() {
    let gateway = Arc::new(FakeGateway::default());
    let broker = Arc::new(Broker::new(
        Arc::clone(&gateway) as Arc<dyn Gateway>,
        extension_policy(),
    ));
    let cases = [
        (
            identity(502, Some("TEAM123456"), Some("br.com.sinete.token")),
            PeerError::UserMismatch,
        ),
        (
            identity(501, Some("OTHERTEAM1"), Some("br.com.sinete.token")),
            PeerError::UnknownCode,
        ),
        (
            identity(501, Some("TEAM123456"), Some("br.com.other.app")),
            PeerError::UnknownCode,
        ),
        (
            PeerIdentity {
                user: PeerUser::Uid(501),
                code: None,
            },
            PeerError::UnknownCode,
        ),
    ];
    for (peer, expected) in cases {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        // The request is already waiting; the broker must not read it.
        let request = BrokerRequest::Sign {
            silent: false,
            certificate_id: "c1".into(),
            algorithm: Algorithm::RsaPkcs1Sha256,
            digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
        };
        codec::send(&mut client, &request).await.unwrap();
        assert_eq!(broker.serve(&peer, server).await, Err(expected), "{peer:?}");
        // The connection closes with no answer.
        assert!(codec::read_frame(&mut client).await.unwrap().is_none());
    }
    assert_eq!(gateway.signs.load(Ordering::SeqCst), 0);

    // The extension itself is served.
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let good = identity(501, Some("TEAM123456"), Some("br.com.sinete.token"));
    let serving = tokio::spawn({
        let broker = Arc::clone(&broker);
        async move { broker.serve(&good, server).await }
    });
    let BrokerResponse::Certificates { certificates } =
        call(&mut client, &BrokerRequest::List).await
    else {
        panic!("expected the list");
    };
    assert_eq!(certificates[0].label, "ACME");
    let BrokerResponse::Chain { chain } = call(
        &mut client,
        &BrokerRequest::Chain {
            certificate_id: "c1".into(),
        },
    )
    .await
    else {
        panic!("expected the chain");
    };
    assert_eq!(chain.len(), 1);
    // A frame that is not a request is answered once and the peer is let go.
    codec::write_frame(&mut client, br#"{"type":"nothing"}"#)
        .await
        .unwrap();
    let body = codec::read_frame(&mut client).await.unwrap().unwrap();
    let answer: BrokerResponse = serde_json::from_slice(&body).unwrap();
    assert!(matches!(
        answer,
        BrokerResponse::Error {
            code: BrokerErrorCode::BadRequest,
            ..
        }
    ));
    assert_eq!(serving.await.unwrap(), Ok(()));
}

#[tokio::test]
async fn a_peer_that_stalls_cannot_hold_the_broker() {
    let gateway = Arc::new(FakeGateway::default());
    let broker = Arc::new(
        Broker::new(Arc::clone(&gateway) as Arc<dyn Gateway>, extension_policy())
            .with_io_timeout(Duration::from_millis(150)),
    );
    let good = identity(501, Some("TEAM123456"), Some("br.com.sinete.token"));

    // A peer that connects and sends nothing is let go.
    let (_silent, server) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn({
        let broker = Arc::clone(&broker);
        let good = good.clone();
        async move { broker.serve(&good, server).await }
    });
    assert_eq!(
        wait::bounded("the silent peer", serving).await.unwrap(),
        Ok(())
    );

    // So is one that sends half a frame and stops.
    let (mut half, server) = tokio::io::duplex(64 * 1024);
    tokio::io::AsyncWriteExt::write_all(&mut half, &[0, 0, 0, 20, b'{'])
        .await
        .unwrap();
    let serving = tokio::spawn({
        let broker = Arc::clone(&broker);
        let good = good.clone();
        async move { broker.serve(&good, server).await }
    });
    assert_eq!(
        wait::bounded("the half frame", serving).await.unwrap(),
        Ok(())
    );

    // And one that asks but never reads the answer (a tiny pipe that the
    // answer does not fit in).
    let (mut client, server) = tokio::io::duplex(64);
    codec::send(&mut client, &BrokerRequest::List)
        .await
        .unwrap();
    let serving = tokio::spawn({
        let broker = Arc::clone(&broker);
        async move { broker.serve(&good, server).await }
    });
    assert_eq!(
        wait::bounded("the peer that does not read", serving)
            .await
            .unwrap(),
        Ok(())
    );
    drop(client);
}

#[tokio::test]
async fn a_one_request_connection_replies_once_even_when_a_second_frame_is_queued() {
    let broker = Broker::new(Arc::new(FakeGateway::default()), extension_policy());
    let good = identity(501, Some("TEAM123456"), Some("br.com.sinete.token"));
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    for _ in 0..2 {
        codec::send(&mut client, &BrokerRequest::List)
            .await
            .unwrap();
    }
    let serving = tokio::spawn(async move { broker.serve_once(&good, server).await });
    let first = wait::bounded("the one response", codec::read_frame(&mut client))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        serde_json::from_slice(&first).unwrap(),
        BrokerResponse::Certificates { .. }
    ));
    assert_eq!(
        wait::bounded("the broker closes", serving).await.unwrap(),
        Ok(())
    );
    assert!(codec::read_frame(&mut client).await.unwrap().is_none());
}

/// A gateway whose one certificate has a chain of about 200 KiB of DER.
struct BigChainGateway;

impl Gateway for BigChainGateway {
    fn certificates(&self) -> Vec<BrokerCertificate> {
        Vec::new()
    }

    fn chain(&self, _certificate_id: &str) -> Option<Vec<String>> {
        Some(
            (0..4)
                .map(|_| STANDARD.encode(vec![0x5a_u8; 50 * 1024]))
                .collect(),
        )
    }

    fn sign(&self, _request: GatewaySign) -> BoxFuture<'_, Result<Vec<u8>, GatewayError>> {
        Box::pin(async { Err(GatewayError::NotReady) })
    }
}

#[tokio::test]
async fn a_chain_larger_than_a_request_frame_is_answered() {
    let broker = Broker::new(Arc::new(BigChainGateway), extension_policy());
    let (mut client, server) = tokio::io::duplex(1024 * 1024);
    let good = identity(501, Some("TEAM123456"), Some("br.com.sinete.token"));
    let serving = tokio::spawn(async move { broker.serve(&good, server).await });
    codec::send(
        &mut client,
        &BrokerRequest::Chain {
            certificate_id: "c1".into(),
        },
    )
    .await
    .unwrap();
    let body = wait::bounded(
        "the chain",
        codec::read_frame_within(&mut client, MAX_BROKER_RESPONSE_LEN),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(body.len() > 64 * 1024);
    let BrokerResponse::Chain { chain } = serde_json::from_slice(&body).unwrap() else {
        panic!("expected the chain");
    };
    assert_eq!(chain.len(), 4);
    assert_eq!(STANDARD.decode(&chain[0]).unwrap().len(), 50 * 1024);
    // A request is still held to 64 KiB.
    let too_big = vec![b' '; 64 * 1024 + 1];
    assert!(codec::write_frame(&mut client, &too_big).await.is_err());
    drop(client);
    assert_eq!(serving.await.unwrap(), Ok(()));
}

fn browser() -> (PeerIdentity, PeerPolicy) {
    let user = PeerUser::Sid("S-1-5-21-0-0-0-1001".into());
    let identity = PeerIdentity {
        user: user.clone(),
        code: Some(CodeIdentity {
            path: Some(r"C:\Apps\Browser\browser.exe".into()),
            sha256: Some(random::hex(32)),
            publisher: Some("Example Publisher".into()),
            ..CodeIdentity::default()
        }),
    };
    // The fake publisher is a browser for these tests; the real policy
    // names Chrome, Edge and Firefox.
    let browsers = vec![BrowserRule {
        publisher: "Example Publisher".into(),
        executable: "browser.exe".into(),
    }];
    (identity, PeerPolicy::Caller { user, browsers })
}

#[tokio::test]
async fn broker_forwards_digest_and_scheme_and_returns_the_signature_unchanged() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let (asked, answerer) = harness.answer_confirmations(true);
    let (peer, policy) = browser();
    let broker = Arc::new(Broker::new(
        Arc::clone(&harness.native) as Arc<dyn Gateway>,
        policy,
    ));
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn({
        let broker = Arc::clone(&broker);
        let peer = peer.clone();
        async move { broker.serve(&peer, server).await }
    });
    let signature = bytes::<256>().to_vec();
    harness.vault.sign_with(Ok(signature.clone()));

    for algorithm in Algorithm::ALL {
        let digest = bytes::<64>()[..algorithm.digest_len()].to_vec();
        let answer = call(
            &mut client,
            &BrokerRequest::Sign {
                silent: false,
                certificate_id: "cert-1".into(),
                algorithm,
                digest: URL_SAFE_NO_PAD.encode(&digest),
            },
        )
        .await;
        let BrokerResponse::Signature { signature: got } = answer else {
            panic!("expected a signature for {algorithm:?}, got {answer:?}");
        };
        assert_eq!(URL_SAFE_NO_PAD.decode(got).unwrap(), signature);
        let signs = harness.vault.signs.lock().unwrap();
        let last = signs.last().unwrap();
        assert_eq!(last.certificate_id, "cert-1");
        assert_eq!(last.algorithm, algorithm);
        assert_eq!(last.digest, digest);
        // The program is what the system said about the peer.
        let program = last.program.as_ref().unwrap();
        assert_eq!(
            program.path.as_deref(),
            Some(r"C:\Apps\Browser\browser.exe")
        );
        assert_eq!(program.publisher.as_deref(), Some("Example Publisher"));
        assert_eq!(program.sha256, peer.code.as_ref().unwrap().sha256);
    }
    assert_eq!(harness.vault.signed(), 6);
    // Six signatures, one question: the window was open for the rest.
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // A digest of the wrong length never reaches the Vault.
    let answer = call(
        &mut client,
        &BrokerRequest::Sign {
            silent: false,
            certificate_id: "cert-1".into(),
            algorithm: Algorithm::RsaPssSha384,
            digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
        },
    )
    .await;
    assert!(
        matches!(
            answer,
            BrokerResponse::Error {
                code: BrokerErrorCode::BadRequest,
                ..
            }
        ),
        "{answer:?}"
    );
    // A certificate that is not in the store never reaches it either.
    let answer = call(
        &mut client,
        &BrokerRequest::Sign {
            silent: false,
            certificate_id: "nope".into(),
            algorithm: Algorithm::RsaPkcs1Sha256,
            digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
        },
    )
    .await;
    assert!(
        matches!(
            answer,
            BrokerResponse::Error {
                code: BrokerErrorCode::NotReady,
                ..
            }
        ),
        "{answer:?}"
    );
    assert_eq!(harness.vault.signed(), 6);

    // The Vault's refusals come back as codes, and a denial looks again.
    for (refusal, code) in [
        (
            NativeError::Denied(DenyReason::NativeGrant),
            BrokerErrorCode::Denied,
        ),
        (NativeError::Budget, BrokerErrorCode::Budget),
        (NativeError::Unavailable, BrokerErrorCode::Unavailable),
    ] {
        harness.vault.sign_with(Err(refusal));
        let answer = call(
            &mut client,
            &BrokerRequest::Sign {
                silent: false,
                certificate_id: "cert-1".into(),
                algorithm: Algorithm::RsaPkcs1Sha256,
                digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
            },
        )
        .await;
        assert!(
            matches!(&answer, BrokerResponse::Error { code: got, .. } if *got == code),
            "{answer:?}"
        );
    }
    drop(client);
    assert_eq!(serving.await.unwrap(), Ok(()));
    answerer.abort();
}

#[tokio::test]
async fn a_signature_refused_as_unauthorized_removes_everything() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let (_asked, answerer) = harness.answer_confirmations(true);
    let (peer, policy) = browser();
    let broker = Broker::new(Arc::clone(&harness.native) as Arc<dyn Gateway>, policy);
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn(async move { broker.serve(&peer, server).await });
    harness.vault.sign_with(Err(NativeError::Unauthorized));
    let answer = call(
        &mut client,
        &BrokerRequest::Sign {
            silent: false,
            certificate_id: "cert-1".into(),
            algorithm: Algorithm::RsaPkcs1Sha256,
            digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
        },
    )
    .await;
    assert!(
        matches!(
            answer,
            BrokerResponse::Error {
                code: BrokerErrorCode::SessionEnded,
                ..
            }
        ),
        "{answer:?}"
    );
    assert!(harness.installer.ids().is_empty());
    assert_eq!(harness.ended(), [SessionEndReason::Invalid]);
    drop(client);
    serving.await.unwrap().unwrap();
    answerer.abort();
}

#[tokio::test]
async fn a_declined_confirmation_never_reaches_the_vault() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let (asked, answerer) = harness.answer_confirmations(false);
    let (peer, policy) = browser();
    let broker = Broker::new(Arc::clone(&harness.native) as Arc<dyn Gateway>, policy);
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn(async move { broker.serve(&peer, server).await });
    for _ in 0..2 {
        let answer = call(
            &mut client,
            &BrokerRequest::Sign {
                silent: false,
                certificate_id: "cert-1".into(),
                algorithm: Algorithm::RsaPkcs1Sha256,
                digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
            },
        )
        .await;
        assert!(
            matches!(
                answer,
                BrokerResponse::Error {
                    code: BrokerErrorCode::Declined,
                    ..
                }
            ),
            "{answer:?}"
        );
    }
    // A "no" opens no window: each try asks again.
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    assert_eq!(harness.vault.signed(), 0);
    drop(client);
    serving.await.unwrap().unwrap();
    answerer.abort();
}

#[tokio::test]
async fn confirmation_window_asks_once_per_window() {
    let harness = Harness::start_with(
        list(
            true,
            vec![cert("cert-1", "ACME", true), cert("cert-2", "BETA", true)],
        ),
        Duration::from_millis(1500),
    )
    .await;
    let (asked, answerer) = harness.answer_confirmations(true);
    let (peer, policy) = browser();
    let broker = Broker::new(Arc::clone(&harness.native) as Arc<dyn Gateway>, policy);
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn(async move { broker.serve(&peer, server).await });
    let sign = |certificate: &'static str| BrokerRequest::Sign {
        silent: false,
        certificate_id: certificate.into(),
        algorithm: Algorithm::RsaPkcs1Sha256,
        digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
    };
    for _ in 0..3 {
        let answer = call(&mut client, &sign("cert-1")).await;
        assert!(
            matches!(answer, BrokerResponse::Signature { .. }),
            "{answer:?}"
        );
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // Another certificate has its own window.
    call(&mut client, &sign("cert-2")).await;
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    // When the window ends the person is asked again.
    tokio::time::sleep(Duration::from_millis(1800)).await;
    call(&mut client, &sign("cert-1")).await;
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    drop(client);
    serving.await.unwrap().unwrap();
    answerer.abort();
}

fn sign_request(certificate: &str) -> GatewaySign {
    GatewaySign {
        silent: false,
        certificate_id: certificate.into(),
        algorithm: Algorithm::RsaPkcs1Sha256,
        digest: bytes::<32>().to_vec(),
        program: None,
        caller: Caller::Anonymous,
    }
}

#[tokio::test]
async fn a_signature_in_flight_is_not_delivered_after_sign_out() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let (_asked, answerer) = harness.answer_confirmations(true);
    let gate = harness.vault.hold_signatures();
    let signing = tokio::spawn({
        let native = Arc::clone(&harness.native);
        async move { native.sign(sign_request("cert-1")).await }
    });
    wait::until("the Vault to receive the signature request", || {
        harness.vault.signed() == 1
    })
    .await;
    // The person signs out while the Vault is still signing.
    assert_eq!(harness.native.end().unwrap(), 1);
    gate.add_permits(1);
    let result = wait::bounded("the signature request to end", signing)
        .await
        .unwrap();
    assert_eq!(result, Err(GatewayError::SessionEnded));
    // Nor does a request that was waiting for the person's answer.
    answerer.abort();
    let waiting = tokio::spawn({
        let native = Arc::clone(&harness.native);
        async move { native.sign(sign_request("cert-1")).await }
    });
    assert_eq!(
        wait::bounded("the request without a session", waiting)
            .await
            .unwrap(),
        Err(GatewayError::NotReady)
    );
}

#[tokio::test]
async fn a_new_pairing_inherits_no_window_and_no_certificate_of_the_old_one() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let (asked, answerer) = harness.answer_confirmations(true);
    // The first person confirms and signs.
    assert!(harness.native.sign(sign_request("cert-1")).await.is_ok());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(harness.vault.signed(), 1);

    // Another person pairs this computer; the same grant lists the same
    // certificate.
    let second = FakeVault::new(list(true, vec![cert("cert-1", "ACME", true)]));
    harness.native.begin(
        Arc::clone(&second) as Arc<dyn NativeVault>,
        Arc::new(|_| {}),
    );
    // The broker offers nothing until the new session's first list.
    assert!(harness.native.certificates().is_empty());
    assert_eq!(
        harness.native.sign(sign_request("cert-1")).await,
        Err(GatewayError::NotReady)
    );
    wait::until("the new session's list", || {
        !harness.native.certificates().is_empty()
    })
    .await;
    // The first person's minutes do not carry over: the second is asked.
    assert!(harness.native.sign(sign_request("cert-1")).await.is_ok());
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    assert_eq!(second.signed(), 1);
    assert_eq!(harness.vault.signed(), 1);
    answerer.abort();
}

#[tokio::test]
async fn a_pairing_that_finishes_after_sign_out_never_turns_the_engine_on() {
    let dir = TempDir::new("native-owner");
    let installer = Arc::new(MemoryInstaller::new());
    let (events, _received) = broadcast::channel(64);
    let native = Native::new(
        Arc::clone(&installer) as Arc<dyn Installer>,
        dir.path(),
        events,
    );
    let vault = FakeVault::new(list(true, vec![cert("cert-1", "ACME", true)]));
    let on_end: EndCallback = Arc::new(|_| {});
    // The person signs out while pairing 5 is about to finish.
    assert_eq!(native.end_session(5), Ok(0));
    assert!(!native.begin_session(
        5,
        Arc::clone(&vault) as Arc<dyn NativeVault>,
        Arc::clone(&on_end)
    ));
    assert_eq!(native.sync_now().await, Err(SyncError::NoSession));
    assert!(installer.ids().is_empty());
    assert_eq!(native.info().state, NativeState::Off);

    // A later pairing starts, and an older session's end does not touch it.
    assert!(native.begin_session(
        6,
        Arc::clone(&vault) as Arc<dyn NativeVault>,
        Arc::clone(&on_end)
    ));
    wait::until("the certificate to be installed", || {
        installer.ids() == ids(&["cert-1"])
    })
    .await;
    assert_eq!(native.end_session(3), Ok(0));
    assert_eq!(installer.ids(), ids(&["cert-1"]));
    assert_eq!(native.info().state, NativeState::Ready);
    // Its own end does, and then nothing of it can start again.
    assert_eq!(native.end_session(6), Ok(1));
    assert!(installer.ids().is_empty());
    assert!(!native.begin_session(6, vault as Arc<dyn NativeVault>, on_end));
}

#[tokio::test]
async fn a_certificate_the_vault_no_longer_lists_as_ready_is_not_offered_even_if_it_stays() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    assert_eq!(harness.native.certificates().len(), 1);
    // The Vault says "not ready" and the system refuses to remove it.
    harness
        .vault
        .answer(Ok(list(true, vec![cert("cert-1", "ACME", false)])));
    harness.installer.refuse_changes(true);
    harness.native.sync_now().await.unwrap();
    assert_eq!(harness.installer.ids(), ids(&["cert-1"]));
    assert!(harness.native.certificates().is_empty());
    assert_eq!(harness.native.chain("cert-1"), None);
    assert_eq!(
        harness.native.sign(sign_request("cert-1")).await,
        Err(GatewayError::NotReady)
    );
    assert_eq!(harness.vault.signed(), 0);
    // The next look removes it.
    harness.installer.refuse_changes(false);
    harness.native.sync_now().await.unwrap();
    assert!(harness.installer.ids().is_empty());
}

/// A store whose install fails after it wrote a piece of the chain that it
/// cannot list, and whose removal can be made to fail.
#[derive(Default)]
struct LeakyInstaller {
    inner: MemoryInstaller,
    leaked: Mutex<BTreeSet<String>>,
    fail_install: AtomicBool,
    fail_remove: AtomicBool,
}

impl LeakyInstaller {
    fn leaked(&self) -> BTreeSet<String> {
        self.leaked.lock().unwrap().clone()
    }
}

impl Installer for LeakyInstaller {
    fn installed(&self) -> Result<Vec<sinete_agent::native::InstalledCertificate>, InstallError> {
        self.inner.installed()
    }

    fn install(&self, certificate: &Certificate) -> Result<(), InstallError> {
        if self.fail_install.load(Ordering::SeqCst) {
            self.leaked.lock().unwrap().insert(certificate.id.clone());
            return Err(InstallError::Change);
        }
        self.leaked.lock().unwrap().remove(&certificate.id);
        self.inner.install(certificate)
    }

    fn remove(&self, id: &str) -> Result<(), InstallError> {
        if self.fail_remove.load(Ordering::SeqCst) {
            return Err(InstallError::Change);
        }
        self.leaked.lock().unwrap().remove(id);
        self.inner.remove(id)
    }
}

#[tokio::test]
async fn an_id_stays_recorded_until_its_leftover_is_really_gone() {
    let dir = TempDir::new("native-leak");
    let installer = Arc::new(LeakyInstaller::default());
    let (events, _received) = broadcast::channel(64);
    let native = Native::with_parts(
        Arc::clone(&installer) as Arc<dyn Installer>,
        dir.path(),
        events.clone(),
        Timing {
            interval: Duration::from_hours(1),
            jitter: Duration::ZERO,
        },
        Confirm::new(events),
    );
    let vault = FakeVault::new(list(true, vec![cert("cert-1", "ACME", true)]));
    installer.fail_install.store(true, Ordering::SeqCst);
    installer.fail_remove.store(true, Ordering::SeqCst);
    native.begin(Arc::clone(&vault) as Arc<dyn NativeVault>, Arc::new(|_| {}));
    wait::until("the failed install", || !installer.leaked().is_empty()).await;
    wait::until("the first look to finish", || {
        native.info().state == NativeState::Ready
    })
    .await;
    // The piece is in the store and nothing can list it: only the record
    // knows the id, so it must still be there.
    assert_eq!(installer.leaked(), BTreeSet::from(["cert-1".to_owned()]));
    assert_eq!(
        Record::new(dir.path()).read(),
        BTreeSet::from(["cert-1".to_owned()])
    );
    assert!(native.certificates().is_empty());

    // The Vault no longer wants it and the store lets go: the next look
    // finds the leftover through the record and removes it.
    installer.fail_remove.store(false, Ordering::SeqCst);
    vault.answer(Ok(list(true, Vec::new())));
    native.sync_now().await.unwrap();
    assert!(installer.leaked().is_empty());
    assert!(Record::new(dir.path()).read().is_empty());
    native.end().unwrap();
}

#[tokio::test]
async fn nothing_is_installed_when_the_record_cannot_be_written() {
    let dir = TempDir::new("native-norecord");
    // A folder inside a regular file: the record cannot be created.
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"x").unwrap();
    let installer = Arc::new(MemoryInstaller::new());
    let (events, _received) = broadcast::channel(64);
    let native = Native::with_parts(
        Arc::clone(&installer) as Arc<dyn Installer>,
        &blocker.join("data"),
        events.clone(),
        Timing {
            interval: Duration::from_hours(1),
            jitter: Duration::ZERO,
        },
        Confirm::new(events),
    );
    let vault = FakeVault::new(list(true, vec![cert("cert-1", "ACME", true)]));
    native.begin(Arc::clone(&vault) as Arc<dyn NativeVault>, Arc::new(|_| {}));
    wait::until("the first look to finish", || {
        native.info().state == NativeState::Ready
    })
    .await;
    assert!(installer.ids().is_empty());
    assert!(native.certificates().is_empty());
    native.end().unwrap();
}

#[tokio::test]
async fn only_a_verified_browser_shares_the_window_and_every_other_program_asks_each_time() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let (asked, answerer) = harness.answer_confirmations(true);
    let (browser_peer, policy) = browser();
    let broker = Arc::new(Broker::new(
        Arc::clone(&harness.native) as Arc<dyn Gateway>,
        policy,
    ));
    let sid = browser_peer.user.clone();
    let program = |path: Option<&str>, publisher: Option<&str>| PeerIdentity {
        user: sid.clone(),
        code: Some(CodeIdentity {
            path: path.map(str::to_owned),
            sha256: Some(random::hex(32)),
            publisher: publisher.map(str::to_owned),
            ..CodeIdentity::default()
        }),
    };
    let sign = BrokerRequest::Sign {
        silent: false,
        certificate_id: "cert-1".into(),
        algorithm: Algorithm::RsaPkcs1Sha256,
        digest: URL_SAFE_NO_PAD.encode(bytes::<32>()),
    };
    let serve = |peer: PeerIdentity| {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let broker = Arc::clone(&broker);
        let serving = tokio::spawn(async move { broker.serve(&peer, server).await });
        (client, serving)
    };

    // The browser is asked once and then goes through.
    let (mut client, serving) = serve(browser_peer);
    for _ in 0..3 {
        let answer = call(&mut client, &sign).await;
        assert!(
            matches!(answer, BrokerResponse::Signature { .. }),
            "{answer:?}"
        );
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // Another program of the same user, signed by a publisher the policy
    // does not know as a browser, is asked every time even while the
    // browser's window is open; so is one the system could not describe
    // and one without a verified publisher under a browser's file name.
    let strangers = [
        program(Some(r"C:\Users\a\tool.exe"), Some("Example Publisher")),
        program(Some(r"C:\Users\a\browser.exe"), None),
        PeerIdentity {
            user: sid.clone(),
            code: None,
        },
    ];
    let mut expected = 1;
    for stranger in strangers {
        let (mut other, other_serving) = serve(stranger.clone());
        for _ in 0..2 {
            let answer = call(&mut other, &sign).await;
            assert!(
                matches!(answer, BrokerResponse::Signature { .. }),
                "{stranger:?} {answer:?}"
            );
            expected += 1;
            assert_eq!(asked.load(Ordering::SeqCst), expected, "{stranger:?}");
        }
        drop(other);
        other_serving.await.unwrap().unwrap();
    }
    // And the browser's own window was not touched by any of that.
    let answer = call(&mut client, &sign).await;
    assert!(
        matches!(answer, BrokerResponse::Signature { .. }),
        "{answer:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), expected);
    drop(client);
    serving.await.unwrap().unwrap();
    answerer.abort();
}

#[tokio::test]
async fn agent_debug_and_logs_hold_no_key_token_digest_or_signature() {
    let logs = logs::capture();
    let mut harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let (_asked, answerer) = harness.answer_confirmations(true);
    let (peer, policy) = browser();
    let broker = Broker::new(Arc::clone(&harness.native) as Arc<dyn Gateway>, policy);
    let digest = bytes::<32>().to_vec();
    let signature = bytes::<256>().to_vec();
    harness.vault.sign_with(Ok(signature.clone()));
    let request = BrokerRequest::Sign {
        silent: false,
        certificate_id: "cert-1".into(),
        algorithm: Algorithm::RsaPssSha256,
        digest: URL_SAFE_NO_PAD.encode(&digest),
    };
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn(async move { broker.serve(&peer, server).await });
    let answer = call(&mut client, &request).await;
    drop(client);
    serving.await.unwrap().unwrap();
    answerer.abort();

    let mut shown = vec![
        format!("{:?}{:#?}", harness.native, harness.native),
        format!("{:?}{:#?}", harness.installer, harness.installer),
        format!("{request:?}{request:#?}"),
        format!("{answer:?}{answer:#?}"),
        format!(
            "{:?}",
            GatewaySign {
                silent: false,
                certificate_id: "cert-1".into(),
                algorithm: Algorithm::RsaPssSha256,
                digest: digest.clone(),
                program: None,
                caller: Caller::Anonymous,
            }
        ),
        format!("{:?}", harness.installer.get("cert-1")),
    ];
    while let Ok(event) = harness.received.try_recv() {
        shown.push(format!("{event:?}{event:#?}"));
    }
    // What must never appear: the digest and the signature, in every form
    // a log line could carry them.
    let mut hidden = vec![
        URL_SAFE_NO_PAD.encode(&digest),
        STANDARD.encode(&digest),
        URL_SAFE_NO_PAD.encode(&signature),
        STANDARD.encode(&signature),
        format!("{digest:?}"),
        format!("{signature:?}"),
    ];
    hidden.push(hex_of(&digest));
    hidden.push(hex_of(&signature));
    let shown = shown.join("\n");
    secrets::assert_absent("a Debug text or an event", &shown, &hidden);
    secrets::assert_absent("the captured log lines", &logs.text(), &hidden);
}

#[tokio::test]
async fn the_names_of_the_list_reach_the_app_and_unprintable_ones_do_not() {
    let mut named = list(true, vec![cert("a1", "ACME", true)]);
    named.organization = Some("Empresa Ltda".to_owned());
    named.person = Some("Ana Lima".to_owned());
    let harness = Harness::start(named).await;
    assert_eq!(harness.first.organization.as_deref(), Some("Empresa Ltda"));
    assert_eq!(harness.first.person.as_deref(), Some("Ana Lima"));
    assert_eq!(harness.native.info().person.as_deref(), Some("Ana Lima"));

    // A name that is not printable text is dropped even if a fake Vault
    // hands it over.
    let mut dirty = list(true, vec![cert("a1", "ACME", true)]);
    dirty.organization = Some("Empresa\u{7}".to_owned());
    dirty.person = Some("Ana Lima".to_owned());
    harness.vault.answer(Ok(dirty));
    harness.native.sync_now().await.unwrap();
    let info = harness.native.info();
    assert_eq!(info.organization, None);
    assert_eq!(info.person.as_deref(), Some("Ana Lima"));

    // Not released: nobody is named.
    harness.vault.answer(Ok(list(false, Vec::new())));
    harness.native.sync_now().await.unwrap();
    let info = harness.native.info();
    assert_eq!((info.organization, info.person), (None, None));
}

#[tokio::test]
async fn silent_signing_requires_its_own_open_window_and_never_prompts() {
    let harness = Harness::start(list(true, vec![cert("cert-1", "ACME", true)])).await;
    let mut events = harness.events.subscribe();
    let mut request = sign_request("cert-1");
    request.silent = true;
    assert_eq!(
        harness.native.sign(request).await,
        Err(GatewayError::SilentContext)
    );
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert_eq!(harness.vault.signed(), 0);

    let (_asked, answerer) = harness.answer_confirmations(true);
    assert!(harness.native.sign(sign_request("cert-1")).await.is_ok());
    let mut request = sign_request("cert-1");
    request.silent = true;
    assert!(harness.native.sign(request).await.is_ok());
    let mut other = sign_request("cert-1");
    other.silent = true;
    other.caller = Caller::Program;
    assert_eq!(
        harness.native.sign(other).await,
        Err(GatewayError::SilentContext)
    );
    assert_eq!(harness.vault.signed(), 2);
    answerer.abort();
}
