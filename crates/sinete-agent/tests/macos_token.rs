//! The packaged macOS extension, the production broker and a fake Vault.
#![cfg(target_os = "macos")]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sinete_agent::ipc::protocol::{ConfirmUseAnswer, Event, NativeState};
use sinete_agent::native::{BoxFuture, InstallError, Installer, MacOsToken, Native, NativeVault};
use sinete_agent::portal::{NativeCertificate, NativeError, NativeList, SignInput};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::broadcast;
use tokio::time::{sleep, timeout};

struct FakeVault {
    fixture: PathBuf,
    signs: AtomicUsize,
}

impl NativeVault for FakeVault {
    fn list(&self) -> BoxFuture<'_, Result<NativeList, NativeError>> {
        Box::pin(async {
            // Include a root to exercise the installer refusing to place one in Keychain.
            let chain = ["leaf", "intermediate", "root"]
                .into_iter()
                .map(|name| {
                    STANDARD.encode(fs::read(self.fixture.join(format!("{name}.der"))).unwrap())
                })
                .collect();
            Ok(NativeList {
                released: true,
                list_revision: "ctk-test".to_owned(),
                certificates: vec![NativeCertificate {
                    id: "ctk-ci".to_owned(),
                    label: "Sinete CI Leaf".to_owned(),
                    not_after: i64::MAX,
                    chain,
                    ready: true,
                }],
                organization: None,
                person: None,
            })
        })
    }

    fn sign(&self, input: SignInput) -> BoxFuture<'_, Result<Vec<u8>, NativeError>> {
        Box::pin(async move {
            assert!(input.program.is_none());
            assert_eq!(input.certificate_id, "ctk-ci");
            assert_eq!(input.digest.len(), input.algorithm.digest_len());
            let (_, scheme) = input.algorithm.as_str().split_once('-').unwrap();
            let (padding, hash) = scheme.split_once('-').unwrap();
            let mut command = Command::new(env::var_os("SINETE_CTK_OPENSSL").unwrap());
            command
                .current_dir(&self.fixture)
                .args(["pkeyutl", "-sign", "-inkey", "leaf.key", "-pkeyopt"])
                .arg(format!("digest:{hash}"))
                .arg("-pkeyopt")
                .arg(if padding == "pss" {
                    "rsa_padding_mode:pss"
                } else {
                    "rsa_padding_mode:pkcs1"
                });
            if padding == "pss" {
                command.args(["-pkeyopt", "rsa_pss_saltlen:digest"]);
            }
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&input.digest)
                .await
                .unwrap();
            let output = child.wait_with_output().await.unwrap();
            assert!(output.status.success());
            self.signs.fetch_add(1, Ordering::Relaxed);
            Ok(output.stdout)
        })
    }
}

async fn wait_for_driver(token: &MacOsToken) {
    timeout(Duration::from_secs(70), async {
        loop {
            match token.installed() {
                Ok(_) => break,
                Err(InstallError::MacOsExtensionDisabled) => sleep(Duration::from_secs(2)).await,
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await
    .unwrap();
}

async fn probe(fixture: &Path, arg: &str) -> std::process::ExitStatus {
    Command::new(fixture.join("probe"))
        .arg(arg)
        .kill_on_drop(true)
        .status()
        .await
        .unwrap()
}

async fn login_keychain_contains(name: &str) -> bool {
    let login =
        PathBuf::from(env::var_os("HOME").unwrap()).join("Library/Keychains/login.keychain-db");
    Command::new("/usr/bin/security")
        .args(["find-certificate", "-c", name])
        .arg(login)
        .output()
        .await
        .unwrap()
        .status
        .success()
}

#[tokio::test]
#[ignore = "run with the registered app and generated fixtures in macos/tests/run.sh"]
async fn ctk_registers_signs_six_schemes_and_removes_identity_on_sign_out() {
    let fixture = PathBuf::from(env::var_os("SINETE_CTK_FIXTURE").unwrap());
    let host = PathBuf::from(env::var_os("SINETE_CTK_HOST").unwrap());
    let token = Arc::new(MacOsToken::open(&host).unwrap());
    wait_for_driver(&token).await;
    let (events, mut requests) = broadcast::channel(16);
    let engine = Native::new(token.clone(), &fixture, events);
    engine.recover().unwrap();
    let broker = token.bind(engine.clone()).unwrap();
    let socket = broker.socket_path().to_path_buf();
    let serving = tokio::spawn(broker.serve(std::future::pending()));
    // A process of the same UID, without the extension signature, receives no frame.
    let mut foreign = UnixStream::connect(socket).await.unwrap();
    let _ = foreign
        .write_all(b"\x00\x00\x00\x0f{\"type\":\"list\"}")
        .await;
    let mut received = Vec::new();
    let _ = timeout(Duration::from_secs(10), foreign.read_to_end(&mut received))
        .await
        .unwrap();
    assert!(received.is_empty());

    let vault = Arc::new(FakeVault {
        fixture: fixture.clone(),
        signs: AtomicUsize::new(0),
    });
    let answering = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            while let Ok(event) = requests.recv().await {
                if let Event::ConfirmUse(request) = event {
                    assert!(request.program.is_none());
                    assert!(engine.confirm().answer(ConfirmUseAnswer {
                        request: request.id,
                        allow: true,
                    }));
                }
            }
        })
    };
    engine.begin(vault.clone(), Arc::new(|_| {}));
    timeout(Duration::from_secs(20), async {
        while engine.info().state != NativeState::Ready {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(token.installed().unwrap().len(), 1);
    assert!(login_keychain_contains("Sinete managed intermediate").await);
    assert!(!login_keychain_contains("Sinete CI Root").await);
    let cards = Command::new("/usr/bin/security")
        .arg("list-smartcards")
        .output()
        .await
        .unwrap();
    assert!(cards.status.success());
    println!("{}", String::from_utf8_lossy(&cards.stdout));
    let signed = timeout(Duration::from_secs(55), async {
        loop {
            let status = probe(&fixture, "sign").await;
            if status.code() != Some(3) {
                break status;
            }
            sleep(Duration::from_secs(2)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(engine.end().unwrap(), 1);
    assert!(signed.success());
    assert_eq!(vault.signs.load(Ordering::Relaxed), 6);
    assert!(token.installed().unwrap().is_empty());
    assert!(!login_keychain_contains("Sinete managed intermediate").await);
    timeout(Duration::from_secs(30), async {
        while !probe(&fixture, "absent").await.success() {
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap();
    serving.abort();
    answering.abort();
}
