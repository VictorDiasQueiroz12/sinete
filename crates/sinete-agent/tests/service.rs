//! End-to-end tests of the service skeleton over a real Unix socket.
#![cfg(any(target_os = "linux", target_os = "macos"))]
// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use sinete_agent::ipc::IpcError;
use sinete_agent::ipc::MAX_FRAME_LEN;
use sinete_agent::ipc::client::IpcClient;
use sinete_agent::ipc::codec::{decode_server, read_frame, write_frame};
#[cfg(target_os = "linux")]
use sinete_agent::ipc::paths::prepare_socket_dir;
#[cfg(target_os = "macos")]
use sinete_agent::ipc::paths::{
    prepare_macos_demo_socket_dir as prepare_socket_dir, validate_macos_demo_socket,
};
#[cfg(target_os = "linux")]
use sinete_agent::ipc::peer::LinuxPeerVerifier as TestPeerVerifier;
#[cfg(target_os = "macos")]
use sinete_agent::ipc::peer::MacOsDemoPeerVerifier as TestPeerVerifier;
use sinete_agent::ipc::protocol::{ErrorCode, Request, Response, ServerMessage};
use sinete_agent::service::{Service, fake_handler};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;

struct Running {
    base: PathBuf,
    socket: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        (&mut self.task).await.unwrap();
        std::fs::remove_dir_all(&self.base).unwrap();
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_requires_an_explicit_agent_mode() {
    let agent = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sinete-agent"))
            .args(args)
            .env_remove("TMPDIR")
            .env("RUST_LOG", "error")
            .output()
            .unwrap()
    };
    let missing = agent(&[]);
    assert!(!missing.status.success());
    let message = "select `portal --sinete <address>` or `--demo`";
    assert!(
        String::from_utf8_lossy(&missing.stdout).contains(message)
            || String::from_utf8_lossy(&missing.stderr).contains(message)
    );
    for invalid in [
        &["--unknown"][..],
        &["--demo", "--unknown"],
        &["--demo", "portal"],
        &["portal"],
    ] {
        assert!(!agent(invalid).status.success());
    }
    let help = agent(&["portal", "--help"]);
    assert!(help.status.success());
    // The lab flags exist but are not documented as a user feature.
    let shown = String::from_utf8_lossy(&help.stdout);
    assert!(shown.contains("--browser"), "{shown}");
    // The usage line still names the required `--sinete`; the option list
    // must not.
    let options: Vec<&str> = shown
        .lines()
        .filter(|line| line.trim_start().starts_with('-'))
        .collect();
    for hidden in ["--sinete", "--data-dir", "--extra-ca", "--config"] {
        assert!(
            !options.iter().any(|line| line.contains(hidden)),
            "{hidden} is listed: {shown}"
        );
    }
}

fn scratch_dir(name: &str) -> PathBuf {
    // Keep the address below the macOS Unix socket path limit.
    let base = std::env::temp_dir().join(format!("sn-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    base
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_second_demo_cannot_replace_the_active_socket() {
    struct DemoProcess(std::process::Child);
    impl Drop for DemoProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let base = scratch_dir("lock");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_sinete-agent"));
    command
        .arg("--demo")
        .env("TMPDIR", &base)
        .env("RUST_LOG", "error");
    let first = DemoProcess(command.spawn().unwrap());
    let socket = base.join("sinete-demo/agent.sock");
    let mut first_client = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if validate_macos_demo_socket(&socket).is_ok() {
                break IpcClient::connect(&socket).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        first_client
            .request(Request::SetPaused { paused: true })
            .await
            .unwrap(),
        Response::Ack
    );
    let inode = std::fs::symlink_metadata(&socket).unwrap().ino();

    let mut second = DemoProcess(command.spawn().unwrap());
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = second.0.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(status.code(), Some(1));
    assert_eq!(std::fs::symlink_metadata(&socket).unwrap().ino(), inode);
    let mut new_client = IpcClient::connect(&socket).await.unwrap();
    let Response::Status(status) = new_client.request(Request::Status).await.unwrap() else {
        panic!("expected a status reply from the first instance");
    };
    assert!(status.paused);
    drop(first);
    std::fs::remove_dir_all(&base).unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_validates_socket_mode_and_rejects_symlinks() {
    let running = start("val", 0);
    let socket = &running.socket;
    let dir = socket.parent().unwrap();
    assert_eq!(
        validate_macos_demo_socket(socket).unwrap(),
        std::fs::metadata(dir).unwrap().uid()
    );

    for (path, invalid, valid) in [(dir, 0o755, 0o700), (socket.as_path(), 0o660, 0o600)] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(invalid)).unwrap();
        assert!(matches!(
            validate_macos_demo_socket(socket),
            Err(IpcError::InsecureDirectory { .. })
        ));
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(valid)).unwrap();
        let moved = path.with_extension("original");
        std::fs::rename(path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, path).unwrap();
        assert!(matches!(
            validate_macos_demo_socket(socket),
            Err(IpcError::InsecureDirectory { .. })
        ));
        std::fs::remove_file(path).unwrap();
        std::fs::rename(moved, path).unwrap();
    }
    running.stop().await;
}

/// Starts the service in a private scratch runtime directory. `uid_offset`
/// shifts the uid the verifier expects, to simulate a peer of another user.
fn start(name: &str, uid_offset: u32) -> Running {
    let base = scratch_dir(name);
    let (dir, uid) = prepare_socket_dir(&base).unwrap();
    let (handler, events) = fake_handler();
    let verifier = TestPeerVerifier::new(uid.wrapping_add(uid_offset));
    let service = Service::bind(&dir, verifier, handler, events).unwrap();
    let socket = service.socket_path().to_path_buf();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        service
            .serve(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    Running {
        base,
        socket,
        stop: Some(stop),
        task,
    }
}

#[tokio::test]
async fn answers_status_with_fake_data() {
    let running = start("status", 0);
    let meta = std::fs::symlink_metadata(&running.socket).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);

    let mut client = IpcClient::connect(&running.socket).await.unwrap();
    let Response::Status(status) = client.request(Request::Status).await.unwrap() else {
        panic!("expected a status reply");
    };
    assert!(!status.paused);
    assert!(status.user.is_none());

    assert_eq!(
        client
            .request(Request::SetPaused { paused: true })
            .await
            .unwrap(),
        Response::Ack
    );
    let Response::Status(status) = client.request(Request::Status).await.unwrap() else {
        panic!("expected a status reply");
    };
    assert!(status.paused);
    drop(client);
    running.stop().await;
}

#[tokio::test]
async fn peer_of_another_user_is_dropped() {
    let running = start("otheruid", 1);
    let mut client = IpcClient::connect(&running.socket).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), client.request(Request::Status))
        .await
        .unwrap();
    assert!(
        matches!(result, Err(IpcError::Closed | IpcError::Io(_))),
        "{result:?}"
    );
    drop(client);
    running.stop().await;
}

#[tokio::test]
async fn unknown_field_gets_bad_request_and_disconnect() {
    let running = start("unknown", 0);
    let mut stream = UnixStream::connect(&running.socket).await.unwrap();
    write_frame(
        &mut stream,
        br#"{"id":3,"request":{"type":"status"},"x":1}"#,
    )
    .await
    .unwrap();
    let body = read_frame(&mut stream).await.unwrap().unwrap();
    let ServerMessage::Reply {
        response: Response::Error(error),
        ..
    } = decode_server(&body).unwrap().message
    else {
        panic!("expected an error reply");
    };
    assert_eq!(error.code, ErrorCode::BadRequest);
    assert!(read_frame(&mut stream).await.unwrap().is_none());
    running.stop().await;
}

#[tokio::test]
async fn oversize_frame_gets_bad_request_and_disconnect() {
    let running = start("oversize", 0);
    let mut stream = UnixStream::connect(&running.socket).await.unwrap();
    let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    let body = read_frame(&mut stream).await.unwrap().unwrap();
    let ServerMessage::Reply {
        response: Response::Error(error),
        ..
    } = decode_server(&body).unwrap().message
    else {
        panic!("expected an error reply");
    };
    assert_eq!(error.code, ErrorCode::BadRequest);
    assert!(read_frame(&mut stream).await.unwrap().is_none());
    running.stop().await;
}
