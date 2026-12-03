//! End-to-end tests of the service skeleton over a real Unix socket.
#![cfg(target_os = "linux")]
// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use sinete_agent::ipc::IpcError;
use sinete_agent::ipc::MAX_FRAME_LEN;
use sinete_agent::ipc::client::IpcClient;
use sinete_agent::ipc::codec::{decode_server, read_frame, write_frame};
use sinete_agent::ipc::paths::prepare_socket_dir;
use sinete_agent::ipc::peer::LinuxPeerVerifier;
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

/// Starts the service in a private scratch runtime directory. `uid_offset`
/// shifts the uid the verifier expects, to simulate a peer of another user.
fn start(name: &str, uid_offset: u32) -> Running {
    let base = std::env::temp_dir().join(format!("sinete-agent-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

    let (dir, uid) = prepare_socket_dir(&base).unwrap();
    let (handler, events) = fake_handler();
    let verifier = LinuxPeerVerifier::new(uid.wrapping_add(uid_offset));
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
        br#"{"version":1,"id":3,"request":{"type":"status"},"x":1}"#,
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
