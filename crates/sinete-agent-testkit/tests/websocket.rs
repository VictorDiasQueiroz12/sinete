//! The WebSocket client is what a real browser's `DevTools` answers to, so
//! it is tested against a server written here from the RFC: masking,
//! the three length encodings, fragmentation, ping, close and refusal of
//! everything a client must refuse.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use std::io;

use sinete_agent_testkit::websocket::{MAX_MESSAGE, WebSocket, accept_value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

/// A listener on a free loopback port and the task serving its one
/// connection with `serve`.
async fn serve<F, Fut>(serve: F) -> (String, JoinHandle<()>)
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve(stream).await;
    });
    (address, task)
}

/// Reads the client's handshake and answers it with `accept` (the right one
/// when `None`) and `status`.
async fn handshake(stream: &mut TcpStream, status: &str, accept: Option<&str>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    assert!(
        head.starts_with("GET /devtools/test HTTP/1.1\r\n"),
        "{head}"
    );
    let field = |name: &str| {
        head.lines().find_map(|line| {
            let (field, value) = line.split_once(':')?;
            field
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    assert_eq!(field("upgrade").as_deref(), Some("websocket"));
    assert_eq!(field("sec-websocket-version").as_deref(), Some("13"));
    let key = field("sec-websocket-key").unwrap();
    let accept = accept.map_or_else(|| accept_value(&key), str::to_owned);
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
}

/// One client frame: `(fin, opcode, unmasked payload)`. Fails the test if
/// the frame is not masked.
async fn read_frame(stream: &mut TcpStream) -> (bool, u8, Vec<u8>) {
    let head = [
        stream.read_u8().await.unwrap(),
        stream.read_u8().await.unwrap(),
    ];
    assert!(head[1] & 0x80 != 0, "a client frame was not masked");
    let length = match head[1] & 0x7f {
        126 => usize::from(stream.read_u16().await.unwrap()),
        127 => usize::try_from(stream.read_u64().await.unwrap()).unwrap(),
        short => usize::from(short),
    };
    let mut mask = [0_u8; 4];
    stream.read_exact(&mut mask).await.unwrap();
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload).await.unwrap();
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    (head[0] & 0x80 != 0, head[0] & 0x0f, payload)
}

/// Writes an unmasked server frame.
async fn write_frame(stream: &mut TcpStream, fin: bool, opcode: u8, payload: &[u8]) {
    let mut frame = vec![(u8::from(fin) << 7) | opcode];
    if let Ok(short) = u8::try_from(payload.len())
        && short < 126
    {
        frame.push(short);
    } else if let Ok(medium) = u16::try_from(payload.len()) {
        frame.push(126);
        frame.extend_from_slice(&medium.to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&u64::try_from(payload.len()).unwrap().to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await.unwrap();
}

#[tokio::test]
async fn text_messages_of_every_length_encoding_round_trip_masked() {
    let (address, server) = serve(|mut stream| async move {
        handshake(&mut stream, "101 Switching Protocols", None).await;
        loop {
            let (fin, opcode, payload) = read_frame(&mut stream).await;
            if opcode == 0x8 {
                write_frame(&mut stream, true, 0x8, &[]).await;
                return;
            }
            assert!(fin && opcode == 0x1);
            write_frame(&mut stream, true, 0x1, &payload).await;
        }
    })
    .await;
    let mut socket = WebSocket::connect(&address, "/devtools/test")
        .await
        .unwrap();
    // 7-bit, 16-bit (126 and the largest) and 64-bit lengths, and non-ASCII.
    for length in [0, 5, 125, 126, 65_535, 65_536, 200_000] {
        let text = "ab".repeat(length / 2) + if length % 2 == 1 { "c" } else { "" };
        socket.send_text(&text).await.unwrap();
        assert_eq!(
            socket.receive_text().await.unwrap().as_deref(),
            Some(text.as_str())
        );
    }
    let text = "r\u{e9}sum\u{e9} \u{1f980} \u{4e2d}\u{6587}";
    socket.send_text(text).await.unwrap();
    assert_eq!(socket.receive_text().await.unwrap().as_deref(), Some(text));
    // The closing handshake: close, the server's close, then nothing.
    socket.close().await.unwrap();
    assert_eq!(socket.receive_text().await.unwrap(), None);
    server.await.unwrap();
}

#[tokio::test]
async fn fragments_are_joined_pings_are_answered_and_close_ends_the_stream() {
    let (address, server) = serve(|mut stream| async move {
        handshake(&mut stream, "101 Switching Protocols", None).await;
        write_frame(&mut stream, false, 0x1, b"he").await;
        write_frame(&mut stream, true, 0x9, b"are you there").await;
        write_frame(&mut stream, false, 0x0, b"l").await;
        write_frame(&mut stream, true, 0xa, b"unsolicited pong").await;
        write_frame(&mut stream, true, 0x0, b"lo").await;
        // The pong carries the ping's payload.
        let (fin, opcode, payload) = read_frame(&mut stream).await;
        assert!(fin && opcode == 0xa);
        assert_eq!(payload, b"are you there");
        write_frame(&mut stream, true, 0x8, &[]).await;
        // The client answers the close.
        let (_, opcode, _) = read_frame(&mut stream).await;
        assert_eq!(opcode, 0x8);
    })
    .await;
    let mut socket = WebSocket::connect(&address, "/devtools/test")
        .await
        .unwrap();
    assert_eq!(
        socket.receive_text().await.unwrap().as_deref(),
        Some("hello")
    );
    assert_eq!(socket.receive_text().await.unwrap(), None);
    server.await.unwrap();
}

#[tokio::test]
async fn a_connection_dropped_without_a_close_frame_reads_as_closed() {
    let (address, server) = serve(|mut stream| async move {
        handshake(&mut stream, "101 Switching Protocols", None).await;
    })
    .await;
    let mut socket = WebSocket::connect(&address, "/devtools/test")
        .await
        .unwrap();
    server.await.unwrap();
    assert_eq!(socket.receive_text().await.unwrap(), None);
}

async fn refused_handshake(status: &'static str, accept: Option<&'static str>) -> io::Error {
    let (address, server) = serve(move |mut stream| async move {
        handshake(&mut stream, status, accept).await;
    })
    .await;
    let error = WebSocket::connect(&address, "/devtools/test")
        .await
        .unwrap_err();
    server.await.unwrap();
    error
}

#[tokio::test]
async fn a_handshake_with_a_wrong_status_or_accept_value_is_refused() {
    let wrong_status = refused_handshake("200 OK", None).await;
    assert!(
        wrong_status.to_string().contains("refused the upgrade"),
        "{wrong_status}"
    );
    let wrong_accept = refused_handshake(
        "101 Switching Protocols",
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    )
    .await;
    assert!(
        wrong_accept.to_string().contains("Sec-WebSocket-Accept"),
        "{wrong_accept}"
    );
}

#[tokio::test]
async fn masked_server_frames_binary_frames_and_oversized_messages_are_refused() {
    for case in 0..3 {
        let (address, server) = serve(move |mut stream| async move {
            handshake(&mut stream, "101 Switching Protocols", None).await;
            match case {
                // A masked frame from the server.
                0 => stream.write_all(&[0x81, 0x80, 1, 2, 3, 4]).await.unwrap(),
                // A binary frame.
                1 => write_frame(&mut stream, true, 0x2, b"\x00\x01").await,
                // A message longer than the client accepts, by its header.
                _ => {
                    let mut head = vec![0x81, 127];
                    head.extend_from_slice(&u64::try_from(MAX_MESSAGE + 1).unwrap().to_be_bytes());
                    stream.write_all(&head).await.unwrap();
                }
            }
        })
        .await;
        let mut socket = WebSocket::connect(&address, "/devtools/test")
            .await
            .unwrap();
        let error = socket.receive_text().await.unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "case {case}: {error}"
        );
        server.await.unwrap();
    }
}
