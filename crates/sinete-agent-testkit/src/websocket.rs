//! The client side of RFC 6455 that talking to a browser's `DevTools`
//! endpoint needs, on top of a plain loopback TCP stream: the opening
//! handshake, text messages (fragmented or not), ping, pong and close.
//!
//! No extensions or subprotocols, no TLS, no binary messages. Client frames
//! are masked, server frames must not be, and a message over [`MAX_MESSAGE`]
//! is refused.

use std::io;

use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Appended to the key before hashing, by RFC 6455 section 1.3.
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The largest message accepted. The `DevTools` answers a test reads are
/// small; a runaway peer must not exhaust memory.
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;
const MAX_HEAD: usize = 16 * 1024;

const CONTINUATION: u8 = 0x0;
const TEXT: u8 = 0x1;
const CLOSE: u8 = 0x8;
const PING: u8 = 0x9;
const PONG: u8 = 0xa;

/// A client connection after a successful opening handshake.
#[derive(Debug)]
pub struct WebSocket<S = TcpStream> {
    stream: S,
    closing: bool,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// The `Sec-WebSocket-Accept` value a server answers to `key`.
pub fn accept_value(key: &str) -> String {
    STANDARD.encode(digest::digest(
        &SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}{GUID}").as_bytes(),
    ))
}

impl WebSocket<TcpStream> {
    /// Connects to `address` (`host:port`) and opens a WebSocket on `path`.
    pub async fn connect(address: &str, path: &str) -> io::Result<Self> {
        Self::handshake(TcpStream::connect(address).await?, address, path).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// Sends the opening handshake for `path` with `host` as the `Host`
    /// header and checks the answer: status 101, `Upgrade: websocket` and
    /// the `Sec-WebSocket-Accept` that belongs to the random key sent.
    pub async fn handshake(mut stream: S, host: &str, path: &str) -> io::Result<Self> {
        let mut nonce = [0_u8; 16];
        rand::fill(&mut nonce).map_err(|_| io::Error::other("no random bytes"))?;
        let key = STANDARD.encode(nonce);
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        // Byte by byte, so that nothing after the head is consumed.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_HEAD {
                return Err(invalid("the handshake answer is too long"));
            }
            head.push(stream.read_u8().await?);
        }
        let head = String::from_utf8(head).map_err(|_| invalid("the handshake is not text"))?;
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or_default();
        if status.split(' ').nth(1) != Some("101") {
            return Err(invalid(format!("the server refused the upgrade: {status}")));
        }
        let field = |name: &str| {
            head.split("\r\n").skip(1).find_map(|line| {
                let (field, value) = line.split_once(':')?;
                field
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_owned())
            })
        };
        if !field("upgrade").is_some_and(|value| value.eq_ignore_ascii_case("websocket")) {
            return Err(invalid("the answer is not an upgrade to websocket"));
        }
        if field("sec-websocket-accept") != Some(accept_value(&key)) {
            return Err(invalid("the Sec-WebSocket-Accept value is wrong"));
        }
        Ok(Self {
            stream,
            closing: false,
        })
    }

    /// Sends `text` as one masked text frame.
    pub async fn send_text(&mut self, text: &str) -> io::Result<()> {
        self.write_frame(TEXT, text.as_bytes()).await
    }

    /// Starts the closing handshake. Keep calling
    /// [`WebSocket::receive_text`] until it returns `None` to finish it.
    pub async fn close(&mut self) -> io::Result<()> {
        if !self.closing {
            self.closing = true;
            self.write_frame(CLOSE, &[]).await?;
        }
        Ok(())
    }

    /// The next text message, with fragments joined. Answers pings on the
    /// way. `None` when the peer closed the connection, cleanly or not.
    pub async fn receive_text(&mut self) -> io::Result<Option<String>> {
        let mut message: Vec<u8> = Vec::new();
        let mut in_message = false;
        loop {
            let mut head = [0_u8; 2];
            if let Err(error) = self.stream.read_exact(&mut head).await {
                return match error.kind() {
                    io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted => Ok(None),
                    _ => Err(error),
                };
            }
            let fin = head[0] & 0x80 != 0;
            if head[0] & 0x70 != 0 {
                return Err(invalid("a frame uses an extension"));
            }
            let opcode = head[0] & 0x0f;
            if head[1] & 0x80 != 0 {
                return Err(invalid("the server masked a frame"));
            }
            let length = match head[1] & 0x7f {
                126 => usize::from(self.stream.read_u16().await?),
                127 => usize::try_from(self.stream.read_u64().await?)
                    .map_err(|_| invalid("a frame is too long"))?,
                short => usize::from(short),
            };
            if length > MAX_MESSAGE || message.len() + length > MAX_MESSAGE {
                return Err(invalid("a message is too long"));
            }
            let mut payload = vec![0_u8; length];
            self.stream.read_exact(&mut payload).await?;
            match opcode {
                TEXT | CONTINUATION => {
                    if (opcode == TEXT) == in_message {
                        return Err(invalid("fragments out of order"));
                    }
                    in_message = true;
                    message.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(message)
                            .map(Some)
                            .map_err(|_| invalid("a text message is not UTF-8"));
                    }
                }
                PING => self.write_frame(PONG, &payload).await?,
                PONG => {}
                CLOSE => {
                    // Answer once, then the connection is done.
                    let _ = self.close().await;
                    return Ok(None);
                }
                other => return Err(invalid(format!("unsupported opcode {other}"))),
            }
        }
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0_u8; 4];
        rand::fill(&mut mask).map_err(|_| io::Error::other("no random bytes"))?;
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        match u8::try_from(payload.len()) {
            Ok(short) if short < 126 => frame.push(0x80 | short),
            _ => {
                if let Ok(medium) = u16::try_from(payload.len()) {
                    frame.push(0x80 | 0x7e);
                    frame.extend_from_slice(&medium.to_be_bytes());
                } else {
                    let long =
                        u64::try_from(payload.len()).map_err(|_| invalid("a frame is too long"))?;
                    frame.push(0x80 | 0x7f);
                    frame.extend_from_slice(&long.to_be_bytes());
                }
            }
        }
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ mask[index % 4]),
        );
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }
}
