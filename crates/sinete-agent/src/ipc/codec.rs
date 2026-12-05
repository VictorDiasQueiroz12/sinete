//! Length-prefixed JSON framing.
//!
//! A frame is a 4-byte big-endian length followed by that many bytes of
//! UTF-8 JSON. Frames longer than [`MAX_FRAME_LEN`] are rejected before the
//! body is read, so a misbehaving peer cannot make either side allocate an
//! arbitrary amount of memory.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::IpcError;
use super::protocol::{ClientFrame, PROTOCOL_VERSION, ServerFrame};

/// Largest accepted frame body, in bytes.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// Serializes `message` to a frame body, refusing bodies over the limit.
///
/// # Errors
///
/// [`IpcError::Json`] if serialization fails, [`IpcError::FrameTooLarge`]
/// if the body exceeds [`MAX_FRAME_LEN`].
pub fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, IpcError> {
    let body = serde_json::to_vec(message)?;
    if body.len() > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(body.len()));
    }
    Ok(body)
}

/// Only the version field, read before the full frame so that a frame from
/// another protocol version gets a precise error.
#[derive(Deserialize)]
struct VersionProbe {
    version: u16,
}

fn decode_versioned<T: DeserializeOwned>(body: &[u8]) -> Result<T, IpcError> {
    if body.len() > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(body.len()));
    }
    let probe: VersionProbe = serde_json::from_slice(body)?;
    if probe.version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(probe.version));
    }
    Ok(serde_json::from_slice(body)?)
}

/// Decodes a frame body sent by the app.
///
/// # Errors
///
/// [`IpcError::FrameTooLarge`], [`IpcError::UnsupportedVersion`], or
/// [`IpcError::Json`] for malformed JSON and unknown fields.
pub fn decode_client(body: &[u8]) -> Result<ClientFrame, IpcError> {
    decode_versioned(body)
}

/// Decodes a frame body sent by the service.
///
/// # Errors
///
/// Same as [`decode_client`].
pub fn decode_server(body: &[u8]) -> Result<ServerFrame, IpcError> {
    decode_versioned(body)
}

/// Reads one frame body. Returns `Ok(None)` on a clean end of stream
/// before the length prefix.
///
/// # Errors
///
/// [`IpcError::FrameTooLarge`] if the announced length exceeds the limit
/// (the body is not read), [`IpcError::Io`] on I/O errors or a stream that
/// ends inside a frame.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>, IpcError> {
    let mut prefix = [0_u8; 4];
    match reader.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = usize::try_from(u32::from_be_bytes(prefix))
        .map_err(|_| IpcError::FrameTooLarge(usize::MAX))?;
    if len > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body).await?;
    Ok(Some(body))
}

/// Writes one frame body with its length prefix and flushes.
///
/// # Errors
///
/// [`IpcError::FrameTooLarge`] if `body` exceeds the limit,
/// [`IpcError::Io`] on I/O errors.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    body: &[u8],
) -> Result<(), IpcError> {
    if body.len() > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(body.len()));
    }
    let len = u32::try_from(body.len()).map_err(|_| IpcError::FrameTooLarge(body.len()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(body).await?;
    writer.flush().await?;
    Ok(())
}

/// Encodes and writes `message` as one frame.
///
/// # Errors
///
/// See [`encode`] and [`write_frame`].
pub async fn send<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    message: &T,
) -> Result<(), IpcError> {
    let body = encode(message)?;
    write_frame(writer, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::protocol::*;

    fn sample_pick() -> PickRequest {
        PickRequest {
            id: PickRequestId(7),
            program: ProgramInfo {
                name: "ReceitanetBX.exe".into(),
                path: r"C:\Program Files\Receitanet\ReceitanetBX.exe".into(),
                publisher: Some("Serpro".into()),
            },
            candidates: vec![CertificateSummary {
                id: CertificateId("cert-1".into()),
                holder: "ACME LTDA".into(),
                document: "12.345.678/0001-90".into(),
                kind: CertificateKind::ECnpj,
                not_after: "2027-03-01".into(),
            }],
        }
    }

    fn all_requests() -> Vec<Request> {
        vec![
            Request::Status,
            Request::StartLogin,
            Request::PickCertificate(PickCertificateResponse {
                request: PickRequestId(7),
                certificate: Some(CertificateId("cert-1".into())),
            }),
            Request::PickCertificate(PickCertificateResponse {
                request: PickRequestId(8),
                certificate: None,
            }),
            Request::ListNotices,
            Request::MyUsage,
            Request::SetPaused { paused: true },
            Request::OpenPortal,
        ]
    }

    fn sample_credential() -> ProxyCredential {
        ProxyCredential {
            proxy_address: "127.0.0.1:41234".into(),
            username: "sinete".into(),
            password: String::from("proxy-password-for-display").into(),
        }
    }

    fn all_server_frames() -> Vec<ServerFrame> {
        vec![
            ServerFrame::reply(
                1,
                Response::Status(StatusInfo {
                    agent_version: "0.0.0".into(),
                    user: Some(UserInfo {
                        display_name: "Ana".into(),
                        email: "ana@example.com".into(),
                        organization: "Escritorio".into(),
                    }),
                    device_attested: true,
                    edge_connected: false,
                    paused: false,
                    pending_pick: Some(sample_pick()),
                    session: Some(SessionInfo {
                        device_id: "pc-1".into(),
                        expires_in_secs: 3600,
                    }),
                }),
            ),
            ServerFrame::reply(
                2,
                Response::LoginStarted(DeviceFlowInfo {
                    verification_uri: "https://login.example.com/device".into(),
                    user_code: "ABCD-EFGH".into(),
                    expires_in_secs: 600,
                }),
            ),
            ServerFrame::reply(
                3,
                Response::Notices(NoticeList {
                    notices: vec![Notice {
                        id: "n1".into(),
                        level: NoticeLevel::Warning,
                        title: "Expiring".into(),
                        body: "Renew soon".into(),
                        published_at: "2026-11-01T10:00:00Z".into(),
                    }],
                }),
            ),
            ServerFrame::reply(
                4,
                Response::Usage(UsageReport {
                    period_days: 30,
                    entries: vec![UsageEntry {
                        certificate_holder: "ACME LTDA".into(),
                        path: AccessPath::Proxy,
                        target: "cav.receita.fazenda.gov.br".into(),
                        count: 3,
                        last_used_at: "2026-11-20T12:00:00Z".into(),
                    }],
                }),
            ),
            ServerFrame::reply(5, Response::Ack),
            ServerFrame::reply(
                6,
                Response::Error(ErrorInfo::new(ErrorCode::Unsupported, "nope")),
            ),
            ServerFrame::event(Event::PickCertificate(sample_pick())),
            ServerFrame::event(Event::PausedChanged { paused: true }),
            ServerFrame::reply(7, Response::PortalOpened(sample_credential())),
            ServerFrame::event(Event::LoginCompleted(SessionInfo {
                device_id: "pc-1".into(),
                expires_in_secs: 28_800,
            })),
            ServerFrame::event(Event::AssuranceRequired {
                confirmation_uri: "https://sinete.example.com/auth/reauth".into(),
            }),
            ServerFrame::event(Event::SessionEnded {
                reason: SessionEndReason::PairingFailed,
            }),
            ServerFrame::event(Event::SessionEnded {
                reason: SessionEndReason::Expired,
            }),
            ServerFrame::event(Event::SessionEnded {
                reason: SessionEndReason::Invalid,
            }),
            ServerFrame::event(Event::SessionEnded {
                reason: SessionEndReason::BrowserClosed,
            }),
        ]
    }

    #[test]
    fn client_frames_roundtrip() {
        for (id, request) in all_requests().into_iter().enumerate() {
            let frame = ClientFrame::new(id as u64, request);
            let body = encode(&frame).unwrap();
            assert_eq!(decode_client(&body).unwrap(), frame);
        }
    }

    #[test]
    fn server_frames_roundtrip() {
        for frame in all_server_frames() {
            let body = encode(&frame).unwrap();
            assert_eq!(decode_server(&body).unwrap(), frame);
        }
    }

    #[test]
    fn wire_format_is_stable() {
        let body = encode(&ClientFrame::new(9, Request::SetPaused { paused: false })).unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"version":2,"id":9,"request":{"type":"set_paused","data":{"paused":false}}}"#
        );
        let body = encode(&ClientFrame::new(1, Request::Status)).unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"version":2,"id":1,"request":{"type":"status"}}"#
        );
        let body = encode(&ClientFrame::new(2, Request::OpenPortal)).unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"version":2,"id":2,"request":{"type":"open_portal"}}"#
        );
        let body = encode(&ServerFrame::reply(
            3,
            Response::PortalOpened(sample_credential()),
        ))
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"version":2,"message":{"type":"reply","data":{"id":3,"response":{"type":"portal_opened","data":{"proxy_address":"127.0.0.1:41234","username":"sinete","password":"proxy-password-for-display"}}}}}"#
        );
    }

    #[test]
    fn proxy_password_is_only_in_its_own_field() {
        let password = "proxy-password-for-display";
        let frames = [
            ServerFrame::reply(1, Response::PortalOpened(sample_credential())),
            ServerFrame::event(Event::SessionEnded {
                reason: SessionEndReason::BrowserClosed,
            }),
        ];
        for frame in &frames {
            let shown = format!("{frame:?} {frame:#?}");
            assert!(!shown.contains(password), "{shown}");
        }
        let body = String::from_utf8(encode(&frames[0]).unwrap()).unwrap();
        assert_eq!(body.matches(password).count(), 1);
        assert!(body.contains(&format!(r#""password":"{password}""#)));
        for frame in all_server_frames() {
            let body = String::from_utf8(encode(&frame).unwrap()).unwrap();
            let opened = matches!(
                &frame.message,
                ServerMessage::Reply {
                    response: Response::PortalOpened(_),
                    ..
                }
            );
            assert_eq!(body.contains(password), opened, "{body}");
        }
    }

    #[tokio::test]
    async fn framed_roundtrip_over_a_stream() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let frame = ClientFrame::new(1, Request::MyUsage);
        send(&mut a, &frame).await.unwrap();
        drop(a);
        let body = read_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(decode_client(&body).unwrap(), frame);
        assert!(read_frame(&mut b).await.unwrap().is_none());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let cases = [
            // Extra top-level field.
            r#"{"version":2,"id":1,"request":{"type":"status"},"admin":true}"#,
            // Extra field next to the tag.
            r#"{"version":2,"id":1,"request":{"type":"status","extra":1}}"#,
            // Extra field inside a struct variant.
            r#"{"version":2,"id":1,"request":{"type":"set_paused","data":{"paused":true,"x":1}}}"#,
            // Extra field inside a newtype payload.
            r#"{"version":2,"id":1,"request":{"type":"pick_certificate","data":{"request":1,"certificate":null,"x":1}}}"#,
            // Unknown request type.
            r#"{"version":2,"id":1,"request":{"type":"export_private_key"}}"#,
        ];
        for case in cases {
            let err = decode_client(case.as_bytes()).unwrap_err();
            assert!(matches!(err, IpcError::Json(_)), "accepted: {case}");
        }
        let server = r#"{"version":2,"message":{"type":"reply","data":{"id":1,"response":{"type":"ack"},"x":1}}}"#;
        assert!(matches!(
            decode_server(server.as_bytes()),
            Err(IpcError::Json(_))
        ));
    }

    #[test]
    fn other_versions_are_rejected() {
        let body = br#"{"version":1,"id":1,"request":{"type":"status"}}"#;
        assert!(matches!(
            decode_client(body),
            Err(IpcError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn oversize_messages_are_rejected_when_encoding() {
        let huge = ServerFrame::reply(
            1,
            Response::Error(ErrorInfo::new(
                ErrorCode::Internal,
                "x".repeat(MAX_FRAME_LEN),
            )),
        );
        assert!(matches!(encode(&huge), Err(IpcError::FrameTooLarge(_))));
    }

    #[test]
    fn oversize_bodies_are_rejected_when_decoding() {
        let body = vec![b' '; MAX_FRAME_LEN + 1];
        assert!(matches!(
            decode_client(&body),
            Err(IpcError::FrameTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn oversize_prefix_is_rejected_before_reading_the_body() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
        // Only the prefix is sent: if the reader tried to read the body it
        // would hang instead of failing.
        tokio::io::AsyncWriteExt::write_all(&mut a, &len.to_be_bytes())
            .await
            .unwrap();
        let err = read_frame(&mut b).await.unwrap_err();
        assert!(matches!(err, IpcError::FrameTooLarge(n) if n == MAX_FRAME_LEN + 1));
    }

    #[tokio::test]
    async fn truncated_frame_is_an_error() {
        let (mut a, mut b) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut a, &10_u32.to_be_bytes())
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut a, b"abc")
            .await
            .unwrap();
        drop(a);
        assert!(matches!(read_frame(&mut b).await, Err(IpcError::Io(_))));
    }
}
