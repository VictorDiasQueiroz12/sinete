//! [`FakeHandler`]: fixed data for the demo.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::broadcast;

use super::Handler;
use crate::ipc::protocol::{
    AccessPath, DeviceFlowInfo, ErrorCode, ErrorInfo, Event, NativeInfo, NativeState, Notice,
    NoticeLevel, NoticeList, Request, Response, StatusInfo, UsageEntry, UsageReport,
};

/// Handler returning fixed data, used until the real agent exists.
#[derive(Debug)]
pub struct FakeHandler {
    paused: AtomicBool,
    events: broadcast::Sender<Event>,
}

impl FakeHandler {
    /// Creates the handler; events it emits go to `events`.
    #[must_use]
    pub fn new(events: broadcast::Sender<Event>) -> Self {
        Self {
            paused: AtomicBool::new(false),
            events,
        }
    }
}

impl Handler for FakeHandler {
    fn handle(&self, request: Request) -> impl Future<Output = Response> + Send {
        std::future::ready(self.respond(&request))
    }
}

impl FakeHandler {
    fn respond(&self, request: &Request) -> Response {
        match request {
            Request::Status => Response::Status(StatusInfo {
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                user: None,
                device_attested: false,
                edge_connected: false,
                paused: self.paused.load(Ordering::Relaxed),
                pending_pick: None,
                session: None,
            }),
            Request::StartLogin => Response::LoginStarted(DeviceFlowInfo {
                verification_uri: "https://sinete.invalid/device".to_owned(),
                user_code: "FAKE-CODE".to_owned(),
                expires_in_secs: 600,
            }),
            Request::ListNotices => Response::Notices(NoticeList {
                notices: vec![Notice {
                    id: "fake-1".to_owned(),
                    level: NoticeLevel::Info,
                    title: "Sinete agent".to_owned(),
                    body: "This agent is a development skeleton.".to_owned(),
                    published_at: "2026-01-01T00:00:00Z".to_owned(),
                }],
            }),
            Request::MyUsage => Response::Usage(UsageReport {
                period_days: 30,
                entries: vec![UsageEntry {
                    certificate_holder: "EXEMPLO LTDA".to_owned(),
                    path: AccessPath::Proxy,
                    target: "cav.receita.fazenda.gov.br".to_owned(),
                    count: 1,
                    last_used_at: "2026-01-01T00:00:00Z".to_owned(),
                }],
            }),
            &Request::SetPaused { paused } => {
                self.paused.store(paused, Ordering::Relaxed);
                // No subscriber is fine: nobody is listening for events.
                let _ = self.events.send(Event::PausedChanged { paused });
                Response::Ack
            }
            Request::PickCertificate(_) => Response::Error(ErrorInfo::new(
                ErrorCode::UnknownPickRequest,
                "no certificate choice is pending",
            )),
            Request::NativeStatus => Response::Native(NativeInfo {
                state: NativeState::Off,
                certificates: Vec::new(),
                organization: None,
                person: None,
            }),
            Request::ConfirmUse(_) => Response::Error(ErrorInfo::new(
                ErrorCode::UnknownConfirmRequest,
                "no confirmation is pending",
            )),
            Request::SignOut => Response::Ack,
        }
    }
}

/// Convenience: a fake handler plus its event channel.
#[must_use]
pub fn fake_handler() -> (FakeHandler, broadcast::Sender<Event>) {
    let (events, _) = broadcast::channel(32);
    (FakeHandler::new(events.clone()), events)
}
