//! `Portal::get` through the Edge tunnel to a fake portal, and every way the
//! Edge can refuse it, on every operating system.
//!
//! Each refusal test also checks that the fake portal saw no connection:
//! nothing the Edge refuses may reach the portal.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::{fs, time::Duration};

use common::{engine, spec, the_portal};
use sinete_agent::portal::{
    EDGE_ALPN, Error, EventSender, Portal, PortalEvent, PortalInfo, Session, TOKEN_PREFIX,
};
use sinete_agent_testkit::{
    edge::{Outcome, Refusal},
    lab::Lab,
    logs,
    pki::{DEVICE_ID, PORTAL_HOST},
    secrets,
    tokens::Tokens,
    wait,
};
use tokio::sync::mpsc;

type Events = mpsc::UnboundedReceiver<PortalEvent>;

/// Pairs the lab's device and returns what a `get` needs.
async fn pair(lab: &Lab) -> (Portal, Session, EventSender, Events, PortalInfo) {
    let portal = engine(lab);
    let (events, received) = mpsc::unbounded_channel();
    let pairing = portal.start_pairing(&events).await.unwrap();
    let session = pairing.complete(&events).await.unwrap();
    let info = the_portal(&portal, &session).await;
    (portal, session, events, received, info)
}

/// Everything the engine reported since the last call.
fn drain(received: &mut Events) -> Vec<PortalEvent> {
    let mut events = Vec::new();
    while let Ok(event) = received.try_recv() {
        events.push(event);
    }
    events
}

/// Drops the pairing events, which these tests do not look at.
fn after_pairing(received: &mut Events) {
    let events = drain(received);
    assert!(
        matches!(
            events.as_slice(),
            [
                PortalEvent::PairingCode(_),
                PortalEvent::SessionOpened { .. }
            ]
        ),
        "{events:?}"
    );
}

#[tokio::test]
async fn get_returns_the_portal_status_and_writes_the_body_to_a_new_file_only() {
    let lab = Lab::start(spec()).await;
    let (portal, session, events, mut received, info) = pair(&lab).await;
    after_pairing(&mut received);

    let status = portal.get(&session, &info, None, &events).await.unwrap();
    assert_eq!(status.as_u16(), 200);

    let output = lab.dir().join("page.html");
    let status = portal
        .get(&session, &info, Some(&output), &events)
        .await
        .unwrap();
    assert_eq!(status.as_u16(), 200);
    assert_eq!(fs::read_to_string(&output).unwrap(), lab.portal.body());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&output).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // An existing file is never overwritten, even if it is the body's own.
    let before = fs::read(&output).unwrap();
    let again = portal.get(&session, &info, Some(&output), &events).await;
    assert!(matches!(again, Err(Error::Output)), "{again:?}");
    assert_eq!(fs::read(&output).unwrap(), before);
    let existing = lab.dir().join("existing.html");
    fs::write(&existing, b"keep me").unwrap();
    let refused = portal.get(&session, &info, Some(&existing), &events).await;
    assert!(matches!(refused, Err(Error::Output)), "{refused:?}");
    assert_eq!(fs::read(&existing).unwrap(), b"keep me");

    // Every request crossed the Edge with the device certificate, went to
    // the configured portal host and asked for its path.
    let seen = lab.edge.seen();
    assert_eq!(seen.len(), 4);
    for seen in &seen {
        assert_eq!(seen.device_id.as_deref(), Some(DEVICE_ID));
        assert_eq!(seen.target, format!("{PORTAL_HOST}:443"));
        assert_eq!(seen.outcome, Outcome::Tunnelled);
    }
    let requests = lab.portal.requests();
    assert_eq!(requests.len(), 4);
    for request in &requests {
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/");
        assert_eq!(request.host, format!("{PORTAL_HOST}:443"));
    }
    assert!(drain(&mut received).is_empty(), "a good request is silent");
}

#[tokio::test]
async fn a_portal_error_status_is_reported_and_no_file_is_written() {
    let lab = Lab::start(spec()).await;
    let (portal, session, events, _received, info) = pair(&lab).await;
    let output = lab.dir().join("never.html");
    for status in [404, 500] {
        lab.portal.set_status(status);
        let result = portal.get(&session, &info, Some(&output), &events).await;
        assert!(
            matches!(result, Err(Error::PortalDenied(code)) if code == status),
            "{result:?}"
        );
        assert!(!output.exists());
    }
}

#[tokio::test]
async fn the_edge_refusals_the_agent_maps_are_reported_and_never_reach_the_portal() {
    let lab = Lab::start(spec()).await;
    let (portal, session, events, mut received, info) = pair(&lab).await;
    after_pairing(&mut received);
    lab.edge.script([
        Refusal::Status(403),
        Refusal::AssuranceRequired,
        Refusal::SessionInvalid,
        Refusal::Status(503),
        Refusal::Status(407),
    ]);

    let result = portal.get(&session, &info, None, &events).await;
    assert!(matches!(result, Err(Error::EdgeDenied(403))), "{result:?}");
    assert!(matches!(
        drain(&mut received).as_slice(),
        [PortalEvent::Denied { status: 403 }]
    ));

    let result = portal.get(&session, &info, None, &events).await;
    assert!(
        matches!(result, Err(Error::AssuranceRequired)),
        "{result:?}"
    );
    let reported = drain(&mut received);
    let [PortalEvent::AssuranceRequired { confirmation_uri }] = reported.as_slice() else {
        panic!("expected the confirmation request, got {reported:?}");
    };
    assert_eq!(confirmation_uri, portal.confirmation_uri());

    let result = portal.get(&session, &info, None, &events).await;
    assert!(matches!(result, Err(Error::SessionInvalid)), "{result:?}");
    assert!(matches!(
        drain(&mut received).as_slice(),
        [PortalEvent::SessionInvalid]
    ));

    for status in [503, 407] {
        let result = portal.get(&session, &info, None, &events).await;
        assert!(
            matches!(result, Err(Error::EdgeDenied(code)) if code == status),
            "{result:?}"
        );
        assert!(matches!(
            drain(&mut received).as_slice(),
            [PortalEvent::Denied { status: code }] if *code == status
        ));
    }
    assert_eq!(lab.portal.connections(), 0, "no refusal reached the portal");
    assert_eq!(lab.edge.seen().len(), 5);

    // The script is spent: the same session works again, so the refusals
    // above were the Edge's answers and not a broken setup.
    let status = portal.get(&session, &info, None, &events).await.unwrap();
    assert_eq!(status.as_u16(), 200);
    assert_eq!(lab.portal.connections(), 1);
}

#[tokio::test]
async fn a_device_certificate_from_another_ca_is_refused_by_the_edge() {
    let mut spec = spec();
    spec.rogue_device = true;
    let lab = Lab::start(spec).await;
    let (portal, session, events, mut received, info) = pair(&lab).await;
    after_pairing(&mut received);

    let result = portal.get(&session, &info, None, &events).await;
    // TLS 1.3 lets the client finish its handshake before the server
    // rejects the certificate, so the agent sees either the failed
    // handshake or the closed connection without a CONNECT answer.
    assert!(
        matches!(result, Err(Error::EdgeConnect | Error::EdgeResponse)),
        "{result:?}"
    );
    wait::until("the Edge to count the refused handshake", || {
        lab.edge.failed_handshakes() == 1
    })
    .await;
    assert_eq!(lab.edge.handshakes(), 0);
    assert!(lab.edge.seen().is_empty(), "no request was read");
    assert_eq!(lab.portal.connections(), 0);
    assert!(drain(&mut received).is_empty());
}

#[tokio::test]
async fn an_edge_that_does_not_speak_the_agent_alpn_is_refused_by_the_agent() {
    // No overlap: the Edge aborts the handshake.
    let mut other = spec();
    other.edge_alpn = b"not-the-sinete-edge".to_vec();
    // No ALPN at all: the handshake completes and the agent must still
    // refuse to send the bearer token.
    let mut none = spec();
    none.edge_alpn = Vec::new();
    assert_ne!(EDGE_ALPN, b"not-the-sinete-edge");

    for (spec, handshakes) in [(other, 0), (none, 1)] {
        let lab = Lab::start(spec).await;
        let (portal, session, events, _received, info) = pair(&lab).await;
        let result = portal.get(&session, &info, None, &events).await;
        assert!(matches!(result, Err(Error::EdgeConnect)), "{result:?}");
        wait::until("the Edge to see the connection end", || {
            lab.edge.handshakes() + lab.edge.failed_handshakes() == 1
        })
        .await;
        assert_eq!(lab.edge.handshakes(), handshakes);
        assert!(
            lab.edge.seen().is_empty(),
            "the agent sent a request over a connection without its ALPN"
        );
        assert_eq!(lab.portal.connections(), 0);
    }
}

/// Pairs, lets `change` alter what the Edge accepts, then asks for the
/// portal: the Edge says the session is invalid and the portal sees
/// nothing.
async fn session_refused_after(register_tokens: bool, change: impl FnOnce(&Tokens)) {
    let mut spec = spec();
    spec.register_tokens = register_tokens;
    let lab = Lab::start(spec).await;
    let (portal, session, events, mut received, info) = pair(&lab).await;
    after_pairing(&mut received);
    change(&lab.tokens);

    let result = portal.get(&session, &info, None, &events).await;
    assert!(matches!(result, Err(Error::SessionInvalid)), "{result:?}");
    assert!(matches!(
        drain(&mut received).as_slice(),
        [PortalEvent::SessionInvalid]
    ));
    let seen = lab.edge.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].outcome, Outcome::BadToken);
    assert_eq!(lab.portal.connections(), 0);
}

#[tokio::test]
async fn a_token_the_edge_does_not_know_is_a_session_invalid() {
    session_refused_after(false, |_| {}).await;
}

#[tokio::test]
async fn a_token_that_expired_at_the_edge_is_a_session_invalid() {
    session_refused_after(true, Tokens::expire_all).await;
}

#[tokio::test]
async fn a_token_the_edge_revoked_is_a_session_invalid() {
    session_refused_after(true, Tokens::revoke_all).await;
}

#[tokio::test]
async fn an_expired_session_is_reported_without_contacting_the_edge() {
    let mut spec = spec();
    spec.session_ttl = Duration::from_secs(3);
    let lab = Lab::start(spec).await;
    let (portal, session, events, mut received, info) = pair(&lab).await;
    after_pairing(&mut received);

    tokio::time::sleep_until(session.expires_at()).await;
    assert!(session.is_expired());
    let result = portal.get(&session, &info, None, &events).await;
    assert!(matches!(result, Err(Error::Expired)), "{result:?}");
    assert!(matches!(
        drain(&mut received).as_slice(),
        [PortalEvent::SessionExpired]
    ));
    assert!(lab.edge.seen().is_empty());
    assert_eq!(lab.edge.handshakes(), 0);
    assert_eq!(lab.portal.connections(), 0);
}

#[tokio::test]
async fn the_token_and_the_verifier_appear_in_no_debug_output_event_error_or_log() {
    let logs = logs::capture();
    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (events, mut received) = mpsc::unbounded_channel();
    let mut shown = vec![format!("{portal:#?}")];

    let pairing = portal.start_pairing(&events).await.unwrap();
    shown.push(format!("{pairing:?}{pairing:#?}"));
    let session = pairing.complete(&events).await.unwrap();
    shown.push(format!("{session:?}{session:#?}"));
    let info = the_portal(&portal, &session).await;

    let output = lab.dir().join("page.html");
    lab.edge
        .script([Refusal::AssuranceRequired, Refusal::SessionInvalid]);
    let mut errors = Vec::new();
    for output in [None, None, Some(output.as_path()), Some(output.as_path())] {
        errors.push(portal.get(&session, &info, output, &events).await);
    }
    // The first two were refused, the third wrote the page, the fourth
    // refused to overwrite it.
    assert!(matches!(errors[0], Err(Error::AssuranceRequired)));
    assert!(matches!(errors[1], Err(Error::SessionInvalid)));
    assert!(errors[2].is_ok());
    assert!(matches!(errors[3], Err(Error::Output)));
    for result in &errors {
        shown.push(format!("{result:?}"));
        if let Err(error) = result {
            shown.push(format!("{error} {error:?}"));
        }
    }
    for event in drain(&mut received) {
        shown.push(format!("{event:?}{event:#?}"));
    }
    shown.push(format!("{:?}{:?}", lab.edge.seen(), lab.portal.requests()));

    let shown = shown.join("\n");
    let secrets = lab.secrets();
    assert!(secrets.len() >= 2, "the token and the verifier exist");
    assert!(
        secrets
            .iter()
            .any(|secret| secret.starts_with(TOKEN_PREFIX))
    );
    secrets::assert_absent("a Debug, Display or event text", &shown, &secrets);
    secrets::assert_absent("the captured log lines", &logs.text(), &secrets);
    let page = fs::read_to_string(&output).unwrap();
    secrets::assert_absent("the page the portal served", &page, &secrets);
}
