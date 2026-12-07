//! The agent's first run with no `agent.toml`: the person's only input is
//! the Sinete's address. Discovery, the key file, the pairing request, the
//! portal list and the new error and event cases, against the test kit's
//! fixture Sinete on loopback.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::fs;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{engine, handler, login, open_portal, spec, the_portal};
use sinete_agent::ipc::protocol::{ErrorCode, Request, Response};
use sinete_agent::portal::{Availability, Error, Portal, PortalEvent, PortalInfo};
use sinete_agent::service::Handler;
use sinete_agent_testkit::{
    console::{Discovery, PortalEntry},
    edge::Refusal,
    lab::{Lab, closed_origin},
    logs, secrets, wait,
};
use tokio::sync::mpsc;

fn events() -> (
    mpsc::UnboundedSender<PortalEvent>,
    mpsc::UnboundedReceiver<PortalEvent>,
) {
    mpsc::unbounded_channel()
}

fn drain(received: &mut mpsc::UnboundedReceiver<PortalEvent>) -> Vec<PortalEvent> {
    let mut all = Vec::new();
    while let Ok(event) = received.try_recv() {
        all.push(event);
    }
    all
}

/// The base64 body of the key file, without the PEM lines.
fn key_body(lab: &Lab) -> String {
    fs::read_to_string(lab.sinete_dir().join("device-key.pem"))
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect()
}

#[tokio::test]
async fn first_run_needs_only_the_address() {
    let lab = Lab::start(spec()).await;
    assert!(!lab.data_dir().exists());
    // What the person types, and nothing else but a place for the state.
    let portal = Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap();
    assert_eq!(portal.address(), lab.address());
    assert!(!portal.is_paired());

    let (sink, mut received) = events();
    let pairing = portal.start_pairing(&sink).await.unwrap();
    assert_eq!(lab.console.discovery_requests(), 1);
    let session = pairing.complete(&sink).await.unwrap();
    assert!(portal.is_paired());
    assert!(!session.device_id().is_empty());
    let shown = drain(&mut received);
    assert!(matches!(shown[0], PortalEvent::PairingCode(_)), "{shown:?}");
    assert!(
        matches!(shown[1], PortalEvent::SessionOpened { .. }),
        "{shown:?}"
    );

    let info = the_portal(&portal, &session).await;
    let status = portal.get(&session, &info, None, &sink).await.unwrap();
    assert_eq!(status.as_u16(), 200);

    // The Sinete's folder holds the three things the agent keeps.
    let mut names = fs::read_dir(lab.sinete_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["device-cert.pem", "device-key.pem", "site.json"]);
    // The certificate the Sinete returned is the one the agent keeps.
    let certificates = lab.console.certificates();
    assert_eq!(certificates.len(), 1);
    assert_eq!(
        fs::read_to_string(lab.sinete_dir().join("device-cert.pem")).unwrap(),
        certificates[0]
    );
    assert_eq!(lab.edge.seen().len(), 1);
    assert_eq!(lab.portal.connections(), 1);
}

#[tokio::test]
async fn wrong_address_not_a_sinete_and_no_network_are_told_apart() {
    let lab = Lab::start(spec()).await;
    let (sink, _received) = events();
    let try_address = |address: &str| Portal::open(address, lab.data_dir(), Some(lab.extra_ca()));

    // Nothing listens there.
    let closed = closed_origin().await;
    let portal = try_address(&closed).unwrap();
    assert!(matches!(
        portal.start_pairing(&sink).await,
        Err(Error::NoNetwork)
    ));

    // It answers, but not as a Sinete.
    for discovery in [
        Discovery::Status(404),
        Discovery::Document(serde_json::json!({"hello": "world"})),
        Discovery::Document(serde_json::json!([])),
    ] {
        lab.console.set_discovery(discovery);
        let portal = try_address(lab.address()).unwrap();
        assert!(matches!(
            portal.start_pairing(&sink).await,
            Err(Error::NotASinete)
        ));
    }
    assert!(lab.console.starts().is_empty(), "no pairing was started");
    assert!(!lab.data_dir().exists(), "nothing was stored");

    // Addresses the agent does not even try.
    for bad in [
        "",
        "http://sinete.example.test",
        "sinete.example.test/x",
        "a b",
    ] {
        assert!(matches!(try_address(bad), Err(Error::Address)), "{bad:?}");
    }
}

#[tokio::test]
async fn discovery_over_http_is_refused() {
    let lab = Lab::start(spec()).await;
    let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", plain.local_addr().unwrap());
    let refused = Portal::open(&address, lab.data_dir(), Some(lab.extra_ca()));
    assert!(matches!(refused, Err(Error::Address)));
    // Nothing connected to the plain port, then or ever.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), plain.accept())
            .await
            .is_err()
    );

    // A Sinete that redirects its discovery path, even to itself over
    // HTTPS, is not followed.
    lab.console.set_discovery(Discovery::Redirect(format!(
        "{}/.well-known/sinete",
        lab.console.origin()
    )));
    let portal = Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap();
    let (sink, _received) = events();
    assert!(matches!(
        portal.start_pairing(&sink).await,
        Err(Error::NotASinete)
    ));
    assert_eq!(lab.console.discovery_requests(), 1);
    assert!(lab.console.starts().is_empty());
}

#[tokio::test]
async fn discovery_naming_another_host_is_refused() {
    let lab = Lab::start(spec()).await;
    let proper = lab.console.document();
    let edge = proper["edge_address"].as_str().unwrap().to_owned();
    let port = edge.rsplit_once(':').unwrap().1;
    let mutate = |key: &str, value: &str| {
        let mut document = proper.clone();
        document[key] = serde_json::Value::String(value.to_owned());
        document
    };
    let cases = [
        // The Edge on another host.
        mutate("edge_address", &format!("edge.example.test:{port}")),
        mutate("edge_address", &format!("127.0.0.2:{port}")),
        // Paths that leave the origin.
        mutate(
            "pairing_start",
            "https://evil.example.test/agent/pair/start",
        ),
        mutate("pairing_start", "//evil.example.test/agent/pair/start"),
        mutate(
            "pairing_token",
            "https://evil.example.test/agent/pair/token",
        ),
        mutate("pairing_token", "agent/pair/token"),
        // A portal that is not on HTTPS.
        mutate("portal_url", "http://portal.example.test/"),
        // Something that is not a CA bundle.
        mutate("edge_ca", "not a certificate"),
    ];
    let (sink, _received) = events();
    for document in cases {
        lab.console
            .set_discovery(Discovery::Document(document.clone()));
        let portal = Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap();
        assert!(
            matches!(portal.start_pairing(&sink).await, Err(Error::NotASinete)),
            "{document}"
        );
    }
    assert!(lab.console.starts().is_empty(), "no pairing was started");
    assert!(!lab.data_dir().exists());
    // The proper document still works, so the refusals were about the text.
    lab.console.set_discovery(Discovery::Normal);
    let portal = Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap();
    assert!(portal.start_pairing(&sink).await.is_ok());
}

#[tokio::test]
async fn extra_ca_is_not_read_unless_given() {
    // The system's roots do not know the lab's CA: without `extra_ca`, which
    // the desktop app never passes, the Sinete cannot be reached.
    let lab = Lab::start(spec()).await;
    let portal = Portal::open(lab.address(), lab.data_dir(), None).unwrap();
    let (sink, _received) = events();
    let result = portal.start_pairing(&sink).await;
    assert!(
        matches!(result, Err(Error::NoNetwork | Error::NotASinete)),
        "{result:?}"
    );
    assert_eq!(lab.console.discovery_requests(), 0, "no request completed");
    assert!(lab.console.starts().is_empty());
}

#[tokio::test]
async fn pairing_request_carries_no_private_key() {
    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (sink, _received) = events();
    let pairing = portal.start_pairing(&sink).await.unwrap();
    pairing.complete(&sink).await.unwrap();

    let starts = lab.console.starts();
    assert_eq!(starts.len(), 1);
    let body = starts[0].to_string();
    // The private key, in any form it is kept in.
    let private = key_body(&lab);
    assert!(!private.is_empty());
    assert!(!body.contains(&private), "the key body is in the request");
    for chunk in private.as_bytes().chunks(48) {
        assert!(!body.contains(std::str::from_utf8(chunk).unwrap()));
    }
    assert!(!body.contains("PRIVATE KEY"), "{body}");
    // The PKCS#8 header that starts every key of this kind, in base64.
    assert!(!body.contains(concat!("MIG", "HAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0w")));
    let der = STANDARD
        .decode(starts[0]["public_key"].as_str().unwrap())
        .unwrap();
    assert_eq!(der.len(), 91, "a P-256 SubjectPublicKeyInfo");
    assert_eq!(der[..2], [0x30, 0x59]);
    // Only what the person compares on the approval page, and the code
    // challenge: a public key, a name, a system.
    let mut keys = starts[0]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    keys.sort();
    assert_eq!(keys, ["challenge", "device_name", "os", "public_key"]);
    assert_eq!(starts[0]["os"], std::env::consts::OS);
    assert!(
        !starts[0]["device_name"].as_str().unwrap().is_empty(),
        "{body}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn the_stored_files_are_closed_to_other_users() {
    use std::os::unix::fs::PermissionsExt;

    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (sink, _received) = events();
    portal
        .start_pairing(&sink)
        .await
        .unwrap()
        .complete(&sink)
        .await
        .unwrap();
    let mode = |path: &std::path::Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&lab.sinete_dir()), 0o700);
    for name in ["device-key.pem", "device-cert.pem", "site.json"] {
        assert_eq!(mode(&lab.sinete_dir().join(name)), 0o600, "{name}");
    }
}

#[tokio::test]
async fn second_run_uses_the_stored_settings_without_refetching() {
    let lab = Lab::start(spec()).await;
    let first_key = {
        let portal = engine(&lab);
        let (sink, _received) = events();
        let pairing = portal.start_pairing(&sink).await.unwrap();
        pairing.complete(&sink).await.unwrap();
        key_body(&lab)
    };
    assert_eq!(lab.console.discovery_requests(), 1);

    // A new process: the engine is built again from the same folder.
    let portal = engine(&lab);
    assert!(
        portal.is_paired(),
        "the settings and certificate are stored"
    );
    let (sink, _received) = events();
    let pairing = portal.start_pairing(&sink).await.unwrap();
    let session = pairing.complete(&sink).await.unwrap();
    assert_eq!(
        lab.console.discovery_requests(),
        1,
        "the stored settings were used"
    );
    // The same key is the same device: nothing new was generated.
    assert_eq!(key_body(&lab), first_key);
    let starts = lab.console.starts();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0]["public_key"], starts[1]["public_key"]);
    let info = the_portal(&portal, &session).await;
    assert_eq!(
        portal
            .get(&session, &info, None, &sink)
            .await
            .unwrap()
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn changed_edge_ca_asks_to_pair_again() {
    let lab = Lab::start(spec()).await;
    {
        let portal = engine(&lab);
        let (sink, _received) = events();
        portal
            .start_pairing(&sink)
            .await
            .unwrap()
            .complete(&sink)
            .await
            .unwrap();
    }
    // The Sinete moved to another CA for its Edge: what the agent stored
    // names a CA that no longer signs what the Edge presents.
    let site = lab.sinete_dir().join("site.json");
    let mut stored: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&site).unwrap()).unwrap();
    stored["edge_ca"] = serde_json::Value::String(lab.pki.other_portal_ca_pem().to_owned());
    fs::write(&site, stored.to_string()).unwrap();

    let portal = engine(&lab);
    let (sink, mut received) = events();
    let pairing = portal.start_pairing(&sink).await.unwrap();
    let session = pairing.complete(&sink).await.unwrap();
    let info = the_portal(&portal, &session).await;
    drain(&mut received);
    let result = portal.get(&session, &info, None, &sink).await;
    assert!(matches!(result, Err(Error::SecurityChanged)), "{result:?}");
    let shown = drain(&mut received);
    assert!(
        matches!(shown.as_slice(), [PortalEvent::SecurityChanged]),
        "{shown:?}"
    );
    assert_eq!(lab.edge.seen().len(), 0, "no request reached the Edge");
    assert!(!site.exists(), "the stale settings were dropped");

    // Pairing again fetches the settings anew, and then it works.
    let fetched = lab.console.discovery_requests();
    let pairing = portal.start_pairing(&sink).await.unwrap();
    assert_eq!(lab.console.discovery_requests(), fetched + 1);
    let session = pairing.complete(&sink).await.unwrap();
    assert!(site.exists());
    let info = the_portal(&portal, &session).await;
    assert_eq!(
        portal
            .get(&session, &info, None, &sink)
            .await
            .unwrap()
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn device_not_released_is_its_own_event() {
    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (sink, mut received) = events();
    let session = portal
        .start_pairing(&sink)
        .await
        .unwrap()
        .complete(&sink)
        .await
        .unwrap();
    let info = the_portal(&portal, &session).await;
    drain(&mut received);

    lab.edge.script([Refusal::DeviceNotReleased]);
    let result = portal.get(&session, &info, None, &sink).await;
    assert!(
        matches!(result, Err(Error::DeviceNotReleased)),
        "{result:?}"
    );
    let shown = drain(&mut received);
    assert!(
        matches!(shown.as_slice(), [PortalEvent::DeviceNotReleased]),
        "neither a denial nor an invalid session: {shown:?}"
    );
    // The same session works once the administrator released the computer.
    assert_eq!(
        portal
            .get(&session, &info, None, &sink)
            .await
            .unwrap()
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn one_portal_opens_directly_several_ask() {
    let lab = Lab::start(spec()).await;
    lab.console.set_portals(vec![
        PortalEntry::fake("a", "Portal A"),
        PortalEntry::fake("b", "Portal B"),
    ]);
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    let availability = handler.availability().borrow().clone();
    let Some(Availability::Portals(portals)) = availability else {
        panic!("expected the portals, got {availability:?}");
    };
    assert_eq!(
        portals.iter().map(PortalInfo::name).collect::<Vec<_>>(),
        ["Portal A", "Portal B"]
    );

    // With several, the person picks first.
    let Response::Error(asked) = handler.handle(Request::OpenPortal).await else {
        panic!("expected a question, not an open portal");
    };
    assert_eq!(asked.code, ErrorCode::BadRequest);
    assert!(!handler.select_portal("c"), "not one of the portals");
    assert!(handler.select_portal("b"));
    open_portal(&handler).await;
    lab.browser.started().await;

    // With exactly one, there is nothing to ask.
    let lone = Lab::start(spec()).await;
    let (handler, mut received) = common::handler(&lone);
    login(&handler, &mut received).await;
    let Some(Availability::Portals(portals)) = handler.availability().borrow().clone() else {
        panic!("expected one portal");
    };
    assert_eq!(portals.len(), 1);
    open_portal(&handler).await;
}

#[tokio::test]
async fn waiting_for_an_administrator_checks_again_until_a_portal_appears() {
    let lab = Lab::start(spec()).await;
    lab.console.set_released(false);
    let portal = engine(&lab).with_recheck_interval(Duration::from_millis(50));
    let (sink, mut received) = events();
    let session = portal
        .start_pairing(&sink)
        .await
        .unwrap()
        .complete(&sink)
        .await
        .unwrap();
    drain(&mut received);

    // The computer is released, but no rule names the person yet; later one
    // does.
    let console = &lab.console;
    let release = async {
        wait::until("the first checks", || console.portals_requests() >= 2).await;
        console.set_released(true);
        console.set_portals(Vec::new());
        wait::until("the second kind of answer", || {
            console.portals_requests() >= 4
        })
        .await;
        console.set_portals(vec![PortalEntry::fake("a", "Portal A")]);
    };
    let (portals, ()) = tokio::join!(
        async { wait::bounded("the portals", portal.wait_for_portals(&session, &sink)).await },
        release
    );
    let portals = portals.unwrap();
    assert_eq!(portals.len(), 1);
    assert_eq!(portals[0].name(), "Portal A");
    let shown = drain(&mut received);
    let kinds = shown
        .iter()
        .map(|event| match event {
            PortalEvent::DeviceNotReleased => "not released",
            PortalEvent::NoPortals => "no portals",
            PortalEvent::Portals(_) => "portals",
            other => panic!("unexpected {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(kinds.first(), Some(&"not released"), "{kinds:?}");
    assert!(kinds.contains(&"no portals"), "{kinds:?}");
    assert_eq!(kinds.last(), Some(&"portals"), "{kinds:?}");
    assert_eq!(
        kinds.iter().filter(|kind| **kind == "portals").count(),
        1,
        "it stops at the first list"
    );
}

#[tokio::test]
async fn the_authorities_of_a_portal_reach_the_agent() {
    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (sink, _received) = events();
    let session = portal
        .start_pairing(&sink)
        .await
        .unwrap()
        .complete(&sink)
        .await
        .unwrap();
    let mut entry = PortalEntry::fake("a", "Portal A");
    entry.authorities.extend([
        "login.portal.test:443".to_owned(),
        "captcha.third.test:443".to_owned(),
    ]);
    let sent = entry.authorities.clone();
    lab.console.set_portals(vec![entry]);
    let Availability::Portals(portals) = portal.portals(&session, &sink).await.unwrap() else {
        panic!("expected the portals");
    };
    assert_eq!(portals[0].authorities(), sent);
    assert_eq!(sent.len(), 3);

    // A malformed authority makes the whole list invalid.
    let mut bad = PortalEntry::fake("a", "Portal A");
    bad.authorities.push("login.portal.test:8443".to_owned());
    lab.console.set_portals(vec![bad]);
    assert!(matches!(
        portal.portals(&session, &sink).await,
        Err(Error::PairResponse)
    ));
}

#[tokio::test]
async fn the_portal_list_refuses_a_session_the_sinete_does_not_know() {
    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (sink, mut received) = events();
    let session = portal
        .start_pairing(&sink)
        .await
        .unwrap()
        .complete(&sink)
        .await
        .unwrap();
    drain(&mut received);
    lab.console.set_portals_refused(true);
    let result = portal.portals(&session, &sink).await;
    assert!(matches!(result, Err(Error::SessionInvalid)), "{result:?}");
    assert!(matches!(
        drain(&mut received).as_slice(),
        [PortalEvent::SessionInvalid]
    ));
    lab.console.set_portals_refused(false);
    assert!(matches!(
        portal.portals(&session, &sink).await,
        Ok(Availability::Portals(_))
    ));
}

#[tokio::test]
async fn agent_debug_and_logs_hold_no_key_token_or_password() {
    let logs = logs::capture();
    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (sink, mut received) = events();
    let mut shown = vec![format!("{portal:?}{portal:#?}")];
    let pairing = portal.start_pairing(&sink).await.unwrap();
    shown.push(format!("{pairing:?}{pairing:#?}"));
    let session = pairing.complete(&sink).await.unwrap();
    shown.push(format!("{session:?}{session:#?}"));
    let availability = portal.portals(&session, &sink).await.unwrap();
    shown.push(format!("{availability:?}"));
    let info = the_portal(&portal, &session).await;
    shown.push(format!("{info:?}"));
    lab.edge.script([Refusal::DeviceNotReleased]);
    let refused = portal.get(&session, &info, None, &sink).await;
    shown.push(format!("{refused:?}"));
    let got = portal.get(&session, &info, None, &sink).await;
    shown.push(format!("{got:?}"));
    for event in drain(&mut received) {
        shown.push(format!("{event:?}{event:#?}"));
    }
    shown.push(format!("{:?}{:?}", lab.console.starts(), lab.edge.seen()));

    let mut all = lab.secrets();
    // The token, the verifier, and every line of the key file.
    assert!(all.len() >= 4, "the key body is among the secrets");
    all.sort();
    all.dedup();
    let shown = shown.join("\n");
    secrets::assert_absent("a Debug text, an event or an error", &shown, &all);
    secrets::assert_absent("the captured log lines", &logs.text(), &all);
    // The key file is the one place it is.
    assert!(
        fs::read_to_string(lab.sinete_dir().join("device-key.pem"))
            .unwrap()
            .contains(&key_body(&lab)[..40])
    );
}
