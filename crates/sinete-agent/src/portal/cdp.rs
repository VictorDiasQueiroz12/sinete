//! The control channel to the isolated browser: just enough of the Chrome
//! `DevTools` Protocol, over the browser's `--remote-debugging-pipe`, to
//! answer the loopback proxy's password challenge so that the person never
//! sees or types it.
//!
//! The pipe is private to the agent and the browser: no port is opened, so
//! no other process or user can reach it. Messages are JSON texts, each
//! ended by a NUL byte, in both directions.
//!
//! What the agent does on the pipe, and nothing else:
//!
//! 1. `Target.setAutoAttach` on the browser, with flattened sessions and
//!    `waitForDebuggerOnStart`: every page (and, below it, every frame and
//!    worker) is attached and held until the agent has set it up.
//! 2. For each attached target: `Fetch.enable` with `handleAuthRequests`,
//!    `Target.setAutoAttach` again (for what the target starts), and
//!    `Runtime.runIfWaitingForDebugger` to let it go. The browser is
//!    started on `about:blank`; the first page is navigated to the portal
//!    only after its `Fetch.enable` was answered, so that not even the
//!    first request can reach the proxy without the agent listening.
//! 3. `Fetch.requestPaused` (every request is paused while `Fetch` is
//!    on): `Fetch.continueRequest`, unchanged.
//! 4. `Fetch.authRequired`: if the challenge comes from the proxy the
//!    agent started, with the Basic scheme, `Fetch.continueWithAuth` with
//!    the proxy credential. A challenge from anywhere else gets none.
//!
//! The credential is written in exactly one place, [`Control::answer`],
//! into a buffer that is zeroized when dropped. It is never put in an
//! event, a log line or `Debug` output, and none of the types here derive
//! `Debug`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{self, Instant};
use url::Url;
use zeroize::Zeroizing;

use super::Error;
use super::browser::PROXY_USER;

/// The longest message read from the browser. It only sends the events
/// asked for, which are small.
const MAX_MESSAGE: usize = 8 * 1024 * 1024;

static NULL: Value = Value::Null;

/// What the agent starts the browser on, and what the first page shows
/// until the control channel has navigated it to the portal.
pub(super) const BLANK_PAGE: &str = "about:blank";

/// The loopback proxy the browser was told to use, and the credential it
/// asks for.
pub(super) struct Proxy<'a> {
    /// Where the proxy listens.
    pub(super) address: SocketAddr,
    /// The proxy password. Its user name is [`PROXY_USER`].
    pub(super) password: &'a SecretString,
}

/// Drives the browser over the pipe until something goes wrong, and says
/// what.
///
/// `from_browser` and `to_browser` are the browser's `--remote-debugging-pipe`
/// ends. The first page is navigated to `url`; if that is not done within
/// `setup`, or the browser answers a step of the setup with an error, this
/// returns [`Error::Browser`].
///
/// The end of the pipe is not an error: it means the browser is going away,
/// and the caller learns that from the process. This then waits forever.
pub(super) async fn drive<R, W>(
    from_browser: R,
    to_browser: W,
    proxy: Proxy<'_>,
    url: &Url,
    setup: Duration,
) -> Error
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut control = Control {
        reader: BufReader::new(from_browser),
        writer: to_browser,
        buffer: Vec::new(),
        next_id: 0,
        proxy_origin: format!("http://{}", proxy.address),
        password: proxy.password,
        url,
        required: HashSet::new(),
        first_page: None,
        navigating: None,
        setup_done: false,
    };
    match control.run(Instant::now() + setup).await {
        Ok(()) => std::future::pending().await,
        Err(error) => error,
    }
}

/// A message from the browser. Only the fields the agent reads.
#[derive(Deserialize)]
struct Incoming {
    id: Option<u64>,
    method: Option<String>,
    #[serde(rename = "sessionId")]
    session: Option<String>,
    params: Option<Value>,
    error: Option<Value>,
}

/// A command to the browser.
#[derive(Serialize)]
struct Command<'a, P: Serialize> {
    id: u64,
    method: &'a str,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    session: Option<&'a str>,
    params: P,
}

#[derive(Serialize)]
struct NoParams {}

#[derive(Serialize)]
struct SetAutoAttach {
    #[serde(rename = "autoAttach")]
    auto_attach: bool,
    #[serde(rename = "waitForDebuggerOnStart")]
    wait_for_debugger_on_start: bool,
    flatten: bool,
}

const AUTO_ATTACH: SetAutoAttach = SetAutoAttach {
    auto_attach: true,
    wait_for_debugger_on_start: true,
    flatten: true,
};

#[derive(Serialize)]
struct FetchEnable {
    #[serde(rename = "handleAuthRequests")]
    handle_auth_requests: bool,
    patterns: [Pattern; 1],
}

#[derive(Serialize)]
struct Pattern {
    #[serde(rename = "urlPattern")]
    url_pattern: &'static str,
}

#[derive(Serialize)]
struct Navigate<'a> {
    url: &'a str,
}

#[derive(Serialize)]
struct ContinueRequest<'a> {
    #[serde(rename = "requestId")]
    request: &'a str,
}

#[derive(Serialize)]
struct ContinueWithAuth<'a> {
    #[serde(rename = "requestId")]
    request: &'a str,
    #[serde(rename = "authChallengeResponse")]
    response: AuthResponse<'a>,
}

#[derive(Serialize)]
struct AuthResponse<'a> {
    response: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

struct Control<'a, R, W> {
    reader: BufReader<R>,
    writer: W,
    /// Bytes of the message being read; kept between reads so that a read
    /// that is cancelled loses nothing.
    buffer: Vec<u8>,
    next_id: u64,
    /// `http://127.0.0.1:<port>`, how the browser names the proxy in a
    /// challenge.
    proxy_origin: String,
    password: &'a SecretString,
    url: &'a Url,
    /// Commands whose failure ends the session: without them the browser
    /// could reach the proxy with nobody to answer.
    required: HashSet<u64>,
    /// The first page's session and the id of its `Fetch.enable`, until
    /// that is answered and the page is navigated.
    first_page: Option<(String, u64)>,
    /// The id of the navigation to the portal, until it is answered.
    navigating: Option<u64>,
    /// The navigation to the portal was accepted: the setup is over.
    setup_done: bool,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Control<'_, R, W> {
    async fn run(&mut self, deadline: Instant) -> Result<(), Error> {
        let id = self
            .send(None, "Target.setAutoAttach", &AUTO_ATTACH)
            .await?;
        self.required.insert(id);
        loop {
            let message = if self.setup_done {
                self.read().await?
            } else {
                time::timeout_at(deadline, self.read())
                    .await
                    .map_err(|_| Error::Browser)??
            };
            let Some(message) = message else {
                return Ok(());
            };
            self.handle(&message).await?;
        }
    }

    async fn handle(&mut self, message: &Incoming) -> Result<(), Error> {
        let session = message.session.as_deref();
        let params = message.params.as_ref().unwrap_or(&NULL);
        match (message.method.as_deref(), message.id) {
            (Some("Target.attachedToTarget"), _) => self.attached(params).await,
            (Some("Fetch.requestPaused"), _) => {
                if let (Some(session), Some(request)) = (session, params["requestId"].as_str()) {
                    self.send(
                        Some(session),
                        "Fetch.continueRequest",
                        &ContinueRequest { request },
                    )
                    .await?;
                }
                Ok(())
            }
            (Some("Fetch.authRequired"), _) => {
                if let (Some(session), Some(request)) = (session, params["requestId"].as_str()) {
                    self.answer(session, request, &params["authChallenge"])
                        .await?;
                }
                Ok(())
            }
            (Some(_), _) => Ok(()),
            (None, Some(id)) => self.replied(id, message.error.is_some()).await,
            (None, None) => Ok(()),
        }
    }

    /// A target was attached: turn the `Fetch` domain on for it before it
    /// runs, and keep following what it starts.
    async fn attached(&mut self, params: &Value) -> Result<(), Error> {
        let Some(session) = params["sessionId"].as_str() else {
            return Ok(());
        };
        let fetch = FetchEnable {
            handle_auth_requests: true,
            patterns: [Pattern { url_pattern: "*" }],
        };
        let enable = self.send(Some(session), "Fetch.enable", &fetch).await?;
        self.send(Some(session), "Target.setAutoAttach", &AUTO_ATTACH)
            .await?;
        if params["waitingForDebugger"].as_bool() == Some(true) {
            self.send(
                Some(session),
                "Runtime.runIfWaitingForDebugger",
                &NoParams {},
            )
            .await?;
        }
        if self.first_page.is_none()
            && !self.setup_done
            && params["targetInfo"]["type"].as_str() == Some("page")
        {
            self.required.insert(enable);
            self.first_page = Some((session.to_owned(), enable));
        }
        Ok(())
    }

    /// The browser answered command `id`.
    async fn replied(&mut self, id: u64, failed: bool) -> Result<(), Error> {
        if self.required.remove(&id) && failed {
            return Err(Error::Browser);
        }
        if self.first_page.as_ref().is_some_and(|page| page.1 == id) {
            if let Some((session, _)) = self.first_page.take() {
                let url = self.url.as_str();
                let navigate = self
                    .send(Some(&session), "Page.navigate", &Navigate { url })
                    .await?;
                self.required.insert(navigate);
                self.navigating = Some(navigate);
            }
        } else if self.navigating == Some(id) {
            self.navigating = None;
            self.setup_done = true;
        }
        Ok(())
    }

    /// Answers a challenge: the credential to the proxy this agent started,
    /// the browser's own handling to any other server, a refusal to a proxy
    /// that is not ours.
    async fn answer(
        &mut self,
        session: &str,
        request: &str,
        challenge: &Value,
    ) -> Result<(), Error> {
        let from_proxy = challenge["source"].as_str() == Some("Proxy");
        let ours = challenge["origin"].as_str() == Some(self.proxy_origin.as_str())
            && challenge["scheme"]
                .as_str()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"));
        let response = match (from_proxy, ours) {
            (true, true) => AuthResponse {
                response: "ProvideCredentials",
                username: Some(PROXY_USER),
                password: Some(self.password.expose_secret()),
            },
            (true, false) => AuthResponse {
                response: "CancelAuth",
                username: None,
                password: None,
            },
            (false, _) => AuthResponse {
                response: "Default",
                username: None,
                password: None,
            },
        };
        self.send(
            Some(session),
            "Fetch.continueWithAuth",
            &ContinueWithAuth { request, response },
        )
        .await?;
        Ok(())
    }

    /// Sends one command and returns its id. The message is built in a
    /// buffer that is zeroized afterwards, because it may hold the
    /// credential.
    async fn send<P: Serialize>(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: &P,
    ) -> Result<u64, Error> {
        self.next_id += 1;
        let id = self.next_id;
        let mut bytes = Zeroizing::new(Vec::new());
        serde_json::to_writer(
            &mut *bytes,
            &Command {
                id,
                method,
                session,
                params,
            },
        )
        .map_err(|_| Error::Browser)?;
        bytes.push(0);
        self.writer
            .write_all(&bytes)
            .await
            .map_err(|_| Error::Browser)?;
        self.writer.flush().await.map_err(|_| Error::Browser)?;
        Ok(id)
    }

    /// The next message, or `None` at the end of the pipe.
    async fn read(&mut self) -> Result<Option<Incoming>, Error> {
        loop {
            let chunk = self.reader.fill_buf().await.map_err(|_| Error::Browser)?;
            if chunk.is_empty() {
                return Ok(None);
            }
            let end = chunk.iter().position(|byte| *byte == 0);
            let take = end.unwrap_or(chunk.len());
            self.buffer.extend_from_slice(&chunk[..take]);
            self.reader.consume(take + usize::from(end.is_some()));
            if self.buffer.len() > MAX_MESSAGE {
                return Err(Error::Browser);
            }
            if end.is_some() {
                let message = std::mem::take(&mut self.buffer);
                // A message that is not one the agent understands is not
                // its business.
                if let Ok(message) = serde_json::from_slice(&message) {
                    return Ok(Some(message));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use serde_json::json;
    use tokio::io::{DuplexStream, duplex};
    use tokio::task::JoinHandle;

    use super::*;
    use crate::portal::pair;

    const PORTAL: &str = "https://portal.example.test/";
    const PATIENCE: Duration = Duration::from_secs(10);

    fn proxy_address() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 41000))
    }

    /// The browser's side of the pipe.
    struct Browser {
        reader: BufReader<DuplexStream>,
        writer: DuplexStream,
        /// Every message the agent sent, as text.
        seen: Vec<String>,
    }

    impl Browser {
        async fn next(&mut self) -> Value {
            let mut bytes = Vec::new();
            time::timeout(PATIENCE, self.reader.read_until(0, &mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(bytes.pop(), Some(0), "a message ends with NUL");
            let text = String::from_utf8(bytes).unwrap();
            let message = serde_json::from_str(&text).unwrap();
            self.seen.push(text);
            message
        }

        async fn send(&mut self, message: Value) {
            let mut bytes = message.to_string().into_bytes();
            bytes.push(0);
            self.writer.write_all(&bytes).await.unwrap();
        }

        async fn answer(&mut self, command: &Value) {
            let id = command["id"].clone();
            self.send(json!({ "id": id, "result": {} })).await;
        }

        async fn refuse(&mut self, command: &Value) {
            let id = command["id"].clone();
            self.send(json!({ "id": id, "error": { "code": -32000, "message": "no" } }))
                .await;
        }

        async fn attach(&mut self, session: &str, kind: &str, waiting: bool) {
            self.send(json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": session,
                    "targetInfo": { "targetId": format!("target-{session}"), "type": kind },
                    "waitingForDebugger": waiting,
                },
            }))
            .await;
        }

        async fn challenge(&mut self, source: &str, origin: &str, scheme: &str) -> Value {
            self.send(json!({
                "method": "Fetch.authRequired",
                "sessionId": "S1",
                "params": {
                    "requestId": "R2",
                    "authChallenge": { "source": source, "origin": origin, "scheme": scheme, "realm": "x" },
                },
            }))
            .await;
            let answer = self.next().await;
            assert_eq!(answer["method"], "Fetch.continueWithAuth");
            assert_eq!(answer["sessionId"], "S1");
            assert_eq!(answer["params"]["requestId"], "R2");
            answer
        }
    }

    fn start(setup: Duration) -> (Browser, JoinHandle<Error>, String) {
        let password = pair::random_secret::<12>().unwrap();
        let secret = password.expose_secret().to_owned();
        let (from_browser, browser_writes) = duplex(1 << 16);
        let (browser_reads, to_browser) = duplex(1 << 16);
        let url = Url::parse(PORTAL).unwrap();
        let driver = tokio::spawn(async move {
            let proxy = Proxy {
                address: proxy_address(),
                password: &password,
            };
            drive(from_browser, to_browser, proxy, &url, setup).await
        });
        let browser = Browser {
            reader: BufReader::new(browser_reads),
            writer: browser_writes,
            seen: Vec::new(),
        };
        (browser, driver, secret)
    }

    /// Runs the setup to the end: the browser has one page, `S1`, and the
    /// agent has navigated it.
    async fn set_up(browser: &mut Browser) {
        let first = browser.next().await;
        assert_eq!(first["method"], "Target.setAutoAttach");
        assert!(first.get("sessionId").is_none(), "{first}");
        assert_eq!(first["params"]["autoAttach"], true);
        assert_eq!(first["params"]["flatten"], true);
        assert_eq!(first["params"]["waitForDebuggerOnStart"], true);
        browser.answer(&first).await;
        browser.attach("S1", "page", false).await;
        let enable = browser.next().await;
        assert_eq!(enable["method"], "Fetch.enable");
        assert_eq!(enable["sessionId"], "S1");
        assert_eq!(enable["params"]["handleAuthRequests"], true);
        assert_eq!(enable["params"]["patterns"][0]["urlPattern"], "*");
        let nested = browser.next().await;
        assert_eq!(nested["method"], "Target.setAutoAttach");
        assert_eq!(nested["sessionId"], "S1");
        // Not navigated before `Fetch` is on for the page.
        browser.answer(&enable).await;
        let navigate = browser.next().await;
        assert_eq!(navigate["method"], "Page.navigate");
        assert_eq!(navigate["sessionId"], "S1");
        assert_eq!(navigate["params"]["url"], PORTAL);
        browser.answer(&navigate).await;
    }

    #[tokio::test]
    async fn the_proxy_challenge_is_answered_with_the_credential_and_nothing_else_is() {
        let (mut browser, driver, secret) = start(PATIENCE);
        set_up(&mut browser).await;

        // Every request is paused until the agent continues it.
        browser
            .send(json!({
                "method": "Fetch.requestPaused",
                "sessionId": "S1",
                "params": { "requestId": "R1" },
            }))
            .await;
        let resumed = browser.next().await;
        assert_eq!(resumed["method"], "Fetch.continueRequest");
        assert_eq!(resumed["params"]["requestId"], "R1");

        // The proxy the agent started, with Basic: the credential.
        let origin = format!("http://{}", proxy_address());
        let answer = browser.challenge("Proxy", &origin, "basic").await;
        let response = &answer["params"]["authChallengeResponse"];
        assert_eq!(response["response"], "ProvideCredentials");
        assert_eq!(response["username"], PROXY_USER);
        assert_eq!(response["password"], secret.as_str());

        // Any other challenge gets no credential.
        for (source, origin, scheme, expected) in [
            ("Server", origin.as_str(), "basic", "Default"),
            ("Proxy", "http://127.0.0.1:41001", "basic", "CancelAuth"),
            (
                "Proxy",
                "http://proxy.example.test:3128",
                "basic",
                "CancelAuth",
            ),
            ("Proxy", origin.as_str(), "digest", "CancelAuth"),
        ] {
            let answer = browser.challenge(source, origin, scheme).await;
            let response = &answer["params"]["authChallengeResponse"];
            assert_eq!(response["response"], expected, "{source} {origin} {scheme}");
            assert!(response.get("password").is_none(), "{response}");
        }

        // The password was written once, in the one answer that carries it.
        let holding = browser
            .seen
            .iter()
            .filter(|text| text.contains(&secret))
            .count();
        assert_eq!(holding, 1, "{:?}", browser.seen);
        assert!(!driver.is_finished());
        driver.abort();
    }

    #[tokio::test]
    async fn every_new_page_and_what_it_starts_gets_fetch_before_it_runs() {
        let (mut browser, driver, _) = start(PATIENCE);
        set_up(&mut browser).await;
        // A page opened later, held until the agent lets it run.
        browser.attach("S2", "page", true).await;
        for expected in [
            "Fetch.enable",
            "Target.setAutoAttach",
            "Runtime.runIfWaitingForDebugger",
        ] {
            let command = browser.next().await;
            assert_eq!(command["method"], expected);
            assert_eq!(command["sessionId"], "S2");
        }
        // It is not navigated to the portal: only the first page is. The
        // next message is the answer to a request, not a `Page.navigate`.
        browser
            .send(json!({
                "method": "Fetch.requestPaused",
                "sessionId": "S2",
                "params": { "requestId": "R3" },
            }))
            .await;
        let next = browser.next().await;
        assert_eq!(next["method"], "Fetch.continueRequest");
        assert_eq!(next["sessionId"], "S2");
        driver.abort();
    }

    #[tokio::test]
    async fn a_page_that_cannot_enable_fetch_ends_the_session() {
        let (mut browser, driver, _) = start(PATIENCE);
        let first = browser.next().await;
        browser.answer(&first).await;
        browser.attach("S1", "page", false).await;
        let enable = browser.next().await;
        assert_eq!(enable["method"], "Fetch.enable");
        browser.refuse(&enable).await;
        let error = time::timeout(PATIENCE, driver).await.unwrap().unwrap();
        assert!(matches!(error, Error::Browser), "{error:?}");
    }

    #[tokio::test]
    async fn a_browser_that_never_opens_a_page_ends_the_session_at_the_deadline() {
        let (mut browser, driver, _) = start(Duration::from_millis(200));
        let first = browser.next().await;
        browser.answer(&first).await;
        let error = time::timeout(PATIENCE, driver).await.unwrap().unwrap();
        assert!(matches!(error, Error::Browser), "{error:?}");
        drop(browser);
    }

    #[tokio::test]
    async fn the_end_of_the_pipe_is_left_to_the_process_to_report() {
        let (mut browser, mut driver, _) = start(PATIENCE);
        let first = browser.next().await;
        browser.answer(&first).await;
        drop(browser);
        // Neither an error nor an end: the caller learns the browser is gone
        // from the process.
        assert!(
            time::timeout(Duration::from_millis(300), &mut driver)
                .await
                .is_err()
        );
        driver.abort();
    }
}
