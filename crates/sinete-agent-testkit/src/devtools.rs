//! Just enough of the Chrome `DevTools` Protocol to drive a real browser from
//! a test: find its debugging endpoint, open a WebSocket to a page or to
//! the browser, call methods, read their results and answer the proxy's
//! authentication challenge.
//!
//! The browser is started with `--remote-debugging-port=0`, so it picks a
//! free loopback port and writes it to `DevToolsActivePort` in its profile.
//! That is the only way a test learns it; nothing here binds a port.

use std::collections::VecDeque;
use std::path::Path;
use std::time::Duration;
use std::{fs, io};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{self, Instant};

use crate::wait;
use crate::websocket::WebSocket;

/// How long [`Session::wait_for_text`] waits for a page to show its text.
const PAGE_WAIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(100);
/// How long one HTTP exchange or WebSocket handshake with the browser may
/// take.
const STEP: Duration = Duration::from_secs(5);

/// Where a running browser listens for `DevTools` clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The loopback port the browser chose.
    pub port: u16,
    /// The path of the browser-level WebSocket, `/devtools/browser/<id>`.
    pub browser_path: String,
}

impl Endpoint {
    /// Waits (for `within` at most) for the browser to write
    /// `DevToolsActivePort` in `profile` and reads it: the port on the
    /// first line, the browser WebSocket's path on the second.
    pub async fn read(profile: &Path, within: Duration) -> Result<Self, String> {
        let file = profile.join("DevToolsActivePort");
        let deadline = Instant::now() + within;
        loop {
            if let Ok(text) = fs::read_to_string(&file) {
                let mut lines = text.lines();
                if let (Some(port), Some(path)) = (lines.next(), lines.next())
                    && let Ok(port) = port.trim().parse()
                    && path.trim().starts_with('/')
                {
                    return Ok(Self {
                        port,
                        browser_path: path.trim().to_owned(),
                    });
                }
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "no DevToolsActivePort in {} after {within:?}",
                    profile.display()
                ));
            }
            time::sleep(POLL).await;
        }
    }

    fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// The path of the first page's WebSocket, once the browser has one
    /// (waits for `within` at most).
    pub async fn page_path(&self, within: Duration) -> Result<String, String> {
        let deadline = Instant::now() + within;
        loop {
            let last = match http_get(&self.address(), "/json/list").await {
                Ok(body) => {
                    let targets: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    let url = targets.as_array().and_then(|targets| {
                        targets.iter().find_map(|target| {
                            (target["type"] == "page")
                                .then(|| target["webSocketDebuggerUrl"].as_str())
                                .flatten()
                        })
                    });
                    // ws://127.0.0.1:<port>/devtools/page/<id>
                    if let Some((_, path)) = url
                        .and_then(|url| url.strip_prefix("ws://"))
                        .and_then(|rest| rest.split_once('/'))
                    {
                        return Ok(format!("/{path}"));
                    }
                    format!("targets: {body}")
                }
                Err(error) => error.to_string(),
            };
            if Instant::now() >= deadline {
                return Err(format!("no page target after {within:?}: {last}"));
            }
            time::sleep(POLL).await;
        }
    }

    /// Connects to the WebSocket on `path`.
    pub async fn connect(
        &self,
        path: &str,
        credentials: Option<(String, String)>,
    ) -> Result<Session, String> {
        let socket = time::timeout(STEP, WebSocket::connect(&self.address(), path))
            .await
            .map_err(|_| format!("no WebSocket handshake within {STEP:?}"))?
            .map_err(|error| format!("WebSocket to {}{path}: {error}", self.address()))?;
        Ok(Session {
            socket,
            next_id: 0,
            credentials,
            events: VecDeque::new(),
        })
    }
}

/// A plain `GET` over HTTP/1.1 on loopback; the body of the answer. Reads
/// as many bytes as `Content-Length` announces and gives up after [`STEP`].
async fn http_get(address: &str, path: &str) -> io::Result<String> {
    let exchange = async {
        let mut stream = TcpStream::connect(address).await?;
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut answer = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let read = stream.read(&mut chunk).await?;
            answer.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&answer);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                });
                if read == 0 || length.is_some_and(|length| body.len() >= length) {
                    return Ok(body.to_owned());
                }
            } else if read == 0 {
                return Err(io::Error::other("no HTTP answer"));
            }
        }
    };
    time::timeout(STEP, exchange)
        .await
        .map_err(|_| io::Error::other(format!("no answer within {STEP:?}")))?
}

/// A connection to one `DevTools` target (a page, or the browser).
///
/// If `credentials` is set, every `Fetch.authRequired` event (the proxy's
/// challenge) is answered with them, wherever the session happens to be
/// reading; the password only ever travels over this loopback connection.
/// Every `Fetch.requestPaused` is continued unchanged.
pub struct Session {
    socket: WebSocket,
    next_id: u64,
    credentials: Option<(String, String)>,
    events: VecDeque<Value>,
}

impl Session {
    /// Calls `method` and returns its `result`, or the protocol's error.
    /// Events that arrive meanwhile are answered or kept for
    /// [`Session::take_events`].
    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.send(method, params).await?;
        loop {
            let message = self.read().await?;
            if message["id"].as_u64() == Some(id) {
                return match message.get("error") {
                    Some(error) => Err(format!("{method}: {error}")),
                    None => Ok(message["result"].clone()),
                };
            }
            if message.get("method").is_some() && !self.answer(&message).await? {
                self.events.push_back(message);
            }
        }
    }

    /// The events kept so far, oldest first.
    pub fn take_events(&mut self) -> Vec<Value> {
        self.events.drain(..).collect()
    }

    /// Navigates the page to `url`. `Ok(None)` when it committed;
    /// `Ok(Some(text))` with the network error, for example
    /// `net::ERR_CERT_AUTHORITY_INVALID`, when it did not.
    pub async fn navigate(&mut self, url: &str) -> Result<Option<String>, String> {
        let result = self.call("Page.navigate", json!({ "url": url })).await?;
        Ok(result["errorText"].as_str().map(str::to_owned))
    }

    /// Evaluates `expression` in the page and returns its string value.
    pub async fn evaluate(&mut self, expression: &str) -> Result<String, String> {
        let result = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": expression, "returnByValue": true }),
            )
            .await?;
        if result.get("exceptionDetails").is_some() {
            return Err(format!("{expression}: {}", result["exceptionDetails"]));
        }
        Ok(result["result"]["value"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    /// The text the page shows right now.
    pub async fn page_text(&mut self) -> Result<String, String> {
        self.evaluate("document.documentElement ? document.documentElement.innerText : ''")
            .await
    }

    /// Waits (for `PAGE_WAIT` at most) until the page shows `needle` and
    /// returns its text. The `Err` is what the page showed last, or the last
    /// protocol error.
    pub async fn wait_for_text(&mut self, needle: &str) -> Result<String, String> {
        let deadline = Instant::now() + PAGE_WAIT;
        let mut last = String::from("nothing yet");
        while Instant::now() < deadline {
            match self.page_text().await {
                Ok(text) if text.contains(needle) => return Ok(text),
                Ok(text) => last = format!("page text: {text:?}"),
                // The page is between documents.
                Err(error) => last = error,
            }
            time::sleep(POLL).await;
        }
        Err(last)
    }

    /// Closes the connection politely.
    pub async fn close(&mut self) {
        let _ = self.socket.close().await;
        while let Ok(Some(_)) = self.socket.receive_text().await {}
    }

    async fn send(&mut self, method: &str, params: Value) -> Result<u64, String> {
        self.next_id += 1;
        let id = self.next_id;
        let message = json!({ "id": id, "method": method, "params": params });
        self.socket
            .send_text(&message.to_string())
            .await
            .map_err(|error| format!("{method}: {error}"))?;
        Ok(id)
    }

    async fn read(&mut self) -> Result<Value, String> {
        let text = wait::bounded("a DevTools message", self.socket.receive_text())
            .await
            .map_err(|error| error.to_string())?
            .ok_or_else(|| String::from("the DevTools connection closed"))?;
        serde_json::from_str(&text).map_err(|error| error.to_string())
    }

    /// Answers the events that need an answer; `true` if `message` was one.
    async fn answer(&mut self, message: &Value) -> Result<bool, String> {
        let request = message["params"]["requestId"].clone();
        match message["method"].as_str() {
            Some("Fetch.authRequired") => {
                let response = match &self.credentials {
                    Some((username, password)) => json!({
                        "response": "ProvideCredentials",
                        "username": username,
                        "password": password,
                    }),
                    None => json!({ "response": "CancelAuth" }),
                };
                self.send(
                    "Fetch.continueWithAuth",
                    json!({ "requestId": request, "authChallengeResponse": response }),
                )
                .await?;
                Ok(true)
            }
            Some("Fetch.requestPaused") => {
                self.send("Fetch.continueRequest", json!({ "requestId": request }))
                    .await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
