//! Just enough of the Chrome `DevTools` Protocol to drive a real browser from
//! a test: find its debugging endpoint, open a WebSocket to a page or to
//! the browser, call methods, read their results and answer the proxy's
//! authentication challenge.
//!
//! The browser is started with `--remote-debugging-port=0`, so it picks a
//! free loopback port and writes it to `DevToolsActivePort` in its profile.
//! That is the only way a test learns it; nothing here binds a port.

use std::{collections::VecDeque, fs, io, path::Path, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep},
};

use crate::{wait, websocket::WebSocket};

/// How long [`Session::wait_for_text`] waits for a page to show its text.
const PAGE_WAIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(100);

/// Where a running browser listens for `DevTools` clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The loopback port the browser chose.
    pub port: u16,
    /// The path of the browser-level WebSocket, `/devtools/browser/<id>`.
    pub browser_path: String,
}

impl Endpoint {
    /// Waits for the browser to write `DevToolsActivePort` in `profile`
    /// and reads it: the port on the first line, the browser WebSocket's
    /// path on the second.
    pub async fn read(profile: &Path) -> Self {
        let file = profile.join("DevToolsActivePort");
        let parse = move || {
            let text = fs::read_to_string(&file).ok()?;
            let mut lines = text.lines();
            let port = lines.next()?.trim().parse().ok()?;
            let browser_path = lines.next()?.trim().to_owned();
            browser_path
                .starts_with('/')
                .then_some(Self { port, browser_path })
        };
        let deadline = Instant::now() + wait::PATIENCE;
        loop {
            if let Some(endpoint) = parse() {
                return endpoint;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for DevToolsActivePort in {}",
                profile.display()
            );
            sleep(POLL).await;
        }
    }

    fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// The path of the first page's WebSocket, once the browser has one.
    pub async fn page_path(&self) -> String {
        let deadline = Instant::now() + wait::PATIENCE;
        loop {
            if let Ok(body) = http_get(&self.address(), "/json/list").await
                && let Ok(Value::Array(targets)) = serde_json::from_str::<Value>(&body)
                && let Some(url) = targets.iter().find_map(|target| {
                    (target["type"] == "page")
                        .then(|| target["webSocketDebuggerUrl"].as_str())
                        .flatten()
                })
            {
                // ws://127.0.0.1:<port>/devtools/page/<id>
                if let Some((_, path)) = url
                    .strip_prefix("ws://")
                    .and_then(|rest| rest.split_once('/'))
                {
                    return format!("/{path}");
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for a page target"
            );
            sleep(POLL).await;
        }
    }

    /// Connects to the WebSocket on `path`.
    pub async fn connect(&self, path: &str, credentials: Option<(String, String)>) -> Session {
        let socket = WebSocket::connect(&self.address(), path).await.unwrap();
        Session {
            socket,
            next_id: 0,
            credentials,
            events: VecDeque::new(),
        }
    }
}

/// A plain `GET` over HTTP/1.1 on loopback; the body of the answer.
async fn http_get(address: &str, path: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    let answer = String::from_utf8_lossy(&answer);
    answer
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .ok_or_else(|| io::Error::other("no HTTP answer"))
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

    /// Waits (for [`PAGE_WAIT`] at most) until the page shows `needle` and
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
            sleep(POLL).await;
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
