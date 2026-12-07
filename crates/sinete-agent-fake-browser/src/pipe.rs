//! The fake browser's end of `--remote-debugging-pipe`, on Unix.
//!
//! The agent starts its browser with the pipe on descriptors 3 (the browser
//! reads) and 4 (the browser writes), messages being JSON texts ended by a
//! NUL byte. Opening `/dev/fd/3` and `/dev/fd/4` reaches them without
//! `unsafe` code. This stands in for the little of the browser the agent
//! relies on:
//!
//! - `Target.setAutoAttach` on the browser: answered, and one page target
//!   (`fake-page`) is announced as attached;
//! - every other command: answered with an empty result;
//! - `Page.navigate`: as the real browser would, it asks the loopback proxy
//!   (`--proxy-server`) for a `CONNECT` to the page's host without
//!   credentials, gets the `407`, pauses the request (`Fetch.requestPaused`),
//!   and once that is continued raises `Fetch.authRequired` for the proxy;
//! - `Fetch.continueWithAuth`: the credential it carries is written to
//!   `proxy-credential` (user name, newline, password) next to the helper,
//!   where the tests read it; anything else is written to `proxy-error`.
//!
//! Nothing here opens the tunnel: the authenticated `CONNECT` is left to the
//! test, which reads `proxy-credential`. Without the descriptors (a helper
//! started by hand) nothing happens.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;

const PAGE_SESSION: &str = "fake-page";
const REQUEST: &str = "fake-request";

/// Opens the pipe and serves it on a thread of its own, if the descriptors
/// are there.
pub(crate) fn start(dir: &Path, arguments: &[String]) {
    let (Ok(reader), Ok(writer)) = (
        OpenOptions::new().read(true).open("/dev/fd/3"),
        OpenOptions::new().write(true).open("/dev/fd/4"),
    ) else {
        return;
    };
    let proxy = arguments
        .iter()
        .find_map(|argument| argument.strip_prefix("--proxy-server=http://"))
        .map(str::to_owned);
    let dir = dir.to_path_buf();
    thread::spawn(move || {
        let _ = serve(reader, writer, &dir, proxy.as_deref());
    });
}

fn serve(reader: File, mut writer: File, dir: &Path, proxy: Option<&str>) -> std::io::Result<()> {
    let mut reader = BufReader::new(reader);
    let mut raw = Vec::new();
    let mut challenge = false;
    loop {
        raw.clear();
        if reader.read_until(0, &mut raw)? == 0 {
            return Ok(());
        }
        if raw.last() == Some(&0) {
            raw.pop();
        }
        let message = String::from_utf8_lossy(&raw).into_owned();
        let method = string_after(&message, "method").unwrap_or_default();
        let session = string_after(&message, "sessionId");
        let Some(id) = number_after(&message, "id") else {
            continue;
        };
        let result = if method == "Page.navigate" {
            r#"{"frameId":"fake-frame"}"#
        } else {
            "{}"
        };
        send(&mut writer, &reply(id, session, result))?;
        match method {
            "Target.setAutoAttach" if session.is_none() => send(
                &mut writer,
                &format!(
                    r#"{{"method":"Target.attachedToTarget","params":{{"sessionId":"{PAGE_SESSION}","targetInfo":{{"targetId":"fake-target","type":"page","url":"about:blank"}},"waitingForDebugger":false}}}}"#
                ),
            )?,
            "Page.navigate" => {
                let (Some(proxy), Some(url)) = (proxy, string_after(&message, "url")) else {
                    continue;
                };
                match request_without_credentials(proxy, url) {
                    Ok(true) => {
                        challenge = true;
                        send(&mut writer, &event(REQUEST, "Fetch.requestPaused", "{}"))?;
                    }
                    Ok(false) => note(dir, "proxy-error", "the proxy did not answer 407")?,
                    Err(error) => note(dir, "proxy-error", &error.to_string())?,
                }
            }
            "Fetch.continueRequest" if challenge => {
                challenge = false;
                let origin = format!("http://{}", proxy.unwrap_or_default());
                send(
                    &mut writer,
                    &event(
                        REQUEST,
                        "Fetch.authRequired",
                        &format!(
                            r#","authChallenge":{{"source":"Proxy","origin":"{origin}","scheme":"basic","realm":"Sinete"}}"#
                        ),
                    ),
                )?;
            }
            "Fetch.continueWithAuth" => {
                match (
                    string_after(&message, "response"),
                    string_after(&message, "username"),
                    string_after(&message, "password"),
                ) {
                    (Some("ProvideCredentials"), Some(user), Some(password)) => {
                        note(dir, "proxy-credential", &format!("{user}\n{password}"))?;
                    }
                    _ => note(dir, "proxy-error", "the challenge was not answered")?,
                }
            }
            _ => {}
        }
    }
}

/// `CONNECT` to the page's host through the proxy with no credentials;
/// whether it was answered `407`.
fn request_without_credentials(proxy: &str, url: &str) -> std::io::Result<bool> {
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .ok_or_else(|| std::io::Error::other("not an https URL"))?;
    let target = format!("{host}:443");
    let mut stream = TcpStream::connect(proxy)?;
    write!(
        stream,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )?;
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte)? == 1 {
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 407 "))
}

fn reply(id: u64, session: Option<&str>, result: &str) -> String {
    let session = session.map_or_else(String::new, |session| {
        format!(r#","sessionId":"{session}""#)
    });
    format!(r#"{{"id":{id}{session},"result":{result}}}"#)
}

/// An event of the page's session. `params` is `{}` or, starting with a
/// comma, more members of `params` after `requestId`.
fn event(request: &str, method: &str, params: &str) -> String {
    let params = if params == "{}" {
        format!(r#"{{"requestId":"{request}"}}"#)
    } else {
        format!(r#"{{"requestId":"{request}"{params}}}"#)
    };
    format!(r#"{{"method":"{method}","sessionId":"{PAGE_SESSION}","params":{params}}}"#)
}

fn send(writer: &mut File, text: &str) -> std::io::Result<()> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    writer.write_all(&bytes)?;
    writer.flush()
}

/// Writes `contents` to `name` next to the helper so that the file never
/// shows half written.
fn note(dir: &Path, name: &str, contents: &str) -> std::io::Result<()> {
    let path: PathBuf = dir.join(name);
    let partial = path.with_extension("partial");
    fs::write(&partial, contents)?;
    fs::rename(partial, path)
}

/// The string member `key` of a flat message, found by text: the agent's
/// messages have no escapes in the members read here.
fn string_after<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!(r#""{key}":""#);
    let start = message.find(&pattern)? + pattern.len();
    let length = message[start..].find('"')?;
    Some(&message[start..start + length])
}

/// The unsigned number member `key`.
fn number_after(message: &str, key: &str) -> Option<u64> {
    let pattern = format!(r#""{key}":"#);
    let start = message.find(&pattern)? + pattern.len();
    let digits: String = message[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}
