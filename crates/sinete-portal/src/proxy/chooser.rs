//! The certificate chooser: when the vault allows the user more than one
//! certificate for a portal, the edge answers the first request in the
//! tunnel with a small page of its own, served inside the tunnel (so on the
//! portal's origin) and never forwarded.
//!
//! - The page has the block page's rules: one hashed inline style block per
//!   `<style>`, no scripts, no external resources, everything escaped, and a
//!   strict `Content-Security-Policy` whose only relaxation is
//!   `form-action 'self'`.
//! - Each certificate is a form posting to [`CHOOSE_PATH`] with a random
//!   256-bit token. The token is bound to the device, the session token and
//!   the application ([`ChoiceKey`]): a browser opens several tunnels to one
//!   portal, so "the tunnel" is that triple, not one TCP connection. A
//!   post with a wrong or missing token, a foreign `Origin`, or a
//!   certificate the vault does not allow is refused.
//! - The choice is remembered for that triple until it expires
//!   ([`CHOICE_TTL`]); the browser is sent back (`303`) to the path it first
//!   asked for, which the edge kept itself (no open redirect).
//! - Paths under [`RESERVED_PREFIX`] are never forwarded to the portal.
//!
//! The vault still decides on every `Sign`: choosing a certificate here
//! grants nothing.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use http::{Response, StatusCode};

use super::ProxyBody;
use super::block::{self, MARK, STYLE};
use crate::identity;
use crate::recorder;
use crate::signer::AllowedCertificate;
use sinete_packs::apps::AppId;
use sinete_packs::apps::CertificateId;

/// Paths the edge answers itself inside a tunnel.
pub const RESERVED_PREFIX: &str = "/.sinete/";

/// Where the chooser posts.
pub const CHOOSE_PATH: &str = "/.sinete/choose";

/// How long a pending chooser or a choice is remembered.
pub const CHOICE_TTL: Duration = Duration::from_hours(12);

/// Most remembered choices; the oldest are dropped first.
const MAX_CHOICES: usize = 10_000;

/// Largest chooser form accepted.
pub const MAX_FORM: usize = 4096;

const CHOOSER_STYLE: &str = concat!(
    ".list{display:flex;flex-direction:column;gap:12px}",
    ".list form{margin:0}",
    "button{width:100%;text-align:left;cursor:pointer;font:inherit;color:inherit;",
    "background:#FFFFFF;border:1px solid #E1E4EA;border-radius:16px;padding:16px 20px;",
    "display:flex;flex-direction:column;gap:4px}",
    "button:hover,button:focus{border-color:#14213D;outline:none}",
    ".name{font-size:16px;font-weight:600}",
    ".meta{font-size:13px;color:#5B6474}",
);

fn sha256_b64(text: &str) -> String {
    block::base64(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes()).as_ref())
}

/// The chooser's `Content-Security-Policy`.
static CSP: LazyLock<String> = LazyLock::new(|| {
    format!(
        "default-src 'none'; style-src 'sha256-{}' 'sha256-{}'; base-uri 'none'; \
         form-action 'self'; frame-ancestors 'none'",
        sha256_b64(STYLE),
        sha256_b64(CHOOSER_STYLE)
    )
});

/// `dd/mm/yyyy` of a Unix time, or empty when unknown.
fn date(unix: i64) -> String {
    if unix <= 0 {
        return String::new();
    }
    time::OffsetDateTime::from_unix_timestamp(unix)
        .map(|t| format!("{:02}/{:02}/{}", t.day(), u8::from(t.month()), t.year()))
        .unwrap_or_default()
}

/// The chooser page.
pub struct ChooserPage<'a> {
    /// Portal host.
    pub site: &'a str,
    /// Certificates to offer.
    pub certificates: &'a [AllowedCertificate],
    /// The form token.
    pub token: &'a str,
}

impl ChooserPage<'_> {
    /// Renders the page.
    #[must_use]
    pub fn render(&self) -> String {
        let mut items = String::new();
        for cert in self.certificates {
            let mut meta = String::new();
            if !cert.holder_document.is_empty() {
                meta.push_str(&cert.holder_document);
            }
            let until = date(cert.not_after_unix);
            if !until.is_empty() {
                if !meta.is_empty() {
                    meta.push_str(" · ");
                }
                let _ = write!(meta, "válido até {until}");
            }
            let name = if cert.holder_name.is_empty() {
                cert.id.as_str()
            } else {
                &cert.holder_name
            };
            let _ = write!(
                items,
                "<form method=\"post\" action=\"{CHOOSE_PATH}\">\
                 <input type=\"hidden\" name=\"token\" value=\"{token}\">\
                 <input type=\"hidden\" name=\"certificate\" value=\"{id}\">\
                 <button type=\"submit\"><span class=\"name\">{name}</span>\
                 <span class=\"meta\">{meta}</span></button></form>",
                token = block::escape(self.token),
                id = block::escape(cert.id.as_str()),
                name = block::escape(name),
                meta = block::escape(&meta),
            );
        }
        format!(
            "<!doctype html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <meta name=\"referrer\" content=\"no-referrer\">\
             <title>Escolha o certificado</title><style>{STYLE}</style>\
             <style>{CHOOSER_STYLE}</style></head>\
             <body><div class=\"page\"><header><span class=\"brand\">{MARK}sinete</span>\
             <span class=\"who\">Página mostrada pelo Sinete, não pelo portal</span></header>\
             <main><div class=\"col\"><div class=\"head\">\
             <h1>Escolha o certificado</h1><p class=\"lead\">Você pode usar mais de um \
             certificado em <span class=\"mono\">{site}</span>. Escolha com qual deles entrar \
             agora.</p></div><div class=\"list\">{items}</div>\
             <p class=\"note\">Nada foi enviado ao portal ainda. A regra da sua organização \
             ainda vale para o certificado escolhido.</p></div></main></div></body></html>\n",
            site = block::escape(self.site),
        )
    }

    /// The page as a `200` response.
    #[must_use]
    pub fn response(&self) -> Response<ProxyBody> {
        block::html_response(StatusCode::OK, self.render(), &CSP)
    }
}

/// What a choice is remembered for: the device, the session token (as a
/// hash) and the application.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChoiceKey {
    /// Device id.
    pub device: String,
    /// SHA-256 of the session token.
    pub token_sha256: String,
    /// Application.
    pub app: AppId,
}

struct Choice {
    token: String,
    chosen: Option<CertificateId>,
    return_to: String,
    expires: Instant,
}

/// Pending choosers and remembered choices.
#[derive(Default)]
pub struct ChoiceStore {
    entries: Mutex<HashMap<ChoiceKey, Choice>>,
}

fn random_token() -> Option<String> {
    let mut bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut bytes).ok()?;
    Some(recorder::hex(&bytes))
}

/// A same-site path to return to after choosing: the request target if it
/// is a plain absolute path, otherwise `/`.
#[must_use]
pub fn safe_return(target: &str) -> String {
    if target.starts_with('/')
        && !target.starts_with("//")
        && !target.starts_with(RESERVED_PREFIX)
        && !target.contains('\\')
        && target.len() <= 2048
    {
        target.to_owned()
    } else {
        "/".to_owned()
    }
}

impl ChoiceStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The remembered choice for `key`, if any and not expired.
    #[must_use]
    pub fn chosen(&self, key: &ChoiceKey) -> Option<CertificateId> {
        let entries = self.entries.lock().ok()?;
        let entry = entries.get(key)?;
        (entry.expires > Instant::now())
            .then(|| entry.chosen.clone())
            .flatten()
    }

    /// The form token for `key`, creating a pending entry that returns to
    /// `return_to`. `None` only if the random generator fails.
    #[must_use]
    pub fn pending(&self, key: &ChoiceKey, return_to: &str) -> Option<String> {
        let mut entries = self.entries.lock().ok()?;
        let now = Instant::now();
        if let Some(entry) = entries.get_mut(key)
            && entry.expires > now
        {
            entry.return_to = safe_return(return_to);
            entry.chosen = None;
            return Some(entry.token.clone());
        }
        if entries.len() >= MAX_CHOICES {
            entries.retain(|_, e| e.expires > now);
            if entries.len() >= MAX_CHOICES
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, e)| e.expires)
                    .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest);
            }
        }
        let token = random_token()?;
        entries.insert(
            key.clone(),
            Choice {
                token: token.clone(),
                chosen: None,
                return_to: safe_return(return_to),
                expires: now + CHOICE_TTL,
            },
        );
        Some(token)
    }

    /// Records `certificate` for `key` if `token` is the pending entry's
    /// token. Returns where to send the browser.
    #[must_use]
    pub fn choose(
        &self,
        key: &ChoiceKey,
        token: &str,
        certificate: CertificateId,
    ) -> Option<String> {
        let mut entries = self.entries.lock().ok()?;
        let entry = entries.get_mut(key)?;
        if entry.expires <= Instant::now()
            || !identity::constant_time_eq(entry.token.as_bytes(), token.as_bytes())
        {
            return None;
        }
        entry.chosen = Some(certificate);
        // A token is good for one choice.
        entry.token = random_token()?;
        Some(entry.return_to.clone())
    }
}

/// Parses an `application/x-www-form-urlencoded` body. Repeated names keep
/// the first value.
#[must_use]
pub fn parse_form(body: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in body.split(|b| *b == b'&') {
        let mut it = pair.splitn(2, |b| *b == b'=');
        let (Some(name), value) = (it.next(), it.next()) else {
            continue;
        };
        if let (Some(name), Some(value)) =
            (percent_decode(name), percent_decode(value.unwrap_or(b"")))
            && !name.is_empty()
        {
            out.entry(name).or_insert(value);
        }
    }
    out
}

fn percent_decode(input: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hi = char::from(*input.get(i + 1)?).to_digit(16)?;
                let lo = char::from(*input.get(i + 2)?).to_digit(16)?;
                out.push(u8::try_from(hi * 16 + lo).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certs() -> Vec<AllowedCertificate> {
        vec![
            AllowedCertificate {
                id: CertificateId::new("cert-1"),
                holder_name: "EMPRESA <A> LTDA".into(),
                holder_document: "00.000.000/0001-91".into(),
                serial: "01".into(),
                not_after_unix: 1_798_761_600,
            },
            AllowedCertificate {
                id: CertificateId::new("cert-\"2\""),
                holder_name: String::new(),
                holder_document: String::new(),
                serial: String::new(),
                not_after_unix: 0,
            },
        ]
    }

    fn key() -> ChoiceKey {
        ChoiceKey {
            device: "pc-1".into(),
            token_sha256: "ab".into(),
            app: AppId::new("br/test"),
        }
    }

    #[test]
    fn page_is_escaped_and_self_contained() {
        let certs = certs();
        let page = ChooserPage {
            site: "portal.example",
            certificates: &certs,
            token: "tok",
        };
        let html = page.render();
        assert!(html.contains("EMPRESA &lt;A&gt; LTDA"));
        assert!(html.contains("value=\"cert-&quot;2&quot;\""));
        assert!(html.contains("válido até 01/01/2027"));
        assert!(html.contains("action=\"/.sinete/choose\""));
        for needle in [
            "http:", "https:", "src=", "href=", "url(", "<script", "<link", "style=\"",
        ] {
            assert!(!html.contains(needle), "{needle}");
        }
        let res = page.response();
        let csp = res.headers()["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("form-action 'self'"));
        assert!(csp.contains(&sha256_b64(CHOOSER_STYLE)));
        assert!(csp.contains(&sha256_b64(STYLE)));
    }

    #[test]
    fn choices_need_the_pending_token() {
        let store = ChoiceStore::new();
        assert!(store.chosen(&key()).is_none());
        let token = store.pending(&key(), "/inicio?x=1").unwrap();
        assert_eq!(token.len(), 64);
        assert!(
            store
                .choose(&key(), "wrong", CertificateId::new("c"))
                .is_none()
        );
        let mut other = key();
        other.device = "pc-2".into();
        assert!(
            store
                .choose(&other, &token, CertificateId::new("c"))
                .is_none()
        );
        assert_eq!(
            store
                .choose(&key(), &token, CertificateId::new("c"))
                .as_deref(),
            Some("/inicio?x=1")
        );
        assert_eq!(store.chosen(&key()), Some(CertificateId::new("c")));
        // Used once.
        assert!(
            store
                .choose(&key(), &token, CertificateId::new("d"))
                .is_none()
        );
    }

    #[test]
    fn return_paths_stay_on_the_site() {
        for (target, expected) in [
            ("/a?b", "/a?b"),
            ("//evil.example/", "/"),
            ("https://evil.example/", "/"),
            ("/.sinete/choose", "/"),
            ("/\\evil", "/"),
        ] {
            assert_eq!(safe_return(target), expected, "{target}");
        }
    }

    #[test]
    fn parses_forms() {
        let form = parse_form(b"token=ab%2Fc&certificate=cert+1&token=other&bad=%zz&=x");
        assert_eq!(form["token"], "ab/c");
        assert_eq!(form["certificate"], "cert 1");
        assert!(!form.contains_key("bad"));
        assert_eq!(form.len(), 2);
    }
}
