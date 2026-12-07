//! The block page: what the browser shows when the proxy refuses a use.
//!
//! The page is self-contained: one inline `<style>` block (allowed by its
//! SHA-256 in the page's own `Content-Security-Policy`), inline SVG, no
//! scripts, no links, no fonts or images fetched from anywhere. Every value
//! that comes from the request or the vault is HTML-escaped.
//!
//! Browsers do not render the body of a refused `CONNECT`, so for unknown
//! hosts the page mostly serves `curl` and logs; inside an open tunnel (a
//! policy denial) it is what the user sees in place of the portal.

use std::fmt::Write as _;
use std::sync::LazyLock;

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::{BodyExt, Full};

use super::ProxyBody;
use crate::signer::Denial;

/// The only CSS of the page. Its hash is pinned in [`CSP`].
pub(crate) const STYLE: &str = concat!(
    ":root{color-scheme:light}",
    "body{margin:0;background:#F7F5F1;color:#14213D;",
    "font-family:Geist,system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}",
    ".page{min-height:100vh;display:flex;flex-direction:column}",
    "header{display:flex;justify-content:space-between;align-items:center;gap:12px;",
    "padding:20px 32px;flex-wrap:wrap}",
    ".brand{display:flex;align-items:center;gap:10px;font-size:17px;font-weight:700;",
    "letter-spacing:-0.02em}",
    ".who{font-size:13px;color:#5B6474}",
    "main{flex:1;display:flex;align-items:center;justify-content:center;",
    "padding:24px 20px 64px;box-sizing:border-box}",
    ".col{width:100%;max-width:640px;display:flex;flex-direction:column;gap:28px}",
    ".head{display:flex;flex-direction:column;gap:16px}",
    ".icon{width:56px;height:56px;border-radius:16px;background:#FBE5E2;display:flex;",
    "align-items:center;justify-content:center}",
    "h1{margin:0;font-size:40px;line-height:1.08;font-weight:700;letter-spacing:-0.03em}",
    ".lead{margin:0;font-size:17px;line-height:1.55;color:#3D4553}",
    ".card{margin:0;background:#FFFFFF;border:1px solid #E1E4EA;border-radius:16px;",
    "padding:8px 24px}",
    ".kv{display:grid;grid-template-columns:minmax(110px,160px) minmax(0,1fr);gap:16px;",
    "padding:12px 0;border-top:1px solid #EEF0F3;font-size:14px}",
    ".kv:first-child{border-top:0}",
    "dt{color:#5B6474}dd{margin:0;overflow-wrap:anywhere}",
    ".mono{font-family:\"Geist Mono\",ui-monospace,SFMono-Regular,Menlo,monospace;",
    "font-size:13px;font-variant-ligatures:none}",
    ".note{margin:0;font-size:13px;line-height:1.5;color:#5B6474}",
    "@media (max-width:480px){header{padding:16px}h1{font-size:30px}",
    ".kv{grid-template-columns:1fr;gap:4px}}",
);

/// The page's `Content-Security-Policy`: nothing but the one style block.
static CSP: LazyLock<String> = LazyLock::new(|| {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, STYLE.as_bytes());
    format!(
        "default-src 'none'; style-src 'sha256-{}'; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'",
        base64(digest.as_ref())
    )
});

/// The Traço mark (ink S, seal dot), inline.
pub(crate) const MARK: &str = concat!(
    "<svg width=\"26\" height=\"26\" viewBox=\"0 0 100 100\" aria-hidden=\"true\">",
    "<path d=\"M59.96 28.64A13 13 0 1 0 50 50A13 13 0 1 1 40.04 71.36\" fill=\"none\" ",
    "stroke=\"#14213D\" stroke-width=\"11\" stroke-linecap=\"round\"/>",
    "<circle cx=\"68\" cy=\"80\" r=\"10\" fill=\"#C8402B\"/></svg>",
);

/// A "blocked" glyph in the blocked status colour.
const ICON: &str = concat!(
    "<svg width=\"28\" height=\"28\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#A3221B\" ",
    "stroke-width=\"2\" stroke-linecap=\"round\" aria-hidden=\"true\">",
    "<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M5.6 5.6l12.8 12.8\"/></svg>",
);

/// Why the proxy refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// The host is not a configured application.
    UnknownHost,
    /// The host is configured, but on another port.
    PortNotAllowed,
    /// The vault refused by policy.
    Denied(Denial),
    /// The connection did not come with a valid device certificate.
    DeviceMissing,
    /// The `CONNECT` carried no Sinete session token.
    SessionMissing,
    /// The session token was not accepted (by the edge or the vault).
    SessionInvalid,
    /// The certificate use needs a recent identity confirmation.
    AssuranceRequired,
    /// The device is paired but an administrator has not released it.
    DeviceNotReleased,
    /// The vault allows no certificate for this user and portal.
    NoCertificate,
    /// The vault (or the session verifier) could not be reached.
    VaultUnavailable,
    /// A certificate choice did not come from this tunnel's chooser page.
    InvalidChoice,
}

/// Everything the block page shows.
#[derive(Clone, Debug)]
pub struct BlockPage {
    /// Why.
    pub reason: BlockReason,
    /// The site the browser asked for.
    pub site: String,
    /// The certificate the use was for, when known.
    pub certificate: Option<String>,
    /// Reference for support: an audit event id, or the session and
    /// sequence of the refused request.
    pub reference: String,
    /// The request had already gone to the portal, without a certificate,
    /// when the refusal came (a portal that asks for the certificate in a
    /// renegotiation only does so after the request).
    pub request_reached_portal: bool,
}

impl BlockPage {
    fn title(&self) -> &str {
        match &self.reason {
            BlockReason::UnknownHost => "Site não liberado",
            BlockReason::PortNotAllowed => "Porta não liberada",
            BlockReason::Denied(d) => d.title.as_deref().unwrap_or("Uso bloqueado pela regra"),
            BlockReason::DeviceMissing => "Computador não reconhecido",
            BlockReason::SessionMissing => "Entre no Sinete",
            BlockReason::SessionInvalid => "Sessão expirada",
            BlockReason::AssuranceRequired => "Confirme sua identidade",
            BlockReason::DeviceNotReleased => "Computador aguardando liberação",
            BlockReason::NoCertificate => "Nenhum certificado liberado",
            BlockReason::VaultUnavailable => "Sinete indisponível",
            BlockReason::InvalidChoice => "Escolha inválida",
        }
    }

    fn explanation(&self) -> &str {
        match &self.reason {
            BlockReason::UnknownHost => {
                "Este site não está entre os portais liberados pelo administrador. Os \
                 certificados da empresa só podem ser usados nos portais configurados no Sinete."
            }
            BlockReason::PortNotAllowed => {
                "Este portal está liberado, mas não nesta porta. Confira o endereço ou fale \
                 com o administrador."
            }
            BlockReason::Denied(d) => d.detail.as_deref().unwrap_or(
                "Uma regra da sua organização não permite usar este certificado neste site \
                 agora. Se precisar, peça uma exceção ao administrador pelo agente Sinete.",
            ),
            BlockReason::DeviceMissing => {
                "Esta conexão não veio de um computador registrado no Sinete. Abra o agente \
                 Sinete neste computador ou fale com o administrador."
            }
            BlockReason::SessionMissing => {
                "Para usar os certificados da empresa, entre no agente Sinete neste computador."
            }
            BlockReason::SessionInvalid => {
                "Sua sessão no Sinete expirou ou foi encerrada. Entre de novo pelo agente Sinete."
            }
            BlockReason::AssuranceRequired => {
                "O certificado liberado para este portal exige uma confirmação recente. \
                 Confirme sua identidade pelo SSO conforme a orientação do agente e recarregue o portal."
            }
            BlockReason::DeviceNotReleased => {
                "Este computador está pareado, mas um administrador ainda não o liberou. \
                 Peça a liberação na página Computadores do Sinete."
            }
            BlockReason::NoCertificate => {
                "Nenhum certificado da empresa está liberado para você neste portal agora. Se \
                 precisar, peça acesso ao administrador."
            }
            BlockReason::VaultUnavailable => {
                "O cofre do Sinete não respondeu. Por segurança, nada foi liberado. Tente de \
                 novo em instantes."
            }
            BlockReason::InvalidChoice => {
                "A escolha de certificado expirou ou não veio da página do Sinete. Recarregue o \
                 portal e escolha de novo."
            }
        }
    }

    fn rule(&self) -> Option<&str> {
        match &self.reason {
            BlockReason::Denied(d) => d.rule.as_deref(),
            _ => None,
        }
    }

    /// Renders the page.
    #[must_use]
    pub fn render(&self) -> String {
        let mut rows = String::new();
        if let Some(cert) = &self.certificate {
            row(&mut rows, "Certificado", cert, false);
        }
        row(&mut rows, "Site", &self.site, true);
        if let Some(rule) = self.rule() {
            row(&mut rows, "Regra", rule, true);
        }
        row(&mut rows, "Referência", &self.reference, true);
        format!(
            "<!doctype html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <meta name=\"referrer\" content=\"no-referrer\">\
             <title>Uso bloqueado</title><style>{STYLE}</style></head>\
             <body><div class=\"page\"><header><span class=\"brand\">{MARK}sinete</span>\
             <span class=\"who\">Página mostrada pelo Sinete, não pelo portal</span></header>\
             <main><div class=\"col\"><div class=\"head\"><span class=\"icon\">{ICON}</span>\
             <h1>{title}</h1><p class=\"lead\">{lead}</p></div>\
             <dl class=\"card\">{rows}</dl>\
             <p class=\"note\">{note}{outcome}</p></div></main></div></body></html>\n",
            title = escape(self.title()),
            lead = escape(self.explanation()),
            outcome = if self.request_reached_portal {
                "Nenhuma assinatura foi feita. A requisição chegou ao portal sem certificado."
            } else {
                "Nenhuma assinatura foi feita e nada foi enviado ao portal."
            },
            note = if matches!(self.reason, BlockReason::Denied(_)) {
                "A tentativa foi registrada. "
            } else {
                ""
            },
        )
    }

    /// The page as a response with `status` and its security headers.
    #[must_use]
    pub fn response(&self, status: StatusCode) -> Response<ProxyBody> {
        html_response(status, self.render(), &CSP)
    }
}

/// An HTML page the edge itself serves, with its security headers.
pub(crate) fn html_response(status: StatusCode, html: String, csp: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from(html))
        .map_err(|never| match never {})
        .boxed();
    let mut res = Response::new(body);
    *res.status_mut() = status;
    let h = res.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(csp) = HeaderValue::from_str(csp) {
        h.insert(CONTENT_SECURITY_POLICY, csp);
    }
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

fn row(out: &mut String, label: &str, value: &str, mono: bool) {
    let class = if mono { " class=\"mono\"" } else { "" };
    let _ = write!(
        out,
        "<div class=\"kv\"><dt>{}</dt><dd{class}>{}</dd></div>",
        escape(label),
        escape(value)
    );
}

/// Escapes text for HTML content and quoted attribute values.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// Standard base64 with padding (RFC 4648), for the CSP hash.
pub(crate) fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied() -> BlockPage {
        BlockPage {
            reason: BlockReason::Denied(Denial {
                title: Some("Fora do horário <liberado>".into()),
                detail: Some("Agora são 22:47 & \"fechado\"".into()),
                rule: Some("fiscal-carteira-a".into()),
                event: None,
            }),
            site: "cav.receita.fazenda.gov.br".into(),
            certificate: Some("<script>alert('x')</script> ME".into()),
            reference: "evt 01JDQ9T2".into(),
            request_reached_portal: false,
        }
    }

    #[test]
    fn a_refusal_after_the_request_reached_the_portal_says_so() {
        let html = BlockPage {
            request_reached_portal: true,
            ..denied()
        }
        .render();
        assert!(html.contains("A requisição chegou ao portal sem certificado."));
        assert!(!html.contains("nada foi enviado ao portal"));
        assert!(html.contains("Nenhuma assinatura foi feita."));
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected, "{input}");
        }
    }

    #[test]
    fn renders_reason_and_details_escaped() {
        let html = denied().render();
        assert!(html.contains("Fora do horário &lt;liberado&gt;"));
        assert!(html.contains("22:47 &amp; &quot;fechado&quot;"));
        assert!(html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; ME"));
        assert!(html.contains("fiscal-carteira-a"));
        assert!(html.contains("evt 01JDQ9T2"));
        assert!(html.contains("Nenhuma assinatura foi feita e nada foi enviado ao portal"));
        assert!(!html.contains("<script"));
    }

    #[test]
    fn page_is_self_contained() {
        let html = denied().render();
        for needle in [
            "http:", "https:", "src=", "href=", "url(", "@import", "<script", "<link",
        ] {
            assert!(!html.contains(needle), "page contains {needle}");
        }
        assert_eq!(html.matches("<style>").count(), 1);
        assert!(
            !html.contains("style=\""),
            "inline style attributes break the CSP"
        );
    }

    #[test]
    fn csp_pins_the_style_block() {
        let res = denied().response(StatusCode::FORBIDDEN);
        let csp = res.headers()[CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.starts_with("default-src 'none'; style-src 'sha256-"));
        let html = denied().render();
        let start = html.find("<style>").unwrap() + "<style>".len();
        let end = html.find("</style>").unwrap();
        let digest =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &html.as_bytes()[start..end]);
        assert!(csp.contains(&format!("'sha256-{}'", base64(digest.as_ref()))));
        assert_eq!(res.headers()[CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
    }

    #[test]
    fn control_characters_are_replaced() {
        assert_eq!(escape("a\r\nb\u{0}"), "a\u{FFFD}\u{FFFD}b\u{FFFD}");
    }
}
