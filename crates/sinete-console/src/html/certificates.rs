//! Certificates page (`/certificates`).

use maud::{Markup, html};
use time::OffsetDateTime;

use super::{Chrome, Nav, Tone, console, icons, page_head, pill, post_button};
use crate::certificates::{Certificate, CertificateKind, Lifecycle};
use crate::text;

/// Chip filter of the page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CertFilter {
    All,
    ECnpj,
    ECpf,
    Expiring,
}

impl CertFilter {
    pub(crate) const ALL: [Self; 4] = [Self::All, Self::ECnpj, Self::ECpf, Self::Expiring];

    pub(crate) fn slug(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::ECnpj => "ecnpj",
            Self::ECpf => "ecpf",
            Self::Expiring => "expiring",
        }
    }

    pub(crate) fn from_slug(s: Option<&str>) -> Self {
        Self::ALL
            .into_iter()
            .find(|f| Some(f.slug()) == s)
            .unwrap_or(Self::All)
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => text::CERTS_ALL,
            Self::ECnpj => text::CERTS_ECNPJ,
            Self::ECpf => text::CERTS_ECPF,
            Self::Expiring => text::CERTS_EXPIRING,
        }
    }

    pub(crate) fn matches(self, c: &Certificate, now: OffsetDateTime) -> bool {
        match self {
            Self::All => true,
            Self::ECnpj => c.kind == CertificateKind::ECnpj,
            Self::ECpf => c.kind == CertificateKind::ECpf,
            Self::Expiring => matches!(c.lifecycle(now), Lifecycle::Expiring { .. }),
        }
    }
}

fn meta(key: &str, value: &str) -> Markup {
    html! { div.meta { span.meta-key { (key) } span.meta-val { (value) } } }
}

/// Validity bar: SVG width as a percentage, no inline style.
fn meter(percent: u8, class: &str) -> Markup {
    html! {
        svg.meter role="img" aria-label=(text::cert_meter(percent)) width="100%" height="6" {
            rect.meter-track x="0" y="0" width="100%" height="6" rx="3" {}
            rect class=(class) x="0" y="0" width=(format!("{percent}%")) height="6" rx="3" {}
        }
    }
}

fn card(csrf: &crate::session::CsrfToken, c: &Certificate, now: OffsetDateTime) -> Markup {
    let life = c.lifecycle(now);
    let percent = c.elapsed_percent(now);
    let status = match life {
        Lifecycle::Active { .. } => pill(Tone::Ok, text::CERT_ACTIVE),
        Lifecycle::Expiring { days_left } => pill(Tone::Warn, &text::cert_expires_in(days_left)),
        Lifecycle::Expired => pill(Tone::Bad, text::CERT_EXPIRED),
        Lifecycle::Revoked => pill(Tone::Bad, text::CERT_REVOKED),
    };
    let rules = if c.rules.is_empty() {
        text::CERT_NO_RULES.to_owned()
    } else {
        c.rules.join(", ")
    };
    let uses = text::cert_uses(
        c.uses_30d,
        c.people_30d,
        c.services_30d,
        c.kind == CertificateKind::ECpf && c.people_30d == 1 && c.services_30d == 0,
    );
    let heading_id = format!("cert-{}", c.id);
    html! {
        article.cert.is-expiring[matches!(life, Lifecycle::Expiring { .. })] aria-labelledby=(heading_id) {
            div.cert-head {
                div.stack-xs {
                    span.pill.pill-neutral.pill-start { (c.kind.label()) }
                    h2 #(heading_id) .card-title.cert-name { (c.holder) }
                    span.mono.small.muted { (c.document) }
                }
                (status)
            }
            @match (&c.revoked, life) {
                (Some(r), _) => {
                    div.stack-xs {
                        (meta(text::CERT_REVOKED_AT, &text::cert_revoked(&text::date(r.at), &r.by)))
                        (meter(100, "meter-off"))
                    }
                    (meta(text::CERT_REASON, &r.reason))
                    (meta(text::CERT_HISTORY, text::CERT_HISTORY_KEPT))
                }
                (None, Lifecycle::Expiring { .. }) => {
                    div.stack-xs {
                        (meta(text::CERT_VALIDITY, &text::date(c.not_after)))
                        (meter(percent, "meter-hot"))
                    }
                    (meta(text::CERT_USES, &uses))
                    div.actions.actions-fill {
                        (post_button(csrf, &format!("/certificates/{}/renew", c.id), "btn btn-primary",
                            &html! { (text::CERT_RENEW) }))
                        (post_button(csrf, &format!("/certificates/{}/notify", c.id), "btn btn-ghost",
                            &html! { (text::CERT_NOTIFY) }))
                    }
                }
                (None, Lifecycle::Active { days_left }) => {
                    div.stack-xs {
                        (meta(text::CERT_VALIDITY, &text::cert_validity(&text::date(c.not_after), days_left)))
                        (meter(percent, "meter-fill"))
                    }
                    (meta(text::CERT_USES, &uses))
                    (meta(text::CERT_RULES, &rules))
                }
                (None, _) => {
                    div.stack-xs {
                        (meta(text::CERT_VALIDITY, &text::date(c.not_after)))
                        (meter(100, "meter-off"))
                    }
                    (meta(text::CERT_RULES, &rules))
                }
            }
        }
    }
}

/// The certificates page.
pub(crate) fn page(
    chrome: &Chrome<'_>,
    all: &[Certificate],
    filter: CertFilter,
    now: OffsetDateTime,
) -> Markup {
    let shown: Vec<&Certificate> = all.iter().filter(|c| filter.matches(c, now)).collect();
    let live = all.iter().filter(|c| c.revoked.is_none()).count();
    let actions = post_button(
        chrome.csrf,
        "/certificates/import",
        "btn btn-primary",
        &html! { (icons::upload(16)) (text::CERTS_IMPORT) },
    );
    let content = html! {
        (page_head(text::NAV_CERTIFICATES, Some(&text::certs_lead(live)), &actions))
        nav.chips aria-label=(text::CERTS_FILTER) {
            @for f in CertFilter::ALL {
                @let count = all.iter().filter(|c| f.matches(c, now)).count();
                a.chip href=(format!("/certificates?filter={}", f.slug()))
                    aria-current=[(f == filter).then_some("page")] {
                    (f.label()) " · " (count)
                }
            }
        }
        section.cert-grid aria-label=(text::NAV_CERTIFICATES) {
            @for c in &shown { (card(chrome.csrf, c, now)) }
            @if shown.is_empty() { p.muted { (text::CERTS_EMPTY) } }
            form.dropzone-form method="post" action="/certificates/import" {
                (super::csrf_input(chrome.csrf))
                button.dropzone type="submit" {
                    span.dropzone-icon { (icons::plus(22)) }
                    span.strong { (text::CERT_DROP) }
                    span.small.muted { (text::CERT_DROP_NOTE) }
                }
            }
        }
    };
    console(
        text::NAV_CERTIFICATES,
        chrome,
        Some(Nav::Certificates),
        &content,
    )
}
