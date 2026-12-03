//! The signed-in desktop client downloads page.

use maud::{Markup, html};

use super::{Chrome, Nav, console, page_head};
use crate::downloads::{Catalog, Platform, RELEASES_URL};
use crate::text;

/// Shows the GitHub Releases cache, if configured and available.
pub(crate) fn page(chrome: &Chrome<'_>, catalog: Option<&Catalog>) -> Markup {
    let content = html! {
        (page_head(text::NAV_DOWNLOADS, None, &html! {}))
        div.stack {
            section.card.card-pad.stack-sm aria-labelledby="downloads-releases" {
                h2 #downloads-releases .card-title { (text::DOWNLOADS_RELEASES) }
                @match catalog {
                    None => p.muted { (text::DOWNLOADS_UNAVAILABLE) },
                    Some(catalog) if catalog.is_empty() => p.muted { (text::DOWNLOADS_EMPTY) },
                    Some(_) => {},
                }
                p { a.strong-link href=(RELEASES_URL) rel="noreferrer" { (text::DOWNLOADS_RELEASES_LINK) } }
            }
            @if let Some(catalog) = catalog.filter(|catalog| !catalog.is_empty()) {
                @for platform in Platform::ALL {
                    (platform_card(catalog, platform))
                }
            }
        }
    };
    console(text::NAV_DOWNLOADS, chrome, Some(Nav::Downloads), &content)
}

fn platform_card(catalog: &Catalog, platform: Platform) -> Markup {
    let title = platform.label();
    html! {
        section.card.card-pad.stack-sm aria-label=(title) {
            h2.card-title { (title) }
            @if let Some(asset) = catalog.asset(platform) {
                p.muted {
                    (asset.tag) " · "
                    (if asset.prerelease { text::DOWNLOADS_PRERELEASE } else { text::DOWNLOADS_STABLE })
                }
                @if asset.is_preview() {
                    p { (text::DOWNLOADS_PREVIEW) }
                }
                p { a.btn.btn-primary href=(asset.download_path()) hx-boost="false" { (text::DOWNLOADS_ACTION) " " (asset.name) } }
                p { a.strong-link href=(asset.release_url()) rel="noreferrer" { (text::DOWNLOADS_RELEASE_LINK) } }
                details {
                    summary { (text::DOWNLOADS_VERIFY) }
                    p.small.download-checksum { "SHA-256" br; code { (asset.sha256) } }
                }
            } @else {
                p.muted { (text::DOWNLOADS_PLATFORM_MISSING) }
            }
        }
    }
}
