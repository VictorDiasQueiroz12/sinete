//! Inline SVG icons and the "Traço" mark.
//!
//! Static markup only. Icons are decorative (`aria-hidden`); the text next
//! to them, or the `aria-label` of their control, names them. SVG
//! presentation attributes are not styles, so the CSP allows them.

use maud::{Markup, html};

/// The "Traço" mark (`assets/brand/sinete-mark*.svg`). `on_dark` picks the
/// variant for the ink sidebar and hero.
pub(crate) fn mark(on_dark: bool, size: u16) -> Markup {
    let (stroke, seal) = if on_dark {
        ("#FAF7F2", "#E25A43")
    } else {
        ("#14213D", "#C8402B")
    };
    html! {
        svg.mark width=(size) height=(size) viewBox="0 0 100 100" aria-hidden="true" focusable="false" {
            path d="M59.96 28.64A13 13 0 1 0 50 50A13 13 0 1 1 40.04 71.36"
                fill="none" stroke=(stroke) stroke-width="11" stroke-linecap="round" {}
            circle cx="68" cy="80" r="10" fill=(seal) {}
        }
    }
}

/// A 24×24 stroked icon.
fn icon(size: u16, body: &Markup) -> Markup {
    html! {
        svg.icon width=(size) height=(size) viewBox="0 0 24 24" fill="none" stroke="currentColor"
            stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"
            aria-hidden="true" focusable="false" { (body) }
    }
}

pub(crate) fn overview(size: u16) -> Markup {
    icon(
        size,
        &html! {
            rect x="3" y="3" width="7" height="9" rx="2" {}
            rect x="14" y="3" width="7" height="5" rx="2" {}
            rect x="14" y="12" width="7" height="9" rx="2" {}
            rect x="3" y="16" width="7" height="5" rx="2" {}
        },
    )
}

pub(crate) fn history(size: u16) -> Markup {
    icon(
        size,
        &html! {
            path d="M3 12a9 9 0 1 0 3-6.7L3 8" {}
            path d="M3 3v5h5" {}
            path d="M12 7v5l3 2" {}
        },
    )
}

pub(crate) fn sessions(size: u16) -> Markup {
    icon(
        size,
        &html! {
            rect x="3" y="4" width="18" height="14" rx="2" {}
            path d="M8 21h8" {}
            path d="M10 9l4 2-4 2z" {}
        },
    )
}

pub(crate) fn certificates(size: u16) -> Markup {
    icon(
        size,
        &html! {
            rect x="3" y="4" width="18" height="13" rx="2" {}
            circle cx="16" cy="17" r="3" {}
            path d="M14.5 19.5L14 22l2-1 2 1-.5-2.5" {}
            path d="M7 9h7M7 12h4" {}
        },
    )
}

pub(crate) fn rules(size: u16) -> Markup {
    icon(
        size,
        &html! {
            path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z" {}
            path d="M9 12h6" {}
        },
    )
}

pub(crate) fn approvals(size: u16) -> Markup {
    icon(
        size,
        &html! {
            path d="M9 11l3 3 8-8" {}
            path d="M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9" {}
        },
    )
}

pub(crate) fn people(size: u16) -> Markup {
    icon(
        size,
        &html! {
            circle cx="9" cy="8" r="3.5" {}
            path d="M2.5 20c.7-3.5 3.3-5.5 6.5-5.5s5.8 2 6.5 5.5" {}
            path d="M16 4.5a3.5 3.5 0 0 1 0 7M18.5 14.8c1.6.9 2.7 2.6 3 5.2" {}
        },
    )
}

pub(crate) fn settings(size: u16) -> Markup {
    icon(
        size,
        &html! {
            circle cx="12" cy="12" r="3" {}
            path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1" {}
        },
    )
}

pub(crate) fn plus(size: u16) -> Markup {
    icon(size, &html! { path d="M12 5v14M5 12h14" {} })
}

pub(crate) fn upload(size: u16) -> Markup {
    icon(size, &html! { path d="M12 19V5M5 12l7-7 7 7" {} })
}

pub(crate) fn download(size: u16) -> Markup {
    icon(size, &html! { path d="M12 3v12M7 10l5 5 5-5M4 21h16" {} })
}

pub(crate) fn search(size: u16) -> Markup {
    icon(
        size,
        &html! {
            circle cx="11" cy="11" r="7" {}
            path d="M20 20l-3.5-3.5" {}
        },
    )
}

pub(crate) fn check(size: u16) -> Markup {
    icon(size, &html! { path d="M5 12l5 5L20 7" {} })
}

pub(crate) fn shield_check(size: u16) -> Markup {
    icon(
        size,
        &html! {
            path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z" {}
            path d="M9 12l2 2 4-4" {}
        },
    )
}

pub(crate) fn passkey(size: u16) -> Markup {
    icon(
        size,
        &html! {
            circle cx="8" cy="9" r="4" {}
            path d="M2.5 20c.6-3.2 2.8-5 5.5-5 1.2 0 2.3.3 3.2 1" {}
            path d="M17 11.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5z" {}
            path d="M17 16.5V21l1.5-1" {}
        },
    )
}

pub(crate) fn company(size: u16) -> Markup {
    icon(
        size,
        &html! {
            rect x="3" y="4" width="18" height="16" rx="3" {}
            path d="M3 9h18" {}
            path d="M8 14h4" {}
        },
    )
}

pub(crate) fn fingerprint(size: u16) -> Markup {
    icon(
        size,
        &html! {
            path d="M12 11v3" {}
            path d="M8.5 8.5a5 5 0 0 1 8.5 3.5c0 2.5-.5 4.5-1.5 6.5" {}
            path d="M5.5 10.5c.3-1.4 1-2.7 2-3.7" {}
            path d="M9 21c.8-1.8 1.2-4 1.2-7a1.8 1.8 0 0 1 3.6 0c0 1.4-.1 2.7-.3 3.9" {}
            path d="M5 14.5c.2 1.6.1 3-.4 4.5" {}
            path d="M19.6 8.7A8.4 8.4 0 0 0 7 4.2" {}
        },
    )
}

pub(crate) fn lock(size: u16) -> Markup {
    icon(
        size,
        &html! {
            rect x="4" y="11" width="16" height="10" rx="2" {}
            path d="M8 11V8a4 4 0 0 1 8 0v3" {}
        },
    )
}

pub(crate) fn clock(size: u16) -> Markup {
    icon(
        size,
        &html! {
            circle cx="12" cy="13" r="8" {}
            path d="M12 9v4l2 2M9 2h6" {}
        },
    )
}

pub(crate) fn play(size: u16) -> Markup {
    html! {
        svg.icon width=(size) height=(size) viewBox="0 0 24 24" fill="currentColor"
            aria-hidden="true" focusable="false" { path d="M7 5l12 7-12 7z" {} }
    }
}

pub(crate) fn sign_out(size: u16) -> Markup {
    icon(
        size,
        &html! {
            path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3" {}
            path d="M10 17l-5-5 5-5M5 12h11" {}
        },
    )
}
