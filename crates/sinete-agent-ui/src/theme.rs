//! The "Tinta e lacre" theme (see `assets/brand/README.md`): colour tokens
//! and the style functions every screen uses.
//!
//! iced styles are plain functions of the theme and the widget status, so
//! each brand widget (primary/secondary/accent button, segmented tab, pill,
//! card, option row, ...) is one function here.

use iced::border::Radius;
use iced::theme::Palette;
use iced::widget::{button, checkbox, container, radio, rule, scrollable};
use iced::{Background, Border, Color, Shadow, Theme, Vector};

/// `#RRGGBB` as a colour, at compile time.
const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgb8(r, g, b)
}

/// Text, primary buttons, dark surfaces, the S.
pub(crate) const INK: Color = rgb(0x14, 0x21, 0x3d);
/// Hover on dark surfaces.
pub(crate) const INK_HOVER: Color = rgb(0x1c, 0x2b, 0x4d);
/// Pressed/active on dark surfaces.
pub(crate) const INK_ACTIVE: Color = rgb(0x26, 0x37, 0x5e);
/// Borders on dark surfaces.
pub(crate) const INK_LINE: Color = rgb(0x2b, 0x3c, 0x63);
/// Raised panel on dark surfaces (the device code box).
pub(crate) const INK_RAISED: Color = rgb(0x1a, 0x28, 0x48);
/// Secondary text on ink.
pub(crate) const ON_INK_MUTED: Color = rgb(0xa8, 0xb3, 0xc9);
/// Accent: the dot, key actions.
pub(crate) const SEAL: Color = rgb(0xc8, 0x40, 0x2b);
/// Accent on ink backgrounds.
pub(crate) const SEAL_ON_DARK: Color = rgb(0xe2, 0x5a, 0x43);
/// Links and the accent as text.
pub(crate) const LINK: Color = rgb(0xb2, 0x3a, 0x26);
/// Hover of [`LINK`].
const LINK_HOVER: Color = rgb(0x8f, 0x2e, 0x1e);
/// Light surfaces, the S on dark.
pub(crate) const PAPER: Color = rgb(0xfa, 0xf7, 0xf2);
/// Page background.
pub(crate) const BG: Color = rgb(0xf7, 0xf5, 0xf1);
/// Cards and tables.
pub(crate) const SURFACE: Color = Color::WHITE;
/// Borders on light surfaces.
pub(crate) const LINE: Color = rgb(0xe1, 0xe4, 0xea);
/// Separators inside cards.
pub(crate) const LINE_SOFT: Color = rgb(0xee, 0xf0, 0xf3);
/// Outline of secondary buttons.
const LINE_STRONG: Color = rgb(0xd5, 0xd9, 0xe0);
/// Track of the segmented control.
const TRACK: Color = rgb(0xe9, 0xec, 0xf0);
/// Secondary text (4.5:1 on white).
pub(crate) const MUTED: Color = rgb(0x5b, 0x64, 0x74);
/// Body text that is not a title.
pub(crate) const TEXT_SOFT: Color = rgb(0x3d, 0x45, 0x53);

/// Status colours, independent of the brand: `(foreground, background)`.
pub(crate) const OK: (Color, Color) = (rgb(0x16, 0x61, 0x3b), rgb(0xe3, 0xf2, 0xe9));
/// Blocked / error.
pub(crate) const BLOCKED: (Color, Color) = (rgb(0xa3, 0x22, 0x1b), rgb(0xfb, 0xe5, 0xe2));
/// Warning.
pub(crate) const WARNING: (Color, Color) = (rgb(0x6e, 0x46, 0x0c), rgb(0xfb, 0xf0, 0xdc));
/// Neutral.
pub(crate) const NEUTRAL: (Color, Color) = (rgb(0x3d, 0x45, 0x53), rgb(0xee, 0xf0, 0xf4));

/// A status pill on the ink header: `(text, background, dot)`.
pub(crate) type DarkPill = (Color, Color, Color);
/// "Connected" on ink.
pub(crate) const PILL_OK_ON_INK: DarkPill = (
    rgb(0x8f, 0xe0, 0xb5),
    rgb(0x18, 0x35, 0x2a),
    rgb(0x4c, 0xc3, 0x8a),
);
/// "Paused" on ink.
pub(crate) const PILL_WARN_ON_INK: DarkPill = (
    rgb(0xf2, 0xc9, 0x7d),
    rgb(0x3a, 0x2f, 0x16),
    rgb(0xe8, 0xa9, 0x3b),
);
/// "Disconnected" on ink.
pub(crate) const PILL_BAD_ON_INK: DarkPill =
    (rgb(0xf6, 0xa8, 0x9c), rgb(0x40, 0x1f, 0x22), SEAL_ON_DARK);

/// The app theme: light, ink primary, brand status colours.
pub(crate) fn brand() -> Theme {
    Theme::custom(
        "Tinta e lacre",
        Palette {
            background: BG,
            text: INK,
            primary: INK,
            success: OK.0,
            warning: WARNING.0,
            danger: BLOCKED.0,
        },
    )
}

fn border(color: Color, width: f32, radius: f32) -> Border {
    Border {
        color,
        width,
        radius: Radius::from(radius),
    }
}

fn soft_shadow() -> Shadow {
    Shadow {
        color: Color {
            a: 0.08,
            ..rgb(0x10, 0x13, 0x1a)
        },
        offset: Vector::new(0.0, 1.0),
        blur_radius: 2.0,
    }
}

fn surface(background: Color, text: Color, line: Border) -> container::Style {
    container::Style {
        text_color: Some(text),
        background: Some(Background::Color(background)),
        border: line,
        shadow: Shadow::default(),
        snap: true,
    }
}

// ----- containers ---------------------------------------------------------

/// Light page background.
pub(crate) fn page(_: &Theme) -> container::Style {
    surface(BG, INK, Border::default())
}

/// The dark ink surface (status header, login screen).
pub(crate) fn ink(_: &Theme) -> container::Style {
    surface(INK, Color::WHITE, Border::default())
}

/// A white card with a hairline border.
pub(crate) fn card(_: &Theme) -> container::Style {
    surface(SURFACE, INK, border(LINE, 1.0, 14.0))
}

/// A white bar (picker header, footers).
pub(crate) fn bar(_: &Theme) -> container::Style {
    surface(SURFACE, INK, Border::default())
}

/// The raised box that holds the device code on ink.
pub(crate) fn code_box(_: &Theme) -> container::Style {
    surface(INK_RAISED, Color::WHITE, border(INK_LINE, 1.0, 16.0))
}

/// Track of the segmented control.
pub(crate) fn tab_track(_: &Theme) -> container::Style {
    surface(TRACK, MUTED, border(TRACK, 0.0, 12.0))
}

/// The initials avatar.
pub(crate) fn avatar(_: &Theme) -> container::Style {
    surface(
        rgb(0xfb, 0xe9, 0xe5),
        LINK,
        border(Color::TRANSPARENT, 0.0, 999.0),
    )
}

/// A square icon tile (picker header).
pub(crate) fn tile(_: &Theme) -> container::Style {
    surface(NEUTRAL.1, INK, border(Color::TRANSPARENT, 0.0, 12.0))
}

/// A pill on the ink header.
pub(crate) fn pill_on_ink(colors: DarkPill) -> impl Fn(&Theme) -> container::Style {
    move |_| surface(colors.1, colors.0, border(Color::TRANSPARENT, 0.0, 999.0))
}

/// A status pill on light surfaces: `(foreground, background)`.
pub(crate) fn pill(colors: (Color, Color)) -> impl Fn(&Theme) -> container::Style {
    move |_| surface(colors.1, colors.0, border(Color::TRANSPARENT, 0.0, 999.0))
}

/// A banner across the window: `(foreground, background)`.
pub(crate) fn banner(colors: (Color, Color)) -> impl Fn(&Theme) -> container::Style {
    move |_| {
        surface(
            colors.1,
            colors.0,
            border(colors.0.scale_alpha(0.25), 1.0, 12.0),
        )
    }
}

/// A small filled dot.
pub(crate) fn dot(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| surface(color, color, border(Color::TRANSPARENT, 0.0, 999.0))
}

// ----- buttons ------------------------------------------------------------

fn filled(
    status: button::Status,
    rest: Color,
    hover: Color,
    text: Color,
    radius: f32,
) -> button::Style {
    let background = match status {
        button::Status::Active => rest,
        button::Status::Hovered | button::Status::Pressed => hover,
        button::Status::Disabled => rest.scale_alpha(0.35),
    };
    button::Style {
        background: Some(Background::Color(background)),
        text_color: if status == button::Status::Disabled {
            text.scale_alpha(0.7)
        } else {
            text
        },
        border: border(Color::TRANSPARENT, 0.0, radius),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Primary action: ink, white text.
pub(crate) fn primary(_: &Theme, status: button::Status) -> button::Style {
    filled(status, INK, INK_ACTIVE, Color::WHITE, 10.0)
}

/// Key action in the accent colour (open browser).
pub(crate) fn accent(_: &Theme, status: button::Status) -> button::Style {
    filled(status, SEAL, LINK, Color::WHITE, 12.0)
}

/// Secondary action: white, outlined.
pub(crate) fn secondary(_: &Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Hovered | button::Status::Pressed => BG,
        _ => SURFACE,
    };
    button::Style {
        background: Some(Background::Color(background)),
        text_color: if status == button::Status::Disabled {
            MUTED
        } else {
            INK
        },
        border: border(LINE_STRONG, 1.0, 10.0),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Outlined action on ink (copy code, back).
pub(crate) fn outlined_on_ink(_: &Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Hovered | button::Status::Pressed => INK_HOVER,
        _ => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(Background::Color(background)),
        text_color: Color::WHITE,
        border: border(INK_LINE, 1.0, 12.0),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// A text-only link button on light surfaces.
pub(crate) fn link(_: &Theme, status: button::Status) -> button::Style {
    button::Style {
        background: None,
        text_color: match status {
            button::Status::Hovered | button::Status::Pressed => LINK_HOVER,
            button::Status::Disabled => MUTED,
            button::Status::Active => LINK,
        },
        border: Border::default(),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// A text-only button in ink (the current choice in a list of links).
pub(crate) fn plain(_: &Theme, _: button::Status) -> button::Style {
    button::Style {
        background: None,
        text_color: INK,
        border: Border::default(),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// One segment of the segmented control.
pub(crate) fn tab(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (background, text, shadow) = if selected {
            (Some(Background::Color(SURFACE)), INK, soft_shadow())
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            (
                Some(Background::Color(SURFACE.scale_alpha(0.5))),
                INK,
                Shadow::default(),
            )
        } else {
            (None, MUTED, Shadow::default())
        };
        button::Style {
            background,
            text_color: text,
            border: border(Color::TRANSPARENT, 0.0, 10.0),
            shadow,
            snap: true,
        }
    }
}

/// A selectable option row (certificate list).
pub(crate) fn option(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let (color, width) = if selected {
            (INK, 2.0)
        } else if hovered {
            (LINE_STRONG, 1.0)
        } else {
            (LINE, 1.0)
        };
        button::Style {
            background: Some(Background::Color(SURFACE)),
            text_color: INK,
            border: border(color, width, 12.0),
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

// ----- other widgets ------------------------------------------------------

/// Radio in ink.
pub(crate) fn radio_style(_: &Theme, status: radio::Status) -> radio::Style {
    let selected = match status {
        radio::Status::Active { is_selected } | radio::Status::Hovered { is_selected } => {
            is_selected
        }
    };
    radio::Style {
        background: Background::Color(SURFACE),
        dot_color: INK,
        border_width: if selected { 2.0 } else { 1.5 },
        border_color: if selected { INK } else { LINE_STRONG },
        text_color: Some(INK),
    }
}

/// Checkbox in ink.
pub(crate) fn checkbox_style(_: &Theme, status: checkbox::Status) -> checkbox::Style {
    let (checked, disabled) = match status {
        checkbox::Status::Active { is_checked } | checkbox::Status::Hovered { is_checked } => {
            (is_checked, false)
        }
        checkbox::Status::Disabled { is_checked } => (is_checked, true),
    };
    checkbox::Style {
        background: Background::Color(if checked { INK } else { SURFACE }),
        icon_color: Color::WHITE,
        border: border(if checked { INK } else { LINE_STRONG }, 1.5, 5.0),
        text_color: Some(if disabled { MUTED } else { TEXT_SOFT }),
    }
}

/// Hairline separator inside cards.
pub(crate) fn separator(_: &Theme) -> rule::Style {
    rule::Style {
        color: LINE_SOFT,
        radius: Radius::from(0.0),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

/// Hairline above footers.
pub(crate) fn hairline(_: &Theme) -> rule::Style {
    rule::Style {
        color: LINE,
        ..separator(&Theme::Light)
    }
}

/// Hairline on ink.
pub(crate) fn hairline_on_ink(_: &Theme) -> rule::Style {
    rule::Style {
        color: INK_ACTIVE,
        ..separator(&Theme::Light)
    }
}

/// Thin, quiet scrollbar.
pub(crate) fn scroll(theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let mut style = scrollable::default(theme, status);
    for rail in [&mut style.vertical_rail, &mut style.horizontal_rail] {
        rail.background = None;
        rail.border = Border::default();
        rail.scroller.border = border(Color::TRANSPARENT, 0.0, 999.0);
        rail.scroller.background = Background::Color(LINE_STRONG);
    }
    style
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_colours_decode() {
        assert_eq!(INK.into_rgba8(), [0x14, 0x21, 0x3d, 0xff]);
        assert_eq!(SEAL.into_rgba8(), [0xc8, 0x40, 0x2b, 0xff]);
        assert_eq!(SEAL_ON_DARK.into_rgba8(), [0xe2, 0x5a, 0x43, 0xff]);
        assert_eq!(PAPER.into_rgba8(), [0xfa, 0xf7, 0xf2, 0xff]);
    }

    #[test]
    fn brand_theme_uses_ink_and_paper_tokens() {
        let palette = brand().palette();
        assert_eq!(palette.primary, INK);
        assert_eq!(palette.background, BG);
        assert_eq!(palette.danger, BLOCKED.0);
    }

    #[test]
    fn disabled_primary_is_dimmed() {
        let theme = brand();
        let active = primary(&theme, button::Status::Active);
        let disabled = primary(&theme, button::Status::Disabled);
        assert_ne!(active.background, disabled.background);
    }
}
