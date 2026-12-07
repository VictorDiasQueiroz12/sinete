//! The Traço mark and the small line icons, drawn with iced's canvas.
//!
//! The mark follows `assets/brand/sinete-mark.svg` in a 100×100 box: two
//! arcs of radius 13 centred at (50,37) and (50,63). The first starts at
//! −40° and runs counter-clockwise to the bottom of the top circle (90°);
//! the second continues clockwise from the top of the bottom circle (−90°)
//! to 140°. Stroke 11 with round caps; the seal is a dot of radius 10 at
//! (68,80). Angles are clockwise from +x (screen coordinates), as in SVG.
//!
//! Icons use the 24×24 line style of the mockups (stroke 2, round caps).

use std::f32::consts::PI;

use iced::mouse;
use iced::widget::canvas::path::lyon_path;
use iced::widget::canvas::path::{Arc, Builder};
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::widget::canvas::{LineCap, LineJoin};
use iced::{Color, Element, Length, Point, Radians, Rectangle, Renderer, Size, Theme, Vector};

use crate::theme;

fn deg(d: f32) -> Radians {
    Radians(d * PI / 180.0)
}

/// Which colours the mark uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Surface {
    /// Ink S, seal dot.
    Light,
    /// Paper S, light seal dot.
    Dark,
}

/// The Traço mark.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mark {
    surface: Surface,
}

/// The mark as a square element of `size` pixels.
pub(crate) fn mark<'a, Message: 'a>(size: f32, surface: Surface) -> Element<'a, Message> {
    canvas::Canvas::new(Mark { surface })
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .into()
}

/// Scale by `k`, then move by `offset`. Paths are transformed rather than
/// the frame, because renderers differ on whether a frame transform also
/// scales stroke widths (tiny-skia does not); widths are scaled by hand.
fn scaled(k: f32, offset: Vector) -> lyon_path::math::Transform {
    lyon_path::math::Transform::scale(k, k)
        .then_translate(lyon_path::math::vector(offset.x, offset.y))
}

/// Path of the S in the 100×100 box.
pub(crate) fn stroke_path() -> Path {
    Path::new(|b| {
        b.arc(Arc {
            center: Point::new(50.0, 37.0),
            radius: 13.0,
            start_angle: deg(-40.0),
            // Counter-clockwise to the bottom: −40° − 230° = −270° (= 90°).
            end_angle: deg(-270.0),
        });
        b.arc(Arc {
            center: Point::new(50.0, 63.0),
            radius: 13.0,
            start_angle: deg(-90.0),
            end_angle: deg(140.0),
        });
    })
}

impl<Message> canvas::Program<Message> for Mark {
    type State = ();

    fn draw(
        &self,
        (): &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let (stroke_color, dot_color) = match self.surface {
            Surface::Light => (theme::INK, theme::SEAL),
            Surface::Dark => (theme::PAPER, theme::SEAL_ON_DARK),
        };
        let mut frame = Frame::new(renderer, bounds.size());
        let k = bounds.width.min(bounds.height) / 100.0;
        let fit = scaled(k, Vector::ZERO);
        frame.stroke(
            &stroke_path().transform(&fit),
            Stroke::default()
                .with_color(stroke_color)
                .with_width(11.0 * k)
                .with_line_cap(LineCap::Round),
        );
        frame.fill(
            &Path::circle(Point::new(68.0, 80.0), 10.0).transform(&fit),
            dot_color,
        );
        vec![frame.into_geometry()]
    }
}

/// The line icons the screens use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Glyph {
    /// Shield with a check (device attested).
    ShieldCheck,
    /// Signal arcs (portal proxy).
    Signal,
    /// Padlock (token, key stays on the server).
    Lock,
    /// Document (signature request).
    Document,
    /// Check mark.
    Check,
    /// Cross.
    Cross,
    /// Clock (expiry).
    Clock,
    /// Arrow up-right (opens outside).
    External,
}

#[derive(Debug, Clone, Copy)]
struct Icon {
    glyph: Glyph,
    color: Color,
    width: f32,
}

/// `glyph` as a square element of `size` pixels in `color`.
pub(crate) fn icon<'a, Message: 'a>(glyph: Glyph, size: f32, color: Color) -> Element<'a, Message> {
    let width = match glyph {
        Glyph::Check | Glyph::External => 2.4,
        Glyph::Document => 1.8,
        _ => 2.0,
    };
    canvas::Canvas::new(Icon {
        glyph,
        color,
        width,
    })
    .width(Length::Fixed(size))
    .height(Length::Fixed(size))
    .into()
}

fn polyline(b: &mut Builder, points: &[(f32, f32)]) {
    let mut iter = points.iter();
    if let Some(&(x, y)) = iter.next() {
        b.move_to(Point::new(x, y));
    }
    for &(x, y) in iter {
        b.line_to(Point::new(x, y));
    }
}

fn glyph_path(glyph: Glyph) -> (Path, Option<Path>) {
    match glyph {
        Glyph::ShieldCheck => (
            Path::new(|b| {
                polyline(b, &[(12.0, 3.0), (19.0, 6.0), (19.0, 12.0)]);
                b.bezier_curve_to(
                    Point::new(19.0, 16.5),
                    Point::new(16.0, 19.5),
                    Point::new(12.0, 21.0),
                );
                b.bezier_curve_to(
                    Point::new(8.0, 19.5),
                    Point::new(5.0, 16.5),
                    Point::new(5.0, 12.0),
                );
                b.line_to(Point::new(5.0, 6.0));
                b.close();
                polyline(b, &[(9.0, 12.0), (11.0, 14.0), (15.0, 10.0)]);
            }),
            None,
        ),
        Glyph::Signal => (
            Path::new(|b| {
                b.arc(Arc {
                    center: Point::new(12.0, 19.64),
                    radius: 10.0,
                    start_angle: deg(-134.4),
                    end_angle: deg(-45.6),
                });
                b.arc(Arc {
                    center: Point::new(12.0, 19.57),
                    radius: 5.0,
                    start_angle: deg(-134.4),
                    end_angle: deg(-45.6),
                });
            }),
            Some(Path::circle(Point::new(12.0, 19.5), 1.2)),
        ),
        Glyph::Lock => (
            Path::new(|b| {
                b.rounded_rectangle(Point::new(4.0, 11.0), Size::new(16.0, 10.0), 2.0.into());
                polyline(b, &[(8.0, 11.0), (8.0, 8.0)]);
                b.arc(Arc {
                    center: Point::new(12.0, 8.0),
                    radius: 4.0,
                    start_angle: deg(180.0),
                    end_angle: deg(360.0),
                });
                polyline(b, &[(16.0, 8.0), (16.0, 11.0)]);
            }),
            None,
        ),
        Glyph::Document => (
            Path::new(|b| {
                polyline(
                    b,
                    &[
                        (7.0, 3.0),
                        (14.0, 3.0),
                        (19.0, 8.0),
                        (19.0, 21.0),
                        (7.0, 21.0),
                    ],
                );
                b.close();
                polyline(b, &[(14.0, 3.0), (14.0, 8.0), (19.0, 8.0)]);
                polyline(b, &[(10.0, 13.0), (16.0, 13.0)]);
                polyline(b, &[(10.0, 17.0), (14.0, 17.0)]);
            }),
            None,
        ),
        Glyph::Check => (
            Path::new(|b| polyline(b, &[(5.0, 12.0), (10.0, 17.0), (20.0, 7.0)])),
            None,
        ),
        Glyph::Cross => (
            Path::new(|b| {
                polyline(b, &[(7.0, 7.0), (17.0, 17.0)]);
                polyline(b, &[(17.0, 7.0), (7.0, 17.0)]);
            }),
            None,
        ),
        Glyph::Clock => (
            Path::new(|b| {
                b.circle(Point::new(12.0, 12.0), 9.0);
                polyline(b, &[(12.0, 7.0), (12.0, 12.0), (15.0, 14.0)]);
            }),
            None,
        ),
        Glyph::External => (
            Path::new(|b| {
                polyline(b, &[(7.0, 17.0), (17.0, 7.0)]);
                polyline(b, &[(9.0, 7.0), (17.0, 7.0), (17.0, 15.0)]);
            }),
            None,
        ),
    }
}

impl<Message> canvas::Program<Message> for Icon {
    type State = ();

    fn draw(
        &self,
        (): &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let side = bounds.width.min(bounds.height);
        let k = side / 24.0;
        let fit = scaled(
            k,
            Vector::new((bounds.width - side) / 2.0, (bounds.height - side) / 2.0),
        );
        let (outline, filled) = glyph_path(self.glyph);
        frame.stroke(
            &outline.transform(&fit),
            Stroke::default()
                .with_color(self.color)
                .with_width(self.width * k)
                .with_line_cap(LineCap::Round)
                .with_line_join(LineJoin::Round),
        );
        if let Some(filled) = filled {
            frame.fill(&filled.transform(&fit), self.color);
        }
        vec![frame.into_geometry()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// End point of an arc, as the SVG path would compute it.
    fn point_at(center: (f32, f32), radius: f32, degrees: f32) -> (f32, f32) {
        let a = degrees * PI / 180.0;
        (center.0 + radius * a.cos(), center.1 + radius * a.sin())
    }

    fn close(a: (f32, f32), b: (f32, f32)) -> bool {
        (a.0 - b.0).abs() < 0.05 && (a.1 - b.1).abs() < 0.05
    }

    #[test]
    fn mark_arcs_match_the_svg_path() {
        // M59.96 28.64 A13 13 0 1 0 50 50 A13 13 0 1 1 40.04 71.36
        assert!(close(point_at((50.0, 37.0), 13.0, -40.0), (59.96, 28.64)));
        assert!(close(point_at((50.0, 37.0), 13.0, -270.0), (50.0, 50.0)));
        assert!(close(point_at((50.0, 63.0), 13.0, -90.0), (50.0, 50.0)));
        assert!(close(point_at((50.0, 63.0), 13.0, 140.0), (40.04, 71.36)));
    }

    #[test]
    fn mark_path_stays_inside_the_box() {
        let path = stroke_path();
        for event in path.raw() {
            let to = event.to();
            assert!((0.0..=100.0).contains(&to.x) && (0.0..=100.0).contains(&to.y));
        }
    }
}
