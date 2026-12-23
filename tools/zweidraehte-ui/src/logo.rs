//! The mark of the program: the two wires it is named after, twisted.
//!
//! It is geometry rather than a picture, so that it is sharp at any size.
//! The window draws it with egui, and [`window_icon`] draws the same shape
//! into pixels for the system.

use std::array::from_fn;
use std::f32::consts::TAU;

use eframe::egui::{Color32, IconData, Painter, Pos2, Rect, Stroke, Vec2, pos2, vec2};

/// The room the mark takes. All other measures here are in the same units.
pub const SIZE: Vec2 = vec2(44.0, 22.0);

const WIRE_WIDTH: f32 = 2.6;
const TERMINAL_RADIUS: f32 = 3.0;

/// How far a wire is from the middle where it is farthest from the other.
const SPREAD: f32 = 8.0;

/// Where the twist begins and ends. Outside of it the wires are straight.
const TWIST: (f32, f32) = (8.0, 36.0);

/// How much of the twist a wire is hidden for on either side of a crossing
/// it passes under.
const HIDDEN: f32 = 0.055;

/// A point of a wire, by how much of the twist is behind it. The wire that
/// starts at the top has the side -1, the other one 1.
fn wire_point(side: f32, progress: f32) -> Pos2 {
    let x = TWIST.0 + (TWIST.1 - TWIST.0) * progress;

    pos2(x, SIZE.y / 2.0 + side * SPREAD * (TAU * progress).cos())
}

/// The visible pieces of both wires. The wires cross after a quarter and
/// after three quarters of the twist, and take turns in passing under the
/// other, since they would not be twisted otherwise.
fn pieces() -> [Vec<Pos2>; 4] {
    const STEPS: usize = 24;

    let piece = |side: f32, from: f32, to: f32| {
        let mut points: Vec<_> =
            (0..=STEPS).map(|step| wire_point(side, from + (to - from) * step as f32 / STEPS as f32)).collect();

        // The straight ends reach into the terminals.
        let y = SIZE.y / 2.0 + side * SPREAD;
        if from == 0.0 {
            points.insert(0, pos2(TERMINAL_RADIUS, y));
        }
        if to == 1.0 {
            points.push(pos2(SIZE.x - TERMINAL_RADIUS, y));
        }

        points
    };

    [
        piece(-1.0, 0.0, 0.25 - HIDDEN),
        piece(-1.0, 0.25 + HIDDEN, 1.0),
        piece(1.0, 0.0, 0.75 - HIDDEN),
        piece(1.0, 0.75 + HIDDEN, 1.0),
    ]
}

fn terminals() -> [Pos2; 4] {
    from_fn(|index| {
        let x = if index % 2 == 0 { TERMINAL_RADIUS } else { SIZE.x - TERMINAL_RADIUS };
        let side = if index < 2 { -1.0 } else { 1.0 };

        pos2(x, SIZE.y / 2.0 + side * SPREAD)
    })
}

/// Draws the mark as large as it fits into the middle of `area`.
pub fn paint(painter: &Painter, area: Rect, colour: Color32) {
    let scale = (area.width() / SIZE.x).min(area.height() / SIZE.y);
    let place = |point: Pos2| area.center() + (point.to_vec2() - SIZE / 2.0) * scale;

    for piece in pieces() {
        painter.line(piece.into_iter().map(place).collect(), Stroke::new(WIRE_WIDTH * scale, colour));
    }
    for terminal in terminals() {
        painter.circle_filled(place(terminal), TERMINAL_RADIUS * scale, colour);
    }
}

/// The mark in white on a square of `background`, for the task bar.
pub fn window_icon(background: Color32) -> IconData {
    const SIDE: u32 = 128;
    const CORNER: f32 = 20.0;
    const MARGIN: f32 = 10.0;

    let side = SIDE as f32;
    let scale = (side - 2.0 * MARGIN) / SIZE.x;
    let (pieces, terminals) = (pieces(), terminals());
    let mut rgba = Vec::with_capacity((SIDE * SIDE * 4) as usize);

    for (y, x) in (0..SIDE).flat_map(|y| (0..SIDE).map(move |x| (y, x))) {
        let from_middle = vec2(x as f32 + 0.5, y as f32 + 0.5) - Vec2::splat(side / 2.0);

        // A pixel is covered by a shape as far as its middle is inside,
        // which smooths the edges over the width of one pixel.
        let covered = |outside: f32| (0.5 - outside).clamp(0.0, 1.0);

        let point = (from_middle / scale + SIZE / 2.0).to_pos2();
        let to_wire = pieces
            .iter()
            .flat_map(|piece| piece.windows(2))
            .map(|ends| distance_to_line(point, ends[0], ends[1]) - WIRE_WIDTH / 2.0);
        let to_terminal = terminals.iter().map(|terminal| point.distance(*terminal) - TERMINAL_RADIUS);
        let mark = covered(to_wire.chain(to_terminal).fold(f32::INFINITY, f32::min) * scale);

        let past_corner = (from_middle.abs() - Vec2::splat(side / 2.0 - CORNER)).max(Vec2::ZERO);
        let square = covered(past_corner.length() - CORNER);

        let [r, g, b, _] = background.lerp_to_gamma(Color32::WHITE, mark).to_array();
        rgba.extend([r, g, b, (square * 255.0).round() as u8]);
    }

    IconData { rgba, width: SIDE, height: SIDE }
}

fn distance_to_line(point: Pos2, from: Pos2, to: Pos2) -> f32 {
    let line = to - from;
    let along = ((point - from).dot(line) / line.length_sq()).clamp(0.0, 1.0);

    point.distance(from + line * along)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_icon_has_the_wires_on_the_background_and_clear_corners() {
        let background = Color32::from_rgb(10, 120, 20);
        let icon = window_icon(background);
        let pixel = |x: u32, y: u32| {
            let start = ((y * icon.width + x) * 4) as usize;
            <[u8; 4]>::try_from(&icon.rgba[start..start + 4]).expect("a pixel has four bytes")
        };

        assert_eq!(icon.rgba.len(), (icon.width * icon.height * 4) as usize);
        assert_eq!(pixel(0, 0)[3], 0);
        // Between the wires where they are farthest apart, and in a terminal.
        assert_eq!(pixel(64, 64), background.to_array());
        assert_eq!(pixel(17, 44), Color32::WHITE.to_array());
    }
}
