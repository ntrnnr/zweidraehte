//! The octets of a memory segment or a telegram, sixteen in a row, coloured by
//! what they belong to. Only the rows in sight are drawn.

use std::ops::Range;

use eframe::egui::{
    Align2, Color32, CursorIcon, FontId, Rect, ScrollArea, Sense, StrokeKind, TextStyle, Ui, WidgetInfo, accesskit,
    pos2, vec2,
};

use crate::theme::{Palette, Tint};
use crate::widgets::scroll_to_row;

/// What an octet belongs to. Of several, the last one here counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Owner {
    /// The build knows no more than the octet.
    #[default]
    Unknown,
    Program,
    Parameter,
    Table,
    Pointer,
}

impl Owner {
    pub fn tint(self) -> Tint {
        match self {
            Self::Unknown | Self::Program => Tint::Slate,
            Self::Parameter => Tint::Blue,
            Self::Table => Tint::Violet,
            Self::Pointer => Tint::Green,
        }
    }
}

pub const IN_A_ROW: usize = 16;
const ROW_HEIGHT: f32 = 20.0;

/// The octets to draw, and what is to be seen of them.
#[derive(Default)]
pub struct Hex<'a> {
    /// The address of the first one.
    pub address: usize,
    pub octets: &'a [u8],
    /// Which octets are written, one entry for each: 0 is for one that is
    /// not. All of them are without it.
    pub mask: Option<&'a [u8]>,
    /// One for each octet.
    pub owners: &'a [Owner],
    /// Which octets are keys. They are drawn as dots.
    pub hidden: &'a [Range<u32>],
    pub marked: Option<Range<usize>>,
    pub cursor: Option<usize>,
    /// Which octets are different on the other side, one entry for each.
    pub differing: &'a [bool],
    /// Stands for an octet that is not written, if it is not to be two faint
    /// dots.
    pub gap: Option<&'static str>,
}

impl Hex<'_> {
    pub fn is_hidden(&self, offset: usize) -> bool {
        self.hidden.iter().any(|octets| octets.contains(&(offset as u32)))
    }

    fn is_written(&self, offset: usize) -> bool {
        self.mask.is_none_or(|mask| mask[offset] != 0)
    }

    /// Draw the octets, and scroll to the one at `reveal` where there is one.
    /// Returns the octet that was clicked.
    pub fn show(&self, ui: &mut Ui, reveal: Option<usize>) -> Option<usize> {
        let palette = Palette::from_ui(ui);
        let font = TextStyle::Monospace.resolve(ui.style());
        let digit = ui.fonts_mut(|fonts| fonts.glyph_width(&font, '0'));

        let cell = digit * 2.0 + 8.0;
        let address = digit * 9.0;
        let letters = address + cell * IN_A_ROW as f32 + 20.0;
        let width = letters + digit * IN_A_ROW as f32 + 12.0;
        // A gap in the middle helps to count.
        let x_of = |column: usize| address + cell * column as f32 + if column >= IN_A_ROW / 2 { 8.0 } else { 0.0 };

        ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
        let mut clicked = None;
        let rows = self.octets.len().div_ceil(IN_A_ROW);

        ScrollArea::both().auto_shrink(false).show_rows(ui, ROW_HEIGHT, rows, |ui, in_sight| {
            if let Some(offset) = reveal {
                scroll_to_row(ui, in_sight.start, offset / IN_A_ROW, ROW_HEIGHT);
            }

            for row in in_sight {
                let size = vec2(width.max(ui.available_width()), ROW_HEIGHT);
                let (area, response) = ui.allocate_exact_size(size, Sense::click());
                let start = row * IN_A_ROW;
                let offsets = start..(start + IN_A_ROW).min(self.octets.len());

                response.widget_info(|| {
                    let octets: Vec<_> = offsets.clone().map(|offset| self.text(offset)).collect();
                    let line = format!("{:04X} {}", self.address + start, octets.join(" "));

                    WidgetInfo::labeled(accesskit::Role::ListItem, true, line)
                });

                let y = area.center().y;
                let text = |x: f32, text: &str, colour: Color32, font: &FontId| {
                    ui.painter().text(pos2(area.left() + x, y), Align2::LEFT_CENTER, text, font.clone(), colour);
                };
                text(10.0, &format!("{:04X}", self.address + start), palette.text_weak, &font);

                for offset in offsets.clone() {
                    let column = offset - start;
                    let left = area.left() + x_of(column);
                    let octet = Rect::from_min_size(pos2(left, area.top()), vec2(cell, ROW_HEIGHT));
                    self.paint_octet(ui, &palette, &font, octet, offset);
                }

                for offset in offsets.clone() {
                    let octet = self.octets[offset];
                    let is_plain = self.is_written(offset) && !self.is_hidden(offset);
                    let letter = if is_plain && octet.is_ascii_graphic() { char::from(octet) } else { '·' };
                    text(
                        letters + 8.0 + digit * (offset - start) as f32,
                        &letter.to_string(),
                        palette.text_weak,
                        &font,
                    );
                }

                let pointed = response.interact_pointer_pos().map(|pointer| pointer.x - area.left());
                if response.on_hover_cursor(CursorIcon::PointingHand).clicked()
                    && let Some(x) = pointed
                {
                    clicked =
                        offsets.clone().find(|offset| (x_of(offset - start)..x_of(offset - start) + cell).contains(&x));
                }
            }
        });

        clicked
    }

    /// Two digits, or dots for what is not written or not to be seen.
    fn text(&self, offset: usize) -> String {
        if !self.is_written(offset) {
            self.gap.unwrap_or("··").into()
        } else if self.is_hidden(offset) {
            "••".into()
        } else {
            format!("{:02X}", self.octets[offset])
        }
    }

    fn paint_octet(&self, ui: &Ui, palette: &Palette, font: &FontId, area: Rect, offset: usize) {
        let painter = ui.painter();
        let owner = self.owners.get(offset).copied().unwrap_or_default();

        if self.marked.as_ref().is_some_and(|marked| marked.contains(&offset)) {
            painter.rect_filled(area, 0.0, palette.selected);
        }

        let is_written = self.is_written(offset);
        let colour = match owner {
            _ if !is_written && self.gap.is_some() => palette.text_weak,
            _ if !is_written => palette.border,
            Owner::Unknown | Owner::Program => palette.text,
            owner => palette.tint(owner.tint()),
        };
        painter.text(area.center(), Align2::CENTER_CENTER, self.text(offset), font.clone(), colour);

        if self.differing.get(offset) == Some(&true) {
            painter.hline(area.shrink2(vec2(3.0, 0.0)).x_range(), area.bottom() - 2.0, (2.0, palette.warning));
        }

        if self.cursor == Some(offset) {
            painter.rect_stroke(area.shrink(1.0), 2.0, (1.5, palette.accent), StrokeKind::Inside);
        }
    }
}
