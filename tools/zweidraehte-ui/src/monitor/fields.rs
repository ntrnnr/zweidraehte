//! The fields of one telegram beside its octets. What is selected on one side
//! is marked on the other.

use std::collections::HashSet;
use std::ops::Range;

use eframe::egui::text::LayoutJob;
use eframe::egui::{
    Align2, CentralPanel, CursorIcon, FontId, Frame, Label, Panel, RichText, ScrollArea, Sense, TextFormat, TextStyle,
    Ui, WidgetInfo, accesskit, pos2, vec2,
};
use zweidraehte_dissect::{Dissection, Field, FieldKey, FieldValue, Severity, SourceKind};

use super::names::Names;
use crate::hex::Hex;
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;
use crate::widgets::scroll_to_row;

const ROW_HEIGHT: f32 = 21.0;
const INDENT: f32 = 16.0;

/// Which fields are folded, by their kind, so that the next telegram looks like
/// the one before.
#[derive(Default)]
pub struct FieldLayout {
    folded: HashSet<FieldKey>,
    /// Which source has its octets shown, where the telegram has that many.
    source: Option<SourceKind>,
}

impl FieldLayout {
    /// With what is in `keys` folded at first.
    pub fn folding(keys: &[&str]) -> Self {
        Self { folded: keys.iter().filter_map(|key| FieldKey::find(key)).collect(), source: None }
    }
}

/// Where a field is in the tree: the index at each level.
type FieldPath = Vec<usize>;

pub struct Fields {
    dissection: Dissection,
    selected: Option<FieldPath>,
    /// The octets of keys in each source, which are not to be seen.
    hidden: Vec<Vec<Range<u32>>>,
    /// The user asked for the keys. This ends with the telegram.
    reveals_keys: bool,
    /// Scroll the tree to the selected field.
    reveals_field: bool,
    /// Scroll the octets to this one.
    revealed_octet: Option<usize>,
}

/// A field as a row of the tree.
struct Row<'a> {
    path: FieldPath,
    field: &'a Field,
    is_folded: bool,
}

impl Fields {
    pub fn new(dissection: Dissection) -> Self {
        let hidden = (0..dissection.sources.len()).map(|source| secret_octets(&dissection, source)).collect();

        Self { dissection, selected: None, hidden, reveals_keys: false, reveals_field: false, revealed_octet: None }
    }

    /// Returns an expression for telegrams like this one, if the user wants
    /// to see only those.
    pub fn show(&mut self, ui: &mut Ui, layout: &mut FieldLayout, names: &Names) -> Option<String> {
        let palette = Palette::from_ui(ui);

        // As wide as sixteen octets and their letters, where there is room.
        let width = (ui.available_width() * 0.55).min(600.0);
        Panel::right("octets").resizable(true).default_size(width).min_size(160.0).frame(Frame::new()).show(ui, |ui| {
            self.show_octets(ui, layout);
        });

        CentralPanel::default()
            .frame(Frame::new())
            .show(ui, |ui| {
                for finding in &self.dissection.findings {
                    let colour = match finding.kind.severity() {
                        Severity::Error => palette.error,
                        Severity::Warning => palette.warning,
                        _ => palette.text_weak,
                    };
                    let text = format!("{} {}", icons::PROBLEM, (texts().finding)(&finding.kind));
                    ui.add(Label::new(RichText::new(text).color(colour)).wrap());
                }

                if self.hidden.iter().any(|hidden| !hidden.is_empty()) {
                    let (icon, text) = match self.reveals_keys {
                        true => (icons::HIDE, texts().monitor_hide_keys),
                        false => (icons::REVEAL, texts().monitor_show_keys),
                    };
                    if ui.button(format!("{icon} {text}")).clicked() {
                        self.reveals_keys = !self.reveals_keys;
                    }
                }

                self.show_tree(ui, layout, names)
            })
            .inner
    }

    /// All fields with what is wrong, as they are shown.
    pub fn as_text(&self, names: &Names) -> String {
        let mut rows = Vec::new();
        collect(&self.dissection.layers, &mut Vec::new(), &|_| true, &mut rows);

        let findings = self.dissection.findings.iter().map(|finding| (texts().finding)(&finding.kind));
        let fields = rows.into_iter().map(|row| {
            let indent = "  ".repeat(row.path.len() - 1);
            let bits = self.dissection.shown_bits(row.field).map(|bits| format!("{bits}  ")).unwrap_or_default();

            match self.value_of(row.field, names) {
                Some(value) => format!("{indent}{bits}{}: {value}", row.field.label),
                None => format!("{indent}{bits}{}", row.field.label),
            }
        });

        findings.chain(fields).collect::<Vec<_>>().join("\n")
    }

    /// The octets of the frame. A key is as hidden in them as it is on the
    /// screen: what is copied is often sent to somebody else.
    pub fn as_octets(&self) -> String {
        let hidden = if self.reveals_keys { &[] } else { self.hidden.first().map_or(&[][..], Vec::as_slice) };

        octets_without(&self.dissection, hidden)
    }

    fn show_octets(&mut self, ui: &mut Ui, layout: &mut FieldLayout) {
        let sources = &self.dissection.sources;
        // The choice stays for the next telegram that has such a source.
        let mut shown = sources.iter().position(|source| Some(source.kind) == layout.source).unwrap_or_default();
        if sources.len() > 1 {
            ui.horizontal(|ui| {
                for (index, source) in sources.iter().enumerate() {
                    let name = match source.kind {
                        SourceKind::Reassembled => texts().monitor_reassembled,
                        SourceKind::Decrypted => texts().monitor_decrypted,
                        _ => texts().monitor_frame,
                    };
                    if ui.selectable_label(index == shown, name).clicked() {
                        shown = index;
                        layout.source = Some(source.kind);
                    }
                }
            });
        }

        let Some(source) = sources.get(shown) else { return };
        let marked = self.selected.as_ref().and_then(|path| octets_of(self.field_at(path), shown));
        let hidden: &[Range<u32>] = if self.reveals_keys { &[] } else { &self.hidden[shown] };

        let hex = Hex { octets: &source.octets, hidden, marked, ..Hex::default() };
        let revealed = self.revealed_octet.take();
        // Each has a scroll position of its own.
        let Some(octet) = ui.push_id(shown, |ui| hex.show(ui, revealed)).inner else { return };

        // The narrowest field says the most about the octet. Of several that
        // share it, that is the first one.
        let mut fields = Vec::new();
        collect(&self.dissection.layers, &mut Vec::new(), &|_| true, &mut fields);
        let innermost = fields
            .into_iter()
            .filter(|row| octets_of(row.field, shown).is_some_and(|octets| octets.contains(&octet)))
            .min_by_key(|row| (row.field.at.map(|at| at.len), std::cmp::Reverse(row.path.len())));
        let Some(path) = innermost.map(|row| row.path) else { return };

        // It is of no use in a folded branch.
        for length in 1..path.len() {
            layout.folded.remove(&self.field_at(&path[..length]).key);
        }
        self.selected = Some(path);
        self.reveals_field = true;
        ui.ctx().request_repaint();
    }

    fn field_at(&self, path: &[usize]) -> &Field {
        let (first, rest) = path.split_first().expect("a path has at least one step");

        rest.iter().fold(&self.dissection.layers[*first], |field, index| &field.children[*index])
    }

    fn show_tree(&mut self, ui: &mut Ui, layout: &mut FieldLayout, names: &Names) -> Option<String> {
        let palette = Palette::from_ui(ui);
        let mut rows = Vec::new();
        collect(&self.dissection.layers, &mut Vec::new(), &|field| !layout.folded.contains(&field.key), &mut rows);

        let revealed = std::mem::take(&mut self.reveals_field)
            .then(|| rows.iter().position(|row| Some(&row.path) == self.selected.as_ref()))
            .flatten();
        let mut clicked = None;
        let mut folded = None;
        let mut wanted = None;

        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::both().id_salt("fields").auto_shrink(false).show_rows(
            ui,
            ROW_HEIGHT,
            rows.len(),
            |ui, in_sight| {
                if let Some(row) = revealed {
                    scroll_to_row(ui, in_sight.start, row, ROW_HEIGHT);
                }

                for row in &rows[in_sight] {
                    let text = self.text_of(ui, &palette, row.field, names);
                    let spoken = text.text.clone();
                    let galley = ui.painter().layout_job(text);

                    let indent = 8.0 + INDENT * (row.path.len() - 1) as f32;
                    let width = (indent + INDENT + galley.size().x + 8.0).max(ui.available_width());
                    let (area, response) = ui.allocate_exact_size(vec2(width, ROW_HEIGHT), Sense::click());

                    let is_selected = self.selected.as_ref() == Some(&row.path);
                    if is_selected {
                        ui.painter().rect_filled(area, 0.0, palette.selected);
                    } else if response.hovered() {
                        ui.painter().rect_filled(area, 0.0, palette.hovered);
                    }

                    if !row.field.children.is_empty() {
                        let caret = if row.is_folded { icons::EXPAND } else { icons::COLLAPSE };
                        let at = pos2(area.left() + indent, area.center().y);
                        let font = FontId::proportional(12.0);
                        ui.painter().text(at, Align2::LEFT_CENTER, caret, font, palette.text_weak);
                    }
                    let at = pos2(area.left() + indent + INDENT, area.center().y - galley.size().y / 2.0);
                    ui.painter().galley(at, galley, palette.text);

                    response
                        .widget_info(|| WidgetInfo::selected(accesskit::Role::TreeItem, true, is_selected, &spoken));
                    let response = response.on_hover_cursor(CursorIcon::PointingHand);
                    if let Some(expression) = row.field.to_expression() {
                        response.context_menu(|ui| {
                            if ui.button((texts().monitor_only)(&expression)).clicked() {
                                wanted = Some(expression);
                            }
                        });
                    }

                    let is_on_caret = response
                        .interact_pointer_pos()
                        .is_some_and(|pointer| (indent..indent + INDENT).contains(&(pointer.x - area.left())));
                    let folds = (response.clicked() && is_on_caret) || response.double_clicked();
                    if folds && !row.field.children.is_empty() {
                        folded = Some((row.field.key, row.is_folded));
                    }
                    if response.clicked() {
                        clicked = Some(row.path.clone());
                    }
                }
            },
        );

        if let Some((key, is_folded)) = folded {
            if is_folded {
                layout.folded.remove(&key);
            } else {
                layout.folded.insert(key);
            }
        }
        if let Some(path) = clicked {
            // Its octets may be those of another source.
            if let Some(at) = self.field_at(&path).at {
                layout.source = Some(self.dissection.sources[at.source].kind);
                self.revealed_octet = Some(at.octets().start);
            }
            self.selected = Some(path);
            ui.ctx().request_repaint();
        }

        wanted
    }

    /// The bits of the field if it has only some of an octet, its name and its
    /// value.
    fn text_of(&self, ui: &Ui, palette: &Palette, field: &Field, names: &Names) -> LayoutJob {
        let body = TextStyle::Body.resolve(ui.style());
        let mut text = LayoutJob::default();

        if let Some(bits) = self.dissection.shown_bits(field) {
            let font = TextStyle::Monospace.resolve(ui.style());
            text.append(&format!("{bits}  "), 0.0, TextFormat::simple(font, palette.text_weak));
        }

        if let Some(value) = self.value_of(field, names) {
            text.append(&format!("{}: ", field.label), 0.0, TextFormat::simple(body.clone(), palette.text_weak));
            text.append(&value, 0.0, TextFormat::simple(body, palette.text));
        } else {
            text.append(&field.label, 0.0, TextFormat::simple(body, palette.text));
        }

        text
    }

    /// `None` for a field that only holds others.
    fn value_of(&self, field: &Field, names: &Names) -> Option<String> {
        Some(match field.value {
            FieldValue::None => return None,
            FieldValue::Individual(address) => names.individual(address),
            FieldValue::Group(address) => names.group(address),
            _ if self.reveals_keys => field.revealed_value().to_string(),
            _ => field.shown_value().to_string(),
        })
    }
}

/// The octets of the frame, with dots for those of a key.
pub fn frame_octets(dissection: &Dissection) -> String {
    octets_without(dissection, &secret_octets(dissection, 0))
}

fn octets_without(dissection: &Dissection, hidden: &[Range<u32>]) -> String {
    let Some(frame) = dissection.sources.first() else { return String::new() };
    let is_hidden = |at: usize| hidden.iter().any(|hidden| hidden.contains(&(at as u32)));
    let octets = frame.octets.iter().enumerate();
    let octets = octets.map(|(at, octet)| if is_hidden(at) { "••".to_owned() } else { format!("{octet:02X}") });

    octets.collect::<Vec<_>>().join(" ")
}

/// The octets of keys and passwords in a source.
fn secret_octets(dissection: &Dissection, source: usize) -> Vec<Range<u32>> {
    let secrets = dissection.fields().filter(|field| field.is_secret);
    let octets = secrets.filter_map(|field| octets_of(field, source));

    octets.map(|octets| octets.start as u32..octets.end as u32).collect()
}

/// The octets of a source that the field has at least a bit of.
fn octets_of(field: &Field, source: usize) -> Option<Range<usize>> {
    field.at.filter(|at| at.source == source).map(|at| at.octets())
}

/// Append `fields` to `rows`, each followed by what is below it as far as
/// `is_open` says so.
fn collect<'a>(fields: &'a [Field], above: &mut FieldPath, is_open: &impl Fn(&Field) -> bool, rows: &mut Vec<Row<'a>>) {
    for (index, field) in fields.iter().enumerate() {
        above.push(index);
        let is_folded = !is_open(field);
        rows.push(Row { path: above.clone(), field, is_folded });
        if !is_folded {
            collect(&field.children, above, is_open, rows);
        }
        above.pop();
    }
}
