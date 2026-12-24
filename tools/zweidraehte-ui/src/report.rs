//! What a long operation with a file of ETS shows: that it runs, and what it
//! could not do.

use eframe::egui::{
    Align, Frame, Label, Layout, Margin, Panel, Response, RichText, ScrollArea, TextEdit, Ui, Widget, vec2,
};

use crate::dialog::{self, Choice, Heading, Reason};
use crate::icons;
use crate::language::texts;
use crate::theme::{Palette, strong};
use crate::widgets::icon_button;

const WIDTH: f32 = 720.0;
const HEIGHT: f32 = 480.0;

/// Things under one heading come first where it is more urgent.
pub type Described = (u8, &'static str, String);

/// The outcome of an import or an export.
pub struct Report {
    pub id: &'static str,
    pub icon: &'static str,
    pub title: String,
    pub summary: String,
    /// What `notes` have in common.
    pub introduction: &'static str,
    pub notes: Vec<Reason>,
}

impl Report {
    /// Returns whether it was closed.
    pub fn show(&self, ui: &Ui) -> bool {
        let heading = Heading { id: self.id, icon: self.icon, title: &self.title, width: WIDTH };
        let choices = [Choice { text: texts().copy_report, answer: false, is_enabled: !self.notes.is_empty() }];

        let answer = dialog::show_with(ui, &heading, &choices, (texts().close, true), |ui| {
            ui.label(&self.summary);
            if self.notes.is_empty() {
                return;
            }

            ui.label(self.introduction);
            ScrollArea::vertical().max_height(HEIGHT).auto_shrink([false, true]).show(ui, |ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
                for note in &self.notes {
                    ui.add_space(8.0);
                    ui.add(Label::new(strong(&note.text)).wrap());
                    for entry in &note.list {
                        ui.add(Label::new(entry).wrap());
                    }
                }
            });
        });
        if answer == Some(false) {
            ui.ctx().copy_text(self.as_text());
        }

        answer == Some(true)
    }

    fn as_text(&self) -> String {
        let mut text = format!("{}\n", self.summary);
        for note in &self.notes {
            text += &format!("\n{}\n", note.text);
            text.extend(note.list.iter().map(|entry| format!("- {entry}\n")));
        }

        text
    }
}

/// The notes under a heading for each kind, those first that need something
/// done.
pub fn grouped<T>(notes: &[T], describe: fn(&T) -> Described) -> Vec<Reason> {
    let mut groups: Vec<(u8, Reason)> = Vec::new();
    for note in notes {
        let (rank, text, entry) = describe(note);
        match groups.iter_mut().find(|(_, group)| group.text == text) {
            Some((_, group)) => group.list.push(entry),
            None => groups.push((rank, Reason { text: text.to_owned(), list: vec![entry] })),
        }
    }
    groups.sort_by_key(|(rank, _)| *rank);

    groups.into_iter().map(|(_, group)| group).collect()
}

/// A bar at the top of the window while something goes on beside it.
pub fn show_running(ui: &mut Ui, id: &'static str, text: &str) {
    let frame = Frame::new().fill(Palette::from_ui(ui).panel).inner_margin(8);
    Panel::top(id).frame(frame).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(text);
        });
    });
}

/// A field for a path, with a button for the file dialog. Returns whether the
/// button was pressed.
pub fn path_field(ui: &mut Ui, label: &str, path: &mut String, button: &str) -> bool {
    let name = ui.label(strong(label)).id;
    let mut is_clicked = false;

    // From the right, so the field gets what the button leaves.
    let size = vec2(ui.available_width(), 28.0);
    ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), |ui| {
        is_clicked = icon_button(ui, true, icons::OPEN, button).clicked();
        let input = TextEdit::singleline(path).id_salt(label).desired_width(f32::INFINITY);
        input.margin(Margin::symmetric(8, 5)).ui(ui).labelled_by(name);
    });

    is_clicked
}

pub fn password_field(ui: &mut Ui, label: &str, password: &mut String, help: &str) -> Response {
    ui.add_space(4.0);
    let name = ui.label(strong(label)).id;
    let input = TextEdit::singleline(password).password(true).desired_width(f32::INFINITY);
    let input = input.margin(Margin::symmetric(8, 5)).ui(ui).labelled_by(name);
    ui.add(Label::new(RichText::new(help).weak()).wrap());

    input
}
