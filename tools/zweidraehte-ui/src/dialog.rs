//! The box in front of the window that asks for something: a title bar, what
//! it is about, and a row of buttons.

use eframe::egui::{
    Align, AsIdSalt, Button, Color32, CornerRadius, Frame, Id, Key, Label, Layout, Margin, Modal, Response, RichText,
    ScrollArea, TextEdit, Ui, Widget, vec2,
};

use crate::icons;
use crate::language::texts;
use crate::theme::{Palette, strong};
use crate::widgets::icon_button;

/// How wide a dialog is that has no need for more.
pub const WIDTH: f32 = 460.0;
const ROUNDING: u8 = 5;

/// How high a list in a question gets before it scrolls.
const LIST_HEIGHT: f32 = 220.0;

/// What the title bar of a dialog shows. The identifier keeps two dialogs
/// apart that are open at once, as when the window is closed over another.
pub struct Heading<'a> {
    pub id: &'static str,
    pub icon: &'static str,
    pub title: &'a str,
    pub width: f32,
}

/// One of the buttons besides "Cancel".
pub struct Choice<T> {
    pub text: &'static str,
    pub answer: T,
    pub is_enabled: bool,
}

impl<T> Choice<T> {
    pub fn new(text: &'static str, answer: T) -> Self {
        Self { text, answer, is_enabled: true }
    }
}

/// Show a dialog around `body`, and return the answer once there is one. The
/// first of `choices` is the one that the dialog is for. The close button, a
/// click beside the dialog and `Escape` are all `cancel`.
pub fn show<T: Copy>(
    ui: &Ui,
    heading: &Heading<'_>,
    choices: &[Choice<T>],
    cancel: T,
    body: impl FnOnce(&mut Ui),
) -> Option<T> {
    show_with(ui, heading, choices, (texts().cancel, cancel), body)
}

/// The same for a dialog that has nothing to cancel: `last` is its last button,
/// and the answer that closes it.
pub fn show_with<T: Copy>(
    ui: &Ui,
    heading: &Heading<'_>,
    choices: &[Choice<T>],
    last: (&str, T),
    body: impl FnOnce(&mut Ui),
) -> Option<T> {
    let (last_text, cancel) = last;
    let palette = Palette::from_ui(ui);
    let mut answer = None;

    let frame = Frame::popup(ui.style()).fill(palette.surface).inner_margin(0).corner_radius(ROUNDING);
    let modal = Modal::new(Id::unique(heading.id)).frame(frame).show(ui.ctx(), |ui| {
        ui.set_width(heading.width);
        ui.spacing_mut().item_spacing.y = 0.0;

        let top = CornerRadius { nw: ROUNDING, ne: ROUNDING, sw: 0, se: 0 };
        Frame::new().fill(palette.title).corner_radius(top).inner_margin(Margin::symmetric(12, 6)).show(ui, |ui| {
            ui.visuals_mut().override_text_color = Some(palette.on_title);

            row(ui, 26.0, |ui| {
                if icon_button(ui, true, icons::CLOSE, texts().dismiss).clicked() {
                    answer = Some(cancel);
                }

                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.label(RichText::new(heading.icon).size(18.0));
                    ui.add(Label::new(strong(heading.title)).truncate());
                });
            });
        });

        Frame::new().inner_margin(16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 6.0;
            body(ui);
        });

        let bottom = CornerRadius { nw: 0, ne: 0, sw: ROUNDING, se: ROUNDING };
        let footer = Frame::new().fill(palette.panel).corner_radius(bottom).inner_margin(Margin::symmetric(12, 10));
        let footer = footer.show(ui, |ui| {
            row(ui, 28.0, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;

                // From the right, so the last one comes first.
                if ui.add(button(last_text)).clicked() {
                    answer = Some(cancel);
                }
                for (index, choice) in choices.iter().enumerate().rev() {
                    let button = match index {
                        0 => main_button(choice.text, palette.title, palette.on_title),
                        _ => button(choice.text),
                    };

                    if ui.add_enabled(choice.is_enabled, button).clicked() {
                        answer = Some(choice.answer);
                    }
                }
            });
        });
        let area = footer.response.rect;
        ui.painter().hline(area.x_range(), area.top(), palette.border_stroke());
    });

    answer.or(modal.should_close().then_some(cancel))
}

/// Whether Enter was pressed in a field, and not on a button, which it presses.
pub fn is_entered(ui: &Ui) -> bool {
    ui.input(|input| input.key_pressed(Key::Enter)) && !ui.memory(|memory| memory.focused().is_some())
}

/// A field with its name above it, and below it what is wrong with the text, or
/// else what belongs there.
pub fn field(ui: &mut Ui, label: &str, text: &mut String, rule: &str, problem: Option<&str>) -> Response {
    let palette = Palette::from_ui(ui);

    let name = ui.label(strong(label)).id;
    let input = TextEdit::singleline(text).id_salt(label).desired_width(f32::INFINITY);
    let input = input.margin(Margin::symmetric(8, 5)).ui(ui).labelled_by(name);

    match problem {
        Some(problem) => _ = ui.colored_label(palette.error, problem),
        None if !rule.is_empty() => _ = ui.weak(rule),
        None => {}
    }
    ui.add_space(4.0);

    input
}

/// Something laid out from the right, in one line of the full width.
fn row(ui: &mut Ui, height: f32, contents: impl FnOnce(&mut Ui)) {
    let size = vec2(ui.available_width(), height);
    ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), contents);
}

fn button(text: &str) -> Button<'_> {
    Button::new(text).min_size(vec2(88.0, 28.0))
}

fn main_button(text: &str, fill: Color32, colour: Color32) -> Button<'_> {
    Button::new(strong(text).color(colour)).fill(fill).min_size(vec2(88.0, 28.0))
}

/// Something that is only done once the user has agreed to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub title: String,
    pub reasons: Vec<Reason>,
    /// The button that agrees.
    pub yes: &'static str,
}

impl Question {
    /// Ask about both at once. What `other` says in the same words goes into
    /// one list.
    pub fn merge(&mut self, other: Self) {
        for reason in other.reasons {
            match self.reasons.iter_mut().find(|known| known.text == reason.text) {
                Some(known) => {
                    let new = reason.list.into_iter().filter(|name| !known.list.contains(name));
                    known.list.extend(new.collect::<Vec<_>>());
                }
                None => self.reasons.push(reason),
            }
        }
    }
}

/// A paragraph of a question, and the things that it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub text: String,
    pub list: Vec<String>,
}

/// Ask `question`. `None` until there is an answer.
pub fn ask(ui: &Ui, question: &Question) -> Option<bool> {
    let heading = Heading { id: "question", icon: icons::PROBLEM, title: &question.title, width: WIDTH };

    show(ui, &heading, &[Choice::new(question.yes, true)], false, |ui| {
        for (index, reason) in question.reasons.iter().enumerate() {
            if index > 0 {
                ui.add_space(10.0);
            }
            ui.add(Label::new(&reason.text).wrap());

            if !reason.list.is_empty() {
                show_list(ui, index, LIST_HEIGHT, &reason.list);
            }
        }
    })
}

/// Things in a frame, which scrolls once it is higher than `height`. `id`
/// tells it from others in the same dialog.
pub fn show_list(ui: &mut Ui, id: impl AsIdSalt, height: f32, list: &[String]) {
    let palette = Palette::from_ui(ui);
    let frame = Frame::new().fill(palette.panel).stroke(palette.border_stroke()).corner_radius(3).inner_margin(8);

    frame.show(ui, |ui| {
        ScrollArea::vertical().id_salt(id).max_height(height).auto_shrink([false, true]).show(ui, |ui| {
            for name in list {
                ui.add(Label::new(name).truncate());
            }
        });
    });
}
