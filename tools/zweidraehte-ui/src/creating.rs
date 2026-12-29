//! Making a new project: what it is called, where it goes and the line that its
//! first devices are on.
//!
//! This is one dialog and no sequence of them, since everything else about a
//! project can be changed in the project itself.

use std::path::{Path, PathBuf};

use eframe::egui::{ComboBox, Label, RichText, Ui};
use zweidraehte_editor::creation::{FirstLine, NewProject, create_project};
use zweidraehte_editor::{Error, error_message};
use zweidraehte_project::Medium;

use crate::contents::medium_label;
use crate::dialog::{self, Choice, Heading};
use crate::icons;
use crate::language::texts;
use crate::report::path_field;
use crate::theme::{Palette, strong};

struct Form {
    name: String,
    /// What the proposed folder is in.
    parent: PathBuf,
    /// Where the project goes, as it is shown and can be typed.
    folder: String,
    /// The folder is called like the project until another one is typed.
    is_folder_typed: bool,
    /// That of line 1.1, if there is to be one.
    medium: Option<Medium>,
    problem: Option<String>,
    /// The name is what there is to type first.
    wants_focus: bool,
}

impl Form {
    fn new(parent: PathBuf) -> Self {
        let mut form = Self {
            name: String::new(),
            parent,
            folder: String::new(),
            is_folder_typed: false,
            medium: Some(Medium::Tp1),
            problem: None,
            wants_focus: true,
        };
        form.propose_folder();

        form
    }

    /// A project has its keys and products beside it, so it gets a folder of
    /// its own.
    fn propose_folder(&mut self) {
        if !self.is_folder_typed {
            self.folder = self.parent.join(file_name(&self.name)).display().to_string();
        }
    }

    fn is_complete(&self) -> bool {
        !file_name(&self.name).is_empty() && !self.folder.trim().is_empty()
    }

    fn target(&self) -> PathBuf {
        Path::new(self.folder.trim()).join(format!("{}.knx", file_name(&self.name)))
    }

    fn create(&self) -> Result<PathBuf, Error> {
        let target = self.target();
        let first_line = self.medium.map(|medium| FirstLine {
            area_name: texts().first_area_name.to_owned(),
            line_name: texts().first_line_name.to_owned(),
            medium,
        });
        create_project(&target, &NewProject { name: Some(self.name.trim().to_owned()), first_line })?;

        Ok(target)
    }
}

/// `name` without what cannot be in the name of a file on one of the systems
/// this runs on, as projects are passed on between them.
fn file_name(name: &str) -> String {
    let is_refused = |character: char| character.is_control() || r#"/\:*?"<>|"#.contains(character);
    let name = name.replace(is_refused, "_");

    // A dot in front hides the folder, and one at the end gets lost on Windows.
    name.trim_matches(|character: char| character == '.' || character.is_whitespace()).to_owned()
}

/// What the window has to do for a new project.
pub enum CreationAction {
    PickFolder,
    Open(PathBuf),
}

#[derive(Clone, Copy)]
enum Answer {
    Create,
    Close,
}

/// The new project that the window asks about, if it does.
#[derive(Default)]
pub struct Creation {
    form: Option<Form>,
}

impl Creation {
    /// Ask about a project that gets a folder of its own in `parent`.
    pub fn ask(&mut self, parent: PathBuf) {
        self.form = Some(Form::new(parent));
    }

    pub fn set_folder(&mut self, parent: &Path) {
        if let Some(form) = &mut self.form {
            // The one chosen is there already, and may have other projects.
            form.parent = parent.to_path_buf();
            form.is_folder_typed = false;
            form.propose_folder();
        }
    }

    /// Show the dialog, and return what the window has to do.
    pub fn show(&mut self, ui: &Ui) -> Option<CreationAction> {
        let form = self.form.as_mut()?;
        let mut action = None;

        let choices = [Choice { text: texts().create, answer: Answer::Create, is_enabled: form.is_complete() }];
        let heading = Heading { id: "creation", icon: icons::ADD, title: texts().new_project, width: dialog::WIDTH };
        let answer = dialog::show(ui, &heading, &choices, Answer::Close, |ui| {
            let name = dialog::field(ui, texts().project_name, &mut form.name, "", None);
            if std::mem::take(&mut form.wants_focus) {
                name.request_focus();
            }
            if name.changed() {
                form.propose_folder();
                form.problem = None;
            }

            let before = form.folder.clone();
            if path_field(ui, texts().project_folder, &mut form.folder, texts().choose_folder) {
                action = Some(CreationAction::PickFolder);
            }
            if form.folder != before {
                form.is_folder_typed = true;
                form.problem = None;
            }
            ui.add(Label::new(RichText::new(texts().project_folder_help).weak()).wrap());
            ui.add_space(4.0);

            form.show_line(ui);

            if let Some(problem) = &form.problem {
                ui.add_space(4.0);
                ui.colored_label(Palette::from_ui(ui).error, problem);
            }
        });

        let is_entered = form.is_complete() && dialog::is_entered(ui);
        match answer.or(is_entered.then_some(Answer::Create)) {
            Some(Answer::Create) => match form.create() {
                Ok(path) => {
                    self.form = None;
                    action = Some(CreationAction::Open(path));
                }
                Err(Error::ProjectExists(_)) => form.problem = Some(texts().project_is_there.to_owned()),
                Err(error) => form.problem = Some(error_message(&error)),
            },
            Some(Answer::Close) => self.form = None,
            None => {}
        }

        action
    }
}

impl Form {
    fn show_line(&mut self, ui: &mut Ui) {
        let label = |medium: Option<Medium>| medium.map_or(texts().no_first_line, medium_label);
        let name = ui.label(strong(texts().first_line)).id;

        let combo = ComboBox::from_id_salt("first line").width(ui.available_width()).selected_text(label(self.medium));
        let shown = combo.show_ui(ui, |ui| {
            let media = [Medium::Tp1, Medium::Ip, Medium::Rf, Medium::Pl110].map(Some);
            for medium in media.into_iter().chain([None]) {
                ui.selectable_value(&mut self.medium, medium, label(medium));
            }
        });
        shown.response.labelled_by(name);
        ui.weak(texts().first_line_help);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_becomes_that_of_a_file() {
        for (name, file) in [
            ("Müller house 1.5", "Müller house 1.5"),
            (" A/B: \"new\" ", "A_B_ _new_"),
            ("..", ""),
            ("../house", "_house"),
            ("Phase 2.", "Phase 2"),
        ] {
            assert_eq!(file_name(name), file, "{name:?}");
        }
    }
}
