//! Which project the monitor has its names and data types from.

use std::path::{Path, PathBuf};

use eframe::egui::{Ui, ViewportId};
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::Dissection;
use zweidraehte_editor::Session;
use zweidraehte_editor::monitor::{Directory, Frame as Telegram};

use crate::home::project_name;
use crate::icons;
use crate::language::texts;

/// What the user wants the names from.
#[derive(Default, Clone, PartialEq, Eq)]
enum Choice {
    /// The project that is shown, or was shown last.
    #[default]
    Automatic,
    Project(PathBuf),
    None,
}

/// What a directory was made from. Another one is due when it differs.
#[derive(PartialEq, Eq)]
struct Basis {
    project: PathBuf,
    revision: u64,
    vocabulary: u64,
}

#[derive(Default)]
pub struct Names {
    choice: Choice,
    /// The projects that are open, by the last frame of the main window.
    projects: Vec<PathBuf>,
    shown_last: Option<PathBuf>,
    basis: Option<Basis>,
    directory: Directory,
}

impl Names {
    /// Look at the open projects, of which `shown` is the one in the main
    /// window. Returns whether anything is called differently now.
    pub fn update<'a>(&mut self, projects: impl Iterator<Item = &'a Session>, shown: Option<&Path>) -> bool {
        let path = |session: &&'a Session| session.editor().path();
        let projects: Vec<&Session> = projects.collect();

        if !projects.iter().map(path).eq(self.projects.iter().map(PathBuf::as_path)) {
            self.projects = projects.iter().map(|session| path(session).to_owned()).collect();
        }
        if let Some(shown) = shown
            && self.shown_last.as_deref() != Some(shown)
        {
            self.shown_last = Some(shown.to_owned());
        }

        // A project that was chosen and closed since has no names to give. They
        // come back with it.
        let source = self.source().and_then(|source| projects.iter().find(|session| path(session) == source));
        let basis = source.map(|session| Basis {
            project: path(session).to_owned(),
            revision: session.editor().revision(),
            vocabulary: session.vocabulary_revision(),
        });
        if basis == self.basis {
            return false;
        }

        self.basis = basis;
        self.directory = source
            .map(|session| Directory::new(session.editor().project(), session.datapoint_types()))
            .unwrap_or_default();

        true
    }

    /// The project to take the names from.
    fn source(&self) -> Option<&Path> {
        match &self.choice {
            Choice::None => None,
            Choice::Project(path) => Some(path),
            Choice::Automatic => {
                let shown_last = self.shown_last.as_ref().filter(|shown| self.projects.contains(shown));

                shown_last.or(self.projects.first()).map(PathBuf::as_path)
            }
        }
    }

    /// A button that says which project it is, with the others in its menu.
    /// There is none while there is nothing to choose from.
    pub fn show_menu(&mut self, ui: &mut Ui) {
        if self.projects.is_empty() {
            return;
        }

        let source = self.source().map_or_else(|| texts().monitor_names_none.to_owned(), project_name);
        let label = format!("{}  {}", (texts().monitor_names)(&source), icons::COLLAPSE);
        let before = self.choice.clone();

        ui.menu_button(label, |ui| {
            ui.selectable_value(&mut self.choice, Choice::Automatic, texts().monitor_names_automatic);
            ui.selectable_value(&mut self.choice, Choice::None, texts().monitor_names_none);
            ui.separator();
            for path in &self.projects {
                ui.selectable_value(&mut self.choice, Choice::Project(path.clone()), project_name(path));
            }
        })
        .response
        .on_hover_text(texts().monitor_names_help);

        if self.choice != before {
            // The projects are with the main window.
            ui.ctx().request_repaint_of(ViewportId::ROOT);
        }
    }

    pub fn dissect(&self, telegram: &Telegram) -> Dissection {
        super::dissect(telegram, &self.directory)
    }

    /// `address`, followed by the name of the device.
    pub fn individual(&self, address: IndividualAddress) -> String {
        with_name(address, self.directory.device_name(address))
    }

    /// `address`, followed by the name of the group address.
    pub fn group(&self, address: GroupAddress) -> String {
        with_name(address, self.directory.group_name(address))
    }
}

fn with_name(address: impl std::fmt::Display, name: Option<&str>) -> String {
    match name {
        Some(name) => format!("{address} {name}"),
        None => address.to_string(),
    }
}
