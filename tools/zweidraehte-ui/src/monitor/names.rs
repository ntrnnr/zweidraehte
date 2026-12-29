//! Which project the monitor has its names and data types from.

use std::path::{Path, PathBuf};

use eframe::egui::Ui;
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::{Dissection, Dissector, Opening, Value, Values};
use zweidraehte_editor::Session;
use zweidraehte_editor::monitor::{Directory, Frame as Telegram};
use zweidraehte_ets_files::vocabulary::Format;

use crate::home::project_name;
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;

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
    /// The projects that are open.
    projects: Vec<PathBuf>,
    shown_last: Option<PathBuf>,
    /// The project in front is `shown_last`, and the monitor is a part of it.
    is_in_project: bool,
    basis: Option<Basis>,
    directory: Directory,
    revision: u64,
}

impl Names {
    /// Look at the open projects, and at the one `in_front`. Returns the one
    /// that the names come from.
    pub fn update<'a>(
        &mut self,
        projects: impl Iterator<Item = &'a Session>,
        in_front: Option<&Path>,
    ) -> Option<&'a Session> {
        let path = |session: &&'a Session| session.editor().path();
        let projects: Vec<&Session> = projects.collect();

        if !projects.iter().map(path).eq(self.projects.iter().map(PathBuf::as_path)) {
            self.projects = projects.iter().map(|session| path(session).to_owned()).collect();
        }
        self.is_in_project = in_front.is_some();
        if let Some(project) = in_front
            && self.shown_last.as_deref() != Some(project)
        {
            self.shown_last = Some(project.to_owned());
        }

        // A project that was chosen and closed since has no names to give. They
        // come back with it.
        let source = self.source().and_then(|source| projects.iter().copied().find(|session| path(session) == source));
        let basis = source.map(|session| Basis {
            project: path(&session).to_owned(),
            revision: session.editor().revision(),
            vocabulary: session.vocabulary_revision(),
        });
        if basis == self.basis {
            return source;
        }

        self.basis = basis;
        self.directory = source
            .map(|session| Directory::new(session.editor().project(), session.datapoint_types()))
            .unwrap_or_default();
        self.revision += 1;

        source
    }

    /// Counts up whenever something may be called differently.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The project to take the names from.
    pub fn source(&self) -> Option<&Path> {
        // In a project everything is called as it is there.
        let choice = if self.is_in_project { &Choice::Automatic } else { &self.choice };

        match choice {
            Choice::None => None,
            Choice::Project(path) => Some(path),
            Choice::Automatic => {
                let shown_last = self.shown_last.as_ref().filter(|shown| self.projects.contains(shown));

                shown_last.or(self.projects.first()).map(PathBuf::as_path)
            }
        }
    }

    /// A button that says which project it is, with the others in its menu.
    /// There is none where there is nothing to choose: without a project, and
    /// within one.
    pub fn show_menu(&mut self, ui: &mut Ui) {
        if self.is_in_project || self.projects.is_empty() {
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
            // The names change with the next frame.
            ui.ctx().request_repaint();
        }
    }

    pub fn dissect(&self, telegram: &Telegram, opening: Option<&Opening>) -> Dissection {
        telegram.dissect(Dissector::default().with_values(&self.directory).with_opening(opening))
    }

    /// What `value` means to `group`, or else its octets.
    pub fn value(&self, group: GroupAddress, value: &Value) -> String {
        self.directory.decode(group, value).map_or_else(|_| octets_of(value), |decoded| decoded.text)
    }

    pub fn group_name(&self, address: GroupAddress) -> Option<&str> {
        self.directory.group_name(address)
    }

    /// The datapoint type of a group address, and how to read and write it.
    pub fn data_type(&self, address: GroupAddress) -> Option<(&str, &Format)> {
        self.directory.data_type(address)
    }

    /// Whether the devices take only secured telegrams to the group address.
    pub fn is_secured(&self, address: GroupAddress) -> bool {
        self.directory.is_secured(address)
    }

    pub fn device_name(&self, address: IndividualAddress) -> Option<&str> {
        self.directory.device_name(address)
    }

    /// The device of the project that has `address`.
    pub fn device(&self, address: IndividualAddress) -> Option<Item> {
        self.directory.device_id(address).cloned().map(Item::Device)
    }

    pub fn net(&self, address: GroupAddress) -> Option<Item> {
        self.directory.net_id(address).cloned().map(Item::Net)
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

/// The octets of a value. What they mean takes a datapoint type.
pub fn octets_of(value: &Value) -> String {
    match value {
        Value::Short(value) => format!("{value:02X}"),
        Value::Octets(octets) => octets.iter().map(|octet| format!("{octet:02X}")).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}

fn with_name(address: impl std::fmt::Display, name: Option<&str>) -> String {
    match name {
        Some(name) => format!("{address} {name}"),
        None => address.to_string(),
    }
}
