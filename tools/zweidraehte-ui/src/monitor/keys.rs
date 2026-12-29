//! Where the keys come from that the monitor opens telegrams with.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use eframe::egui::{Button, Context, Frame, Label, Panel, RichText, Ui};
use rfd::AsyncFileDialog;
use zweidraehte_editor::monitor::KeyRing;
use zweidraehte_editor::{Session, error_message};

use crate::files::FilePicker;
use crate::home::project_name;
use crate::icons;
use crate::language::texts;
use crate::secrets::KeyringPassword;
use crate::theme::Palette;

/// The keys of the project that the names are from, and of any number of
/// keyring files. The files are for a telegram that the project knows no key
/// for, or for a monitor without a project; they give no names.
///
/// Neither the files nor their passwords are remembered beyond the window.
#[derive(Default)]
pub struct MonitorKeys {
    /// The user wants no keys of a project.
    leaves_out_project: bool,
    project: Option<ProjectKeys>,
    files: Vec<(PathBuf, KeyRing)>,
    /// All of them together.
    ring: KeyRing,
    revision: u64,
    has_other_files: bool,

    picker: FilePicker<()>,
    password: Option<KeyringPassword>,
}

struct ProjectKeys {
    basis: Basis,
    ring: KeyRing,
    /// Why they cannot be read. Those from before are used then.
    problem: Option<String>,
}

/// What the keys were read from. They have to be read again when it differs.
#[derive(PartialEq, Eq)]
struct Basis {
    path: PathBuf,
    /// The addresses are those of the project as it is edited.
    revision: u64,
    written: Option<SystemTime>,
}

impl MonitorKeys {
    /// Look at `project`, whose names are shown. Returns whether there are other
    /// keys than before.
    pub fn update(&mut self, project: Option<&Session>) -> bool {
        let project = project.filter(|_| !self.leaves_out_project);
        let basis = project.map(|session| Basis {
            path: session.editor().path().to_owned(),
            revision: session.editor().revision(),
            written: session.editor().keys_written(),
        });

        let is_same = basis.as_ref() == self.project.as_ref().map(|project| &project.basis);
        if is_same && !std::mem::take(&mut self.has_other_files) {
            return false;
        }
        if !is_same {
            let before = self.project.take();
            self.project = project.zip(basis).map(|(session, basis)| ProjectKeys::read(session, basis, before));
        }

        let of_project = self.project.as_ref().map(|project| project.ring.clone()).unwrap_or_default();
        let ring = self.files.iter().fold(of_project, |ring, (_, file)| ring.with(file.clone()));
        if ring == self.ring {
            return false;
        }
        self.ring = ring;
        self.revision += 1;

        true
    }

    pub fn ring(&self) -> &KeyRing {
        &self.ring
    }

    /// Counts up whenever there are other keys.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// A button that says where the keys are from, with the choice in its menu.
    /// `project` is the one that the names are from.
    pub fn show_menu(&mut self, ui: &mut Ui, project: Option<&Path>) {
        let project = project.map(project_name);
        let of_project = project.as_ref().filter(|_| !self.leaves_out_project).cloned();
        let sources: Vec<String> =
            of_project.into_iter().chain(self.files.iter().map(|(file, _)| name(file))).collect();
        let sources = if sources.is_empty() { texts().monitor_names_none.to_owned() } else { sources.join(", ") };
        let label = format!("{}  {}", (texts().monitor_keys)(&sources), icons::COLLAPSE);

        ui.menu_button(label, |ui| {
            if let Some(project) = &project {
                let mut is_used = !self.leaves_out_project;
                if ui.checkbox(&mut is_used, (texts().monitor_keys_project)(project)).changed() {
                    self.leaves_out_project = !is_used;
                    ui.ctx().request_repaint();
                }
            }

            let mut removed = None;
            for (index, (file, _)) in self.files.iter().enumerate() {
                let text = format!("{} {}", icons::FORGET, (texts().monitor_keys_remove)(&name(file)));
                if ui.button(text).on_hover_text(file.display().to_string()).clicked() {
                    removed = Some(index);
                }
            }
            if let Some(index) = removed {
                self.files.remove(index);
                self.has_other_files = true;
                ui.ctx().request_repaint();
            }

            ui.separator();
            if ui.add(Button::new(format!("{} {}", icons::OPEN, texts().monitor_keys_open))).clicked() {
                self.pick_file(ui.ctx());
            }
        })
        .response
        .on_hover_text(texts().monitor_keys_help);
    }

    /// Ask for a keyring file to open.
    pub fn pick_file(&mut self, context: &Context) {
        let dialog = AsyncFileDialog::new()
            .set_title(texts().monitor_keys_open)
            .add_filter(texts().keyring, &["knxkeys"])
            .pick_file();

        self.picker.show(context, (), dialog);
    }

    /// Say if the keys of the project cannot be read, as every telegram would
    /// look as if the project had no key for it.
    pub fn show_problem(&self, ui: &mut Ui) {
        let Some(problem) = self.project.as_ref().and_then(|project| project.problem.as_ref()) else { return };
        let palette = Palette::from_ui(ui);

        let frame = Frame::new().fill(palette.panel).inner_margin(8);
        Panel::top("monitor keys").frame(frame).show(ui, |ui| {
            let text = RichText::new((texts().monitor_keys_problem)(problem)).color(palette.error);
            ui.add(Label::new(text).wrap());
        });
    }

    pub fn ask_for_password(&mut self, file: PathBuf) {
        self.password = Some(KeyringPassword::new(file));
    }

    pub fn has_dialog(&self) -> bool {
        self.password.is_some()
    }

    pub fn show_dialog(&mut self, ui: &Ui) {
        if let Some(((), files)) = self.picker.take()
            && let Some(file) = files.into_iter().next()
        {
            self.ask_for_password(file);
        }

        let Some(mut form) = self.password.take() else { return };
        match form.show(ui, texts().monitor_keys_open, icons::OPEN, texts().monitor_keys_open_now) {
            Some(true) => match form.apply(KeyRing::load) {
                Some(ring) => {
                    // One that is opened again has changed.
                    self.files.retain(|(file, _)| file != form.file());
                    self.files.push((form.file().to_owned(), ring));
                    self.has_other_files = true;
                    ui.ctx().request_repaint();
                }
                None => self.password = Some(form),
            },
            Some(false) => {}
            None => self.password = Some(form),
        }
    }
}

impl ProjectKeys {
    /// `before` are the keys that were used until now, of whatever project.
    fn read(session: &Session, basis: Basis, before: Option<Self>) -> Self {
        let before = before.filter(|before| before.basis.path == basis.path).map(|before| before.ring);
        let before = before.unwrap_or_default();

        match session.editor().key_ring() {
            Ok(ring) => Self { basis, ring: ring.after(before), problem: None },
            Err(error) => Self { basis, ring: before, problem: Some(error_message(&error)) },
        }
    }
}

fn name(file: &Path) -> String {
    file.file_name().unwrap_or(file.as_os_str()).to_string_lossy().into_owned()
}
