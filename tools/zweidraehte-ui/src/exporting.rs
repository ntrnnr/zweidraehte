//! Writing a project to a file for ETS: what is asked before, the wait, and
//! what ETS has no place for.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use eframe::egui::{Context, Ui};
use zweidraehte_editor::ets_export::{ExportNote, ExportReport, ProjectSetting, export_ets_project};
use zweidraehte_editor::{Error, error_message};
use zweidraehte_ets_files::archive::ProjectExportError;
use zweidraehte_ets_files::signing::ConverterKey;

use crate::dialog::{self, Choice, Heading};
use crate::home::project_name;
use crate::icons;
use crate::language::texts;
use crate::report::{Described, Report, grouped, password_field, path_field, show_running};
use crate::theme::Palette;

/// What is asked before an export.
#[derive(Clone)]
struct Form {
    project: PathBuf,
    /// Where the file goes, as it was typed.
    file: String,
    /// The file with the key that signs.
    key: String,
    password: String,
    has_unsaved_edits: bool,
    problem: Option<String>,
}

impl Form {
    fn file(&self) -> &Path {
        Path::new(self.file.trim())
    }

    fn key(&self) -> &Path {
        Path::new(self.key.trim())
    }
}

/// Why there is no file.
enum Failure {
    Key(String),
    Project(Error),
}

struct Running {
    form: Form,
    result: Receiver<Result<ExportReport, Failure>>,
}

/// What the window has to do for an export.
pub enum ExportAction {
    /// Let the user pick a file to write to, instead of the one here.
    PickFile(PathBuf),
    PickKey,
    /// Save the project in this path, remember the key, and go on with
    /// [`Export::start`].
    Save {
        project: PathBuf,
        key: PathBuf,
    },
}

#[derive(Clone, Copy)]
enum Answer {
    Go,
    Close,
}

/// The export of the window. There is one at a time.
#[derive(Default)]
pub struct Export {
    form: Option<Form>,
    running: Option<Running>,
    finished: Option<Report>,
}

impl Export {
    /// Ask where `project` goes, unless an export runs already. `key` is the
    /// file with the key that was used last.
    pub fn ask(&mut self, project: &Path, key: Option<&Path>, has_unsaved_edits: bool) {
        if self.running.is_none() {
            self.form = Some(Form {
                project: project.to_owned(),
                file: project.with_extension("knxproj").display().to_string(),
                key: key.map(|key| key.display().to_string()).unwrap_or_default(),
                password: String::new(),
                has_unsaved_edits,
                problem: None,
            });
        }
    }

    pub fn set_file(&mut self, file: &Path) {
        if let Some(form) = &mut self.form {
            form.file = file.display().to_string();
        }
    }

    pub fn set_key(&mut self, key: &Path) {
        if let Some(form) = &mut self.form {
            form.key = key.display().to_string();
        }
    }

    /// The project cannot be saved now, and says itself why.
    pub fn cancel(&mut self) {
        self.form = None;
    }

    /// Write the file beside the window, as that takes a while: it evaluates
    /// the product of every device. The project has to be saved.
    pub fn start(&mut self, context: &Context) {
        let Some(form) = self.form.take() else { return };
        let (sender, result) = channel();
        let (context, asked) = (context.clone(), form.clone());

        thread::spawn(move || {
            let password = Some(asked.password.as_str()).filter(|password| !password.is_empty());
            let result = ConverterKey::from_file(asked.key())
                .map_err(|error| Failure::Key(error_message(&error)))
                .and_then(|key| {
                    export_ets_project(&asked.project, asked.file(), password, &key, None).map_err(Failure::Project)
                });

            // Without a receiver the window is gone, and nobody asks.
            let _ = sender.send(result);
            context.request_repaint();
        });

        self.running = Some(Running { form, result });
    }

    /// Whether a file is being written. The thread ends with the window.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    fn poll(&mut self) {
        let Some(running) = &self.running else { return };
        let answer = match running.result.try_recv() {
            Err(TryRecvError::Empty) => return,
            Ok(answer) => Some(answer),
            // The thread is gone without an answer.
            Err(TryRecvError::Disconnected) => None,
        };
        let Some(Running { form, .. }) = self.running.take() else { return };

        let problem = match answer {
            Some(Ok(report)) => {
                self.finished = Some(Report {
                    id: "export report",
                    icon: icons::EXPORT,
                    title: (texts().exported_named)(&project_name(&form.project)),
                    summary: (texts().import_counts)(report.devices, report.nets, report.links, report.spaces),
                    introduction: texts().export_left_out,
                    notes: grouped(&report.notes, describe),
                });
                return;
            }
            Some(Err(Failure::Key(reason))) => (texts().no_converter_key)(&reason),
            Some(Err(Failure::Project(Error::EtsExport(ProjectExportError::NoProducts)))) => {
                texts().export_no_device.to_owned()
            }
            Some(Err(Failure::Project(error))) => error_message(&error),
            None => texts().export_failed.to_owned(),
        };
        // It was saved for the attempt.
        self.form = Some(Form { problem: Some(problem), has_unsaved_edits: false, ..form });
    }

    /// Show what there is to show, and return what the window has to do.
    pub fn show(&mut self, ui: &mut Ui) -> Option<ExportAction> {
        self.poll();

        if let Some(running) = &self.running {
            show_running(ui, "exporting", &(texts().exporting_named)(&project_name(&running.form.project)));
        }
        if self.finished.as_ref().is_some_and(|report| report.show(ui)) {
            self.finished = None;
        }

        self.show_form(ui)
    }

    fn show_form(&mut self, ui: &Ui) -> Option<ExportAction> {
        let form = self.form.as_mut()?;
        let mut action = None;

        let is_complete = !form.file.trim().is_empty() && !form.key.trim().is_empty();
        let choices = [Choice { text: texts().export, answer: Answer::Go, is_enabled: is_complete }];
        let heading =
            Heading { id: "export", icon: icons::EXPORT, title: texts().export_ets_project, width: dialog::WIDTH };
        let answer = dialog::show(ui, &heading, &choices, Answer::Close, |ui| {
            if path_field(ui, texts().export_file, &mut form.file, texts().choose_folder) {
                action = Some(ExportAction::PickFile(form.file().to_owned()));
            }
            if form.file().is_file() {
                ui.label(texts().export_replaces);
            }

            ui.add_space(4.0);
            if path_field(ui, texts().converter_key, &mut form.key, texts().choose_key) {
                action = Some(ExportAction::PickKey);
            }
            ui.weak(texts().converter_key_help);

            password_field(ui, texts().export_password, &mut form.password, texts().export_password_help);

            if form.has_unsaved_edits {
                ui.add_space(4.0);
                ui.label(texts().export_saves_first);
            }
            if let Some(problem) = &form.problem {
                ui.add_space(4.0);
                ui.colored_label(Palette::from_ui(ui).error, problem);
            }
        });

        match answer {
            Some(Answer::Go) => Some(ExportAction::Save { project: form.project.clone(), key: form.key().to_owned() }),
            Some(Answer::Close) => {
                self.form = None;
                None
            }
            None => action,
        }
    }
}

/// How urgent a note is, the heading it goes under, and what it is about.
fn describe(note: &ExportNote) -> Described {
    const LOST: u8 = 0;
    const NO_PLACE: u8 = 1;

    let texts = texts();
    match note {
        ExportNote::ObjectInactive { device, object } => {
            (LOST, texts.export_inactive_object, format!("{device}, {object}"))
        }
        ExportNote::ValueInactive { device, parameter } => {
            (LOST, texts.export_inactive_value, format!("{device}, {parameter}"))
        }
        ExportNote::PasswordUnknown { device } => (LOST, texts.export_password_unknown, device.to_string()),
        ExportNote::ProgrammingUnknown { reason } => (LOST, texts.programming_unknown, reason.clone()),
        ExportNote::DeviceNotCompared { device, reason } => {
            (LOST, texts.export_device_not_compared, format!("{device}: {reason}"))
        }
        ExportNote::FileSkipped { path, .. } => (LOST, texts.export_file_skipped, path.clone()),
        ExportNote::NoSuchSetting { owner, setting } => {
            let text = match setting {
                ProjectSetting::Inactive => texts.export_inactive_device,
                ProjectSetting::Routing => texts.export_routing,
                ProjectSetting::MaxApdu => texts.export_max_apdu,
                ProjectSetting::RfMulti => texts.export_rf_multi,
                ProjectSetting::ExternalSender => texts.export_external_sender,
            };
            (NO_PLACE, text, owner.clone())
        }
        other => (LOST, texts.export_other, other.to_string()),
    }
}
