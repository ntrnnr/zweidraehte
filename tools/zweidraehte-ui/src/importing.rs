//! Making a project from a file of ETS: where it goes, the wait, and what the
//! import could not take over.

use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::mpsc::Sender;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use eframe::egui::{Context, Label, Ui};
use zweidraehte_editor::ets_import::{ImportNote, ImportReport, IpProblem, ParameterProblem, import_ets_project};
use zweidraehte_editor::{Error, error_message};
use zweidraehte_ets_files::archive::EtsProjectError;

use crate::dialog::{self, Choice, Heading};
use crate::home::project_name;
use crate::icons;
use crate::language::texts;
use crate::report::{Described, Report, grouped, password_field, path_field, show_running};
use crate::theme::Palette;

/// What is asked before an import.
#[derive(Debug, Clone)]
struct Form {
    file: PathBuf,
    /// Where the project goes, as it was typed.
    folder: String,
    /// `None` until the file turns out to be protected.
    password: Option<String>,
    problem: Option<String>,
}

impl Form {
    fn new(file: PathBuf) -> Self {
        // A project has its keys and products beside it, so it gets a folder
        // of its own.
        let folder = file.with_extension("").display().to_string();

        Self { file, folder, password: None, problem: None }
    }

    fn target(&self) -> PathBuf {
        Path::new(self.folder.trim()).join(format!("{}.knx", project_name(&self.file)))
    }
}

struct Running {
    form: Form,
    result: Receiver<Result<ImportReport, Error>>,
}

/// What the window has to do for an import.
pub enum ImportAction {
    PickFolder,
    Open(PathBuf),
}

#[derive(Clone, Copy)]
enum Answer {
    Go,
    Close,
}

/// The import of the window. There is one at a time.
#[derive(Default)]
pub struct Import {
    form: Option<Form>,
    running: Option<Running>,
    finished: Option<Report>,
}

impl Import {
    /// Ask where the project of `file` goes, unless an import runs already.
    pub fn ask(&mut self, file: PathBuf) {
        if self.running.is_none() {
            self.form = Some(Form::new(file));
        }
    }

    pub fn set_folder(&mut self, folder: &Path) {
        if let Some(form) = &mut self.form {
            // The one chosen is there already, and may have other projects.
            form.folder = folder.join(project_name(&form.file)).display().to_string();
        }
    }

    /// Read the file beside the window, as that takes a while: it evaluates
    /// the product of every device.
    fn start(&mut self, context: &Context, form: Form) {
        let (sender, result) = channel();
        let context = context.clone();
        let (file, target, password) = (form.file.clone(), form.target(), form.password.clone());

        thread::spawn(move || {
            // Without a receiver the window is gone, and nobody asks.
            let _ = sender.send(import_ets_project(&file, password.as_deref(), None, &target, None));
            context.request_repaint();
        });

        self.running = Some(Running { form, result });
    }

    /// Wait for a result that the test sends.
    #[cfg(test)]
    pub fn run_fixture(&mut self, file: PathBuf) -> Sender<Result<ImportReport, Error>> {
        let (sender, result) = channel();
        self.running = Some(Running { form: Form::new(file), result });

        sender
    }

    /// Whether a file is being read. The thread ends with the window, and
    /// would leave a project without its keys.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    fn poll(&mut self) -> Option<ImportAction> {
        let answer = match self.running.as_ref()?.result.try_recv() {
            Err(TryRecvError::Empty) => return None,
            Ok(answer) => Some(answer),
            // The thread is gone without an answer.
            Err(TryRecvError::Disconnected) => None,
        };
        let mut form = self.running.take()?.form;

        let error = match answer {
            Some(Ok(report)) => {
                self.finished = Some(Report {
                    id: "import report",
                    icon: icons::IMPORT,
                    title: (texts().imported_named)(&project_name(&form.file)),
                    summary: (texts().import_counts)(report.devices, report.nets, report.links, report.spaces),
                    introduction: texts().import_left_out,
                    notes: grouped(&report.notes, describe),
                });
                return Some(ImportAction::Open(form.target()));
            }
            Some(Err(error)) => Some(error),
            None => None,
        };

        form.problem = match &error {
            Some(Error::EtsProject(EtsProjectError::PasswordNeeded)) => {
                form.password.get_or_insert_default();
                None
            }
            Some(Error::EtsProject(EtsProjectError::WrongPassword)) => Some(texts().wrong_password.to_owned()),
            Some(Error::ProjectExists(_)) => Some(texts().project_is_there.to_owned()),
            Some(error) => Some(error_message(error)),
            None => Some(texts().import_failed.to_owned()),
        };
        self.form = Some(form);

        None
    }

    /// Show what there is to show, and return what the window has to do.
    pub fn show(&mut self, ui: &mut Ui) -> Option<ImportAction> {
        let done = self.poll();

        if let Some(running) = &self.running {
            show_running(ui, "importing", &(texts().importing_named)(&project_name(&running.form.file)));
        }

        done.or_else(|| self.show_form(ui)).or_else(|| {
            if self.finished.as_ref().is_some_and(|report| report.show(ui)) {
                self.finished = None;
            }
            None
        })
    }

    fn show_form(&mut self, ui: &Ui) -> Option<ImportAction> {
        let form = self.form.as_mut()?;
        let mut action = None;

        let choices = [Choice {
            text: texts().import,
            answer: Answer::Go,
            is_enabled: !form.folder.trim().is_empty() && form.password.as_ref().is_none_or(|text| !text.is_empty()),
        }];
        let heading =
            Heading { id: "import", icon: icons::IMPORT, title: texts().import_ets_project, width: dialog::WIDTH };
        let answer = dialog::show(ui, &heading, &choices, Answer::Close, |ui| {
            ui.add(Label::new(form.file.display().to_string()).truncate());
            ui.add_space(8.0);

            if path_field(ui, texts().project_folder, &mut form.folder, texts().choose_folder) {
                action = Some(ImportAction::PickFolder);
            }
            ui.weak(texts().project_folder_help);

            if let Some(password) = &mut form.password {
                password_field(ui, texts().project_password, password, texts().project_password_help);
            }

            if let Some(problem) = &form.problem {
                ui.add_space(4.0);
                ui.colored_label(Palette::from_ui(ui).error, problem);
            }
        });

        match answer {
            Some(Answer::Go) => {
                let form = self.form.take()?;
                self.start(ui.ctx(), Form { problem: None, ..form });
            }
            Some(Answer::Close) => self.form = None,
            None => {}
        }

        action
    }
}

/// How urgent a note is, the heading it goes under, and what it is about.
fn describe(note: &ImportNote) -> Described {
    const STOPS: u8 = 0;
    const LOST: u8 = 1;
    const CHANGED: u8 = 2;
    const MINOR: u8 = 3;

    let texts = texts();
    let list = |addresses: Vec<String>| addresses.join(", ");

    match note {
        ImportNote::Problem(diagnostic) => (STOPS, texts.import_problem, diagnostic.message.clone()),
        ImportNote::ProgrammingNotCompared { reason } => (LOST, texts.programming_unknown, reason.clone()),
        ImportNote::DeviceSkipped { device, reason } => (STOPS, texts.import_device, format!("{device}: {reason}")),
        ImportNote::KeySkipped { owner, reason } => (STOPS, texts.import_key, format!("{owner}: {reason}")),

        ImportNote::ObjectSkipped { device, object, links } if !links.is_empty() => {
            let links = list(links.iter().map(ToString::to_string).collect());
            (LOST, texts.import_inactive_link, format!("{device}, {object}: {links}"))
        }
        ImportNote::UnknownGroupAddress { device, object } => {
            (LOST, texts.import_unknown_address, format!("{device}, {object}"))
        }
        ImportNote::ParameterSkipped { device, parameter, value, reason } => {
            let reason = match reason {
                ParameterProblem::Unknown => texts.import_parameter_unknown,
                ParameterProblem::NoInstance => texts.import_parameter_no_instance,
                ParameterProblem::NoValue => texts.import_parameter_no_value,
                ParameterProblem::RawBytes => texts.import_parameter_raw,
                ParameterProblem::Refused(reason) => reason,
            };
            (LOST, texts.import_parameter, format!("{device}, {parameter} = {value:?}: {reason}"))
        }
        ImportNote::AdditionalAddressesSkipped { device, addresses } => {
            let addresses = list(addresses.iter().map(ToString::to_string).collect());
            (LOST, texts.import_additional, format!("{device}: {addresses}"))
        }
        ImportNote::FunctionPointSkipped { function } => (LOST, texts.import_function_point, function.clone()),
        ImportNote::DataTypeSkipped { address, data_type } => {
            (LOST, texts.import_data_type, format!("{address}: {data_type}"))
        }
        ImportNote::RangeSkipped { name, start, end } => (LOST, texts.import_range, format!("{name}: {start} – {end}")),

        ImportNote::AddressTaken { device, address } => (CHANGED, texts.import_address, format!("{device}: {address}")),
        ImportNote::SegmentMerged { segment } => (CHANGED, texts.import_segment, segment.to_string()),
        ImportNote::UnknownMedium { segment, medium } => (CHANGED, texts.import_medium, format!("{segment}: {medium}")),
        ImportNote::DomainChosen { segment } => (CHANGED, texts.import_domain, segment.to_string()),
        ImportNote::IpSettingsSkipped { device, reason } => {
            let text = match reason {
                IpProblem::NoIpSide => texts.import_no_ip_side,
                IpProblem::IncompleteAddress => texts.import_ip_incomplete,
            };
            (CHANGED, text, device.to_string())
        }

        ImportNote::ObjectSkipped { device, object, .. } => {
            (LOST, texts.import_inactive_object, format!("{device}, {object}"))
        }
        ImportNote::OtherInstallation { name } => (MINOR, texts.import_installation, name.clone()),
        ImportNote::NotRead { what, count } => (MINOR, texts.import_not_read, format!("{what} ({count})")),
        other => (MINOR, texts.import_not_read, other.to_string()),
    }
}
