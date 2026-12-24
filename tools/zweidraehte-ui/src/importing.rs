//! Making a project from a file of ETS: where it goes, the wait, and what the
//! import could not take over.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use eframe::egui::{Align, Context, Frame, Label, Layout, Margin, Panel, ScrollArea, TextEdit, Ui, Widget, vec2};
use zweidraehte_editor::ets_import::{ImportNote, ImportReport, IpProblem, ParameterProblem, import_ets_project};
use zweidraehte_editor::{Error, error_message};
use zweidraehte_ets_files::archive::EtsProjectError;

use crate::dialog::{self, Choice, Heading, Reason};
use crate::home::project_name;
use crate::icons;
use crate::language::texts;
use crate::theme::{Palette, strong};
use crate::widgets::icon_button;

const REPORT_WIDTH: f32 = 720.0;
const REPORT_HEIGHT: f32 = 480.0;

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

struct Finished {
    name: String,
    summary: String,
    notes: Vec<Reason>,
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
    finished: Option<Finished>,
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
    ///
    // TODO: ask before the window closes on an import. Its thread ends with
    // the window, which can leave a project without its keys.
    fn start(&mut self, context: &Context, form: Form) {
        let (sender, result) = channel();
        let context = context.clone();
        let (file, target, password) = (form.file.clone(), form.target(), form.password.clone());

        thread::spawn(move || {
            // Without a receiver the window is gone, and nobody asks.
            let _ = sender.send(import_ets_project(&file, password.as_deref(), None, &target));
            context.request_repaint();
        });

        self.running = Some(Running { form, result });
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
                self.finished = Some(Finished {
                    name: project_name(&form.file),
                    summary: (texts().import_counts)(report.devices, report.nets, report.links, report.spaces),
                    notes: grouped(&report.notes),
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
            let frame = Frame::new().fill(Palette::from_ui(ui).panel).inner_margin(8);
            Panel::top("importing").frame(frame).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label((texts().importing_named)(&project_name(&running.form.file)));
                });
            });
        }

        done.or_else(|| self.show_form(ui)).or_else(|| {
            self.show_report(ui);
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

            let name = ui.label(strong(texts().project_folder)).id;
            // From the right, so the field gets what the button leaves.
            let size = vec2(ui.available_width(), 28.0);
            ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), |ui| {
                if icon_button(ui, true, icons::OPEN, texts().choose_folder).clicked() {
                    action = Some(ImportAction::PickFolder);
                }
                let input = TextEdit::singleline(&mut form.folder).desired_width(f32::INFINITY);
                input.margin(Margin::symmetric(8, 5)).ui(ui).labelled_by(name);
            });
            ui.weak(texts().project_folder_help);

            if let Some(password) = &mut form.password {
                ui.add_space(4.0);
                let name = ui.label(strong(texts().project_password)).id;
                let input = TextEdit::singleline(password).password(true).desired_width(f32::INFINITY);
                input.margin(Margin::symmetric(8, 5)).ui(ui).labelled_by(name);
                ui.weak(texts().project_password_help);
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

    fn show_report(&mut self, ui: &Ui) {
        let Some(finished) = &self.finished else { return };

        let title = (texts().imported_named)(&finished.name);
        let heading = Heading { id: "import report", icon: icons::IMPORT, title: &title, width: REPORT_WIDTH };
        let choices =
            [Choice { text: texts().copy_report, answer: Answer::Go, is_enabled: !finished.notes.is_empty() }];

        let answer = dialog::show_with(ui, &heading, &choices, (texts().close, Answer::Close), |ui| {
            ui.label(&finished.summary);
            if finished.notes.is_empty() {
                return;
            }

            ui.label(texts().import_left_out);
            ScrollArea::vertical().max_height(REPORT_HEIGHT).auto_shrink([false, true]).show(ui, |ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
                for note in &finished.notes {
                    ui.add_space(8.0);
                    ui.add(Label::new(strong(&note.text)).wrap());
                    for entry in &note.list {
                        ui.add(Label::new(entry).wrap());
                    }
                }
            });
        });

        match answer {
            Some(Answer::Go) => ui.ctx().copy_text(as_text(finished)),
            Some(Answer::Close) => self.finished = None,
            None => {}
        }
    }
}

fn as_text(finished: &Finished) -> String {
    let mut text = format!("{}\n", finished.summary);
    for note in &finished.notes {
        text += &format!("\n{}\n", note.text);
        text.extend(note.list.iter().map(|entry| format!("- {entry}\n")));
    }

    text
}

/// The notes under a heading for each kind, those first that need something
/// done.
fn grouped(notes: &[ImportNote]) -> Vec<Reason> {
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

/// How urgent a note is, the heading it goes under, and what it is about.
fn describe(note: &ImportNote) -> (u8, &'static str, String) {
    const STOPS: u8 = 0;
    const LOST: u8 = 1;
    const CHANGED: u8 = 2;
    const MINOR: u8 = 3;

    let texts = texts();
    let list = |addresses: Vec<String>| addresses.join(", ");

    match note {
        ImportNote::Problem(diagnostic) => (STOPS, texts.import_problem, diagnostic.message.clone()),
        ImportNote::DeviceSkipped { device, reason } => (STOPS, texts.import_device, format!("{device}: {reason}")),
        ImportNote::KeySkipped { owner, reason } => (STOPS, texts.import_key, format!("{owner}: {reason}")),

        ImportNote::DeviceUnassigned { device } => (LOST, texts.import_unassigned, device.clone()),
        ImportNote::ObjectSkipped { device, object, links } if !links.is_empty() => {
            let links = list(links.iter().map(ToString::to_string).collect());
            (LOST, texts.import_hidden_link, format!("{device}, {object}: {links}"))
        }
        ImportNote::UnknownGroupAddress { device, object } => {
            (LOST, texts.import_unknown_address, format!("{device}, {object}"))
        }
        ImportNote::ParameterSkipped { device, parameter, value, reason } => {
            let reason = match reason {
                ParameterProblem::Unknown => texts.import_parameter_unknown,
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
        ImportNote::DataTypeSkipped { address, data_type } => {
            (LOST, texts.import_data_type, format!("{address}: {data_type}"))
        }
        ImportNote::RangeSkipped { name, start, end } => (LOST, texts.import_range, format!("{name}: {start} – {end}")),

        ImportNote::AddressChosen { device, address } => {
            (CHANGED, texts.import_address, format!("{device}: {address}"))
        }
        ImportNote::SegmentMerged { segment } => (CHANGED, texts.import_segment, segment.to_string()),
        ImportNote::UnknownMedium { segment, medium } => (CHANGED, texts.import_medium, format!("{segment}: {medium}")),
        ImportNote::DomainChosen { segment } => (CHANGED, texts.import_domain, segment.to_string()),
        ImportNote::IpSettingsSkipped { device, reason } => {
            let text = match reason {
                IpProblem::NoIpSide => texts.import_no_ip_side,
                IpProblem::IncompleteAddress => texts.import_ip_incomplete,
                IpProblem::NotSecurable => texts.import_not_securable,
                IpProblem::NotCommissionedSecurely => texts.import_not_secured,
            };
            (CHANGED, text, device.to_string())
        }

        ImportNote::HiddenParameters { device, count } => {
            (MINOR, texts.import_hidden_parameters, format!("{device} ({count})"))
        }
        ImportNote::ObjectSkipped { device, object, .. } => {
            (MINOR, texts.import_hidden_flags, format!("{device}, {object}"))
        }
        ImportNote::RangeDescriptionSkipped { range } => (MINOR, texts.import_range_text, range.to_string()),
        ImportNote::OtherInstallation { name } => (MINOR, texts.import_installation, name.clone()),
        ImportNote::NotRead { what, count } => (MINOR, texts.import_not_read, format!("{what} ({count})")),
        other => (MINOR, texts.import_not_read, other.to_string()),
    }
}
