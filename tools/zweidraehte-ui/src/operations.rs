//! What is done with devices over the bus: the menu that starts it, and the
//! list that says how far it is, asks what it needs to know and keeps what
//! came of it.
//!
//! The queue itself is in `zweidraehte-editor`. Nothing here waits for the
//! bus: each frame shows what the session knows at that moment.

use std::collections::BTreeSet;

use eframe::egui::{
    Align, Button, Color32, Frame, Key, Label, Layout, RichText, ScrollArea, Sense, TextEdit, TextStyle, Ui, Widget,
    WidgetInfo, accesskit, vec2,
};
use zweidraehte_editor::worker::{
    DeviceTask, LoadQuestion, OperationRequest, ProgrammingOperation, ProgrammingScope, UnloadScope,
};
use zweidraehte_editor::{Operation, OperationId, OperationState, Prompt, PromptError, Session};
use zweidraehte_project::{AuthoredProject, ProjectDeviceId, format_serial};
use zweidraehte_proto::address::IndividualAddress;

use crate::connection::{describe_not_direct, usable_label};
use crate::contents::{device_label, name_or};
use crate::dialog::{self, Choice, Heading, Question, Reason, field};
use crate::icons;
use crate::language::texts;
use crate::theme::{Palette, Tint, strong};
use crate::widgets::small_button;

// ================================================================================
// What can be done with devices
// ================================================================================

/// Exhaustive by design: each has its words in every language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Task {
    Program(ProgrammingOperation),
    Unload(UnloadScope),
    Ask(DeviceTask),
}

/// What the user chose from the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Devices(Task, Vec<ProjectDeviceId>),
    /// Program every device that does not have what the project says.
    Affected,
}

/// The entries of the menu, with a line between the groups.
const PROGRAM: [Task; 5] = [
    Task::Program(ProgrammingOperation::All),
    Task::Program(ProgrammingOperation::Partial),
    Task::Program(ProgrammingOperation::Application),
    Task::Program(ProgrammingOperation::IndividualAddress),
    Task::Program(ProgrammingOperation::OverwriteIndividualAddress),
];
const UNLOAD: [Task; 2] = [Task::Unload(UnloadScope::Application), Task::Unload(UnloadScope::All)];
const ASK: [Task; 4] = [
    Task::Ask(DeviceTask::Compare),
    Task::Ask(DeviceTask::Info),
    Task::Ask(DeviceTask::Read),
    Task::Ask(DeviceTask::Restart),
];

impl Task {
    fn label(self) -> &'static str {
        match self {
            Self::Program(ProgrammingOperation::All) => texts().program_all,
            Self::Program(ProgrammingOperation::Partial) => texts().program_changes,
            Self::Program(ProgrammingOperation::Application) => texts().program_application,
            Self::Program(ProgrammingOperation::IndividualAddress) => texts().program_address,
            Self::Program(ProgrammingOperation::OverwriteIndividualAddress) => texts().overwrite_address,
            Self::Unload(UnloadScope::Application) => texts().unload_application,
            Self::Unload(UnloadScope::All) => texts().unload_all,
            Self::Ask(DeviceTask::Compare) => texts().compare_device,
            Self::Ask(DeviceTask::Info) => texts().device_info,
            Self::Ask(DeviceTask::Read) => texts().read_parameters,
            Self::Ask(DeviceTask::Restart) => texts().restart_device,
        }
    }

    const fn icon(self) -> &'static str {
        match self {
            Self::Program(_) => icons::PROGRAM_DEVICE,
            Self::Unload(_) => icons::UNLOAD_DEVICE,
            Self::Ask(DeviceTask::Compare) => icons::COMPARE,
            Self::Ask(DeviceTask::Info) => icons::INFORMATION,
            Self::Ask(DeviceTask::Read) => icons::READ_DEVICE,
            Self::Ask(DeviceTask::Restart) => icons::RESTART,
        }
    }

    fn of(request: &OperationRequest) -> Self {
        match request {
            OperationRequest::Program { operation, .. } => Self::Program(*operation),
            OperationRequest::Unload { scope, .. } => Self::Unload(*scope),
            OperationRequest::Task { task, .. } => Self::Ask(*task),
        }
    }

    fn request(self, device: ProjectDeviceId, current_address: Option<IndividualAddress>) -> OperationRequest {
        match self {
            Self::Program(operation) => {
                OperationRequest::Program { operation, scope: ProgrammingScope::Device(device), current_address }
            }
            Self::Unload(scope) => OperationRequest::Unload { device, scope },
            Self::Ask(task) => OperationRequest::Task { device, task },
        }
    }
}

impl Command {
    /// The operations that carry it out, in the order of the devices.
    pub fn requests(&self, current_address: Option<IndividualAddress>) -> Vec<OperationRequest> {
        match self {
            Self::Devices(task, devices) => {
                devices.iter().map(|device| task.request(device.clone(), current_address)).collect()
            }
            Self::Affected => vec![OperationRequest::Program {
                operation: ProgrammingOperation::Partial,
                scope: ProgrammingScope::Affected,
                current_address: None,
            }],
        }
    }

    /// The device whose present address has to be known first.
    pub fn overwrites_address_of(&self) -> Option<&ProjectDeviceId> {
        match self {
            Self::Devices(Task::Program(ProgrammingOperation::OverwriteIndividualAddress), devices) => devices.first(),
            _ => None,
        }
    }

    /// What to ask before it is done. One device is programmed right away,
    /// as is anything that only reads.
    pub fn question(&self, session: &Session) -> Option<Question> {
        let project = session.editor().project();
        let name = |id: &ProjectDeviceId| label_of_device(project, id);

        let (task, devices) = match self {
            Self::Affected => return Some(affected_question(session)),
            Self::Devices(task, devices) => (*task, devices),
        };

        let text = match task {
            Task::Unload(UnloadScope::Application) => (texts().unloads_application)(devices.len()),
            Task::Unload(UnloadScope::All) => (texts().unloads_all)(devices.len()),
            Task::Program(_) if devices.len() > 1 => texts().programs_devices,
            Task::Ask(DeviceTask::Restart) if devices.len() > 1 => texts().restarts_devices,
            Task::Program(_) | Task::Ask(_) => return None,
        };
        let yes = match task {
            Task::Program(_) => texts().program,
            Task::Unload(_) => texts().unload,
            Task::Ask(_) => texts().restart_device,
        };

        let list = devices.iter().map(name).collect();
        Some(Question { title: format!("{}?", task.label()), reasons: vec![Reason { text: text.into(), list }], yes })
    }
}

/// The status may still be calculated, or not be known at all. The operation
/// finds out by itself which devices there are, so that is no obstacle.
fn affected_question(session: &Session) -> Question {
    let editor = session.editor();
    let active = || editor.project().devices.values().filter(|device| device.is_on_bus()).map(|device| &device.id);

    let is_known = active().all(|id| editor.programming_status(id).is_some());
    let stale = active().filter(|id| editor.programming_status(id).is_some_and(|status| !status.is_complete()));
    let list: Vec<_> = stale.map(|id| label_of_device(editor.project(), id)).collect();

    let text = match (is_known, list.is_empty()) {
        (true, false) => texts().programs_devices,
        (true, true) => texts().nothing_changed,
        (false, _) => texts().programs_changed_devices,
    };
    // A part of the list would pass for all of it.
    let list = if is_known { list } else { Vec::new() };

    Question {
        title: format!("{}?", texts().program_affected),
        reasons: vec![Reason { text: text.into(), list }],
        yes: texts().program,
    }
}

/// The entries for `devices`, in a menu that is open. None of them can be
/// chosen while one of the devices has no address to be reached at.
pub fn show_menu(ui: &mut Ui, project: &AuthoredProject, devices: &[ProjectDeviceId]) -> Option<Command> {
    let mut chosen = None;

    let mut selected = devices.iter().filter_map(|id| project.devices.get(id));
    let without_address = selected.find(|device| device.address.is_none());
    let obstacle = without_address.map(|device| (texts().has_no_address)(name_or(&device.labels, device.id.as_str())));

    for (index, group) in [&PROGRAM[..], &UNLOAD, &ASK].into_iter().enumerate() {
        if index > 0 {
            ui.separator();
        }

        for &task in group {
            // An address is only taken from one device at a time.
            let is_enabled = match task {
                Task::Program(ProgrammingOperation::OverwriteIndividualAddress) => devices.len() == 1,
                _ => !devices.is_empty(),
            };

            let button = Button::new(format!("{}  {}", task.icon(), task.label()));
            let response = ui.add_enabled(is_enabled && obstacle.is_none(), button);
            if response.clicked() {
                chosen = Some(Command::Devices(task, devices.to_vec()));
            }
            if let Some(obstacle) = &obstacle {
                response.on_disabled_hover_text(obstacle);
            }
        }
    }

    if chosen.is_some() {
        ui.close();
    }

    chosen
}

/// The same with an entry for the whole project.
pub fn show_project_menu(ui: &mut Ui, project: &AuthoredProject, devices: &[ProjectDeviceId]) -> Option<Command> {
    let chosen = show_menu(ui, project, devices);
    ui.separator();

    if ui.button(format!("{}  {}", icons::PROGRAM_DEVICE, texts().program_affected)).clicked() {
        ui.close();
        return Some(Command::Affected);
    }

    chosen
}

/// Its address and its name, as the trees show it.
pub fn label_of_device(project: &AuthoredProject, id: &ProjectDeviceId) -> String {
    match project.devices.get(id) {
        Some(device) => device_label(device),
        // It was deleted since.
        None => id.to_string(),
    }
}

/// The first of `devices` in one line, and how many more there are.
pub fn label_of_devices(session: &Session, devices: &[ProjectDeviceId]) -> String {
    const SHOWN: usize = 3;

    let project = session.editor().project();
    let shown: Vec<_> = devices.iter().take(SHOWN).map(|device| label_of_device(project, device)).collect();
    let shown = shown.join(", ");

    match devices.len().saturating_sub(SHOWN) {
        0 => shown,
        more => (texts().and_more)(&shown, more),
    }
}

/// Which address a device answers at now, before it gets another one.
pub struct CurrentAddressForm {
    pub command: Command,
    device: String,
    address: String,
    wants_focus: bool,
}

impl CurrentAddressForm {
    pub fn new(session: &Session, command: Command) -> Self {
        let device = command.overwrites_address_of().map(|id| label_of_device(session.editor().project(), id));

        Self { command, device: device.unwrap_or_default(), address: String::new(), wants_focus: true }
    }

    pub fn address(&self) -> Result<IndividualAddress, String> {
        self.address.trim().parse().map_err(|_| (texts().no_individual_address)(&self.address))
    }

    /// Returns whether to go on, once that is decided.
    pub fn show(&mut self, ui: &Ui) -> Option<bool> {
        let is_valid = self.address().is_ok();
        let heading = Heading {
            id: "current address",
            icon: icons::PROGRAM_DEVICE,
            title: texts().overwrite_address,
            width: dialog::WIDTH,
        };
        let choices = [Choice { text: texts().program, answer: true, is_enabled: is_valid }];

        let answer = dialog::show(ui, &heading, &choices, false, |ui| {
            ui.label(strong(&self.device));

            let problem = self.address().err().filter(|_| !self.address.is_empty());
            let rule = texts().current_address_rule;
            let input = field(ui, texts().current_address, &mut self.address, rule, problem.as_deref());
            if std::mem::take(&mut self.wants_focus) {
                input.request_focus();
            }
        });

        answer.or((is_valid && dialog::is_entered(ui)).then_some(true))
    }
}

// ================================================================================
// The list
// ================================================================================

/// What the list keeps besides the operations themselves.
#[derive(Default)]
pub struct OperationsView {
    /// The operations whose steps are shown.
    unfolded: BTreeSet<OperationId>,
    /// The question that was brought up last.
    asked: Option<(OperationId, Prompt)>,
    /// What is being typed for it, and what is wrong with that.
    typed: String,
    problem: Option<String>,
    /// The last finished operation that was in sight.
    seen: Option<OperationId>,
}

/// What the list leaves to the window.
pub enum ListAction {
    /// Put the values that were read from a device into the project.
    TakeOver(OperationId),
    /// The product of this device is needed for that.
    Open(ProjectDeviceId),
}

/// What there is to say of the operations while the list is hidden.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Overview {
    pub unfinished: usize,
    pub is_asking: bool,
    pub has_failed: bool,
}

/// What the user did with an operation. It is carried out once the list is
/// drawn, which only reads the session.
enum Deed {
    Remove(OperationId),
    Clear,
    Answer(Reply),
    Window(ListAction),
}

#[derive(Debug, Clone, Copy)]
enum Reply {
    Accept,
    Decline,
    SerialNumber,
    Interface,
    /// What was typed.
    Typed,
}

impl OperationsView {
    /// Whether a question came up since the last call.
    pub fn has_new_question(&mut self, session: &Session) -> bool {
        let asked = session.running().and_then(|operation| Some((operation.id(), operation.prompt()?.clone())));
        if self.asked == asked {
            return false;
        }

        self.typed.clear();
        self.problem = None;
        self.asked = asked;

        self.asked.is_some()
    }

    pub fn overview(&self, session: &Session) -> Overview {
        let is_unseen = |operation: &Operation| Some(operation.id()) > self.seen;
        let has_failed = |operation: &Operation| matches!(operation.result(), Some(Err(_)));
        let operations = session.operations();

        Overview {
            unfinished: operations.iter().filter(|operation| operation.state() != OperationState::Finished).count(),
            is_asking: session.running().is_some_and(|operation| operation.prompt().is_some()),
            has_failed: operations.iter().any(|operation| has_failed(operation) && is_unseen(operation)),
        }
    }

    pub fn show(&mut self, ui: &mut Ui, session: &mut Session) -> Option<ListAction> {
        let palette = Palette::from_ui(ui);
        let mut deed = None;

        let (finished, open): (Vec<_>, Vec<_>) =
            session.operations().iter().partition(|operation| operation.state() == OperationState::Finished);
        self.seen = finished.last().map(|operation| operation.id()).or(self.seen);

        ScrollArea::vertical().id_salt("operations").auto_shrink(false).show(ui, |ui| {
            Frame::new().inner_margin(8).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;

                if finished.is_empty() && open.is_empty() {
                    ui.add(Label::new(RichText::new(texts().no_operations).color(palette.text_weak)).wrap());
                }

                for operation in open {
                    self.show_operation(ui, session, operation, &mut deed);
                }

                if finished.is_empty() {
                    return;
                }
                ui.horizontal(|ui| {
                    ui.label(strong(texts().finished));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if small_button(ui, icons::DELETE, texts().clear_finished).clicked() {
                            deed = Some(Deed::Clear);
                        }
                    });
                });
                // The last one is what the user is waiting to see.
                for operation in finished.into_iter().rev() {
                    self.show_operation(ui, session, operation, &mut deed);
                }
            });
        });

        match deed? {
            Deed::Remove(id) => _ = session.remove_operation(id),
            Deed::Clear => session.clear_finished_operations(),
            Deed::Answer(reply) => self.answer(session, reply),
            Deed::Window(action) => return Some(action),
        }

        None
    }

    fn answer(&mut self, session: &mut Session, reply: Reply) {
        let Some(operation) = session.running_mut() else { return };

        let result = match (reply, operation.prompt()) {
            (Reply::Accept, _) => operation.accept(),
            (Reply::Decline, _) => operation.decline(),
            (Reply::SerialNumber, _) => operation.use_serial_number(),
            (Reply::Interface, _) => operation.switch_interface(),
            (Reply::Typed, Some(Prompt::Certificate { .. })) => operation.enter_certificate(&self.typed),
            (Reply::Typed, _) => operation.enter_access_key(&self.typed),
        };

        self.problem = match result {
            Ok(()) => {
                // What was typed is a key, and has no business here any more.
                self.typed.clear();
                None
            }
            Err(error) => Some(problem_with_answer(&error)),
        };
    }

    // ================================================================================
    // One operation
    // ================================================================================

    fn show_operation(&mut self, ui: &mut Ui, session: &Session, operation: &Operation, deed: &mut Option<Deed>) {
        let palette = Palette::from_ui(ui);
        let task = Task::of(operation.request());
        let title = match operation.request().device() {
            Some(device) => label_of_device(session.editor().project(), device),
            None => texts().program_affected.to_owned(),
        };
        let (icon, colour) = state_icon(&palette, operation);
        let edge = if operation.prompt().is_some() { palette.warning } else { palette.border };

        let card = Frame::new().fill(palette.surface).stroke((1.0, edge)).corner_radius(3).inner_margin(8);
        let shown = card.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 4.0;

            ui.push_id(operation.id(), |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).size(18.0).color(colour));

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let removal = match operation.state() {
                            OperationState::Queued => Some(texts().take_from_queue),
                            OperationState::Finished => Some(texts().remove_from_list),
                            _ => None,
                        };
                        if let Some(name) = removal
                            && small_button(ui, icons::CLOSE, name).clicked()
                        {
                            *deed = Some(Deed::Remove(operation.id()));
                        }

                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(Label::new(strong(&title)).truncate());
                        });
                    });
                });
                // The title of this one says it already.
                if operation.request().device().is_some() {
                    ui.label(RichText::new(format!("{}  {}", task.icon(), task.label())).color(palette.text_weak));
                }

                match operation.state() {
                    OperationState::Running => self.show_progress(ui, session, operation, deed),
                    OperationState::Finished => self.show_result(ui, session, operation, deed),
                    _ => _ = ui.weak(texts().in_queue),
                }
            });
        });
        shown
            .response
            .widget_info(|| WidgetInfo::labeled(accesskit::Role::Group, true, format!("{title}: {}", task.label())));
    }

    fn show_progress(&mut self, ui: &mut Ui, session: &Session, operation: &Operation, deed: &mut Option<Deed>) {
        show_bar(ui, operation.percent());
        show_interface(ui, session, operation);

        if let Some(prompt) = operation.prompt() {
            self.show_prompt(ui, session, prompt, operation.takes_serial_number(), deed);
        } else {
            let (done, total) = operation.step();
            let step = if total > 0 { (texts().step_of)(done + 1, total) } else { String::new() };
            let current = operation.current().unwrap_or(texts().starting);
            let text = if step.is_empty() { current.to_owned() } else { format!("{step}: {current}") };

            ui.add(Label::new(text).wrap());
            if let Some((done, total)) = operation.data() {
                ui.weak((texts().octets_of)(done, total));
            }
        }
        self.show_steps(ui, operation);
    }

    fn show_result(&mut self, ui: &mut Ui, session: &Session, operation: &Operation, deed: &mut Option<Deed>) {
        let palette = Palette::from_ui(ui);
        show_interface(ui, session, operation);

        match operation.result() {
            Some(Err(reason)) => _ = ui.add(Label::new(RichText::new(reason).color(palette.error)).wrap()),
            Some(Ok(summary)) => {
                let summary = match operation.request() {
                    OperationRequest::Task { task: DeviceTask::Restart, .. } => texts().done,
                    // What was found is the result.
                    OperationRequest::Task { .. } => summary,
                    _ if has_reached_no_device(operation) => texts().nothing_changed,
                    _ => texts().done,
                };
                ui.add(Label::new(summary).wrap());
            }
            None => {}
        }

        for warning in operation.warnings() {
            ui.add(Label::new(RichText::new(warning).color(palette.warning)).wrap());
        }

        if operation.read_differs()
            && let Some(device) = operation.request().device()
        {
            // The values go to the parameters that the product shows.
            let is_open = session.editor().device(device).is_some();
            if ui.add_enabled(is_open, Button::new(texts().take_over_values)).clicked() {
                *deed = Some(Deed::Window(ListAction::TakeOver(operation.id())));
            } else if !is_open && session.editor().project().devices.contains_key(device) {
                deed.get_or_insert(Deed::Window(ListAction::Open(device.clone())));
            }
        }

        self.show_steps(ui, operation);
    }

    /// What has been done so far, for whoever wants to know.
    fn show_steps(&mut self, ui: &mut Ui, operation: &Operation) {
        if operation.past().is_empty() {
            return;
        }

        let is_unfolded = self.unfolded.contains(&operation.id());
        let icon = if is_unfolded { icons::COLLAPSE } else { icons::EXPAND };
        let label = RichText::new(format!("{icon}  {}", texts().steps)).text_style(TextStyle::Small);
        if ui.add(Button::new(label).small().frame_when_inactive(false)).clicked() {
            if is_unfolded {
                self.unfolded.remove(&operation.id());
            } else {
                self.unfolded.insert(operation.id());
            }
        }

        if is_unfolded {
            ScrollArea::vertical().id_salt("steps").max_height(200.0).stick_to_bottom(true).show(ui, |ui| {
                for step in operation.past() {
                    ui.add(Label::new(RichText::new(step).small()).wrap());
                }
            });
        }
    }

    // ================================================================================
    // Questions
    // ================================================================================

    fn show_prompt(
        &mut self,
        ui: &mut Ui,
        session: &Session,
        prompt: &Prompt,
        takes_serial: bool,
        deed: &mut Option<Deed>,
    ) {
        let name = |id: &ProjectDeviceId| label_of_device(session.editor().project(), id);
        let mut reply = None;

        match prompt {
            // A dialog in front of the window asks this.
            Prompt::Interface(_) => _ = ui.add(Label::new(texts().choose_interface).wrap()),
            Prompt::Assignment { interface, .. } => {
                ui.label(strong(texts().press_button));
                ui.add(Label::new(texts().goes_on_by_itself).wrap());

                ui.horizontal_wrapped(|ui| {
                    if takes_serial && ui.button(texts().use_serial_number).clicked() {
                        reply = Some(Reply::SerialNumber);
                    }
                    if *interface && ui.button(texts().switch_interface).clicked() {
                        reply = Some(Reply::Interface);
                    }
                    if ui.button(texts().cancel).clicked() {
                        reply = Some(Reply::Decline);
                    }
                });
            }
            Prompt::AccessKey { level, .. } => {
                ui.add(Label::new((texts().asks_access_key)(*level)).wrap());
                reply = self.show_input(ui, texts().access_key);
            }
            Prompt::Certificate { serial, .. } => {
                ui.add(Label::new((texts().asks_certificate)(&format_serial(serial))).wrap());
                reply = self.show_input(ui, texts().certificate);
            }
            Prompt::Question { device, question } => {
                let (finding, asks) = question_text(*question, &name(device));
                ui.add(Label::new(finding).wrap());
                ui.add(Label::new(strong(asks)).wrap());

                ui.horizontal_wrapped(|ui| {
                    if ui.button(texts().yes).clicked() {
                        reply = Some(Reply::Accept);
                    }
                    if takes_serial && ui.button(texts().use_serial_number).clicked() {
                        reply = Some(Reply::SerialNumber);
                    }
                    if ui.button(texts().no).clicked() {
                        reply = Some(Reply::Decline);
                    }
                });
            }
        }

        if let Some(reply) = reply {
            *deed = Some(Deed::Answer(reply));
        }
    }

    fn show_input(&mut self, ui: &mut Ui, label: &str) -> Option<Reply> {
        let palette = Palette::from_ui(ui);
        let mut reply = None;

        let name = ui.label(strong(label)).id;
        let input = TextEdit::singleline(&mut self.typed).id_salt(label).desired_width(f32::INFINITY);
        let input = input.ui(ui).labelled_by(name);
        if input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
            reply = Some(Reply::Typed);
        }

        if let Some(problem) = &self.problem {
            ui.add(Label::new(RichText::new(problem).color(palette.error)).wrap());
        }

        ui.horizontal(|ui| {
            if ui.add_enabled(!self.typed.trim().is_empty(), Button::new(texts().apply)).clicked() {
                reply = Some(Reply::Typed);
            }
            if ui.button(texts().cancel).clicked() {
                reply = Some(Reply::Decline);
            }
        });

        reply
    }
}

/// What an operation reaches its devices through, where it chose that itself.
/// The devices are named where they do not all go the same way.
fn show_interface(ui: &mut Ui, session: &Session, operation: &Operation) {
    let is_single = operation.request().device().is_some();
    let mut line = |devices: &[ProjectDeviceId], text: String| {
        let text = if is_single { text } else { format!("{}: {text}", label_of_devices(session, devices)) };
        ui.add(Label::new(RichText::new(text).weak()).wrap());
    };

    for access in operation.direct() {
        let text = match &access.refusal {
            None => texts().goes_direct.to_owned(),
            Some(reason) => (texts().goes_not_direct)(&describe_not_direct(session, reason)),
        };
        line(std::slice::from_ref(&access.device), text);
    }

    for used in operation.interfaces() {
        line(&used.devices, (texts().goes_through)(&usable_label(session, &used.interface)));
    }
}

/// How far an operation is. Its background is that of the bars of the window,
/// since a field has the colour of the card it is on.
fn show_bar(ui: &mut Ui, percent: u16) {
    const HEIGHT: f32 = 6.0;

    let palette = Palette::from_ui(ui);
    let (area, response) = ui.allocate_exact_size(vec2(ui.available_width(), HEIGHT), Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::ProgressIndicator, true, format!("{percent} %")));

    ui.painter().rect_filled(area, HEIGHT / 2.0, palette.border);
    if percent > 0 {
        let done = (area.width() * f32::from(percent) / 100.0).max(HEIGHT);
        ui.painter().rect_filled(area.with_max_x(area.left() + done), HEIGHT / 2.0, palette.accent);
    }
}

/// An operation that found nothing to do ends well and names no device.
fn has_reached_no_device(operation: &Operation) -> bool {
    matches!(operation.execution(), Some(Ok(report)) if report.devices.is_empty())
}

fn state_icon(palette: &Palette, operation: &Operation) -> (&'static str, Color32) {
    match (operation.state(), operation.result()) {
        (_, Some(Ok(_))) => (icons::SUCCEEDED, palette.tint(Tint::Green)),
        (_, Some(Err(_))) => (icons::PROBLEM, palette.error),
        (OperationState::Running, _) if operation.prompt().is_some() => (icons::ASKS, palette.warning),
        (OperationState::Running, _) => (icons::RUNNING, palette.accent),
        _ => (icons::QUEUED, palette.text_weak),
    }
}

fn problem_with_answer(error: &PromptError) -> String {
    match error {
        PromptError::AccessKey => texts().no_access_key.to_owned(),
        PromptError::Certificate => texts().no_certificate.to_owned(),
        PromptError::OtherDevice { entered, asked } => {
            (texts().other_certificate)(&format_serial(entered), &format_serial(asked))
        }
        other => other.to_string(),
    }
}

/// What the load found on `device`, and what it asks because of that.
fn question_text(question: LoadQuestion, device: &str) -> (String, String) {
    let (finding, asks) = match question {
        LoadQuestion::FullDownload => ((texts().has_other_program)(device), texts().load_completely),
        LoadQuestion::Replacement { previous, current } => (
            (texts().is_other_device)(device, &format_serial(&previous), &format_serial(&current)),
            texts().program_as_replacement,
        ),
        LoadQuestion::UnexpectedKey => ((texts().has_other_key)(device), texts().write_key),
        LoadQuestion::ConflictingDevice { address } => {
            ((texts().address_is_taken)(device, &address.to_string()), texts().take_address)
        }
        LoadQuestion::AbsentDevice { address, answers_at: Some(at) } => {
            ((texts().answers_elsewhere)(device, &address.to_string(), &at.to_string()), texts().load_address)
        }
        LoadQuestion::AbsentDevice { address, answers_at: None } => {
            ((texts().does_not_answer)(device, &address.to_string()), texts().load_address_by_button)
        }
        // One that was added since is asked in the words of the library.
        other => (device.to_owned(), other.text()),
    };

    (finding, asks.to_owned())
}
