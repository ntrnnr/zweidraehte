//! What is done with devices over the bus: the menu that starts it, and the
//! list that says how far it is, asks what it needs to know and keeps what
//! came of it.
//!
//! The queue itself is in `zweidraehte-editor`. Nothing here waits for the
//! bus: each frame shows what the session knows at that moment.

use std::collections::BTreeSet;

use eframe::egui::{
    Align, Button, Color32, Frame, Label, Layout, Rect, RichText, ScrollArea, Sense, TextStyle, Ui, Vec2, WidgetInfo,
    accesskit, vec2,
};
use zweidraehte_editor::worker::{
    DeviceTask, LoadQuestion, OperationRequest, Phase, ProgrammingOperation, ProgrammingScope, UnloadScope,
};
use zweidraehte_editor::{Operation, OperationId, OperationState, Prompt, PromptError, Session};
use zweidraehte_project::{AuthoredProject, ProjectDeviceId, format_serial};
use zweidraehte_proto::address::IndividualAddress;

use crate::comparison::{Comparisons, show_overview};
use crate::connection::{describe_not_direct, usable_label};
use crate::contents::{device_label, name_or};
use crate::dialog::{self, Choice, Heading, Question, Reason, field};
use crate::icons;
use crate::language::texts;
use crate::settings::expert_mode;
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
const ASK: [Task; 5] = [
    Task::Ask(DeviceTask::Compare),
    Task::Ask(DeviceTask::CompareAll),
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
            Self::Ask(DeviceTask::CompareAll) => texts().compare_memory,
            Self::Ask(DeviceTask::Info) => texts().device_info,
            Self::Ask(DeviceTask::Read) => texts().read_parameters,
            Self::Ask(DeviceTask::Restart) => texts().restart_device,
        }
    }

    const fn icon(self) -> &'static str {
        match self {
            Self::Program(_) => icons::PROGRAM_DEVICE,
            Self::Unload(_) => icons::UNLOAD_DEVICE,
            Self::Ask(DeviceTask::Compare | DeviceTask::CompareAll) => icons::COMPARE,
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
    comparisons: Comparisons,
    /// The last finished operation that was in sight.
    seen: Option<OperationId>,
}

/// What the list leaves to the window.
pub enum ListAction {
    /// Put the values that were read from a device into the project.
    TakeOver(OperationId),
    /// The product of this device is needed for that.
    Open(ProjectDeviceId),
    Show(ProjectDeviceId),
    /// Show what was read from the device next to the plan of a download.
    ShowReading(ProjectDeviceId),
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
    /// End the running operation before its next device.
    Stop,
    ClearQueue,
    Clear,
    Window(ListAction),
}

#[derive(Debug, Clone, Copy)]
enum Reply {
    Accept,
    Decline,
    Retry,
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

    /// Have the names of things made anew, in another language.
    pub fn translate(&mut self) {
        self.comparisons.clear();
    }

    pub fn overview(&self, session: &Session) -> Overview {
        let is_unseen = |operation: &Operation| Some(operation.id()) > self.seen;
        let has_failed =
            |operation: &Operation| matches!(operation.result(), Some(Err(_))) && operation.stopped_after().is_none();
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
        let mut has_queue_heading = false;

        let (finished, open): (Vec<_>, Vec<_>) =
            session.operations().iter().partition(|operation| operation.state() == OperationState::Finished);
        self.comparisons.retain(session);
        self.seen = finished.last().map(|operation| operation.id()).or(self.seen);

        ScrollArea::vertical().id_salt("operations").auto_shrink(false).show(ui, |ui| {
            Frame::new().inner_margin(8).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;

                if finished.is_empty() && open.is_empty() {
                    ui.add(Label::new(RichText::new(texts().no_operations).color(palette.text_weak)).wrap());
                }

                let queued = open.iter().filter(|operation| operation.state() == OperationState::Queued).count();
                for operation in open {
                    // Devices that were chosen together are an operation each.
                    // Several of them can be taken out at once.
                    if queued > 1 && operation.state() == OperationState::Queued && !has_queue_heading {
                        has_queue_heading = true;
                        if group_heading(ui, texts().in_queue, texts().clear_queue) {
                            deed = Some(Deed::ClearQueue);
                        }
                    }
                    self.show_operation(ui, session, operation, &mut deed);
                }

                if finished.is_empty() {
                    return;
                }
                if group_heading(ui, texts().finished, texts().clear_finished) {
                    deed = Some(Deed::Clear);
                }
                if let Some(device) = show_overview(ui, session, &finished) {
                    deed = Some(Deed::Window(ListAction::Show(device)));
                }
                // The last one is what the user is waiting to see.
                for operation in finished.into_iter().rev() {
                    self.show_operation(ui, session, operation, &mut deed);
                }
            });
        });

        match deed? {
            Deed::Remove(id) => _ = session.remove_operation(id),
            Deed::Stop => _ = session.running_mut().map(Operation::stop),
            Deed::ClearQueue => session.clear_queued_operations(),
            Deed::Clear => session.clear_finished_operations(),
            Deed::Window(action) => return Some(action),
        }

        None
    }

    fn answer(&mut self, session: &mut Session, reply: Reply) {
        let Some(operation) = session.running_mut() else { return };

        let result = match (reply, operation.prompt()) {
            (Reply::Accept, _) => operation.accept(),
            (Reply::Decline, _) => operation.decline(),
            (Reply::Retry, _) => operation.retry(),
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
                        let remove = Deed::Remove(operation.id());
                        let button = match operation.state() {
                            OperationState::Queued => Some((icons::CLOSE, texts().take_from_queue, remove)),
                            OperationState::Finished => Some((icons::CLOSE, texts().remove_from_list, remove)),
                            _ if operation.can_stop() => Some((icons::STOP, texts().stop_after_device, Deed::Stop)),
                            _ => None,
                        };
                        if let Some((icon, name, action)) = button
                            && small_button(ui, icon, name).clicked()
                        {
                            *deed = Some(action);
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
                    OperationState::Running => self.show_progress(ui, session, operation),
                    OperationState::Finished => self.show_result(ui, session, operation, deed),
                    _ => _ = ui.weak(texts().in_queue),
                }
            });
        });
        shown
            .response
            .widget_info(|| WidgetInfo::labeled(accesskit::Role::Group, true, format!("{title}: {}", task.label())));
    }

    fn show_progress(&mut self, ui: &mut Ui, session: &Session, operation: &Operation) {
        if let Some((device, number, count)) = operation.turn() {
            let name = label_of_device(session.editor().project(), device);
            ui.add(Label::new(strong((texts().device_of)(number, count, &name))).truncate());
        }
        if operation.is_stopping() {
            ui.add(Label::new(RichText::new(texts().stops_after_device).color(Palette::from_ui(ui).warning)).wrap());
        }

        show_phases(ui, operation);
        show_interface(ui, session, operation);
        self.show_steps(ui, operation);
    }

    fn show_result(&mut self, ui: &mut Ui, session: &Session, operation: &Operation, deed: &mut Option<Deed>) {
        let palette = Palette::from_ui(ui);

        match operation.result() {
            // It ended as it was told to, between two devices.
            Some(Err(_)) if let Some((done, count)) = operation.stopped_after() => {
                ui.add(Label::new((texts().stopped_after)(done, count)).wrap());
            }
            Some(Err(reason)) => {
                show_phases(ui, operation);
                ui.add(Label::new(RichText::new(reason).color(palette.error)).wrap());
            }
            Some(Ok(_)) if let Some(comparison) = operation.comparison() => {
                self.comparisons.show(ui, session, operation, comparison);
            }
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
            // The values go to the parameters that the product shows. Of many
            // devices that were compared only those in sight are opened.
            let is_open = session.editor().device(device).is_some();
            let is_in_sight = ui.is_rect_visible(Rect::from_min_size(ui.cursor().min, Vec2::splat(1.0)));
            // A parameter that is not shown cannot take a value.
            let has_values =
                !is_open || operation.comparison().is_none() || self.comparisons.has_parameters(operation.id());
            if has_values && ui.add_enabled(is_open, Button::new(texts().take_over_values)).clicked() {
                *deed = Some(Deed::Window(ListAction::TakeOver(operation.id())));
            } else if !is_open && is_in_sight && session.editor().project().devices.contains_key(device) {
                deed.get_or_insert(Deed::Window(ListAction::Open(device.clone())));
            }
        }

        if expert_mode()
            && operation.comparison().is_some()
            && let Some(device) = operation.request().device()
            && session.reading(device).is_some()
            && ui.button(texts().show_in_memory).clicked()
        {
            *deed = Some(Deed::Window(ListAction::ShowReading(device.clone())));
        }

        show_interface(ui, session, operation);
        self.show_steps(ui, operation);
    }

    /// Everything that was done so far, for whoever looks for the reason of
    /// something. It is a log in the words of the library.
    fn show_steps(&mut self, ui: &mut Ui, operation: &Operation) {
        if operation.past().is_empty() {
            return;
        }

        let is_unfolded = self.unfolded.contains(&operation.id());
        let icon = if is_unfolded { icons::COLLAPSE } else { icons::EXPAND };
        let label = RichText::new(format!("{icon}  {}", texts().step_log)).text_style(TextStyle::Small);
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

    /// Ask in front of the window what the running operation asks. Returns
    /// whether there is a question.
    pub fn show_question(&mut self, ui: &Ui, session: &mut Session) -> bool {
        let Some(operation) = session.running() else { return false };
        let Some(prompt) = operation.prompt() else { return false };

        let name = |id: &ProjectDeviceId| label_of_device(session.editor().project(), id);
        let takes_serial = operation.takes_serial_number();
        let is_typed = !self.typed.trim().is_empty();

        let reply = match prompt {
            // The interfaces have a dialog of their own.
            Prompt::Interface(_) => return false,
            Prompt::Assignment { device, address, interface, .. } => {
                let mut choices = Vec::new();
                if takes_serial {
                    choices.push(Choice::new(texts().use_serial_number, Reply::SerialNumber));
                }
                if *interface {
                    choices.push(Choice::new(texts().switch_interface, Reply::Interface));
                }

                let heading = heading(icons::ASKS, texts().press_button);
                dialog::show(ui, &heading, &choices, Reply::Decline, |ui| {
                    ui.label(strong(name(device)));
                    ui.add(Label::new((texts().waits_for_button)(&address.to_string())).wrap());
                })
            }
            Prompt::AccessKey { device, level } => {
                let explanation = (texts().asks_access_key)(*level);
                self.ask_for_text(ui, &name(device), &explanation, texts().access_key, is_typed)
            }
            Prompt::Certificate { device, serial } => {
                let explanation = (texts().asks_certificate)(&format_serial(serial));
                self.ask_for_text(ui, &name(device), &explanation, texts().certificate, is_typed)
            }
            Prompt::Question { device, question } => {
                let words = QuestionWords::of(*question, &name(device));

                let heading = heading(icons::PROBLEM, words.title);
                dialog::show(ui, &heading, &words.choices, Reply::Decline, |ui| {
                    ui.label(strong(name(device)));
                    ui.add(Label::new(words.finding).wrap());
                    ui.add(Label::new(words.consequence).wrap());
                })
            }
        };

        if let Some(reply) = reply {
            self.answer(session, reply);
        }

        true
    }

    fn ask_for_text(&mut self, ui: &Ui, device: &str, explanation: &str, label: &str, is_typed: bool) -> Option<Reply> {
        let heading = heading(icons::KEY, texts().key_required);
        let choices = [Choice { text: texts().apply, answer: Reply::Typed, is_enabled: is_typed }];

        let answer = dialog::show(ui, &heading, &choices, Reply::Decline, |ui| {
            ui.label(strong(device));
            ui.add(Label::new(explanation).wrap());
            ui.add_space(4.0);
            field(ui, label, &mut self.typed, "", self.problem.as_deref());
        });

        answer.or((is_typed && dialog::is_entered(ui)).then_some(Reply::Typed))
    }
}

fn heading(icon: &'static str, title: &'static str) -> Heading<'static> {
    // Two answers that say what they do and "Cancel" fit beside each other.
    const WIDTH: f32 = 570.0;

    Heading { id: "operation question", icon, title, width: WIDTH }
}

/// The phases of an operation below each other: those that are done, and the
/// present one with how far it is.
fn show_phases(ui: &mut Ui, operation: &Operation) {
    let palette = Palette::from_ui(ui);
    let task = Task::of(operation.request());

    for &phase in operation.phases() {
        let is_present = phase == operation.phase();
        let (icon, colour) = match operation.result() {
            _ if !is_present => (icons::SUCCEEDED, palette.tint(Tint::Green)),
            Some(_) => (icons::PROBLEM, palette.error),
            None if operation.prompt().is_some() => (icons::ASKS, palette.warning),
            None => (icons::RUNNING, palette.accent),
        };
        let name = phase_label(phase, task);
        let has_extent = is_present && operation.result().is_none() && operation.step().1 > 0;

        ui.horizontal(|ui| {
            ui.label(RichText::new(icon).color(colour));
            ui.label(if is_present { strong(name) } else { RichText::new(name).color(palette.text_weak) });

            if has_extent {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(format!("{} %", operation.percent()));
                });
            }
        });
        if has_extent {
            show_bar(ui, operation.percent());
        }
    }
}

fn phase_label(phase: Phase, task: Task) -> &'static str {
    match (phase, task) {
        (Phase::Preparing, _) => texts().phase_preparing,
        (Phase::Connecting, _) => texts().phase_connecting,
        (Phase::Checking, _) => texts().phase_checking,
        (Phase::Securing, _) => texts().phase_securing,
        (Phase::Addressing, _) => texts().phase_addressing,
        (Phase::Executing, Task::Program(_)) => texts().phase_programming,
        (Phase::Executing, Task::Unload(_)) => texts().phase_unloading,
        (Phase::Executing, Task::Ask(DeviceTask::Restart)) => texts().phase_restarting,
        (Phase::Executing, Task::Ask(_)) => texts().phase_reading,
        (Phase::Restarting, _) => texts().phase_awaiting_restart,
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

/// What the operations below have in common, with a button that removes all of
/// them. Returns whether it was pressed.
fn group_heading(ui: &mut Ui, title: &str, removal: &str) -> bool {
    ui.horizontal(|ui| {
        ui.label(strong(title));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| small_button(ui, icons::DELETE, removal).clicked())
            .inner
    })
    .inner
}

fn state_icon(palette: &Palette, operation: &Operation) -> (&'static str, Color32) {
    match (operation.state(), operation.result()) {
        (_, Some(Ok(_))) => (icons::SUCCEEDED, palette.tint(Tint::Green)),
        (_, Some(Err(_))) if operation.stopped_after().is_some() => (icons::STOP, palette.text_weak),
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

/// A question of a load in the words of the interface. Every answer besides
/// "Cancel" says what it does, since a "yes" is given without reading.
struct QuestionWords {
    title: &'static str,
    /// What the load found.
    finding: String,
    /// What follows from going on, or what can be done about it.
    consequence: &'static str,
    choices: Vec<Choice<Reply>>,
}

impl QuestionWords {
    fn of(question: LoadQuestion, device: &str) -> Self {
        let accept = |text| vec![Choice::new(text, Reply::Accept)];

        match question {
            LoadQuestion::FullDownload => Self {
                title: texts().other_program,
                finding: (texts().has_other_program)(device),
                consequence: texts().loads_completely,
                choices: accept(texts().load_completely),
            },
            LoadQuestion::Replacement { previous, current } => Self {
                title: texts().other_device,
                finding: (texts().is_other_device)(device, &format_serial(&previous), &format_serial(&current)),
                consequence: texts().replaces_device,
                choices: accept(texts().program_as_replacement),
            },
            LoadQuestion::UnexpectedKey => Self {
                title: texts().other_key,
                finding: (texts().has_other_key)(device),
                consequence: texts().writes_key,
                choices: accept(texts().write_key),
            },
            LoadQuestion::LowerSequenceNumber { serial } => Self {
                title: texts().lower_sequence_number,
                finding: (texts().has_lower_sequence_number)(device, &format_serial(&serial)),
                consequence: texts().accepts_old_telegrams,
                choices: accept(texts().accept_lower_number),
            },
            LoadQuestion::ConflictingDevice { address } => Self {
                title: texts().address_in_use,
                finding: (texts().address_is_taken)(device, &address.to_string()),
                consequence: texts().takes_address,
                choices: accept(texts().take_address),
            },
            LoadQuestion::AbsentDevice { address, answers_at: Some(at) } => Self {
                title: texts().device_elsewhere,
                finding: (texts().answers_elsewhere)(device, &address.to_string(), &at.to_string()),
                consequence: texts().assigns_address,
                choices: vec![
                    Choice::new(texts().assign_by_serial, Reply::SerialNumber),
                    Choice::new(texts().assign_by_button, Reply::Accept),
                ],
            },
            // Nothing is wrong with the project here, so what comes first is
            // to look after the device and try again.
            LoadQuestion::AbsentDevice { address, answers_at: None } => Self {
                title: texts().device_unreachable,
                finding: (texts().does_not_answer)(device, &address.to_string()),
                consequence: texts().unreachable_help,
                choices: vec![
                    Choice::new(texts().try_again, Reply::Retry),
                    Choice::new(texts().assign_by_button, Reply::Accept),
                ],
            },
            // One that was added since is asked in the words of the library.
            other => {
                Self { title: other.text(), finding: device.to_owned(), consequence: "", choices: accept(texts().yes) }
            }
        }
    }
}
