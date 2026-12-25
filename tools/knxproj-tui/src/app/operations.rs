//! The dialogs around the operations on the bus, and the popup that shows
//! the one running. The session owns the operations themselves.

use zweidraehte_client::{FoundInterface, InterfaceAccess};
use zweidraehte_editor::interface::{
    EnteredCredentials, EnteredRouting, InterfaceSearch, InterfaceWatch, KeyChoice, ListedInterface, reaches_a_bus,
};
use zweidraehte_editor::worker::{DeviceTask, OperationRequest, ProgrammingOperation, UnloadScope};
use zweidraehte_editor::{Operation, OperationId, OperationPoll, OperationState, Prompt, PromptError};

use super::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgrammingTarget {
    Selected,
    Affected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgrammingDialog {
    pub operation: ProgrammingOperation,
    pub target: ProgrammingTarget,
    pub desired_address: String,
    /// Present while the overwrite operation is asking for the address that
    /// is currently on the physical device. The project's history cannot
    /// tell it safely, so the operator names it.
    pub overwrite_address_input: Option<String>,
    pub overwrite_address_error: Option<String>,
}

/// The longest certificate that is accepted: a label of six groups of six
/// with their dashes.
const CERTIFICATE_INPUT_LIMIT: usize = 48;

/// The digits of an access key.
const ACCESS_KEY_INPUT_LIMIT: usize = 8;

/// The popup over the operation that runs, or over its result.
pub struct OperationPopup {
    id: OperationId,
    /// First wrapped result row shown. The renderer clamps this against the
    /// current terminal size after every resize.
    pub result_scroll: u16,
    /// Spinner phase, advanced every UI tick.
    pub spinner: usize,
    /// The access key or certificate as typed so far. A key is rendered
    /// masked. A certificate is shown: it is copied off the device by eye,
    /// and a masked field cannot be checked against it.
    pub input: String,
    /// Why the operation did not take the input.
    pub error: Option<String>,
}

/// The chooser of the interface the bus is reached through. It has a row for
/// automatic selection, unless a running operation asks for an interface, and
/// one for each interface that was found.
#[derive(Default)]
pub struct InterfaceMenu {
    /// The choice is the answer to the running operation.
    answers_operation: bool,
    /// Devices are listed as well that give no access to a bus.
    shows_all: bool,
    /// `None` for automatic selection. The way to an interface and not its
    /// place, as the list changes while it is open.
    highlighted: Option<InterfaceAccess>,
    pub(super) credentials: Option<CredentialForm>,
    pub(super) routing: Option<RoutingForm>,
}

/// KNXnet/IP routing, while it is typed.
pub struct RoutingForm {
    pub entered: EnteredRouting,
    /// The names of the networks of this machine.
    networks: Vec<String>,
    has_project_key: bool,
    /// Which of [`Self::LABELS`] has the cursor.
    pub field: usize,
    pub error: Option<String>,
    /// What looked wrong about the choice when it was made. The next Enter
    /// takes it all the same.
    pub warnings: Vec<String>,
}

impl RoutingForm {
    pub const LABELS: [&str; 5] =
        ["Network (←/→)", "Multicast address", "Individual address of this tool", "Security (←/→)", "Backbone key"];
    const NETWORK: usize = 0;
    const SECURITY: usize = 3;
    const KEY: usize = 4;

    pub(super) fn new(entered: EnteredRouting, networks: Vec<String>, has_project_key: bool) -> Self {
        Self { entered, networks, has_project_key, field: 1, error: None, warnings: Vec::new() }
    }

    /// The fields as they are shown. The key is not.
    pub fn texts(&self) -> [String; 5] {
        let security = match self.entered.key {
            KeyChoice::None => "none",
            KeyChoice::Project => "backbone key of the project",
            KeyChoice::Entered => "the key below",
        };

        [
            self.entered.network.clone().unwrap_or_else(|| "chosen by the system".into()),
            self.entered.group.clone(),
            self.entered.address.clone(),
            security.into(),
            "*".repeat(self.entered.key_text.chars().count()),
        ]
    }

    /// The text of the field with the cursor, if that is typed.
    fn text(&mut self) -> Option<&mut String> {
        match self.field {
            1 => Some(&mut self.entered.group),
            2 => Some(&mut self.entered.address),
            Self::KEY if self.entered.key == KeyChoice::Entered => Some(&mut self.entered.key_text),
            _ => None,
        }
    }

    pub fn push(&mut self, character: char) {
        self.warnings.clear();
        if let Some(text) = self.text() {
            text.push(character);
        }
    }

    pub fn pop(&mut self) {
        self.warnings.clear();
        if let Some(text) = self.text() {
            text.pop();
        }
    }

    pub fn move_field(&mut self, delta: isize) {
        self.field = self.field.saturating_add_signed(delta).min(Self::LABELS.len() - 1);
    }

    /// Choose the next value of a field that is not typed.
    pub fn turn(&mut self, delta: isize) {
        self.warnings.clear();
        match self.field {
            Self::NETWORK => {
                // The first one is that of the system.
                let known = self.entered.network.as_ref();
                let at = known.and_then(|name| self.networks.iter().position(|network| network == name));
                let at = turned(at.map_or(0, |at| at + 1), delta, self.networks.len() + 1);
                self.entered.network = at.checked_sub(1).map(|at| self.networks[at].clone());
            }
            Self::SECURITY => {
                let mut keys = vec![KeyChoice::None, KeyChoice::Entered];
                if self.has_project_key {
                    keys.insert(1, KeyChoice::Project);
                }
                let at = keys.iter().position(|key| *key == self.entered.key).unwrap_or(0);
                self.entered.key = keys[turned(at, delta, keys.len())];
            }
            _ => {}
        }
    }
}

/// The index `delta` after `at`, starting over at the end of `count`.
fn turned(at: usize, delta: isize, count: usize) -> usize {
    (at + count).saturating_add_signed(delta) % count
}

/// What gets into a secured interface, while it is typed.
pub struct CredentialForm {
    pub interface: FoundInterface,
    pub entered: EnteredCredentials,
    /// Which of [`Self::LABELS`] has the cursor.
    pub field: usize,
    pub error: Option<String>,
}

impl CredentialForm {
    pub const LABELS: [&str; 3] = ["User (1 manages the interface)", "Password", "Authentication code (optional)"];

    pub(super) fn new(interface: FoundInterface, reason: String) -> Self {
        let entered = EnteredCredentials { user: "1".into(), ..EnteredCredentials::default() };

        Self { interface, entered, field: 1, error: Some(reason) }
    }

    /// The text of the field with the cursor.
    pub fn text(&mut self) -> &mut String {
        match self.field {
            0 => &mut self.entered.user,
            1 => &mut self.entered.password,
            _ => &mut self.entered.authentication_code,
        }
    }

    pub fn move_field(&mut self, delta: isize) {
        self.field = self.field.saturating_add_signed(delta).min(Self::LABELS.len() - 1);
    }
}

impl InterfaceMenu {
    pub(super) fn new(answers_operation: bool) -> Self {
        Self { answers_operation, ..Self::default() }
    }

    pub fn answers_operation(&self) -> bool {
        self.answers_operation
    }

    pub fn routing(&self) -> Option<&RoutingForm> {
        self.routing.as_ref()
    }

    pub fn routing_mut(&mut self) -> Option<&mut RoutingForm> {
        self.routing.as_mut()
    }

    pub fn credentials(&self) -> Option<&CredentialForm> {
        self.credentials.as_ref()
    }

    pub fn credentials_mut(&mut self) -> Option<&mut CredentialForm> {
        self.credentials.as_mut()
    }

    fn lists(&self, interface: &FoundInterface) -> bool {
        self.shows_all || reaches_a_bus(interface)
    }
}

/// Operation dialogs and what they have selected.
#[derive(Default)]
pub struct OperationUi {
    pub(super) programming_dialog: Option<ProgrammingDialog>,
    pub(super) unload_confirmation: Option<UnloadScope>,
    /// The task highlighted in the open device task menu.
    pub(super) device_task_menu: Option<DeviceTask>,
    /// The open interface chooser.
    pub(super) interface_menu: Option<InterfaceMenu>,
    pub(super) interfaces: InterfaceWatch,
    popup: Option<OperationPopup>,
}

impl OperationUi {
    pub fn programming_dialog(&self) -> Option<&ProgrammingDialog> {
        self.programming_dialog.as_ref()
    }

    pub fn unload_confirmation(&self) -> Option<UnloadScope> {
        self.unload_confirmation
    }

    pub fn programming_dialog_active(&self) -> bool {
        self.programming_dialog.is_some()
    }

    pub fn unload_confirmation_active(&self) -> bool {
        self.unload_confirmation.is_some()
    }

    pub fn move_unload_selection(&mut self, delta: isize) {
        let Some(current) = self.unload_confirmation else { return };
        let scopes = UnloadScope::ALL;
        let current = scopes.iter().position(|scope| *scope == current).expect("the selected unload scope is listed");
        let selected = current.saturating_add_signed(delta).min(scopes.len() - 1);

        self.unload_confirmation = Some(scopes[selected]);
    }

    pub fn cancel_unload_confirmation(&mut self) {
        self.unload_confirmation = None;
    }

    pub fn device_task_menu(&self) -> Option<DeviceTask> {
        self.device_task_menu
    }

    pub fn device_task_menu_active(&self) -> bool {
        self.device_task_menu.is_some()
    }

    pub fn move_device_task_selection(&mut self, delta: isize) {
        let Some(current) = self.device_task_menu else { return };

        let tasks = DeviceTask::ALL;
        let current = tasks.iter().position(|task| *task == current).expect("the highlighted task is listed");
        self.device_task_menu = Some(tasks[current.saturating_add_signed(delta).min(tasks.len() - 1)]);
    }

    /// Highlight the task at `index` of the menu, as its number key does.
    pub fn select_device_task(&mut self, index: usize) {
        if self.device_task_menu.is_some()
            && let Some(task) = DeviceTask::ALL.get(index)
        {
            self.device_task_menu = Some(*task);
        }
    }

    pub fn cancel_device_task_menu(&mut self) {
        self.device_task_menu = None;
    }

    pub(crate) fn set_interface_menu(&mut self, menu: InterfaceMenu) {
        self.interface_menu = Some(menu);
        self.interfaces.set_shown(true);
    }

    pub fn interface_menu(&self) -> Option<&InterfaceMenu> {
        self.interface_menu.as_ref()
    }

    pub fn interface_menu_mut(&mut self) -> Option<&mut InterfaceMenu> {
        self.interface_menu.as_mut()
    }

    pub fn interface_menu_active(&self) -> bool {
        self.interface_menu.is_some()
    }

    pub fn interfaces(&self) -> &InterfaceWatch {
        &self.interfaces
    }

    #[cfg(test)]
    pub(crate) fn interfaces_mut(&mut self) -> &mut InterfaceWatch {
        &mut self.interfaces
    }

    /// Keep the list of interfaces up to date from now on.
    pub fn watch_interfaces(&mut self) {
        // The main loop looks for results by itself.
        self.interfaces.start(|| {});
    }

    /// Take the searches that are through. Returns whether the chooser
    /// changed.
    pub fn poll_interface_search(&mut self) -> bool {
        self.interfaces.poll() && self.interface_menu.is_some()
    }

    /// The interfaces the chooser lists.
    pub fn listed_interfaces(&self) -> impl Iterator<Item = &ListedInterface> + Clone {
        let is_listed =
            |known: &&ListedInterface| self.interface_menu.as_ref().is_some_and(|menu| menu.lists(&known.interface));

        self.interfaces.interfaces().iter().filter(is_listed)
    }

    /// The highlighted interface; `None` for automatic selection.
    pub fn highlighted_interface(&self) -> Option<&FoundInterface> {
        let menu = self.interface_menu.as_ref()?;
        let mut listed = self.listed_interfaces().map(|known| &known.interface);
        let first = listed.clone().next();

        match &menu.highlighted {
            Some(access) => listed.find(|interface| interface.access == *access).or(first),
            None if menu.answers_operation => first,
            None => None,
        }
    }

    pub fn move_interface_selection(&mut self, delta: isize) {
        let highlighted = self.highlighted_interface().map(|interface| interface.access.clone());
        let Some(menu) = &self.interface_menu else { return };

        let automatic = (!menu.answers_operation).then_some(None);
        let listed = self.listed_interfaces().map(|known| Some(known.interface.access.clone()));
        let rows: Vec<_> = automatic.into_iter().chain(listed).collect();
        let current = rows.iter().position(|row| *row == highlighted).unwrap_or(0);
        let next = current.saturating_add_signed(delta).min(rows.len().saturating_sub(1));

        if let Some(menu) = &mut self.interface_menu {
            menu.highlighted = rows.into_iter().nth(next).flatten();
        }
    }

    /// List devices as well that give no access to a bus, or no longer.
    pub fn toggle_all_interfaces(&mut self) {
        if let Some(menu) = &mut self.interface_menu {
            menu.shows_all = !menu.shows_all;
        }
    }

    /// Leave the credentials, or else the chooser.
    pub fn cancel_interface_menu(&mut self) {
        if let Some(menu) = &mut self.interface_menu
            && menu.credentials.take().is_some()
        {
            return;
        }

        self.interface_menu = None;
        self.interfaces.set_shown(false);
    }
}

// ================================================================================
// The running operation
// ================================================================================

impl App {
    /// The operation in the popup, running or finished.
    pub fn operation(&self) -> Option<&Operation> {
        self.workspace.session()?.operation(self.operations.popup.as_ref()?.id)
    }

    pub fn operation_popup(&self) -> Option<&OperationPopup> {
        self.operations.popup.as_ref()
    }

    /// Whether an operation holds the bus and the saved project.
    pub(super) fn operation_running(&self) -> bool {
        self.workspace.session().is_some_and(|session| session.running().is_some())
    }

    pub fn operation_finished(&self) -> bool {
        self.operation().is_some_and(|operation| operation.state() == OperationState::Finished)
    }

    /// Save the project and start `request` on it. The popup allows one
    /// operation at a time, so nothing is ever queued here.
    pub(super) fn start_operation(&mut self, request: OperationRequest) {
        if self.operation_running() {
            return;
        }

        if let Err(error) = self.persist_tui_preferences() {
            self.set_status_message(format!("Project save failed: {error}"));

            return;
        }

        let Some(open) = self.workspace.open_project_mut() else {
            self.set_status_message("No project is open to reach a device of");

            return;
        };

        let started = open.session.enqueue(request);
        open.refresh_navigation();

        match started {
            Ok(id) => {
                self.operations.popup =
                    Some(OperationPopup { id, result_scroll: 0, spinner: 0, input: String::new(), error: None });
            }
            Err(error) => self.set_status_message(format!("Project save failed: {error}")),
        }
    }

    /// Take what the operation has sent; called every UI tick.
    pub fn poll_operation(&mut self) {
        if let Some(popup) = &mut self.operations.popup {
            popup.spinner = popup.spinner.wrapping_add(1);
        }

        let had_question = matches!(self.prompt(), Some(Prompt::Interface(_)));
        let Some(open) = self.workspace.open_project_mut() else { return };

        // The operation may have stored serial numbers in the project.
        if open.session.poll_operations() == OperationPoll::Finished {
            open.refresh_navigation();
        }

        // Its search is the newest there is. The chooser may be opened before
        // the one in the background was through for the first time.
        if !had_question && let Some(Prompt::Interface(request)) = self.prompt() {
            let search = InterfaceSearch { found: request.found.clone(), errors: request.notes.clone() };
            self.operations.interfaces.take(search);
        }
    }

    /// Close the popup once the operation is through.
    pub fn dismiss_operation(&mut self) {
        if !self.operation_finished() {
            return;
        }

        if let Some(popup) = self.operations.popup.take()
            && let Some(session) = self.workspace.session_mut()
        {
            session.remove_operation(popup.id);
        }
    }

    // ================================================================================
    // Its prompts
    // ================================================================================

    pub fn prompt(&self) -> Option<&Prompt> {
        self.operation()?.prompt()
    }

    /// Type one character of an access key or a certificate. Only hex
    /// digits are part of a key. A certificate's label has letters, digits
    /// and dashes, and a bare FDSK hex digits.
    pub fn prompt_input(&mut self, character: char) {
        let (accepted, limit) = match self.prompt() {
            Some(Prompt::AccessKey { .. }) => (character.is_ascii_hexdigit(), ACCESS_KEY_INPUT_LIMIT),
            Some(Prompt::Certificate { .. }) => {
                (character.is_ascii_alphanumeric() || character == '-', CERTIFICATE_INPUT_LIMIT)
            }
            Some(Prompt::Assignment { .. } | Prompt::Question { .. } | Prompt::Interface(_)) | None => return,
        };

        if let Some(popup) = &mut self.operations.popup
            && accepted
            && popup.input.len() < limit
        {
            popup.input.push(character.to_ascii_uppercase());
            popup.error = None;
        }
    }

    pub fn prompt_backspace(&mut self) {
        if let Some(popup) = &mut self.operations.popup {
            popup.input.pop();
        }
    }

    /// Answer with what was typed. Input that is no answer stays in the
    /// prompt, with the reason.
    pub fn submit_prompt(&mut self) {
        let Some(input) = self.operations.popup.as_ref().map(|popup| popup.input.clone()) else { return };

        self.answer(|operation| match operation.prompt() {
            Some(Prompt::AccessKey { .. }) => operation.enter_access_key(&input),
            Some(Prompt::Certificate { .. }) => operation.enter_certificate(&input),
            Some(Prompt::Assignment { .. } | Prompt::Question { .. } | Prompt::Interface(_)) | None => {
                Err(PromptError::NotAsked)
            }
        });
    }

    pub fn accept_question(&mut self) {
        self.answer(Operation::accept);
    }

    pub fn decline_prompt(&mut self) {
        self.answer(Operation::decline);
    }

    pub fn use_serial_number(&mut self) {
        self.answer(Operation::use_serial_number);
    }

    pub fn retry(&mut self) {
        self.answer(Operation::retry);
    }

    pub fn switch_interface(&mut self) {
        self.answer(Operation::switch_interface);
    }

    fn answer(&mut self, answer: impl FnOnce(&mut Operation) -> Result<(), PromptError>) {
        let Some(operation) = self.workspace.session_mut().and_then(|session| session.running_mut()) else { return };
        let answered = answer(operation);
        let Some(popup) = &mut self.operations.popup else { return };

        match answered {
            Ok(()) => {
                popup.input.clear();
                popup.error = None;
            }
            // A key that means nothing to this prompt.
            Err(PromptError::NotAsked) => {}
            Err(error) => popup.error = Some(error.to_string()),
        }
    }

    // ================================================================================
    // Its result
    // ================================================================================

    /// Move through a finished result. The renderer owns the upper bound,
    /// which depends on the viewport, and clamps this on the next draw.
    pub fn scroll_operation_result(&mut self, delta: i16) {
        if let Some(popup) = self.operations.popup.as_mut() {
            popup.result_scroll = popup.result_scroll.saturating_add_signed(delta);
        }
    }

    pub fn scroll_operation_result_to_start(&mut self) {
        if let Some(popup) = self.operations.popup.as_mut() {
            popup.result_scroll = 0;
        }
    }

    pub fn scroll_operation_result_to_end(&mut self) {
        if let Some(popup) = self.operations.popup.as_mut() {
            // The exact last row depends on the popup size. The renderer
            // turns this sentinel into that row before the next input event.
            popup.result_scroll = u16::MAX;
        }
    }

    pub fn clamp_operation_result_scroll(&mut self, maximum: u16) {
        if let Some(popup) = self.operations.popup.as_mut() {
            popup.result_scroll = popup.result_scroll.min(maximum);
        }
    }

    /// Take the values a read task found on the device over into the
    /// editor, where they differ from the project's, and close its result.
    /// They are an edit like any other, to be saved or not by the user.
    pub fn take_over_read_parameters(&mut self) {
        let Some(id) = self.operations.popup.as_ref().map(|popup| popup.id) else { return };
        let Some(session) = self.workspace.session_mut() else { return };

        let taken_over = session.take_over_read(id);

        match taken_over {
            Ok(Some(done)) => {
                let mut message =
                    format!("{} value(s) taken over from the device; save the device to keep them", done.taken);

                if done.unshown > 0 {
                    message.push_str(&format!(", {} not shown by this configuration", done.unshown));
                }

                if done.unread > 0 {
                    message.push_str(&format!(", {} not read", done.unread));
                }

                self.product_edited();
                self.dismiss_operation();
                self.set_status_message(message);
            }
            Ok(None) => {}
            // Nothing was taken over, so the result stays to be read.
            Err(error) => {
                self.product_edited();
                self.set_status_message(format!("Cannot change the device: {error}"));
            }
        }
    }
}
