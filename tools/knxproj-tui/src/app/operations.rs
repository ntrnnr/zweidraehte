//! The dialogs around the operations on the bus, and the popup that shows
//! the one running. The session owns the operations themselves.

use std::sync::mpsc::{Receiver, TryRecvError};

use zweidraehte_client::FoundInterface;
use zweidraehte_editor::interface::InterfaceSearch;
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

/// The chooser of the interface the bus is reached through: automatic
/// selection, then what a search found, and which of it is highlighted.
/// Row 0 is automatic selection; row `n` is the `n`th interface found.
pub struct InterfaceMenu {
    /// `None` while the search runs.
    search: Option<InterfaceSearch>,
    selected: usize,
    receiver: Receiver<InterfaceSearch>,
}

impl InterfaceMenu {
    pub(crate) fn new(receiver: Receiver<InterfaceSearch>) -> Self {
        Self { search: None, selected: 0, receiver }
    }

    /// Whether the search is still running.
    pub fn searching(&self) -> bool {
        self.search.is_none()
    }

    /// The interfaces found so far: none while the search runs.
    pub fn found(&self) -> &[FoundInterface] {
        self.search.as_ref().map_or(&[], |search| &search.found)
    }

    /// What kept a search from running.
    pub fn errors(&self) -> &[String] {
        self.search.as_ref().map_or(&[], |search| &search.errors)
    }

    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Whether automatic selection is highlighted.
    pub fn automatic_highlighted(&self) -> bool {
        self.selected == 0
    }

    /// The highlighted interface, if an interface found is.
    pub fn highlighted(&self) -> Option<&FoundInterface> {
        self.found().get(self.selected.checked_sub(1)?)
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

    /// Open the chooser on a search that is under way.
    pub(crate) fn set_interface_menu(&mut self, menu: InterfaceMenu) {
        self.interface_menu = Some(menu);
    }

    pub fn interface_menu(&self) -> Option<&InterfaceMenu> {
        self.interface_menu.as_ref()
    }

    pub fn interface_menu_active(&self) -> bool {
        self.interface_menu.is_some()
    }

    /// Whether an interface search is running, which the chooser shows by
    /// a line that has to be drawn again when the search ends.
    pub fn interface_search_active(&self) -> bool {
        self.interface_menu.as_ref().is_some_and(InterfaceMenu::searching)
    }

    /// Take what the search sent, if it is through. Returns whether the
    /// chooser changed.
    pub fn poll_interface_search(&mut self) -> bool {
        let Some(menu) = &mut self.interface_menu else { return false };

        if menu.search.is_some() {
            return false;
        }

        match menu.receiver.try_recv() {
            Ok(search) => {
                menu.search = Some(search);
                true
            }
            Err(TryRecvError::Empty) => false,
            // A search that died says so instead of searching for ever.
            Err(TryRecvError::Disconnected) => {
                menu.search = Some(InterfaceSearch {
                    found: Vec::new(),
                    errors: vec!["the search ended without an answer".to_owned()],
                });
                true
            }
        }
    }

    pub fn move_interface_selection(&mut self, delta: isize) {
        let Some(menu) = &mut self.interface_menu else { return };

        // Automatic selection, then each interface found.
        let last = menu.found().len();
        menu.selected = menu.selected.saturating_add_signed(delta).min(last);
    }

    pub fn cancel_interface_menu(&mut self) {
        self.interface_menu = None;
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

        let Some(open) = self.workspace.open_project_mut() else { return };

        // The operation may have stored serial numbers in the project.
        if open.session.poll_operations() == OperationPoll::Finished {
            open.refresh_navigation();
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
            Some(Prompt::Assignment { .. } | Prompt::Question { .. }) | None => return,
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
            Some(Prompt::Assignment { .. } | Prompt::Question { .. }) | None => Err(PromptError::NotAsked),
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
