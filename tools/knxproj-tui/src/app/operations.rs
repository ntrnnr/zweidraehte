//! Modal state and worker progress. The client operation owns bus execution.

use zweidraehte_client::BusTarget;
use zweidraehte_commissioning::{ProjectBatchReport, Result as ProjectResult};

/// The live download popup's state, fed by the worker thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceOperation {
    Programming,
    Unloading,
    /// A task that loads nothing: a comparison, a device info, a restart.
    Task(crate::download::DeviceTask),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgrammingTarget {
    Selected,
    Affected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgrammingDialog {
    pub operation: crate::download::ProgrammingOperation,
    pub target: ProgrammingTarget,
    pub desired_address: String,
    /// Present while the overwrite operation is asking for the address that
    /// is currently on the physical device. ETS cannot infer this safely
    /// from project history, either: the operator has to name it explicitly.
    pub overwrite_address_input: Option<String>,
    pub overwrite_address_error: Option<String>,
}

pub struct DownloadUi {
    /// Operation named by the modal title and footer.
    pub operation: DeviceOperation,
    /// Finished task labels, oldest first.
    pub past: Vec<String>,
    /// The task currently running.
    pub current: Option<String>,
    /// `(index, total)` of the current procedure step; total 0 while
    /// still in the preparation stages.
    pub step: (usize, usize),
    /// Byte progress within the current step, when it has one.
    pub data: Option<(u64, u64)>,
    /// The outcome, once the worker is done.
    pub result: Option<Result<String, String>>,
    /// First wrapped result row shown in the finished modal. The renderer
    /// clamps this against the current terminal size after every resize.
    pub result_scroll: u16,
    /// Spinner phase, advanced every UI tick.
    pub spinner: usize,
    /// Present while the worker continuously scans for one physical
    /// programming-mode device. A serial shortcut is exposed only when the
    /// project has a usable serial and the product mask supports it.
    pub assignment_prompt: Option<AssignmentPrompt>,
    /// Present while the load waits for the operator to enter a locked
    /// device's access key.
    pub access_key_prompt: Option<AccessKeyPrompt>,
    /// Present while the load waits for the operator to enter the
    /// certificate of a device that answers none of the project's keys.
    pub certificate_prompt: Option<CertificatePrompt>,
    /// Present while the load waits for the operator's yes or no about
    /// this device.
    pub question_prompt: Option<(zweidraehte_project::ProjectDeviceId, crate::download::LoadQuestion)>,
    /// Retain physical reports and typed failures after rendering their summary.
    pub execution: Option<ProjectResult<ProjectBatchReport>>,
    receiver: std::sync::mpsc::Receiver<crate::download::DownloadMsg>,
    control: tokio::sync::mpsc::UnboundedSender<crate::download::DownloadControl>,
}

impl DownloadUi {
    /// What the operation did against the wishes of the project on each
    /// device it reached, one line per warning, also after a failure: a
    /// device programmed before the failing one keeps its warnings.
    pub fn warnings(&self) -> Vec<String> {
        let report = match &self.execution {
            Some(Ok(report)) => report,
            Some(Err(zweidraehte_commissioning::Error::ProjectBatch(failure))) => &failure.report,
            _ => return Vec::new(),
        };

        report
            .devices
            .iter()
            .flat_map(|device| device.warnings.iter().map(move |warning| format!("{}: {warning}", device.id)))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignmentPrompt {
    pub serial_number: Option<[u8; 6]>,
    /// The USB interface can be put into programming mode instead, for an
    /// interface without a programming button.
    pub interface: bool,
}

/// The access key being entered for a device that refused the stored one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessKeyPrompt {
    pub device: zweidraehte_project::ProjectDeviceId,
    /// The access level the device grants without the key.
    pub level: u8,
    /// Hex digits typed so far; rendered masked.
    pub input: String,
    pub error: Option<String>,
}

/// The certificate being entered for a device that answers none of the
/// keys the project holds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificatePrompt {
    pub device: zweidraehte_project::ProjectDeviceId,
    /// The serial number of the device to open.
    pub serial: [u8; 6],
    /// The certificate as typed so far: the label on the device, or the
    /// FDSK as 32 hex digits. Shown as typed: it is copied off the device
    /// by eye, and a masked field cannot be checked against it.
    pub input: String,
    pub error: Option<String>,
}

/// The longest certificate that is accepted: a label of six groups of six
/// with their dashes.
const CERTIFICATE_INPUT_LIMIT: usize = 48;

/// How the interface a task reaches the bus through is chosen.
#[derive(Debug, Clone)]
pub enum InterfaceSelection {
    /// Searched for when a task starts, for the devices it reaches: the
    /// device itself where it is a KNXnet/IP interface, else the project
    /// interface nearest to it.
    Automatic,
    /// The one named on the command line or chosen in the chooser.
    Fixed(BusTarget),
}

/// What the App needs to start a download; provided from the CLI.
pub struct DownloadContext {
    pub target: InterfaceSelection,
    pub master_data: Option<std::path::PathBuf>,
    pub security: zweidraehte_client::cli::SecurityArgs,
}

/// The chooser of the interface the bus is reached through: automatic
/// selection, then what a search found, and which of it is highlighted.
/// Row 0 is automatic selection; row `n` is the `n`th interface found.
pub struct InterfaceMenu {
    /// `None` while the search runs.
    search: Option<crate::download::InterfaceSearch>,
    selected: usize,
    receiver: std::sync::mpsc::Receiver<crate::download::InterfaceSearch>,
}

impl InterfaceMenu {
    pub(crate) fn new(receiver: std::sync::mpsc::Receiver<crate::download::InterfaceSearch>) -> Self {
        Self { search: None, selected: 0, receiver }
    }

    /// Whether the search is still running.
    pub fn searching(&self) -> bool {
        self.search.is_none()
    }

    /// The interfaces found so far: none while the search runs.
    pub fn found(&self) -> &[zweidraehte_client::FoundInterface] {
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
    pub fn highlighted(&self) -> Option<&zweidraehte_client::FoundInterface> {
        self.found().get(self.selected.checked_sub(1)?)
    }
}

/// Operation dialogs and worker progress, independent of product selection.
/// Bus execution remains owned by the client operation on the worker.
#[derive(Default)]
pub struct OperationUi {
    pub(super) download_context: Option<DownloadContext>,
    pub(super) programming_dialog: Option<ProgrammingDialog>,
    pub(super) unload_confirmation: Option<crate::download::UnloadScope>,
    /// The task highlighted in the open device task menu.
    pub(super) device_task_menu: Option<crate::download::DeviceTask>,
    /// The open interface chooser.
    pub(super) interface_menu: Option<InterfaceMenu>,
    download: Option<DownloadUi>,
}

impl OperationUi {
    pub(super) fn start(
        &mut self,
        operation: DeviceOperation,
        receiver: std::sync::mpsc::Receiver<crate::download::DownloadMsg>,
        control: tokio::sync::mpsc::UnboundedSender<crate::download::DownloadControl>,
    ) {
        self.download = Some(DownloadUi {
            operation,
            receiver,
            control,
            past: Vec::new(),
            current: None,
            step: (0, 0),
            data: None,
            result: None,
            result_scroll: 0,
            spinner: 0,
            assignment_prompt: None,
            access_key_prompt: None,
            certificate_prompt: None,
            question_prompt: None,
            execution: None,
        });
    }

    pub(super) fn complete(
        &mut self,
        result: Result<String, String>,
        execution: Option<ProjectResult<ProjectBatchReport>>,
    ) {
        if let Some(download) = &mut self.download {
            download.result = Some(result);
            download.execution = execution;
        }
    }

    pub(super) fn poll(&mut self) -> Option<Result<crate::download::DownloadOutcome, String>> {
        let mut completion = None;
        {
            let Some(download) = &mut self.download else { return None };

            download.spinner = download.spinner.wrapping_add(1);

            while let Ok(message) = download.receiver.try_recv() {
                match message {
                    crate::download::DownloadMsg::Task(label, index, total) => {
                        download.assignment_prompt = None;

                        if let Some(previous) = download.current.take() {
                            download.past.push(previous);
                        }

                        download.current = Some(label);
                        download.step = (index, total);
                        download.data = None;
                    }
                    crate::download::DownloadMsg::Data(done, total) => {
                        download.data = Some((done, total));
                    }
                    crate::download::DownloadMsg::AwaitingProgrammingMode { serial_number, interface } => {
                        if let Some(previous) = download.current.take() {
                            download.past.push(previous);
                        }

                        download.current = Some("Waiting for one device in physical programming mode".into());
                        download.step = (0, 0);
                        download.data = None;
                        download.assignment_prompt = Some(AssignmentPrompt { serial_number, interface });
                    }
                    crate::download::DownloadMsg::AccessKeyRequest { device, level } => {
                        download.access_key_prompt =
                            Some(AccessKeyPrompt { device, level, input: String::new(), error: None });
                    }
                    crate::download::DownloadMsg::CertificateRequest { device, serial } => {
                        // The device was found, so a wait for its
                        // programming button is over.
                        download.assignment_prompt = None;
                        download.certificate_prompt =
                            Some(CertificatePrompt { device, serial, input: String::new(), error: None });
                    }
                    crate::download::DownloadMsg::Question { device, question } => {
                        // A question follows the device's identification, so
                        // a wait for its programming button is over.
                        download.assignment_prompt = None;
                        download.question_prompt = Some((device, question));
                    }
                    crate::download::DownloadMsg::Done(result) => {
                        download.assignment_prompt = None;
                        download.access_key_prompt = None;
                        download.certificate_prompt = None;
                        download.question_prompt = None;

                        if let Some(previous) = download.current.take() {
                            download.past.push(previous);
                        }

                        completion = Some(result);
                    }
                }
            }
        }

        completion
    }

    pub fn download(&self) -> Option<&DownloadUi> {
        self.download.as_ref()
    }

    pub fn download_active(&self) -> bool {
        self.download.is_some()
    }

    pub fn download_finished(&self) -> bool {
        self.download.as_ref().is_some_and(|download| download.result.is_some())
    }

    /// What a finished read task read from its device. `None` for any
    /// other task, and for a read that failed.
    pub fn read_parameters(&self) -> Option<&[zweidraehte_commissioning::ReadParameter]> {
        let download = self.download.as_ref()?;
        if download.operation != DeviceOperation::Task(crate::download::DeviceTask::Read) {
            return None;
        }

        download.execution.as_ref()?.as_ref().ok()?.devices.first()?.adjusted.as_deref()
    }

    /// Whether the result shown holds a value the project does not: what
    /// taking over would change.
    pub fn read_differs(&self) -> bool {
        self.read_parameters()
            .is_some_and(|read| read.iter().any(|parameter| parameter.differs && parameter.value.is_ok()))
    }

    /// Move through a finished download result. The renderer owns the
    /// viewport-dependent upper bound and clamps this value on the next draw.
    pub fn scroll_download_result(&mut self, delta: i16) {
        let Some(download) = self.download.as_mut().filter(|download| download.result.is_some()) else {
            return;
        };

        download.result_scroll = if delta.is_negative() {
            download.result_scroll.saturating_sub(delta.unsigned_abs())
        } else {
            download.result_scroll.saturating_add(delta as u16)
        };
    }

    pub fn reset_download_result_scroll(&mut self) {
        if let Some(download) = self.download.as_mut().filter(|download| download.result.is_some()) {
            download.result_scroll = 0;
        }
    }

    pub fn scroll_download_result_to_end(&mut self) {
        if let Some(download) = self.download.as_mut().filter(|download| download.result.is_some()) {
            // The exact last row depends on the popup size. The renderer turns
            // this sentinel into that row before the next input event.
            download.result_scroll = u16::MAX;
        }
    }

    pub fn clamp_download_result_scroll(&mut self, maximum: u16) {
        if let Some(download) = self.download.as_mut() {
            download.result_scroll = download.result_scroll.min(maximum);
        }
    }

    pub fn assignment_prompt_active(&self) -> bool {
        self.download.as_ref().is_some_and(|download| download.assignment_prompt.is_some())
    }

    /// Choose the serial-number alternative offered by the active IA
    /// assignment prompt.
    pub fn use_serial_number_for_assignment(&mut self) {
        let Some(download) = &mut self.download else { return };
        let Some(prompt) = download.assignment_prompt else { return };
        let Some(serial) = prompt.serial_number else { return };

        if download.control.send(crate::download::DownloadControl::UseSerialNumber).is_ok() {
            download.assignment_prompt = None;
            download.current =
                Some(format!("Selecting device by serial {}", zweidraehte_project::format_serial(&serial)));
        }
    }

    /// Put the USB interface into programming mode for the active IA
    /// assignment prompt: the interface is then the device given the
    /// address. The prompt stays, as the wait goes on until the scan finds
    /// the interface.
    pub fn switch_interface_for_assignment(&mut self) {
        let Some(download) = &mut self.download else { return };
        let Some(prompt) = &mut download.assignment_prompt else { return };

        if !prompt.interface {
            return;
        }

        if download.control.send(crate::download::DownloadControl::SwitchInterface).is_ok() {
            prompt.interface = false;
            download.current = Some("Putting the USB interface into programming mode".into());
        }
    }

    /// Stop an IA assignment that is waiting for a physical programming
    /// button. Other programming stages remain deliberately non-interactive.
    pub fn cancel_assignment_prompt(&mut self) {
        let Some(download) = &mut self.download else { return };
        if download.assignment_prompt.take().is_none() {
            return;
        }

        if download.control.send(crate::download::DownloadControl::Cancel).is_ok() {
            download.current = Some("Cancelling individual-address assignment".into());
        }
    }

    pub fn access_key_prompt_active(&self) -> bool {
        self.download.as_ref().is_some_and(|download| download.access_key_prompt.is_some())
    }

    /// Type one character of the access key; only hex digits count, up to
    /// the key's eight.
    pub fn access_key_input(&mut self, character: char) {
        let Some(prompt) = self.download.as_mut().and_then(|download| download.access_key_prompt.as_mut()) else {
            return;
        };

        if character.is_ascii_hexdigit() && prompt.input.len() < 8 {
            prompt.input.push(character);
            prompt.error = None;
        }
    }

    pub fn access_key_backspace(&mut self) {
        if let Some(prompt) = self.download.as_mut().and_then(|download| download.access_key_prompt.as_mut()) {
            prompt.input.pop();
        }
    }

    /// Answer the load with the entered key. An incomplete key stays in the
    /// prompt with an error.
    pub fn submit_access_key(&mut self) {
        let Some(download) = &mut self.download else { return };
        let Some(prompt) = &mut download.access_key_prompt else { return };

        match zweidraehte_project::parse_access_key(&prompt.input) {
            Ok(key) => {
                let device = prompt.device.clone();

                if download.control.send(crate::download::DownloadControl::AccessKey(Some(key))).is_ok() {
                    download.access_key_prompt = None;
                    download.current = Some(format!("{device}: authorizing with the entered access key"));
                }
            }
            Err(_) => prompt.error = Some("an access key is 8 hex digits".into()),
        }
    }

    /// Answer the load without a key; the device's load fails as refused.
    pub fn decline_access_key(&mut self) {
        let Some(download) = &mut self.download else { return };

        if download.access_key_prompt.take().is_some() {
            let _ = download.control.send(crate::download::DownloadControl::AccessKey(None));
        }
    }

    pub fn certificate_prompt_active(&self) -> bool {
        self.download.as_ref().is_some_and(|download| download.certificate_prompt.is_some())
    }

    /// Type one character of the certificate. A label has letters, digits
    /// and dashes, a bare FDSK hex digits; nothing else is part of either.
    pub fn certificate_input(&mut self, character: char) {
        let Some(prompt) = self.download.as_mut().and_then(|download| download.certificate_prompt.as_mut()) else {
            return;
        };

        if (character.is_ascii_alphanumeric() || character == '-') && prompt.input.len() < CERTIFICATE_INPUT_LIMIT {
            prompt.input.push(character.to_ascii_uppercase());
            prompt.error = None;
        }
    }

    pub fn certificate_backspace(&mut self) {
        if let Some(prompt) = self.download.as_mut().and_then(|download| download.certificate_prompt.as_mut()) {
            prompt.input.pop();
        }
    }

    /// Answer the load with the entered certificate. One that does not
    /// read, or that names another device than the one to open, stays in
    /// the prompt with an error.
    pub fn submit_certificate(&mut self) {
        let Some(download) = &mut self.download else { return };
        let Some(prompt) = &mut download.certificate_prompt else { return };

        let decoded = match zweidraehte_project::parse_fdsk(&prompt.input) {
            Ok(decoded) => decoded,
            Err(_) => {
                prompt.error = Some("not a device certificate, nor an FDSK of 32 hex digits".into());

                return;
            }
        };

        // A certificate names its device. A bare FDSK names none and
        // proves itself by opening the device or not.
        if let Some(named) = decoded.serial.filter(|named| *named != prompt.serial) {
            prompt.error = Some(format!(
                "this is the certificate of {}, not of {}",
                zweidraehte_project::format_serial(&named),
                zweidraehte_project::format_serial(&prompt.serial)
            ));

            return;
        }

        let device = prompt.device.clone();

        if download.control.send(crate::download::DownloadControl::Certificate(Some(*decoded.key()))).is_ok() {
            download.certificate_prompt = None;
            download.current = Some(format!("{device}: opening with the entered certificate"));
        }
    }

    /// Answer the load without a certificate; the device's load fails
    /// because no key worked.
    pub fn decline_certificate(&mut self) {
        let Some(download) = &mut self.download else { return };

        if download.certificate_prompt.take().is_some() {
            let _ = download.control.send(crate::download::DownloadControl::Certificate(None));
        }
    }

    pub fn question_prompt_active(&self) -> bool {
        self.download.as_ref().is_some_and(|download| download.question_prompt.is_some())
    }

    /// Answer the load's pending question. Declining fails the device's
    /// load.
    pub fn answer_question(&mut self, accepted: bool) {
        let Some(download) = &mut self.download else { return };
        let Some((device, question)) = download.question_prompt.take() else { return };

        if download.control.send(crate::download::DownloadControl::Answer(accepted)).is_ok() && accepted {
            download.current = Some(question.accepted(&device));
        }
    }

    /// `s` at the question about a device gone from its address: load the
    /// address by the serial number, where that answers.
    pub fn answer_question_by_serial(&mut self) {
        let Some(download) = &mut self.download else { return };
        let Some((device, crate::download::LoadQuestion::AbsentDevice { address, answers_at: Some(_) })) =
            &download.question_prompt
        else {
            return;
        };

        let progress = format!("{device}: loading its address {address} by its serial number");

        if download.control.send(crate::download::DownloadControl::UseSerialNumber).is_ok() {
            download.question_prompt = None;
            download.current = Some(progress);
        }
    }

    /// Whether the pending question takes `s` for the serial number.
    pub fn question_takes_serial(&self) -> bool {
        self.download.as_ref().is_some_and(|download| {
            matches!(
                download.question_prompt,
                Some((_, crate::download::LoadQuestion::AbsentDevice { answers_at: Some(_), .. }))
            )
        })
    }

    /// Close the popup once the worker finished.
    pub fn dismiss_download(&mut self) {
        if self.download.as_ref().is_some_and(|d| d.result.is_some()) {
            self.download = None;
        }
    }

    /// Overall progress of the running download, 0..=100.
    pub fn download_ratio(&self) -> u16 {
        let Some(download) = &self.download else { return 0 };

        if download.result.is_some() {
            return 100;
        }

        let (index, total) = download.step;
        if total == 0 {
            return 0;
        }

        let intra = download.data.map_or(0.0, |(done, all)| if all == 0 { 0.0 } else { done as f64 / all as f64 });
        (((index as f64 + intra) / total as f64) * 100.0).clamp(0.0, 100.0) as u16
    }

    pub fn programming_dialog(&self) -> Option<&ProgrammingDialog> {
        self.programming_dialog.as_ref()
    }

    pub fn unload_confirmation(&self) -> Option<crate::download::UnloadScope> {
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
        let scopes = crate::download::UnloadScope::ALL;
        let current = scopes.iter().position(|scope| *scope == current).expect("the selected unload scope is listed");
        let selected = current.saturating_add_signed(delta).min(scopes.len() - 1);

        self.unload_confirmation = Some(scopes[selected]);
    }

    pub fn cancel_unload_confirmation(&mut self) {
        self.unload_confirmation = None;
    }

    pub fn device_task_menu(&self) -> Option<crate::download::DeviceTask> {
        self.device_task_menu
    }

    pub fn device_task_menu_active(&self) -> bool {
        self.device_task_menu.is_some()
    }

    pub fn move_device_task_selection(&mut self, delta: isize) {
        let Some(current) = self.device_task_menu else { return };

        let tasks = crate::download::DeviceTask::ALL;
        let current = tasks.iter().position(|task| *task == current).expect("the highlighted task is listed");
        self.device_task_menu = Some(tasks[current.saturating_add_signed(delta).min(tasks.len() - 1)]);
    }

    /// Highlight the task at `index` of the menu, as its number key does.
    pub fn select_device_task(&mut self, index: usize) {
        if self.device_task_menu.is_some()
            && let Some(task) = crate::download::DeviceTask::ALL.get(index)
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
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            // A search that died says so instead of searching for ever.
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                menu.search = Some(crate::download::InterfaceSearch {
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
