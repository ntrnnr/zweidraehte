//! An operation on the bus as a front end follows it: waiting, running
//! with its progress and its questions, or finished with its result.

use std::sync::atomic::Ordering;
use std::sync::mpsc::TryRecvError;

use thiserror::Error;
use zweidraehte_commissioning::{Error as ProjectError, ProjectBatchReport, ReadParameter, Result as ProjectResult};
use zweidraehte_download::Comparison;
use zweidraehte_project::{ProjectDeviceId, format_serial, parse_access_key, parse_fdsk};
use zweidraehte_proto::address::IndividualAddress;

use crate::worker::{
    Answer, ChosenInterface, DeviceTask, DirectAccess, InterfaceRequest, InterfaceUse, LoadQuestion, OperationRequest,
    Phase, Worker, WorkerMessage, WorkerOutcome,
};

/// Names an operation of a session for as long as the session lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(pub(crate) u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperationState {
    /// It starts once the ones before it are through.
    Queued,
    Running,
    /// [`Operation::result`] says how it went.
    Finished,
}

/// What a running operation waits for the operator to do or say.
///
/// Exhaustive by design: an operation nobody answers waits for ever, so a
/// front end has to show every one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    /// The programming button has to be pressed on exactly one device.
    /// [`Operation::decline`] gives up waiting.
    Assignment {
        device: ProjectDeviceId,
        /// The address the device is to get.
        address: IndividualAddress,
        /// The device can be found by this number instead, with
        /// [`Operation::use_serial_number`].
        serial_number: Option<[u8; 6]>,
        /// The USB interface can be put into programming mode instead, with
        /// [`Operation::switch_interface`]. This is for an interface
        /// without a programming button.
        interface: bool,
    },
    /// The device refused the stored access key and grants only `level`.
    /// Answered with [`Operation::enter_access_key`] or declined.
    AccessKey { device: ProjectDeviceId, level: u8 },
    /// The device with this serial number answers none of the keys the
    /// project has for it. Answered with [`Operation::enter_certificate`]
    /// or declined.
    Certificate { device: ProjectDeviceId, serial: [u8; 6] },
    /// Answered with [`Operation::accept`], or declined. Where
    /// [`LoadQuestion::takes_serial_number`] says so,
    /// [`Operation::use_serial_number`] is another answer, and where
    /// [`LoadQuestion::can_retry`] says so, [`Operation::retry`] is.
    Question { device: ProjectDeviceId, question: LoadQuestion },
    /// None of the interfaces that were found can be used without asking.
    /// Answered with
    /// [`Session::choose_interface`](crate::Session::choose_interface), or
    /// declined, which ends the operation.
    Interface(InterfaceRequest),
}

/// Why something the operator entered is no answer. The operation goes on
/// waiting for one.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PromptError {
    #[error("this does not answer the question of the operation")]
    NotAsked,

    #[error("the access key must have 8 hexadecimal digits")]
    AccessKey,

    #[error("this is neither a valid device certificate nor an FDSK of 32 hexadecimal digits")]
    Certificate,

    #[error("this certificate belongs to serial number {}, not {}", format_serial(.entered), format_serial(.asked))]
    OtherDevice { entered: [u8; 6], asked: [u8; 6] },
}

/// One operation of a session.
pub struct Operation {
    id: OperationId,
    request: OperationRequest,
    /// Present while the operation runs.
    worker: Option<Worker>,
    past: Vec<String>,
    current: Option<String>,
    devices: Vec<ProjectDeviceId>,
    device: Option<ProjectDeviceId>,
    /// Each phase the device was in, in the order they were first reached.
    phases: Vec<Phase>,
    phase: Phase,
    step: (usize, usize),
    data: Option<(u64, u64)>,
    prompt: Option<Prompt>,
    interfaces: Vec<InterfaceUse>,
    direct: Vec<DirectAccess>,
    /// The operator chose no interface when asked for one.
    has_no_interface: bool,
    /// The operator has asked for no further device to be started.
    is_stopping: bool,
    /// It ended for that reason.
    was_stopped: bool,
    result: Option<Result<String, String>>,
    execution: Option<ProjectResult<ProjectBatchReport>>,
}

/// What [`Operation::poll`] found.
pub(crate) enum WorkerPoll {
    Unchanged,
    Progress,
    /// The worker is through; [`Operation::finish`] has still to be called.
    Done(Result<WorkerOutcome, String>),
}

impl Operation {
    pub(crate) fn new(id: OperationId, request: OperationRequest) -> Self {
        Self {
            id,
            request,
            worker: None,
            past: Vec::new(),
            current: None,
            devices: Vec::new(),
            device: None,
            phases: vec![Phase::Preparing],
            phase: Phase::Preparing,
            step: (0, 0),
            data: None,
            prompt: None,
            interfaces: Vec::new(),
            direct: Vec::new(),
            has_no_interface: false,
            is_stopping: false,
            was_stopped: false,
            result: None,
            execution: None,
        }
    }

    pub fn id(&self) -> OperationId {
        self.id
    }

    pub fn request(&self) -> &OperationRequest {
        &self.request
    }

    pub fn state(&self) -> OperationState {
        match (&self.result, &self.worker) {
            (Some(_), _) => OperationState::Finished,
            (None, Some(_)) => OperationState::Running,
            (None, None) => OperationState::Queued,
        }
    }

    // ================================================================================
    // Progress
    // ================================================================================

    /// What is done, oldest first.
    pub fn past(&self) -> &[String] {
        &self.past
    }

    /// What is being done.
    pub fn current(&self) -> Option<&str> {
        self.current.as_deref()
    }

    /// The device whose turn it is, with its number from 1 and how many there
    /// are. `None` before the first one and for an operation on one device.
    pub fn turn(&self) -> Option<(&ProjectDeviceId, usize, usize)> {
        let device = self.device.as_ref()?;
        let index = self.devices.iter().position(|other| other == device)?;

        (self.devices.len() > 1).then_some((device, index + 1, self.devices.len()))
    }

    /// Whether [`Self::stop`] would leave out a device.
    pub fn can_stop(&self) -> bool {
        self.state() == OperationState::Running
            && !self.is_stopping
            && self.turn().is_some_and(|(_, number, count)| number < count)
    }

    /// End the operation before its next device. The present one is
    /// finished, since a device left halfway through a load does not work.
    /// `false` where there is no other device to leave out.
    pub fn stop(&mut self) -> bool {
        let Some(worker) = self.worker.as_ref().filter(|_| self.can_stop()) else { return false };

        worker.stop.store(true, Ordering::Relaxed);
        self.is_stopping = true;

        true
    }

    /// Whether the operation runs only until the present device is done.
    pub fn is_stopping(&self) -> bool {
        self.is_stopping && self.state() == OperationState::Running
    }

    /// How many devices were done, and out of how many, where
    /// [`Self::stop`] ended the operation. `None` where it ended otherwise,
    /// also if it was through or failed before the stop took effect.
    pub fn stopped_after(&self) -> Option<(usize, usize)> {
        let Some(Err(ProjectError::ProjectBatch(failure))) = &self.execution else { return None };

        self.was_stopped.then_some((failure.report.devices.len(), self.devices.len()))
    }

    /// The phases the present device was in so far, the present one included.
    /// A load that starts over comes to a phase again, so the present one is
    /// not always the last.
    pub fn phases(&self) -> &[Phase] {
        &self.phases
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The interfaces the operation chose. Empty before that, and where the
    /// operator had chosen one beforehand.
    pub fn interfaces(&self) -> &[InterfaceUse] {
        &self.interfaces
    }

    /// For each KNX IP device of the operation, whether it is reached over a
    /// connection to itself. Empty before that is known.
    pub fn direct(&self) -> &[DirectAccess] {
        &self.direct
    }

    /// Whether the operator chose no interface when the operation asked.
    pub(crate) fn has_no_interface(&self) -> bool {
        self.has_no_interface
    }

    /// How many controls of the load procedure are done, out of how many;
    /// `(0, 0)` while there is no procedure yet.
    pub fn step(&self) -> (usize, usize) {
        self.step
    }

    /// Octets done and in total within the current step, where it has any.
    pub fn data(&self) -> Option<(u64, u64)> {
        self.data
    }

    /// How far the operation is, in percent.
    pub fn percent(&self) -> u16 {
        if self.result.is_some() {
            return 100;
        }

        let (done, total) = self.step;
        if total == 0 {
            return 0;
        }

        let within = self.data.map_or(0.0, |(done, all)| if all == 0 { 0.0 } else { done as f64 / all as f64 });

        (((done as f64 + within) / total as f64) * 100.0).clamp(0.0, 100.0) as u16
    }

    // ================================================================================
    // Result
    // ================================================================================

    /// What the operation did, or why it failed; `None` until then.
    pub fn result(&self) -> Option<Result<&str, &str>> {
        self.result.as_ref().map(|result| result.as_deref().map_err(String::as_str))
    }

    /// The reports behind [`Self::result`]. `None` also for an operation
    /// that failed before it had a plan.
    pub fn execution(&self) -> Option<&ProjectResult<ProjectBatchReport>> {
        self.execution.as_ref()
    }

    /// What the operation did against the wishes of the project on each
    /// device it reached, one line per warning. A device programmed before
    /// the one that failed keeps its warnings.
    pub fn warnings(&self) -> Vec<String> {
        let report = match &self.execution {
            Some(Ok(report)) => report,
            Some(Err(ProjectError::ProjectBatch(failure))) => &failure.report,
            _ => return Vec::new(),
        };

        report
            .devices
            .iter()
            .flat_map(|device| device.warnings.iter().map(move |warning| format!("{}: {warning}", device.id)))
            .collect()
    }

    /// What a finished comparison found. Its contents are in
    /// [`Session::reading`](crate::Session::reading).
    pub fn comparison(&self) -> Option<&Comparison> {
        self.execution.as_ref()?.as_ref().ok()?.devices.first()?.comparison.as_ref()
    }

    /// The parameters that a finished read task read from its device, or that
    /// a comparison found to differ. `None` for any other operation, and for
    /// one that failed.
    pub fn read_parameters(&self) -> Option<&[ReadParameter]> {
        if !matches!(self.request, OperationRequest::Task {
            task: DeviceTask::Read | DeviceTask::Compare | DeviceTask::CompareAll,
            ..
        }) {
            return None;
        }

        self.execution.as_ref()?.as_ref().ok()?.devices.first()?.adjusted.as_deref()
    }

    /// Whether the device holds a value the project does not, which
    /// [`Session::take_over_read`](crate::Session::take_over_read) would
    /// change.
    pub fn read_differs(&self) -> bool {
        self.read_parameters()
            .is_some_and(|read| read.iter().any(|parameter| parameter.differs && parameter.value.is_ok()))
    }

    // ================================================================================
    // Answers
    // ================================================================================

    pub fn prompt(&self) -> Option<&Prompt> {
        self.prompt.as_ref()
    }

    /// Whether the prompt can be answered with the device's serial number.
    pub fn takes_serial_number(&self) -> bool {
        match &self.prompt {
            Some(Prompt::Assignment { serial_number, .. }) => serial_number.is_some(),
            Some(Prompt::Question { question, .. }) => question.takes_serial_number(),
            Some(Prompt::AccessKey { .. } | Prompt::Certificate { .. } | Prompt::Interface(_)) | None => false,
        }
    }

    /// Find the device by its serial number instead of its programming
    /// button.
    pub fn use_serial_number(&mut self) -> Result<(), PromptError> {
        let progress = match &self.prompt {
            Some(Prompt::Assignment { serial_number: Some(serial), .. }) => {
                format!("Selecting device by serial {}", format_serial(serial))
            }
            Some(Prompt::Question { device, question }) if question.takes_serial_number() => {
                format!("{}, by its serial number", question.accepted(device))
            }
            _ => return Err(PromptError::NotAsked),
        };

        self.answer(Answer::UseSerialNumber, Some(progress));

        Ok(())
    }

    /// Try the device again that did not answer.
    pub fn retry(&mut self) -> Result<(), PromptError> {
        let progress = match &self.prompt {
            Some(Prompt::Question { device, question }) if question.can_retry() => format!("{device}: trying again"),
            _ => return Err(PromptError::NotAsked),
        };

        self.answer(Answer::Retry, Some(progress));

        Ok(())
    }

    /// Put the USB interface into programming mode, which makes it the
    /// device that is given the address. The prompt stays: the wait goes on
    /// until the interface is found.
    pub fn switch_interface(&mut self) -> Result<(), PromptError> {
        let Some(Prompt::Assignment { interface, .. }) = &mut self.prompt else { return Err(PromptError::NotAsked) };

        if !std::mem::take(interface) {
            return Err(PromptError::NotAsked);
        }

        let waiting = self.prompt.take();
        self.answer(Answer::SwitchInterface, Some("Putting the USB interface into programming mode".into()));
        self.prompt = waiting;

        Ok(())
    }

    /// Answer with an access key of 8 hex digits.
    pub fn enter_access_key(&mut self, input: &str) -> Result<(), PromptError> {
        let Some(Prompt::AccessKey { device, .. }) = &self.prompt else { return Err(PromptError::NotAsked) };

        let key = parse_access_key(input).map_err(|_| PromptError::AccessKey)?;
        let progress = format!("{device}: authorizing with the entered access key");
        self.answer(Answer::AccessKey(Some(key)), Some(progress));

        Ok(())
    }

    /// Answer with the certificate on the device's label, or with its FDSK
    /// as 32 hex digits.
    pub fn enter_certificate(&mut self, input: &str) -> Result<(), PromptError> {
        let Some(Prompt::Certificate { device, serial }) = &self.prompt else { return Err(PromptError::NotAsked) };

        let decoded = parse_fdsk(input).map_err(|_| PromptError::Certificate)?;

        // A certificate names its device. A bare FDSK names none and
        // proves itself by opening the device or not.
        if let Some(entered) = decoded.serial.filter(|entered| entered != serial) {
            return Err(PromptError::OtherDevice { entered, asked: *serial });
        }

        let progress = format!("{device}: opening with the entered certificate");
        self.answer(Answer::Certificate(Some(*decoded.key())), Some(progress));

        Ok(())
    }

    /// Go on through the chosen interface.
    pub(crate) fn use_interface(&mut self, chosen: ChosenInterface) -> Result<(), PromptError> {
        if !matches!(self.prompt, Some(Prompt::Interface(_))) {
            return Err(PromptError::NotAsked);
        }

        let progress = format!("Interface chosen: {}", chosen.found.name);
        self.answer(Answer::Interface(Box::new(chosen)), Some(progress));

        Ok(())
    }

    /// Say yes to a question.
    pub fn accept(&mut self) -> Result<(), PromptError> {
        let Some(Prompt::Question { device, question }) = &self.prompt else { return Err(PromptError::NotAsked) };

        let progress = question.accepted(device);
        self.answer(Answer::Answer(true), Some(progress));

        Ok(())
    }

    /// Do without what the prompt asks for. That ends the load of the
    /// device, and without an interface also everything queued behind it.
    pub fn decline(&mut self) -> Result<(), PromptError> {
        let (answer, progress) = match &self.prompt {
            Some(Prompt::Assignment { .. }) => (Answer::Cancel, Some("Cancelling individual-address assignment")),
            Some(Prompt::AccessKey { .. }) => (Answer::AccessKey(None), None),
            Some(Prompt::Certificate { .. }) => (Answer::Certificate(None), None),
            Some(Prompt::Question { .. }) => (Answer::Answer(false), None),
            Some(Prompt::Interface(_)) => (Answer::Cancel, None),
            None => return Err(PromptError::NotAsked),
        };

        self.has_no_interface |= matches!(self.prompt, Some(Prompt::Interface(_)));
        self.answer(answer, progress.map(str::to_owned));

        Ok(())
    }

    /// Answer the prompt, which is over with that. A worker that is gone
    /// needs no answer, and the next poll finds out about it.
    fn answer(&mut self, answer: Answer, progress: Option<String>) {
        self.prompt = None;

        if let Some(worker) = &self.worker
            && worker.answers.send(answer).is_ok()
            && progress.is_some()
        {
            self.current = progress;
        }
    }

    // ================================================================================
    // Running
    // ================================================================================

    pub(crate) fn start(&mut self, worker: Worker) {
        self.worker = Some(worker);
    }

    /// Take what the worker has sent since the last call.
    pub(crate) fn poll(&mut self) -> WorkerPoll {
        let mut poll = WorkerPoll::Unchanged;

        loop {
            let Some(worker) = &self.worker else { return poll };

            match worker.messages.try_recv() {
                Ok(WorkerMessage::Done(outcome)) => return WorkerPoll::Done(outcome),
                Ok(message) => {
                    self.take(message);
                    poll = WorkerPoll::Progress;
                }
                Err(TryRecvError::Empty) => return poll,
                // A worker that died says so instead of running for ever.
                Err(TryRecvError::Disconnected) => {
                    return WorkerPoll::Done(Err("the operation stopped without a result".into()));
                }
            }
        }
    }

    fn take(&mut self, message: WorkerMessage) {
        match message {
            WorkerMessage::Task(label, done, total) => {
                // The device was found, so the wait for its button is over.
                // The other prompts end with their answer.
                if matches!(self.prompt, Some(Prompt::Assignment { .. })) {
                    self.prompt = None;
                }

                self.advance(Some(label));
                self.step = (done, total);
                self.data = None;
            }
            WorkerMessage::Data(done, total) => self.data = Some((done, total)),
            WorkerMessage::Devices(devices) => self.devices = devices,
            WorkerMessage::Started(device) => {
                // The way to the next device of several is prepared already.
                if self.device.replace(device).is_some() {
                    self.phases = vec![Phase::Connecting];
                    self.phase = Phase::Connecting;
                }
            }
            WorkerMessage::Phase(phase) => {
                if !self.phases.contains(&phase) {
                    self.phases.push(phase);
                }
                self.phase = phase;
            }
            WorkerMessage::AwaitingProgrammingMode { device, address, serial_number, interface } => {
                self.advance(Some("Waiting for one device in physical programming mode".into()));
                self.step = (0, 0);
                self.data = None;
                self.prompt = Some(Prompt::Assignment { device, address, serial_number, interface });
            }
            WorkerMessage::AccessKeyRequest { device, level } => {
                self.prompt = Some(Prompt::AccessKey { device, level });
            }
            WorkerMessage::CertificateRequest { device, serial } => {
                self.prompt = Some(Prompt::Certificate { device, serial });
            }
            WorkerMessage::Question { device, question } => {
                self.prompt = Some(Prompt::Question { device, question });
            }
            WorkerMessage::InterfaceRequest(request) => self.prompt = Some(Prompt::Interface(request)),
            WorkerMessage::Interface(used) => {
                let mut line = format!("Interface: {}", used.interface);
                if used.is_partial {
                    let devices: Vec<_> = used.devices.iter().map(ToString::to_string).collect();
                    line.push_str(&format!(", for {}", devices.join(", ")));
                }
                self.advance(Some(line));
                self.interfaces.push(*used);
            }
            WorkerMessage::Direct(access) => {
                self.advance(Some(match &access.refusal {
                    None => format!("Connected directly to {}", access.device),
                    Some(reason) => format!("No direct connection to {}: {reason}", access.device),
                }));
                self.direct.push(access);
            }
            WorkerMessage::Done(_) => unreachable!("the caller handles the last message"),
        }
    }

    /// Go on to `next`; what was being done is done.
    fn advance(&mut self, next: Option<String>) {
        self.past.extend(std::mem::replace(&mut self.current, next));
    }

    pub(crate) fn finish(
        &mut self,
        result: Result<String, String>,
        execution: Option<ProjectResult<ProjectBatchReport>>,
    ) {
        self.worker = None;
        self.prompt = None;
        self.advance(None);
        // Something that went wrong while the operation was closed is still a
        // failure, whatever made it end.
        self.was_stopped = matches!(
            &execution,
            Some(Err(ProjectError::ProjectBatch(failure)))
                if matches!(failure.source.as_deref(), Some(ProjectError::Cancelled))
                    && failure.state_errors.is_empty()
                    && failure.finalization.is_empty()
        );
        self.result = Some(result);
        self.execution = execution;
    }
}
