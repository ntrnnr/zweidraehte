//! An open project together with the bus: the operations on it, one after
//! the other, and what they reach the bus with.
//!
//! An operation works on the saved project and writes its programming
//! records while it runs. The session therefore saves the draft right
//! before each operation, calculates no programming status beside one, and
//! takes over what an operation stored once it is through.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::sync::Arc;

use zweidraehte_client::FoundInterface;
use zweidraehte_client::cli::SecurityArgs;
use zweidraehte_commissioning::Error as ProjectError;
use zweidraehte_commissioning::interface::{InterfaceKey, InterfaceKnowledge};
use zweidraehte_project::ProjectDeviceId;

use crate::ets_rest::load_connections;
use crate::interface::{
    CredentialProblem, Credentials, EnteredCredentials, InterfaceError, InterfaceSelection, SearchPlan, kept,
    plan_here, target_for,
};
use crate::keys::EditableKey;
use crate::monitor::OwnTraffic;
use crate::operation::{Operation, OperationId, OperationState, WorkerPoll};
use crate::worker::{ChosenInterface, Job, JobTarget, OperationRequest, Worker, WorkerOutcome, spawn};
use crate::{Error, ProjectEditor, Result, StatusInputs};

mod catalog;
mod products;
mod readings;
#[cfg(test)]
mod tests;

pub use catalog::{CatalogLoad, ImportedProducts, PackageImport};
pub use products::{DeviceLoad, ProductLabel, UnreadablePackage};
pub use readings::{DeviceReading, DifferingParameter, DifferingParameters};

use catalog::Catalog;
use products::Products;

/// How many finished operations are kept.
const HISTORY_LIMIT: usize = 100;

/// What a session reaches the bus with.
#[derive(Clone, Default)]
pub struct SessionSettings {
    pub interface: InterfaceSelection,
    /// The names of the networks to search for interfaces; `None` for
    /// every one that is up.
    pub networks: Option<Vec<String>>,
    /// Master Data for products that bring none.
    pub master_data: Option<PathBuf>,
    /// Master Data to look up names in, such as those of datapoint types,
    /// besides that of the project's packages. The newest document counts.
    pub vocabulary: Vec<PathBuf>,
    /// The language to show products in where the project names none, as in
    /// `de-DE`.
    pub language: Option<String>,
    pub security: SecurityArgs,
}

/// What [`Session::poll_operations`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperationPoll {
    Unchanged,
    Progress,
    /// At least one operation is through, and the next one started where
    /// there was one.
    Finished,
}

/// What [`Session::take_over_read`] did with the values of a device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TakenOver {
    /// Parameters that have the device's value now.
    pub taken: usize,
    /// Parameters the configuration does not show, which were left alone.
    pub unshown: usize,
    /// Parameters whose value could not be read.
    pub unread: usize,
}

/// A project being edited, and the operations on its devices.
pub struct Session {
    editor: ProjectEditor,
    settings: SessionSettings,
    knowledge: InterfaceKnowledge,
    /// Interfaces that are confirmed only until the queue is through.
    confirmed_for_now: Vec<InterfaceKey>,
    /// The finished ones, then the running one, then the queued ones.
    operations: Vec<Operation>,
    next_operation: u64,
    planned: BTreeSet<ProjectDeviceId>,
    readings: BTreeMap<ProjectDeviceId, Arc<DeviceReading>>,
    /// Starts the worker of an operation; a test puts itself in its place.
    start_worker: Box<dyn FnMut(Job) -> Worker>,
    traffic: Option<OwnTraffic>,
    products: Products,
    catalog: Catalog,
}

impl Session {
    /// Open `editor` with the interface that was chosen for the project the
    /// last time, unless the `settings` name one.
    pub fn new(editor: ProjectEditor, mut settings: SessionSettings) -> Self {
        // Where the file cannot be read, the operator is asked once more, and
        // hears of the file if the answer is to be kept.
        let kept = kept::load(editor.path()).unwrap_or_default();
        if matches!(settings.interface, InterfaceSelection::Automatic) {
            settings.interface = kept.selection;
        }
        let knowledge = InterfaceKnowledge {
            confirmed: kept.confirmed.into_iter().map(InterfaceKey::Serial).collect(),
            credentials: Vec::new(),
        };

        Self {
            editor,
            settings,
            knowledge,
            confirmed_for_now: Vec::new(),
            operations: Vec::new(),
            next_operation: 0,
            planned: BTreeSet::new(),
            readings: BTreeMap::new(),
            start_worker: Box::new(spawn),
            traffic: None,
            products: Products::default(),
            catalog: Catalog::default(),
        }
    }

    pub fn editor(&self) -> &ProjectEditor {
        &self.editor
    }

    pub fn editor_mut(&mut self) -> &mut ProjectEditor {
        &mut self.editor
    }

    /// Make all edits of `edits` as one step to undo, which `label` names. If
    /// it returns an error none of them stays.
    ///
    /// Each edit sees the project as those before it left it, which is what
    /// links need that depend on each other.
    pub fn in_one_step<T, E>(
        &mut self,
        label: impl Into<String>,
        edits: impl FnOnce(&mut Self) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let step = self.editor.start_step(label.into());
        let result = edits(self);

        match &result {
            Ok(_) => self.editor.finish_step(step),
            Err(_) => self.editor.take_back_step(step),
        }

        result
    }

    pub fn settings(&self) -> &SessionSettings {
        &self.settings
    }

    /// Change the settings. An operation that runs already keeps the ones
    /// it was started with.
    pub fn settings_mut(&mut self) -> &mut SessionSettings {
        &mut self.settings
    }

    /// Where the passwords of secured interfaces come from.
    pub fn credentials(&self) -> Credentials<'_> {
        Credentials {
            security: &self.settings.security,
            project_path: Some(self.editor.path()),
            knowledge: &self.knowledge,
        }
    }

    /// What the operator said about interfaces.
    pub fn interface_knowledge(&self) -> &InterfaceKnowledge {
        &self.knowledge
    }

    /// Reach the bus over `selection` from now on, also after the project was
    /// closed. What was entered to get into it is not kept.
    ///
    /// # Errors
    ///
    /// The choice cannot be kept. It is good for this session all the same.
    pub fn use_interface(&mut self, selection: InterfaceSelection) -> std::result::Result<(), InterfaceError> {
        let kept = kept::choose(self.editor.path(), &selection);
        self.settings.interface = selection;

        kept.map_err(InterfaceError::NotRemembered)
    }

    /// The tunnelling servers that ETS reached the project through, with the
    /// names it has for them, if the project came from there.
    pub fn ets_servers(&self) -> Result<Vec<(String, SocketAddrV4)>> {
        let mut servers = Vec::new();
        for connection in load_connections(self.editor.path())?.into_values() {
            let Some(server) = connection.tunnel_server() else { continue };
            // One interface can have served several segments.
            if !servers.iter().any(|(_, known)| *known == server) {
                servers.push((connection.name, server));
            }
        }

        Ok(servers)
    }

    /// Whether there is a backbone key for secure routing, in the project as it
    /// is on disk or in the keyring that stands in for its keys.
    pub fn has_backbone_key(&self) -> bool {
        if self.settings.security.keyring_path().is_some() {
            let keyring = self.settings.security.load_keyring().ok().flatten();

            return keyring.is_some_and(|keyring| keyring.backbone.is_some_and(|backbone| backbone.key().is_some()));
        }

        // Keys that cannot be read are reported where they are shown.
        self.editor
            .stored_keys(&[EditableKey::BackboneKey])
            .is_ok_and(|keys| keys.into_iter().flatten().next().is_some())
    }

    /// Get into `interface` with `entered` for as long as the session lives.
    /// They are not stored.
    pub fn enter_credentials(
        &mut self,
        interface: &FoundInterface,
        entered: &EnteredCredentials,
    ) -> std::result::Result<(), CredentialProblem> {
        let credentials = entered.check()?;
        if let Some(key) = InterfaceKey::of(interface) {
            self.knowledge.set_credentials(key, credentials);
        }

        Ok(())
    }

    /// Whether [`Self::choose_interface`] can remember `interface`: it has a
    /// serial number, which no other one has.
    pub fn can_remember(interface: &FoundInterface) -> bool {
        interface.serial_number.is_some()
    }

    /// Answer the running operation, which asks for an interface.
    ///
    /// The interface counts as one of this installation until the queue is
    /// through, so that the operations in it do not ask again. If it `is_kept`
    /// it counts as one from now on. An interface that needs credentials
    /// nobody has is refused, and the operation goes on waiting.
    pub fn choose_interface(
        &mut self,
        interface: &FoundInterface,
        is_kept: bool,
    ) -> std::result::Result<(), InterfaceError> {
        target_for(interface, self.credentials())?;

        if let Some(key) = InterfaceKey::of(interface)
            && !self.knowledge.is_confirmed(&key)
        {
            match key {
                InterfaceKey::Serial(serial) if is_kept => {
                    kept::confirm(self.editor.path(), serial).map_err(InterfaceError::NotRemembered)?;
                }
                _ => self.confirmed_for_now.push(key.clone()),
            }
            self.knowledge.confirmed.push(key);
        }

        let chosen = ChosenInterface { found: interface.clone(), knowledge: self.knowledge.clone() };
        if let Some(operation) = self.running_mut() {
            // One that does not ask has gone on in the meantime.
            let _ = operation.use_interface(chosen);
        }

        Ok(())
    }

    /// The networks a search for interfaces asks now.
    pub fn search_plan(&self) -> SearchPlan {
        plan_here(self.settings.networks.as_deref())
    }

    /// Whether a save or an operation would make up keys in place of lost ones;
    /// see [`ProjectEditor::has_lost_keys`].
    pub fn has_lost_keys(&self) -> Result<bool> {
        self.editor.has_lost_keys(Some(&self.settings.security))
    }

    /// Save the draft and calculate its programming status.
    pub fn save(&mut self) -> Result<()> {
        if self.running().is_some() {
            return Err(Error::OperationRunning);
        }

        self.editor.save(Some(&self.settings.security))?;
        self.refresh_status();

        Ok(())
    }

    /// Plan the downloads of `devices`, and of no others, with every status
    /// calculation from now on.
    pub fn plan_downloads_of(&mut self, devices: impl IntoIterator<Item = ProjectDeviceId>) {
        self.planned = devices.into_iter().collect();
    }

    /// Calculate the programming status of the draft. While an operation
    /// runs this does nothing: the calculation would find the records
    /// changed under it, and the end of the operation makes up for it.
    pub fn refresh_status(&mut self) {
        if self.running().is_some() {
            return;
        }

        let inputs =
            StatusInputs { security: Some(&self.settings.security), master_data: self.settings.master_data.as_deref() };

        self.editor.refresh_status(inputs, &self.planned);
    }

    // ================================================================================
    // Operations
    // ================================================================================

    /// The finished operations, oldest first, then the running one, then
    /// the queued ones in their order.
    pub fn operations(&self) -> &[Operation] {
        &self.operations
    }

    pub fn operation(&self, id: OperationId) -> Option<&Operation> {
        self.operations.iter().find(|operation| operation.id() == id)
    }

    pub fn running(&self) -> Option<&Operation> {
        self.operations.iter().find(|operation| operation.state() == OperationState::Running)
    }

    /// The running operation, to answer what it asks.
    pub fn running_mut(&mut self) -> Option<&mut Operation> {
        self.operations.iter_mut().find(|operation| operation.state() == OperationState::Running)
    }

    /// Run `request` once the operations before it are through.
    ///
    /// The project is saved right before the operation starts, so it works
    /// with the draft of that moment and not of this one. Where nothing is
    /// in the way that is now, and a save that fails is returned; a queued
    /// operation fails with it.
    pub fn enqueue(&mut self, request: OperationRequest) -> Result<OperationId> {
        let ids = self.enqueue_all([request])?;

        Ok(ids[0])
    }

    /// Run `requests` one after the other, as [`Self::enqueue`] does. The first
    /// one knows of the others, and asks for an interface where one of them
    /// will need it.
    pub fn enqueue_all(&mut self, requests: impl IntoIterator<Item = OperationRequest>) -> Result<Vec<OperationId>> {
        let is_idle = self.running().is_none();
        if is_idle {
            self.editor.save(Some(&self.settings.security))?;
        }

        let first = self.operations.len();
        let ids: Vec<_> = requests.into_iter().map(|request| self.add(request)).collect();
        if is_idle && !ids.is_empty() {
            self.start(first);
        }

        Ok(ids)
    }

    /// Take a queued operation out of the queue, or a finished one off the
    /// list. A running one stays, and `false` says so.
    pub fn remove_operation(&mut self, id: OperationId) -> bool {
        let before = self.operations.len();
        self.operations.retain(|operation| operation.id() != id || operation.state() == OperationState::Running);

        self.operations.len() != before
    }

    /// Take everything out of the queue. The running operation goes on.
    pub fn clear_queued_operations(&mut self) {
        self.operations.retain(|operation| operation.state() != OperationState::Queued);
    }

    pub fn clear_finished_operations(&mut self) {
        self.operations.retain(|operation| operation.state() != OperationState::Finished);
    }

    fn add(&mut self, request: OperationRequest) -> OperationId {
        let id = OperationId(self.next_operation);
        self.next_operation += 1;
        self.operations.push(Operation::new(id, request));

        id
    }

    /// Record the traffic of all operations from now on in the capture that
    /// `traffic` is from.
    pub fn record_traffic(&mut self, traffic: OwnTraffic) {
        self.traffic = Some(traffic);
    }

    /// Start the operation at `index`, for which the project was saved.
    fn start(&mut self, index: usize) {
        let target = match &self.settings.interface {
            InterfaceSelection::Fixed(target) => JobTarget::Fixed(target.clone()),
            InterfaceSelection::Pinned(pinned) => JobTarget::Pinned(pinned.clone()),
            InterfaceSelection::Routing(routing) => JobTarget::Routing(routing.clone()),
            InterfaceSelection::Automatic => JobTarget::Automatic,
        };

        let networks = self.search_plan().addresses;
        let upcoming = self.operations[index + 1..].iter().map(|operation| operation.request().clone()).collect();

        let worker = (self.start_worker)(Job {
            request: self.operations[index].request().clone(),
            upcoming,
            project_path: self.editor.path().to_owned(),
            target,
            networks,
            knowledge: self.knowledge.clone(),
            master_data: self.settings.master_data.clone(),
            security: self.settings.security.clone(),
            traffic: self.traffic.clone(),
        });
        self.operations[index].start(worker);
    }

    /// Start the first queued operation that can be. One the project
    /// cannot be saved for fails, and the next one has its turn.
    fn start_next(&mut self) {
        while let Some(index) = self.operations.iter().position(|operation| operation.state() == OperationState::Queued)
        {
            match self.editor.save(Some(&self.settings.security)) {
                Ok(()) => return self.start(index),
                Err(error) => self.operations[index].finish(Err(format!("saving the project: {error}")), None),
            }
        }
    }

    /// Take what the running operation has sent since the last call, and
    /// start the next one after it. To be called in the rhythm the front
    /// end redraws in.
    pub fn poll_operations(&mut self) -> OperationPoll {
        let Some(operation) = self.running_mut() else { return OperationPoll::Unchanged };

        let outcome = match operation.poll() {
            WorkerPoll::Unchanged => return OperationPoll::Unchanged,
            WorkerPoll::Progress => return OperationPoll::Progress,
            WorkerPoll::Done(outcome) => outcome,
        };

        self.complete(outcome);
        self.start_next();

        if self.running().is_none() {
            let passing = std::mem::take(&mut self.confirmed_for_now);
            self.knowledge.confirmed.retain(|key| !passing.contains(key));
        }

        // The save before the operation left no status, whether or not the
        // operation recorded anything. The next operation puts this off.
        self.refresh_status();

        let finished = self.operations.iter().filter(|operation| operation.state() == OperationState::Finished).count();
        self.operations.drain(..finished.saturating_sub(HISTORY_LIMIT));

        OperationPoll::Finished
    }

    fn complete(&mut self, outcome: core::result::Result<WorkerOutcome, String>) {
        let (result, execution) = match outcome {
            Ok(mut outcome) => {
                let report = match &mut outcome.execution {
                    Ok(report) => Some(report),
                    Err(ProjectError::ProjectBatch(failure)) => Some(&mut failure.report),
                    Err(_) => None,
                };
                let report = report.map(|report| {
                    self.keep_readings(report);
                    &*report
                });

                // A failed operation can have stored serial numbers, too.
                let merged =
                    report.map_or(Ok(()), |report| self.editor.apply_persisted_serial_updates(&report.serial_updates));

                if !outcome.status_scope.is_empty() {
                    self.editor.invalidate_memory();
                }

                let result = match &outcome.execution {
                    Ok(_) => Ok(outcome.summary),
                    Err(error) => Err(error.to_string()),
                };
                let result = match merged {
                    Ok(()) => result,
                    Err(error) => Err(format!(
                        "{}; reflecting persisted serials in the editor: {error}",
                        result.unwrap_or_else(|error| error)
                    )),
                };

                (result, Some(outcome.execution))
            }
            Err(error) => (Err(error), None),
        };

        let Some(operation) = self.running_mut() else { return };
        let gave_up = result.clone().err().filter(|_| operation.has_no_interface());
        operation.finish(result, execution);

        // The question was for all of them. Each one would ask it again.
        if let Some(error) = gave_up {
            for operation in &mut self.operations {
                if operation.state() == OperationState::Queued {
                    operation.finish(Err(error.clone()), None);
                }
            }
        }
    }

    /// Give the parameters of a device the values that the read task or the
    /// comparison `id` found on it, where they differ from the project's.
    /// `None` where `id` found none. The device has to be open.
    ///
    /// A value goes to every reference the configuration shows of the
    /// stored parameter it was read for. All of them together are one edit
    /// like any other, to be saved or undone.
    pub fn take_over_read(&mut self, id: OperationId) -> Result<Option<TakenOver>> {
        let Some(operation) = self.operation(id) else { return Ok(None) };
        let (Some(read), Some(device)) = (operation.read_parameters(), operation.request().device()) else {
            return Ok(None);
        };

        let device = device.clone();
        let differing: Vec<_> = read
            .iter()
            .filter(|parameter| parameter.differs)
            .filter_map(|parameter| Some((parameter.id.clone(), parameter.value.clone().ok()?)))
            .collect();

        let mut done = TakenOver {
            unread: read.iter().filter(|parameter| parameter.value.is_err()).count(),
            ..TakenOver::default()
        };

        self.editor.edit_device(&device, format!("Took over values read from {device}"), |product| {
            for (stored, value) in differing {
                let references = product.visible_references_of(&stored);
                if references.is_empty() {
                    done.unshown += 1;

                    continue;
                }

                for reference in references {
                    product.set_parameter(&reference, value.clone());
                }

                done.taken += 1;
            }
        })?;

        Ok(Some(done))
    }

    /// Let `start` provide the worker of every operation from now on, in
    /// place of a thread that reaches the bus.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn set_fixture_workers(&mut self, start: impl FnMut(Job) -> Worker + 'static) {
        self.start_worker = Box::new(start);
    }
}
