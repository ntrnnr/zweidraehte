//! Batch execution under the project lock.
//!
//! Each queued device is planned again from the journal as it stands, so a
//! device programmed earlier in the batch counts as programmed for the next.
//! A device with nothing to do is skipped. Every other device runs the load
//! or unload task over the bus, and what it left is journaled before the
//! next device starts, also after a failure.

use crate::error::{Error, Result};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zweidraehte_client::KnxBus;
use zweidraehte_client::bus::{BusDeviceManagement, BusNetworkConfiguration, SegmentRegistration};
use zweidraehte_client::security::{Keyring, SecurityStore};
use zweidraehte_download::path::{CommunicationPath, Domain, PathCoupler};
use zweidraehte_download::state::DeviceProgrammingState;
use zweidraehte_download::{
    AdjustedParameter, CompareFurther, Comparison, DeviceInfo, DeviceLink, DownloadOptions, Info, Load, LoadCallbacks,
    LoadError, LoadOutcome, LoadStage, LoadWarning, ProgrammingMode, Read, Reset, TaskRequest, Unload,
};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::ProductData;
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{
    AuthoredProject, CredentialCommitment, KeyId, KeyKind, KeyMaterialSource, KeyOrigin, KeyScope, KeyStoreError,
    Medium, ProjectDeviceId, ProjectEvent, ProjectKeys, ProjectStore, ProjectWriter, SenderIdentity, encode_fdsk_label,
    format_serial,
};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_util::secret::SecretBytes;

use super::keyring::KeyringImportPlan;
use super::persistence::record_outcome;
use super::restart::RestartedDevice;
use super::revision::FileRevision;
use super::sequence::ProjectSeqStore;
use super::{
    BatchSelection, PlannedProjectDevice, ProgrammingBatchPlan, ProgrammingObserver, ProjectBatchFailureStage,
    ProjectPlanner, ProjectTask, credential_commitments,
};
use zweidraehte_download::path::Interface;

/// Result of running one task on one device.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProjectDeviceReport {
    pub id: ProjectDeviceId,
    pub task: ProjectTask,
    /// The options the operation ran with.
    pub options: DownloadOptions,
    /// Device state established by the task, including progress before a failure.
    pub state: DeviceProgrammingState,
    pub warnings: Vec<LoadWarning>,
    /// Comparison results, available only for a completed [`ProjectTask::Compare`].
    pub comparison: Option<Comparison>,
    /// Device information from a completed [`ProjectTask::Info`]. Other tasks and
    /// incomplete reads return `None`.
    pub info: Option<DeviceInfo>,
    /// Parameters returned by [`ProjectTask::Read`], in storage order. A successful
    /// read can return an empty list if the product has no adjustable parameters or
    /// does not request readback.
    ///
    /// [`ProjectTask::Compare`] returns those that differ, also ones that the
    /// configuration has switched off. Other tasks and failed reads return `None`.
    pub adjusted: Option<Vec<ReadParameter>>,
}

impl ProjectDeviceReport {
    /// The report of a `task` on `id` that found nothing and left the
    /// device as a project without a record has it, for frontends that
    /// replay or simulate a batch.
    pub fn new(id: ProjectDeviceId, task: ProjectTask) -> Self {
        Self {
            id,
            task,
            options: DownloadOptions::from_bits(0),
            state: DeviceProgrammingState::default(),
            warnings: Vec::new(),
            comparison: None,
            info: None,
            adjusted: None,
        }
    }
}

/// A parameter returned by [`ProjectTask::Read`] or [`ProjectTask::Compare`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ReadParameter {
    /// The stored parameter's ID in the product. Several references of the
    /// product may show this one parameter.
    pub id: String,
    /// Decoded device value or the reason the stored bytes cannot represent a value
    /// of this type.
    pub value: std::result::Result<ParameterValue, String>,
    /// Whether the device's value differs from the configured value.
    pub differs: bool,
}

impl ReadParameter {
    /// A read parameter, for frontends that replay or simulate a read.
    pub fn new(id: impl Into<String>, value: std::result::Result<ParameterValue, String>, differs: bool) -> Self {
        Self { id: id.into(), value, differs }
    }
}

/// The segment coupler the tool's interface was found below.
struct Below {
    coupler: IndividualAddress,
    /// Optional registration with the upstream segment coupler. If registration
    /// fails, route planning still uses the discovered coupler.
    registration: Option<SegmentRegistration>,
}

/// Result payload from a read-only task.
#[derive(Debug)]
enum Finding {
    /// With the parameters that differ.
    Comparison(Comparison, Option<Vec<ReadParameter>>),
    Info(DeviceInfo),
    Adjusted(Vec<ReadParameter>),
}

/// Project inputs captured for a queued device before bus access, including its
/// current plan, route, and recorded starting state.
struct DeviceJob<'a> {
    planned: PlannedProjectDevice,
    /// The couplers between the tool's interface and the device.
    path: CommunicationPath,
    /// The tool's registration at the segment coupler above it, which
    /// the task keeps alive while it runs.
    registration: Option<&'a SegmentRegistration>,
    inputs: &'a ProjectProgrammingInputs<'a>,
    /// The image files the device's record names, by name.
    images: BTreeMap<String, String>,
    /// The device's serial number as the journal spells it.
    serial: Option<String>,
    /// The last secure sequence number the project knows the device to
    /// have sent.
    last_valid_sequence: Option<u64>,
}

#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ProjectBatchReport {
    /// Every device whose operation ran, in order.
    pub devices: Vec<ProjectDeviceReport>,
    /// Serial changes successfully persisted to authored project text.
    pub serial_updates: BTreeMap<ProjectDeviceId, Option<[u8; 6]>>,
}

/// What came of a queue over one connection.
pub(crate) struct QueueRun {
    pub report: ProjectBatchReport,
    /// The device that was restarted last.
    pub restarted: Option<RestartedDevice>,
    /// A device that has not come back over this connection. The queue ended
    /// with it, and `left` needs another connection.
    pub missing: Option<RestartedDevice>,
    pub left: ProgrammingBatchPlan,
}

/// Owns the project lock and journal for one mutable bus session.
pub struct ProjectCommissioningSession {
    pub(super) store: Arc<LockedProjectStore>,
}

/// Sequence adapters and import plans share the same project writer.
pub(super) type LockedProjectStore = Mutex<ProjectWriter>;

/// Loaded credentials and the bus store sharing this session's exclusion.
#[non_exhaustive]
pub struct PreparedProjectSecurity {
    pub store: SecurityStore,
    pub keyring: Option<Keyring>,
}

impl ProjectCommissioningSession {
    pub fn begin(store: ProjectStore) -> Result<Self> {
        Self::from_writer(store.into_writer()?)
    }

    pub(super) fn from_writer(mut writer: ProjectWriter) -> Result<Self> {
        writer.begin_mutation()?;
        Ok(Self { store: Arc::new(Mutex::new(writer)) })
    }

    /// Open the same retained session in the explicitly requested recovery
    /// mode. Secure transmission remains blocked until
    /// [`finish_recovery`](Self::finish_recovery) records completion.
    pub fn begin_recovery(store: ProjectStore) -> Result<Self> {
        let mut writer = store.into_writer()?;
        writer.begin_recovery()?;
        Ok(Self { store: Arc::new(Mutex::new(writer)) })
    }

    /// Read current durable facts without exporting a guard across bus I/O.
    pub fn inspect<T>(&self, read: impl FnOnce(&ProjectStore) -> T) -> Result<T> {
        let store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;
        Ok(read(store.store()))
    }

    /// A writable sequence capability keeps the project locked independently
    /// of this session's lifetime.
    pub fn sequence_store(&self) -> ProjectSeqStore {
        ProjectSeqStore::new(Arc::clone(&self.store))
    }

    pub fn prepare_security(&self, keyring: Option<Keyring>) -> Result<PreparedProjectSecurity> {
        Ok(PreparedProjectSecurity { store: self.security_store(keyring.as_ref())?, keyring })
    }

    /// Reconcile decrypted ETS credentials without writing them. The plan
    /// retains this writer even if the session is dropped during review.
    /// Reload durable inputs under exclusion and reject changes during planning.
    pub fn plan_keyring_import(&self, keyring: &Keyring) -> Result<KeyringImportPlan> {
        let mut store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;
        let files = FileRevision::capture(ProjectStore::input_files(store.project_path()))?;
        store.begin_mutation()?;
        KeyringImportPlan::prepare(store.store(), keyring, Arc::clone(&self.store), files)
    }

    pub(super) fn security_store(&self, keyring: Option<&Keyring>) -> Result<SecurityStore> {
        let mut store = SecurityStore::with_store(Box::new(self.sequence_store()));
        if let Some(keyring) = keyring {
            store.import_keyring(keyring)?;
        }
        Ok(store)
    }

    pub(super) fn persist_serial(&self, device: &ProjectDeviceId, serial: Option<[u8; 6]>) -> Result<bool> {
        let mut store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;

        let source = store.authored().render_device_serial_update(device, serial)?;
        if source == store.authored().source() {
            return Ok(false);
        }

        store.update_authored(source)?;

        Ok(true)
    }

    /// Persist generated keys under the same writer exclusion as programming.
    pub(crate) fn materialize_tool_keys(&self, plan: &mut ProgrammingBatchPlan) -> Result<usize> {
        let mut store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;
        let mut keys = store.keys_mut().ok_or(zweidraehte_project::ProjectStoreError::NotInitialized)?;
        plan.materialize_tool_keys(&mut keys)
    }

    pub fn advance_client_sequence(&self, floor: u64) -> Result<u64> {
        Ok(self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?.advance_client_sequence(floor)?)
    }

    pub fn observe_device_outgoing(&self, serial: String, next: u64) -> Result<()> {
        Ok(self
            .store
            .lock()
            .map_err(|_| Error::ProjectStorePoisoned)?
            .record(ProjectEvent::ObserveDeviceOutgoing { serial, next })?)
    }

    pub fn observe_device_siat(&self, serial: String, sender: SenderIdentity, last_valid: u64) -> Result<()> {
        Ok(self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?.record(ProjectEvent::ObserveDeviceSiat {
            serial,
            sender,
            last_valid,
        })?)
    }

    /// Compact durable work; surviving sequence adapters retain exclusion.
    /// Shut down the bus explicitly before finishing when no writer should remain.
    pub fn finish(self) -> Result<()> {
        self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?.compact()?;
        Ok(())
    }

    /// Finish recovery and compact, retaining exclusion for surviving adapters.
    pub fn finish_recovery(self) -> Result<()> {
        let mut failures = Vec::new();
        if let Err(error) = self.complete_recovery() {
            failures.push(super::ProjectFinalizationFailure::Recovery(error));
        }
        if let Err(error) = self.finish() {
            failures.push(super::ProjectFinalizationFailure::Compact(error));
        }
        super::operation::finish_result(Ok(ProjectBatchReport::default()), failures).map(|_| ())
    }

    pub(super) fn complete_recovery(&self) -> Result<()> {
        self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?.finish_recovery()?;
        Ok(())
    }
}

impl ProgrammingBatchPlan {
    /// Generate every missing tool key and persist it before a bus is opened.
    pub(crate) fn materialize_tool_keys(&mut self, keys: &mut ProjectKeys<'_>) -> Result<usize> {
        let mut generated = 0;

        for device in &mut self.devices {
            if !device.device.key_material().needs_tool_key_generation() {
                continue;
            }

            let key = keys.generate_tool_key(device.id.as_str())?;
            super::keys::install_generated_tool_key(device.device.key_material_mut(), &device.id, key);
            generated += 1;
        }

        Ok(generated)
    }
}

impl ProjectCommissioningSession {
    /// Whether every device of `plan` can still be planned as it was.
    pub(crate) fn check_queue(&self, plan: &ProgrammingBatchPlan, inputs: &ProjectProgrammingInputs<'_>) -> Result<()> {
        for original in &plan.devices {
            self.replan_queued_device(original, inputs).map_err(|source| {
                project_batch_error(
                    original.id.clone(),
                    ProjectBatchFailureStage::Preparation,
                    Vec::new(),
                    source,
                    Vec::new(),
                )
            })?;
        }

        Ok(())
    }

    /// Program the queue in order. Each device is planned again right before it
    /// runs. A failure retains every earlier device report. The caller has
    /// [checked the queue](Self::check_queue), so that a plan that no longer
    /// evaluates fails before any write.
    pub(crate) async fn program_queued(
        &self,
        bus: &KnxBus,
        initial: ProgrammingBatchPlan,
        inputs: ProjectProgrammingInputs<'_>,
        observer: &mut impl ProgrammingObserver,
    ) -> Result<QueueRun> {
        // After the restart of the last device only its return was of interest.
        if initial.devices.is_empty() {
            return Ok(QueueRun {
                report: ProjectBatchReport::default(),
                restarted: None,
                missing: None,
                left: initial,
            });
        }

        // A tool below a segment coupler has that coupler pass its frames
        // on before the first device is reached, and gives the address
        // back when the queue is through, however it ended.
        let below = self.below_segment_coupler(bus, &inputs).await;
        let result = self.program_planned(bus, initial, inputs, observer, below.as_ref()).await;
        let is_connected = !matches!(&result, Ok(run) if run.missing.is_some());

        if is_connected && let Some(registration) = below.and_then(|below| below.registration) {
            let coupler = registration.coupler();

            if let Err(error) = registration.clear(bus).await {
                log::warn!("could not clear the tool's address in segment coupler {coupler}: {error}");
            }
        }

        result
    }

    /// Discover the tool's upstream segment coupler and register the tool's address
    /// for forwarding.
    ///
    /// Probe the bus only when the interface's line contains several segments and
    /// its address does not identify a project device. KNXnet/IP routing places the
    /// tool on the backbone.
    ///
    /// Log discovery or registration failures and continue the queue. An unreachable
    /// target then reports its own communication failure.
    async fn below_segment_coupler(&self, bus: &KnxBus, inputs: &ProjectProgrammingInputs<'_>) -> Option<Below> {
        // A connection to a device itself is below no coupler.
        if bus.is_routing() || bus.local_interface().is_some_and(|local| local.direct.is_some()) {
            return None;
        }

        let address = bus.assigned_address();
        if !self.inspect(|store| store.authored().segment_is_open(address)).unwrap_or(false) {
            return None;
        }

        let coupler = match bus.network_management().outbound_segment_coupler().await {
            Ok(Some(coupler)) => coupler,
            Ok(None) => return None,
            Err(error) => {
                log::warn!("could not ask for a segment coupler above the interface: {error}");

                return None;
            }
        };

        log::info!("the interface is below segment coupler {}", coupler.address);

        // The coupler's management is secured under the key it was last
        // left with, which is the project's to know.
        let tool_key = self.loaded_tool_key(inputs, address, coupler.address).unwrap_or_else(|error| {
            log::warn!("could not look up the key of segment coupler {}: {error}", coupler.address);
            None
        });

        let registration = match SegmentRegistration::register(bus, &coupler, tool_key).await {
            Ok(registration) => Some(registration),
            Err(error) => {
                log::warn!(
                    "could not register at segment coupler {}: {error}; devices beyond it will not be reached",
                    coupler.address
                );

                None
            }
        };

        Some(Below { coupler: coupler.address, registration })
    }

    /// Look up the last programmed tool key for the segment coupler in the
    /// interface's line. Return `None` if the project has no matching coupler or
    /// key.
    fn loaded_tool_key(
        &self,
        inputs: &ProjectProgrammingInputs<'_>,
        interface: IndividualAddress,
        coupler: IndividualAddress,
    ) -> Result<Option<[u8; 16]>> {
        self.inspect(|store| {
            let Some(router) = store.authored().segment_router_at(interface, coupler) else {
                return Ok(None);
            };

            let plan = ProjectPlanner::for_store(store.authored(), store, inputs.products, inputs.keyring)
                .with_master_data(inputs.master_data)
                .plan(std::slice::from_ref(&router), BatchSelection::Selected, ProjectTask::Update)?;
            let planned = plan.device(&router).expect("the router was planned");

            Ok(planned.starting_state(&BTreeMap::new()).loaded_key.key().copied())
        })?
    }

    /// Run the planned queue using `below` as the tool's upstream segment coupler,
    /// if present.
    async fn program_planned(
        &self,
        bus: &KnxBus,
        mut initial: ProgrammingBatchPlan,
        inputs: ProjectProgrammingInputs<'_>,
        observer: &mut impl ProgrammingObserver,
        below: Option<&Below>,
    ) -> Result<QueueRun> {
        let mut reports = Vec::new();
        let mut restarted = None;
        let mut queue = std::mem::take(&mut initial.devices).into_iter();

        while let Some(original) = queue.next() {
            let id = original.id.clone();

            // Everything up to the task's own outcome can still stop the
            // batch before this device is touched.
            let ran = async {
                if observer.cancelled() {
                    return Err(Error::Cancelled);
                }

                let planned = self.replan_queued_device(&original, &inputs)?;

                // Nothing to load or unload leaves the device alone. A
                // restart, a programming mode switch and a device info name
                // no part and still run.
                if planned.options.is_empty()
                    && !matches!(
                        planned.task,
                        ProjectTask::Reset | ProjectTask::ProgrammingMode(_) | ProjectTask::Info | ProjectTask::Read
                    )
                {
                    return Ok(None);
                }

                observer.started(&id, planned.options);

                let job = self.job(planned, &inputs, bus, below)?;
                let (outcome, finding) = job.run(bus, observer, self).await?;

                Ok(Some((job, outcome, finding)))
            }
            .await;

            let (job, outcome, finding) = match ran {
                Ok(Some(ran)) => ran,
                Ok(None) => continue,
                Err(source) => {
                    return Err(project_batch_error(
                        id,
                        ProjectBatchFailureStage::Preparation,
                        reports,
                        source,
                        Vec::new(),
                    ));
                }
            };

            let persisted = self.persist(&job, &outcome);
            let failed = outcome.result.clone().err();
            let loaded_key = outcome.state.loaded_key.key().copied();
            let restart = RestartedDevice::after(&job.planned);
            let registration = job.registration;
            reports.push(job.report(outcome, finding));

            match (failed, persisted) {
                (Some(error), persisted) => {
                    let state_errors = persisted.err().into_iter().collect();

                    return Err(project_batch_error(
                        id,
                        ProjectBatchFailureStage::Programming,
                        reports,
                        error.into(),
                        state_errors,
                    ));
                }
                (None, Err(source)) => {
                    return Err(project_batch_error(
                        id,
                        ProjectBatchFailureStage::SuccessPersistence,
                        reports,
                        source,
                        Vec::new(),
                    ));
                }
                (None, Ok(())) => {}
            }

            // The devices behind this one are out of reach until it is back,
            // and so is the interface if this is the one in use.
            let Some(device) = restart else { continue };
            let is_back = device.is_back(bus, observer).await;
            restarted = Some(device.clone());

            if !is_back {
                return Ok(QueueRun {
                    report: ProjectBatchReport { devices: reports, ..Default::default() },
                    restarted,
                    missing: Some(device),
                    left: ProgrammingBatchPlan { devices: queue.collect(), ..initial },
                });
            }

            // The coupler the tool is registered at was itself the device: the
            // restart has dropped the tool's address, and what the coupler was
            // left with secures its management from here on.
            if let Some(registration) = registration
                && registration.coupler() == device.address()
                && let Err(error) = registration.rekey(bus, loaded_key).await
            {
                log::warn!("could not register again at segment coupler {}: {error}", registration.coupler());
            }
        }

        Ok(QueueRun {
            report: ProjectBatchReport { devices: reports, ..Default::default() },
            restarted,
            missing: None,
            left: initial,
        })
    }

    /// Gather the current plan, device record and coupler path for one queued task.
    fn job<'a>(
        &self,
        planned: PlannedProjectDevice,
        inputs: &'a ProjectProgrammingInputs<'a>,
        bus: &KnxBus,
        below: Option<&'a Below>,
    ) -> Result<DeviceJob<'a>> {
        let serial = planned.serial_number().map(|serial| format_serial(&serial));
        let last_valid_sequence = serial.as_deref().and_then(|serial| self.last_valid_sequence(serial));
        let path = self.queued_path(&planned, inputs, bus, below.map(|below| below.coupler))?;
        if changes_backbone_key(&planned)
            && let Some(tool) = ToolInterface::of(bus)
            && self.inspect(|store| tool.reaches_by_routing(store.authored(), &planned.id, &path))?
        {
            return Err(Error::BackboneKeyOverRouting { device: planned.id });
        }

        let images = self.recorded_images(&planned)?;
        let registration = below.and_then(|below| below.registration.as_ref());

        Ok(DeviceJob { planned, path, registration, inputs, images, serial, last_valid_sequence })
    }

    /// Persist the device record, operator-supplied credentials, reported coupler
    /// limits, and sending sequence number. Stop at the first error. Earlier
    /// successful writes remain in the journal.
    fn persist(&self, job: &DeviceJob<'_>, outcome: &LoadOutcome) -> Result<()> {
        let id = &job.planned.id;

        record_outcome(&self.store, &job.planned, outcome)?;

        if let Some(key) = outcome.supplied_access_key {
            self.persist_supplied_access_key(id, key)?;
        }

        if let Some(fdsk) = outcome.supplied_fdsk.as_ref().and_then(|fdsk| fdsk.key16_ref().ok()) {
            self.persist_supplied_fdsk(id, outcome.state.serial_number, fdsk)?;
        }

        self.persist_coupler_lengths(&outcome.coupler_lengths)?;

        // Commissioning security may have raised the device's sending
        // sequence number; its receivers' floors follow it.
        let serial = outcome.state.serial_number.map(|serial| format_serial(&serial)).or_else(|| job.serial.clone());

        match (serial, outcome.state.last_valid_sequence) {
            (Some(serial), Some(raised)) if Some(raised) > job.last_valid_sequence => {
                self.observe_device_outgoing(serial, raised + 1)
            }
            _ => Ok(()),
        }
    }

    /// Store the operator-supplied access key that the device accepted. It replaces
    /// the rejected key so the next load can use the accepted one.
    pub(super) fn persist_supplied_access_key(&self, device: &ProjectDeviceId, key: u32) -> Result<()> {
        let mut store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;
        let mut keys = store.keys_mut().ok_or(zweidraehte_project::ProjectStoreError::NotInitialized)?;

        Ok(keys.replace_device_access_key(device.as_str(), key, KeyOrigin::Manual)?)
    }

    /// Generate and return a tool key for the replacement device. Remove the FDSK
    /// belonging to the previous device.
    pub(super) fn replace_device_keys(&self, device: &ProjectDeviceId) -> Result<[u8; 16]> {
        let mut store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;
        let mut keys = store.keys_mut().ok_or(zweidraehte_project::ProjectStoreError::NotInitialized)?;

        Ok(keys.replace_device(device.as_str())?)
    }

    /// The FDSK in the certificate that the project has for `serial`.
    pub(super) fn certificate(&self, serial: [u8; 6]) -> Result<Option<[u8; 16]>> {
        let store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;
        let Some(keys) = store.keys() else { return Ok(None) };
        let id = KeyId { scope: KeyScope::SerialNumber(serial), kind: KeyKind::Fdsk };

        Ok(keys.read(&id, None)?.map(|record| record.value.key16()).transpose().map_err(KeyStoreError::from)?)
    }

    /// Store the FDSK that the device `serial` authenticated with, which the
    /// operator or a certificate of the project supplied. The same key can be used
    /// after a future factory reset. It is written as the label of the device
    /// spells it, so that the two can be compared.
    pub(super) fn persist_supplied_fdsk(
        &self,
        device: &ProjectDeviceId,
        serial: Option<[u8; 6]>,
        fdsk: &[u8; 16],
    ) -> Result<()> {
        let mut store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;
        let mut keys = store.keys_mut().ok_or(zweidraehte_project::ProjectStoreError::NotInitialized)?;

        let written = match serial {
            Some(serial) => encode_fdsk_label(serial, *fdsk),
            None => fdsk.iter().map(|octet| format!("{octet:02X}")).collect(),
        };

        Ok(keys.put_device_fdsk(device.as_str(), &written, KeyOrigin::Manual)?)
    }

    /// The last secure sequence number the project knows device `serial` to
    /// have sent: below its next outgoing number, or a receiver's floor.
    fn last_valid_sequence(&self, serial: &str) -> Option<u64> {
        self.inspect(|store| {
            let state = store.state()?;
            let outgoing = state.devices.get(serial).map(|observed| observed.outgoing_next.saturating_sub(1));
            let floor = state.sender_floors.get(&SenderIdentity::ManagedSerial(serial.to_owned())).copied();
            outgoing.max(floor)
        })
        .ok()
        .flatten()
    }

    /// Read the available image files named in the programming record.
    /// Reconstruction of the device state verifies their identities.
    pub(super) fn recorded_images(&self, planned: &PlannedProjectDevice) -> Result<BTreeMap<String, String>> {
        let Some(recorded) = planned.record.as_ref().and_then(|record| record.differential.as_ref()) else {
            return Ok(BTreeMap::new());
        };

        self.inspect(|store| {
            recorded
                .images
                .keys()
                .filter_map(|name| Some((name.clone(), store.device_image(planned.id.as_str(), name)?)))
                .collect()
        })
    }

    /// Resolve the current route from the interface to the planned device, using the
    /// upstream segment coupler identified by `below`, if any.
    fn queued_path(
        &self,
        planned: &PlannedProjectDevice,
        inputs: &ProjectProgrammingInputs<'_>,
        bus: &KnxBus,
        below: Option<IndividualAddress>,
    ) -> Result<CommunicationPath> {
        // A connection to the device itself passes no coupler, whatever
        // the project puts between the tool and the device.
        if bus.local_interface().is_some_and(|local| local.direct.is_some()) {
            return Ok(CommunicationPath::direct());
        }

        let interface = Interface {
            address: bus.assigned_address(),
            medium: bus.medium().and_then(project_medium),
            // TODO: the domain of RF and PL110 interfaces that report one.
            domain: None,
            routing: bus.is_routing(),
            below,
        };

        self.inspect(|store| {
            let planner = ProjectPlanner::for_store(store.authored(), store, inputs.products, inputs.keyring)
                .with_master_data(inputs.master_data);

            // What couplers told earlier tasks they pass on is not asked
            // for again.
            let none = BTreeMap::new();
            let reported = store.state().map_or(&none, |state| &state.routing_apdu_lengths);
            planner.communication_path(interface, &planned.id, reported)
        })?
    }

    /// Save each reported APDU limit against the coupler's project device. Skip
    /// unmapped addresses and avoid writing a duplicate journal entry for an
    /// unchanged limit.
    pub(super) fn persist_coupler_lengths(&self, lengths: &[(IndividualAddress, u16)]) -> Result<()> {
        if lengths.is_empty() {
            return Ok(());
        }

        let mut store = self.store.lock().map_err(|_| Error::ProjectStorePoisoned)?;

        for (address, length) in lengths {
            let Some(device) = store
                .authored()
                .devices
                .iter()
                .find(|(_, device)| device.address == Some(*address))
                .map(|(id, _)| id.to_string())
            else {
                continue;
            };

            if store.state().and_then(|state| state.routing_apdu_lengths.get(&device)) == Some(length) {
                continue;
            }

            store.record(ProjectEvent::ObserveRoutingApduLength { device, length: *length })?;
        }

        Ok(())
    }

    /// Replan the device using the latest journal, preserving its task and
    /// programming-button selection.
    fn replan_queued_device(
        &self,
        original: &PlannedProjectDevice,
        inputs: &ProjectProgrammingInputs<'_>,
    ) -> Result<PlannedProjectDevice> {
        self.inspect(|store| {
            let mut plan = ProjectPlanner::for_store(store.authored(), store, inputs.products, inputs.keyring)
                .with_master_data(inputs.master_data)
                .plan(std::slice::from_ref(&original.id), BatchSelection::Selected, original.task)?;
            plan.use_programming_button(&original.id, original.programming_button)?;
            plan.set_current_address(&original.id, original.current_address)?;

            Ok(plan.devices.remove(0))
        })?
    }
}

impl PlannedProjectDevice {
    /// Restore the starting state from the programming record. Reconstruct the
    /// differential image only if the supplied files match the record
    /// ([`ProjectCommissioningSession::recorded_images`]).
    pub(super) fn starting_state(&self, images: &BTreeMap<String, String>) -> DeviceProgrammingState {
        let keys = self.device.key_material();

        // The record names the loaded key by fingerprint; the project's keys
        // for the device are the candidates, with those that were replaced
        // since it was loaded.
        let candidates: Vec<SecretBytes> = [keys.tool_key(), keys.fdsk()]
            .into_iter()
            .flatten()
            .chain(keys.retired_tool_keys())
            .map(|key| SecretBytes::from(*key))
            .collect();

        self.record.as_ref().map_or_else(DeviceProgrammingState::default, |record| {
            DeviceProgrammingState::from_record(
                record,
                |fingerprint| candidates.iter().find(|key| key.fingerprint() == *fingerprint).cloned(),
                |name| images.get(name).cloned(),
            )
        })
    }
}

impl DeviceJob<'_> {
    /// Run the task using the recorded device state. Input and Master Data failures
    /// are returned directly. Failures during execution are recorded in the task
    /// outcome.
    async fn run(
        &self,
        bus: &KnxBus,
        observer: &mut impl ProgrammingObserver,
        session: &ProjectCommissioningSession,
    ) -> Result<(LoadOutcome, Option<Finding>)> {
        let Self { planned, inputs, .. } = self;
        let configured = planned
            .device
            .provider_device()
            .map_err(|error| Error::ProductData(crate::ErrorDetail::new(error.to_string())))?;
        let product = planned.device.product();

        let master_data = match product.master_data() {
            Some(master_data) => master_data.clone(),
            None => inputs.master_data.for_product(product)?,
        };

        let mut state = planned.starting_state(&self.images);
        state.last_valid_sequence = self.last_valid_sequence;

        // A device answering at another address than configured is found by the
        // serial number it reports there.
        let mut found_by_serial = planned.serial_target().is_some();

        if let Some(current) = planned.current_address {
            let serial = bus
                .network_management()
                .property_read(current, serial_number_property(), 1, 1)
                .await
                .ok()
                .and_then(|value| <[u8; 6]>::try_from(value).ok())
                .filter(|serial| *serial != [0; 6])
                .ok_or_else(|| {
                    Error::Unsupported(crate::ErrorDetail::new(format!(
                        "the device at {current} reports no serial number to readdress it by"
                    )))
                })?;
            state.serial_number = Some(serial);
            found_by_serial = true;
        }

        let mut callbacks = DeviceCallbacks { device: &planned.id, observer, session, certificate: None };
        let recorded_serial = state.serial_number;
        let attempt = Attempt { bus, configured: &configured, master_data: &master_data, found_by_serial };
        let (first, finding) = self.attempt(&attempt, &mut callbacks, state).await;

        // A device that goes on with a lower sequence number than it already
        // sent is not listened to, unless the user accepts the number. The
        // task is then run again from the state it left. Asked once per task:
        // a device that falls behind a second time ends it.
        //
        // A device that has just replaced another one is left at the error.
        // Its new keys are with the project, but not in the inputs this task
        // was planned with; the next run has them, and asks.
        let Some((serial, reported)) = first.result.as_ref().err().and_then(LoadError::sequence_number_behind) else {
            return Ok((first, finding));
        };

        if recorded_serial.is_some_and(|recorded| first.state.serial_number != Some(recorded))
            || !callbacks.observer.confirm_lower_sequence_number(&planned.id, serial).await
        {
            return Ok((first, finding));
        }

        log::warn!("{} may go on with sequence number {reported}, below its last one", planned.id);

        // A bus that has ended meanwhile takes no answer. What the first
        // attempt left is still the outcome.
        if let Err(error) = bus.accept_device_sequence(serial, reported).await {
            log::warn!("the lower sequence number was not accepted: {error}");

            return Ok((first, finding));
        }

        let (mut second, finding) = self.attempt(&attempt, &mut callbacks, first.state).await;

        // What only the first attempt learned is kept with the project too.
        second.supplied_access_key = second.supplied_access_key.or(first.supplied_access_key);
        second.supplied_fdsk = second.supplied_fdsk.or(first.supplied_fdsk);

        for (coupler, length) in first.coupler_lengths {
            if !second.coupler_lengths.iter().any(|(known, _)| *known == coupler) {
                second.coupler_lengths.push((coupler, length));
            }
        }

        for warning in first.warnings {
            if !second.warnings.contains(&warning) {
                second.warnings.push(warning);
            }
        }

        Ok((second, finding))
    }

    /// Run the task once, from `state`. A failure is part of the outcome, so
    /// that the progress made before it is not lost.
    async fn attempt<Observer: ProgrammingObserver>(
        &self,
        attempt: &Attempt<'_>,
        callbacks: &mut DeviceCallbacks<'_, Observer>,
        state: DeviceProgrammingState,
    ) -> (LoadOutcome, Option<Finding>) {
        let Self { planned, path, registration, inputs, .. } = self;
        let &Attempt { bus, configured, master_data, found_by_serial } = attempt;
        let registration = *registration;
        let product = planned.device.product();

        let address = planned.device.individual_address();

        // Below a segment coupler both keep the tool's registration there
        // alive between their services, for as long as the task takes.
        let mut device = BusDeviceManagement::new(bus, address).below(registration);

        // A load goes on over a device management connection to a KNXnet/IP
        // device once its network configuration stands, where the tool can
        // open one: the device is found by its serial number on the tool's
        // network, and connected to securely where the keyring holds its device
        // management password. A bus that is such a connection already has
        // nothing to switch to.
        if matches!(planned.task, ProjectTask::Update | ProjectTask::Load(_))
            && bus.local_interface().is_none_or(|local| local.direct.is_none())
        {
            let keyring = inputs.keyring;
            let switch = zweidraehte_client::bus::DirectSwitch::new(zweidraehte_client::connector::IpSearch::new())
                .secured_by(move |server| {
                    zweidraehte_client::connector::SecureTunnelTarget::device_management_from_keyring(
                        server, keyring?, address,
                    )
                    .ok()
                });
            device = device.switching_to_direct(switch);
        }

        let mut network = BusNetworkConfiguration::new(bus).below(registration);

        // The tool's interface: its medium, and no domain yet (see `Interface`
        // above).
        let local = Domain::new(bus.medium().and_then(project_medium).unwrap_or(Medium::Tp1), None);
        let request =
            TaskRequest::new(configured, master_data, path).with_interface(local).with_access_key(planned.access_key());
        let link = DeviceLink::new(&mut device, request);

        // Every task leaves the same kind of outcome. A task that leaves the
        // device as it found it gives the state back as it was, with what the
        // device said of its association entries, which is kept for its
        // offline builds; what it found is reported and changes nothing of
        // the project.
        let (outcome, finding) = match planned.task {
            ProjectTask::Unload(options) => {
                (link.perform(Unload::new(options, &mut network, callbacks), state).await, None)
            }
            ProjectTask::Reset => (link.perform(Reset, state).await, None),
            ProjectTask::ProgrammingMode(on) => (link.perform(ProgrammingMode::new(on, callbacks), state).await, None),
            ProjectTask::Compare | ProjectTask::CompareAll => {
                let compare = CompareFurther::default().with_program_memory(planned.task == ProjectTask::CompareAll);
                let (outcome, found) = link.perform(compare, state).await.split();
                let finding = found.map(|mut found| {
                    let differing = found.contents.as_mut().map(|contents| {
                        let held = std::mem::take(&mut contents.parameters);
                        let mut read = read_parameters(product, configured, held);
                        read.retain(|parameter| parameter.differs);

                        read
                    });

                    Finding::Comparison(found, differing)
                });
                (outcome, finding)
            }
            ProjectTask::Info => {
                let (outcome, found) = link.perform(Info, state).await.split();
                (outcome, found.map(Finding::Info))
            }
            ProjectTask::Read => {
                let (outcome, read) = link.perform(Read, state).await.split();

                // What was read is the caller's to take over or to leave.
                (outcome, read.map(|read| Finding::Adjusted(read_parameters(product, configured, read))))
            }
            ProjectTask::Update | ProjectTask::Load(_) => {
                // A known serial number finds the device unless its programming
                // button is to be used.
                let options = if found_by_serial {
                    planned.options | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID
                } else {
                    planned.options
                };

                let load = Load::new(options, &mut network, callbacks)
                    .over_routing(bus.is_routing())
                    .from_address(Some(bus.assigned_address()));
                (link.perform(load, state).await, None)
            }
        };

        if let Err(error) = device.close().await {
            log::warn!("could not close the connection to {address}: {error}");
        }

        (outcome, finding)
    }

    /// Build the device report from the requested task, its final state, and any
    /// readback results.
    fn report(self, outcome: LoadOutcome, finding: Option<Finding>) -> ProjectDeviceReport {
        let mut report = ProjectDeviceReport {
            id: self.planned.id,
            task: self.planned.task,
            options: self.planned.options,
            state: outcome.state,
            warnings: outcome.warnings,
            comparison: None,
            info: None,
            adjusted: None,
        };

        match finding {
            Some(Finding::Comparison(found, differing)) => {
                report.comparison = Some(found);
                report.adjusted = differing;
            }
            Some(Finding::Info(found)) => report.info = Some(found),
            Some(Finding::Adjusted(found)) => report.adjusted = Some(found),
            None => {}
        }

        report
    }
}

/// Decode the returned parameter values and compare them with the configured values.
// TODO: a project's own code page for a text (`provider::decode_value_in`),
// as for encoding one.
fn read_parameters(
    product: &ProductData,
    configured: &zweidraehte_download::provider::Device,
    read: Vec<AdjustedParameter>,
) -> Vec<ReadParameter> {
    let stored = configured.applications.first().map_or(&[][..], |first| &first.parameters[..]);
    let stored: BTreeMap<_, _> = stored.iter().map(|parameter| (parameter.id.as_str(), &parameter.value)).collect();

    read.into_iter()
        .map(|found| {
            let value = zweidraehte_download::provider::decode_value(product, &found.id, &found.value)
                .map_err(|error| error.to_string());

            // The project configures the octets a download would store;
            // a parameter it configures no value for differs from nothing.
            let configured = stored.get(found.id.as_str()).and_then(|value| value.as_deref());
            let differs = configured.is_some_and(|configured| configured != found.value);

            ReadParameter { id: found.id, value, differs }
        })
        .collect()
}

/// Whether the load writes another backbone key than the device was left with.
/// One that had none is set up for the first time, and has no other device to
/// lose.
// TODO: the first load that secures the routing of a device, which has to come
// over another way as well where the device follows it before its restart.
fn changes_backbone_key(planned: &PlannedProjectDevice) -> bool {
    let is_backbone_key = |credential: &&CredentialCommitment| credential.id.kind == KeyKind::BackboneKey;
    let credentials = credential_commitments(planned.device().key_material());
    let next = credentials.iter().find(is_backbone_key);
    let held = planned.record.iter().flat_map(|record| &record.loaded_credentials).find(is_backbone_key);

    planned.task.loads_application()
        && planned.options.intersects(DownloadOptions::MEDIUM_CONFIGURATION)
        && held.zip(next).is_some_and(|(held, next)| held != next)
}

/// The interface that the tool is connected through, where that is not the device
/// to be loaded itself.
struct ToolInterface {
    /// The tool is a member of the multicast group, with no server between.
    is_routing: bool,
    /// Its bus is the KNX/IP line.
    is_on_ip: bool,
    serial: Option<[u8; 6]>,
    /// The address that the tool sends from.
    address: IndividualAddress,
}

impl ToolInterface {
    fn of(bus: &KnxBus) -> Option<Self> {
        let local = bus.local_interface();
        if local.is_some_and(|local| local.direct.is_some()) {
            return None;
        }

        Some(Self {
            is_routing: bus.is_routing(),
            is_on_ip: bus.medium().and_then(project_medium) == Some(Medium::Ip),
            serial: local.and_then(|local| local.serial),
            address: bus.assigned_address(),
        })
    }

    /// Whether frames to `target`, which pass the couplers of `path`, are sent
    /// from one device to another over KNXnet/IP routing.
    fn reaches_by_routing(
        &self,
        project: &AuthoredProject,
        target: &ProjectDeviceId,
        path: &CommunicationPath,
    ) -> bool {
        let passes_ip = |coupler: &PathCoupler| [coupler.primary, coupler.secondary].contains(&Medium::Ip);
        if self.is_routing || path.couplers.iter().any(passes_ip) {
            return true;
        }
        if !self.is_on_ip {
            return false;
        }

        // A server on the IP line passes no coupler, but only what is for itself
        // stays there. One that the project does not know is let through: should
        // the load fail, the record still has the old key.
        let mut devices = project.devices.values().filter(|device| device.active);
        let server = devices.find(|device| {
            let tunnels = device.ip.iter().flat_map(|ip| &ip.additional_individual_addresses);
            let has_address = device.address.iter().chain(tunnels).any(|own| *own == self.address);

            if self.serial.is_some() && device.serial.is_some() { self.serial == device.serial } else { has_address }
        });

        server.is_some_and(|server| server.id != *target)
    }
}

/// The project's name for the medium of the interface's bus. A medium the
/// client learns to tell apart later is one the project has no name for
/// yet, and stays unknown.
fn project_medium(medium: zweidraehte_client::BusMedium) -> Option<Medium> {
    Some(match medium {
        zweidraehte_client::BusMedium::Tp1 => Medium::Tp1,
        zweidraehte_client::BusMedium::Pl110 => Medium::Pl110,
        zweidraehte_client::BusMedium::Rf => Medium::Rf,
        zweidraehte_client::BusMedium::Ip => Medium::Ip,
        _ => return None,
    })
}

/// `PID_SERIAL_NUMBER` of the device object.
fn serial_number_property() -> zweidraehte_client::PropertyAddress {
    zweidraehte_client::PropertyAddress::indexed(0, zweidraehte_client::pid::SERIAL_NUMBER)
        .expect("PID_SERIAL_NUMBER fits one octet")
}

/// What every attempt at a device's task starts from.
struct Attempt<'a> {
    bus: &'a KnxBus,
    configured: &'a zweidraehte_download::provider::Device,
    master_data: &'a MasterData,
    /// The device is found by its serial number, not by its button.
    found_by_serial: bool,
}

/// The load task's callbacks for one device of the batch.
struct DeviceCallbacks<'a, Observer> {
    device: &'a ProjectDeviceId,
    observer: &'a mut Observer,
    /// Has the certificates of the project, and gives the device a new tool
    /// key when another one replaces it.
    session: &'a ProjectCommissioningSession,
    /// The FDSK the operator gave for a serial number, so that a task that is
    /// run again does not ask for it twice.
    certificate: Option<([u8; 6], [u8; 16])>,
}

impl<Observer: ProgrammingObserver> LoadCallbacks for DeviceCallbacks<'_, Observer> {
    fn progress(&mut self, stage: LoadStage) {
        self.observer.progress(self.device, stage);
    }

    async fn access_key(&mut self, level: u8) -> Option<u32> {
        self.observer.access_key(self.device, level).await
    }

    async fn confirm_full_download(&mut self) -> bool {
        self.observer.confirm_full_download(self.device).await
    }

    // An accepted replacement gets a tool key of its own, kept with the
    // project's keys before the load writes it: the device that left holds
    // the old one. A key that cannot be kept declines: the load must not
    // write a key the project would not know.
    async fn confirm_replacement(&mut self, previous: [u8; 6], current: [u8; 6]) -> zweidraehte_download::Replacement {
        if !self.observer.confirm_replacement(self.device, previous, current).await {
            return zweidraehte_download::Replacement::Declined;
        }

        match self.session.replace_device_keys(self.device) {
            Ok(tool_key) => zweidraehte_download::Replacement::Accepted { tool_key: Some(tool_key) },
            Err(error) => {
                log::error!("could not give the replacement of `{}` a new tool key: {error}", self.device);
                zweidraehte_download::Replacement::Declined
            }
        }
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        self.observer.confirm_unexpected_key(self.device).await
    }

    async fn load_address(
        &mut self,
        address: IndividualAddress,
        answers_at: Option<IndividualAddress>,
    ) -> zweidraehte_download::AddressLoad {
        self.observer.load_address(self.device, address, answers_at).await
    }

    // The project may have the certificate without knowing which device it is
    // for. The operator is asked only where it does not.
    async fn device_certificate(&mut self, serial: [u8; 6]) -> Option<[u8; 16]> {
        match self.session.certificate(serial) {
            Ok(Some(fdsk)) => return Some(fdsk),
            Ok(None) => {}
            Err(error) => log::warn!("could not look up the certificate of {}: {error}", format_serial(&serial)),
        }

        if let Some((_, fdsk)) = self.certificate.filter(|(asked, _)| *asked == serial) {
            return Some(fdsk);
        }

        let fdsk = self.observer.device_certificate(self.device, serial).await?;
        self.certificate = Some((serial, fdsk));

        Some(fdsk)
    }

    async fn awaiting_programming_mode(
        &mut self,
        address: IndividualAddress,
        waited: std::time::Duration,
    ) -> zweidraehte_download::ProgrammingModeWait {
        self.observer.awaiting_programming_mode(self.device, address, waited).await
    }

    async fn unload_conflicting_device(&mut self, address: IndividualAddress) -> bool {
        self.observer.unload_conflicting_device(self.device, address).await
    }
}

/// Static project inputs acquired before any queue mutation begins.
#[derive(Clone, Copy)]
pub(crate) struct ProjectProgrammingInputs<'a> {
    pub(crate) products: &'a BTreeMap<ProjectDeviceId, super::ProjectProduct>,
    pub(crate) master_data: &'a super::ProjectMasterData,
    pub(crate) keyring: Option<&'a Keyring>,
}

fn project_batch_error(
    device: ProjectDeviceId,
    stage: ProjectBatchFailureStage,
    reports: Vec<ProjectDeviceReport>,
    source: Error,
    state_errors: Vec<Error>,
) -> Error {
    Error::ProjectBatch(Box::new(ProjectBatchFailure {
        device: Some(device),
        stage,
        report: ProjectBatchReport { devices: reports, ..Default::default() },
        source: Some(Box::new(source)),
        state_errors,
        finalization: Vec::new(),
    }))
}

/// Completed physical work retained when a later batch stage fails.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProjectBatchFailure {
    /// Absent for project-wide setup/finalization failures.
    pub device: Option<ProjectDeviceId>,
    pub stage: crate::ProjectBatchFailureStage,
    /// The devices programmed before the failure, and the failed device
    /// itself when its operation ran. Callers can therefore tell a device
    /// that failed from one programmed but not recorded.
    pub report: ProjectBatchReport,
    pub source: Option<Box<Error>>,
    pub state_errors: Vec<Error>,
    pub finalization: Vec<super::ProjectFinalizationFailure>,
}

impl std::fmt::Display for ProjectBatchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "project batch {} failed", self.stage)?;

        if let Some(device) = &self.device {
            write!(f, " at `{device}`")?;
        }

        if let Some(source) = &self.source {
            write!(f, ": {source}")?;
        }

        // A failed operation still leaves its device's report, the last one,
        // so that the state it reached is kept. That device is named as
        // attempted, apart from the devices whose operation completed. A
        // device whose success was not journaled did complete on the bus.
        let attempted = match (self.stage, self.report.devices.last()) {
            (crate::ProjectBatchFailureStage::Programming, Some(last)) if self.device.as_ref() == Some(&last.id) => {
                Some(&last.id)
            }
            _ => None,
        };
        let completed = &self.report.devices[..self.report.devices.len() - usize::from(attempted.is_some())];

        for (index, device) in completed.iter().enumerate() {
            let separator = if index == 0 { "; completed: " } else { ", " };
            write!(f, "{separator}`{}`", device.id)?;
        }

        if let Some(device) = attempted {
            write!(f, "; attempted: `{device}`")?;
        }

        for error in &self.state_errors {
            write!(f, "; inconsistent-state journal error: {error}")?;
        }

        for failure in &self.finalization {
            write!(f, "; {failure}")?;
        }

        Ok(())
    }
}

impl std::error::Error for ProjectBatchFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|source| source as &(dyn std::error::Error + 'static))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(name: &str) -> ProjectDeviceId {
        ProjectDeviceId::new(name).expect("literal is an identifier")
    }

    fn failure(stage: ProjectBatchFailureStage, devices: &[&str]) -> ProjectBatchFailure {
        let task = ProjectTask::Load(DownloadOptions::APPLICATION);

        ProjectBatchFailure {
            device: Some(id("dimmer")),
            stage,
            report: ProjectBatchReport {
                devices: devices.iter().map(|name| ProjectDeviceReport::new(id(name), task)).collect(),
                ..Default::default()
            },
            source: None,
            state_errors: Vec::new(),
            finalization: Vec::new(),
        }
    }

    /// Two routers side by side on a KNX/IP line, and an interface that is on it
    /// as well.
    #[test]
    fn a_router_behind_another_one_is_reached_by_routing_and_through_its_own_tunnel_it_is_not() {
        let device = |name: &str, address: &str, serial: u8, more: &str| {
            let package = "a".repeat(64);
            format!(
                "device {name} {{ product package:\"sha256:{package}\" catalog_item \"router\" address {address} \
                 serial \"00FA:000000{serial:02X}\" {more} }}\n"
            )
        };
        let project = AuthoredProject::parse(format!(
            "area 1 bench {{ line 0 main {{ medium ip domain \"224.0.23.12\" project_installation_id 1.0\n\
             {} }} line 1 first {{ medium tp1\n{} }} line 2 second {{ medium tp1\n{} }} }}",
            device("server", "1.0.5", 3, ""),
            device("first", "1.1.0", 1, "routing filter"),
            device("second", "1.2.0", 2, "routing filter"),
        ))
        .expect("project parses");

        let on_ip = |address, serial| ToolInterface { is_routing: false, is_on_ip: true, serial, address };
        let own = CommunicationPath::direct();
        let reaches = |tool: &ToolInterface, name, path| tool.reaches_by_routing(&project, &id(name), path);
        let server = IndividualAddress::new(1, 0, 5);

        // Told by the serial number, or else by the address.
        assert!(!reaches(&on_ip(server, Some([0, 0xFA, 0, 0, 0, 2])), "second", &own));
        assert!(reaches(&on_ip(server, Some([0, 0xFA, 0, 0, 0, 1])), "second", &own));
        assert!(reaches(&on_ip(server, None), "second", &own));
        assert!(!reaches(&on_ip(server, None), "server", &own));
        assert!(!reaches(&on_ip(IndividualAddress::new(1, 0, 99), None), "second", &own), "nobody knows the server");

        // A tunnel of the first router ends on the line below it.
        let below = |address| ToolInterface { is_on_ip: false, ..on_ip(address, None) };
        let through_first = CommunicationPath {
            couplers: vec![PathCoupler {
                address: IndividualAddress::new(1, 1, 0),
                primary: Medium::Ip,
                secondary: Medium::Tp1,
                downwards: false,
                features: Default::default(),
                segment_coupler: false,
                tool_key: None,
                access_key: None,
                routing_apdu: None,
            }],
        };
        assert!(reaches(&below(IndividualAddress::new(1, 1, 250)), "second", &through_first));
        assert!(!reaches(&below(IndividualAddress::new(1, 2, 250)), "second", &own));

        let member = ToolInterface { is_routing: true, ..on_ip(IndividualAddress::new(0, 0, 1), None) };
        assert!(reaches(&member, "second", &own));
    }

    /// The device whose operation failed keeps its report for the state it
    /// reached, but the message must not count it among the completed ones.
    #[test]
    fn a_failed_device_is_named_as_attempted_not_completed() {
        assert_eq!(
            failure(ProjectBatchFailureStage::Programming, &["switch", "dimmer"]).to_string(),
            "project batch programming failed at `dimmer`; completed: `switch`; attempted: `dimmer`"
        );
        assert_eq!(
            failure(ProjectBatchFailureStage::Programming, &["dimmer"]).to_string(),
            "project batch programming failed at `dimmer`; attempted: `dimmer`"
        );

        // A device whose operation succeeded but whose record failed to
        // persist did complete on the bus.
        assert_eq!(
            failure(ProjectBatchFailureStage::SuccessPersistence, &["switch", "dimmer"]).to_string(),
            "project batch success persistence failed at `dimmer`; completed: `switch`, `dimmer`"
        );
    }
}
