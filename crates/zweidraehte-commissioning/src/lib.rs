//! Commissioning the devices of an authored KNX project: planning,
//! programming, status and synchronisation.
//!
//! This crate joins three others. `zweidraehte-project` holds the project
//! (its source, keys and journalled state), `zweidraehte-download` builds
//! and runs a device's load procedure, and `zweidraehte-client` reaches the
//! device over the bus. Neither of the first two knows the bus, and the
//! client knows no project; what ties them together lives here.
//!
//! The planner evaluates authored devices into load-task inputs, compares
//! what each device would be loaded with against its programming record
//! (see `build`), and plans one [`ProjectTask`] per selected device.
//!
//! The `cli` feature converts the client's shared CLI argument errors into
//! [`Error`].
//!
//! # Errors
//!
//! Planning, inputs, persistence and keyring import or export return
//! [`Error`]. It wraps lower-layer failures ([`zweidraehte_client::BusError`],
//! the load task's [`zweidraehte_download::LoadError`],
//! [`ConfigurationError`], Master Data and project-store errors) instead of
//! flattening them into text. Two operations return richer failures that
//! keep partial results:
//!
//! - Executing a batch fails with [`Error::ProjectBatch`], whose
//!   [`ProjectBatchFailure`] retains completed device reports and any
//!   [`ProjectFinalizationFailure`].
//! - [`ProjectOperation::read_device_memory`] and
//!   [`ProjectOperation::synchronize`] fail with [`ProjectManagementFailure`],
//!   which retains the partial report.
//!
//! [`ProjectSetupRequirement`] is not a failure of the operation itself. It
//! names a missing serial, key or state initialization that setup must supply.

use std::collections::{BTreeMap, BTreeSet};
use zweidraehte_client::security::Keyring;
use zweidraehte_download::build::PlacedTable;
use zweidraehte_download::interp::Rehearsal;
use zweidraehte_download::provider::SecurePeer;
use zweidraehte_download::provider::{GroupObjectProtection, ResolvedKeyMaterial};
use zweidraehte_download::{DownloadOptions, ImageRange};
use zweidraehte_ets_files::product::ParameterLocation;
use zweidraehte_project::{
    AuthoredProject, CredentialCommitment, DeviceProgrammingRecord, DeviceProgrammingStatus, KeyEpoch, KeyId, KeyKind,
    KeyMaterialSource, KeyMetadata, KeyRecord, KeyScope, KeyStoreError, LoadedKeyRecord, LoadedPart,
    MembershipRole as ProjectMembershipRole, MutableProjectState, NetId, NetSecurityPolicy as ProjectSecurityPolicy,
    ProjectDeviceId, format_serial,
};
use zweidraehte_proto::address::GroupAddress;
use zweidraehte_util::secret::SecretBytes;

mod error;
pub use error::{Error, Result, error_message};
use product::UnavailableProducts;

mod build;
mod configuration;
mod detail;
mod generate;
mod inputs;
pub use generate::{generate_missing_keys, needs_generated_keys};
pub mod interface;
mod keyring;
mod keys;
mod management;
mod master_data;
mod materialized;
mod operation;
mod path;
mod programming;
pub mod report;
mod restart;
mod revision;
mod status;
mod target;
pub use configuration::{parameter_setting, product_configuration, product_object_flags};
pub use detail::{ConfigurationError, ConfigurationResult, ErrorDetail};
pub use inputs::{ProjectInputRequest, ProjectInputSources, ProjectOperationInputs, ProjectSetupRequirement};
pub use keyring::{KeyringImportPlan, KeyringImportSummary};
pub use keys::KeyResolver;
pub use management::{
    ManagementSources, MemoryReadOptions, ProjectDeviceSynchronization, ProjectManagementFailure,
    ProjectManagementResult, ProjectManagementTarget, ProjectMemoryReadReport, ProjectMemoryReadout,
    ProjectSynchronization, ProjectSynchronizationReport,
};
pub use materialized::{KeyState, Keyed, MaterializedDevice, Unkeyed};
pub use operation::{ProjectFinalizationFailure, ProjectOperation};
pub use product::has_ip_side;
pub use programming::{ProgrammingObserver, ProgrammingPolicy, ProjectProgramming};
pub use status::{ProgrammingSnapshot, ProjectStatusCache, ProjectStatusInputs, ProjectStatusRequest, StatusRevision};
pub use target::SerialAddressingSupport;

pub use master_data::ProjectMasterData;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BatchSelection {
    /// Select the named devices. Naming an inactive device is an explicit
    /// override of its automatic-operation exclusion.
    Selected,
    /// Select every active device in the project.
    All,
    /// Select every active device whose status is not complete.
    AllStale,
}

/// Operation to run on each selected device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProjectTask {
    /// Load what each device's status says is not current: its address, the
    /// whole application or only its changed parameters and group
    /// communication, and its medium configuration. A current device is
    /// left alone.
    Update,
    /// Load these parts into each device. An address that is current is
    /// left out unless it is all the task loads.
    Load(DownloadOptions),
    /// Unload these parts: `APPLICATION`, and `NETWORK_CONFIGURATION` to
    /// return the device to its unloaded individual address too.
    Unload(DownloadOptions),
    /// Restart each device. Nothing is loaded or erased, and nothing on
    /// record about the device changes.
    Reset,
    /// Switch each device's programming mode on (`true`) or off, as its
    /// programming button would. Nothing is loaded or erased, and nothing
    /// on record about the device changes.
    ProgrammingMode(bool),
    /// Compare the device's current configuration with the project: its
    /// parameters, its group communication with the security of it, and its IP
    /// settings. Return differences in the device report without updating the
    /// device or its programming record.
    Compare,
    /// As `Compare`, and compare the memory of the program itself, which can
    /// take minutes. What differs there is reported apart from the rest,
    /// since a running device changes some of it.
    CompareAll,
    /// Read device identity, application information, and load state into the
    /// report. Leave the device and programming record unchanged.
    Info,
    /// Read user-adjustable parameters when the product requests readback. Return
    /// the values in the device report for the caller to review. Reading leaves the
    /// device, project and programming record unchanged.
    // TODO: take the values over into the authored project here. A value
    // is read for a stored parameter and belongs to every reference the
    // configuration shows of it; an editor that holds the configuration
    // can set them, the authored project has no edit of one parameter.
    Read,
}

impl ProjectTask {
    /// Whether the task loads application data.
    pub fn loads_application(self) -> bool {
        match self {
            Self::Update => true,
            Self::Load(options) => {
                options.intersects(DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION)
            }
            Self::Unload(_)
            | Self::Reset
            | Self::ProgrammingMode(_)
            | Self::Compare
            | Self::CompareAll
            | Self::Info
            | Self::Read => false,
        }
    }

    /// Whether the task works with the application data the project
    /// configures, to load it or to compare a device with it. That needs
    /// the device's group communication, its secure peers and its builds.
    pub fn needs_application(self) -> bool {
        self.loads_application() || self.is_comparison()
    }

    /// Whether the task compares a device with the project.
    pub fn is_comparison(self) -> bool {
        matches!(self, Self::Compare | Self::CompareAll)
    }
}

/// Product definitions which one project operation can actually use.
///
/// A named plain-management operation needs only its named devices. An
/// application download also needs active peers on the same secured nets so
/// their effective object flags can populate SIAT and consumer invalidation,
/// and the active devices of an open medium's domain (PL110 or RF) that a
/// selected device is in: whether one of them repeats, and on RF their
/// acknowledge slots and object flags, go into its image.
/// Project-wide operations necessarily inspect every active device before
/// deciding their physical target set.
pub(crate) fn product_scope(
    project: &AuthoredProject,
    selected: &[ProjectDeviceId],
    selection: BatchSelection,
    task: ProjectTask,
) -> BTreeSet<ProjectDeviceId> {
    if selection != BatchSelection::Selected {
        return project.devices.values().filter(|device| device.is_on_bus()).map(|device| device.id.clone()).collect();
    }

    let mut scope = selected.iter().cloned().collect::<BTreeSet<_>>();

    if !task.needs_application() {
        return scope;
    }

    let secured_nets = selected
        .iter()
        .filter_map(|id| project.devices.get(id))
        .flat_map(|device| device.objects.values())
        .flat_map(|object| object.memberships.iter())
        .filter(|membership| {
            project.effective_net_security(&membership.net).is_some_and(|policy| policy != ProjectSecurityPolicy::Plain)
        })
        .map(|membership| membership.net.clone())
        .collect::<BTreeSet<_>>();

    scope.extend(
        project
            .devices
            .values()
            .filter(|device| device.is_on_bus())
            .filter(|device| {
                device
                    .objects
                    .values()
                    .any(|object| object.memberships.iter().any(|membership| secured_nets.contains(&membership.net)))
            })
            .map(|device| device.id.clone()),
    );

    let open_domain = |device: &zweidraehte_project::ProjectDevice| {
        project.segment_around(device).and_then(|segment| match (segment.medium, segment.domain) {
            (zweidraehte_project::Medium::Pl110 | zweidraehte_project::Medium::Rf, Some(domain)) => {
                Some((segment.medium, domain))
            }
            _ => None,
        })
    };
    let domains = selected.iter().filter_map(|id| project.devices.get(id)).filter_map(open_domain).collect::<Vec<_>>();
    scope.extend(
        project
            .devices
            .values()
            .filter(|device| device.is_on_bus())
            .filter(|device| open_domain(device).is_some_and(|domain| domains.contains(&domain)))
            .map(|device| device.id.clone()),
    );

    scope
}

/// Point at which a project batch stopped.
///
/// The distinction matters after device mutation: a caller must not retry a
/// physically completed operation merely because its durable project-state
/// update failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProjectBatchFailureStage {
    /// Planning, cancellation or live preflight stopped before this target's mutation.
    Preparation,
    /// The load or unload task itself failed.
    Programming,
    /// The device completed, but its success evidence was not fully journaled.
    SuccessPersistence,
    /// Bus shutdown, authored serial reconciliation or state compaction failed.
    Finalization,
}

impl core::fmt::Display for ProjectBatchFailureStage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Preparation => formatter.write_str("preparation"),
            Self::Programming => formatter.write_str("programming"),
            Self::SuccessPersistence => formatter.write_str("success persistence"),
            Self::Finalization => formatter.write_str("finalization"),
        }
    }
}

/// Selected devices and the programming status of each part.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgrammingImpact {
    pub selected: BTreeSet<ProjectDeviceId>,
    /// Every selected device and every other active device with a part that
    /// is not current, with its status.
    pub affected: BTreeMap<ProjectDeviceId, DeviceProgrammingStatus>,
}

impl ProgrammingImpact {
    pub fn closure(&self) -> BTreeSet<ProjectDeviceId> {
        self.affected.keys().cloned().collect()
    }

    pub fn requires_other_devices(&self) -> bool {
        self.affected.keys().any(|device| !self.selected.contains(device))
    }
}

/// Ephemeral view for one immutable project/product/key/state revision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgrammingView {
    pub statuses: BTreeMap<ProjectDeviceId, DeviceProgrammingStatus>,
    /// Devices whose offline build failed, with the reason: a fact only the
    /// device reports, such as a System B association table row width
    /// before its first load, or a key the project does not have. Nothing
    /// of theirs counts as current but their address.
    pub unbuildable: BTreeMap<ProjectDeviceId, String>,
    /// Devices with an unconfirmed association-table row width. Each entry records
    /// the width used for its offline build, either the user's choice or the narrow
    /// default. Loads and comparisons can confirm the width on the device.
    pub assumed_association_entry_sizes: BTreeMap<ProjectDeviceId, u8>,
    pub impact: ProgrammingImpact,
}

/// Evaluated identity and scope cannot be replaced without replanning.
///
/// ```compile_fail
/// use zweidraehte_commissioning::PlannedProjectDevice;
/// fn replace_identity(device: &mut PlannedProjectDevice) {
///     device.id = zweidraehte_project::ProjectDeviceId::new("other").expect("literal is an identifier");
/// }
/// ```
#[derive(Clone)]
pub struct PlannedProjectDevice {
    id: ProjectDeviceId,
    /// Immutable post-evaluation input used by preview and the load task
    /// alike.
    device: MaterializedDevice,
    task: ProjectTask,
    /// The options the device's load or unload runs with; empty when the
    /// device has nothing to do.
    options: DownloadOptions,
    /// Find the device by its programming button even where its serial
    /// number is known.
    programming_button: bool,
    /// The address the device answers at now, when the operator knows it
    /// differs from the configured one: its serial number read there
    /// readdresses it.
    current_address: Option<zweidraehte_proto::address::IndividualAddress>,
    serial_addressing: SerialAddressingSupport,
    supports_data_secure: bool,
    data_secure_enabled: bool,
    /// The access key the load tries before the unprotected one.
    access_key: Option<u32>,
    /// The project's current build digest of each part the device loads.
    digests: BTreeMap<LoadedPart, [u8; 32]>,
    /// Why the offline builds failed, when they did.
    unbuildable: Option<String>,
    status: DeviceProgrammingStatus,
    /// The device's programming record when planned.
    record: Option<DeviceProgrammingRecord>,
    /// Association-entry width used for planning. Prefer the last observed width,
    /// then the user's selection.
    association_entry_size: Option<u8>,
    /// The width that [`Self::digests`] were built with.
    digest_entry_size: Option<u8>,
    /// The width the offline builds assumed, where the rows may be two or
    /// four octets wide and the device has not said which.
    assumed_association_entry_size: Option<u8>,
    warnings: Vec<String>,
}

impl PlannedProjectDevice {
    pub fn id(&self) -> &ProjectDeviceId {
        &self.id
    }
    pub fn device(&self) -> &MaterializedDevice {
        &self.device
    }

    pub fn task(&self) -> ProjectTask {
        self.task
    }

    /// The options the device's load or unload runs with; empty when it has
    /// nothing to do.
    pub fn options(&self) -> DownloadOptions {
        self.options
    }

    /// Whether the operation gives the device an address.
    pub fn mutates_address(&self) -> bool {
        self.options.intersects(DownloadOptions::NETWORK_CONFIGURATION)
    }

    pub fn uses_programming_button(&self) -> bool {
        self.programming_button
    }

    pub fn current_address(&self) -> Option<zweidraehte_proto::address::IndividualAddress> {
        self.current_address
    }
    pub fn supports_data_secure(&self) -> bool {
        self.supports_data_secure
    }
    pub fn data_secure_enabled(&self) -> bool {
        self.data_secure_enabled
    }

    pub fn status(&self) -> DeviceProgrammingStatus {
        self.status
    }

    pub fn unbuildable(&self) -> Option<&str> {
        self.unbuildable.as_deref()
    }

    pub fn record(&self) -> Option<&DeviceProgrammingRecord> {
        self.record.as_ref()
    }

    /// The width of the device's association entries the plan built with.
    pub fn association_entry_size(&self) -> Option<u8> {
        self.association_entry_size
    }

    /// The width the plan's builds assumed, where only the device can say
    /// it and has not; see [`ProgrammingView::assumed_association_entry_sizes`].
    pub fn assumed_association_entry_size(&self) -> Option<u8> {
        self.assumed_association_entry_size
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn needs_tool_key_generation(&self) -> bool {
        self.device.key_material().needs_tool_key_generation()
    }

    pub fn serial_addressing(&self) -> SerialAddressingSupport {
        self.serial_addressing
    }

    /// The serial number the device is addressed by, unless its
    /// programming button is used or its current address is known.
    pub fn serial_target(&self) -> Option<[u8; 6]> {
        if self.programming_button || self.current_address.is_some() {
            return None;
        }

        self.serial_addressing.serial_target(self.serial_number())
    }

    pub fn serial_number(&self) -> Option<[u8; 6]> {
        self.device.key_material().serial_number()
    }

    /// Preview the application and medium configuration selected by the planned
    /// load, using the association-entry width in the device record. Return `None`
    /// if the task downloads neither part, as with an address-only load.
    ///
    /// Device state can change the eventual download. For example, an unknown load
    /// state can require a full application download.
    pub fn download_build(&self) -> Option<std::result::Result<DownloadBuild, DownloadBuildError>> {
        let options = self.options & (DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION);
        if matches!(self.task, ProjectTask::Unload(_)) || self.task.is_comparison() || options.is_empty() {
            return None;
        }

        Some(build::build(&self.device, self.association_entry_size, options))
    }

    /// Whether the project knows an access key for the device.
    pub fn has_access_key(&self) -> bool {
        self.access_key.is_some()
    }

    pub(crate) fn access_key(&self) -> Option<u32> {
        self.access_key
    }

    pub(crate) fn digest_entry_size(&self) -> Option<u8> {
        self.digest_entry_size
    }

    pub(crate) fn digests(&self) -> &BTreeMap<LoadedPart, [u8; 32]> {
        &self.digests
    }
}

pub struct ProgrammingBatchPlan {
    impact: ProgrammingImpact,
    devices: Vec<PlannedProjectDevice>,
    policy: ProgrammingPolicy,
}

impl ProgrammingBatchPlan {
    pub(crate) fn set_policy(&mut self, policy: ProgrammingPolicy) {
        self.policy = policy;
    }

    pub fn device(&self, id: &ProjectDeviceId) -> Option<&PlannedProjectDevice> {
        self.devices.iter().find(|device| device.id == *id)
    }

    pub fn devices(&self) -> &[PlannedProjectDevice] {
        &self.devices
    }
    pub fn impact(&self) -> &ProgrammingImpact {
        &self.impact
    }
    pub fn policy(&self) -> ProgrammingPolicy {
        self.policy
    }

    /// Find `id` by its programming button even where its serial number is
    /// known.
    pub(crate) fn use_programming_button(&mut self, id: &ProjectDeviceId, button: bool) -> Result<()> {
        let device =
            self.devices.iter_mut().find(|device| device.id == *id).ok_or_else(|| Error::NotPlanned(id.clone()))?;
        device.programming_button = button;

        Ok(())
    }

    /// `id` answers at `address` now rather than at its configured address.
    pub(crate) fn set_current_address(
        &mut self,
        id: &ProjectDeviceId,
        address: Option<zweidraehte_proto::address::IndividualAddress>,
    ) -> Result<()> {
        let device =
            self.devices.iter_mut().find(|device| device.id == *id).ok_or_else(|| Error::NotPlanned(id.clone()))?;
        device.current_address = address;

        Ok(())
    }
}

/// A short-lived, read-only project snapshot. Drop it before changing state.
pub struct ProjectPlanner<'a> {
    project: &'a AuthoredProject,
    state: Option<&'a MutableProjectState>,
    products: &'a BTreeMap<ProjectDeviceId, ProjectProduct>,
    keys: Option<&'a dyn KeyMaterialSource>,
    keyring: Option<&'a Keyring>,
    master_data: Option<&'a ProjectMasterData>,
    unavailable: Option<&'a UnavailableProducts>,
}

impl<'a> ProjectPlanner<'a> {
    /// Plan `project` with its loaded `products` and nothing else: no durable
    /// state, no project keys, no imported keyring, and only Master Data bound
    /// into the product packages. Add each source that exists.
    ///
    /// ```
    /// # use std::collections::BTreeMap;
    /// # use zweidraehte_commissioning::{ProjectPlanner, ProjectProduct};
    /// # use zweidraehte_client::security::Keyring;
    /// # use zweidraehte_project::{AuthoredProject, KeyMaterialSource, MutableProjectState, ProjectDeviceId};
    /// fn installation_planner<'a>(
    ///     project: &'a AuthoredProject,
    ///     products: &'a BTreeMap<ProjectDeviceId, ProjectProduct>,
    ///     state: &'a MutableProjectState,
    ///     project_keys: &'a dyn KeyMaterialSource,
    ///     ets_keyring: &'a Keyring,
    /// ) -> ProjectPlanner<'a> {
    ///     ProjectPlanner::new(project, products).with_state(state).with_keys(project_keys).with_keyring(ets_keyring)
    /// }
    /// ```
    pub fn new(project: &'a AuthoredProject, products: &'a BTreeMap<ProjectDeviceId, ProjectProduct>) -> Self {
        Self { project, state: None, products, keys: None, keyring: None, master_data: None, unavailable: None }
    }

    /// The planner for a project store's durable state and keys, as every
    /// store-backed input acquisition builds it.
    pub(crate) fn for_store(
        project: &'a AuthoredProject,
        store: &'a zweidraehte_project::ProjectStore,
        products: &'a BTreeMap<ProjectDeviceId, ProjectProduct>,
        keyring: Option<&'a Keyring>,
    ) -> Self {
        Self {
            state: store.state(),
            keys: store.keys().map(|keys| keys as &dyn KeyMaterialSource),
            keyring,
            ..Self::new(project, products)
        }
    }

    /// Durable programming state: deployments and observed sequence numbers.
    pub fn with_state(mut self, state: &'a MutableProjectState) -> Self {
        self.state = Some(state);
        self
    }

    /// The project's own key store.
    pub fn with_keys(mut self, keys: &'a dyn KeyMaterialSource) -> Self {
        self.keys = Some(keys);
        self
    }

    /// An imported ETS keyring, consulted after the project's own keys.
    pub fn with_keyring(mut self, keyring: &'a Keyring) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Compile unbound products against this selected installation document.
    /// Without it, only products whose package bound Master Data are usable.
    pub fn with_master_data(mut self, master_data: &'a ProjectMasterData) -> Self {
        self.master_data = Some(master_data);
        self
    }

    /// Why some of the products are missing, for the devices that need them.
    pub(crate) fn with_unavailable(mut self, unavailable: &'a UnavailableProducts) -> Self {
        self.unavailable = Some(unavailable);
        self
    }
}

impl ProjectPlanner<'_> {
    pub fn programming_statuses(&self) -> Result<BTreeMap<ProjectDeviceId, DeviceProgrammingStatus>> {
        Ok(self.programming_view()?.statuses)
    }

    pub fn programming_view(&self) -> Result<ProgrammingView> {
        let devices =
            self.project.devices.values().filter(|device| device.active).map(|device| device.id.clone()).collect();
        self.programming_view_for(&devices)
    }

    pub fn programming_view_for(&self, devices: &BTreeSet<ProjectDeviceId>) -> Result<ProgrammingView> {
        let task = ProjectTask::Update;
        let scope =
            product_scope(self.project, &devices.iter().cloned().collect::<Vec<_>>(), BatchSelection::Selected, task);
        let Evaluation { devices: mut evaluated, mut failed } = self.evaluate(&scope, task)?;
        evaluated.retain(|id, _| devices.contains(id));
        failed.retain(|id, _| devices.contains(id));

        let mut view = ProgrammingView::from_evaluated(self.project, &evaluated, &[]);

        for (id, error) in failed {
            let device = &self.project.devices[&id];
            // Without an address there is nothing that could be loaded.
            let status = device.address.map_or_else(DeviceProgrammingStatus::default, |address| {
                build::unbuildable_status(id.as_str(), self.state, address)
            });

            if device.is_on_bus() {
                view.impact.affected.insert(id.clone(), status);
            }
            view.statuses.insert(id.clone(), status);
            view.unbuildable.insert(id, error_message(&error));
        }

        Ok(view)
    }

    /// Plan `task` for the selected devices without expanding the physical
    /// target set. Only tasks that load application data lower group
    /// tables and SIATs; address assignment and unload stay independent of
    /// unrelated project security data.
    pub fn plan(
        &self,
        selected: &[ProjectDeviceId],
        selection: BatchSelection,
        task: ProjectTask,
    ) -> Result<ProgrammingBatchPlan> {
        let project = self.project;

        for id in selected {
            if !project.devices.contains_key(id) {
                return Err(Error::UnknownDevice(id.clone()));
            }
        }

        // Product parsing follows the same scope as the physical operation.
        // Secure application downloads retain the peer closure whose product
        // defaults are required for SIAT; unrelated active products must not
        // veto or delay a named operation.
        let included = product_scope(project, selected, selection, task);
        let mut evaluated = self.evaluate(&included, task)?.complete()?;

        let selected = match selection {
            BatchSelection::All => project
                .devices
                .values()
                .filter(|device| device.is_on_bus())
                .map(|device| device.id.clone())
                .collect::<Vec<_>>(),
            BatchSelection::AllStale => {
                evaluated.iter().filter(|(_, device)| !device.status.is_complete()).map(|(id, _)| id.clone()).collect()
            }
            BatchSelection::Selected => selected.to_vec(),
        };

        let impact = ProgrammingView::from_evaluated(project, &evaluated, &selected).impact;

        let mut devices = Vec::with_capacity(selected.len());
        for id in selected.iter().collect::<BTreeSet<_>>() {
            let device = evaluated.remove(id).expect("selected device was evaluated");

            if task.loads_application() {
                reject_deployed_group_key_change(self.state, device.device.key_material())?;
            }

            devices.push(device);
        }

        Ok(ProgrammingBatchPlan { impact, devices, policy: ProgrammingPolicy::default() })
    }
}

struct EmptyKeyMaterialSource;

impl KeyMaterialSource for EmptyKeyMaterialSource {
    fn list(&self) -> core::result::Result<Vec<KeyMetadata>, KeyStoreError> {
        Ok(Vec::new())
    }

    fn read(&self, _id: &KeyId, _epoch: Option<KeyEpoch>) -> core::result::Result<Option<KeyRecord>, KeyStoreError> {
        Ok(None)
    }

    fn retired_tool_keys(&self, _device: &str) -> core::result::Result<Vec<KeyRecord>, KeyStoreError> {
        Ok(Vec::new())
    }
}

/// The devices of one project snapshot, each evaluated or with the reason why
/// it could not be.
struct Evaluation {
    devices: BTreeMap<ProjectDeviceId, PlannedProjectDevice>,
    failed: BTreeMap<ProjectDeviceId, Error>,
}

impl Evaluation {
    /// All devices, or the first reason. Nothing is programmed while a device
    /// that belongs to the operation is not understood.
    fn complete(self) -> Result<BTreeMap<ProjectDeviceId, PlannedProjectDevice>> {
        // A device that depends on another one only names it.
        let failure = self.failed.into_values().min_by_key(|error| matches!(error, Error::DependsOnProduct { .. }));

        failure.map_or(Ok(self.devices), Err)
    }
}

impl ProjectPlanner<'_> {
    /// Evaluate a single project snapshot. Status views borrow the result. A
    /// programming batch takes its selected devices, including the credentials and
    /// topology used for its preview.
    ///
    /// What a device lacks for itself, such as a group key, is its own failure.
    /// A product that is missing or cannot be evaluated is also one of the
    /// devices whose tables are derived from it: those that share a secured net
    /// or an open medium's domain with it, as [`product_scope`] has them.
    /// Without it their tables would come out wrong and not unknown.
    fn evaluate(&self, included: &BTreeSet<ProjectDeviceId>, task: ProjectTask) -> Result<Evaluation> {
        let Self { project, state, products, keys, keyring, master_data, unavailable } = *self;
        project.validate_download().map_err(|error| {
            Error::InvalidProject(ErrorDetail::new(
                error.diagnostics().iter().map(|diagnostic| diagnostic.message.as_str()).collect::<Vec<_>>().join("; "),
            ))
        })?;

        // The devices of the RF domains are read once for every device
        // told of them, and only where one is loaded at all.
        let on_rf = |id: &ProjectDeviceId| {
            project.devices.get(id).is_some_and(|device| device.medium == Some(zweidraehte_project::Medium::Rf))
        };

        let (rf_domains, unread) =
            if included.iter().any(on_rf) { rf_domain::RfDomains::of(project, products) } else { Default::default() };

        let mut resolved = BTreeMap::new();
        let mut addresses = BTreeMap::new();
        let mut failed = BTreeMap::new();
        // The devices of which it is not known what others need of them.
        let mut unevaluated: BTreeMap<_, _> = unread.into_iter().filter(|(id, _)| included.contains(id)).collect();
        for id in included {
            let Some(address) = project.devices[id].address else {
                failed.insert(id.clone(), Error::NoAddress(id.clone()));
                continue;
            };
            addresses.insert(id.clone(), address);
            if unevaluated.contains_key(id) {
                continue;
            }

            let device = &project.devices[id];
            let evaluated = match products.get(id) {
                Some(product) => {
                    let repeater = PlacedDevice::new(project, device).pl_repeater_in_domain(products);
                    product.evaluate(project, device, repeater, &rf_domains)
                }
                None => Err(match unavailable.and_then(|unavailable| unavailable.get(id)) {
                    Some(reason) => {
                        Error::ProductUnavailable { device: id.clone(), reason: ErrorDetail::new(reason.as_str()) }
                    }
                    None => Error::MissingProduct(id.clone()),
                }),
            };
            match evaluated {
                Ok(mut evaluated) => {
                    evaluated.warnings.extend(rf_domains.slot_findings(id));
                    resolved.insert(id.clone(), evaluated);
                }
                Err(error) => _ = unevaluated.insert(id.clone(), error),
            }
        }

        // The relation goes both ways, so who depends on a device is in the
        // scope of that device. One that is not on the bus sends nothing.
        let mut dependent = BTreeMap::new();
        for other in unevaluated.keys().filter(|id| project.devices[*id].is_on_bus()) {
            let scope = product_scope(project, std::slice::from_ref(other), BatchSelection::Selected, task);
            for id in scope.into_iter().filter(|id| resolved.contains_key(id)) {
                dependent.entry(id).or_insert_with(|| other.clone());
            }
        }
        failed.extend(unevaluated);

        let empty = EmptyKeyMaterialSource;

        if resolved.is_empty() {
            return Ok(Evaluation { devices: BTreeMap::new(), failed });
        }

        let keys = keys.unwrap_or(&empty);
        let resolver = KeyResolver::new(keys).with_keyring(keyring);

        // Evaluation is pure with respect to Master Data acquisition. Packaged
        // documents remain usable without an installation document.
        let bound_only = ProjectMasterData::default();
        let master_data = master_data.unwrap_or(&bound_only);

        let includes_application = task.needs_application();
        let senders = includes_application.then(|| derive_senders(project, &resolved, state));

        let evaluate_device = |id: ProjectDeviceId, lowered: EvaluatedProjectDevice| -> Result<PlannedProjectDevice> {
            let authored = &project.devices[&id];
            let address = addresses[&id];
            let placed = PlacedDevice::new(project, authored);

            let document = master_data.for_product(lowered.resolved.product())?;
            let serial_addressing = SerialAddressingSupport::for_product(lowered.resolved.product(), &document);
            let supports_data_secure = lowered.resolved.product().supports_data_secure();

            // Management-only operations need credentials, not unrelated group keys.
            let resolved = lowered.resolved;
            let management = (!includes_application).then(|| resolved.without_group_communication());
            let mut keys = resolver.material(
                management.as_ref().unwrap_or(&resolved),
                &id,
                &lowered.net_ids,
                &[],
                authored.data_secure.is_enabled(),
            )?;
            let secured_addresses = keys
                .secured_groups()
                .iter()
                .filter(|(_, protection)| **protection != GroupObjectProtection::Plain)
                .map(|(address, _)| *address)
                .collect();
            let siat = senders
                .as_ref()
                .map_or_else(Vec::new, |senders| placed.derive_siat(senders, state, &secured_addresses));

            if let Some(security) = keys.application_security_mut() {
                let mut rows: BTreeMap<_, _> = security.siat().iter().copied().collect();

                for inactive in project.devices.values().filter(|device| !device.active) {
                    inactive.address.map(|address| rows.remove(&address));
                }

                for (address, last_valid) in siat {
                    rows.entry(address).and_modify(|old| *old = (*old).max(last_valid)).or_insert(last_valid);
                }

                placed.merge_retained_siat(&mut rows, state);
                security.replace_siat(rows.into_iter().collect());
            }

            if includes_application {
                keys::validate_application_security(&resolved, keys.application_security())?;

                if let Some(security) = keys.application_security() {
                    let peers = secure_peers(project, security.siat(), resolver, state)?;
                    keys = keys.with_secure_peers(peers);
                }
            }

            let device = resolved.into_keyed(keys).bind_master_data(document)?;
            let access_key = resolver.access_key(&id)?;
            let record = state.and_then(|state| state.programming(id.as_str())).cloned();
            let association_entry_size = state.and_then(|state| state.association_entry_size(id.as_str()));

            // A width the device did not say is assumed: the user's choice,
            // else the narrow rows the builder takes without one.
            let said = state.and_then(|state| state.said_association_entry_size(id.as_str()));
            let assumed_association_entry_size =
                (includes_application && said.is_none() && build::entry_width_varies(&device))
                    .then(|| association_entry_size.unwrap_or(build::ASSUMED_ASSOCIATION_ENTRY_SIZE));

            // The builds of an imported record were made without asking the
            // device. What is learned of its width later says nothing against
            // them, so they are compared as they were made.
            let is_imported = record.as_ref().is_some_and(|record| record.is_imported);
            let digest_entry_size = association_entry_size.filter(|_| !is_imported);

            let (digests, unbuildable) = if includes_application {
                match build::part_digests(&device, digest_entry_size) {
                    Ok(digests) => (digests, None),
                    Err(error) => (BTreeMap::new(), Some(error.to_string())),
                }
            } else {
                (BTreeMap::new(), None)
            };

            let mut status = match unbuildable {
                Some(_) => build::unbuildable_status(id.as_str(), state, address),
                None => build::status(id.as_str(), state, address, &digests),
            };

            // The tool key is in no build: a load writes it while it sets up the
            // security of the device, whatever else it loads. A device with
            // another one than the project's counts as one with other group
            // keys, which is the least that a load of the changes then takes.
            if holds_replaced_tool_key(device.key_material(), record.as_ref()) {
                status.group_communication = false;
            }

            let options = match task {
                ProjectTask::Update => build::update_options(status),
                // Loading more than the address leaves out a current address.
                ProjectTask::Load(options)
                    if status.individual_address && options != DownloadOptions::INDIVIDUAL_ADDRESS =>
                {
                    options.without(DownloadOptions::NETWORK_CONFIGURATION)
                }
                ProjectTask::Load(options) | ProjectTask::Unload(options) => options,
                // A restart loads and unloads no part, and neither does
                // switching the programming mode or asking a device what it
                // holds.
                ProjectTask::Reset | ProjectTask::ProgrammingMode(_) | ProjectTask::Info | ProjectTask::Read => {
                    DownloadOptions::from_bits(0)
                }
                // A comparison is of the application, all of it.
                ProjectTask::Compare | ProjectTask::CompareAll => DownloadOptions::APPLICATION,
            };

            Ok(PlannedProjectDevice {
                id,
                device,
                task,
                options,
                programming_button: false,
                current_address: None,
                serial_addressing,
                supports_data_secure,
                data_secure_enabled: authored.data_secure.is_enabled(),
                access_key,
                digests,
                unbuildable,
                status,
                record,
                association_entry_size,
                digest_entry_size,
                assumed_association_entry_size,
                warnings: lowered.warnings,
            })
        };

        let mut devices = BTreeMap::new();
        for (id, lowered) in resolved {
            // It stays a sender for those that do not depend on the other one.
            if let Some(other) = dependent.remove(&id) {
                failed.insert(id.clone(), Error::DependsOnProduct { device: id, other });
                continue;
            }

            match evaluate_device(id.clone(), lowered) {
                Ok(device) => {
                    devices.insert(id, device);
                }
                Err(error) => {
                    failed.insert(id, error);
                }
            }
        }

        Ok(Evaluation { devices, failed })
    }
}

impl ProgrammingView {
    fn from_evaluated(
        project: &AuthoredProject,
        devices: &BTreeMap<ProjectDeviceId, PlannedProjectDevice>,
        selected: &[ProjectDeviceId],
    ) -> Self {
        let statuses = devices.iter().map(|(id, device)| (id.clone(), device.status)).collect();
        let unbuildable = devices
            .iter()
            .filter_map(|(id, device)| device.unbuildable.clone().map(|reason| (id.clone(), reason)))
            .collect();
        let assumed_association_entry_sizes = devices
            .iter()
            .filter_map(|(id, device)| device.assumed_association_entry_size.map(|size| (id.clone(), size)))
            .collect();
        let selected = selected.iter().cloned().collect::<BTreeSet<_>>();
        let affected = devices
            .iter()
            .filter(|(id, device)| {
                selected.contains(*id) || (project.devices[*id].active && !device.status.is_complete())
            })
            .map(|(id, device)| (id.clone(), device.status))
            .collect();

        Self {
            statuses,
            unbuildable,
            assumed_association_entry_sizes,
            impact: ProgrammingImpact { selected, affected },
        }
    }
}

/// The builder's download of one project device; see
/// [`MaterializedDevice::download_build`].
#[derive(Debug)]
pub struct DownloadBuild {
    /// The records the builder read. Their program segments locate the
    /// product's parameters in the image.
    pub device: zweidraehte_download::provider::Device,
    /// The mask the build targets, such as `MV-07B0`.
    pub mask_id: String,
    pub build: zweidraehte_download::Build,
    /// The group communication and security tables in the image.
    pub tables: Vec<PlacedTable>,
    /// For each control of the procedure, the octets of the image it writes.
    pub transfers: Vec<Option<ImageRange>>,
}

/// What each kind of download would do to one project device; see
/// [`ProgrammingInputs::device_builds`].
#[derive(Debug)]
pub struct DeviceBuilds {
    /// The stored parameters of the product with their places.
    pub parameters: Vec<ParameterLocation>,
    /// A part that has nothing to load is left out.
    pub parts: Vec<(LoadedPart, std::result::Result<PlannedDownload, DownloadBuildError>)>,
}

/// The download of one part of a device, and how it would go on the bus.
#[derive(Debug)]
pub struct PlannedDownload {
    pub download: DownloadBuild,
    /// The management services of the procedure, as an assumed device takes
    /// them.
    pub rehearsal: Rehearsal,
}

/// Why [`MaterializedDevice::download_build`] built nothing.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DownloadBuildError {
    #[error("the product has no bound Master Data")]
    MissingMasterData,
    #[error(transparent)]
    Provider(#[from] zweidraehte_download::ProviderError),
    #[error(transparent)]
    Profile(#[from] zweidraehte_download::ProfileError),
    #[error(transparent)]
    Build(#[from] zweidraehte_download::BuildError),
}

impl MaterializedDevice {
    /// Build the full download of project device `id` offline, as the
    /// download builder makes it. A System B association table row width
    /// comes from the device's programming record; without it such a build
    /// fails as unsupported.
    pub fn download_build(
        &self,
        id: &ProjectDeviceId,
        state: Option<&MutableProjectState>,
    ) -> std::result::Result<DownloadBuild, DownloadBuildError> {
        build::build(
            self,
            state.and_then(|state| state.association_entry_size(id.as_str())),
            DownloadOptions::APPLICATION,
        )
    }
}

fn credential_commitments(material: &ResolvedKeyMaterial) -> Vec<CredentialCommitment> {
    let mut credentials: Vec<_> =
        material.provenance().iter().filter_map(CredentialCommitment::from_metadata).collect();
    credentials.sort_by(|a, b| a.id.cmp(&b.id));

    // Matching project and keyring sources can corroborate one credential.
    credentials.dedup();

    credentials
}

/// Whether the record says that a device which is to be secured was left with
/// another tool key than the project has for it.
fn holds_replaced_tool_key(material: &ResolvedKeyMaterial, record: Option<&DeviceProgrammingRecord>) -> bool {
    let is_secured = material.application_security().is_some() || material.ip_secure().is_some();
    let Some(LoadedKeyRecord::Key { fingerprint }) = record.map(|record| record.loaded_key) else { return false };

    is_secured && material.tool_key().is_some_and(|key| SecretBytes::from(*key).fingerprint() != fingerprint)
}

/// The managed project devices among a target's SIAT rows whose sequence
/// number is unknown (0), with the tool key that synchronises them. The load
/// task reads each one's current sending sequence number; a row whose
/// sender is unmanaged, inactive or without a tool key keeps 0.
fn secure_peers(
    project: &AuthoredProject,
    siat: &[(zweidraehte_proto::address::IndividualAddress, u64)],
    resolver: KeyResolver<'_>,
    state: Option<&MutableProjectState>,
) -> Result<Vec<SecurePeer>> {
    let mut peers = Vec::new();
    for (address, _) in siat.iter().filter(|(_, last_valid)| *last_valid == 0) {
        let Some(sender) = project.devices.values().find(|device| device.active && device.address == Some(*address))
        else {
            continue;
        };

        let (material, _) = resolver.management_keys(sender.serial, *address, &sender.id)?;

        let record = state.and_then(|state| state.programming(sender.id.as_str()));
        let loaded_key = record.map(|record| record.loaded_key).unwrap_or_default();
        let Some(tool_key) = material.held_tool_key(loaded_key) else { continue };

        peers.push(SecurePeer {
            address: *address,
            tool_key: SecretBytes::from(*tool_key),
            serial_number: material.serial_number(),
        });
    }

    Ok(peers)
}

fn derive_senders(
    project: &AuthoredProject,
    lowered: &BTreeMap<ProjectDeviceId, EvaluatedProjectDevice>,
    state: Option<&MutableProjectState>,
) -> BTreeMap<NetId, BTreeMap<zweidraehte_proto::address::IndividualAddress, u64>> {
    let mut senders: BTreeMap<NetId, BTreeMap<_, u64>> = BTreeMap::new();

    for (id, device) in lowered {
        let authored = &project.devices[id];
        let Some(address) = authored.address.filter(|_| authored.active) else { continue };

        // A device whose record says its application is not loaded (it was
        // unloaded, or its load failed) sends nothing secure, so it must not
        // remain a sender merely because the authored topology still
        // describes the desired application. Fresh devices have no record
        // and remain in the desired installation, so programming order does
        // not change the eventual SIAT.
        if !application_may_send(id, state) {
            continue;
        }

        let flags: BTreeMap<_, _> =
            device.resolved.com_objects().iter().map(|object| (object.number, object.flags)).collect();

        for object in authored.objects.values() {
            let Some(flags) = flags.get(&object.com_object) else { continue };

            if !flags.communication_enable()
                || !(flags.transmission_enable() || flags.read_enable() || flags.read_on_init())
            {
                continue;
            }

            let Some(primary) =
                object.memberships.iter().find(|membership| membership.role == ProjectMembershipRole::Primary)
            else {
                continue;
            };

            let last_valid = authored
                .serial
                .and_then(|serial| {
                    let serial = format_serial(&serial);
                    state
                        .and_then(|state| state.devices.get(&serial))
                        .map(|observation| observation.outgoing_next.saturating_sub(1))
                })
                .unwrap_or(0);
            senders.entry(primary.net.clone()).or_default().insert(address, last_valid);
        }
    }

    for sender in project.external_senders.values() {
        let identity = zweidraehte_project::SenderIdentity::UnmanagedAddress(sender.address.to_string());
        let last_valid = state.and_then(|state| state.sender_floors.get(&identity)).copied().unwrap_or(0);

        for net in &sender.nets {
            senders.entry(net.clone()).or_default().insert(sender.address, last_valid);
        }
    }

    senders
}

/// Whether a device's record allows it to send secure group telegrams: it
/// has none yet, or its application is loaded. An imported record counts as
/// none here: a device that was not loaded before the import is still to be
/// loaded for the first time, and was not unloaded.
fn application_may_send(id: &ProjectDeviceId, state: Option<&MutableProjectState>) -> bool {
    state
        .and_then(|state| state.programming(id.as_str()))
        .is_none_or(|record| record.application_program_loaded || record.is_imported)
}

impl PlacedDevice<'_> {
    fn derive_siat(
        &self,
        senders: &BTreeMap<NetId, BTreeMap<zweidraehte_proto::address::IndividualAddress, u64>>,
        _state: Option<&MutableProjectState>,
        secured_addresses: &BTreeSet<GroupAddress>,
    ) -> Vec<(zweidraehte_proto::address::IndividualAddress, u64)> {
        let Self { project, device: target } = *self;
        let target_nets: BTreeSet<_> = target
            .objects
            .values()
            .flat_map(|object| object.memberships.iter().map(|membership| membership.net.clone()))
            .filter(|id| project.nets.get(id).is_some_and(|net| secured_addresses.contains(&net.address)))
            .collect();

        let mut rows: BTreeMap<zweidraehte_proto::address::IndividualAddress, u64> = BTreeMap::new();

        for net in target_nets {
            if let Some(net_senders) = senders.get(&net) {
                for (&address, &last_valid) in net_senders {
                    rows.entry(address).and_modify(|old| *old = (*old).max(last_valid)).or_insert(last_valid);
                }
            }
        }

        target.address.map(|address| rows.remove(&address));
        rows.into_iter().collect()
    }

    /// A previous live read may know a higher replay floor than topology or an
    /// imported keyring. Only rows which are still required may inherit that
    /// value: Security IO downloads replace the complete SIAT, so carrying an
    /// obsolete observation forward would silently keep a removed trust edge.
    fn merge_retained_siat(
        &self,
        rows: &mut BTreeMap<zweidraehte_proto::address::IndividualAddress, u64>,
        state: Option<&MutableProjectState>,
    ) {
        let Self { project, device: target } = *self;

        let Some(serial) = target.serial else { return };

        let serial = format_serial(&serial);

        let Some(observed) = state.and_then(|state| state.devices.get(&serial)) else { return };

        for (identity, &last_valid) in &observed.siat_last_valid {
            let address = match identity {
                zweidraehte_project::SenderIdentity::ManagedSerial(serial) => project
                    .devices
                    .values()
                    .find(|device| device.serial.as_ref().is_some_and(|candidate| format_serial(candidate) == *serial))
                    .and_then(|device| device.address),
                zweidraehte_project::SenderIdentity::UnmanagedAddress(address) => address.parse().ok(),
            };

            if let Some(address) = address
                && let Some(current) = rows.get_mut(&address)
            {
                *current = (*current).max(last_valid);
            }
        }
    }
}

/// Refuse to load a group key that differs from the one a device holds for
/// the same net: key rotation is not implemented.
fn reject_deployed_group_key_change(state: Option<&MutableProjectState>, material: &ResolvedKeyMaterial) -> Result<()> {
    let Some(state) = state else { return Ok(()) };

    for current in credential_commitments(material).iter().filter(|current| current.id.kind == KeyKind::GroupKey) {
        let changed = state
            .programming
            .values()
            .any(|record| record.loaded_credentials.iter().any(|old| old.id == current.id && old != current));
        if changed {
            let KeyScope::Group(net) = &current.id.scope else { continue };

            return Err(Error::Unsupported(ErrorDetail::new(format!(
                "active deployed group key for net `{net}` changed; key rotation is not implemented"
            ))));
        }
    }

    Ok(())
}

#[cfg(test)]
mod secure_peer;
#[cfg(test)]
mod tests;

pub(crate) mod persistence;
mod product;
mod rf_domain;
pub use rf_domain::{allocate_rf_ack_slots, allocate_rf_ack_slots_in_source};
mod sequence;
mod session;

pub use product::{DptConflict, EvaluatedProjectDevice, PlacedDevice, ProjectProduct, check_dpt, dpt_bits};
pub use sequence::ProjectSeqStore;
pub(crate) use session::ProjectProgrammingInputs;
pub use session::{
    PreparedProjectSecurity, ProjectBatchFailure, ProjectBatchReport, ProjectCommissioningSession, ProjectDeviceReport,
    ReadParameter,
};
