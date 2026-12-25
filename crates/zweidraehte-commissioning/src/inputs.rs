//! Shared acquisition for read-only inspection and explicit programming setup.

use super::ProjectTask;
use super::product::{ProductCache, UnavailableProducts};
use super::revision::FileRevision;
use super::{
    BatchSelection, ProgrammingBatchPlan, ProjectCommissioningSession, ProjectMasterData, ProjectPlanner,
    ProjectProduct, ProjectProgramming, ProjectProgrammingInputs,
};
use crate::error::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use zweidraehte_client::security::Keyring;
use zweidraehte_ets_files::master_data::MasterDataInstallation;
use zweidraehte_project::{AuthoredProject, NetId, ProjectDeviceId, ProjectStore};

/// Explicit file sources. A fallback catalog cannot replace a package's own
/// Master Data; keyring passwords and interaction belong to the caller.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct ProjectInputSources<'a> {
    pub master_data: Option<&'a Path>,
    /// Name the file read by the keyring loader so changes invalidate setup.
    pub keyring_path: Option<&'a Path>,
}

/// Selection and task, independent of frontend shortcut names.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ProjectInputRequest<'a> {
    pub selected: &'a [ProjectDeviceId],
    pub selection: BatchSelection,
    pub task: ProjectTask,
    pub sources: ProjectInputSources<'a>,
}

impl<'a> ProjectInputRequest<'a> {
    /// A request without explicit Master Data or keyring files.
    pub fn new(selected: &'a [ProjectDeviceId], selection: BatchSelection, task: ProjectTask) -> Self {
        Self { selected, selection, task, sources: ProjectInputSources::default() }
    }
}

/// Setup needs contain identities, never credential bytes. Missing credentials
/// stop planning with a typed error; initialization, generated keys and physical
/// target acquisition can also be inspected before starting an operation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectSetupRequirement {
    #[error("project keys and state are not initialized")]
    InitializeProject,
    #[error("project keys/state require explicit recovery before programming")]
    RecoverProject,
    #[error("the serial number of Data Secure device `{device}` is unknown")]
    DeviceSerial { device: ProjectDeviceId },
    #[error("secure programming of `{device}` requires a tool key or FDSK")]
    ManagementCredential { device: ProjectDeviceId },
    #[error("net `{net}` requires secure group traffic but has no active group key")]
    GroupKey { net: NetId },
    #[error("IP Secure routing for `{device}` needs an active backbone key")]
    BackboneKey { device: ProjectDeviceId },
    #[error("IP Secure configuration for `{device}` needs a Device Authentication Code")]
    DeviceAuthenticationCode { device: ProjectDeviceId },
    #[error("IP Secure configuration for `{device}` needs the password hash for user {user}")]
    IpPasswordHash { device: ProjectDeviceId, user: std::num::NonZeroU8 },
    #[error("device `{device}` needs a generated Tool Key before bus access")]
    GenerateToolKey { device: ProjectDeviceId },
    #[error("device `{device}` requires physical programming mode or an explicit current address")]
    PhysicalTarget { device: ProjectDeviceId },
}

/// One immutable set of product documents and their selected Master Data.
#[derive(Debug)]
pub(super) struct ProductInputs {
    pub products: BTreeMap<ProjectDeviceId, ProjectProduct>,
    /// The devices in scope without a product, with
    /// [`ProductAcquisition::Available`].
    pub unavailable: UnavailableProducts,
    pub master_data: ProjectMasterData,
}

/// The devices whose products a request needs, and what becomes of it where
/// one of them does not load.
#[derive(Clone, Copy)]
pub(super) enum ProductAcquisition<'a> {
    /// It fails. Nothing is programmed on half the facts.
    Complete(&'a BTreeSet<ProjectDeviceId>),
    /// It goes on with the others.
    Available(&'a BTreeSet<ProjectDeviceId>),
}

#[derive(Debug, Clone, Default)]
pub(super) struct ProjectResourceCache {
    products: ProductCache,
    /// An explicit installation file as read, by its digest, before any
    /// product offered its package document to it.
    installation: Option<([u8; 32], MasterDataInstallation)>,
}

#[derive(Clone, Copy)]
pub(super) enum CatalogAcquisition {
    Automatic,
    /// Raw management can use a known address without programming metadata.
    SuppliedOnly,
}

impl ProjectResourceCache {
    pub(super) fn load(
        &mut self,
        project: &AuthoredProject,
        wanted: ProductAcquisition<'_>,
        master_data: Option<&Path>,
        acquisition: CatalogAcquisition,
        files: &mut FileRevision,
        progress: impl FnMut(&ProjectDeviceId, usize, usize),
    ) -> Result<ProductInputs> {
        let (mut products, unavailable) = match wanted {
            ProductAcquisition::Complete(scope) => (self.products.load(project, scope, progress)?, BTreeMap::new()),
            ProductAcquisition::Available(scope) => self.products.load_available(project, scope, progress),
        };
        products.extend(self.coupler_products(project, &products));

        // An installation that imported this project has seen every device's
        // package, so the rest of the project offers its packages too. They
        // are read only when the scope compiles against the installation.
        let needs_catalog = products.values().any(|product| product.product().master_data().is_none());
        let others = if needs_catalog { self.other_products(project, &products) } else { Vec::new() };
        let master_data = self.master_data(&products, &others, master_data, acquisition, files)?;

        Ok(ProductInputs { products, unavailable, master_data })
    }

    /// The products of the project's couplers outside `products`.
    ///
    /// The way to a device leads over couplers, and how each is opened for
    /// management depends on its product and its keys. Where the tool is, and
    /// so which couplers are on the way, is known only once the bus is open;
    /// that is why every coupler is read here. One that does not load stops
    /// only an operation whose way leads over it, which then names it.
    fn coupler_products(
        &mut self,
        project: &AuthoredProject,
        products: &BTreeMap<ProjectDeviceId, ProjectProduct>,
    ) -> BTreeMap<ProjectDeviceId, ProjectProduct> {
        let mut couplers = BTreeMap::new();

        for id in project.devices.keys().filter(|id| !products.contains_key(*id)) {
            let router =
                project.segment_of_device(id).and_then(|at| project.segment(at)).and_then(|segment| segment.router);
            if router.as_ref() != Some(id) {
                continue;
            }

            match self.products.load(project, [id], |_, _, _| {}) {
                Ok(product) => couplers.extend(product),
                Err(error) => log::warn!("the product of coupler `{id}` could not be loaded: {error}"),
            }
        }

        couplers
    }

    /// The products of every device in `project` outside `products`, as far
    /// as their packages load. A device whose package does not load can only
    /// fail the operations that compile it.
    fn other_products(
        &mut self,
        project: &AuthoredProject,
        products: &BTreeMap<ProjectDeviceId, ProjectProduct>,
    ) -> Vec<ProjectProduct> {
        project
            .devices
            .keys()
            .filter(|id| !products.contains_key(*id))
            .filter_map(|id| self.products.load(project, [id], |_, _, _| {}).ok())
            .flat_map(BTreeMap::into_values)
            .collect()
    }

    /// Select the Master Data that `products` compile against, with the
    /// packages of `others` from the same project offered as well.
    ///
    /// Only the parsed installation file is reused between calls. Which
    /// document a request compiles against depends on the package documents
    /// offered to it, so they are offered afresh on every call; a reused
    /// cache selects what a fresh one would.
    fn master_data(
        &mut self,
        products: &BTreeMap<ProjectDeviceId, ProjectProduct>,
        others: &[ProjectProduct],
        path: Option<&Path>,
        acquisition: CatalogAcquisition,
        files: &mut FileRevision,
    ) -> Result<ProjectMasterData> {
        // Only products with an explicitly bound catalog leave the
        // installation unused.
        if products.values().all(|product| product.product().master_data().is_some()) {
            return Ok(ProjectMasterData::default());
        }

        let installation = match (path, acquisition) {
            // Watch an explicit installation catalog's bytes before reading.
            (Some(path), _) => {
                let digest = files.watch(path)?;

                match (&self.installation, digest) {
                    (Some((cached, installation)), Some(digest)) if *cached == digest => installation.clone(),
                    _ => {
                        let installation = MasterDataInstallation::load(Some(path))?;
                        self.installation = digest.map(|digest| (digest, installation.clone()));

                        installation
                    }
                }
            }
            (None, CatalogAcquisition::Automatic) => MasterDataInstallation::load(None)?,
            (None, CatalogAcquisition::SuppliedOnly) => return Ok(ProjectMasterData::default()),
        };

        ProjectMasterData::offer(
            installation,
            products.values().map(|product| product.product()),
            others.iter().map(|product| product.product()),
        )
    }
}

/// Owned inputs for one request. Acquisition and planning leave project files
/// untouched and acquire no writer. Automatic Master Data acquisition may fill
/// its external cache. Explicit initialization and session acquisition recheck
/// the captured files under exclusion before allowing a project mutation.
pub struct ProjectOperationInputs {
    store: ProjectStore,
    resources: ProductInputs,
    keyring: Option<Keyring>,
    selected: Vec<ProjectDeviceId>,
    selection: BatchSelection,
    task: ProjectTask,
    scope: BTreeSet<ProjectDeviceId>,
    files: FileRevision,
}

impl std::fmt::Debug for ProjectOperationInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectOperationInputs")
            .field("project", &self.store.project_path())
            .field("selected", &self.selected)
            .field("selection", &self.selection)
            .field("task", &self.task)
            .finish_non_exhaustive()
    }
}

impl ProjectOperationInputs {
    /// Load the selected products and their secure peers without initializing
    /// project state. The caller supplies keyring decryption and its file path.
    /// Changed saved input returns [`Error::OperationInputsChanged`].
    pub fn load(
        store: ProjectStore,
        request: ProjectInputRequest<'_>,
        load_keyring: impl FnOnce() -> Result<Option<Keyring>>,
    ) -> Result<Self> {
        let watched =
            ProjectStore::input_files(store.project_path()).chain(request.sources.keyring_path.map(Path::to_path_buf));
        let ((store, keyring, scope, resources), files) = FileRevision::consistent(
            watched,
            || Error::OperationInputsChanged,
            |files| {
                // The supplied snapshot can predate acquisition. Preserve its
                // intended source, but refresh durable evidence inside the
                // consistency window.
                let current = ProjectStore::open(store.project_path())?;
                if current.authored().source() != store.authored().source() {
                    return Err(Error::OperationInputsChanged);
                }

                let store = current;
                let keyring = load_keyring()?;

                let scope = super::product_scope(store.authored(), request.selected, request.selection, request.task);
                let resources = ProjectResourceCache::default().load(
                    store.authored(),
                    ProductAcquisition::Complete(&scope),
                    request.sources.master_data,
                    CatalogAcquisition::Automatic,
                    files,
                    |_, _, _| {},
                )?;

                Ok((store, keyring, scope, resources))
            },
        )?;

        Ok(Self {
            store,
            resources,
            keyring,
            selected: request.selected.to_vec(),
            selection: request.selection,
            task: request.task,
            scope,
            files,
        })
    }

    pub fn store(&self) -> &ProjectStore {
        &self.store
    }

    pub fn product_scope(&self) -> &BTreeSet<ProjectDeviceId> {
        &self.scope
    }

    pub(crate) fn programming_inputs(&self) -> ProjectProgrammingInputs<'_> {
        ProjectProgrammingInputs {
            products: &self.resources.products,
            master_data: &self.resources.master_data,
            keyring: self.keyring.as_ref(),
        }
    }

    /// Borrow the same inputs for additional inspection. Unlike [`Self::plan`],
    /// the borrowed planner performs no filesystem revision checks.
    pub fn planner(&self) -> ProjectPlanner<'_> {
        ProjectPlanner::for_store(self.store.authored(), &self.store, &self.resources.products, self.keyring.as_ref())
            .with_master_data(&self.resources.master_data)
    }

    /// Evaluate this request and recheck its files before returning the plan.
    pub(crate) fn plan(&self) -> Result<ProgrammingBatchPlan> {
        let plan = self.planner().plan(&self.selected, self.selection, self.task)?;
        self.verify_unchanged()?;

        Ok(plan)
    }

    /// Evaluate this request and bind the plan to these exact inputs, so it
    /// cannot execute against products or keys loaded for another request.
    pub fn into_programming(self) -> Result<ProjectProgramming> {
        let plan = self.plan()?;
        Ok(ProjectProgramming::new(self, plan))
    }

    pub fn state_requirement(&self) -> Option<ProjectSetupRequirement> {
        match (self.store.keys(), self.store.state()) {
            (None, None) => Some(ProjectSetupRequirement::InitializeProject),
            _ if !self.store.secure_state_ready() => Some(ProjectSetupRequirement::RecoverProject),
            _ => None,
        }
    }

    /// Inspect the configured plan, including any explicit target overrides.
    pub(crate) fn requirements(&self, plan: &ProgrammingBatchPlan) -> Vec<ProjectSetupRequirement> {
        let mut requirements: Vec<_> = self.state_requirement().into_iter().collect();

        for device in plan.devices() {
            if device.needs_tool_key_generation() {
                requirements.push(ProjectSetupRequirement::GenerateToolKey { device: device.id().clone() });
            }

            // An address is given by the programming button unless the
            // device's serial number reaches it.
            if device.mutates_address() && device.serial_target().is_none() && device.current_address().is_none() {
                requirements.push(ProjectSetupRequirement::PhysicalTarget { device: device.id().clone() });
            }
        }

        requirements
    }

    /// Explicitly authorize empty-project initialization. Never performed by
    /// loading, planning, or opening a session.
    pub fn initialize(&mut self) -> Result<()> {
        let mut writer = ProjectStore::open(self.store.project_path())?.into_writer()?;
        self.verify_unchanged()?;
        writer.initialize()?;
        self.files.0.extend(FileRevision::capture(ProjectStore::input_files(writer.project_path()))?.0);
        self.store = writer.into_store();
        self.verify_unchanged()
    }

    /// Retain writer exclusion after checking setup and input revisions.
    /// Initialization and recovery remain explicit caller decisions.
    pub(crate) fn begin_session(&self) -> Result<ProjectCommissioningSession> {
        if let Some(requirement) = self.state_requirement() {
            return Err(requirement.into());
        }

        let writer = ProjectStore::open(self.store.project_path())?.into_writer()?;
        self.verify_unchanged()?;
        ProjectCommissioningSession::from_writer(writer)
    }

    pub fn verify_unchanged(&self) -> Result<()> {
        self.files.verify(|| Error::OperationInputsChanged)
    }
}

#[cfg(test)]
mod tests;
