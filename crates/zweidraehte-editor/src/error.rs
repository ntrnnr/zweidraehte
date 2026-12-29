//! What can go wrong while a project is edited.

use std::path::PathBuf;

use thiserror::Error;
use zweidraehte_client::cli::SecurityArgsError;
use zweidraehte_ets_files::MasterDataError;
use zweidraehte_ets_files::archive::{EtsProjectError, PackageStoreError, ProjectExportError};
use zweidraehte_ets_files::installation::InstallationError;
use zweidraehte_ets_files::keyring::KnxKeysError;
use zweidraehte_ets_files::product::ProductError;
use zweidraehte_ets_files::runtime::baggage::BaggageError;
use zweidraehte_ets_files::runtime::configuration::ConfigurationError;
use zweidraehte_project::{
    Diagnostic, KeyStoreError, Medium, ParseError, ProjectDeviceId, ProjectKeyringError, ProjectStoreError,
    RenderError, SegmentRef, ValidationError, format_serial,
};

pub type Result<T> = core::result::Result<T, Error>;

/// Why an edit, a save or the preparation of a product failed.
///
/// An edit that fails changes nothing.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the project has no device `{0}`")]
    UnknownDevice(ProjectDeviceId),

    #[error("the device `{0}` is not open")]
    DeviceNotOpen(ProjectDeviceId),

    #[error("the project already has a device `{0}`")]
    DeviceExists(ProjectDeviceId),

    #[error("the project has no line {0}.{1}")]
    UnknownLine(u8, u8),

    #[error("the project has no segment {0}")]
    UnknownSegment(SegmentRef),

    /// The parameter holds raw bytes, which the project's source cannot
    /// write.
    #[error("parameter `{0}` holds raw bytes, which cannot be stored in the project")]
    RawBytes(String),

    #[error("CatalogItem {item:?} is not instantiable: registration {registration}")]
    NotInstantiable { item: String, registration: String },

    /// The product's hardware does not declare the medium of the line or
    /// segment the device is on.
    #[error(
        "CatalogItem {item:?} declares H2P MediumTypes={declared:?}, which is incompatible with the authored {medium:?} line ({required})"
    )]
    MediumMismatch { item: String, declared: String, medium: Medium, required: &'static str },

    /// The device could not be programmed with the link.
    #[error("object {object} of `{device}` has a different data type than the group address ({data_type})")]
    DataTypeMismatch { device: ProjectDeviceId, object: u16, data_type: String },

    #[error("{device}: {error}")]
    Device { device: ProjectDeviceId, error: Box<Error> },

    #[error("project keys are not initialized")]
    KeysNotInitialized,

    #[error("the project has unsaved edits")]
    UnsavedEdits,

    #[error("cannot write {}: {source}", path.display())]
    Write { path: PathBuf, source: std::io::Error },

    #[error("cannot read {}: {source}", path.display())]
    Read { path: PathBuf, source: std::io::Error },

    /// The device certificate names another device than the project does.
    #[error("FDSK serial {} disagrees with project serial {}", format_serial(.embedded), format_serial(.configured))]
    SerialMismatch { embedded: [u8; 6], configured: [u8; 6] },

    /// The project is saved; what was stored of its deleted devices is
    /// still there.
    #[error("the project was saved, but the unused keys could not be deleted: {0}")]
    Forget(ProjectStoreError),

    /// The saved project belongs to the operation while it runs.
    #[error("the project cannot be saved while an operation is using it")]
    OperationRunning,

    #[error("the project source has no filesystem path for its package store")]
    NoPackageStore,

    #[error("its product {0} is missing from the file")]
    ProductNotInFile(String),

    #[error(transparent)]
    EtsProject(#[from] EtsProjectError),

    #[error(transparent)]
    EtsExport(#[from] ProjectExportError),

    /// What was kept of the documents of ETS is no such document.
    #[error(transparent)]
    EtsDocument(#[from] InstallationError),

    #[error("the file contains no installation{}", .0.map(|number| format!(" with the number {number}")).unwrap_or_default())]
    NoInstallation(Option<u8>),

    /// A new project, also one that is imported, does not add to another.
    #[error("{} already contains a project", .0.display())]
    ProjectExists(PathBuf),

    #[error(transparent)]
    Render(#[from] RenderError),

    #[error(transparent)]
    Parse(#[from] ParseError),

    /// The edited project would not be one a device can be loaded from.
    #[error("{}", joined(.0))]
    Validation(Vec<Diagnostic>),

    #[error(transparent)]
    Store(#[from] ProjectStoreError),

    #[error(transparent)]
    Keys(#[from] KeyStoreError),

    #[error(transparent)]
    Keyring(#[from] SecurityArgsError),

    #[error(transparent)]
    KeyringFile(#[from] KnxKeysError),

    #[error(transparent)]
    ProjectKeyring(#[from] ProjectKeyringError),

    #[error(transparent)]
    Commissioning(#[from] zweidraehte_commissioning::Error),

    #[error(transparent)]
    Package(#[from] PackageStoreError),

    #[error(transparent)]
    Product(#[from] ProductError),

    #[error(transparent)]
    Baggage(#[from] BaggageError),

    #[error(transparent)]
    MasterData(#[from] MasterDataError),

    #[error(transparent)]
    Configuration(#[from] ConfigurationError),
}

impl From<ValidationError> for Error {
    fn from(error: ValidationError) -> Self {
        Self::Validation(error.diagnostics().to_vec())
    }
}

fn joined(diagnostics: &[Diagnostic]) -> String {
    diagnostics.iter().map(|diagnostic| diagnostic.message.as_str()).collect::<Vec<_>>().join("; ")
}
