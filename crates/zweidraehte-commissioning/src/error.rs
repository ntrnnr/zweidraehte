//! Project-operation errors, including adaptation from bus and product lowering.

use crate::ErrorDetail;
use zweidraehte_ets_files::archive::ProductLoadError;
use zweidraehte_ets_files::product::ProductError;
use zweidraehte_project::{NetId, ProjectDeviceId};

/// Failure of a project operation.
///
/// Variants that name a device or net carry it as a typed value. The others
/// classify the failure by domain and carry an [`ErrorDetail`] for display:
/// match the variant, never the text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Bus(#[from] zweidraehte_client::bus::BusError),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("project has no device `{0}`")]
    UnknownDevice(ProjectDeviceId),

    #[error("device `{0}` has no individual address yet")]
    NoAddress(ProjectDeviceId),

    #[error("device `{0}` is not in the evaluated plan")]
    NotPlanned(ProjectDeviceId),

    #[error("device `{0}` is planned, but no connection is meant to reach it")]
    NoConnectionPlanned(ProjectDeviceId),

    #[error("no product loaded for `{0}`")]
    MissingProduct(ProjectDeviceId),

    /// The package of `device` is missing or cannot be read.
    #[error("the product of `{device}` could not be loaded: {reason}")]
    ProductUnavailable { device: ProjectDeviceId, reason: ErrorDetail },

    /// `device` cannot be built without knowing what `other` sends, or how it
    /// takes part in their common domain. The reason is with `other`.
    #[error("`{device}` depends on `{other}`, whose product could not be evaluated")]
    DependsOnProduct { device: ProjectDeviceId, other: ProjectDeviceId },

    #[error("project has no net `{0}`")]
    UnknownNet(NetId),

    #[error("project source has no filesystem path for its package store")]
    NoPackageStore,

    /// The authored project contradicts itself or its products.
    #[error("device configuration invalid: {0}")]
    InvalidProject(ErrorDetail),

    /// An ETS keyring disagrees with the authored project.
    #[error("cannot import the keyring: {0}")]
    KeyringImport(ErrorDetail),

    /// Recorded project state is insufficient for the requested operation.
    #[error("project state: {0}")]
    StateEvidence(ErrorDetail),

    /// The project requires an unsupported operation.
    #[error("unsupported: {0}")]
    Unsupported(ErrorDetail),

    /// The download builder cannot build one device's download.
    #[error("could not build the download of `{device}`")]
    DownloadBuild {
        device: ProjectDeviceId,
        #[source]
        source: super::DownloadBuildError,
    },

    #[error(transparent)]
    ProductConfiguration(#[from] zweidraehte_ets_files::runtime::configuration::ConfigurationError),

    #[error("product `{product}` has no selected installation Master Data")]
    MissingCatalog { product: String },

    #[error(transparent)]
    KeyMaterial(#[from] zweidraehte_project::KeyStoreError),

    #[error(transparent)]
    Keyring(#[from] zweidraehte_client::security::KnxKeysError),

    #[error(transparent)]
    ProjectStore(#[from] zweidraehte_project::ProjectStoreError),

    #[error(transparent)]
    ProjectRender(#[from] zweidraehte_project::RenderError),

    #[error(transparent)]
    ProductLoad(#[from] ProductLoadError),

    #[error(transparent)]
    PackageStore(#[from] zweidraehte_ets_files::archive::PackageStoreError),

    #[error(transparent)]
    ProductFormat(#[from] ProductError),

    /// A device's load or unload failed.
    #[error(transparent)]
    Load(#[from] zweidraehte_download::LoadError),

    /// The batch was cancelled before a device's operation.
    #[error("programming was cancelled")]
    Cancelled,

    /// `device` took the connection with it when it restarted at the end of
    /// its task, and the devices after it have not been programmed.
    #[error("the interface has not come back since `{device}` was restarted: {source}")]
    InterfaceGone {
        device: ProjectDeviceId,
        #[source]
        source: Box<Error>,
    },

    /// `device` is reached over KNXnet/IP routing and would get another key for
    /// it. Nothing was written.
    #[error(
        "`{device}` cannot be given the new backbone key over KNXnet/IP routing: it uses the key at once, and would \
         no longer understand the rest of the download. Connect to `{device}` itself, or to its KNX line"
    )]
    BackboneKeyOverRouting { device: ProjectDeviceId },

    #[error("the shared project store lock is poisoned")]
    ProjectStorePoisoned,

    #[error("project status inputs changed; reload before comparing programming state")]
    StatusInputsChanged,

    #[error("project operation inputs changed; reload before programming")]
    OperationInputsChanged,

    #[error(
        "state recovery needs every managed secure receiver or an explicit client floor; unavailable: {unavailable:?}"
    )]
    RecoveryIncomplete { unavailable: Vec<zweidraehte_project::ProjectDeviceId> },

    #[error("management operation failed: {source}; closing the device connection also failed: {cleanup}")]
    ManagementCleanup { source: Box<Error>, cleanup: Box<Error> },

    #[error(transparent)]
    ProjectSetup(#[from] crate::ProjectSetupRequirement),

    #[error("project inputs changed; prepare the keyring import again")]
    KeyringImportInputsChanged,

    #[error(
        "keyring keys were committed and {observations_recorded} sequence observations were confirmed, but import persistence is incomplete: {source}"
    )]
    KeyringImportPartial {
        observations_recorded: usize,
        #[source]
        source: zweidraehte_project::ProjectStoreError,
    },

    #[error(transparent)]
    ProjectBatch(Box<crate::ProjectBatchFailure>),

    #[error("cannot load Master Data")]
    MasterDataLoad(#[from] zweidraehte_ets_files::MasterDataError),

    #[error("cannot use Master Data for programming")]
    Catalog(#[source] zweidraehte_download::ProfileError),

    #[error("product data: {0}")]
    ProductData(ErrorDetail),
}

pub type Result<T> = core::result::Result<T, Error>;

// Preserve the established project error classification while lowering remains
// usable without the project's storage and orchestration dependencies.
impl From<crate::ConfigurationError> for Error {
    fn from(error: crate::ConfigurationError) -> Self {
        use crate::ConfigurationError;

        match error {
            ConfigurationError::ProductData(detail) => Self::ProductData(detail),
        }
    }
}

// CLI and TUI project workers share this adaptation when both capabilities are
// selected. Standalone CLI keyring loading remains independent of project storage.
#[cfg(feature = "cli")]
mod cli {
    use super::Error;
    use zweidraehte_client::cli::SecurityArgsError;
    use zweidraehte_project::KeyStoreError;

    impl From<SecurityArgsError> for Error {
        fn from(error: SecurityArgsError) -> Self {
            match error {
                SecurityArgsError::MissingPassword => Self::KeyMaterial(KeyStoreError::Unavailable(error.to_string())),
                SecurityArgsError::Keyring(error) => Self::Keyring(error),
                // Any other credential the arguments could not supply.
                error => Self::KeyMaterial(KeyStoreError::Unavailable(error.to_string())),
            }
        }
    }
}

/// A typed failure as one line for the operator.
///
/// `Display` alone omits the nested I/O and XML causes the libraries
/// keep as sources. Others quote their source, which is then not repeated.
pub fn error_message(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();

    while let Some(cause) = source {
        let text = cause.to_string();

        if !message.ends_with(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }

        source = cause.source();
    }

    message
}

#[cfg(test)]
mod tests {
    use super::{Error, error_message};
    use std::error::Error as _;
    use std::io;
    use zweidraehte_ets_files::MasterDataError;
    use zweidraehte_ets_files::archive::ProductLoadError;
    use zweidraehte_ets_files::product::ProductError;
    use zweidraehte_ets_files::runtime::configuration::ConfigurationError;

    #[test]
    fn catalog_error_display_includes_the_source_path_and_io_cause() {
        let error = Error::from(MasterDataError::Io {
            path: "knx_master.xml".into(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "fixture file is missing"),
        });

        assert_eq!(
            error_message(&error),
            "cannot load Master Data: cannot read ETS master data from knx_master.xml: fixture file is missing"
        );
    }

    #[test]
    fn a_cause_that_the_error_quotes_already_is_said_once() {
        #[derive(Debug, thiserror::Error)]
        #[error("project I/O failed: {0}")]
        struct Quoting(#[from] std::io::Error);

        let error = Quoting(std::io::Error::other("the disk is gone"));

        assert_eq!(error_message(&error), "project I/O failed: the disk is gone");
    }

    #[test]
    fn product_error_adapters_preserve_messages_and_typed_causes() {
        let adapters: [fn(ProductError) -> Error; 3] =
            [Error::from, |error| ProductLoadError::from(error).into(), |error| ConfigurationError::from(error).into()];
        for adapt in adapters {
            let error = adapt(ProductError::Io(io::Error::from(io::ErrorKind::PermissionDenied)));
            assert_eq!(error.to_string(), "cannot read product XML");
            let cause =
                error.source().expect("retained I/O cause").downcast_ref::<io::Error>().expect("typed I/O error");
            assert_eq!(cause.kind(), io::ErrorKind::PermissionDenied);
        }

        let error = Error::from(ProductLoadError::ApplicationProgramPairing {
            path: "light-switch.knxprod".into(),
            source: ProductError::MissingApplicationProgram,
        });
        assert_eq!(
            error.to_string(),
            "light-switch.knxprod: cannot resolve the selected application's Hardware.xml relation"
        );
        assert!(matches!(
            error.source().expect("product context").downcast_ref::<ProductError>(),
            Some(ProductError::MissingApplicationProgram)
        ));
    }
}
