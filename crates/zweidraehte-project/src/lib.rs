//! Host-side representation of a KNX installation.
//!
//! Installation values, key metadata and programming records are available
//! without parsing or persistence. They keep one shared identity and encoding
//! across the compiler, project storage and frontends.
//!
//! - No default features: shared values and their serialization contracts.
//! - `syntax`: lossless `AuthoredProject` parsing, rendering and validation.
//! - `storage` (default, includes `syntax`): `ProjectKeyStore`, read-only
//!   `ProjectStore` snapshots and `ProjectWriter` exclusion for credential edits
//!   and durable state changed by secure telegrams and programming.
//!
//! For a consumer which only handles values:
//!
//! ```toml
//! [dependencies]
//! zweidraehte-project = { version = "0.1", default-features = false }
//! ```
//!
//! Firmware crates never depend on this crate.

// Compatibility path for existing project consumers; ownership lives below storage.
pub use zweidraehte_util::secret::{SecretBytes, SecretLengthError};

mod keys;
mod model;
mod state;
mod topology_input;

#[cfg(feature = "keyring")]
mod keyring;
#[cfg(feature = "storage")]
mod storage;
#[cfg(feature = "syntax")]
mod syntax;

#[cfg(feature = "keyring")]
pub use keyring::{KeyringExport, ProjectKeyringError, build_project_keyring, project_keyring};
pub use keys::{
    KeyEncoding, KeyEpoch, KeyId, KeyKind, KeyMetadata, KeyOrigin, KeyRecord, KeyScope, KeyState, format_serial,
};
pub use model::{
    AuthoredGroupRange, BuildingSpace, BusInterface, Completion, CouplerRole, CouplerRoutingPolicy, DataSecureMode,
    DeviceDetails, Diagnostic, DiagnosticLevel, DomainAddress, ExternalSender, Function, FunctionId, FunctionPoint,
    GroupAddressStyle, GroupRange, InactiveObject, InvalidIdentifier, IpAssignment, IpDeviceConfiguration,
    IpLineConfiguration, IpSecurityIntent, IpServiceSecurity, IpTunnellingUserBinding, Labels, LineTopology, Medium,
    MembershipRole, Net, NetId, NetSecurityPolicy, ObjectFlagOverrides, ObjectMembership, ObjectPriority, ObjectTexts,
    ParamValue, ParameterAssignment, PathHop, ProductReference, ProjectDevice, ProjectDeviceId, ProjectDeviceRf,
    ProjectInformation, ProjectInstallationId, ProjectObjectConfiguration, ProjectPackageId, ProjectPackageIdError,
    RouterRole, SegmentLookup, SegmentRef, SegmentTopology, SourceSpan, Space, SpaceDetails, SpaceId, SpaceKind, Task,
    TopologyArea, TopologyError, TopologyLine, TopologySegment, Trade, TradeId, TradeTree,
};
pub use state::{
    CredentialCommitment, DeviceProgrammingRecord, DeviceProgrammingStatus, DeviceSequenceObservation,
    DifferentialRecord, ImageFileRecord, LoadedKeyRecord, LoadedPart, MutableProjectState, ProjectEvent,
    SenderIdentity, StampedObjectRecord, StampedSegmentRecord, semantic_fingerprint,
};
#[cfg(feature = "storage")]
pub use storage::{
    DecodedFdsk, KeyMaterialSource, KeyMaterialStore, KeyMaterialTransaction, KeyStoreError, ProjectKeyStore,
    ProjectKeys, ProjectStore, ProjectStoreError, ProjectWriter, SpelledCredential, StoredCertificate,
    encode_fdsk_label, parse_access_key, parse_fdsk, parse_key16, parse_password, parse_serial, random_key,
};
#[cfg(feature = "syntax")]
pub use syntax::{
    AreaDraft, AuthoredProject, Download, DraftNet, FunctionDraft, GroupRangeDraft, LineDraft, LineTreeDraft,
    ParseError, ProjectDeviceDraft, ProjectDraft, RenderError, SecurityEdit, SecurityEffect, SegmentDraft,
    SegmentTreeDraft, SpaceDraft, SpaceTreeDraft, TopologyPart, TradeDraft, TradeTreeDraft, ValidatedProject,
    ValidationError, render_project, render_single_device_project,
};
pub use topology_input::{
    IpAssignmentKind, IpDeviceInput, STANDARD_ROUTING_MULTICAST, TopologyInputError, check_routing, ip_line,
    parse_domain, parse_ip_user, parse_ipv4, parse_project_installation_id, parse_tunnelling_user,
};
