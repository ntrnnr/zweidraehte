//! Device image and load-procedure construction, execution and download.
//!
//! A download is built from three inputs: Master Data for the device's mask
//! version, the product's application program, and the project's
//! configuration of that device. Building yields an [`Image`] — the bytes and
//! validity masks to place into device memory and properties — and a load
//! procedure, an ordered list of load controls in the product schema's own
//! vocabulary. An interpreter then executes the procedure against the image
//! over device-management services.
//!
//! The crate keeps the load controls as records and resolves them only while
//! executing. Nothing about the live device (property widths, service
//! selection, read windows) is decided at build time.
//!
//! # Errors
//!
//! - Image operations return [`ImageError`].
//! - Building a [`DeviceProfile`] from Master Data returns [`ProfileError`].
//! - Forming or normalizing a [`Procedure`] returns [`ProcedureError`].
//! - Normalizing product and installation data into [`provider`] records
//!   returns [`ProviderError`].

pub mod access;
pub mod build;
mod error;
pub mod factory;
mod image;
pub mod interp;
pub mod load;
mod location;
mod options;
pub mod path;
pub mod procedure;
pub mod profile;
pub mod programmability;
pub mod provider;
pub mod quirks;
pub mod serials;
pub mod state;

pub use build::{Build, BuildError, BuildInput, OnlineFacts, build};
pub use error::ImageError;
pub use image::{Image, Segment};
pub use load::{
    AddressLoad, AdjustedParameter, ApduRestriction, Compare, CompareFurther, Comparison, CouplerKind, DeviceContents,
    DeviceInfo, DeviceLink, DeviceTask, Difference, DifferentialRecord, DownloadStamp, Info, InfoItem, InfoSection,
    InfoValue, IpSetting, Load, LoadCallbacks, LoadError, LoadOutcome, LoadStage, LoadWarning, NoCallbacks,
    ObjectFlags, ObjectStamp, PROGRAMMING_MODE_WAIT, ProgrammingMode, ProgrammingModeWait, Read, Record, Replacement,
    Reset, SecuredServiceFamily, SegmentStamp, TaskOutcome, TaskRequest, Unload,
};
pub use location::{AddressSpace, ImageRange, PROPERTY_COUNT_START, ResourceLocation};
pub use options::{AppliesTo, DownloadOptions, UnknownAppliesTo};
pub use procedure::{Control, Cursor, Procedure, ProcedureError, ProcedureStep, StepObject};
pub use profile::{DeviceProfile, ProfileError};
pub use programmability::{Programmability, Unprogrammable};
pub use provider::ProviderError;
pub use quirks::{Quirk, QuirkCatalog, QuirkSet};
pub use state::DeviceProgrammingState;
pub use zweidraehte_proto::pdt::PropertyDataType;
