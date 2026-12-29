//! Edit and program an authored KNX project, for any front end.
//!
//! This crate holds what every editor of a project needs and no front end
//! should have to write again: the draft with undo and redo, the products of
//! the open devices with their derived views, the calculation of the
//! programming status, and the queue of the operations that reach the bus. A front end keeps what belongs to its
//! screen: selection, scrolling, dialogs and half-typed input.
//!
//! Nothing here depends on a terminal or on a graphical toolkit. Pictures
//! are handed out as the bytes of their files, and an operation that needs
//! an answer from the operator says so in a typed question.

pub mod catalog;
pub mod creation;
pub mod document;
mod error;
pub mod ets_export;
pub mod ets_import;
mod ets_rest;
#[cfg(test)]
mod fixture;
pub mod identifier;
pub mod interface;
pub mod ip;
pub mod keyring;
pub mod keys;
pub mod monitor;
pub mod operation;
pub mod product;
pub mod project;
pub mod session;
pub mod status;
pub mod topology;
pub mod worker;

pub use document::{DeviceSettings, PreparedProduct, ProductDocument};
pub use error::{Error, Result};
pub use operation::{Operation, OperationId, OperationState, Prompt, PromptError};
pub use product::{ObjectFlag, ProductEditor, ProductView};
pub use project::{ProjectEditor, StatusInputs, StatusPoll};
pub use session::{
    CatalogLoad, DeviceLoad, DeviceReading, DifferingParameter, DifferingParameters, ImportedProducts, OperationPoll,
    PackageImport, ProductLabel, Session, SessionSettings, TakenOver, UnreadablePackage,
};
pub use zweidraehte_commissioning::dpt_bits;
pub use zweidraehte_commissioning::error_message;
