//! Looks into a device: which interface objects and properties it has, what
//! they hold, and what is in its memory.
//!
//! Nothing here knows a project or a product. A device is asked for all that it
//! describes itself, so this works for any device that can be reached, and what
//! was read can later serve to find out about a device nothing else is known of.
//!
//! Asking and showing are apart. An [`Inspector`] talks to the device through
//! the [`DeviceManagement`](zweidraehte_download::access::DeviceManagement)
//! services and fills a [`Snapshot`], and whoever shows something looks at the
//! snapshot alone. It says of each value whether it was read, refused or never
//! asked for ([`Reading`]).
//!
//! Which devices there are is found over a [`BusSearch`], and kept in
//! [`Findings`].
//!
//! # Example
//!
//! ```no_run
//! use std::ops::ControlFlow;
//! use zweidraehte_download::access::{AccessResult, Credential, DeviceManagement};
//! use zweidraehte_inspect::{Inspector, Snapshot};
//!
//! async fn list(device: &mut impl DeviceManagement) -> AccessResult<Snapshot> {
//!     let mut inspector = Inspector::open(device, Credential::Plain).await?;
//!     let mut snapshot = Snapshot::new(inspector.facts().descriptor);
//!
//!     inspector.scan(&mut snapshot, |_| ControlFlow::Continue(())).await;
//!     inspector.close().await?;
//!
//!     Ok(snapshot)
//! }
//! ```

mod access_key;
mod analog;
#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixture;
mod inspector;
mod memory;
mod search;
mod snapshot;
mod tables;

#[cfg(test)]
mod tests;

pub use access_key::AccessKey;
pub use analog::{AnalogMeaning, AnalogReading};
pub use inspector::{Inspector, ScanEnd};
pub use memory::MemoryService;
pub use search::{BusSearch, Findings, InProgrammingMode, Presence};
pub use snapshot::{Memory, Object, Property, Reading, Snapshot, Value};
