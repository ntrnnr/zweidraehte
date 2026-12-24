//! What an import could not take over, for the operator to look after.

use std::fmt;

use zweidraehte_project::{Diagnostic, ProjectDeviceId, SegmentRef};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

/// What an import made, and what of the file is not in it.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ImportReport {
    /// The name of the project in its file.
    pub name: String,
    pub devices: usize,
    pub nets: usize,
    pub spaces: usize,
    /// The links between objects and group addresses.
    pub links: usize,
    pub notes: Vec<ImportNote>,
}

/// One thing that is not in the project as it was in the file.
///
/// `Display` has it in English. A front end with other languages words the
/// variants itself.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ImportNote {
    /// A kind of element or attribute that an import does not know, by its
    /// name in the file.
    NotRead { what: String, count: usize },
    /// The file holds several installations, and this is another one.
    OtherInstallation { name: String },
    /// `reason` is an English error text.
    DeviceSkipped { device: String, reason: String },
    /// Another device has the address too, and this one has none now.
    AddressTaken { device: ProjectDeviceId, address: IndividualAddress },
    /// The project has no use for these: the device takes none, or fewer.
    AdditionalAddressesSkipped { device: ProjectDeviceId, addresses: Vec<IndividualAddress> },
    /// The file has a value for a parameter that cannot be kept.
    ParameterSkipped { device: ProjectDeviceId, parameter: String, value: String, reason: ParameterProblem },
    /// Links, flags or texts of an object in a module instance that the device
    /// does not have now.
    ObjectSkipped { device: ProjectDeviceId, object: String, links: Vec<GroupAddress> },
    /// The link names a group address that the file does not have.
    UnknownGroupAddress { device: ProjectDeviceId, object: String },
    /// The data type is no pair of a main and a sub type.
    DataTypeSkipped { address: GroupAddress, data_type: String },
    /// A range that is neither a main nor a middle group.
    RangeSkipped { name: String, start: GroupAddress, end: GroupAddress },
    /// The function has a group address that the file does not have.
    FunctionPointSkipped { function: String },
    /// No device of the segment can couple it, so its devices are on the main
    /// segment of the line.
    SegmentMerged { segment: SegmentRef },
    /// A line or segment is of a medium that the project does not know. It is
    /// a twisted-pair one now.
    UnknownMedium { segment: SegmentRef, medium: String },
    /// The open medium had no domain address, and has a new one.
    DomainChosen { segment: SegmentRef },
    /// A setting of the KNX/IP side that the project does not take.
    IpSettingsSkipped { device: ProjectDeviceId, reason: IpProblem },
    /// A key or password could not be stored. `reason` is an English error
    /// text, which does not have the secret in it.
    KeySkipped { owner: String, reason: String },
    /// The marks for what ETS has loaded could not be compared with the project,
    /// so it only shows which devices have their address. `reason` is an English
    /// error text.
    ProgrammingNotCompared { reason: String },
    /// The project is saved, and this stops a download.
    Problem(Diagnostic),
}

/// Why the value of a parameter was not kept. Exhaustive by design: it says
/// where in the way from the file to the project the value was lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParameterProblem {
    /// The product or its module instance does not have the parameter.
    Unknown,
    /// The module that the parameter is in has no such instance now.
    NoInstance,
    /// The value is none of the parameter's type.
    NoValue,
    /// The product does not accept the value. An English error text.
    Refused(String),
    /// The project cannot hold raw bytes.
    RawBytes,
}

/// Exhaustive by design, as [`ParameterProblem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProblem {
    /// The device has no KNX/IP side that is set up here.
    NoIpSide,
    /// The fixed address is incomplete. The device asks DHCP.
    IncompleteAddress,
}

impl fmt::Display for ImportNote {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRead { what, count } => write!(formatter, "{what}: not taken over ({count})"),
            Self::OtherInstallation { name } => write!(formatter, "the installation {name:?} is not taken over"),
            Self::DeviceSkipped { device, reason } => write!(formatter, "{device}: not taken over: {reason}"),
            Self::AddressTaken { device, address } => {
                write!(formatter, "{device}: has no address now, because another device has {address} too")
            }
            Self::AdditionalAddressesSkipped { device, addresses } => {
                write!(formatter, "{device}: does not take the additional addresses {}", list(addresses))
            }
            Self::ParameterSkipped { device, parameter, value, reason } => {
                write!(formatter, "{device}: parameter {parameter} is not {value:?}: ")?;
                match reason {
                    ParameterProblem::Unknown => formatter.write_str("the product does not have it"),
                    ParameterProblem::NoInstance => formatter.write_str("the module that it is in is switched off"),
                    ParameterProblem::NoValue => formatter.write_str("this is no value of its type"),
                    ParameterProblem::Refused(reason) => formatter.write_str(reason),
                    ParameterProblem::RawBytes => formatter.write_str("a project cannot hold raw bytes"),
                }
            }
            Self::ObjectSkipped { device, object, links } if links.is_empty() => {
                write!(
                    formatter,
                    "{device}: the flags and texts of object {object} are not taken over, its module is switched off"
                )
            }
            Self::ObjectSkipped { device, object, links } => {
                write!(
                    formatter,
                    "{device}: object {object} is not linked with {}, its module is switched off",
                    list(links)
                )
            }
            Self::UnknownGroupAddress { device, object } => {
                write!(formatter, "{device}: object {object} is linked with a group address that is not in the file")
            }
            Self::DataTypeSkipped { address, data_type } => {
                write!(formatter, "{address}: the data type {data_type} is not taken over")
            }
            Self::RangeSkipped { name, start, end } => {
                write!(formatter, "the range {name:?} from {start} to {end} is neither a main nor a middle group")
            }
            Self::FunctionPointSkipped { function } => {
                write!(formatter, "function {function}: has a group address that is not in the file")
            }
            Self::SegmentMerged { segment } => {
                write!(formatter, "segment {segment} has no segment coupler; its devices are on the main segment now")
            }
            Self::UnknownMedium { segment, medium } => {
                write!(formatter, "segment {segment}: the medium {medium} is unknown, and is TP now")
            }
            Self::DomainChosen { segment } => {
                write!(formatter, "segment {segment}: had no valid domain address and has a new one")
            }
            Self::IpSettingsSkipped { device, reason } => {
                let reason = match reason {
                    IpProblem::NoIpSide => "the KNX/IP settings are not taken over, its product does not take any",
                    IpProblem::IncompleteAddress => "the fixed IP address is incomplete, so DHCP is used",
                };
                write!(formatter, "{device}: {reason}")
            }
            Self::KeySkipped { owner, reason } => write!(formatter, "{owner}: the key is not taken over: {reason}"),
            Self::ProgrammingNotCompared { reason } => {
                write!(formatter, "which devices are up to date is not known: {reason}")
            }
            Self::Problem(diagnostic) => formatter.write_str(&diagnostic.message),
        }
    }
}

fn list<T: fmt::Display>(items: &[T]) -> String {
    items.iter().map(T::to_string).collect::<Vec<_>>().join(", ")
}
