//! What an import could not take over, for the operator to look after.

use std::fmt;

use zweidraehte_project::{Diagnostic, GroupRange, ProjectDeviceId, SegmentRef};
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
    /// The device was on no line yet.
    DeviceUnassigned { device: String },
    /// The device had no address, or one that another device has.
    AddressChosen { device: ProjectDeviceId, address: IndividualAddress },
    /// The project has no use for these: the device takes none, or fewer.
    AdditionalAddressesSkipped { device: ProjectDeviceId, addresses: Vec<IndividualAddress> },
    /// The file has a value for a parameter that cannot be kept.
    ParameterSkipped { device: ProjectDeviceId, parameter: String, value: String, reason: ParameterProblem },
    /// Values for parameters that the others hide. They do not reach the
    /// device, but are gone when the parameter is shown again.
    HiddenParameters { device: ProjectDeviceId, count: usize },
    /// Links or flags of an object that the parameters hide, or that the
    /// product does not have.
    ObjectSkipped { device: ProjectDeviceId, object: String, links: Vec<GroupAddress> },
    /// The link names a group address that the file does not have.
    UnknownGroupAddress { device: ProjectDeviceId, object: u16 },
    /// The data type is no pair of a main and a sub type.
    DataTypeSkipped { address: GroupAddress, data_type: String },
    /// A range that is neither a main nor a middle group.
    RangeSkipped { name: String, start: GroupAddress, end: GroupAddress },
    /// A main or middle group keeps its name only.
    RangeDescriptionSkipped { range: GroupRange },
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
    /// The project is saved, and this stops a download.
    Problem(Diagnostic),
}

/// Why the value of a parameter was not kept. Exhaustive by design: it says
/// where in the way from the file to the project the value was lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParameterProblem {
    /// The product or its module instance does not have the parameter.
    Unknown,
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
    /// The file has passwords for its services, but the product does not have
    /// KNX IP Secure.
    NotSecurable,
    /// The file has passwords for its services, but no tool key: it is not
    /// commissioned securely, and so does not use them.
    NotCommissionedSecurely,
}

impl fmt::Display for ImportNote {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRead { what, count } => write!(formatter, "{what}: not taken over ({count})"),
            Self::OtherInstallation { name } => write!(formatter, "the installation {name:?} is not taken over"),
            Self::DeviceSkipped { device, reason } => write!(formatter, "{device}: not taken over: {reason}"),
            Self::DeviceUnassigned { device } => write!(formatter, "{device}: not taken over, it is on no line"),
            Self::AddressChosen { device, address } => {
                write!(formatter, "{device}: had no address of its own and has {address} now")
            }
            Self::AdditionalAddressesSkipped { device, addresses } => {
                write!(formatter, "{device}: does not take the additional addresses {}", list(addresses))
            }
            Self::ParameterSkipped { device, parameter, value, reason } => {
                write!(formatter, "{device}: parameter {parameter} is not {value:?}: ")?;
                match reason {
                    ParameterProblem::Unknown => formatter.write_str("the product does not have it"),
                    ParameterProblem::NoValue => formatter.write_str("this is no value of its type"),
                    ParameterProblem::Refused(reason) => formatter.write_str(reason),
                    ParameterProblem::RawBytes => formatter.write_str("a project cannot hold raw bytes"),
                }
            }
            Self::HiddenParameters { device, count } => {
                write!(formatter, "{device}: the values of {count} hidden parameters are not taken over")
            }
            Self::ObjectSkipped { device, object, links } if links.is_empty() => {
                write!(formatter, "{device}: the flags of the hidden object {object} are not taken over")
            }
            Self::ObjectSkipped { device, object, links } => {
                write!(formatter, "{device}: the hidden object {object} is not linked with {}", list(links))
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
            Self::RangeDescriptionSkipped { range } => {
                write!(formatter, "group {range}: the description and the comment are not taken over")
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
                    IpProblem::NotSecurable => "the KNX/IP passwords are not taken over, its product does not use any",
                    IpProblem::NotCommissionedSecurely => {
                        "the KNX/IP passwords are not taken over, it is not commissioned securely"
                    }
                };
                write!(formatter, "{device}: {reason}")
            }
            Self::KeySkipped { owner, reason } => write!(formatter, "{owner}: the key is not taken over: {reason}"),
            Self::Problem(diagnostic) => formatter.write_str(&diagnostic.message),
        }
    }
}

fn list<T: fmt::Display>(items: &[T]) -> String {
    items.iter().map(T::to_string).collect::<Vec<_>>().join(", ")
}
