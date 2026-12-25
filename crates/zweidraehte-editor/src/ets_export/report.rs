//! What an export could not write, for the operator to know.

use std::fmt;

use zweidraehte_project::ProjectDeviceId;

/// What an export wrote, and what of the project is not in the file.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ExportReport {
    pub devices: usize,
    pub nets: usize,
    pub spaces: usize,
    /// The links between objects and group addresses.
    pub links: usize,
    pub notes: Vec<ExportNote>,
}

/// One thing that is in the project and not in the file.
///
/// `Display` has it in English. A front end with other languages words the
/// variants itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExportNote {
    /// The parameters hide the object, so ETS would drop what is said of it.
    ObjectInactive { device: ProjectDeviceId, object: String },
    /// A kept value of a parameter whose module is switched off.
    ValueInactive { device: ProjectDeviceId, parameter: String },
    /// The project only has what the password was turned into.
    PasswordUnknown { device: ProjectDeviceId },
    /// ETS has no place for the setting.
    NoSuchSetting { owner: String, setting: ProjectSetting },
    /// The devices could not be compared with what they hold, so ETS shows each
    /// of them as one to be loaded. `reason` is an English error text.
    ProgrammingUnknown { reason: String },
    /// The same for one device.
    DeviceNotCompared { device: ProjectDeviceId, reason: String },
    /// The order of `character` in the signature of the file is unknown, and
    /// ETS rejects a file with a wrong one.
    FileSkipped { path: String, character: char },
}

/// A setting that ETS does not have. Exhaustive by design: these are the ones
/// of the project language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectSetting {
    /// The device is left out of operations with the whole project.
    Inactive,
    /// The coupler routes everything, or nothing. ETS has this as a parameter
    /// of the coupler, or not at all.
    Routing,
    /// A longest telegram that was set by hand.
    MaxApdu,
    /// The acknowledge slots and the slow resending of RF Multi.
    RfMulti,
    /// A device that the project does not manage.
    ExternalSender,
}

impl fmt::Display for ExportNote {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ObjectInactive { device, object } => {
                write!(
                    formatter,
                    "{device}: the links and settings of object {object} are not written, its module is switched off"
                )
            }
            Self::ValueInactive { device, parameter } => {
                write!(formatter, "{device}: the value of {parameter} is not written, its module is switched off")
            }
            Self::PasswordUnknown { device } => {
                write!(formatter, "{device}: a KNX/IP password is not written, the project has its hash only")
            }
            Self::NoSuchSetting { owner, setting } => {
                let setting = match setting {
                    ProjectSetting::Inactive => "that the device is inactive",
                    ProjectSetting::Routing => "the routing of the coupler",
                    ProjectSetting::MaxApdu => "the longest telegram",
                    ProjectSetting::RfMulti => "the settings for RF Multi",
                    ProjectSetting::ExternalSender => "the external sender",
                };
                write!(formatter, "{owner}: ETS has no place for {setting}")
            }
            Self::ProgrammingUnknown { reason } => {
                write!(formatter, "which devices are up to date is not known: {reason}")
            }
            Self::DeviceNotCompared { device, reason } => {
                write!(formatter, "{device}: whether it is up to date is not known: {reason}")
            }
            Self::FileSkipped { path, character } => {
                write!(formatter, "the file {path:?} is left out: a name with {character:?} cannot be signed")
            }
        }
    }
}
