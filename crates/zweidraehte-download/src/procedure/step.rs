//! Operator-facing descriptions of load procedure controls.
//!
//! [`ProcedureStep::of`] identifies the operation behind a control, such as a
//! load-state transition, memory write or property write. Its `Display`
//! implementation formats that information for progress reporting.

use core::fmt;

use zweidraehte_ets_files::schema::LoadControl;

use super::Control;

/// The interface object a control names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepObject {
    /// By its index, or the index of its load state machine: the system
    /// objects take the same place in both.
    Index(u16),
    /// By its type and occurrence.
    Type { object_type: u16, occurrence: u16 },
}

/// Operation performed by a single procedure control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcedureStep {
    Connect,
    Disconnect,
    Restart,
    MasterReset,
    /// The object's load state machine to "unloaded".
    Unload(StepObject),
    /// The object's load state machine to "loading".
    Load(StepObject),
    /// The object's load state machine to "loaded".
    LoadCompleted(StepObject),
    /// A memory segment of the object allocated or set.
    Segment(StepObject),
    WriteMemory {
        address: u32,
        size: u32,
    },
    WriteRelativeMemory {
        object: StepObject,
        offset: u32,
        size: u32,
    },
    WriteProperty {
        object: StepObject,
        property: u16,
    },
    InvokeFunction {
        object: StepObject,
        property: u16,
    },
    /// Memory or a property read and compared with what the device should
    /// hold.
    Verify,
    Delay {
        milliseconds: u32,
    },
    /// A control that only steers the procedure (a setting, an error map,
    /// a declaration) or the tool's own bookkeeping.
    Housekeeping,
}

impl ProcedureStep {
    /// Describe the operation performed by `control`.
    pub fn of(control: &Control) -> Self {
        let Some(record) = control.as_record() else { return Self::Housekeeping };

        let object = |index: Option<u8>, object_type: Option<u16>, occurrence: Option<u16>| match object_type {
            Some(object_type) => StepObject::Type { object_type, occurrence: occurrence.unwrap_or(0) },
            None => StepObject::Index(u16::from(index.unwrap_or(0))),
        };

        match record {
            LoadControl::LdCtrlConnect(_) => Self::Connect,
            LoadControl::LdCtrlDisconnect(_) => Self::Disconnect,
            LoadControl::LdCtrlRestart(_) => Self::Restart,
            LoadControl::LdCtrlMasterReset(_) => Self::MasterReset,
            LoadControl::LdCtrlUnload(c) => Self::Unload(object(c.lsm_idx, c.obj_type, c.occurrence)),
            LoadControl::LdCtrlLoad(c) => Self::Load(object(c.lsm_idx, c.obj_type, c.occurrence)),
            LoadControl::LdCtrlLoadCompleted(c) => Self::LoadCompleted(object(c.lsm_idx, c.obj_type, c.occurrence)),
            LoadControl::LdCtrlAbsSegment(c) => Self::Segment(object(c.lsm_idx, c.obj_type, c.occurrence)),
            LoadControl::LdCtrlRelSegment(c) => Self::Segment(object(c.lsm_idx, c.obj_type, c.occurrence)),
            LoadControl::LdCtrlTaskSegment(c) => Self::Segment(object(c.lsm_idx, c.obj_type, c.occurrence)),
            LoadControl::LdCtrlWriteMem(c) => Self::WriteMemory { address: c.address, size: c.size },
            LoadControl::LdCtrlWriteRelMem(c) => Self::WriteRelativeMemory {
                object: object(c.obj_idx, c.obj_type, c.occurrence),
                offset: c.offset,
                size: c.size,
            },
            LoadControl::LdCtrlWriteProp(c) => {
                Self::WriteProperty { object: object(c.obj_idx, c.obj_type, c.occurrence), property: c.prop_id }
            }
            LoadControl::LdCtrlInvokeFunctionProp(c) => {
                Self::InvokeFunction { object: object(c.obj_idx, c.obj_type, c.occurrence), property: c.prop_id }
            }
            LoadControl::LdCtrlCompareMem(_)
            | LoadControl::LdCtrlCompareRelMem(_)
            | LoadControl::LdCtrlCompareProp(_) => Self::Verify,
            LoadControl::LdCtrlDelay(c) => Self::Delay { milliseconds: u32::from(c.milli_seconds) },
            _ => Self::Housekeeping,
        }
    }
}

/// Name of a recognized interface object type.
fn type_name(object_type: u16) -> Option<&'static str> {
    Some(match object_type {
        0 => "device object",
        1 => "address table",
        2 => "association table",
        3 => "application program",
        4 => "interface program",
        6 => "router object",
        9 => "group object table",
        11 => "KNXnet/IP parameters",
        17 => "security object",
        19 => "RF medium object",
        _ => return None,
    })
}

/// Name of a recognized property, including common properties below PID 50 and
/// security-object properties.
fn property_name(object: StepObject, property: u16) -> Option<&'static str> {
    let object_type = match object {
        StepObject::Index(index) if index <= 4 => Some(index),
        StepObject::Index(_) => None,
        StepObject::Type { object_type, .. } => Some(object_type),
    };

    Some(match (object_type, property) {
        (_, 5) => "load state",
        (_, 7) => "table reference",
        (_, 8) => "service control",
        (_, 13) => "program version",
        (_, 23) => "table",
        (Some(17), 51) => "security mode",
        (Some(17), 52) => "point-to-point key table",
        (Some(17), 53) => "group key table",
        (Some(17), 54) => "security individual address table",
        (Some(17), 56) => "tool key",
        (Some(17), 59) => "sending sequence number",
        (Some(17), 61) => "group object security flags",
        _ => return None,
    })
}

/// "the group key table (PID 53) of the security object", or the bare PID.
struct PropertyOf(StepObject, u16);

impl fmt::Display for PropertyOf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(object, property) = *self;

        match property_name(object, property) {
            Some(name) => write!(f, "the {name} (PID {property}) of the {object}"),
            None => write!(f, "PID {property} of the {object}"),
        }
    }
}

impl fmt::Display for StepObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            // The system objects take the indices of their types.
            Self::Index(index) => match type_name(index).filter(|_| index <= 4) {
                Some(name) => f.write_str(name),
                None => write!(f, "object {index}"),
            },
            Self::Type { object_type, occurrence } => {
                match type_name(object_type) {
                    Some(name) => f.write_str(name)?,
                    None => write!(f, "object of type {object_type}")?,
                }

                if occurrence > 0 { write!(f, " #{}", occurrence + 1) } else { Ok(()) }
            }
        }
    }
}

impl fmt::Display for ProcedureStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => f.write_str("connecting"),
            Self::Disconnect => f.write_str("disconnecting"),
            Self::Restart => f.write_str("restarting the device"),
            Self::MasterReset => f.write_str("resetting the device"),
            Self::Unload(object) => write!(f, "unloading the {object}"),
            Self::Load(object) => write!(f, "starting to load the {object}"),
            Self::LoadCompleted(object) => write!(f, "completing the {object}"),
            Self::Segment(object) => write!(f, "allocating memory for the {object}"),
            Self::WriteMemory { address, size } => {
                write!(f, "writing memory {address:04X}h ({size} octet{})", if *size == 1 { "" } else { "s" })
            }
            Self::WriteRelativeMemory { object, offset, size } => write!(
                f,
                "writing the {object}'s memory at +{offset} ({size} octet{})",
                if *size == 1 { "" } else { "s" }
            ),
            Self::WriteProperty { object, property } => write!(f, "writing {}", PropertyOf(*object, *property)),
            Self::InvokeFunction { object, property } => write!(f, "calling {}", PropertyOf(*object, *property)),
            Self::Verify => f.write_str("verifying"),
            Self::Delay { milliseconds } => write!(f, "waiting {milliseconds} ms"),
            Self::Housekeeping => f.write_str("preparing"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_say_what_they_do_to_the_device() {
        let address_table = StepObject::Index(1);
        assert_eq!(ProcedureStep::Unload(address_table).to_string(), "unloading the address table");
        assert_eq!(
            ProcedureStep::WriteMemory { address: 0x116, size: 176 }.to_string(),
            "writing memory 0116h (176 octets)"
        );

        let security = StepObject::Type { object_type: 17, occurrence: 0 };
        assert_eq!(
            ProcedureStep::WriteProperty { object: security, property: 53 }.to_string(),
            "writing the group key table (PID 53) of the security object"
        );
        assert_eq!(
            ProcedureStep::WriteProperty { object: StepObject::Index(0), property: 8 }.to_string(),
            "writing the service control (PID 8) of the device object"
        );
        assert_eq!(
            ProcedureStep::WriteProperty { object: StepObject::Index(9), property: 60 }.to_string(),
            "writing PID 60 of the object 9"
        );
        assert_eq!(StepObject::Index(7).to_string(), "object 7");
        assert_eq!(StepObject::Type { object_type: 500, occurrence: 1 }.to_string(), "object of type 500 #2");
    }
}
