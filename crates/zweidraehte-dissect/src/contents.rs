//! What is in a property, where the standard says so.

use std::fmt::Display;

use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::go_diagnostics::GoDiagReturnCode;
use zweidraehte_proto::messages::apdu::load_control::{LoadEvent, LoadState, RunEvent, RunState};
use zweidraehte_proto::messages::apdu::property_ext::PropertyReturnCode;
use zweidraehte_proto::pid;

use crate::dissect::Dissect;
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::load_control::LoadControl;
use crate::scope::Scope;

/// Which way the value of a property goes. A control property has a command in
/// one direction and a state in the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    Write,
    Response,
}

// ================================================================================
// Properties
// ================================================================================

impl Dissect for InterfaceObjectType {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.named("property.object_type", "Object type", 16, u16::from(*self), self);
    }
}

pub(crate) struct PropertyId {
    /// How wide the field is, which differs between the services.
    pub bits: usize,
    /// The type of the object that has the property, if it is known.
    pub object: Option<InterfaceObjectType>,
    pub id: u16,
}

impl Dissect for PropertyId {
    fn dissect(&self, scope: &mut Scope<'_>) {
        match pid::name(self.object, self.id) {
            Some(name) => scope.named("property.id", "Property ID", self.bits, self.id, name),
            None => scope.number("property.id", "Property ID", self.bits, self.id),
        }
    }
}

/// The value of a property, up to the end of the service.
pub(crate) struct PropertyData {
    pub object: Option<InterfaceObjectType>,
    pub property_id: u16,
    pub start_index: u16,
    pub access: Access,
}

impl Dissect for PropertyData {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let data = scope.remaining();
        if data.is_empty() {
            return;
        }

        match (self.property_id, self.access, data) {
            // Element 0 of every array is the number of elements it has
            // (03/03/07 §3.4.4.1).
            (_, _, &[high, low]) if self.start_index == 0 => {
                scope.number("property.elements", "Current number of elements", 16, u16::from_be_bytes([high, low]));
            }

            (pid::OBJECT_TYPE, Access::Response, &[high, low]) => {
                let object_type = InterfaceObjectType::from(u16::from_be_bytes([high, low]));
                scope.named("property.data", "Data", 16, u16::from(object_type), object_type);
            }
            (pid::LOAD_STATE_CONTROL, Access::Write, &[event, ..]) => {
                scope.add(&LoadControl::InProperty { event: LoadEvent::from(event) });
            }
            (pid::LOAD_STATE_CONTROL, Access::Response, &[state]) if let Ok(name) = LoadState::try_from(state) => {
                scope.named("load.state", "Load state", 8, state, name);
            }
            // The other run events never leave a device.
            (pid::RUN_STATE_CONTROL, Access::Write, &[event @ 0..=2, ..]) => {
                let name = RunEvent::from(event);
                scope.group("run", "Run control", FieldValue::Text(name.to_string().into()), |scope| {
                    scope.named("run.event", "Run event", 8, event, name);
                    scope.padding();
                });
            }
            (pid::RUN_STATE_CONTROL, Access::Response, &[state]) if let Ok(name) = RunState::try_from(state) => {
                scope.named("run.state", "Run state", 8, state, name);
            }

            _ => {
                scope.octets("property.data", "Data", data.len());
                if self.is_secret() {
                    scope.mark_secret();
                }
            }
        }
    }
}

impl PropertyData {
    /// Whether a property has keys or passwords (03/05/01 §4 and §6.3).
    fn is_secret(&self) -> bool {
        match self.object {
            Some(InterfaceObjectType::Security) => matches!(
                self.property_id,
                pid::security::P2P_KEY_TABLE
                    | pid::security::GROUP_KEY_TABLE
                    | pid::security::TOOL_KEY
                    | pid::security::ZONE_KEY_TABLE
            ),
            Some(InterfaceObjectType::IPParameter) => matches!(
                self.property_id,
                pid::ip::BACKBONE_KEY | pid::ip::DEVICE_AUTHENTICATION_CODE | pid::ip::PASSWORD_HASHES
            ),
            _ => false,
        }
    }
}

// ================================================================================
// Return codes
// ================================================================================

/// The return code of a function property.
///
/// Two of them have codes of their own, with numbers that mean something else
/// for all others. Without the type of the object it is not known whether it
/// is one of them, so the code is then only a number.
pub(crate) struct ReturnCode {
    pub object: Option<InterfaceObjectType>,
    pub property_id: u16,
    pub code: u8,
}

impl Dissect for ReturnCode {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let is_operation_mode = self.property_id == pid::application::OPERATION_MODE;
        let is_diagnostics = self.property_id == pid::group_object::GO_DIAGNOSTICS;

        match self.object {
            Some(InterfaceObjectType::ApplicationProgram) if is_operation_mode => {
                scope.add(&GoDiagReturnCode::from(self.code));
            }
            Some(InterfaceObjectType::GroupObjectTable) if is_diagnostics => {
                scope.add(&GoDiagReturnCode::from(self.code));
            }
            None if is_operation_mode || is_diagnostics => scope.hex("return_code", "Return code", 8, self.code),
            _ => scope.add(&PropertyReturnCode::from(self.code)),
        }
    }
}

impl Dissect for GoDiagReturnCode {
    fn dissect(&self, scope: &mut Scope<'_>) {
        named_return_code(scope, u8::from(*self), self);
    }
}

impl Dissect for PropertyReturnCode {
    fn dissect(&self, scope: &mut Scope<'_>) {
        named_return_code(scope, u8::from(*self), self);
    }
}

/// Codes from 80h on are negative (03/03/07 §3.4.5.5).
pub(crate) fn named_return_code(scope: &mut Scope<'_>, code: u8, name: impl Display) {
    scope.named_hex("return_code", "Return code", 8, code, name);
    if code >= 0x80 {
        scope.finding_here(FindingKind::Refused);
    }
}
