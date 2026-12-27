//! What a device is, and its restart.

use zweidraehte_proto::messages::apdu::device::{
    AdcRead, AdcResponse, AdcResult, DeviceDescriptorRead, DeviceDescriptorResponse, UserManufacturerInfo,
};
use zweidraehte_proto::messages::apdu::restart::{RestartError, RestartParsed, RestartResponse, RestartType};
use zweidraehte_proto::messages::knx::offsets;

use crate::dissect::{Dissect, Service};
use crate::finding::FindingKind;
use crate::scope::Scope;

// ================================================================================
// Device descriptor
// ================================================================================

impl Dissect for DeviceDescriptorRead {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("descriptor.type", "Descriptor type", 6, self.descriptor_type);
    }
}

impl Service<'_> for DeviceDescriptorRead {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

/// The answer, whose contents depend on the type of the descriptor.
pub(super) struct DeviceDescriptor<'a> {
    descriptor_type: u8,
    message: &'a [u8],
}

impl Dissect for DeviceDescriptor<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("descriptor.type", "Descriptor type", 6, self.descriptor_type);

        match self.descriptor_type {
            0 => match DeviceDescriptorResponse::parse_type0(self.message) {
                Some(mask) => scope.hex("descriptor.mask", "Mask version", 16, u16::from_be_bytes(mask)),
                None => scope.undissected(FindingKind::CutOff),
            },
            2 => match DeviceDescriptorResponse::parse_type2(self.message) {
                Some(descriptor) => scope.octets("descriptor.data", "Descriptor", descriptor.len()),
                None => scope.undissected(FindingKind::CutOff),
            },
            DeviceDescriptorResponse::ERROR_DESCRIPTOR_TYPE => scope.finding_here(FindingKind::Refused),
            _ => scope.octets("descriptor.data", "Descriptor", scope.remaining().len()),
        }
    }
}

impl<'a> Service<'a> for DeviceDescriptor<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        let descriptor_type = DeviceDescriptorResponse::descriptor_type(message)?;

        Some(Self { descriptor_type, message })
    }
}

// ================================================================================
// AD converter
// ================================================================================

impl Dissect for AdcRead {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("adc.channel", "Channel", 6, self.channel);
        scope.number("adc.count", "Number of readings", 8, self.count);
    }
}

impl Service<'_> for AdcRead {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

impl Dissect for AdcResult {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&AdcRead { channel: self.channel, count: self.count });
        scope.number("adc.sum", "Sum", 16, self.sum);
    }
}

impl Service<'_> for AdcResult {
    fn parse(message: &[u8]) -> Option<Self> {
        AdcResponse::parse(message)
    }
}

// ================================================================================
// Manufacturer
// ================================================================================

impl Dissect for UserManufacturerInfo {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.hex("manufacturer.id", "Manufacturer", 8, self.manufacturer);
        scope.octets("manufacturer.data", "Manufacturer specific", self.manufacturer_specific.len());
    }
}

impl Service<'_> for UserManufacturerInfo {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

// ================================================================================
// Restart (03/03/07 §3.4.2.2, 03/05/02 §3.7.1)
// ================================================================================

pub(super) struct Restart {
    is_master_reset: bool,
    direction: RestartDirection,
}

/// Both share an APCI, and a bit tells them apart.
enum RestartDirection {
    Request(RestartParsed),
    Response { error: RestartError, process_time: u16 },
}

impl Dissect for Restart {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let is_response = matches!(self.direction, RestartDirection::Response { .. });

        scope.flag("restart.response", "Response", is_response, ["No", "Yes"]);
        scope.reserved(4);
        scope.flag("restart.type", "Restart type", self.is_master_reset, ["Basic restart", "Master reset"]);

        match &self.direction {
            RestartDirection::Request(request) => {
                if let RestartType::MasterReset(erase_code) = request.restart_type() {
                    scope.named("restart.erase_code", "Erase code", 8, request.erase_code, erase_code);
                    scope.number("restart.channel", "Channel", 8, request.channel);
                }
            }
            RestartDirection::Response { error, process_time } => {
                let code = u8::from(*error);
                scope.named("restart.error", "Error code", 8, code, error);
                if code != 0 {
                    scope.finding_here(FindingKind::Refused);
                }
                scope.number("restart.process_time", "Process time in seconds", 16, *process_time);
            }
        }
    }
}

impl Service<'_> for Restart {
    fn parse(message: &[u8]) -> Option<Self> {
        let flags = *message.get(offsets::MSG_APCI + 1)?;

        let direction = if flags & 0x20 == 0 {
            RestartDirection::Request(RestartParsed::parse(message)?)
        } else {
            let (error, process_time) = RestartResponse::parse(message)?;
            RestartDirection::Response { error, process_time }
        };

        Some(Self { is_master_reset: flags & 0x01 != 0, direction })
    }
}
