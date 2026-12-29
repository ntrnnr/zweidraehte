//! Network parameters, for broadcasts and system broadcasts.

use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::network_parameter::NetworkParameterInfoReport;
use zweidraehte_proto::messages::apdu::system_network_parameter::{
    SystemNetworkParameterRead, SystemNetworkParameterWrite,
};

use crate::contents::PropertyId;
use crate::dissect::{Dissect, Read, Response, Service, Write};
use crate::scope::Scope;

/// What a device compares, and in an answer also what it found, up to the end
/// of the service. How long the first part is depends on the parameter.
struct TestInfo {
    has_result: bool,
}

impl Dissect for TestInfo {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let label = if self.has_result { "Test info and result" } else { "Test info" };

        scope.octets("parameter.test_info", label, scope.remaining().len());
    }
}

/// What a parameter is set to, up to the end of the service.
struct ParameterValue;

impl Dissect for ParameterValue {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("parameter.value", "Value", scope.remaining().len());
    }
}

// ================================================================================
// A_NetworkParameter_*
// ================================================================================

impl Dissect for NetworkParameterInfoReport {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let object_type = InterfaceObjectType::from(self.object_type);

        scope.add(&object_type);
        scope.add(&PropertyId { bits: 8, object: Some(object_type), id: self.property_id.into() });
    }
}

impl Dissect for Read<NetworkParameterInfoReport> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        scope.add(&TestInfo { has_result: false });
    }
}

impl Service<'_> for Read<NetworkParameterInfoReport> {
    fn parse(message: &[u8]) -> Option<Self> {
        NetworkParameterInfoReport::parse(message).map(Self)
    }
}

impl Dissect for Response<NetworkParameterInfoReport> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        scope.add(&TestInfo { has_result: true });
    }
}

impl Service<'_> for Response<NetworkParameterInfoReport> {
    fn parse(message: &[u8]) -> Option<Self> {
        NetworkParameterInfoReport::parse(message).map(Self)
    }
}

impl Dissect for Write<NetworkParameterInfoReport> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        scope.add(&ParameterValue);
    }
}

impl Service<'_> for Write<NetworkParameterInfoReport> {
    fn parse(message: &[u8]) -> Option<Self> {
        NetworkParameterInfoReport::parse(message).map(Self)
    }
}

// ================================================================================
// A_SystemNetworkParameter_*
// ================================================================================

/// The parameter, with which all of these services begin.
struct SystemParameter {
    object_type: InterfaceObjectType,
    property_id: u16,
}

impl Dissect for SystemParameter {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.object_type);
        scope.add(&PropertyId { bits: 12, object: Some(self.object_type), id: self.property_id });
        scope.reserved(4);
    }
}

/// Request and answer have the same layout.
impl Dissect for SystemNetworkParameterRead {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&SystemParameter { object_type: self.object_type.into(), property_id: self.pid });
        scope.number("parameter.operand", "Operand", 8, self.operand);
    }
}

impl Dissect for Read<SystemNetworkParameterRead> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        scope.add(&TestInfo { has_result: false });
    }
}

impl Service<'_> for Read<SystemNetworkParameterRead> {
    fn parse(message: &[u8]) -> Option<Self> {
        SystemNetworkParameterRead::parse(message).map(Self)
    }
}

impl Dissect for Response<SystemNetworkParameterRead> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        scope.add(&TestInfo { has_result: true });
    }
}

impl Service<'_> for Response<SystemNetworkParameterRead> {
    fn parse(message: &[u8]) -> Option<Self> {
        SystemNetworkParameterRead::parse(message).map(Self)
    }
}

impl Dissect for SystemNetworkParameterWrite {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&SystemParameter { object_type: self.object_type.into(), property_id: self.pid });
        scope.add(&ParameterValue);
    }
}

impl Service<'_> for SystemNetworkParameterWrite {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}
