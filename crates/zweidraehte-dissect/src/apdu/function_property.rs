//! Function properties, by object index and by object type.
//!
//! [`Write`] stands for both requests, as also the one for the state carries
//! data to the device.

use zweidraehte_proto::messages::apdu::function_property::FunctionPropertyHeader;
use zweidraehte_proto::messages::apdu::property_ext::FunctionPropertyExtHeader;

use crate::contents::ReturnCode;
use crate::dissect::{Dissect, Response, Service, Write};
use crate::finding::FindingKind;
use crate::scope::Scope;

use super::property::{IndexedProperty, TypedProperty};

/// Data up to the end of the service.
struct FunctionData;

impl Dissect for FunctionData {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("function.data", "Data", scope.remaining().len());
    }
}

/// An answer: a return code with data. Without one it is not a function
/// property (03/03/07 §3.4.8.3).
fn dissect_answer(scope: &mut Scope<'_>, return_code: impl FnOnce(u8) -> ReturnCode) {
    match scope.remaining().first() {
        Some(&code) => scope.add(&return_code(code)),
        None => scope.finding(FindingKind::Refused),
    }
    scope.add(&FunctionData);
}

// ================================================================================
// A_FunctionProperty*
// ================================================================================

impl From<&FunctionPropertyHeader> for IndexedProperty {
    fn from(header: &FunctionPropertyHeader) -> Self {
        Self { object_index: header.object_idx.into(), property_id: header.prop_id }
    }
}

impl Dissect for Write<FunctionPropertyHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&IndexedProperty::from(&self.0));
        scope.add(&FunctionData);
    }
}

impl Service<'_> for Write<FunctionPropertyHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        FunctionPropertyHeader::parse(message).map(Self)
    }
}

impl Dissect for Response<FunctionPropertyHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let property = IndexedProperty::from(&self.0);

        scope.add(&property);
        dissect_answer(scope, |code| ReturnCode {
            object: property.object_type(),
            property_id: property.property_id,
            code,
        });
    }
}

impl Service<'_> for Response<FunctionPropertyHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        FunctionPropertyHeader::parse(message).map(Self)
    }
}

// ================================================================================
// A_FunctionPropertyExt*
// ================================================================================

impl From<&FunctionPropertyExtHeader> for TypedProperty {
    fn from(header: &FunctionPropertyExtHeader) -> Self {
        Self { object_type: header.object_type, object_instance: header.object_instance, property_id: header.prop_id }
    }
}

impl Dissect for Write<FunctionPropertyExtHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&TypedProperty::from(&self.0));
        scope.add(&FunctionData);
    }
}

impl Service<'_> for Write<FunctionPropertyExtHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        FunctionPropertyExtHeader::parse(message).map(Self)
    }
}

impl Dissect for Response<FunctionPropertyExtHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let property = TypedProperty::from(&self.0);

        scope.add(&property);
        dissect_answer(scope, |code| ReturnCode {
            object: Some(property.object_type()),
            property_id: property.property_id,
            code,
        });
    }
}

impl Service<'_> for Response<FunctionPropertyExtHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        FunctionPropertyExtHeader::parse(message).map(Self)
    }
}
