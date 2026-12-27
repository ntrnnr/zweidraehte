//! `A_GroupValue_Write` and `A_GroupValue_Response` (03/03/07 §3.1).

use zweidraehte_proto::messages::apdu::group_value::GroupValue;

use crate::dissect::{Dissect, Service};
use crate::field::Value;
use crate::scope::Scope;

impl Dissect for GroupValue<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        match *self {
            GroupValue::Short(value) => scope.group_value(6, Value::Short(value)),
            GroupValue::Full(octets) => {
                scope.reserved(6);
                scope.group_value(octets.len() * 8, Value::Octets(octets.to_vec()));
            }
        }
    }
}

impl<'a> Service<'a> for GroupValue<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        Self::parse(message)
    }
}
