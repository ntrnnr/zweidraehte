//! What the value of a property means, for a view that shows properties and not
//! the telegrams they came with.

use zweidraehte_proto::dpt::{InterfaceObjectType, KNXVersion};
use zweidraehte_proto::messages::apdu::load_control::{LoadState, RunState};
use zweidraehte_proto::pdt::PropertyDataType;
use zweidraehte_proto::pid;

/// More elements than this are a table, which nobody reads in one line.
const MOST_ELEMENTS: usize = 8;

/// Say in words or numbers what a device holds in `property_id`.
///
/// The standard knows more of some properties than their data type tells. The
/// others go by `data_type` alone. `None` if neither says more than the octets
/// do, and for a key.
pub fn interpret_property(
    object: Option<InterfaceObjectType>,
    property_id: u16,
    data_type: PropertyDataType,
    octets: &[u8],
) -> Option<String> {
    if pid::is_secret(object, property_id) {
        return None;
    }

    match (property_id, octets) {
        (pid::OBJECT_TYPE, &[high, low]) => {
            return Some(InterfaceObjectType::from(u16::from_be_bytes([high, low])).to_string());
        }
        (pid::LOAD_STATE_CONTROL, &[state]) => return Some(LoadState::try_from(state).ok()?.to_string()),
        (pid::RUN_STATE_CONTROL, &[state]) => return Some(RunState::try_from(state).ok()?.to_string()),
        _ => {}
    }

    let width = usize::from(data_type.element_size(false));
    if width == 0 || octets.is_empty() || !octets.len().is_multiple_of(width) || octets.len() / width > MOST_ELEMENTS {
        return None;
    }
    let elements: Option<Vec<String>> =
        octets.chunks_exact(width).map(|element| interpret_element(data_type, element)).collect();

    Some(elements?.join(", "))
}

fn interpret_element(data_type: PropertyDataType, element: &[u8]) -> Option<String> {
    // TODO: dates, times, floats and scalings, which the values of group
    // objects have parsers for.
    Some(match (data_type.name()?, element) {
        ("PDT_CHAR", &[octet]) => octet.cast_signed().to_string(),
        ("PDT_UNSIGNED_CHAR" | "PDT_ENUM8", &[octet]) => octet.to_string(),
        ("PDT_INT", &[high, low]) => i16::from_be_bytes([high, low]).to_string(),
        ("PDT_UNSIGNED_INT", &[high, low]) => u16::from_be_bytes([high, low]).to_string(),
        ("PDT_LONG", &[a, b, c, d]) => i32::from_be_bytes([a, b, c, d]).to_string(),
        ("PDT_UNSIGNED_LONG", &[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]).to_string(),
        ("PDT_VERSION", &[high, low]) => format!("{:?}", KNXVersion(u16::from_be_bytes([high, low]))),
        ("PDT_BINARY_INFORMATION", &[octet]) => (octet & 1).to_string(),
        ("PDT_BITSET8", &[octet]) => format!("{octet:08b}"),
        ("PDT_BITSET16", &[high, low]) => format!("{high:08b} {low:08b}"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interpret(property_id: u16, data_type: &str, octets: &[u8]) -> Option<String> {
        let data_type = PropertyDataType::from_name(data_type).expect("literal is a type");

        interpret_property(Some(InterfaceObjectType::Device), property_id, data_type, octets)
    }

    #[test]
    fn a_value_goes_by_its_property_first_and_by_its_type_otherwise() {
        let said = |property_id, data_type, octets: &[u8]| interpret(property_id, data_type, octets);

        assert_eq!(said(pid::OBJECT_TYPE, "PDT_UNSIGNED_INT", &[0, 1]).as_deref(), Some("AddressTable"));
        assert_eq!(said(pid::LOAD_STATE_CONTROL, "PDT_CONTROL", &[1]).as_deref(), Some("Loaded"));
        assert_eq!(said(25, "PDT_VERSION", &[0x10, 0x00]).as_deref(), Some("2.0.0"));
        assert_eq!(said(200, "PDT_INT", &[0xFF, 0xFE, 0, 7]).as_deref(), Some("-2, 7"));
        assert_eq!(said(14, "PDT_BITSET8", &[5]).as_deref(), Some("00000101"));
    }

    #[test]
    fn what_says_no_more_than_the_octets_is_left_out() {
        assert_eq!(interpret(11, "PDT_GENERIC_06", &[0, 0xFA, 1, 2, 3, 4]), None);
        assert_eq!(interpret(200, "PDT_UNSIGNED_INT", &[1, 2, 3]), None, "half an element");
        assert_eq!(interpret(200, "PDT_UNSIGNED_CHAR", &[]), None);
        assert_eq!(interpret(200, "PDT_UNSIGNED_CHAR", &[0; 9]), None, "a table");
    }
}
