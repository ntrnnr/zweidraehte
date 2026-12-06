//! Helper functions for schema types.

use super::com_objects::ComObjectPriority;

// ============================================================================
// Helper Functions
// ============================================================================

/// The ETS `ObjectSize` string of a value of `size_bits` bits.
///
/// Up to 7 bits a value is a bit field ("N Bit"); above that it takes
/// whole octets ("1 Byte", "N Bytes"). The value field types of a group
/// object table (03/05/01 Table 88) name every octet count from 1 to 248,
/// and 252: the most an extended frame carries.
///
/// # Panics
/// Panics on a width no value field type names, because no group object
/// table can describe such an object.
pub fn object_size_to_string(size_bits: u16) -> String {
    match size_bits {
        1..=7 => format!("{size_bits} Bit"),
        8 => "1 Byte".to_string(),
        _ => {
            let bytes = size_bits.div_ceil(8);

            assert!(matches!(bytes, 2..=248 | 252), "no group object value type holds {size_bits} bits");

            format!("{bytes} Bytes")
        }
    }
}

/// Convert DPT main/sub to ETS string format
pub fn dpt_to_string(dpt_main: u16, dpt_sub: u16) -> String {
    if dpt_sub == 0 { format!("DPT-{}", dpt_main) } else { format!("DPST-{}-{}", dpt_main, dpt_sub) }
}

/// The ETS `DatapointType` of an object or reference, if it has one.
///
/// DPT main number 0 is no datapoint type: the value is raw octets of
/// the object's size. That is the only way to declare an object wider
/// than 14 octets, since no datapoint type is.
pub fn datapoint_type_of(dpt_main: u16, dpt_sub: u16) -> Option<String> {
    (dpt_main != 0).then(|| dpt_to_string(dpt_main, dpt_sub))
}

/// Convert priority flags to ComObjectPriority
///
/// KNX priority values (from flags bits 0-1):
/// - 0 = System (NOT supported in ETS - will panic!)
/// - 1 = High (urgent)
/// - 2 = Alert (alarm)
/// - 3 = Low (normal)
///
/// # Panics
/// Panics if System priority (0) is specified, as it cannot be set in ETS.
pub fn priority_from_flags(flags: u8) -> ComObjectPriority {
    match flags & 0x03 {
        0 => panic!("System priority (0) cannot be used in ETS. Use Low (3), High (1), or Alert (2)."),
        1 => ComObjectPriority::High,
        2 => ComObjectPriority::Alert,
        _ => ComObjectPriority::Low,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_proto::com_object::ComObjectType;

    /// The generator's bits→string table and proto's string→type
    /// parser must agree on every byte width the two share, so a
    /// System 7/B product this crate writes reads back to the type the
    /// client's download engine expects. Pins the two tables across
    /// the crate boundary.
    #[test]
    fn object_size_strings_round_trip_through_the_type_parser() {
        // The bit widths the generator emits as "N Bit".
        for bits in 1u16..=7 {
            let s = object_size_to_string(bits);
            let ty = ComObjectType::from_ets_size_string(&s)
                .unwrap_or_else(|| panic!("proto cannot parse generator size {s:?}"));

            assert_eq!(ty.size_in_bytes().0, 1, "{s} is a sub-byte Uint");
        }

        // Every octet count a value field type names must map to the Byte
        // type of exactly that width, past the 14-octet table included.
        for bytes in (1u16..=248).chain([252]) {
            let s = object_size_to_string(bytes * 8);
            let ty = ComObjectType::from_ets_size_string(&s)
                .unwrap_or_else(|| panic!("proto cannot parse generator size {s:?}"));

            assert_eq!(ty.size_in_bytes().0, usize::from(bytes), "{s} width");
        }
    }

    /// Octet counts between 248 and 252 have no value field type.
    #[test]
    #[should_panic(expected = "no group object value type")]
    fn a_width_without_a_value_field_type_is_refused() {
        object_size_to_string(250 * 8);
    }
}
