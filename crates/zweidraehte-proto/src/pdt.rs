//! Property data types and their element widths.
//!
//! This is the one table of what a property data type's number means
//! (03/05/01 §4.10, the type octet of a property description). Everything
//! that sizes a property by a type known only at run time goes by it: a
//! device checking the length of a write, a tool reading a property a
//! device describes to it.
//!
//! The typed values a device declares its properties with
//! ([`crate::dpt`], `PDT_UnsignedInt` and its siblings) carry the same
//! numbers and widths as const parameters, where the compiler needs them;
//! a test there holds the two together.

/// A property data type by its KNX number (`PDT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PropertyDataType(pub u8);

impl PropertyDataType {
    pub const CONTROL: Self = Self(0);
    pub const CHAR: Self = Self(1);
    pub const UNSIGNED_CHAR: Self = Self(2);
    pub const INT: Self = Self(3);
    pub const UNSIGNED_INT: Self = Self(4);
    pub const LONG: Self = Self(8);
    pub const UNSIGNED_LONG: Self = Self(9);
    pub const GENERIC_02: Self = Self(18);
    pub const GENERIC_04: Self = Self(20);
    pub const GENERIC_10: Self = Self(26);
    pub const FUNCTION: Self = Self(62);

    /// Whether the type is an integer whose highest bit is a sign
    /// (`PDT_CHAR`, `PDT_INT`, `PDT_LONG`).
    pub const fn is_signed_integer(self) -> bool {
        matches!(self.0, 1 | 3 | 8)
    }

    /// The type named `name` in Master Data spelling, e.g. `PDT_UNSIGNED_CHAR`.
    pub fn from_name(name: &str) -> Option<Self> {
        let number = match name {
            "PDT_CONTROL" => 0,
            "PDT_CHAR" => 1,
            "PDT_UNSIGNED_CHAR" => 2,
            "PDT_INT" => 3,
            "PDT_UNSIGNED_INT" => 4,
            "PDT_KNX_FLOAT" => 5,
            "PDT_DATE" => 6,
            "PDT_TIME" => 7,
            "PDT_LONG" => 8,
            "PDT_UNSIGNED_LONG" => 9,
            "PDT_FLOAT" => 10,
            "PDT_DOUBLE" => 11,
            "PDT_CHAR_BLOCK" => 12,
            "PDT_POLL_GROUP_SETTINGS" => 13,
            "PDT_SHORT_CHAR_BLOCK" => 14,
            "PDT_DATE_TIME" => 15,
            "PDT_VARIABLE_LENGTH" => 16,
            "PDT_UTF-8" => 47,
            "PDT_VERSION" => 48,
            "PDT_ALARM_INFO" => 49,
            "PDT_BINARY_INFORMATION" => 50,
            "PDT_BITSET8" => 51,
            "PDT_BITSET16" => 52,
            "PDT_ENUM8" => 53,
            "PDT_SCALING" => 54,
            "PDT_NE_VL" => 60,
            "PDT_NE_FL" => 61,
            "PDT_FUNCTION" => 62,
            "PDT_ESCAPE" => 63,
            other => {
                // PDT_GENERIC_01 … PDT_GENERIC_20 are numbers 17 … 36.
                let generic = other.strip_prefix("PDT_GENERIC_")?;
                if generic.len() != 2 {
                    return None;
                }

                let width: u8 = generic.parse().ok()?;

                if !(1..=20).contains(&width) {
                    return None;
                }

                16 + width
            }
        };

        Some(Self(number))
    }

    /// Bytes per element for a read (`write = false`) or write.
    ///
    /// Only `PDT_CONTROL` differs by direction: one status byte is read, ten
    /// command bytes are written. Variable-length, function and unknown types
    /// have width 0; callers must not divide by it.
    pub const fn element_size(self, write: bool) -> u16 {
        match self.0 {
            0 => {
                if write {
                    10
                } else {
                    1
                }
            }
            1 | 2 => 1,
            3..=5 => 2,
            6 | 7 => 3,
            8..=10 => 4,
            11 => 8,
            12 => 10,
            13 => 3,
            14 => 5,
            15 => 8,
            generic @ 17..=36 => (generic - 16) as u16,
            48 => 2,
            49 => 6,
            50 | 51 => 1,
            52 => 2,
            53 | 54 => 1,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_follow_the_element_size_table() {
        let width = |name| PropertyDataType::from_name(name).unwrap().element_size(true);

        assert_eq!(PropertyDataType::CONTROL.element_size(false), 1);
        assert_eq!(width("PDT_CONTROL"), 10);
        assert_eq!(width("PDT_UNSIGNED_CHAR"), 1);
        assert_eq!(width("PDT_UNSIGNED_INT"), 2);
        assert_eq!(width("PDT_POLL_GROUP_SETTINGS"), 3);
        assert_eq!(width("PDT_SHORT_CHAR_BLOCK"), 5);
        assert_eq!(width("PDT_GENERIC_01"), 1);
        assert_eq!(width("PDT_GENERIC_18"), 18);
        assert_eq!(width("PDT_GENERIC_20"), 20);
        assert_eq!(width("PDT_VERSION"), 2);
        assert_eq!(width("PDT_ALARM_INFO"), 6);
        assert_eq!(width("PDT_BITSET16"), 2);
        assert_eq!(width("PDT_SCALING"), 1);

        for variable in ["PDT_VARIABLE_LENGTH", "PDT_UTF-8", "PDT_NE_VL", "PDT_NE_FL", "PDT_FUNCTION", "PDT_ESCAPE"] {
            assert_eq!(width(variable), 0, "{variable}");
        }
    }

    #[test]
    fn unknown_names_are_rejected() {
        for name in ["PDT_GENERIC_21", "PDT_GENERIC_00", "PDT_GENERIC_1", "PDT_SOMETHING", "UNSIGNED_CHAR"] {
            assert_eq!(PropertyDataType::from_name(name), None, "{name}");
        }
    }
}
