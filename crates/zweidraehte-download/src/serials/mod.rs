//! Serial numbers known not to be unique.
//!
//! Loads use serial numbers to address a device, recognize it across programming
//! sessions, and bind its security state. A placeholder or a number shared by
//! several units cannot identify a device for any of these purposes.
//!
//! [`shipped.toml`](shipped.toml) lists the exceptions by manufacturer. A match
//! disqualifies the serial number regardless of the product that reports it.
// TODO: let a caller replace or extend the table, as it can the quirks.

use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    /// Serial numbers known to be nonunique across manufacturers.
    any_manufacturer: Vec<u32>,
    #[serde(rename = "rule")]
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    manufacturers: Vec<u16>,
    /// The bits of a manufacturer identifier the rule compares; all of
    /// them unless it says otherwise.
    #[serde(default = "every_bit")]
    manufacturer_mask: u16,
    /// Every number of the manufacturers.
    #[serde(default)]
    all: bool,
    /// Single numbers, sorted.
    #[serde(default)]
    numbers: Vec<u32>,
    /// Inclusive ranges.
    #[serde(default)]
    ranges: Vec<(u32, u32)>,
    #[serde(default)]
    masked: Vec<Masked>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Masked {
    mask: u32,
    value: u32,
}

fn every_bit() -> u16 {
    0xFFFF
}

impl Rule {
    fn names(&self, manufacturer: u16, number: u32) -> bool {
        self.manufacturers.contains(&(manufacturer & self.manufacturer_mask))
            && (self.all
                || self.numbers.binary_search(&number).is_ok()
                || self.ranges.iter().any(|(first, last)| (*first..=*last).contains(&number))
                || self.masked.iter().any(|masked| number & masked.mask == masked.value))
    }
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| toml::from_str(include_str!("shipped.toml")).expect("the shipped table is tested to parse"))
}

/// Whether `serial` is known to name more than one device.
///
/// The unset values are among them: a serial number of zeroes or of FFh
/// octets is one no device was ever given.
pub fn is_shared(serial: &[u8; 6]) -> bool {
    let manufacturer = u16::from_be_bytes([serial[0], serial[1]]);
    let number = u32::from_be_bytes([serial[2], serial[3], serial[4], serial[5]]);
    let table = table();
    table.any_manufacturer.contains(&number) || table.rules.iter().any(|rule| rule.names(manufacturer, number))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serial(manufacturer: u16, number: u32) -> [u8; 6] {
        let (m, n) = (manufacturer.to_be_bytes(), number.to_be_bytes());
        [m[0], m[1], n[0], n[1], n[2], n[3]]
    }

    #[test]
    fn the_shipped_table_parses_and_keeps_its_numbers_sorted() {
        for rule in &table().rules {
            assert!(rule.numbers.windows(2).all(|pair| pair[0] < pair[1]), "{:04X?}", rule.manufacturers);
            assert!(rule.ranges.iter().all(|(first, last)| first <= last), "{:04X?}", rule.manufacturers);
            assert!(
                rule.all || !(rule.numbers.is_empty() && rule.ranges.is_empty() && rule.masked.is_empty()),
                "{:04X?} names no number",
                rule.manufacturers
            );
        }
    }

    #[test]
    fn an_unset_serial_number_names_no_device() {
        assert!(is_shared(&[0; 6]));
        assert!(is_shared(&[0xFF; 6]));

        // The number alone decides, whoever the manufacturer.
        assert!(is_shared(&serial(0x00FA, 0)));
        assert!(is_shared(&serial(0x00FA, 0xFFFF_FFFF)));
    }

    #[test]
    fn a_manufacturers_numbers_are_judged_by_its_own_rule() {
        // A single number, a range with its ends, a number under a mask.
        assert!(is_shared(&serial(0x0002, 1)));
        assert!(!is_shared(&serial(0x0002, 2)));
        assert!(is_shared(&serial(0x0083, 0x6FFF_FFFF)));
        assert!(!is_shared(&serial(0x0083, 0x7000_0000)));
        assert!(is_shared(&serial(0x0076, 0x12FF_FFFF)));
        assert!(!is_shared(&serial(0x0076, 0x12FF_FFFE)));

        // The same number under another manufacturer is nobody's rule.
        assert!(!is_shared(&serial(0x00FA, 1)));
        assert!(!is_shared(&serial(0x00FA, 0x6FFF_FFFF)));
    }

    #[test]
    fn some_manufacturer_identifiers_are_none() {
        // Printable text where an identifier belongs.
        assert!(is_shared(&serial(0x3030, 0x1234_5678)));

        // An identifier with nothing set outside bits 8 to 11 has no
        // unique number below 01000000h.
        assert!(is_shared(&serial(0x0100, 0x00FF_FFFF)));
        assert!(!is_shared(&serial(0x0100, 0x0100_0000)));
        assert!(!is_shared(&serial(0x0101, 0x00FF_FFFF)));
    }
}
