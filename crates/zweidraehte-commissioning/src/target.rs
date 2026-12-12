//! Static target acquisition policy before any device can be discovered.

use zweidraehte_download::profile::{SerialAddressing, mask_serial_addressing};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::ProductData;

/// Evidence for serial-number management from the exact product mask entry.
/// Unknown evidence never authorizes a serial-number shortcut.
/// This selects acquisition before discovery; live profile validation remains
/// necessary before programming.
///
/// Exhaustive by design: support is known present, known absent, or unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialAddressingSupport {
    Supported,
    Unsupported,
    Unknown,
}

impl SerialAddressingSupport {
    /// Inspect the exact product entry without live discovery.
    ///
    /// A device is addressed by serial number only where the profile of its
    /// mask requires the feature of every device. A profile that leaves it
    /// to the device is no evidence either way.
    pub fn for_product(product: &ProductData, master_data: &MasterData) -> Self {
        // A product's full mask identifier selects the entry, including any
        // descriptor qualifier.
        let Some(mask) = master_data.get_mask_version(product.mask_version_id()) else {
            return Self::Unknown;
        };

        match mask_serial_addressing(mask) {
            Some(SerialAddressing::Required) => Self::Supported,
            Some(SerialAddressing::Unsupported) => Self::Unsupported,
            Some(SerialAddressing::Optional) | None => Self::Unknown,
        }
    }

    /// Return a usable serial only when the product declares support.
    pub fn serial_target(self, serial: Option<[u8; 6]>) -> Option<[u8; 6]> {
        serial.filter(|serial| self == Self::Supported && *serial != [0; 6])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_catalog_evidence_controls_serial_addressing() {
        let catalog: MasterData = (r#"
            <KNX xmlns="http://knx.org/xml/project/23"><MasterData Version="1"><MaskVersions>
              <MaskVersion Id="MV-0012" MaskVersion="18" Name="BCU1" ManagementModel="Bcu1"/>
              <MaskVersion Id="MV-0020" MaskVersion="32" Name="BCU2" ManagementModel="Bcu2"/>
              <MaskVersion Id="MV-0705" MaskVersion="1797" Name="System 7" ManagementModel="BimM112"/>
              <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB"/>
              <MaskVersion Id="MV-FFFF" MaskVersion="65535" Name="Future" ManagementModel="Future"/>
              <MaskVersion Id="MV-57B0-01" MaskVersion="22448" Name="Exact 1" ManagementModel="SystemB"/>
              <MaskVersion Id="MV-57B0-02" MaskVersion="22448" Name="Exact 2" ManagementModel="None"/>
              <MaskVersion Id="MV-0911" MaskVersion="2321" Name="Coupler 0911" ManagementModel="Bcu1"/>
              <MaskVersion Id="MV-0912" MaskVersion="2322" Name="Coupler 0912" ManagementModel="Bcu1"/>
              <MaskVersion Id="MV-091A" MaskVersion="2330" Name="Coupler 091A" ManagementModel="Bcu1"/>
              <MaskVersion Id="MV-1900" MaskVersion="6400" Name="7.1 PL" ManagementModel="BimM112"/>
              <MaskVersion Id="MV-2920" MaskVersion="10528" Name="Coupler 2920" ManagementModel="SystemB"/>
            </MaskVersions></MasterData></KNX>"#)
            .parse()
            .expect("catalog");

        for (id, expected) in [
            ("MV-0012", SerialAddressingSupport::Unsupported),
            ("MV-0020", SerialAddressingSupport::Supported),
            ("MV-0705", SerialAddressingSupport::Supported),
            ("MV-07B0", SerialAddressingSupport::Supported),
            ("", SerialAddressingSupport::Unknown),
            ("MV-ABCD", SerialAddressingSupport::Unknown),
            ("MV-FFFF", SerialAddressingSupport::Unknown),
            ("MV-57B0-01", SerialAddressingSupport::Supported),
            ("MV-57B0-02", SerialAddressingSupport::Unsupported),
            ("MV-57B0", SerialAddressingSupport::Unknown),
            // Couplers share the management model of end devices, and
            // their profiles differ from those: the feature is optional up
            // to Coupler 1.2 and mandatory for the routers after it.
            ("MV-0911", SerialAddressingSupport::Unknown),
            ("MV-0912", SerialAddressingSupport::Unknown),
            ("MV-091A", SerialAddressingSupport::Supported),
            ("MV-1900", SerialAddressingSupport::Unknown),
            ("MV-2920", SerialAddressingSupport::Supported),
        ] {
            let product = ProductData::default().with_fixture_mask_version_id(id);
            let support = SerialAddressingSupport::for_product(&product, &catalog);
            assert_eq!(support, expected, "{id}");

            let serial = [0, 0xFA, 0, 0, 0, 1];
            assert_eq!(
                support.serial_target(Some(serial)),
                (expected == SerialAddressingSupport::Supported).then_some(serial)
            );
            assert_eq!(support.serial_target(Some([0; 6])), None);
            assert_eq!(support.serial_target(None), None);
        }
    }
}
