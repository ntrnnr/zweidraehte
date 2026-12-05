//! Hardware MTXML Generator - Creates Hardware.mtxml files.

use zweidraehte_ets_files::schema::KnxSchemaVersion;
use zweidraehte_ets_files::schema::{
    ApplicationProgramRef, Hardware, Hardware2Program, Hardware2Programs, HardwareKnx, Product, Products,
};

use super::builder::AppProgramRef;
use super::{ApplicationProgramDef, GeneratorError, HardwareDef, medium_type_from_mask};

/// Generator for creating Hardware MTXML files.
pub struct HardwareGenerator;

impl HardwareGenerator {
    /// Generate Hardware XML from multiple hardware definitions.
    ///
    /// Creates a single Hardware.xml containing all hardware elements, each with
    /// their products and hardware-to-program links.
    pub fn generate_multi(
        manufacturer_id: u16,
        hardware_defs: &[HardwareDef],
        application_programs: &[&ApplicationProgramDef],
        schema_version: Option<KnxSchemaVersion>,
    ) -> Result<String, GeneratorError> {
        let knx = Self::build_hardware_knx_multi(manufacturer_id, hardware_defs, application_programs, schema_version);
        Self::serialize(&knx)
    }

    /// Build a Hardware KNX document from multiple hardware definitions.
    fn build_hardware_knx_multi(
        manufacturer_id: u16,
        hardware_defs: &[HardwareDef],
        application_programs: &[&ApplicationProgramDef],
        schema_version: Option<KnxSchemaVersion>,
    ) -> HardwareKnx {
        let manuf_str = format!("M-{:04X}", manufacturer_id);

        let mut knx = HardwareKnx::default();

        if let Some(version) = schema_version {
            knx.xmlns = version.namespace_url();
            knx.tool_version = version.tool_version().to_string();
        }

        knx.manufacturer_data.manufacturer.ref_id = manuf_str.clone();

        let mut hardware_elements = Vec::new();

        for hw_def in hardware_defs {
            let serial_hex = hw_def.serial_number.iter().map(|b| format!("{:02X}", b)).collect::<String>();
            let hardware_id = format!("{}_H-{}-{}", manuf_str, serial_hex, hw_def.hardware_version);

            // Build Products
            let products: Vec<Product> = hw_def
                .products
                .iter()
                .map(|p| {
                    let product_id =
                        format!("{}_P-{}", hardware_id, super::mtxml::MtxmlGenerator::encode_id(p.order_number));

                    Product {
                        id: product_id,
                        text: p.name.to_string(),
                        order_number: p.order_number.to_string(),
                        is_rail_mounted: p.is_rail_mounted,
                        visible_description: p.visible_description.map(|s| s.to_string()),
                        default_language: "en-US".to_string(),
                    }
                })
                .collect();

            // Build Hardware2Programs — one per referenced application program
            let h2p_elements: Vec<Hardware2Program> = hw_def
                .application_programs
                .iter()
                .map(|&AppProgramRef(app_idx)| {
                    let app = application_programs[app_idx];
                    let app_hash = app.application_hash.unwrap_or("0000");
                    let app_id = format!(
                        "{}_A-{:04X}-{:02X}-{}",
                        manuf_str, app.device.application_id, app.device.application_version, app_hash
                    );
                    let h2p_id = format!(
                        "{}_HP-{:04X}-{:02X}-{}",
                        hardware_id, app.device.application_id, app.device.application_version, app_hash
                    );

                    Hardware2Program {
                        id: h2p_id,
                        medium_types: medium_type_from_mask(app.device.mask_version.as_u16()).to_string(),
                        coupler_capabilities: String::new(),
                        rf_rx_capabilities: None,
                        rf_tx_capabilities: None,
                        application_program_refs: vec![ApplicationProgramRef { ref_id: app_id }],
                        loaded_image: None,
                        check_sums: None,
                    }
                })
                .collect();

            hardware_elements.push(Hardware {
                id: hardware_id,
                name: hw_def.name.to_string(),
                serial_number: serial_hex,
                version_number: u16::from(hw_def.hardware_version),
                bus_current: hw_def.bus_current.map(f32::from),
                has_individual_address: true,
                has_application_program: true,
                has_application_program_2: false,
                is_ip_enabled: hw_def.is_ip_enabled,
                is_rf_retransmitter: hw_def.is_rf_retransmitter,
                // The generator describes no PL110 repeaters.
                is_power_line_repeater: None,
                // The generator describes no couplers.
                is_coupler: false,
                rf_rx_capabilities: hw_def.rf_rx_capabilities.map(|c| c.as_str().to_string()),
                rf_tx_capabilities: hw_def.rf_tx_capabilities.map(|c| c.as_str().to_string()),
                products: Products { products },
                hardware2programs: Hardware2Programs { hardware2programs: h2p_elements },
            });
        }

        knx.manufacturer_data.manufacturer.hardware.hardware = hardware_elements;

        knx
    }

    /// Serialize the Hardware KNX document to XML string.
    fn serialize(knx: &HardwareKnx) -> Result<String, GeneratorError> {
        zweidraehte_ets_files::xml::to_string(knx).map_err(|error| GeneratorError::Serialization(error.to_string()))
    }
}
