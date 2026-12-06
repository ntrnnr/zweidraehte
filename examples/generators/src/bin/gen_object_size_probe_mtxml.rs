//! Generate MTXML / knxprod from the object size probe definition.
//!
//! Produces a single-device KNX/IP package whose objects are 1 bit and
//! 14, 15, 20, 31 and 50 octets wide, to observe which object table type
//! code a configuration tool writes for each (see
//! `devices::object_size_probe`).
//!
//! Usage (from the repository root, where `converter_key.xml` lives):
//!   cargo run --bin gen_object_size_probe_mtxml              # MTXML only
//!   cargo run --bin gen_object_size_probe_mtxml -- --knxprod  # signed .knxprod package

use std::env;
use std::path::PathBuf;
use zweidraehte_generators::{ProductOutput, run_generator};

use devices::object_size_probe::{DEVICE_DESCRIPTOR, ObjectSizeProbeComObjects, ObjectSizeProbeParams, SERIAL_NUMBER};
use zweidraehte_ets_files::schema::KnxSchemaVersion;
use zweidraehte_ets_files::signing::MasterDataSource;
use zweidraehte_knxprod::{ApplicationProgramDef, KnxprodBuilder, SingleDeviceDef};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    // No parameters — zero bytes.
    let defaults = ObjectSizeProbeParams::default();
    let param_bytes = zweidraehte_generators::params_as_bytes(&defaults);

    let app = ApplicationProgramDef {
        name: "ObjectSizeProbe",
        device: &DEVICE_DESCRIPTOR,
        params: ObjectSizeProbeParams::ETS_PARAMS_EXT,
        virtual_params: None,
        param_defaults: param_bytes,
        comm_objects: ObjectSizeProbeComObjects::ETS_COMM_OBJECTS,
        comm_object_refs: ObjectSizeProbeComObjects::ETS_COMM_OBJECT_REFS,
        union_fields: None,
        channel_name: "General",
        absolute_segment_address: None,
        bcu2_layout: None,
        system7_layout: None,
        application_hash: None,
        non_reg_relevant_data_version: None,
        replaces_versions: None,
        application_data_hash: None,
        page_layout: None,
        modules: None,
        baggages: None,
        translations: None,
        bus_interfaces: None,
        additional_addresses_count: None,
        ip_config: Some("Tool"),
        is_secure_enabled: None,
        max_user_entries: None,
        max_tunneling_user_entries: None,
        max_security_individual_address_entries: None,
        max_security_group_key_table_entries: None,
        max_security_p2p_key_table_entries: None,
    };

    let out_dir: PathBuf = ["out", app.name].iter().collect();

    let builder = KnxprodBuilder::single_device(SingleDeviceDef {
        app: &app,
        serial_number: SERIAL_NUMBER,
        hardware_version: 1,
        hardware_name: "Object Size Probe",
        product_name: "Object Size Probe (KNX/IP)",
        order_number: "OSP-001",
        is_rail_mounted: false,
        catalog_section: "Test Devices",
        is_ip_enabled: Some(true),
        is_rf_retransmitter: None,
        rf_rx_capabilities: None,
        rf_tx_capabilities: None,
    })
    .schema_version(KnxSchemaVersion::V20);

    let format = ProductOutput::from_args(env::args().skip(1));
    run_generator(
        builder.master_data(MasterDataSource::Download).converter_key_file("converter_key.xml"),
        &out_dir,
        format,
        std::io::stdout().lock(),
    )?;

    if format == ProductOutput::Mtxml {
        println!("\nAll MTXML files generated successfully!");
        println!("Tip: Use --knxprod flag to also generate a signed .knxprod package");
    }

    Ok(())
}
