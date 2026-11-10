//! The KNX-RF light-switch products, rendered in-process.
//!
//! The RF counterparts of [`super::bcu2_light_switch_product`]: the shipping
//! light-switch application on mask 27B0, plain and Data Secure, as
//! `gen_light_switch_mtxml` declares them and as the
//! [`super::rf_light_switch_stack`] DUTs run them. The configuration runner
//! commissions those DUTs from these products, so the hardware entry
//! carries the RF capabilities a project's RF line checks.

use devices::light_switch::params::{DEFAULT_PARAM_BYTES, LIGHT_SWITCH_VIRTUAL_PARAMS};
use devices::light_switch::{
    DEVICE_DESCRIPTOR_RF, DEVICE_DESCRIPTOR_RF_SECURE, LightSwitchDevice, LightSwitchParams, comm_objs,
};
use zweidraehte_knxprod::{
    ApplicationProgramDef, KnxprodBuilder, KnxprodOutput, RfRxCapabilities, RfTxCapabilities, SingleDeviceDef,
};

/// The plain RF light switch's complete package content.
pub fn generate_output() -> Result<KnxprodOutput, String> {
    generate(false)
}

/// The Data Secure RF light switch's complete package content.
pub fn generate_secure_output() -> Result<KnxprodOutput, String> {
    generate(true)
}

fn generate(secure: bool) -> Result<KnxprodOutput, String> {
    let app = ApplicationProgramDef {
        name: if secure { "LightSwitch2RFSecure" } else { "LightSwitch2RF" },
        device: if secure { &DEVICE_DESCRIPTOR_RF_SECURE } else { &DEVICE_DESCRIPTOR_RF },
        params: LightSwitchParams::ETS_PARAMS_EXT,
        virtual_params: Some(LIGHT_SWITCH_VIRTUAL_PARAMS),
        param_defaults: &DEFAULT_PARAM_BYTES,
        comm_objects: comm_objs::LightSwitchComObjects::ETS_COMM_OBJECTS,
        comm_object_refs: comm_objs::LightSwitchComObjects::ETS_COMM_OBJECT_REFS,
        union_fields: Some(LightSwitchParams::ETS_UNIONS),
        channel_name: "General",
        absolute_segment_address: None,
        bcu2_layout: None,
        system7_layout: None,
        application_hash: None,
        non_reg_relevant_data_version: None,
        replaces_versions: None,
        application_data_hash: None,
        // The auto-generated Dynamic section is enough for a download —
        // the shipping page layout only shapes the ETS UI.
        page_layout: None,
        modules: None,
        baggages: None,
        translations: None,
        bus_interfaces: None,
        additional_addresses_count: None,
        ip_config: None,
        is_secure_enabled: secure.then_some(true),
        max_user_entries: None,
        max_tunneling_user_entries: None,
        // The shipping secure RF declaration (`gen_light_switch_mtxml`).
        max_security_individual_address_entries: secure.then_some(32),
        max_security_group_key_table_entries: secure.then_some(10),
        max_security_p2p_key_table_entries: secure.then_some(0),
    };

    KnxprodBuilder::single_device(SingleDeviceDef {
        app: &app,
        serial_number: if secure {
            LightSwitchDevice::HARDWARE_TYPE_RF_SECURE
        } else {
            LightSwitchDevice::HARDWARE_TYPE_RF
        },
        hardware_version: 1,
        hardware_name: if secure { "2-Button Light Switch RF Secure" } else { "2-Button Light Switch RF" },
        product_name: if secure { "Light Switch 2-fold (RF, Secure)" } else { "Light Switch 2-fold (RF)" },
        order_number: if secure { "LS-0002-RF-SEC" } else { "LS-0002-RF" },
        is_rail_mounted: false,
        catalog_section: "Push Buttons",
        is_ip_enabled: None,
        is_rf_retransmitter: Some(false),
        rf_rx_capabilities: Some(RfRxCapabilities::Ready),
        rf_tx_capabilities: Some(RfTxCapabilities::Ready),
    })
    .generate_all()
    .map_err(|e| format!("generating the RF light-switch product file: {e}"))
}
