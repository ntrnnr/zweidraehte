//! The secure KNX/IP light-switch product, rendered in-process.
//!
//! The shipping secure light-switch application on mask 57B0, as
//! `gen_light_switch_mtxml` declares it, with one difference: its IP
//! configuration is tool-managed (`IPConfig="Tool"`). That is what makes a
//! network load give the device its routing multicast address, which the
//! configuration runner checks against [`super::ip_light_switch_stack`].

use devices::light_switch::params::{DEFAULT_PARAM_BYTES, LIGHT_SWITCH_VIRTUAL_PARAMS};
use devices::light_switch::{DEVICE_DESCRIPTOR_IP_SECURE, LightSwitchDevice, LightSwitchParams, comm_objs};
use zweidraehte_knxprod::{ApplicationProgramDef, KnxprodBuilder, KnxprodOutput, SingleDeviceDef};

/// The secure KNX/IP light switch's complete package content.
pub fn generate_output() -> Result<KnxprodOutput, String> {
    let app = ApplicationProgramDef {
        name: "LightSwitch2IPSecureTool",
        device: &DEVICE_DESCRIPTOR_IP_SECURE,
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
        page_layout: None,
        modules: None,
        baggages: None,
        translations: None,
        bus_interfaces: None,
        additional_addresses_count: None,
        ip_config: Some("Tool"),
        // The shipping secure IP declaration (`gen_light_switch_mtxml`).
        is_secure_enabled: Some(true),
        max_user_entries: Some(1),
        max_tunneling_user_entries: Some(0),
        max_security_individual_address_entries: Some(32),
        max_security_group_key_table_entries: Some(10),
        max_security_p2p_key_table_entries: Some(0),
    };

    KnxprodBuilder::single_device(SingleDeviceDef {
        app: &app,
        serial_number: LightSwitchDevice::HARDWARE_TYPE_IP_SECURE,
        hardware_version: 1,
        hardware_name: "2-Button Light Switch IP Secure",
        product_name: "Light Switch 2-fold (IP, Secure)",
        order_number: "LS-0002-IP-SEC",
        is_rail_mounted: false,
        catalog_section: "Push Buttons",
        is_ip_enabled: Some(true),
        is_rf_retransmitter: None,
        rf_rx_capabilities: None,
        rf_tx_capabilities: None,
    })
    .generate_all()
    .map_err(|e| format!("generating the IP light-switch product file: {e}"))
}
