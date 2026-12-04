//! The vendor-XML integration tier: parse real products, build their
//! downloads with the download builder against their exact Master Data, and
//! snapshot everything that would reach the device.
//!
//! The vendor XML is licensed material living in the git-ignored
//! `manuf_tool_data/`; the test skips silently when it is absent, following the
//! repository convention for such files.

use std::fmt::Write;
use std::path::Path;
use std::sync::Arc;

use knx_config::load;
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_download::provider::{
    Device, InstallationConfiguration, MembershipRole, ObjectMembership, ResolvedKeyMaterial, encode,
};
use zweidraehte_download::{Build, BuildError, BuildInput, DeviceProfile, DownloadOptions, OnlineFacts};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::{ApplicationProgramRelation, SelectedProduct};
use zweidraehte_ets_files::runtime::Device as Editor;
use zweidraehte_ets_files::runtime::configuration::{ParameterSetting, ProductConfiguration, apply_configuration};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::parse_application_program_from_file;
use zweidraehte_ets_files::schema::{HardwareApplicationProgram2, HardwareApplicationProgramPairing};

const VENDOR_XML: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../manuf_tool_data/MDT_KP_BE_01_Push_Button_Lite_55_63_V14/M-0083/M-0083_A-009B-14-E59D.xml"
);

const VENDOR_MASTER_DATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../manuf_tool_data/MDT_KP_BE_01_Push_Button_Lite_55_63_V14/knx_master.xml"
);

const SYSTEM_B_VENDOR_XML: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../manuf_tool_data/Weinzierl-420-1-KNX-TP-Push-Button-secure-5492-ETS5/",
    "M-00C5/M-00C5_A-040D-12-BC0E.xml"
);

const SYSTEM_B_MASTER_DATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../manuf_tool_data/Weinzierl-420-1-KNX-TP-Push-Button-secure-5492-ETS5/knx_master.xml"
);

const BCU2_VENDOR_XML: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../manuf_tool_data/linggjanke_bcu2_secure_taster/M-00E1_A-E032-40-9322.xml"
);

#[test]
fn vendor_program_builds_a_stable_download() {
    let path = Path::new(VENDOR_XML);

    let master_data = Path::new(VENDOR_MASTER_DATA);
    if !path.exists() || !master_data.exists() {
        eprintln!("skipping: the licensed vendor XML is not on this machine");

        return;
    }

    let document = parse_application_program_from_file(path).expect("the vendor program parses");
    let selected = SelectedProduct::from_document(document, None, None).expect("the product data extracts");

    // The co-packaged project-11 Master Data preserves this legacy System 7
    // product's exact resource geometry and procedure semantics.
    let catalog = Arc::new(MasterData::from_file(master_data).expect("the fixture Master Data parses"));
    let selected = selected.bind_master_data(Arc::clone(&catalog)).expect("fixture document binds");

    let settings = ProductConfiguration {
        parameters: vec![
            ParameterSetting { id: "M-0083_A-009B-14-E59D_P-4".into(), value: ParameterValue::Integer(1) },
            ParameterSetting { id: "M-0083_A-009B-14-E59D_P-6".into(), value: ParameterValue::Integer(0) },
        ],
        objects: Vec::new(),
    };
    let primary = GroupAddress::from_three_level(5, 1, 1);
    let additional = GroupAddress::from_three_level(5, 1, 3);
    let second = GroupAddress::from_three_level(5, 1, 2);

    let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 60));
    installation.object_memberships = vec![
        ObjectMembership { group_address: primary, com_object: 0, role: MembershipRole::Primary },
        ObjectMembership { group_address: additional, com_object: 0, role: MembershipRole::Additional },
        ObjectMembership { group_address: second, com_object: 1, role: MembershipRole::Primary },
    ];

    let (device, parameters) = configured_device(selected, &settings, installation);
    let profile = profile(&catalog, &device);

    // The sparse data/mask pairs and the controls are the complete
    // non-secret device-bound result. Snapshotting both catches drift in
    // parsing, profile resolution, table encoding, patching, and procedure
    // selection.
    let full = build(&device, &profile, DownloadOptions::APPLICATION, None).expect("the full download builds");

    let mut report = String::new();
    let _ = writeln!(report, "parameters patched: {parameters}");
    let _ = writeln!(report, "links: {}", device.objects.iter().map(|object| object.links.len()).sum::<usize>());
    let _ = writeln!(report, "mask: {}", device.applications[0].mask_version);
    append_build(&mut report, &full);

    insta::assert_snapshot!("mdt_full_download", report);

    let unload = zweidraehte_download::build::build_unload(&BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION,
        access: zweidraehte_download::profile::DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })
    .expect("the unload builds");

    let mut unload_report = String::new();

    for control in unload.iter().flat_map(|procedure| procedure.controls()) {
        let _ = writeln!(unload_report, "{control:?}");
    }

    insta::assert_snapshot!("mdt_unload_all", unload_report);
}

#[test]
fn published_partial_procedures_build_for_real_bcu2_and_system_b_products() {
    for (path, explicit_master_data) in
        [(Path::new(BCU2_VENDOR_XML), None), (Path::new(SYSTEM_B_VENDOR_XML), Some(Path::new(SYSTEM_B_MASTER_DATA)))]
    {
        if !path.exists() {
            eprintln!("skipping {}: the licensed vendor XML is not on this machine", path.display());

            continue;
        }

        let document = parse_application_program_from_file(path).expect("the vendor program parses");

        // AP2 presence belongs to Hardware.xml, which these old fixture
        // directories do not retain, so bind the one fact the builder needs
        // explicitly. Package-store integration tests cover authoritative
        // CatalogItem/Product/Hardware2Program selection for live projects.
        let application_program_id =
            document.manufacturer_data.manufacturer.application_programs.programs[0].id.clone();
        let relation = ApplicationProgramRelation {
            product_id: None,
            catalog_item_id: None,
            hardware: HardwareApplicationProgramPairing {
                hardware_id: format!("fixture-hardware-{application_program_id}"),
                hardware2program_id: format!("fixture-h2p-{application_program_id}"),
                application_program_id,
                application_program_2: HardwareApplicationProgram2::Absent,
                has_individual_address: true,
                is_power_line_repeater: false,
                is_rf_retransmitter: false,
                is_ip_enabled: false,
                rf: Default::default(),
                coupler_capabilities: Vec::new(),
                factory_image: None,
            },
        };
        let selected = SelectedProduct::from_document(document, Some(relation), None)
            .expect("the builder-only fixture binds its missing hardware relation");

        let Ok(catalog) = load::load_master_data(selected.product(), explicit_master_data) else {
            eprintln!("skipping {}: exact versioned Master Data is unavailable", path.display());

            continue;
        };

        let selected = selected.bind_master_data(Arc::clone(&catalog)).expect("fixture document binds");

        let settings = ProductConfiguration { parameters: Vec::new(), objects: Vec::new() };
        let (device, _) =
            configured_device(selected, &settings, InstallationConfiguration::new(IndividualAddress::new(1, 1, 42)));
        let profile = profile(&catalog, &device);

        // Extracted vendor XML does not carry the association row width a
        // System B device reports. A test operator may supply an observed
        // width; link counts are not evidence.
        let association_entry_size = std::env::var("KNX_TEST_SYSTEM_B_ASSOCIATION_ENTRY_SIZE")
            .ok()
            .map(|bytes| bytes.parse::<u8>().expect("KNX_TEST_SYSTEM_B_ASSOCIATION_ENTRY_SIZE must be 2 or 4"));
        let parameters = build(&device, &profile, DownloadOptions::PARAMETERS, association_entry_size)
            .expect("the parameter download builds");

        let full = match build(&device, &profile, DownloadOptions::APPLICATION, association_entry_size) {
            Ok(full) => full,
            Err(BuildError::Unsupported(reason)) if association_entry_size.is_none() => {
                eprintln!(
                    "skipping {}: {reason}; set KNX_TEST_SYSTEM_B_ASSOCIATION_ENTRY_SIZE to the observed width",
                    path.display()
                );

                continue;
            }
            Err(error) => panic!("{}: the full download does not build: {error}", path.display()),
        };

        // System B publishes a dedicated `par` procedure. The BCU2 product
        // owns one complete procedure; a parameter download transforms its
        // `auto` controls into the parameter writes instead of widening to
        // the full path.
        let (parameter_controls, full_controls) = (procedure_len(&parameters), procedure_len(&full));

        assert!(
            0 < parameter_controls && parameter_controls < full_controls,
            "{} parameter procedure has {parameter_controls} controls, full has {full_controls}",
            path.display(),
        );
    }
}

/// Evaluate `selected` with `settings` and normalize it with
/// `installation`; returns the device and its stored parameter count.
fn configured_device(
    selected: SelectedProduct,
    settings: &ProductConfiguration,
    installation: InstallationConfiguration,
) -> (Device, usize) {
    let mut editor = Editor::from_product(Arc::new(selected), None, None);
    apply_configuration(&mut editor, settings).expect("the project settings apply");

    let evaluated = editor.evaluate(&settings.objects).expect("checked vendor settings");

    let encoded = encode(&evaluated).expect("the configuration encodes");
    let device = Device::new(evaluated.product(), installation, &encoded, ResolvedKeyMaterial::default())
        .expect("the configuration normalizes");
    (device, encoded.parameters.len())
}

/// The profile of the device's own mask.
fn profile(catalog: &MasterData, device: &Device) -> DeviceProfile {
    let mask = device.applications[0].mask_version.clone();
    zweidraehte_download::build::device_profile(catalog, &mask, device).expect("the exact product profile resolves")
}

fn build(
    device: &Device,
    profile: &DeviceProfile,
    options: DownloadOptions,
    association_entry_size: Option<u8>,
) -> Result<Build, BuildError> {
    zweidraehte_download::build(&BuildInput {
        device,
        profile,
        options,
        access: zweidraehte_download::profile::DeviceAccess::Remote,
        online: &OnlineFacts { association_entry_size, ..Default::default() },
    })
}

fn append_build(report: &mut String, build: &Build) {
    for segment in build.image.iter().flat_map(|image| image.segments()) {
        let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let _ = writeln!(
            report,
            "segment {:?} at {:#08x} ({} bytes): data={} mask={}",
            segment.location().space(),
            segment.location().start(),
            segment.size(),
            hex(segment.data()),
            segment.mask().map_or_else(|| "none".to_owned(), hex),
        );
    }

    let _ = writeln!(report, "required APDU length: {}", build.required_apdu_length);

    for control in build.procedure.iter().flat_map(|procedure| procedure.controls()) {
        let _ = writeln!(report, "{control:?}");
    }
}

fn procedure_len(build: &Build) -> usize {
    build.procedure.as_ref().map_or(0, |procedure| procedure.len())
}
