//! Which devices a change in the project makes outdated.
//!
//! A change at one device can need a load of others: the couplers between it
//! and the devices it talks to, and the secured receivers of what it sends. A
//! telegram that a coupler or a receiver drops goes missing without a word, so
//! each case names all devices that are outdated, and so those that are not.

use super::*;
use crate::tests::{SecureFixture, secure_fixture};
use zweidraehte_client::security::KeyringDevice;
use zweidraehte_download::DownloadOptions;
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::keyring::KeyringBackbone;
use zweidraehte_ets_files::product::{ApplicationProgramRelation, SelectedProduct};
use zweidraehte_ets_files::schema::{
    CouplerCapability, HardwareApplicationProgram2, HardwareApplicationProgramPairing, RfCapabilities,
};
use zweidraehte_project::{LoadedPart, MutableProjectState};
use zweidraehte_proto::address::IndividualAddress;

/// What the status of a project is calculated from, besides the project.
struct Bench {
    products: BTreeMap<ProjectDeviceId, ProjectProduct>,
    catalogs: ProjectMasterData,
    keyring: Keyring,
    state: MutableProjectState,
}

impl Bench {
    fn planner<'a>(&'a self, project: &'a AuthoredProject) -> ProjectPlanner<'a> {
        ProjectPlanner::new(project, &self.products)
            .with_state(&self.state)
            .with_keyring(&self.keyring)
            .with_master_data(&self.catalogs)
    }

    /// Record a complete load of the devices `ids`, as `project` has them now.
    fn load(&mut self, project: &AuthoredProject, ids: &[&str]) {
        let selected: Vec<_> = ids.iter().map(|id| device_id(id)).collect();
        let plan = self
            .planner(project)
            .plan(&selected, BatchSelection::Selected, crate::ProjectTask::Update)
            .expect("the devices can be planned");

        for planned in plan.devices() {
            assert_eq!(planned.unbuildable(), None, "{}", planned.id());

            let mut record = DeviceProgrammingRecord {
                individual_address_loaded: true,
                medium_config_loaded: true,
                application_program_loaded: true,
                parameters_loaded: true,
                communication_part_loaded: true,
                ..Default::default()
            };
            let everything = DownloadOptions::FULL_APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;
            let address = project.devices[planned.id()].address.expect("a planned device has an address");
            build::record_load(&mut record, address, everything, true, planned.digests(), Vec::new());
            self.state.programming.insert(planned.id().to_string(), record);
        }
    }

    /// The devices of `project` that have to be loaded again.
    fn outdated(&self, project: &AuthoredProject) -> Vec<String> {
        let scope = project.devices.keys().cloned().collect();
        let snapshot = self.planner(project).programming_snapshot_for(&scope).expect("the status is calculated");
        let view = snapshot.view();
        assert!(view.unbuildable.is_empty(), "{:?}", view.unbuildable);

        view.statuses.iter().filter(|(_, status)| !status.is_complete()).map(|(id, _)| id.to_string()).collect()
    }
}

fn device_id(id: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(id).expect("literal is an identifier")
}

/// `project` with the one occurrence of `old` replaced.
fn edited(project: &AuthoredProject, old: &str, new: &str) -> AuthoredProject {
    assert_eq!(project.source().matches(old).count(), 1, "`{old}` is there once");

    AuthoredProject::parse(project.source().replace(old, new)).expect("the edited project parses")
}

// ================================================================================
// Filter tables of couplers
// ================================================================================

const COUPLERS: [&str; 5] = ["backbone_1", "backbone_2", "line_1", "line_2", "media"];
const ENDS: [&str; 5] = ["cellar", "garden", "hall", "kitchen", "shed"];

/// Two areas behind a coupler each. Area 1 has two lines behind theirs, and
/// line 1.1 a sub-segment behind a segment coupler:
///
/// ```text
/// backbone ─┬─ backbone_1 ─┬─ line_1 ── hall, kitchen ── media ── garden
///           │              └─ line_2 ── cellar
///           └─ backbone_2 ── shed
/// ```
fn house() -> (AuthoredProject, Bench) {
    let package = format!("product package:\"sha256:{}\" catalog_item \"switch\"", "0".repeat(64));
    let coupler = |id: &str, address: &str| format!("device {id} {{ {package} address {address} routing filter }}\n");
    let end = |id: &str, address: &str, net: &str| {
        format!("device {id} {{ {package} address {address} object 1 {{ on {net} }} }}\n")
    };
    let source = [
        "ga light = 1/0/1\nnet light : 1.001 { security plain }\n".to_owned(),
        "ga heating = 1/0/2\nnet heating : 1.001 { security plain }\n".into(),
        "ga blind = 1/0/3\nnet blind : 1.001 { security plain }\n".into(),
        "ga water = 1/0/4\nnet water : 1.001 { security plain }\n".into(),
        "area 1 house {\n".into(),
        format!("line 0 main {{ medium tp1\n{} }}\n", coupler("backbone_1", "1.0.0")),
        "line 1 ground { medium tp1\n".into(),
        coupler("line_1", "1.1.0"),
        end("hall", "1.1.10", "light"),
        end("kitchen", "1.1.11", "light"),
        format!("segment 1 outside {{ medium tp1\ncoupler media {{ {package} address 1.1.200 }}\n"),
        end("garden", "1.1.201", "blind"),
        "} }\n".into(),
        format!(
            "line 2 below {{ medium tp1\n{}{} }}\n",
            coupler("line_2", "1.2.0"),
            end("cellar", "1.2.10", "heating")
        ),
        "}\n".into(),
        "area 2 yard {\n".into(),
        format!("line 0 main {{ medium tp1\n{}{} }}\n", coupler("backbone_2", "2.0.0"), end("shed", "2.0.10", "water")),
        "}\n".into(),
    ]
    .concat();
    let project = AuthoredProject::parse(source).expect("the house parses");

    let SecureFixture { products, .. } = secure_fixture();
    let switch = products.into_values().next().expect("the fixture has products");
    let segment_coupler = bare_product("0920", "", vec![CouplerCapability::SegmentCoupler]);
    let products = project
        .devices
        .keys()
        .map(|id| (id.clone(), if COUPLERS.contains(&id.as_str()) { &segment_coupler } else { &switch }.clone()))
        .collect();

    let mut bench = Bench {
        products,
        catalogs: ProjectMasterData::with_installation(std::sync::Arc::new(house_catalog())),
        keyring: Keyring::new("bench".into(), "test".into(), "test".into()),
        state: MutableProjectState::new("bench".into()),
    };
    bench.load(&project, &COUPLERS);
    bench.load(&project, &ENDS);
    assert!(bench.outdated(&project).is_empty(), "everything was just loaded");

    (project, bench)
}

/// A product for `mask` without parameters or objects, whose program has
/// `attributes` besides.
fn bare_product(mask: &str, attributes: &str, coupler_capabilities: Vec<CouplerCapability>) -> ProjectProduct {
    let program = format!("M-00FA_A-{mask}-01-0000");
    let xml = format!(
        r#"<KNX xmlns="http://knx.org/xml/project/23" CreatedBy="status-test" ToolVersion="1">
      <ManufacturerData><Manufacturer RefId="M-00FA"><ApplicationPrograms>
        <ApplicationProgram Id="{program}" ApplicationNumber="1" ApplicationVersion="1"
          ProgramType="ApplicationProgram" MaskVersion="MV-{mask}" Name="Bare" LoadProcedureStyle="DefaultProcedure"
          PeiType="0" DefaultLanguage="en-US" DynamicTableManagement="false" Linkable="false" {attributes}>
          <Static><Code /></Static>
        </ApplicationProgram>
      </ApplicationPrograms></Manufacturer></ManufacturerData>
    </KNX>"#
    );
    let document = zweidraehte_ets_files::runtime::parser::parse_application_program(&xml).expect("product parses");
    let relation = ApplicationProgramRelation {
        catalog_item_id: None,
        product_id: None,
        hardware: HardwareApplicationProgramPairing {
            hardware_id: "M-00FA_H-2".into(),
            hardware2program_id: "M-00FA_H-2_HP-1".into(),
            application_program_id: program,
            application_program_2: HardwareApplicationProgram2::Absent,
            has_individual_address: true,
            is_power_line_repeater: false,
            is_rf_retransmitter: false,
            // The masks 5xxxh are those of KNX/IP devices.
            is_ip_enabled: mask.starts_with('5'),
            rf: RfCapabilities::default(),
            coupler_capabilities,
            factory_image: None,
        },
    };

    ProjectProduct::new(SelectedProduct::from_document(document, Some(relation), None).expect("product selection"))
}

/// The masks of the two products. The coupler's has a filter table with room
/// for the main group 1.
fn house_catalog() -> MasterData {
    let switch = secure_fixture().catalog.source_xml().to_owned();
    let coupler = r#"<MaskVersion Id="MV-0920" MaskVersion="2336" Name="Coupler" ManagementModel="Bcu1" MediumTypeRefId="MT-0" OtherMediumTypeRefId="MT-0">
      <HawkConfigurationData>
        <Resources><Resource Name="GroupFilterTable" Access="remote"><Location AddressSpace="StandardMemory" StartAddress="512"/><ResourceType Length="512"/><AccessRights Read="Runtime" Write="Configuration"/></Resource></Resources>
        <Procedures><Procedure ProcedureType="Load" ProcedureSubType="all" Access="remote"><LdCtrlConnect /><LdCtrlDisconnect /></Procedure></Procedures>
      </HawkConfigurationData></MaskVersion></MaskVersions>"#;

    switch.replace("</MaskVersions>", coupler).parse().expect("the catalog parses")
}

/// Each change of who is linked with what makes the couplers outdated that
/// have to pass another group address, and no others.
#[test]
fn a_changed_filter_table_makes_its_coupler_outdated() {
    let (house, mut bench) = house();
    let linked = |address: &str, old: &str, new: &str| {
        let device = |net: &str| format!("address {address} object 1 {{ on {net} }}");

        edited(&house, &device(old), &device(new))
    };

    // To the other line of the area.
    let other_line = linked("1.1.11", "light", "heating");
    assert_eq!(bench.outdated(&other_line), ["kitchen", "line_1", "line_2"]);

    // Out of the area, over all couplers on the way.
    let other_area = linked("2.0.10", "water", "light");
    assert_eq!(bench.outdated(&other_area), ["backbone_1", "backbone_2", "line_1", "shed"]);

    // Into the sub-segment, over its coupler only.
    let sub_segment = linked("1.1.201", "blind", "light");
    assert_eq!(bench.outdated(&sub_segment), ["garden", "media"]);

    // Taking the link away again counts as much as making it.
    bench.load(&other_area, &["backbone_1", "backbone_2", "line_1", "shed"]);
    assert!(bench.outdated(&other_area).is_empty());
    assert_eq!(bench.outdated(&house), ["backbone_1", "backbone_2", "line_1", "shed"]);
}

/// A net that stays within a line concerns no coupler.
#[test]
fn a_link_within_a_line_leaves_the_couplers_as_they_are() {
    let (house, bench) = house();
    let unlinked = edited(&house, "address 1.1.11 object 1 { on light }", "address 1.1.11");

    assert_eq!(bench.outdated(&unlinked), ["kitchen"]);
}

#[test]
fn an_address_that_couplers_always_pass_on_makes_all_of_them_outdated() {
    let (house, bench) = house();
    let central =
        edited(&house, "net water : 1.001 { security plain }", "net water : 1.001 { unfiltered true security plain }");
    assert_eq!(bench.outdated(&central), COUPLERS);

    let range = edited(&house, "ga light = 1/0/1", "group_range 1/0 { unfiltered true }\nga light = 1/0/1");
    assert_eq!(bench.outdated(&range), COUPLERS);
}

/// Another group address concerns the devices on the net and the couplers that
/// pass it on.
#[test]
fn a_changed_group_address_makes_its_couplers_outdated() {
    let (house, mut bench) = house();
    let shared = edited(&house, "address 1.2.10 object 1 { on heating }", "address 1.2.10 object 1 { on light }");
    bench.load(&shared, &["cellar", "line_1", "line_2"]);
    assert!(bench.outdated(&shared).is_empty());

    let renumbered = edited(&shared, "ga light = 1/0/1", "ga light = 1/0/9");
    assert_eq!(bench.outdated(&renumbered), ["cellar", "hall", "kitchen", "line_1", "line_2"]);
}

/// The device itself has another address. Both couplers it is moved between
/// now have its net on the other side.
#[test]
fn a_moved_device_makes_the_couplers_on_the_way_outdated() {
    let (house, bench) = house();
    let device = house
        .source()
        .lines()
        .find(|line| line.starts_with("device kitchen "))
        .expect("the kitchen is on a line of its own")
        .to_owned();
    let without = house.source().replace(&format!("{device}\n"), "");
    let moved = device.replace("1.1.11", "1.2.11");
    let moved = without.replacen("line 2 below { medium tp1\n", &format!("line 2 below {{ medium tp1\n{moved}\n"), 1);
    let moved = AuthoredProject::parse(moved).expect("the changed project parses");

    assert_eq!(bench.outdated(&moved), ["kitchen", "line_1", "line_2"]);
}

/// A segment coupler passes telegrams to the devices of its sub-segment by
/// their addresses, so a new one there concerns it, linked or not.
#[test]
fn a_device_in_a_sub_segment_makes_its_coupler_outdated() {
    let (house, bench) = house();
    let renumbered = edited(&house, "address 1.1.201", "address 1.1.202");

    assert_eq!(bench.outdated(&renumbered), ["garden", "media"]);
}

// ================================================================================
// Data Secure: keys and the table of senders
// ================================================================================

const NEWCOMER: IndividualAddress = IndividualAddress::new(1, 1, 12);

/// The receiver and the sender of [`secure_fixture`], both loaded, and the keys
/// of a third device that is not in the project yet.
fn secured() -> (AuthoredProject, Bench) {
    let SecureFixture { project, products, catalog: _, catalogs, mut keyring, state, sender: _ } = secure_fixture();
    let mut products = products;
    let product = products.values().next().expect("the fixture has products").clone();
    products.insert(device_id("newcomer"), product);
    keyring.devices.push(
        KeyringDevice::new(NEWCOMER)
            .with_serial([0, 0xFA, 0, 0, 0, 3])
            .with_tool_key([0x66; 16])
            .with_sequence_number(7),
    );

    // The receiver only listens. In the fixture both of them send.
    let project = edited(
        &project,
        "serial \"00FA:00000001\"\n            data_secure enabled\n            object 1 { on lighting }",
        "serial \"00FA:00000001\"\n            data_secure enabled\n            object 1 { on lighting flags { transmit false } }",
    );

    let mut bench = Bench { products, catalogs, keyring, state };
    bench.load(&project, &["receiver", "sender"]);
    assert!(bench.outdated(&project).is_empty(), "everything was just loaded");

    (project, bench)
}

/// `project` with one more secured device on the net, which has `flags`.
fn with_newcomer(project: &AuthoredProject, flags: &str) -> AuthoredProject {
    let newcomer = format!(
        r#"device newcomer {{
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "switch"
            address 1.1.12
            serial "00FA:00000003"
            data_secure enabled
            object 1 {{ on lighting {flags} }}
        }}
        device sender {{"#
    );

    edited(project, "device sender {", &newcomer)
}

/// A receiver takes secured telegrams only from the senders in its table.
#[test]
fn a_new_secured_sender_makes_the_others_on_its_net_outdated() {
    let (project, mut bench) = secured();

    let sending = with_newcomer(&project, "");
    assert_eq!(bench.outdated(&sending), ["newcomer", "receiver", "sender"]);

    // One that only listens is no news to the others.
    let listening = with_newcomer(&project, "flags { transmit false }");
    assert_eq!(bench.outdated(&listening), ["newcomer"]);

    // Its load does not stand in for that of the receivers.
    bench.load(&sending, &["newcomer"]);
    assert_eq!(bench.outdated(&sending), ["receiver", "sender"]);
    bench.load(&sending, &["receiver", "sender"]);
    assert!(bench.outdated(&sending).is_empty());

    // Without it they still trust a sender that is gone.
    assert_eq!(bench.outdated(&project), ["receiver", "sender"]);
}

#[test]
fn a_sender_that_stops_sending_or_moves_makes_the_receiver_outdated() {
    let (project, bench) = secured();

    let silent = edited(
        &project,
        "serial \"00FA:00000002\"\n            data_secure enabled\n            object 1 { on lighting }",
        "serial \"00FA:00000002\"\n            data_secure enabled\n            object 1 { on lighting flags { transmit false } }",
    );
    assert_eq!(bench.outdated(&silent), ["receiver", "sender"]);

    let moved = edited(&project, "address 1.1.11", "address 1.1.99");
    assert_eq!(bench.outdated(&moved), ["receiver", "sender"]);

    let external = "external_sender visualisation { address 1.1.250 data_secure enabled on lighting }\narea 1 bench {";
    let external = edited(&project, "area 1 bench {", external);
    assert_eq!(bench.outdated(&external), ["receiver", "sender"]);
}

/// A sender counts its telegrams, and a load brings the receiver up to date
/// with the count. That is no reason for a load.
#[test]
fn a_sequence_number_that_moves_on_makes_nobody_outdated() {
    let (project, mut bench) = secured();

    let sender = crate::format_serial(&[0, 0xFA, 0, 0, 0, 2]);
    bench.state.devices.get_mut(&sender).expect("the fixture has it").outgoing_next += 1_000;

    assert!(bench.outdated(&project).is_empty());
}

/// The project still says the same of the receiver, which has the sender in its
/// table until that is loaded again.
#[test]
fn a_sender_that_is_not_loaded_is_the_only_one_outdated() {
    let (project, mut bench) = secured();

    bench.state.programming.insert("sender".into(), DeviceProgrammingRecord::default());
    assert_eq!(bench.outdated(&project), ["sender"]);

    // Loading the receiver in between does not take the sender out of it.
    bench.load(&project, &["receiver"]);
    bench.load(&project, &["sender"]);
    assert!(bench.outdated(&project).is_empty());

    bench.state.inconsistent_devices.push("sender".into());
    assert_eq!(bench.outdated(&project), ["sender"], "its load failed");
}

#[test]
fn a_changed_group_key_makes_every_device_with_it_outdated() {
    let (project, mut bench) = secured();
    bench.keyring = bench.keyring.with_group_keys(BTreeMap::from([(0x0801, [0x34; 16])]));

    assert_eq!(bench.outdated(&project), ["receiver", "sender"]);

    let part = LoadedPart::GroupCommunication;
    let recorded = bench.state.programming["receiver"].loaded_builds[&part];
    let plan = bench
        .planner(&project)
        .plan(&[device_id("receiver")], BatchSelection::Selected, crate::ProjectTask::Update)
        .expect("the receiver can be planned");
    assert_ne!(plan.devices()[0].digests()[&part], recorded);
}

/// Routers that route securely have the backbone key. A secured device on the
/// same line that does not route has none.
#[test]
fn a_changed_backbone_key_makes_the_secure_routers_outdated() {
    let device = |id: &str, address: &str, serial: u8, more: &str| {
        let package = "0".repeat(64);
        format!(
            "device {id} {{ product package:\"sha256:{package}\" catalog_item \"router\" address {address} \
             serial \"00FA:0000000{serial}\" data_secure enabled {more} }}\n"
        )
    };
    let ip = "ip_assignment dhcp multicast_ttl 16 friendly_name \"Router\" \
              ip_device_management plain ip_tunnelling plain";
    let project = AuthoredProject::parse(format!(
        "area 1 bench {{ line 0 main {{ medium ip domain \"224.0.23.12\" project_installation_id 1.0 \
         ip_routing secure\n{} }} line 1 first {{ medium tp1\n{} }} }}",
        device("router", "1.0.1", 1, ip),
        device("button", "1.1.1", 2, ""),
    ))
    .expect("the project parses");

    let SecureFixture { products, catalog, .. } = secure_fixture();
    let mask = r#"<MaskVersion Id="MV-57B0" MaskVersion="22448" Name="IP" ManagementModel="SystemB" MediumTypeRefId="MT-5">
      <HawkConfigurationData>
        <Procedures><Procedure ProcedureType="Load" ProcedureSubType="all" Access="remote"><LdCtrlConnect /><LdCtrlRestart /><LdCtrlDisconnect /></Procedure></Procedures>
      </HawkConfigurationData></MaskVersion></MaskVersions>"#;
    let catalog: MasterData =
        catalog.source_xml().replace("</MaskVersions>", mask).parse().expect("the catalog parses");
    let keyring = |backbone: u8| {
        let device = |address, serial| {
            KeyringDevice::new(address).with_serial([0, 0xFA, 0, 0, 0, serial]).with_tool_key([0x22; 16])
        };

        Keyring::new("bench".into(), "test".into(), "test".into())
            .with_backbone(KeyringBackbone::new(None, None).with_key([backbone; 16]))
            .with_devices(vec![device(IndividualAddress::new(1, 0, 1), 1), device(IndividualAddress::new(1, 1, 1), 2)])
    };

    let router = bare_product("57B0", r#"IsSecureEnabled="true" IPConfig="Tool""#, Vec::new());
    let button = products.into_values().next().expect("the fixture has products");
    let mut bench = Bench {
        products: BTreeMap::from([(device_id("router"), router), (device_id("button"), button)]),
        catalogs: ProjectMasterData::with_installation(std::sync::Arc::new(catalog)),
        keyring: keyring(0x0A),
        state: MutableProjectState::new("bench".into()),
    };
    bench.load(&project, &["router", "button"]);
    assert!(bench.outdated(&project).is_empty(), "everything was just loaded");

    bench.keyring = keyring(0x0B);
    assert_eq!(bench.outdated(&project), ["router"]);
}
