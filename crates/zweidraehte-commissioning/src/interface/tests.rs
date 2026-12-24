use super::*;
use zweidraehte_client::IndividualAddress;

const PRODUCT: &str =
    r#"product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "x""#;

/// Two lines, each with a KNXnet/IP interface and a device; a line
/// coupler between them. `tunnelling` is the main line interface's policy.
fn project(tunnelling: &str) -> AuthoredProject {
    let secure = if tunnelling == "secure" { "data_secure enabled" } else { "" };

    AuthoredProject::parse(format!(
        r#"area 1 bench {{
    line 0 main {{
        medium tp1
        device main_interface {{
            {PRODUCT}
            address 1.0.1
            serial "0083:00000001"
            {secure}
            ip_assignment dhcp multicast_ttl 32 friendly_name "Main"
            additional_address 1.0.2
            ip_device_management {tunnelling} ip_tunnelling {tunnelling}
            ip_password_user 1 ip_password_user 2 ip_tunnelling_user 2 1
        }}
        device main_button {{ {PRODUCT} address 1.0.10 }}
    }}
    line 1 floor {{
        medium tp1
        device coupler {{ {PRODUCT} address 1.1.0 routing filter }}
        device floor_interface {{ {PRODUCT} address 1.1.1 serial "0083:00000002" }}
        device floor_button {{ {PRODUCT} address 1.1.10 }}
    }}
}}"#
    ))
    .expect("the project parses")
}

/// A tunnelling server at `last` of 192.0.2.x, reporting `address` and
/// `serial`.
fn server(last: u8, address: IndividualAddress, serial: Option<[u8; 6]>) -> FoundInterface {
    let control = std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, last), 3671);
    let mut found = FoundInterface::new(format!("server {last}"), InterfaceAccess::Ip {
        control,
        tunnelling: true,
        routing: None,
        device_management: None,
        secured: Default::default(),
    });
    found.individual_address = Some(address);
    found.serial_number = serial;

    found
}

fn main_server() -> FoundInterface {
    server(1, IndividualAddress::new(1, 0, 1), Some([0x00, 0x83, 0, 0, 0, 1]))
}

fn floor_server() -> FoundInterface {
    server(2, IndividualAddress::new(1, 1, 1), Some([0x00, 0x83, 0, 0, 0, 2]))
}

fn device(id: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(id).expect("literal is an identifier")
}

fn secured(mut found: FoundInterface) -> FoundInterface {
    let InterfaceAccess::Ip { secured, .. } = &mut found.access else { panic!("a KNXnet/IP server") };
    secured.tunnelling = true;

    found
}

fn rank(project: &AuthoredProject, devices: &[&str], found: &[FoundInterface]) -> InterfaceRanking {
    rank_with(project, devices, found, &InterfaceKnowledge::default())
}

fn rank_with(
    project: &AuthoredProject,
    devices: &[&str],
    found: &[FoundInterface],
    knowledge: &InterfaceKnowledge,
) -> InterfaceRanking {
    let devices: Vec<_> = devices.iter().map(|id| device(id)).collect();

    rank_interfaces(project, &devices, found, knowledge).expect("the devices are on lines")
}

/// The usable interfaces in their order, with their couplers.
fn order(ranking: &InterfaceRanking) -> Vec<(&str, Option<usize>)> {
    ranking
        .usable
        .iter()
        .map(|usable| {
            (usable.device.as_ref().map_or(usable.found.name.as_str(), ProjectDeviceId::as_str), usable.couplers)
        })
        .collect()
}

fn reasons(ranking: &InterfaceRanking) -> Vec<Refusal> {
    ranking.refused.iter().map(|refused| refused.reason.clone()).collect()
}

#[test]
fn project_interfaces_are_ranked_by_their_couplers() {
    let project = project("plain");
    let found = [main_server(), floor_server()];

    assert_eq!(order(&rank(&project, &["main_button"], &found)), [
        ("main_interface", Some(0)),
        ("floor_interface", Some(1))
    ]);
    assert_eq!(order(&rank(&project, &["floor_button"], &found)), [
        ("floor_interface", Some(0)),
        ("main_interface", Some(1))
    ]);
    assert_eq!(order(&rank(&project, &["floor_button"], &[main_server()])), [("main_interface", Some(1))]);
}

/// A device that is an interface is reached through itself, also before
/// another one on its line that answered first.
#[test]
fn an_interface_that_is_to_be_loaded_comes_before_others_as_near() {
    let source = project("plain").source().replace(
        "device floor_button {",
        &format!("device spare {{ {PRODUCT} address 1.1.2 serial \"0083:00000003\" }}\n        device floor_button {{"),
    );
    let project = AuthoredProject::parse(source).expect("the project parses");
    let spare = server(3, IndividualAddress::new(1, 1, 2), Some([0x00, 0x83, 0, 0, 0, 3]));

    let ranking = rank(&project, &["floor_interface"], &[spare, floor_server()]);
    assert_eq!(order(&ranking), [("floor_interface", Some(0)), ("spare", Some(0))]);
}

/// The installation next door has the same lines and the same addresses.
#[test]
fn a_neighbour_with_the_same_addresses_is_never_used() {
    let project = project("plain");
    let foreign_serial = Some([0x00, 0xC5, 0, 0, 0, 9]);
    let neighbours = [
        // On the line of the device, with an address the project does not use.
        server(8, IndividualAddress::new(1, 1, 250), foreign_serial),
        // With the very address of the project's interface.
        server(9, IndividualAddress::new(1, 1, 1), foreign_serial),
        // The same from a server that does not tell its serial number.
        server(10, IndividualAddress::new(1, 1, 1), None),
    ];

    let ranking = rank(&project, &["floor_button"], &neighbours);
    assert!(ranking.usable.is_empty(), "{:?}", ranking.usable);

    let looks_like = Refusal::OtherSerial { device: device("floor_interface") };
    assert_eq!(reasons(&ranking), [Refusal::Unknown, looks_like.clone(), looks_like]);

    // Beside them the project's own interface is used, however far it is.
    let mut found = neighbours.to_vec();
    found.push(main_server());
    assert_eq!(order(&rank(&project, &["floor_button"], &found)), [("main_interface", Some(1))]);
}

/// A USB interface counts like any other once it has said what it is, and one
/// that has not is told from another of its model.
#[test]
fn a_usb_interface_is_known_by_its_serial_number_or_its_place() {
    let project = project("plain");
    let stick = |path: &str, serial| {
        let access = InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: path.into() };
        let mut found = FoundInterface::new(path, access);
        found.serial_number = serial;

        found
    };

    let own = stick("own", main_server().serial_number);
    let found = [stick("first", None), stick("second", None), own];
    let ranking = rank(&project, &["floor_button"], &found);
    assert_eq!(order(&ranking), [("main_interface", Some(1))]);
    assert_eq!(reasons(&ranking), [Refusal::Unknown, Refusal::Unknown]);

    let confirmed = InterfaceKey::of(&found[1]).into_iter().collect();
    let knowledge = InterfaceKnowledge { confirmed, ..InterfaceKnowledge::default() };
    let ranking = rank_with(&project, &["floor_button"], &found[..2], &knowledge);
    assert_eq!(order(&ranking), [("second", None)]);
}

#[test]
fn an_interface_the_operator_confirmed_is_used_after_those_of_the_project() {
    let project = project("plain");
    let with_serial = server(9, IndividualAddress::new(1, 1, 250), Some([0x00, 0xC5, 0, 0, 0, 9]));
    let without_serial = server(10, IndividualAddress::new(7, 7, 7), None);
    let usb = FoundInterface::new("Stick", InterfaceAccess::Usb {
        vendor_id: 0x147B,
        product_id: 0x5120,
        path: "/sys/hidraw3".into(),
    });

    let found = [usb, without_serial, with_serial, main_server()];
    let mut knowledge = InterfaceKnowledge::default();
    knowledge.confirmed.extend(found[..3].iter().filter_map(InterfaceKey::of));

    // One that says nothing of its place, or something the project cannot
    // place, comes after one that is known to be near.
    let ranking = rank_with(&project, &["floor_button"], &found, &knowledge);
    assert_eq!(order(&ranking), [
        ("main_interface", Some(1)),
        ("server 9", Some(0)),
        ("Stick", None),
        ("server 10", None)
    ]);

    let target = ranking.usable[1].target(&project, &knowledge, None);
    assert!(matches!(target, Ok(BusTarget::Ip(_))), "{target:?}");
}

/// A project device at another address may be in another place, so its
/// distance is a guess. That does not matter if it is the one to be loaded.
#[test]
fn a_project_interface_at_another_address_is_refused_unless_it_is_to_be_loaded() {
    let project = project("plain");
    let reported = IndividualAddress::new(15, 15, 255);
    let moved = [server(2, reported, Some([0x00, 0x83, 0, 0, 0, 2]))];

    let ranking = rank(&project, &["floor_button"], &moved);
    assert!(ranking.usable.is_empty());
    assert_eq!(reasons(&ranking), [Refusal::OtherAddress { device: device("floor_interface"), reported }]);

    assert_eq!(order(&rank(&project, &["floor_interface"], &moved)), [("floor_interface", Some(0))]);
}

/// Devices of one batch are loaded over one interface, the one with the
/// fewest couplers in total.
#[test]
fn a_batch_is_ranked_by_all_its_devices() {
    let project = project("plain");
    let found = [floor_server(), main_server()];

    let ranking = rank(&project, &["main_button", "main_interface", "floor_button"], &found);
    assert_eq!(order(&ranking), [("main_interface", Some(1)), ("floor_interface", Some(2))]);
}

#[test]
fn a_device_without_a_line_cannot_be_ranked_for() {
    let missing = device("missing");
    let error = rank_interfaces(&project("plain"), std::slice::from_ref(&missing), &[], &Default::default());

    assert_eq!(error, Err(InterfaceRankingError::UnknownDevice(missing)));
}

/// The project secures the interface, or only the interface says so.
#[test]
fn a_secured_interface_needs_its_credentials() {
    let keyring = Keyring::new("test".into(), "test".into(), "test".into()).with_devices(vec![
        zweidraehte_client::security::KeyringDevice::new(IndividualAddress::new(1, 0, 1))
            .with_management_password("management".into())
            .with_authentication("authentication".into()),
    ]);

    for (project, found) in [(project("secure"), main_server()), (project("plain"), secured(main_server()))] {
        let mut knowledge = InterfaceKnowledge::default();
        let ranking = rank(&project, &["main_button"], std::slice::from_ref(&found));
        let usable = &ranking.usable[0];
        assert!(usable.is_secured);
        assert!(matches!(usable.target(&project, &knowledge, None), Err(Refusal::Credentials(_))));

        let from_keyring = usable.target(&project, &knowledge, Some(&keyring)).expect("the keyring has them");
        assert!(matches!(from_keyring, BusTarget::IpSecureTunnel(_)));

        // What was entered goes before the keyring.
        let entered = SecureCredentials { user_id: 3, password_hash: [7; 16], device_authentication_code: None };
        knowledge.set_credentials(InterfaceKey::of(&found).expect("it has a serial number"), entered.clone());
        let Ok(BusTarget::IpSecureTunnel(tunnel)) = usable.target(&project, &knowledge, Some(&keyring)) else {
            panic!("a secure tunnel")
        };
        assert_eq!(tunnel.credentials, entered);
    }
}

#[test]
fn a_server_without_tunnels_and_a_repeated_answer_are_left_out() {
    let project = project("plain");
    let mut router = server(3, IndividualAddress::new(1, 0, 3), None);
    let InterfaceAccess::Ip { tunnelling, .. } = &mut router.access else { panic!("a KNXnet/IP server") };
    *tunnelling = false;

    let ranking = rank(&project, &["main_button"], &[router, main_server(), main_server()]);
    assert_eq!(order(&ranking), [("main_interface", Some(0))]);
    assert!(ranking.refused.is_empty());
}
