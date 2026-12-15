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
            ip_routing plain ip_device_management {tunnelling} ip_tunnelling {tunnelling}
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

fn chosen(project: &AuthoredProject, id: &str, found: &[FoundInterface]) -> ChosenInterface {
    choose_interface(project, &device(id), found, None).expect("an interface is chosen").interface
}

/// The interface with the fewest couplers to the device is chosen; an
/// interface reaches its own management through itself.
#[test]
fn the_nearest_project_interface_is_chosen() {
    let project = project("plain");
    let found = [main_server(), floor_server()];
    let via = |interface: &str, last: u8| ChosenInterface::Project {
        device: device(interface),
        server: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, last), 3671),
        secure: false,
    };

    assert_eq!(chosen(&project, "main_button", &found), via("main_interface", 1));
    assert_eq!(chosen(&project, "floor_button", &found), via("floor_interface", 2));
    assert_eq!(chosen(&project, "main_interface", &found), via("main_interface", 1));

    // With only one interface answering, it reaches the other line through
    // the coupler.
    assert_eq!(chosen(&project, "floor_button", &[main_server()]), via("main_interface", 1));
}

/// A server the project does not know is used plainly, and only on the
/// device's line or above it.
#[test]
fn a_server_the_project_does_not_know_reaches_only_its_line_and_below() {
    let project = project("plain");
    let foreign = [server(9, IndividualAddress::new(1, 1, 250), None)];

    let choice = choose_interface(&project, &device("floor_button"), &foreign, None).expect("same line");
    assert!(matches!(choice.target, BusTarget::Ip(_)));
    assert!(matches!(choice.interface, ChosenInterface::Found { .. }));

    let above = choose_interface(&project, &device("main_button"), &foreign, None);
    assert_eq!(above.err(), Some(InterfaceChoiceError::NoInterface(device("main_button"))));

    // A project interface comes first, even one more coupler away.
    assert!(matches!(
        chosen(&project, "floor_button", &[foreign[0].clone(), main_server()]),
        ChosenInterface::Project { .. }
    ));
}

/// An interface whose tunnelling the project secures is tunnelled into
/// securely, as its management user; without credentials it is refused.
#[test]
fn a_secured_interface_needs_its_credentials() {
    let project = project("secure");
    let found = [main_server()];

    let missing = choose_interface(&project, &device("main_button"), &found, None);
    assert!(matches!(missing, Err(InterfaceChoiceError::Credentials { .. })), "{missing:?}");

    let keyring = Keyring::new("test".into(), "test".into(), "test".into()).with_devices(vec![
        zweidraehte_client::security::KeyringDevice::new(IndividualAddress::new(1, 0, 1))
            .with_management_password(Some("management".into()))
            .with_authentication(Some("authentication".into())),
    ]);
    let choice = choose_interface(&project, &device("main_button"), &found, Some(&keyring)).expect("secure tunnel");

    assert!(matches!(choice.target, BusTarget::IpSecureTunnel(_)));
    assert!(matches!(choice.interface, ChosenInterface::Project { secure: true, .. }));
}

/// A server that says it secures its tunnelling is tunnelled into
/// securely although the project calls it plain; one the project does not
/// know is passed over, as nothing gives its credentials.
#[test]
fn a_server_that_secures_its_tunnelling_is_never_tunnelled_into_plainly() {
    let project = project("plain");
    let secured = |mut found: FoundInterface| {
        let InterfaceAccess::Ip { secured, .. } = &mut found.access else { panic!("a KNXnet/IP server") };
        secured.tunnelling = true;

        found
    };

    let missing = choose_interface(&project, &device("main_button"), &[secured(main_server())], None);
    assert!(matches!(missing, Err(InterfaceChoiceError::Credentials { .. })), "{missing:?}");

    let foreign = [secured(server(9, IndividualAddress::new(1, 1, 250), None))];
    let passed_over = choose_interface(&project, &device("floor_button"), &foreign, None);
    assert_eq!(passed_over.err(), Some(InterfaceChoiceError::NoInterface(device("floor_button"))));
}

/// A batch runs over one interface; devices that need different ones are
/// refused with each choice named.
#[test]
fn a_batch_needs_one_interface() {
    let project = project("plain");
    let found = [main_server(), floor_server()];

    let same = choose_batch_interface(&project, &[device("main_button"), device("main_interface")], &found, None);
    assert!(same.is_ok());

    let mixed = choose_batch_interface(&project, &[device("main_button"), device("floor_button")], &found, None);
    let Err(InterfaceChoiceError::Mixed(named)) = mixed else { panic!("mixed interfaces: {mixed:?}") };
    assert!(named.contains("`floor_button` through `floor_interface`"), "{named}");
}
