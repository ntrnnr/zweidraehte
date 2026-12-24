//! The interface that operations use, with made-up interfaces: nothing here
//! searches a network.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::thread::sleep;
use std::time::{Duration, Instant};

use zweidraehte_client::SecureCredentials;
use zweidraehte_client::connector::{FoundInterface, InterfaceAccess, TunnelCount};
use zweidraehte_commissioning::interface::{InterfaceKey, Refusal, RefusedInterface, UsableInterface};
use zweidraehte_editor::interface::{InterfaceSelection, RoutingKey};
use zweidraehte_editor::keys::EditableKey;
use zweidraehte_editor::worker::{
    Answer, ChosenInterface, DirectAccess, InterfaceRequest, InterfaceUse, NotDirect, ProgrammingOperation,
    WorkerMessage,
};

use super::operations::{Bus, choose, program, window_on_bus};
use super::*;

const ACTUATOR_SERIAL: [u8; 6] = [0x00, 0x83, 0, 0, 0, 1];

/// The house, whose actuator is a device with a known serial number.
fn house_with_serial() -> Project {
    let project = plain_house();
    let source = fs::read_to_string(&project.path).expect("the project is there");
    let source = source.replace("name \"Actuator\"", "name \"Actuator\" serial \"0083:00000001\"");
    fs::write(&project.path, source).expect("the project can be written");

    project
}

/// A server at 192.0.2.`last`, which offers tunnels.
fn server(name: &str, last: u8) -> FoundInterface {
    let mut found = FoundInterface::new(name, InterfaceAccess::Ip {
        control: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 3671),
        tunnelling: true,
        routing: None,
        device_management: Some(2),
        secured: Default::default(),
    });
    found.individual_address = Some(IndividualAddress::new(1, 1, last));
    found.serial_number = Some([0x00, 0xC5, 0, 0, 0, last]);

    found
}

fn own_server() -> FoundInterface {
    let mut found = server("Own server", 100);
    found.serial_number = Some(ACTUATOR_SERIAL);
    found.tunnels = Some(TunnelCount::new(3, 4));

    found
}

fn secured_server() -> FoundInterface {
    let mut found = server("Secured server", 7);
    if let InterfaceAccess::Ip { secured, .. } = &mut found.access {
        secured.tunnelling = true;
    }

    found
}

/// A device that only gives access to itself.
fn plain_device() -> FoundInterface {
    let mut found = server("Weather station", 8);
    if let InterfaceAccess::Ip { tunnelling, .. } = &mut found.access {
        *tunnelling = false;
    }

    found
}

/// A router at 192.0.2.`last`, which offers no tunnel.
fn router(name: &str, last: u8, group: [u8; 4]) -> FoundInterface {
    let mut found = plain_device();
    found.name = name.into();
    found.serial_number = Some([0x00, 0xC5, 0, 0, 0, last]);
    if let InterfaceAccess::Ip { control, routing, .. } = &mut found.access {
        control.set_ip(Ipv4Addr::new(192, 0, 2, last));
        *routing = Some(group.into());
    }

    found
}

/// The house, whose main line is a KNX IP line with secured routing.
fn house_on_ip() -> Project {
    let project = plain_house();
    let source = fs::read_to_string(&project.path).expect("the project is there");
    let line = "line 0 main { medium ip domain \"239.0.0.1\" project_installation_id 1.0 ip_routing secure }\n";
    fs::write(&project.path, source.replacen("line 1 ground_floor", &format!("{line}line 1 ground_floor"), 1))
        .expect("the project can be written");

    project
}

fn open_routing(harness: &mut Harness<'_, App>) {
    open_menu(harness);
    harness.get_by_label_contains("Use routing").click();
    harness.run_steps(20);
}

/// Put `text` in place of what the field has.
fn replace_in(harness: &mut Harness<'_, App>, field: &str, text: &str) {
    harness.get_all_by_label(field).last().expect("the field is there").click();
    harness.run_steps(5);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.run_steps(5);
    harness.event(egui::Event::Text(text.into()));
    harness.run_steps(5);
}

fn open_menu(harness: &mut Harness<'_, App>) {
    harness.get_by_label_contains(icons::CONNECTION).click();
    harness.run_steps(20);
}

fn click_interface(harness: &mut Harness<'_, App>, name: &str) {
    harness.get_by_label_contains(name).click();
    harness.run_steps(20);
}

fn type_into(harness: &mut Harness<'_, App>, field: &str, text: &str) {
    harness.get_all_by_label(field).last().expect("the field is there").click();
    harness.run_steps(5);
    harness.event(egui::Event::Text(text.into()));
    harness.run_steps(5);
}

fn selection<'a>(harness: &'a mut Harness<'_, App>) -> &'a InterfaceSelection {
    &harness.state_mut().session_mut().settings().interface
}

/// A window whose operation asks for an interface, for these reasons.
fn window_that_asks<'a>(project: &Project, bus: &Bus, refused: Vec<RefusedInterface>) -> Harness<'a, App> {
    let mut harness = window_on_bus(project, bus);
    click_row(&mut harness, "1.1.100 Actuator 0083:00000001", Modifiers::NONE);
    choose(&mut harness, "Program the changes");
    assert_eq!(bus.requests(), [program("actuator", ProgrammingOperation::Partial)]);

    bus.say(WorkerMessage::InterfaceRequest(InterfaceRequest::fixture(refused)));
    harness.run_steps(20);

    harness
}

fn chosen_interface(answer: Option<Answer>) -> ChosenInterface {
    match answer {
        Some(Answer::Interface(chosen)) => *chosen,
        other => panic!("an interface was chosen, not {other:?}"),
    }
}

#[test]
fn the_menu_lists_what_reaches_a_bus_and_the_rest_on_request() {
    let project = house_with_serial();
    let mut harness = window_after(Theme::Light, Some(&project), |app| {
        app.interfaces_mut().take(vec![own_server(), server("Neighbour", 9), plain_device()]);
    });

    open_menu(&mut harness);
    assert!(has_text(&harness, "3 of 4 tunnels free"));
    assert!(has_text(&harness, "In this project: 1.1.100 Actuator"));
    assert!(has_text(&harness, "Not known to the project"));
    assert!(!has_text(&harness, "Weather station"));

    harness.get_by_role_and_label(Role::CheckBox, "Show all KNX IP devices").click();
    harness.run_steps(20);
    let device = harness.get_by_label_contains("Weather station");
    assert!(device.accesskit_node().is_disabled(), "it gives no access to a bus");

    // The operator's own choice needs no confirmation.
    click_interface(&mut harness, "Neighbour");
    assert!(
        matches!(selection(&mut harness), InterfaceSelection::Pinned(pinned) if pinned.is(&server("Neighbour", 9)))
    );

    // Another window on the project has it, too, and says when it is gone.
    let mut again = window_after(Theme::Light, Some(&project), |app| {
        app.interfaces_mut().take(vec![server("Stranger", 12)]);
    });
    open_menu(&mut again);
    assert!(has_text(&again, "Neighbour (192.0.2.9:3671): The interface chosen for this project was not found."));
    again.state_mut().interfaces_mut().take(vec![server("Neighbour", 9)]);
    again.run_steps(20);
    assert!(!has_text(&again, "was not found"));
}

#[test]
fn the_menu_says_what_the_automatic_choice_comes_to() {
    let project = house_with_serial();
    let mut harness = window_after(Theme::Light, Some(&project), |app| {
        app.interfaces_mut().take(vec![server("Neighbour", 9)]);
    });

    click_row(&mut harness, "1.1.10 Kitchen button Kitchen", Modifiers::NONE);
    open_menu(&mut harness);
    assert!(has_text(&harness, "The operation will ask for one."));

    harness.state_mut().interfaces_mut().take(vec![own_server(), server("Neighbour", 9)]);
    harness.run_steps(20);
    assert!(has_text(&harness, "For the selected devices: 1.1.100 Actuator, on the same line"));
}

#[test]
fn a_secured_interface_is_opened_with_what_is_entered() {
    let project = house_with_serial();
    let mut harness = window_after(Theme::Light, Some(&project), |app| {
        app.interfaces_mut().take(vec![secured_server()]);
    });

    open_menu(&mut harness);
    click_interface(&mut harness, "Secured server");
    assert!(has_text(&harness, "This interface takes only secure tunnels."));
    assert!(harness.get_by_role_and_label(Role::Button, "Connect").accesskit_node().is_disabled());

    type_into(&mut harness, "Password", "secret");
    assert!(has_text(&harness, "Without the code there is no check"));
    type_into(&mut harness, "Authentication code", "code");
    assert!(!has_text(&harness, "Without the code there is no check"));

    harness.get_by_role_and_label(Role::Button, "Connect").click();
    harness.run_steps(20);

    assert!(matches!(selection(&mut harness), InterfaceSelection::Pinned(pinned) if pinned.is(&secured_server())));
    let credentials = entered_for_secured_server(&mut harness);
    assert_eq!(credentials.user_id, 1);
    assert!(credentials.device_authentication_code.is_some());

    // They may have been wrong, so others can be entered.
    open_menu(&mut harness);
    harness.get_by_label_contains("Enter credentials").click();
    harness.run_steps(20);
    harness.event(egui::Event::Text("another".into()));
    harness.run_steps(5);
    harness.get_by_role_and_label(Role::Button, "Connect").click();
    harness.run_steps(20);
    assert!(entered_for_secured_server(&mut harness).device_authentication_code.is_none());
}

fn entered_for_secured_server(harness: &mut Harness<'_, App>) -> SecureCredentials {
    let key = InterfaceKey::of(&secured_server()).expect("it has a serial number");
    let knowledge = harness.state_mut().session_mut().interface_knowledge();

    knowledge.credentials_of(&key).expect("they were entered").clone()
}

/// The search does not reach every interface. This one is on this machine, and
/// says nothing.
#[test]
fn an_interface_is_chosen_by_its_ip_address() {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback socket");
    let port = silent.local_addr().expect("a bound socket").port();
    let project = house_with_serial();
    let state = project.path.with_file_name(".zweidraehte");
    fs::create_dir_all(&state).expect("the directory can be made");
    let known =
        format!("[\"1.1/0\"]\nname = \"Hall\"\nparameter = \"Type=IpTunneling;HostAddress=127.0.0.1;IpPort={port}\"\n");
    fs::write(state.join("ets-connections.toml"), known).expect("the file can be written");

    let mut harness = window_after(Theme::Light, Some(&project), |_| {});
    open_menu(&mut harness);
    harness.get_by_label_contains("Use an IP address").click();
    harness.run_steps(20);
    let is_disabled = |harness: &Harness<'_, App>, label: &str| {
        harness.get_by_role_and_label(Role::Button, label).accesskit_node().is_disabled()
    };
    assert!(is_disabled(&harness, "Use"));
    harness.event(egui::Event::Text("224.0.23.12".into()));
    harness.run_steps(5);
    assert!(has_text(&harness, "This is not the IP address of a single device."));

    // What ETS used is one click away.
    harness.get_by_label_contains(&format!("Hall  127.0.0.1:{port}")).click();
    harness.run_steps(5);
    harness.get_by_role_and_label(Role::Button, "Use").click();
    harness.run_steps(5);
    assert!(has_text(&harness, &format!("Asking 127.0.0.1:{port}")));
    assert!(is_disabled(&harness, "Use"));

    let started = Instant::now();
    while !has_text(&harness, "There is no answer from this address.") {
        assert!(started.elapsed() < Duration::from_secs(20), "the question does not end");
        sleep(Duration::from_millis(50));
        harness.run_steps(1);
    }
    harness.get_by_role_and_label(Role::Button, "Use anyway").click();
    harness.run_steps(20);
    let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    assert!(matches!(selection(&mut harness), InterfaceSelection::Pinned(pinned) if pinned.server() == Some(at)));
}

#[test]
fn an_operation_asks_before_it_uses_an_interface_the_project_does_not_know() {
    let (project, bus) = (house_with_serial(), Bus::default());
    let actuator = ProjectDeviceId::new("actuator").expect("literal is an identifier");
    let refused = vec![
        RefusedInterface { found: server("Neighbour", 9), reason: Refusal::Unknown },
        RefusedInterface { found: server("Replaced", 5), reason: Refusal::OtherSerial { device: actuator.clone() } },
        RefusedInterface {
            found: server("Moved", 6),
            reason: Refusal::OtherAddress { device: actuator, reported: IndividualAddress::new(1, 1, 6) },
        },
        RefusedInterface { found: server("Busy", 4), reason: Refusal::Connection("no more connections".into()) },
    ];
    let mut harness = window_that_asks(&project, &bus, refused);

    for reason in [
        "Not known to the project",
        "Has the address of 1.1.100 Actuator, but not its serial number",
        "Is 1.1.100 Actuator, but has the address 1.1.6",
        "No connection: no more connections",
    ] {
        assert!(has_text(&harness, reason), "{reason}");
    }
    assert!(harness.get_by_role_and_label(Role::Button, "Use").accesskit_node().is_disabled());

    click_interface(&mut harness, "Neighbour");
    assert_eq!(bus.answer(), None, "a click only selects");
    harness.get_by_role_and_label(Role::Button, "Use").click();
    harness.run_steps(20);

    let chosen = chosen_interface(bus.answer());
    assert_eq!(chosen.found, server("Neighbour", 9));
    assert!(chosen.knowledge.is_confirmed(&InterfaceKey::of(&chosen.found).expect("it has a serial number")));
    assert!(!has_text(&harness, "Choose an interface"));
    assert!(!project.path.with_file_name(".zweidraehte").join("interfaces.toml").exists(), "nobody asked to keep it");

    // It says what it goes through from here on.
    let interface = UsableInterface { found: chosen.found, device: None, couplers: Some(1), is_secured: false };
    let devices = vec![ProjectDeviceId::new("actuator").expect("literal is an identifier")];
    bus.say(WorkerMessage::Interface(Box::new(InterfaceUse { interface, devices, is_partial: false })));
    harness.run_steps(20);
    assert!(has_text(&harness, "Interface: 1.1.9 Neighbour, 1 coupler in between"));
}

/// An IP device needs no interface. Where it gets one all the same, the
/// operator is told why.
#[test]
fn an_operation_says_whether_it_reaches_its_device_directly() {
    let (project, bus) = (house_with_serial(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator 0083:00000001", Modifiers::NONE);
    choose(&mut harness, "Program the changes");

    let device = ProjectDeviceId::new("actuator").expect("literal is an identifier");
    bus.say(WorkerMessage::Direct(DirectAccess { device: device.clone(), refusal: Some(NotDirect::NotFound) }));
    let interface = UsableInterface { found: server("Near", 1), device: None, couplers: Some(0), is_secured: false };
    let used = InterfaceUse { interface, devices: vec![device.clone()], is_partial: false };
    bus.say(WorkerMessage::Interface(Box::new(used)));
    harness.run_steps(20);
    let reason = "No direct IP connection to the device: it does not answer on the searched networks";
    assert!(has_text(&harness, reason));
    assert!(has_text(&harness, "Interface: 1.1.1 Near, on the same line"));

    bus.say(WorkerMessage::Direct(DirectAccess { device, refusal: None }));
    harness.run_steps(20);
    assert!(has_text(&harness, "Direct IP connection to the device"));
}

#[test]
fn an_interface_is_remembered_for_the_project_on_request() {
    let (project, bus) = (house_with_serial(), Bus::default());
    let refused = vec![RefusedInterface { found: server("New server", 9), reason: Refusal::Unknown }];
    let mut harness = window_that_asks(&project, &bus, refused);

    click_interface(&mut harness, "New server");
    harness.get_by_role_and_label(Role::CheckBox, "This interface belongs to the project").click();
    harness.run_steps(5);
    harness.get_by_role_and_label(Role::Button, "Use").click();
    harness.run_steps(20);
    chosen_interface(bus.answer());

    let kept = project.path.with_file_name(".zweidraehte").join("interfaces.toml");
    assert!(kept.exists(), "the serial number is kept beside the project");

    // Another window on the project knows it.
    let mut again = window_after(Theme::Light, Some(&project), |app| {
        app.interfaces_mut().take(vec![server("New server", 9)]);
    });
    open_menu(&mut again);
    assert!(has_text(&again, "Confirmed for this project"));
}

#[test]
fn an_operation_gets_the_credentials_of_the_interface_it_is_given() {
    let (project, bus) = (house_with_serial(), Bus::default());
    let refused = vec![RefusedInterface { found: secured_server(), reason: Refusal::Credentials("none".into()) }];
    let mut harness = window_that_asks(&project, &bus, refused);
    assert!(has_text(&harness, "Takes only secure tunnels, and the password is missing"));

    click_interface(&mut harness, "Secured server");
    harness.get_by_role_and_label(Role::Button, "Use").click();
    harness.run_steps(20);
    assert_eq!(bus.answer(), None, "it waits for the credentials");

    // Back to the list, and there again.
    harness.get_by_role_and_label(Role::Button, "Cancel").click();
    harness.run_steps(20);
    assert_eq!(bus.answer(), None);
    harness.get_by_role_and_label(Role::Button, "Enter credentials").click();
    harness.run_steps(20);
    type_into(&mut harness, "Password", "secret");
    harness.get_by_role_and_label(Role::Button, "Connect").click();
    harness.run_steps(20);

    let chosen = chosen_interface(bus.answer());
    let key = InterfaceKey::of(&chosen.found).expect("it has a serial number");
    assert_eq!(chosen.knowledge.credentials_of(&key).map(|known| known.user_id), Some(1));
}

#[test]
fn an_operation_without_any_interface_waits_for_one_or_is_cancelled() {
    let (project, bus) = (house_with_serial(), Bus::default());
    let mut harness = window_that_asks(&project, &bus, Vec::new());
    assert!(has_text(&harness, "No interface to the bus was found."));

    // One that answers while the question is open can be chosen.
    harness.state_mut().interfaces_mut().take(vec![server("Late server", 9)]);
    harness.run_steps(20);
    assert!(has_text(&harness, "Late server"));

    harness.get_by_role_and_label(Role::Button, "Cancel").click();
    harness.run_steps(20);
    assert_eq!(bus.answer(), Some(Answer::Cancel));
    assert!(!has_text(&harness, "Choose an interface"));
}

#[test]
fn routing_goes_by_the_line_and_the_key_of_the_project() {
    let project = house_on_ip();
    let mut harness = window_after(Theme::Light, Some(&project), |app| {
        let editor = app.editor_mut();
        editor.persist_key(&EditableKey::BackboneKey, &"0A".repeat(16)).expect("it is a key");
    });

    // What is proposed fits, so nothing is warned of.
    click_row(&mut harness, "1.1.10 Kitchen button Kitchen", Modifiers::NONE);
    open_routing(&mut harness);
    assert!(!has_text(&harness, "No KNX IP line"));
    harness.get_by_role_and_label(Role::Button, "Use").click();
    harness.run_steps(20);

    let InterfaceSelection::Routing(chosen) = selection(&mut harness) else { panic!("routing is in use") };
    assert_eq!((chosen.group, chosen.address), ([239, 0, 0, 1].into(), IndividualAddress::new(1, 0, 1)));
    assert_eq!(chosen.key, RoutingKey::Project);
    harness.get_by_label_contains("Routing 239.0.0.1 as 1.0.1 · secured");

    // Without its key, the devices of the line do not listen.
    open_routing(&mut harness);
    harness.get_by_role_and_label(Role::RadioButton, "Not secured").click();
    harness.run_steps(5);
    assert!(has_text(&harness, "Its devices ignore plain routing."));

    replace_in(&mut harness, "Individual address of the program", "1.1.10");
    assert!(has_text(&harness, "Something in the project has this address already."));
    assert!(harness.get_by_role_and_label(Role::Button, "Use").accesskit_node().is_disabled());
    harness.get_by_role_and_label(Role::Button, "Cancel").click();
    harness.run_steps(20);
    assert!(matches!(selection(&mut harness), InterfaceSelection::Routing(kept) if kept.key == RoutingKey::Project));
}

#[test]
fn a_router_without_tunnels_leads_to_its_group_and_another_key_can_be_entered() {
    let project = house_on_ip();
    let mut harness = window_after(Theme::Light, Some(&project), |app| {
        app.interfaces_mut().take(vec![router("Next door", 9, [239, 0, 0, 9])]);
    });

    open_menu(&mut harness);
    click_interface(&mut harness, "Next door");
    assert!(harness.get_by_role_and_label(Role::Button, "Use").accesskit_node().is_disabled(), "the key is missing");
    let own = harness.get_by_role_and_label(Role::RadioButton, "Backbone key of the project");
    assert!(own.accesskit_node().is_disabled(), "the project has none");

    type_into(&mut harness, "Backbone key", "0011");
    assert!(has_text(&harness, "This is not a backbone key."));
    replace_in(&mut harness, "Backbone key", &"0B".repeat(16));
    assert!(has_text(&harness, "No KNX IP line of the project has this multicast address."));
    assert!(has_text(&harness, "Next door. They may belong to another installation."));

    // The group of the project is one click away.
    harness.get_by_role_and_label(Role::Button, "239.0.0.1").click();
    harness.run_steps(5);
    assert!(!has_text(&harness, "Next door. They"));

    harness.get_by_role_and_label(Role::Button, "Use").click();
    harness.run_steps(20);
    let InterfaceSelection::Routing(chosen) = selection(&mut harness) else { panic!("routing is in use") };
    assert_eq!((chosen.group, chosen.key), ([239, 0, 0, 1].into(), RoutingKey::Entered([0x0B; 16])));

    // The key is not kept, and is asked for again.
    let mut again = window_after(Theme::Light, Some(&project), |_| {});
    again.get_by_label_contains("key has to be entered again");
    open_routing(&mut again);
    assert!(again.get_by_role_and_label(Role::Button, "Use").accesskit_node().is_disabled());
}

/// The pictures of the menu and the dialogs, for a look at them.
#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_interfaces_draw_in_both_themes() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };
    let project = house_with_serial();

    for (theme, name) in [(Theme::Light, "light"), (Theme::Dark, "dark")] {
        let found = vec![own_server(), secured_server(), server("Neighbour", 9), plain_device()];
        let mut harness = window_after(theme, Some(&project), |app| app.interfaces_mut().take(found));
        click_row(&mut harness, "1.1.10 Kitchen button Kitchen", Modifiers::NONE);
        let save = |harness: &mut Harness<'_, App>, what: &str| {
            let picture = harness.render().expect("the adapter draws");
            picture.save(directory.join(format!("{what}-{name}.png"))).expect("the directory can be written to");
        };

        open_menu(&mut harness);
        harness.get_by_role_and_label(Role::CheckBox, "Show all KNX IP devices").click();
        harness.run_steps(20);
        save(&mut harness, "interfaces");
        click_interface(&mut harness, "Secured server");
        save(&mut harness, "credentials");
    }

    let project_on_ip = house_on_ip();
    let mut harness = window_after(Theme::Light, Some(&project_on_ip), |app| {
        app.interfaces_mut().take(vec![router("Next door", 9, [239, 0, 0, 9])]);
    });
    open_menu(&mut harness);
    click_interface(&mut harness, "Next door");
    type_into(&mut harness, "Backbone key", &"0B".repeat(16));
    let picture = harness.render().expect("the adapter draws");
    picture.save(directory.join("routing.png")).expect("the directory can be written to");

    let bus = Bus::default();
    let refused =
        vec![RefusedInterface { found: server("Neighbour", 9), reason: Refusal::Unknown }, RefusedInterface {
            found: secured_server(),
            reason: Refusal::Credentials("none".into()),
        }];
    let mut harness = window_that_asks(&project, &bus, refused);
    click_interface(&mut harness, "Secured server");
    let picture = harness.render().expect("the adapter draws");
    picture.save(directory.join("interface-question.png")).expect("the directory can be written to");
}
