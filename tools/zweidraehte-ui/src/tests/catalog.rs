//! The catalogue, and adding devices and segments of its products.

use zweidraehte_ets_files::archive::RawArchive;
use zweidraehte_project::SegmentRef;

use super::*;
use crate::contents::device_label;

const COUPLER_APPLICATION: &str = "M-00FA_A-2";

/// A package with a dimmer, the coupler of a radio segment, a radio sensor, a
/// power supply that nothing is programmed into, and a line coupler.
pub(super) fn package(version: u32) -> Vec<u8> {
    let wrap = |body: &str| {
        format!(
            r#"<KNX xmlns="http://knx.org/xml/project/20"><ManufacturerData><Manufacturer RefId="M-00FA">{body}</Manufacturer></ManufacturerData></KNX>"#
        )
    };
    let hardware = |number: u32, medium: &str, coupling: &str, name: &str, application: Option<&str>| {
        let has_application = application.is_some();
        let program = application.map(|id| format!(r#"<ApplicationProgramRef RefId="{id}"/>"#)).unwrap_or_default();

        format!(
            r#"<Hardware Id="M-00FA_H-{number}" Name="{name}" SerialNumber="{number}" VersionNumber="1" HasIndividualAddress="{has_application}" HasApplicationProgram="{has_application}"><Products><Product Id="M-00FA_P-{number}" Text="{name}" OrderNumber="Z-{number}" IsRailMounted="false" DefaultLanguage="en-US"/></Products><Hardware2Programs><Hardware2Program Id="M-00FA_HP-{number}" MediumTypes="{medium}" {coupling}>{program}</Hardware2Program></Hardware2Programs></Hardware>"#
        )
    };
    let item = |number: u32, name: &str| {
        format!(
            r#"<CatalogItem Id="M-00FA_CI-{number}" Name="{name}" Number="{number}" ProductRefId="M-00FA_P-{number}" Hardware2ProgramRefId="M-00FA_HP-{number}" DefaultLanguage="en-US"/>"#
        )
    };
    let section = |number: u32, name: &str, items: String| {
        format!(
            r#"<CatalogSection Id="M-00FA_CS-{number}" Name="{name}" Number="{number}" DefaultLanguage="en-US">{items}</CatalogSection>"#
        )
    };

    let dimmer = DIMMER.replace(r#"ApplicationVersion="1""#, &format!(r#"ApplicationVersion="{version}""#));
    let coupler = DIMMER.replace("M-00FA_A-1", COUPLER_APPLICATION).replace("MV-0705", "MV-2920");
    let all_hardware = hardware(1, "MT-0", "", "Dimmer", Some("M-00FA_A-1"))
        + &hardware(2, "MT-2", r#"CouplerCapabilities="SegmentCoupler""#, "Radio coupler", Some(COUPLER_APPLICATION))
        + &hardware(3, "MT-2", "", "Radio sensor", Some("M-00FA_A-1"))
        + &hardware(4, "MT-0", "", "Power supply", None)
        + &hardware(5, "MT-0", r#"CouplerCapabilities="LineCoupler""#, "Line coupler", Some(COUPLER_APPLICATION));
    let system =
        item(2, "Radio coupler") + &item(3, "Radio sensor") + &item(4, "Power supply") + &item(5, "Line coupler");
    let sections = section(1, "Lighting", item(1, "Dimmer")) + &section(2, "System", system);

    // The end of a ZIP file without files, to which these are added.
    let mut empty = [0; 22];
    empty[..4].copy_from_slice(b"PK\x05\x06");
    let mut archive = RawArchive::from_bytes(&empty).expect("an empty archive is one");
    archive.upsert("M-00FA/M-00FA_A-1.xml", dimmer.into_bytes());
    archive.upsert(format!("M-00FA/{COUPLER_APPLICATION}.xml"), coupler.into_bytes());
    archive.upsert("M-00FA/Hardware.xml", wrap(&format!("<Hardware>{all_hardware}</Hardware>")).into_bytes());
    archive.upsert("M-00FA/Catalog.xml", wrap(&format!("<Catalog>{sections}</Catalog>")).into_bytes());
    archive.upsert(
        "knx_master.xml",
        br#"<KNX xmlns="http://knx.org/xml/project/20"><MasterData Version="1"><Manufacturers><Manufacturer Id="M-00FA" Name="Lamp works"/></Manufacturers></MasterData></KNX>"#.to_vec(),
    );

    archive.to_bytes().expect("the archive is complete")
}

fn write_package(project: &Project, name: &str, version: u32) -> PathBuf {
    let path = project.path.with_file_name(name);
    fs::write(&path, package(version)).expect("the directory can be written to");

    path
}

/// Go on until no thread reads a package any more.
fn wait(harness: &mut Harness<'_, App>) {
    let start = Instant::now();

    loop {
        harness.run_steps(3);
        if !harness.state_mut().session_mut().is_loading_products() {
            break;
        }

        assert!(start.elapsed() < Duration::from_secs(20), "the packages are not read");
        thread::sleep(Duration::from_millis(5));
    }
    harness.run_steps(3);
}

fn import(harness: &mut Harness<'_, App>, files: Vec<PathBuf>) {
    harness.state_mut().workspace_mut().import_products(files);
    wait(harness);
}

/// A window on `project` with the package in it. The upper pane shows the
/// topology.
fn stocked<'a>(project: &Project) -> Harness<'a, App> {
    let file = write_package(project, "lamps.knxprod", 1);
    let mut harness = window(Theme::Light, Some(project));
    import(&mut harness, vec![file]);
    show_topology(&mut harness);

    harness
}

/// Show the catalogue in the lower pane.
fn show_catalog(harness: &mut Harness<'_, App>) {
    press(harness, "View: Group addresses");
    harness.get_all_by_label_contains("Catalog").last().expect("the menu is open").click();
    harness.run();
}

/// Open the menu of the plus, where more than one kind of thing can be added.
fn add_from_menu(harness: &mut Harness<'_, App>, entry: &str) {
    press(harness, "Add");
    harness.get_by_role_and_label(Role::Button, entry).click();
    harness.run();
}

/// Press the "Add" of the dialog. The toolbar can have a menu of that name.
fn confirm(harness: &mut Harness<'_, App>) {
    harness.get_all_by_role_and_label(Role::Button, "Add").last().expect("the dialog is open").click();
    harness.run();
}

/// Choose from the list that the last field of the name `field` opens.
fn pick(harness: &mut Harness<'_, App>, field: &str, option: &str) {
    harness.get_all_by_role_and_label(Role::ComboBox, field).last().expect("the dialog has the field").click();
    harness.run();
    harness.get_by_role_and_label(Role::ListBoxOption, option).click();
    wait(harness);
}

/// The devices of the project with their addresses and names.
fn devices(harness: &mut Harness<'_, App>) -> Vec<String> {
    let project = harness.state_mut().editor_mut().project();
    let mut devices: Vec<_> = project.devices.values().map(device_label).collect();
    devices.sort();

    devices
}

/// A project whose store has the good package and one that is cut off.
#[test]
fn a_broken_package_is_named_and_hides_no_other() {
    let project = house(0);
    let file = write_package(&project, "lamps.knxprod", 1);
    let mut harness = window(Theme::Light, Some(&project));
    import(&mut harness, vec![file]);

    let store = harness.state_mut().editor_mut().project().package_store_directory().expect("it has a directory");
    let broken = store.join(format!("sha256-{}", "ab".repeat(32)));
    fs::create_dir(&broken).expect("the store is there");
    fs::write(broken.join("source.knxprod"), b"cut off").expect("the directory can be written to");

    let mut harness = window(Theme::Light, Some(&project));
    wait(&mut harness);
    assert!(has_text(&harness, "Some product packages could not be read."));
    assert!(has_text(&harness, "sha256-abababababab…"));

    show_catalog(&mut harness);
    assert!(has_text(&harness, "Lamp works"));
}

#[test]
fn imported_products_are_listed_by_manufacturer_and_section() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    wait(&mut harness);
    show_catalog(&mut harness);
    assert!(has_text(&harness, "The project does not contain any products yet"));

    let file = write_package(&project, "lamps.knxprod", 1);
    import(&mut harness, vec![file.clone()]);
    assert!(has_text(&harness, "Imported 5 products from lamps.knxprod"));

    select(&mut harness, "Lamp works");
    for product in ["Dimmer", "Radio coupler", "Radio sensor", "Power supply", "Line coupler"] {
        harness.get_by_role_and_label(Role::Row, &row_of(product));
    }

    // There is nothing to set on a product, so what is known of it is shown.
    click_row(&mut harness, &row_of("Power supply"), Modifiers::NONE);
    assert!(has_text(&harness, "Cannot be added"));
    assert!(harness.query_by_role_and_label(Role::Tab, "Comment").is_none());
    select(&mut harness, "Lamp works");

    // The manufacturer is selected already; its arrow key opens it.
    harness.key_press(Key::ArrowRight);
    harness.run();
    select(&mut harness, "Lighting");
    harness.get_by_role_and_label(Role::Row, &row_of("Dimmer"));
    assert!(harness.query_by_role_and_label(Role::Row, &row_of("Radio sensor")).is_none());

    import(&mut harness, vec![file, project.path.with_file_name("none.knxprod")]);
    assert!(has_text(&harness, "are already in the project"));
    assert!(has_text(&harness, "none.knxprod could not be imported"));

    // Undo is about the project, which has not changed.
    assert!(!harness.state_mut().editor_mut().has_unsaved_edits());
}

/// How the row of a product reads.
fn row_of(product: &str) -> String {
    match product {
        "Dimmer" => "Dimmer Z-1 Dimmer 0.1 TP Lamp works",
        "Radio coupler" => "Radio coupler Z-2 Dimmer 0.1 RF Lamp works",
        "Radio sensor" => "Radio sensor Z-3 Dimmer 0.1 RF Lamp works",
        "Line coupler" => "Line coupler Z-5 Dimmer 0.1 TP Lamp works",
        _ => "Power supply Z-4 TP Lamp works",
    }
    .to_owned()
}

#[test]
fn devices_are_added_to_a_line_and_their_product_opens() {
    let project = house(0);
    let mut harness = stocked(&project);
    select(&mut harness, "1.1 ground_floor");
    add_from_menu(&mut harness, "Add devices");

    pick(&mut harness, "Product", "Dimmer");
    harness.get_by_role_and_label(Role::SpinButton, "Count").focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.event(egui::Event::Text("2".into()));
    harness.run();
    confirm(&mut harness);
    wait(&mut harness);

    // The gaps are filled from the start of the line, and the name is that of
    // the product.
    let added = devices(&mut harness);
    assert_eq!(added[..2], ["1.1.1 Dimmer 1", "1.1.10 Kitchen button"], "{added:?}");
    assert!(added.contains(&"1.1.2 Dimmer 2".to_owned()), "{added:?}");
    assert!(is_selected(&harness, "1.1.1 Dimmer 1"));
    harness.get_by_role_and_label(Role::Tab, "Parameters").click();
    harness.run();
    assert!(has_text(&harness, "Second channel"), "the product is loaded");

    undo(&mut harness);
    assert_eq!(devices(&mut harness).len(), 3, "both are one step");
}

#[test]
fn a_product_goes_to_the_line_and_the_room_that_the_panes_show() {
    let project = house(0);
    let mut harness = stocked(&project);
    select(&mut harness, "1.2 garden");
    show_catalog(&mut harness);

    double_click_row(&mut harness, &row_of("Dimmer"));
    wait(&mut harness);
    confirm(&mut harness);
    wait(&mut harness);
    assert!(devices(&mut harness).contains(&"1.2.1 Dimmer".to_owned()));

    // The catalogue stays in front for the next one.
    assert!(has_text(&harness, "Added Dimmer"));
    harness.get_by_role_and_label(Role::Row, &row_of("Radio sensor"));
}

#[test]
fn a_product_that_does_not_fit_cannot_be_added() {
    let project = house(0);
    let mut harness = stocked(&project);
    select(&mut harness, "1.2 garden");
    show_catalog(&mut harness);

    double_click_row(&mut harness, &row_of("Radio sensor"));
    wait(&mut harness);
    assert!(has_text(&harness, "Radio sensor supports RF, but the line uses TP."));
    assert!(
        harness
            .get_all_by_role_and_label(Role::Button, "Add")
            .last()
            .expect("the dialog is open")
            .accesskit_node()
            .is_disabled()
    );
    press(&mut harness, "Cancel");

    double_click_row(&mut harness, &row_of("Power supply"));
    harness.run();
    assert!(harness.query_by_role_and_label(Role::Button, "Cancel").is_none(), "there is nothing to add");
}

#[test]
fn a_product_is_dropped_onto_a_room() {
    let project = house(0);
    let mut harness = stocked(&project);
    press(&mut harness, "View: Topology");
    harness.get_all_by_label_contains("Buildings").last().expect("the menu is open").click();
    harness.run();
    show_catalog(&mut harness);
    // The rooms are below their floor.
    let floor = harness.get_by_role_and_label(Role::TreeItem, "Ground floor").rect().left_center();
    harness.drag_at(floor + egui::vec2(60.0, 0.0));
    harness.drop_at(floor + egui::vec2(60.0, 0.0));
    harness.run();
    harness.key_press(Key::ArrowRight);
    harness.run();

    drag_and_drop(&mut harness, (Role::Row, &row_of("Dimmer")), (Role::TreeItem, "Kitchen"));
    wait(&mut harness);
    confirm(&mut harness);
    wait(&mut harness);

    assert_eq!(room_of(&mut harness, "dimmer"), Some("kitchen".to_owned()));
}

#[test]
fn a_segment_comes_with_its_coupler_and_takes_devices_of_its_medium() {
    let project = house(0);
    let mut harness = stocked(&project);
    select(&mut harness, "1.1 ground_floor");
    add_from_menu(&mut harness, "Add segments");

    name_it(&mut harness, "Terrace");
    // Only couplers are offered, and one for lines comes with a warning.
    harness.get_all_by_role_and_label(Role::ComboBox, "Coupler").last().expect("the dialog has the field").click();
    harness.run();
    assert_eq!(harness.query_all_by_role(Role::ListBoxOption).count(), 2);
    harness.get_by_role_and_label(Role::ListBoxOption, "Line coupler").click();
    wait(&mut harness);
    assert!(has_text(&harness, "does not specify whether this coupler can connect a segment"));

    pick(&mut harness, "Coupler", "Radio coupler");
    assert!(!has_text(&harness, "does not specify whether this coupler can connect a segment"));
    assert!(has_text(&harness, "1.1/1 Terrace (RF), with coupler 1.1.1 Radio coupler"));
    confirm(&mut harness);
    wait(&mut harness);

    let terrace = SegmentRef { area: 1, line: 1, segment: 1 };
    let segment = harness.state_mut().editor_mut().project().segment(terrace).expect("the segment was added");
    assert_eq!(segment.medium, Medium::Rf);
    assert!(segment.domain.is_some(), "radio needs a domain address");
    assert!(is_selected(&harness, "1.1/1 Terrace"));

    press(&mut harness, "Add devices");
    pick(&mut harness, "Product", "Radio sensor");
    confirm(&mut harness);
    wait(&mut harness);
    let project = harness.state_mut().editor_mut().project();
    let sensor = &project.devices[&ProjectDeviceId::new("radio_sensor").expect("literal is an identifier")];
    assert_eq!((sensor.place, sensor.address), (Some(terrace), Some(IndividualAddress::new(1, 1, 2))));
}

#[test]
fn the_coupler_of_a_line_gets_the_address_that_couplers_have() {
    let project = house(0);
    let mut harness = stocked(&project);
    select(&mut harness, "1.2 garden");
    show_catalog(&mut harness);

    for (product, added) in [("Line coupler", "1.2.0 Line coupler"), ("Dimmer", "1.2.1 Dimmer")] {
        double_click_row(&mut harness, &row_of(product));
        wait(&mut harness);
        confirm(&mut harness);
        wait(&mut harness);
        assert!(devices(&mut harness).contains(&added.to_owned()), "{:?}", devices(&mut harness));
    }
}

#[test]
fn a_device_waits_on_no_line_and_gets_its_address_on_one() {
    let project = house(0);
    let mut harness = stocked(&project);
    select(&mut harness, "Not assigned to a line");
    press(&mut harness, "Add devices");
    pick(&mut harness, "Product", "Dimmer");
    confirm(&mut harness);
    wait(&mut harness);
    let dimmer = |harness: &mut Harness<'_, App>| {
        let found = devices(harness).into_iter().find(|device| device.ends_with(" Dimmer"));
        found.expect("the device is there")
    };
    assert_eq!(dimmer(&mut harness), "-.-.- Dimmer");

    // Nothing on the bus can be done with it.
    select(&mut harness, "-.-.- Dimmer");
    press(&mut harness, &format!("{}  Program  {}", icons::PROGRAM_DEVICE, icons::COLLAPSE));
    let entry = harness.get_by_label_contains("Program changes");
    assert!(entry.accesskit_node().is_disabled());
    harness.key_press(Key::Escape);
    harness.run();

    choose(&mut harness, "Line", "1.1 ground_floor (TP)");
    assert_eq!(dimmer(&mut harness), "1.1.1 Dimmer");

    // It can go without the address and stay on the line.
    harness.get_by_role_and_label(Role::TextInput, "Address").focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.key_press(Key::Backspace);
    harness.key_press(Key::Enter);
    harness.run();
    assert_eq!(dimmer(&mut harness), "1.1.- Dimmer");

    enter_property(&mut harness, "Address", "1.1.7");
    assert_eq!(dimmer(&mut harness), "1.1.7 Dimmer");
    choose(&mut harness, "Line", "1.2 garden (TP)");
    assert_eq!(dimmer(&mut harness), "1.2.7 Dimmer", "the number is free there too");

    choose(&mut harness, "Line", "Not assigned to a line");
    assert_eq!(dimmer(&mut harness), "-.-.- Dimmer");
    drag_and_drop(&mut harness, (Role::TreeItem, "-.-.- Dimmer"), (Role::TreeItem, "1.2 garden"));
    assert_eq!(dimmer(&mut harness), "1.2.1 Dimmer");
}
