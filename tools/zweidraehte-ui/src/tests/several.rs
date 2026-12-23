//! Editing what several selected rows have in common.

use super::*;

const DEVICES: [&str; 3] = ["1.1.9 Hall button Hall", "1.1.10 Kitchen button Kitchen", "1.1.100 Actuator"];

fn select_rows(harness: &mut Harness<'_, App>, rows: &[&str]) {
    for (index, row) in rows.iter().enumerate() {
        click_row(harness, row, if index == 0 { Modifiers::NONE } else { Modifiers::COMMAND });
    }
}

fn descriptions(harness: &mut Harness<'_, App>) -> Vec<String> {
    let project = harness.state_mut().editor_mut().project();

    ["hall_button", "kitchen_button", "actuator"]
        .map(|device| project.devices[device].labels.description.clone().unwrap_or_default())
        .into()
}

fn rooms(harness: &mut Harness<'_, App>) -> [String; 3] {
    ["hall_button", "kitchen_button", "actuator"].map(|device| room_of(harness, device).unwrap_or_default())
}

fn value_of(harness: &Harness<'_, App>, property: &str) -> Option<String> {
    harness.get_by_role_and_label(Role::ComboBox, property).accesskit_node().value()
}

#[test]
fn what_several_devices_have_in_common_is_changed_as_one_step() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    select_rows(&mut harness, &DEVICES);

    // Each has a name and an address of its own.
    assert!(has_text(&harness, "3 entries selected"));
    for field in ["Name", "Address", "Serial number"] {
        assert!(harness.query_by_role_and_label(Role::TextInput, field).is_none(), "{field}");
    }
    assert_eq!(value_of(&harness, "Room").as_deref(), Some("Different values"));

    // One is in the hall already, and that is not an edit.
    choose(&mut harness, "Room", "House / Ground floor / Hall");
    assert_eq!(rooms(&mut harness), ["hall"; 3]);
    assert_eq!(value_of(&harness, "Room").as_deref(), Some("House / Ground floor / Hall"));
    undo(&mut harness);
    assert_eq!(rooms(&mut harness), ["hall", "kitchen", ""]);
}

#[test]
fn a_text_goes_to_the_rows_that_were_selected_when_it_was_typed() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    select_rows(&mut harness, &DEVICES[..2]);

    // Going to another row finishes the text.
    let field = |harness: &Harness<'_, App>| {
        harness.get_by_role_and_label(Role::MultilineTextInput, "Description").focus();
    };
    field(&harness);
    harness.run();
    name_it(&mut harness, "Checked");
    click_row(&mut harness, DEVICES[2], Modifiers::NONE);
    assert_eq!(descriptions(&mut harness), ["Checked", "Checked", ""]);

    // Where the texts differ, looking at the field changes nothing.
    select_rows(&mut harness, &["1.1.9 Hall button Hall Checked", DEVICES[2]]);
    field(&harness);
    harness.run();
    click_row(&mut harness, DEVICES[2], Modifiers::NONE);
    assert_eq!(descriptions(&mut harness), ["Checked", "Checked", ""]);

    undo(&mut harness);
    assert_eq!(descriptions(&mut harness), ["", "", ""]);
}

#[test]
fn a_flag_that_some_objects_have_is_switched_on_for_all_first() {
    let project = plain_house();
    // The second object comes with the second channel.
    let mut harness = dimmer_parameters(&project);
    harness.get_by_role_and_label(Role::RadioButton, "Present").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "Group objects").click();
    harness.run();
    let reads = |harness: &mut Harness<'_, App>| -> Vec<bool> {
        let product = harness.state_mut().editor_mut().device(&actuator()).expect("the dimmer is open");
        product.view().com_object_rows.iter().map(|object| object.flag_r).collect()
    };
    let before = reads(&mut harness);

    let objects = object_rows(&harness);
    assert!(objects.len() > 1, "{objects:?}");
    click_row(&mut harness, &objects[0], Modifiers::NONE);
    harness.get_by_role_and_label(Role::CheckBox, "Read").click();
    harness.run();
    let one = reads(&mut harness);
    assert_ne!(one[0], one[1]);

    // The rows can show the flags, so they are looked up again.
    let objects = object_rows(&harness);
    click_row(&mut harness, &objects[0], Modifiers::NONE);
    click_row(&mut harness, &objects[1], Modifiers::COMMAND);
    for expected in [true, false] {
        harness.get_by_role_and_label(Role::CheckBox, "Read").click();
        harness.run();
        assert_eq!(reads(&mut harness)[..2], [expected; 2]);
    }

    for _ in 0..3 {
        undo(&mut harness);
    }
    assert_eq!(reads(&mut harness), before);
}

/// The labels of the rows with the objects of the dimmer.
fn object_rows(harness: &Harness<'_, App>) -> Vec<String> {
    let labels = harness.query_all_by_role(Role::Row).filter_map(|row| row.accesskit_node().label());

    labels.filter(|label| label.contains("Channel")).collect()
}

#[test]
fn if_one_cannot_be_changed_none_is() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    show_topology(&mut harness);
    select(&mut harness, "1 house");
    harness.get_by_role_and_label(Role::Tab, "Lines").click();
    harness.run();

    // The garden has no devices and could be changed alone. What those of the
    // other line are made for is not known without their packages.
    let rows: Vec<_> = harness.query_all_by_role(Role::Row).filter_map(|row| row.accesskit_node().label()).collect();
    let row = |name: &str| rows.iter().find(|row| row.contains(name)).expect("the line is listed").as_str();
    select_rows(&mut harness, &[row("garden"), row("ground_floor")]);
    let before = source_of(&mut harness);
    choose(&mut harness, "Medium", "RF");

    assert!(has_text(&harness, "ground_floor: "), "the message names the one");
    assert_eq!(source_of(&mut harness), before);
}

/// Whether a product has Data Secure is known once it is loaded, which happens
/// on the tab for it. The tab has to be there before.
#[test]
fn data_secure_that_only_some_devices_use_keeps_its_tab() {
    let project = half_secured_house();
    let mut harness = window(Theme::Light, Some(&project));

    select_rows(&mut harness, &DEVICES);
    show_section(&mut harness, "Security");
    assert!(has_text(&harness, "Different values"));
}

#[test]
fn a_data_type_has_to_fit_the_objects_of_every_group_address() {
    let project = plain_house();
    let mut harness = dimmer(&project);
    let before = source_of(&mut harness);

    // Nothing is linked with the blind.
    select_rows(&mut harness, &["2/1/10 Blind 0", "1/0/1 Kitchen light 1.001 1 bit 2"]);
    assert_eq!(value_of(&harness, "Data type").as_deref(), Some("Different values"));
    harness.get_by_role_and_label(Role::ComboBox, "Data type").click();
    harness.run();
    name_it(&mut harness, "9.001");
    harness.get_by_role_and_label(Role::ListBoxOption, "Use 9.001, which is not in the list").click();
    harness.run();

    assert!(has_text(&harness, "1/0/1 Kitchen light: Object 0 of Actuator has another data type."));
    assert_eq!(source_of(&mut harness), before);
}

#[test]
fn group_addresses_are_passed_on_by_themselves_or_with_their_group() {
    const UNFILTERED: &str = "Always passed on by couplers";

    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    let before = source_of(&mut harness);
    let is_checked = |harness: &Harness<'_, App>, switch: &str| {
        harness.get_by_role_and_label(Role::CheckBox, switch).accesskit_node().toggled()
    };
    let click = |harness: &mut Harness<'_, App>, switch: &str| {
        harness.get_by_role_and_label(Role::CheckBox, switch).click();
        harness.run();
    };

    // One, and then both.
    select_rows(&mut harness, &["2/1/10 Blind 0"]);
    click(&mut harness, UNFILTERED);
    click(&mut harness, "Central function");
    assert!(source_of(&mut harness).contains("name \"Blind\" central true unfiltered true security"));
    select_rows(&mut harness, &["2/1/10 Blind 0", "1/0/2 Hall light 1.001 1 bit 2"]);
    assert_eq!(is_checked(&harness, UNFILTERED), Some(Toggled::Mixed));
    click(&mut harness, UNFILTERED);
    assert_eq!(source_of(&mut harness).matches("unfiltered true").count(), 2);
    click(&mut harness, UNFILTERED);
    assert!(!source_of(&mut harness).contains("unfiltered"));

    for _ in 0..4 {
        undo(&mut harness);
    }
    assert_eq!(source_of(&mut harness), before);

    // Of a whole group. What is in it says that its own switch does not count.
    select(&mut harness, "1 Lights");
    click(&mut harness, UNFILTERED);
    assert!(source_of(&mut harness).contains("group_range 1 \"Lights\" { unfiltered true }"));
    assert!(!has_text(&harness, "by group 1"));
    select(&mut harness, "1/0 Switching");
    assert_eq!(is_checked(&harness, UNFILTERED), Some(Toggled::False));
    assert!(has_text(&harness, "by group 1"));
    select_rows(&mut harness, &["1/0/2 Hall light 1.001 1 bit 2"]);
    assert_eq!(is_checked(&harness, UNFILTERED), Some(Toggled::False));
    assert!(has_text(&harness, "by group 1"));
}
