//! What a project keeps for its reader: its own information and tasks, the
//! functions of its rooms, its trades, and what the user calls things.

use super::*;

const FUNCTIONS: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Id="MD-1" Version="1">
  <DatapointRoles><DatapointRole Id="DR-1" Name="SwitchOnOff"/><DatapointRole Id="DR-2" Name="InfoOnOff"/></DatapointRoles>
  <DatapointTypes/>
  <FunctionTypes>
    <FunctionType Id="FT-0" Number="0" Text="custom"/>
    <FunctionType Id="FT-1" Number="1" Text="switchable light">
      <FunctionPoint Id="FP-1_DR-1" Text="switching" Role="DR-1"/>
      <FunctionPoint Id="FP-1_DR-2" Text="state" Role="DR-2"/>
    </FunctionType>
    <FunctionType Id="FT-2" Number="2" Text="old light" Status="deprecated"/>
  </FunctionTypes>
</MasterData></KNX>"#;

/// A window on the plain house with `more` in place of `what`.
fn house_with<'a>(what: &str, more: &str) -> (Project, Harness<'a, App>) {
    let project = plain_house();
    fs::write(project.path.with_file_name("types.xml"), FUNCTIONS).expect("a new file can be written");
    let source = fs::read_to_string(&project.path).expect("the project is there");
    assert!(source.contains(what), "{what}");
    fs::write(&project.path, source.replacen(what, more, 1)).expect("the project can be written");

    let mut harness = window(Theme::Light, Some(&project));
    wait_for_types(&mut harness);
    (project, harness)
}

fn show_tab(harness: &mut Harness<'_, App>, name: &str) {
    harness
        .get_all_by_label_contains(name)
        .find(|node| node.accesskit_node().role() == Role::Tab)
        .expect("the item has the tab")
        .click();
    harness.run();
}

fn show_view(harness: &mut Harness<'_, App>, from: &str, to: &str) {
    press(harness, &format!("View: {from}"));
    harness.get_all_by_label_contains(to).last().expect("the menu is open").click();
    harness.run();
}

/// Tick or untick what is called `label`.
fn tick(harness: &mut Harness<'_, App>, label: &str) {
    harness.get_by_role_and_label(Role::CheckBox, label).click();
    harness.run();
}

/// Type into a property that has more than one line.
fn write_property(harness: &mut Harness<'_, App>, label: &str, text: &str) {
    harness.get_by_role_and_label(Role::MultilineTextInput, label).focus();
    harness.run();
    harness.get_by_role_and_label(Role::MultilineTextInput, label).type_text(text);
    harness.run();
}

/// Leave nothing in the property `label`.
fn clear_property(harness: &mut Harness<'_, App>, label: &str) {
    harness.get_by_role_and_label(Role::TextInput, label).focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.key_press(Key::Backspace);
    harness.key_press(Key::Enter);
    harness.run();
}

/// Whether `text` is in the source, however that is laid out.
fn says(harness: &mut Harness<'_, App>, text: &str) -> bool {
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");

    words(&source_of(harness)).contains(&words(text))
}

#[test]
fn a_project_says_what_it_is_and_what_is_to_be_done() {
    let (_project, mut harness) = house_with("space building", "space building");

    enter_property(&mut harness, "Name", "Villa");
    assert!(has_tree_item(&harness, "Villa"), "the root has the name that the project gives itself");
    enter_property(&mut harness, "Project number", "2026-7");
    enter_property(&mut harness, "Start", "2026-3-1");
    choose(&mut harness, "Status of the work", "Tested");
    assert!(says(&mut harness, "start \"2026-03-01\""), "{}", source_of(&mut harness));
    assert!(says(&mut harness, "completion tested"));

    enter_property(&mut harness, "End", "soon");
    assert!(has_text(&harness, "soon"));
    assert_eq!(harness.state_mut().editor_mut().project().information.end, None);

    // The first task brings the list of them.
    assert!(harness.query_by_role_and_label(Role::Tab, "Tasks").is_none());
    harness.get_by_label_contains("Add task").click();
    harness.run();
    name_it(&mut harness, "Order cables");
    press(&mut harness, "Insert another row");
    name_it(&mut harness, "Label the board");
    press(&mut harness, "Add");
    show_tab(&mut harness, "Tasks");

    click_row(&mut harness, "Order cables", Modifiers::NONE);
    tick(&mut harness, "Done");
    enter_property(&mut harness, "About", "Kitchen");
    assert!(says(&mut harness, "todo done \"Order cables\" about \"Kitchen\""), "{}", source_of(&mut harness));

    // Without a text there would be nothing left of it.
    clear_property(&mut harness, "Task");
    assert!(says(&mut harness, "\"Order cables\""));

    // Both go, though the second takes the place of the first.
    click_row(&mut harness, "Order cables Kitchen", Modifiers::NONE);
    click_row(&mut harness, "Label the board", Modifiers::COMMAND);
    press(&mut harness, "Delete");
    assert!(harness.state_mut().editor_mut().project().information.tasks.is_empty());
    undo(&mut harness);
    assert_eq!(harness.state_mut().editor_mut().project().information.tasks.len(), 2);
}

#[test]
fn a_function_is_added_linked_and_moved() {
    let (_project, mut harness) = house_with("space building", "space building");
    select(&mut harness, "Ground floor");
    harness.key_press(Key::ArrowRight);
    harness.run();
    select(&mut harness, "Kitchen");

    press(&mut harness, "Add");
    press(&mut harness, "Add function");
    name_it(&mut harness, "Ceiling light");
    harness.get_by_role_and_label(Role::ComboBox, "Type of function").click();
    harness.run();
    assert!(harness.query_by_label("old light").is_none(), "nobody should choose one that is replaced");
    harness.get_by_role_and_label(Role::Button, "switchable light").click();
    harness.run();
    harness.key_press(Key::Enter);
    harness.run();
    assert!(is_selected(&harness, "Ceiling light"));
    assert!(says(&mut harness, "function FT-1 ceiling_light {"));

    // By dropping one onto it, and by typing it with another.
    drag_and_drop(&mut harness, (Role::Row, "1/0/1 Kitchen light 1.001 1 bit 2"), (Role::TreeItem, "Ceiling light"));
    assert!(says(&mut harness, "on kitchen_light"));
    select(&mut harness, "Ceiling light");
    enter_property(&mut harness, "Group addresses", "1/0/1, 1/0/2");
    enter_property(&mut harness, "Group addresses", "1/0/1, 1/0/9");
    assert!(has_text(&harness, "The project has no group address 1/0/9"));

    click_row(&mut harness, "1/0/2 Hall light No role 1.001", Modifiers::NONE);
    choose(&mut harness, "Role", "state");
    enter_property(&mut harness, "Name", "Is it on?");
    let source = source_of(&mut harness);
    assert!(says(&mut harness, "on hall_light { role \"InfoOnOff\" name \"Is it on?\" }"), "{source}");

    // What is typed anew keeps what was said about it.
    select(&mut harness, "Ceiling light");
    enter_property(&mut harness, "Group addresses", "1/0/2");
    assert!(says(&mut harness, "role \"InfoOnOff\""));
    assert!(!says(&mut harness, "function FT-1 ceiling_light { name \"Ceiling light\" on kitchen_light"));

    drag_and_drop(&mut harness, (Role::TreeItem, "Ceiling light"), (Role::TreeItem, "Hall"));
    let space = |harness: &mut Harness<'_, App>| {
        let project = harness.state_mut().editor_mut().project();
        project.functions.values().next().map(|function| function.space.to_string())
    };
    assert_eq!(space(&mut harness).as_deref(), Some("hall"));

    // The hall was closed all the while.
    select(&mut harness, "Hall");
    harness.key_press(Key::ArrowRight);
    harness.run();

    // A second click leads to the group address.
    select(&mut harness, "Ceiling light");
    double_click_row(&mut harness, "1/0/2 Is it on? state 1.001");
    harness.run();
    assert!(is_selected(&harness, "1/0/2 Hall light"));

    select(&mut harness, "Ceiling light");
    press(&mut harness, "Delete");
    assert_eq!(space(&mut harness), None);
}

#[test]
fn a_device_is_in_as_many_trades_as_look_after_it() {
    let (_project, mut harness) = house_with("space building", "space building");
    show_view(&mut harness, "Buildings", "Trades");
    let is_in = |harness: &mut Harness<'_, App>, trade: &str| {
        let project = harness.state_mut().editor_mut().project();
        project.devices["hall_button"].details.trades.iter().any(|id| id.as_str() == trade)
    };

    press(&mut harness, "Add trade");
    name_it(&mut harness, "Electrics");
    press(&mut harness, "Add");
    press(&mut harness, "Add trade");
    name_it(&mut harness, "Light");
    press(&mut harness, "Add");
    assert!(is_selected(&harness, "Light"));
    assert_eq!(
        harness.state_mut().editor_mut().project().trades["light"].parent.as_ref().map(ToString::to_string).as_deref(),
        Some("electrics")
    );

    // The other pane lists the devices.
    show_view(&mut harness, "Group addresses", "Topology");
    drag_and_drop(&mut harness, (Role::Row, "1.1.9 Hall button Hall"), (Role::TreeItem, "Light"));
    assert!(is_in(&mut harness, "light"));

    // Among its properties an inner one is named with what it is in.
    click_row(&mut harness, "1.1.9 Hall button Hall", Modifiers::NONE);
    tick(&mut harness, "Electrics");
    tick(&mut harness, "Electrics / Light");
    assert!(is_in(&mut harness, "electrics") && !is_in(&mut harness, "light"));

    drag_and_drop(&mut harness, (Role::TreeItem, "Electrics"), (Role::TreeItem, "Light"));
    assert_eq!(harness.state_mut().editor_mut().project().trades["electrics"].parent, None, "not into itself");

    // The inner one and the memberships go along.
    select(&mut harness, "Electrics");
    press(&mut harness, "Delete");
    assert!(harness.state_mut().editor_mut().project().trades.is_empty());
    assert!(!is_in(&mut harness, "electrics"));
}

#[test]
fn a_room_is_used_for_something_and_has_a_line_for_new_devices() {
    let (_project, mut harness) = house_with("space building", "space building");
    select(&mut harness, "Ground floor");
    choose(&mut harness, "Used as", "Bathroom");
    choose(&mut harness, "Line for new devices", "1.2 garden (TP)");
    assert!(says(&mut harness, "usage \"tag:bathroom\""));

    // That of the floor also counts for the rooms on it.
    select(&mut harness, "Ground floor");
    harness.key_press(Key::ArrowRight);
    harness.run();
    select(&mut harness, "Kitchen");
    press(&mut harness, "Add");
    press(&mut harness, "Add devices");
    let line = harness.get_by_role_and_label(Role::ComboBox, "Line");
    assert_eq!(line.accesskit_node().value().as_deref(), Some("1.2 garden (TP)"));
}

#[test]
fn a_device_can_be_defective_and_have_hints_for_who_installs_it() {
    let (_project, mut harness) = house_with("space building", "space building");
    click_row(&mut harness, "1.1.9 Hall button Hall", Modifiers::NONE);
    tick(&mut harness, "Defective");
    show_section(&mut harness, "Comment");
    write_property(&mut harness, "Installation hints", "Behind the door");
    // The next click makes an edit of it.
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    let details = &harness.state_mut().editor_mut().project().devices["hall_button"].details;
    assert!(details.is_broken);
    assert_eq!(details.installation_hints.as_deref(), Some("Behind the door"));
}

#[test]
fn an_object_is_called_what_the_user_calls_it() {
    let project = plain_house();
    let mut harness = dimmer(&project);
    let own = |harness: &mut Harness<'_, App>| {
        harness.state_mut().editor_mut().project().devices[&actuator()].objects[&0].texts.clone()
    };

    click_row(&mut harness, FIRST_OBJECT.1, Modifiers::NONE);
    enter_property(&mut harness, "Name", "Ceiling");
    enter_property(&mut harness, "Function", "On and off");
    assert_eq!(own(&mut harness).name.as_deref(), Some("Ceiling"));
    harness.get_by_role_and_label(Role::Row, "0 Ceiling On and off Kitchen light 1/0/1 1 Bit 1.001 Low");

    // What the product says anyway is not kept.
    enter_property(&mut harness, "Name", "Channel A");
    clear_property(&mut harness, "Function");
    assert_eq!(own(&mut harness), Default::default());
    harness.get_by_role_and_label(Role::Row, FIRST_OBJECT.1);
}

#[test]
fn a_connection_of_a_device_has_a_name_and_group_addresses() {
    let (_project, mut harness) = house_with(
        "location hall object 0 { on hall_light }",
        "location hall object 0 { on hall_light } bus_interface 1 { on kitchen_light }",
    );
    double_click_row(&mut harness, "1.1.9 Hall button Hall");
    harness.run();
    show_tab(&mut harness, "Interfaces");

    click_row(&mut harness, "1 Interfaces 1 1/0/1", Modifiers::NONE);
    enter_property(&mut harness, "Name", "Laptop");
    clear_property(&mut harness, "Group addresses");
    let interface = |harness: &mut Harness<'_, App>| {
        harness.state_mut().editor_mut().project().devices["hall_button"].details.interfaces[&1].clone()
    };
    assert_eq!(interface(&mut harness).labels.name.as_deref(), Some("Laptop"));
    assert!(interface(&mut harness).nets.is_empty());

    drag_and_drop(&mut harness, (Role::Row, "1/0/2 Hall light 1.001 1 bit 2"), (Role::Row, "1 Laptop"));
    assert_eq!(interface(&mut harness).nets.len(), 1);
}

/// The product says what there is, before the project says anything about it.
#[test]
fn a_product_offers_its_connections() {
    let project = plain_house();
    let interfaces = r#"<BusInterfaces>
          <BusInterface Id="M-00FA_A-1_BI-2" AddressIndex="1" AccessType="Tunneling" Text="Tunnel two"/>
          <BusInterface Id="M-00FA_A-1_BI-3" AddressIndex="2" AccessType="USB"/>
        </BusInterfaces>
      </Static>"#;
    let product = DIMMER.replace("</Static>", interfaces);
    let mut harness = window_after(Theme::Light, Some(&project), |app| open_product(app, &product));
    double_click_row(&mut harness, "1.1.100 Actuator");
    harness.run();
    show_tab(&mut harness, "Interfaces");

    harness.get_by_role_and_label(Role::Row, "3 USB USB 3");
    click_row(&mut harness, "2 Tunnel Tunnel two", Modifiers::NONE);
    enter_property(&mut harness, "Name", "Panel");
    let interfaces = &harness.state_mut().editor_mut().project().devices[&actuator()].details.interfaces;
    assert_eq!(interfaces.keys().copied().collect::<Vec<_>>(), [2]);
}

#[test]
fn lines_and_groups_have_descriptions_too() {
    let (_project, mut harness) = house_with("space building", "space building");
    select(&mut harness, "1/0 Switching");
    enter_property(&mut harness, "Name", "On and off");
    write_property(&mut harness, "Description", "Every light");
    show_topology(&mut harness);
    select(&mut harness, "1.1 ground_floor");
    write_property(&mut harness, "Description", "Below the stairs");
    choose(&mut harness, "Status of the work", "Accepted");
    select(&mut harness, "1 house");
    write_property(&mut harness, "Description", "All of it");
    select(&mut harness, "1.1 ground_floor");

    let project = harness.state_mut().editor_mut().project();
    let range = project.group_ranges.values().find(|range| range.description.is_some()).expect("it was typed");
    assert_eq!((range.name.as_deref(), range.description.as_deref()), (Some("On and off"), Some("Every light")));
    let area = project.topology_tree().remove(0);
    assert_eq!(area.labels.description.as_deref(), Some("All of it"));
    assert_eq!(area.lines[0].labels.description.as_deref(), Some("Below the stairs"));
    assert_eq!(area.lines[0].labels.completion.as_str(), "accepted");
    assert_eq!(area.lines[0].name, "ground_floor");
}
