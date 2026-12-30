//! The monitor, in its tab and in a pane of a project. Nothing here opens an
//! interface or searches for one.

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Local;
use zweidraehte_client::connector::{BusMedium, FoundInterface, InterfaceAccess};
use zweidraehte_client::{BusError, CaptureMode, Direction};
use zweidraehte_editor::interface::{InterfaceSelection, PinnedInterface};
use zweidraehte_editor::keys::EditableKey;
use zweidraehte_editor::monitor::{CaptureFormat, Event, Frame, Source};
use zweidraehte_editor::worker::{ProgrammingOperation, WorkerMessage};
use zweidraehte_ets_files::keyring::{Keyring, KeyringBackbone, KeyringDevice};
use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::encoding::rf;
use zweidraehte_proto::messages::apdu::secure::{OVERHEAD, SecureApduRef, wrap_plaintext};

use super::operations::{Bus, choose, differing_dimmer, program, window_on_bus};
use super::*;
use crate::monitor::Page;

/// `A_GroupValue_Write` of `value` from 1.1.5 to 1/2/3.
fn switch(value: u8) -> Event {
    let octets = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x80 | value];

    Event::Frame(Frame::new(octets, Some(BusMedium::Tp1)))
}

/// A frame in bus monitor mode on TP1.
fn raw(octets: &[u8]) -> Event {
    let monitored = [&[0x2B, 0x03, 0x03, 0x01, 0x00], octets].concat();

    Event::Frame(Frame::new(monitored, Some(BusMedium::Tp1)))
}

/// A tool key on its way to 1.1.100, in bus monitor mode on RF. The key is in
/// two of the three blocks.
fn key_write_on_rf() -> Event {
    let first = [0x29, 0x44, 0xFF, 0x02, 0x00, 0xFA, 0xB6, 0xAB, 0xB2, 0x86];
    let header = [0x00, 0x11, 0x05, 0x11, 0x64, 0x63];
    let write = [0x41, 0xCE, 0x00, 0x11, 0x00, 0x10, 0x38, 0x01, 0x00, 0x01];
    let blocks = [&first[..], &[header.as_slice(), &write].concat(), &TOOL_KEY];

    let mut octets = vec![0x2B, 0x00];
    for block in blocks {
        octets.extend(block);
        octets.extend(rf::block_crc(block).to_be_bytes());
    }

    Event::Frame(Frame::new(octets, Some(BusMedium::Rf)))
}

fn server(name: &str, is_secured: bool) -> FoundInterface {
    let mut found = FoundInterface::new(name, InterfaceAccess::Ip {
        control: "192.0.2.1:3671".parse().expect("literal is an address"),
        tunnelling: true,
        routing: None,
        device_management: Some(2),
        secured: Default::default(),
    });
    if let InterfaceAccess::Ip { secured, .. } = &mut found.access {
        secured.tunnelling = is_secured;
    }

    found
}

/// The open monitor, with `events` recorded. No project is open.
fn monitor<'a>(theme: Theme, events: impl IntoIterator<Item = Event>) -> Harness<'a, App> {
    let mut harness = window(theme, None);
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();
    record(&mut harness, events);

    harness
}

fn record(harness: &mut Harness<'_, App>, events: impl IntoIterator<Item = Event>) {
    harness.state_mut().monitor_mut().record(events);
    // Where a new row is, is known only in the frame after its first one.
    harness.run_steps(2);
    harness.run();
}

/// The rows of the list without their time, which depends on the time zone.
fn rows(harness: &Harness<'_, App>) -> Vec<String> {
    let without_time = |row: String| {
        let (number, rest) = row.split_once(' ').expect("every entry has a time");
        // Events have a time long ago, so there is a date as well. The program
        // itself records with that of today.
        let is_time =
            |word: &&str| word.split([':', '-']).count() == 3 && word.starts_with(|c: char| c.is_ascii_digit());
        let words = rest.split(' ').skip_while(is_time);

        std::iter::once(number).chain(words).collect::<Vec<_>>().join(" ")
    };

    harness.query_all_by_role(Role::Row).filter_map(|row| row.accesskit_node().label()).map(without_time).collect()
}

/// The left edge of entry `number`, or `None` if it is not drawn.
fn start_of_entry(harness: &Harness<'_, App>, number: &str) -> Option<egui::Pos2> {
    let start = format!("{number} ");
    let mut rows = harness.query_all_by_role(Role::Row);
    let row = rows.find(|row| row.accesskit_node().label().is_some_and(|label| label.starts_with(&start)));

    row.map(|row| row.rect().left_center())
}

fn click_entry(harness: &mut Harness<'_, App>, number: &str) {
    // The middle of a row that is wider than its table is nowhere.
    let start = start_of_entry(harness, number).expect("the entry is in sight");
    click_at(harness, start + egui::vec2(20.0, 0.0));
}

fn click_at(harness: &mut Harness<'_, App>, place: egui::Pos2) {
    // A click just before would make a double click of it.
    harness.run_steps(40);
    harness.hover_at(place);
    harness.drag_at(place);
    harness.drop_at(place);
    harness.run();
}

fn field<'h>(harness: &'h Harness<'_, App>, text: &str) -> egui_kittest::Node<'h> {
    let field = harness
        .query_all_by_role(Role::TreeItem)
        .find(|item| item.accesskit_node().label().is_some_and(|label| label.contains(text)));

    field.unwrap_or_else(|| panic!("there is a field {text}"))
}

/// Fold an outermost field, which also brings those below it into sight.
fn fold(harness: &mut Harness<'_, App>, text: &str) {
    let layer = field(harness, text).rect();
    // The caret in front of it.
    click_at(harness, egui::pos2(layer.left() + 8.0 + 4.0, layer.center().y));
}

#[test]
fn the_list_tells_telegrams_from_what_happened_to_the_connection() {
    let harness = monitor(Theme::Light, [
        Event::Connected(Source::new("Line", CaptureMode::Telegrams)),
        switch(1),
        Event::FramesLost(Some(3)),
        Event::Disconnected(Arc::new(BusError::Disconnected)),
        raw(&[0xCC]),
        // The check octet is wrong, so the value is not to be trusted.
        raw(&[0xBC, 0x11, 0x05, 0x0A, 0x03, 0xE1, 0x00, 0x81, 0x00]),
    ]);

    let rows = rows(&harness);
    assert_eq!(rows[..5], [
        "1 Connected Line",
        "2 1.1.5 1/2/3 A_GroupValue_Write 01",
        "3 Telegrams lost 3 telegrams",
        "4 Connection lost tunnel disconnected by server",
        "5 ACK",
    ]);
    assert!(rows[5].starts_with("6 1.1.5 1/2/3 A_GroupValue_Write The check octet is 00"), "{}", rows[5]);
}

/// Tick or untick `columns` in the menu of the header.
fn toggle_columns(harness: &mut Harness<'_, App>, columns: &[&str]) {
    harness.get_by_role_and_label(Role::ColumnHeader, "No.").click_secondary();
    harness.run();
    for column in columns {
        harness.get_by_role_and_label(Role::CheckBox, column).click();
        harness.run();
    }

    harness.key_press(egui::Key::Escape);
    harness.run();
}

#[test]
fn the_header_offers_columns_for_comparing_telegrams() {
    let mut harness = monitor(Theme::Light, [
        switch(1),
        // The same once more, repeated on the bus and with another hop count.
        raw(&[0x9C, 0x11, 0x05, 0x0A, 0x03, 0xD1, 0x00, 0x81, 0x2E]),
        // T_ACK for telegram 3 of a connection.
        raw(&[0xB0, 0x11, 0x05, 0x11, 0x64, 0x60, 0xCE, 0x81]),
        raw(&[0xCC]),
    ]);
    assert!(harness.query_by_role_and_label(Role::ColumnHeader, "Priority").is_none());

    toggle_columns(&mut harness, &[
        "Priority",
        "Hop count",
        "Repeated",
        "Transport layer",
        "Length",
        "Octets",
        "Value",
    ]);

    assert_eq!(rows(&harness), [
        "1 1.1.5 1/2/3 A_GroupValue_Write Low 6 T_Data_Group 1 29 00 BC E0 11 05 0A 03 01 00 81",
        "2 1.1.5 1/2/3 A_GroupValue_Write Low 5 Yes T_Data_Group 1 2B 03 03 01 00 9C 11 05 0A 03 D1 00 81 2E",
        "3 1.1.5 1.1.100 T_ACK System 6 T_ACK 3 0 2B 03 03 01 00 B0 11 05 11 64 60 CE 81",
        "4 ACK 2B 03 03 01 00 CC",
    ]);
}

#[test]
fn the_list_stays_at_its_end_when_a_column_comes() {
    let mut harness = monitor(Theme::Light, (0..200).map(|_| switch(1)));
    assert!(start_of_entry(&harness, "200").is_some());

    toggle_columns(&mut harness, &["Priority"]);

    assert!(start_of_entry(&harness, "200").is_some());
    assert!(start_of_entry(&harness, "1").is_none());
}

#[test]
fn a_field_and_its_octets_find_each_other() {
    let mut harness = monitor(Theme::Dark, [switch(1)]);
    harness.get_by_label("Select a telegram to see its fields.");
    click_entry(&mut harness, "1");

    field(&harness, "Priority").click();
    harness.run();
    assert_eq!(field(&harness, "Priority").accesskit_node().toggled(), Some(Toggled::True));

    // The octets are one line of the list beside it: a click on the last one
    // selects what is in it.
    let line = harness.get_by_label("0000 29 00 BC E0 11 05 0A 03 01 00 81").rect();
    let font = egui::TextStyle::Monospace.resolve(&harness.ctx.global_style());
    let digit = harness.ctx.fonts_mut(|fonts| fonts.glyph_width(&font, '0'));
    let last = line.left() + digit * 9.0 + (digit * 2.0 + 8.0) * 10.5 + 8.0;
    click_at(&mut harness, egui::pos2(last, line.center().y));

    assert_eq!(field(&harness, "Priority").accesskit_node().toggled(), Some(Toggled::False));
    let selected = harness
        .query_all_by_role(Role::TreeItem)
        .find(|item| item.accesskit_node().toggled() == Some(Toggled::True))
        .and_then(|item| item.accesskit_node().label())
        .expect("a field is selected");
    // It has some bits of the octet, which are shown.
    assert!(selected.contains("...."), "{selected}");
}

#[test]
fn a_folded_field_stays_folded_with_the_next_telegram() {
    let mut harness = monitor(Theme::Light, [switch(0), switch(1)]);
    click_entry(&mut harness, "1");
    let all = harness.query_all_by_role(Role::TreeItem).count();

    fold(&mut harness, "Link layer");
    let folded = harness.query_all_by_role(Role::TreeItem).count();
    assert!(folded < all, "{folded} of {all}");

    click_entry(&mut harness, "2");
    assert_eq!(harness.query_all_by_role(Role::TreeItem).count(), folded);
}

#[test]
fn the_list_follows_its_end_until_it_is_scrolled_up() {
    let mut harness = monitor(Theme::Light, (0..200).map(|_| switch(0)));
    assert!(rows(&harness).last().expect("there are rows").starts_with("200 "));

    record(&mut harness, [switch(1)]);
    assert!(rows(&harness).last().expect("there are rows").starts_with("201 "));

    // Home goes to the start, and what comes then does not move the list.
    click_entry(&mut harness, "201");
    harness.key_press(Key::Home);
    harness.run();
    assert!(rows(&harness)[0].starts_with("1 "));
    record(&mut harness, [switch(1)]);
    assert!(rows(&harness)[0].starts_with("1 "));

    harness.key_press(Key::End);
    harness.run();
    assert!(rows(&harness).last().expect("there are rows").starts_with("202 "));
    record(&mut harness, [switch(1)]);
    assert!(rows(&harness).last().expect("there are rows").starts_with("203 "));
}

#[test]
fn a_view_that_is_opened_later_starts_at_the_end() {
    let mut harness = window(Theme::Light, None);
    record(&mut harness, (0..200).map(|_| switch(0)));
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(2);
    harness.run();
    assert!(rows(&harness).last().expect("there are rows").starts_with("200 "));

    // It goes on following, also what came while another tab was in front.
    harness.get_by_role_and_label(Role::Tab, "Settings").click();
    harness.run();
    record(&mut harness, (0..50).map(|_| switch(0)));
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(2);
    harness.run();
    assert!(rows(&harness).last().expect("there are rows").starts_with("250 "));
}

/// The oldest entries go from the front of the list. Whoever reads further
/// down does not lose the place.
#[test]
fn rows_in_sight_stay_when_older_ones_are_dropped() {
    let mut harness = window(Theme::Light, None);
    harness.state_mut().monitor_mut().limit(100);
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();
    record(&mut harness, (0..100).map(|_| switch(0)));

    click_entry(&mut harness, "100");
    for _ in 0..40 {
        harness.key_press(Key::ArrowUp);
        harness.run();
    }
    harness.run_steps(2);
    let before = start_of_entry(&harness, "70").expect("it is in sight");

    record(&mut harness, (0..20).map(|_| switch(1)));
    let after = start_of_entry(&harness, "70").expect("it still is");
    assert!((after.y - before.y).abs() < 1.0, "it moved from {before} to {after}");
    harness.get_by_label("Stopped · 100 entries, 20 older ones removed");
}

/// What it takes to get into a secured interface is asked before anything is
/// opened, without a project that could know it.
#[test]
fn a_secured_interface_asks_for_its_password() {
    let mut harness = monitor(Theme::Light, []);
    let start = format!("{} Start", icons::RUNNING);
    assert!(harness.get_by_role_and_label(Role::Button, &start).accesskit_node().is_disabled());

    harness.state_mut().find(vec![server("Secured server", true)]);
    harness.get_by_label_contains("Choose an interface").click();
    harness.run_steps(20);
    harness.get_by_label_contains("Secured server").click();
    harness.run_steps(20);

    harness.get_by_label("Bus monitor").click();
    harness.run();
    harness.get_by_label_contains("it can change the acknowledgements");

    harness.get_by_role_and_label(Role::Button, &start).click();
    harness.run();
    harness.get_by_label("Password");
    harness.get_by_label_contains("Stopped");
}

#[test]
fn a_router_is_not_expected_to_have_bus_monitor_mode() {
    let mut harness = monitor(Theme::Light, []);
    let mut router = server("Line router", false);
    if let InterfaceAccess::Ip { routing, .. } = &mut router.access {
        *routing = Some("224.0.23.12".parse().expect("literal is an address"));
    }

    harness.state_mut().find(vec![router]);
    harness.get_by_label_contains("Choose an interface").click();
    harness.run_steps(20);
    harness.get_by_label_contains("Line router").click();
    harness.run_steps(20);
    assert!(harness.query_by_label_contains("no bus monitor mode for routers").is_none());

    harness.get_by_label("Bus monitor").click();
    harness.run();
    harness.get_by_label_contains("no bus monitor mode for routers");
}

/// Pictures of the window, for a look at them.
#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_monitor_draws_in_both_themes() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };

    for (theme, language, name) in [(Theme::Light, Language::English, "light"), (Theme::Dark, Language::German, "dark")]
    {
        let (_project, mut harness) = monitor_with_house(theme);
        set_language(language);
        harness.state_mut().find(vec![server("Line", false)]);
        record(&mut harness, [
            Event::Connected(Source::new("KNX/IP tunnel 192.0.2.1:3671", CaptureMode::BusMonitor)),
            switch(1),
            raw(&[0xBC, 0x11, 0x05, 0x0A, 0x03, 0xE1, 0x00, 0x81, 0x38]),
            raw(&[0xCC]),
            Event::FramesLost(None),
            kitchen_light(&[0x81]),
            kitchen_light(&[0x80, 0x0C, 0x33]),
            raw(&[0xBC, 0x11, 0x05, 0x0A, 0x03, 0xE1, 0x00, 0x81, 0x00]),
            Event::Disconnected(Arc::new(BusError::Disconnected)),
        ]);
        click_entry(&mut harness, "6");
        field(&harness, "Priority").click();
        harness.run();

        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-{name}.png"))).expect("the directory can be written to");

        harness.get_by_role_and_label(Role::ColumnHeader, texts().monitor_number).click_secondary();
        harness.run();
        for column in [texts().monitor_priority, texts().monitor_hop_count, texts().monitor_octets] {
            harness.get_by_role_and_label(Role::CheckBox, column).click();
            harness.run();
        }
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-columns-{name}.png"))).expect("the directory can be written to");
        harness.get_by_label(texts().default_columns).click();
        harness.run();

        let keys = tempfile::tempdir().expect("a temporary directory can be made");
        harness.state_mut().monitor_mut().add_keyring(&keyring(&keys));
        harness.run();
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-password-{name}.png"))).expect("the directory can be written to");

        type_property(&mut harness, texts().password, "secret");
        harness.key_press(Key::Enter);
        harness.run();
        let own = [0x2E, 0x00, 0xB0, 0x60, 0x11, 0xFA, 0x11, 0x64, 0x01, 0x03, 0x80];
        record(&mut harness, [
            secured_key_write(&TOOL_KEY, 1),
            secured_key_write(&NEXT_TOOL_KEY, 2),
            Event::Frame(Frame::own(own, Some(BusMedium::Tp1))),
        ]);
        click_entry(&mut harness, "10");
        harness.get_by_label(texts().monitor_decrypted).click();
        harness.run();
        harness.get_by_label_contains("house.knxkeys").click();
        harness.run();
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-keys-{name}.png"))).expect("the directory can be written to");
        harness.key_press(Key::Escape);
        harness.run();

        record(&mut harness, [key_write_on_rf()]);
        click_entry(&mut harness, "13");
        fold(&mut harness, "First block");
        fold(&mut harness, "Link layer");
        harness.get_by_label(texts().monitor_reassembled).click();
        harness.run();
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-rf-{name}.png"))).expect("the directory can be written to");

        type_filter(&mut harness, "write");
        open_menu(&mut harness, "6");
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-menu-{name}.png"))).expect("the directory can be written to");
        harness.key_press(Key::Escape);
        harness.run();

        harness.get_by_role_and_label(Role::Tab, "house").click();
        harness.run();
        press(&mut harness, &(texts().view_named)(texts().buildings));
        harness.get_all_by_label_contains("Monitor").last().expect("the menu is open").click();
        harness.run_steps(3);
        harness.run();
        click_entry(&mut harness, "6");
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-pane-{name}.png"))).expect("the directory can be written to");
    }
}

// ================================================================================
// Names and values
// ================================================================================

const READABLE_TYPES: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Version="1"><DatapointTypes>
  <DatapointType Id="DPT-1" Number="1" SizeInBit="1" Text="1-bit"><DatapointSubtypes>
    <DatapointSubtype Id="DPST-1-1" Number="1" Name="DPT_Switch" Text="switch">
      <Format><Bit Id="F-1" Cleared="Off" Set="On"/></Format>
    </DatapointSubtype>
  </DatapointSubtypes></DatapointType>
</DatapointTypes></MasterData></KNX>"#;

/// `A_GroupValue_Write` to the kitchen light, from the button in the kitchen.
fn kitchen_light(value: &[u8]) -> Event {
    let header = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x0A, 0x08, 0x01, value.len() as u8, 0x00];

    Event::Frame(Frame::new([&header, value].concat(), Some(BusMedium::Tp1)))
}

/// The monitor beside the open house, whose data types can be read.
fn monitor_with_house<'a>(theme: Theme) -> (Project, Harness<'a, App>) {
    let project = house(0);
    fs::write(project.path.with_file_name("types.xml"), READABLE_TYPES).expect("a new file can be written");
    let mut harness = window(theme, Some(&project));
    wait_for_types(&mut harness);

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();

    (project, harness)
}

fn telegrams(harness: &Harness<'_, App>) -> Vec<String> {
    rows(harness).into_iter().filter(|row| row.contains("A_GroupValue_Write")).collect()
}

#[test]
fn the_open_project_gives_names_and_data_types() {
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    record(&mut harness, [
        kitchen_light(&[0x81]),
        // Longer than the data type, and from and to somebody unknown.
        kitchen_light(&[0x80, 0x0C, 0x33]),
        switch(1),
    ]);

    assert_eq!(telegrams(&harness), [
        "1 1.1.10 Kitchen button 1/0/1 Kitchen light A_GroupValue_Write On",
        "2 1.1.10 Kitchen button 1/0/1 Kitchen light A_GroupValue_Write The value does not fit the data type",
        "3 1.1.5 1/2/3 A_GroupValue_Write 01",
    ]);

    click_entry(&mut harness, "1");
    field(&harness, "Source: 1.1.10 Kitchen button");
    field(&harness, "Destination: 1/0/1 Kitchen light");
    fold(&mut harness, "Link layer");
    field(&harness, "Value: On");
    field(&harness, "Data type: 1.001");
}

#[test]
fn an_edit_and_the_choice_of_no_project_change_what_is_shown() {
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    record(&mut harness, [kitchen_light(&[0x80])]);
    click_entry(&mut harness, "1");

    // Not saved, and there at once: in the list and in the selected telegram.
    let net = "kitchen_light".parse().expect("literal is an identifier");
    harness.state_mut().editor_mut().rename_net(&net, "Ceiling").expect("the net can be renamed");
    harness.run();
    assert_eq!(telegrams(&harness), ["1 1.1.10 Kitchen button 1/0/1 Ceiling A_GroupValue_Write Off"]);
    field(&harness, "Destination: 1/0/1 Ceiling");

    harness.get_by_label_contains("Names: house").click();
    harness.run();
    harness.get_by_label("None").click();
    harness.run();
    assert_eq!(telegrams(&harness), ["1 1.1.10 1/0/1 A_GroupValue_Write 00"]);
    fold(&mut harness, "Link layer");
    field(&harness, "Value: 0x00");
}

/// Show the monitor in the upper pane of the project in front.
fn show_in_pane(harness: &mut Harness<'_, App>) {
    press(harness, "View: Buildings");
    harness.get_all_by_label_contains("Monitor").last().expect("the menu is open").click();
    harness.run();
}

#[test]
fn a_pane_of_a_project_shows_the_same_recording() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    show_in_pane(&mut harness);
    record(&mut harness, [kitchen_light(&[0x81])]);

    // The other pane is still there, and can be told apart by its view.
    let line = "1 1.1.10 Kitchen button 1/0/1 Kitchen light A_GroupValue_Write 01";
    assert_eq!(telegrams(&harness), [line]);
    harness.get_by_label("View: Group addresses");
    assert!(harness.query_by_label_contains("Names: ").is_none(), "they are those of the project");
    click_entry(&mut harness, "1");
    assert!(harness.query_by_label_contains("Select a telegram").is_none());

    // The tab has the telegram as well, and a selection of its own.
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(2);
    harness.run();
    assert_eq!(telegrams(&harness), [line]);
    harness.get_by_label_contains("Select a telegram");

    // What is chosen there means nothing to the project.
    harness.get_by_label_contains("Names: house").click();
    harness.run();
    harness.get_by_label("None").click();
    harness.run();
    assert_eq!(telegrams(&harness), ["1 1.1.10 1/0/1 A_GroupValue_Write 01"]);
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run_steps(2);
    harness.run();
    assert_eq!(telegrams(&harness), [line]);

    // Cleared in one place, it is gone in the other.
    harness.get_by_label_contains("Clear").click();
    harness.run();
    assert!(telegrams(&harness).is_empty());
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();
    assert!(telegrams(&harness).is_empty());

    // The pane can be split, closed and given another view like any other.
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run();
    press(&mut harness, "View: Monitor");
    harness.get_all_by_label_contains("Topology").last().expect("the menu is open").click();
    harness.run();
    harness.get_by_label("View: Topology");
}

// ================================================================================
// Keys
// ================================================================================

const TOOL_KEY: [u8; 16] = [0x11; 16];
const NEXT_TOOL_KEY: [u8; 16] = [0x22; 16];
/// Its octets as they are shown.
const ACCESS_KEY: &str = "DE AD BE EF";

/// `A_Key_Write` of [`ACCESS_KEY`] for level 2 from 1.1.5 to 1.1.100, encrypted
/// and authenticated (03/03/07 §5) with `key`.
fn secured_key_write(key: &[u8; 16], sequence: u8) -> Event {
    let mut message = vec![0x3C, 0x11, 0x05, 0x11, 0x64, 0x60, 0x03, 0xD3, 0x02, 0xDE, 0xAD, 0xBE, 0xEF];
    let len = message.len();
    message.resize(len + OVERHEAD, 0);

    let (scf, sequence) = (0x90, [0, 0, 0, 0, 0, sequence]);
    let layout = wrap_plaintext(&mut message, len, scf, &sequence).expect("there is room for it");
    let context = SecureApduRef::parse(&message).expect("the envelope is complete").ccm_context(0x1105);
    let mac = ccm::encrypt_and_mac(key, &context, scf, &mut message[layout.payload_start..layout.payload_end]);
    message[layout.mac_start..].copy_from_slice(&mac);

    let tpdu = &message[6..];
    let header = [0x29, 0x00, 0x3C, 0x60, 0x11, 0x05, 0x11, 0x64, tpdu.len() as u8 - 1];

    Event::Frame(Frame::new([&header, tpdu].concat(), Some(BusMedium::Tp1)))
}

/// A keyring file with the tool key of 1.1.100, under the password "secret".
fn keyring(directory: &tempfile::TempDir) -> PathBuf {
    let device = KeyringDevice::new(IndividualAddress([0x11, 100])).with_tool_key(TOOL_KEY);

    write_keyring(directory, empty_keyring().with_devices(vec![device]))
}

fn empty_keyring() -> Keyring {
    Keyring::new("house".into(), "test".into(), "2026-01-01T00:00:00Z".into())
}

fn write_keyring(directory: &tempfile::TempDir, keyring: Keyring) -> PathBuf {
    let xml = keyring.to_xml("secret").expect("the keyring can be written");

    let file = directory.path().join("house.knxkeys");
    fs::write(&file, xml).expect("a new file can be written");

    file
}

fn open_keyring(harness: &mut Harness<'_, App>, file: &Path, password: &str) {
    harness.state_mut().monitor_mut().add_keyring(file);
    harness.run();
    type_property(harness, "Password", password);
    harness.key_press(Key::Enter);
    harness.run();
}

#[test]
fn a_keyring_file_opens_telegrams_without_a_project() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = keyring(&directory);
    let mut harness = monitor(Theme::Light, [secured_key_write(&TOOL_KEY, 1)]);
    let secured = format!("1 1.1.5 1.1.100 {} S-A_Data", icons::SECURITY);
    assert!(rows(&harness)[0].starts_with(&secured), "{:?}", rows(&harness));
    click_entry(&mut harness, "1");
    assert!(harness.query_by_label("Decrypted").is_none());

    open_keyring(&mut harness, &file, "wrong");
    harness.get_by_role_and_label(Role::TextInput, "Password");
    type_property(&mut harness, "Password", "secret");
    harness.key_press(Key::Enter);
    harness.run();

    // The list, and the telegram that was selected before.
    let opened = format!("1 1.1.5 1.1.100 {} A_Key_Write", icons::SECURITY);
    assert!(rows(&harness)[0].starts_with(&opened), "{:?}", rows(&harness));
    harness.get_by_label("Decrypted");

    harness.get_by_label_contains("Keys: house.knxkeys").click();
    harness.run();
    harness.get_by_label_contains("Remove house.knxkeys").click();
    harness.run();
    harness.run_steps(2);
    assert!(rows(&harness)[0].starts_with(&secured), "{:?}", rows(&harness));
    assert!(harness.query_by_label("Decrypted").is_none());
    harness.get_by_label_contains("Keys: None");
}

#[test]
fn a_key_in_a_telegram_is_seen_only_on_request() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = keyring(&directory);
    let mut harness = monitor(Theme::Light, [secured_key_write(&TOOL_KEY, 1), secured_key_write(&TOOL_KEY, 2)]);
    open_keyring(&mut harness, &file, "secret");
    click_entry(&mut harness, "1");
    let is_seen = |harness: &Harness<'_, App>| harness.query_all_by_label_contains(ACCESS_KEY).count() > 0;

    harness.get_by_label("Decrypted").click();
    harness.run();
    assert!(harness.query_all_by_label_contains("0000 03 D3 02").count() > 0);
    assert!(!is_seen(&harness));

    harness.get_by_label_contains("Show keys").click();
    harness.run();
    assert!(is_seen(&harness));

    // The next telegram was not asked for.
    click_entry(&mut harness, "2");
    assert!(!is_seen(&harness));
    harness.get_by_label_contains("Show keys");
}

#[test]
fn a_key_is_dots_in_the_column_of_octets() {
    // On RF the key is in the frame itself, and not in what was decrypted.
    let key: Vec<String> = TOOL_KEY.iter().map(|octet| format!("{octet:02X}")).collect();
    let mut harness = monitor(Theme::Light, [key_write_on_rf(), secured_key_write(&TOOL_KEY, 7)]);

    toggle_columns(&mut harness, &["Secure sequence number", "Octets"]);

    let rows = rows(&harness);
    assert!(rows[0].contains("•• ••") && !rows[0].contains(&key[2..6].join(" ")), "{}", rows[0]);
    assert!(rows[1].contains(" 7 ") && rows[1].contains("29 00 3C 60"), "{}", rows[1]);
}

#[test]
fn selecting_a_field_shows_the_octets_it_is_from() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = keyring(&directory);
    let mut harness = monitor(Theme::Light, [secured_key_write(&TOOL_KEY, 1)]);
    open_keyring(&mut harness, &file, "secret");
    click_entry(&mut harness, "1");
    let is_decrypted = |harness: &Harness<'_, App>| harness.query_all_by_label_contains("0000 03 D3 02").count() > 0;
    assert!(!is_decrypted(&harness));

    // The decrypted fields are below the others.
    for layer in ["Link layer", "Transport layer", "Application layer"] {
        fold(&mut harness, layer);
    }
    field(&harness, "Decrypted").click();
    harness.run();
    assert!(is_decrypted(&harness));

    field(&harness, "Link layer").click();
    harness.run();
    assert!(!is_decrypted(&harness));
}

#[test]
fn the_keys_of_the_project_stay_known_when_they_are_replaced() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();
    let key = EditableKey::DeviceToolKey("actuator".parse().expect("literal is an identifier"));
    harness.state_mut().editor_mut().persist_key(&key, &"11".repeat(16)).expect("the key can be stored");

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();
    record(&mut harness, [secured_key_write(&TOOL_KEY, 1)]);
    let is_opened = |harness: &Harness<'_, App>, index: usize| rows(harness)[index].contains("A_Key_Write");
    assert!(is_opened(&harness, 0), "{:?}", rows(&harness));

    // The device has the old one until it is loaded.
    harness.state_mut().editor_mut().replace_key(&key, &"22".repeat(16)).expect("the key can be replaced");
    record(&mut harness, [secured_key_write(&TOOL_KEY, 2), secured_key_write(&NEXT_TOOL_KEY, 3)]);
    assert!((0..3).all(|index| is_opened(&harness, index)), "{:?}", rows(&harness));

    harness.get_by_label_contains("Keys: house").click();
    harness.run();
    harness.get_by_label("Keys of house").click();
    harness.run_steps(3);
    harness.run();
    assert!((0..3).all(|index| !is_opened(&harness, index)), "{:?}", rows(&harness));
}

// ================================================================================
// Filter, menu and last values
// ================================================================================

/// `A_GroupValue_Write` from 1.1.50, whose address begins like that of 1.1.5.
fn from_another(value: u8) -> Event {
    let octets = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x32, 0x0A, 0x03, 0x01, 0x00, 0x80 | value];

    Event::Frame(Frame::new(octets, Some(BusMedium::Tp1)))
}

fn open_menu(harness: &mut Harness<'_, App>, number: &str) {
    let start = start_of_entry(harness, number).expect("the entry is in sight") + egui::vec2(20.0, 0.0);
    harness.run_steps(40);
    harness.hover_at(start);
    for pressed in [true, false] {
        harness.event(egui::Event::PointerButton {
            pos: start,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Modifiers::NONE,
        });
    }
    harness.run();
}

fn choose_in_menu(harness: &mut Harness<'_, App>, number: &str, choice: &str) {
    open_menu(harness, number);
    harness.get_by_label_contains(choice).click();
    harness.run();
}

/// What the last frame put on the clipboard.
fn copied(harness: &Harness<'_, App>) -> Option<String> {
    let commands = &harness.output().platform_output.commands;

    commands.iter().find_map(|command| match command {
        egui::OutputCommand::CopyText(text) => Some(text.clone()),
        _ => None,
    })
}

fn copy(harness: &mut Harness<'_, App>, number: &str, choice: &str) -> String {
    open_menu(harness, number);
    harness.get_by_label_contains(choice).click();

    let text = (0..5).find_map(|_| {
        harness.step();
        copied(harness)
    });
    harness.run();

    text.expect("something was copied")
}

fn type_filter(harness: &mut Harness<'_, App>, words: &str) {
    harness.get_by_role_and_label(Role::TextInput, texts().filter).click();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.event(egui::Event::Text(words.into()));
    harness.run_steps(3);
    harness.run();
}

#[test]
fn a_filter_wants_every_word_and_goes_on_with_what_comes_in() {
    let mut harness =
        monitor(Theme::Light, [switch(1), raw(&[0xCC]), from_another(1), Event::FramesLost(Some(3)), switch(0)]);

    // A number that only the time or the number of the entry may have.
    type_filter(&mut harness, "groupvalue 1.1.5");
    assert_eq!(rows(&harness).len(), 3);
    harness.get_by_label("3 of 5");
    type_filter(&mut harness, "GROUPVALUE 1.1.50");
    assert_eq!(rows(&harness), ["3 1.1.50 1/2/3 A_GroupValue_Write 01"]);

    record(&mut harness, [switch(1), from_another(0)]);
    assert_eq!(rows(&harness).len(), 2);
    assert_eq!(rows(&harness)[1], "7 1.1.50 1/2/3 A_GroupValue_Write 00");

    type_filter(&mut harness, "nothing");
    harness.get_by_label("No row matches the filter.");

    // What happened to the connection can be found as well.
    type_filter(&mut harness, "lost");
    assert_eq!(rows(&harness), ["4 Telegrams lost 3 telegrams"]);
}

#[test]
fn a_filter_compares_fields_and_says_what_it_does_not_understand() {
    let mut harness = monitor(Theme::Light, [switch(1), raw(&[0xCC]), from_another(1), switch(0)]);

    type_filter(&mut harness, "source == 1.1.5 and value == 1 or ack");
    assert_eq!(rows(&harness), ["1 1.1.5 1/2/3 A_GroupValue_Write 01", "2 ACK"]);

    // What was shown stays while something is typed or wrong.
    type_filter(&mut harness, "source ==");
    assert_eq!(rows(&harness).len(), 2);
    assert!(harness.query_by_label_contains("Something is missing").is_none());
    type_filter(&mut harness, "ldata.sorce == 1.1.5");
    harness.get_by_label("There is no field ldata.sorce");
    assert_eq!(rows(&harness).len(), 2);

    harness.get_by_role_and_label(Role::Button, icons::CLOSE).click();
    harness.run();
    assert_eq!(rows(&harness).len(), 4);

    // An error without anything before it hides nothing.
    type_filter(&mut harness, "(ack");
    assert_eq!(rows(&harness).len(), 4);
    assert!(harness.query_by_label_contains(" of 4").is_none());
}

fn typed(harness: &Harness<'_, App>) -> String {
    harness.get_by_role_and_label(Role::TextInput, texts().filter).accesskit_node().value().unwrap_or_default()
}

fn press_key(harness: &mut Harness<'_, App>, key: Key) {
    harness.key_press(key);
    harness.run_steps(3);
    harness.run();
}

#[test]
fn an_expression_is_put_together_from_suggestions() {
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    record(&mut harness, [kitchen_light(&[0x81]), kitchen_light(&[0x80]), switch(1)]);

    type_filter(&mut harness, "write and dest");
    harness.get_by_role_and_label(Role::Button, "ldata.destination");
    press_key(&mut harness, Key::ArrowDown);
    press_key(&mut harness, Key::Enter);
    assert_eq!(typed(&harness), "write and destination ");

    harness.get_by_role_and_label(Role::Button, "!=");
    press_key(&mut harness, Key::Tab);
    assert_eq!(typed(&harness), "write and destination == ");

    // It can be found by its name, and by the mouse.
    harness.event(egui::Event::Text("kit".into()));
    harness.run_steps(3);
    assert!(harness.query_by_role_and_label(Role::Button, "1/2/3").is_none());
    harness.get_by_role_and_label(Role::Button, "1/0/1 Kitchen light").click();
    harness.run_steps(3);
    harness.run();
    assert_eq!(typed(&harness), "write and destination == 1/0/1 ");
    assert_eq!(telegrams(&harness).len(), 2);

    // The next words go behind it.
    harness.event(egui::Event::Text("value".into()));
    harness.run_steps(3);
    assert_eq!(typed(&harness), "write and destination == 1/0/1 value");
}

#[test]
fn suggestions_do_not_stand_in_the_way_of_words() {
    let mut harness = monitor(Theme::Light, [switch(1), raw(&[0xCC])]);

    type_filter(&mut harness, "write");
    harness.get_by_role_and_label(Role::Button, "load.write_level");
    press_key(&mut harness, Key::Escape);
    assert!(harness.query_by_label("load.write_level").is_none());
    harness.event(egui::Event::Text(" 1.1.5".into()));
    harness.run_steps(3);
    assert_eq!(typed(&harness), "write 1.1.5", "it still has the focus");

    type_filter(&mut harness, "write");
    press_key(&mut harness, Key::Enter);
    assert_eq!(typed(&harness), "write");
    assert_eq!(rows(&harness).len(), 1);
    assert!(harness.query_by_label("load.write_level").is_none(), "it is done");
}

#[test]
fn a_field_becomes_a_condition_that_can_be_changed() {
    let mut harness = monitor(Theme::Light, [switch(1), raw(&[0xCC]), from_another(1), switch(0)]);
    type_filter(&mut harness, "ack or write");

    click_entry(&mut harness, "3");
    fold(&mut harness, "cEMI");
    field(&harness, "Source").click_secondary();
    harness.run();
    harness.get_by_label("Only ldata.source == 1.1.50").click();
    harness.run_steps(3);
    harness.run();

    assert_eq!(rows(&harness), ["3 1.1.50 1/2/3 A_GroupValue_Write 01"]);
    let typed = harness.get_by_role_and_label(Role::TextInput, texts().filter).accesskit_node().value();
    assert_eq!(typed.as_deref(), Some("(ack or write) and ldata.source == 1.1.50"));
}

#[test]
fn the_menu_shows_only_what_is_like_a_telegram() {
    let mut harness = monitor(Theme::Light, [switch(1), raw(&[0xCC]), from_another(1), switch(0)]);

    choose_in_menu(&mut harness, "1", "Only 1.1.5");
    let of_device = ["1 1.1.5 1/2/3 A_GroupValue_Write 01", "4 1.1.5 1/2/3 A_GroupValue_Write 00"];
    assert_eq!(rows(&harness), of_device, "and not those of 1.1.50");

    // The arrow keys go from one row to the next, whatever is between them.
    click_entry(&mut harness, "1");
    harness.key_press(Key::ArrowDown);
    harness.run();
    field(&harness, "cEMI");
    let selected =
        harness.query_all_by_role(Role::Row).find(|row| row.accesskit_node().toggled() == Some(Toggled::True));
    let selected = selected.and_then(|row| row.accesskit_node().label()).expect("a row is selected");
    assert!(selected.starts_with("4 "), "{selected}");

    // The button in the bar removes the condition.
    harness.get_by_label_contains(&format!("1.1.5  {}", icons::CLOSE)).click();
    harness.run();
    assert_eq!(rows(&harness).len(), 4);

    choose_in_menu(&mut harness, "4", "Only A_GroupValue_Write");
    assert_eq!(rows(&harness).len(), 3);
    choose_in_menu(&mut harness, "3", "Only 1.1.50");
    assert_eq!(rows(&harness), ["3 1.1.50 1/2/3 A_GroupValue_Write 01"]);
}

/// Rows are dropped in front of those that pass, which keep their place.
#[test]
fn filtered_rows_follow_the_end_while_others_are_dropped() {
    let mut harness = window(Theme::Light, None);
    harness.state_mut().monitor_mut().limit(200);
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();
    type_filter(&mut harness, "1.1.50");
    record(&mut harness, (0..200).map(|index| if index % 2 == 0 { switch(0) } else { from_another(0) }));
    harness.get_by_label("100 of 200");
    assert!(rows(&harness).last().expect("there are rows").starts_with("200 "));

    record(&mut harness, (0..100).map(|_| from_another(1)));
    harness.get_by_label("150 of 200");
    assert!(rows(&harness).last().expect("there are rows").starts_with("300 "));

    harness.get_by_label_contains("Clear").click();
    harness.run();
    harness.get_by_label("Nothing recorded yet");
    record(&mut harness, [from_another(1)]);
    assert_eq!(rows(&harness).len(), 1);
}

#[test]
fn a_telegram_leads_to_its_device_and_group_address() {
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    record(&mut harness, [kitchen_light(&[0x81]), switch(1)]);

    // Nobody knows where these are.
    open_menu(&mut harness, "2");
    assert!(harness.query_by_label_contains("Go to").is_none());
    harness.key_press(Key::Escape);
    harness.run();

    choose_in_menu(&mut harness, "1", "Go to 1.1.10 Kitchen button");
    // The buildings have it as well, so there is no need for another view.
    harness.get_by_label("View: Buildings");
    let is_selected = |item: &egui_kittest::Node<'_>| {
        let node = item.accesskit_node();
        node.toggled() == Some(Toggled::True) && node.label().is_some_and(|label| label == "1.1.10 Kitchen button")
    };
    assert!(harness.query_all_by_role(Role::TreeItem).any(|item| is_selected(&item)));

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();
    choose_in_menu(&mut harness, "1", "Go to 1/0/1 Kitchen light");
    harness.get_by_label("View: Group addresses");
}

#[test]
fn a_pane_with_the_monitor_shows_what_it_leads_to_in_another() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    show_in_pane(&mut harness);
    record(&mut harness, [kitchen_light(&[0x81])]);

    choose_in_menu(&mut harness, "1", "Go to 1.1.10 Kitchen button");
    harness.get_by_label("View: Monitor");
    harness.get_by_label("View: Topology");
}

#[test]
fn a_telegram_in_several_blocks_is_put_together() {
    let mut harness = monitor(Theme::Light, [key_write_on_rf()]);
    click_entry(&mut harness, "1");
    harness.get_by_label(texts().monitor_reassembled).click();
    harness.run();

    // The key is in the frame as well, in between check octets.
    let text = copy(&mut harness, "1", "Copy as text");
    assert!(text.contains("A_PropertyExtValue_WriteCon") && !text.contains("The check octets"), "{text}");
    let octets = copy(&mut harness, "1", "Copy as hexadecimal");
    let hidden = ["••"; 16].join(" ");
    assert!(octets.contains(&hidden), "{octets}");
    for copied in [text, octets] {
        let key: Vec<String> = TOOL_KEY.iter().map(|octet| format!("{octet:02X}")).collect();
        assert!(!copied.contains(&key[..4].join(" ")), "{copied}");
    }
}

#[test]
fn a_telegram_is_copied_with_its_names_and_without_its_keys() {
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    // `A_Key_Write` in the clear.
    let plain = [0x29, 0x00, 0xB0, 0x60, 0x11, 0x05, 0x11, 0x64, 0x06, 0x03, 0xD3, 0x02, 0xDE, 0xAD, 0xBE, 0xEF];
    record(&mut harness, [kitchen_light(&[0x81]), Event::Frame(Frame::new(plain, Some(BusMedium::Tp1)))]);

    let text = copy(&mut harness, "1", "Copy as text");
    let first = text.lines().next().expect("there is a line");
    assert!(first.ends_with("1.1.10 Kitchen button  1/0/1 Kitchen light  A_GroupValue_Write  On"), "{first}");
    assert!(text.contains("  Source: 1.1.10 Kitchen button\n"), "{text}");
    assert_eq!(copy(&mut harness, "1", "Copy as hexadecimal"), "29 00 BC E0 11 0A 08 01 01 00 81");

    let hidden = "29 00 B0 60 11 05 11 64 06 03 D3 02 •• •• •• ••";
    assert_eq!(copy(&mut harness, "2", "Copy as hexadecimal"), hidden);
    let text = copy(&mut harness, "2", "Copy as text");
    assert!(!text.contains("DE") && !text.contains("DEADBEEF"), "{text}");
    harness.get_by_label_contains("Show keys").click();
    harness.run();
    assert!(copy(&mut harness, "2", "Copy as hexadecimal").ends_with(ACCESS_KEY));

    // The keys that copy a text anywhere else.
    click_entry(&mut harness, "1");
    harness.event(egui::Event::Copy);
    harness.step();
    assert!(copied(&harness).is_some_and(|text| text.contains("Kitchen light")));
}

#[test]
fn the_group_addresses_have_their_last_value() {
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    record(&mut harness, [
        kitchen_light(&[0x81]),
        kitchen_light(&[0x80]),
        kitchen_light(&[0x81]),
        // Damaged, so its value counts for nothing.
        raw(&[0xBC, 0x11, 0x0A, 0x08, 0x01, 0xE1, 0x00, 0x80, 0x00]),
    ]);
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run();
    let row = |harness: &Harness<'_, App>| {
        let mut rows = harness.query_all_by_role(Role::Row).filter_map(|row| row.accesskit_node().label());

        rows.find(|row| row.starts_with("1/0/1 ")).expect("the net is in sight")
    };
    if harness.query_by_label("View: Group addresses").is_none() {
        press(&mut harness, "View: Buildings");
        harness.get_all_by_label_contains("Group addresses").last().expect("the menu is open").click();
        harness.run();
    }
    assert!(row(&harness).ends_with(" On"), "{}", row(&harness));

    record(&mut harness, [kitchen_light(&[0x80])]);
    assert!(row(&harness).ends_with(" Off"), "{}", row(&harness));

    // An edit makes the table anew, and the values are still there.
    let net = "kitchen_light".parse().expect("literal is an identifier");
    harness.state_mut().editor_mut().rename_net(&net, "Ceiling").expect("the net can be renamed");
    harness.run();
    harness.run_steps(3);
    assert!(row(&harness).contains("Ceiling") && row(&harness).ends_with(" Off"), "{}", row(&harness));

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run();
    harness.get_by_label_contains("Clear").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run();
    assert!(!row(&harness).ends_with(" Off"), "{}", row(&harness));
}

/// What an operation does is seen without listening to an interface.
#[test]
fn our_own_operations_are_recorded_and_marked() {
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    let traffic = harness.state_mut().monitor_mut().own_traffic();
    // `A_Restart` to 1.1.100, and its confirmation.
    let telegram = |code| [code, 0x00, 0xB0, 0x60, 0x11, 0xFA, 0x11, 0x64, 0x01, 0x03, 0x80];
    let exchange = || {
        traffic.record(Direction::Sent, &telegram(0x11), Some(BusMedium::Tp1));
        traffic.record(Direction::Received, &telegram(0x2E), Some(BusMedium::Tp1));
    };

    exchange();
    harness.run_steps(3);
    harness.run();
    let shown = rows(&harness);
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(shown[0].contains(&format!("1.1.100 Actuator {} A_Restart", icons::PROGRAM_DEVICE)), "{shown:?}");

    harness.get_by_label("Own operations").click();
    harness.run();
    exchange();
    harness.run_steps(3);
    harness.run();
    assert_eq!(rows(&harness).len(), 1);
}

#[test]
fn our_own_operations_can_be_shown_alone_or_left_out() {
    let mut harness = monitor(Theme::Light, [switch(1)]);
    open_menu(&mut harness, "1");
    assert!(harness.query_by_label("Only own operations").is_none(), "there are none");
    harness.key_press(Key::Escape);
    harness.run();

    let own = [0x2E, 0x00, 0xB0, 0x60, 0x11, 0xFA, 0x11, 0x64, 0x01, 0x03, 0x80];
    record(&mut harness, [Event::Frame(Frame::own(own, Some(BusMedium::Tp1))), switch(0)]);

    choose_in_menu(&mut harness, "1", "Without own operations");
    assert_eq!(rows(&harness), ["1 1.1.5 1/2/3 A_GroupValue_Write 01", "3 1.1.5 1/2/3 A_GroupValue_Write 00"]);
    // One takes the place of the other, as nothing would meet both.
    choose_in_menu(&mut harness, "1", "Only own operations");
    let shown = rows(&harness);
    assert!(matches!(&shown[..], [only] if only.starts_with("2 1.1.250 ")), "{shown:?}");
}

/// The times of the events in these tests are from 1970.
#[test]
fn times_have_a_date_unless_all_are_from_today() {
    let label = |harness: &Harness<'_, App>, row: usize| {
        let row = harness.query_all_by_role(Role::Row).nth(row).expect("the row is there");

        row.accesskit_node().label().expect("a row has a text")
    };
    let year = Local::now().format("%Y-").to_string();

    let mut harness = monitor(Theme::Light, []);
    let traffic = harness.state_mut().monitor_mut().own_traffic();
    let telegram = [0x2E, 0x00, 0xB0, 0x60, 0x11, 0xFA, 0x11, 0x64, 0x01, 0x03, 0x80];
    traffic.record(Direction::Received, &telegram, None);
    harness.run_steps(3);
    assert!(!label(&harness, 0).contains(&year), "{}", label(&harness, 0));

    let mut harness = monitor(Theme::Light, [switch(1)]);
    harness.state_mut().monitor_mut().own_traffic().record(Direction::Received, &telegram, None);
    harness.run_steps(3);
    assert!(label(&harness, 0).contains("19"), "{}", label(&harness, 0));
    assert!(label(&harness, 1).contains(&year), "{}", label(&harness, 1));
}

// ================================================================================
// Files
// ================================================================================

#[test]
fn a_saved_recording_is_opened_in_place_of_another_and_without_what_was_decrypted() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = directory.path().join("house.xml");

    let (_project, mut harness) = monitor_with_house(Theme::Light);
    let keys = tempfile::tempdir().expect("a temporary directory can be made");
    harness.state_mut().monitor_mut().add_keyring(&keyring(&keys));
    harness.run();
    type_property(&mut harness, texts().password, "secret");
    harness.key_press(Key::Enter);
    harness.run();
    let mut source = Source::new("Line", CaptureMode::Telegrams);
    source.medium = Some(BusMedium::Tp1);
    record(&mut harness, [Event::Connected(source), switch(1), secured_key_write(&TOOL_KEY, 1)]);
    assert!(rows(&harness).iter().any(|row| row.contains("Key_Write")), "it is decrypted");
    let shown = rows(&harness);
    harness.state_mut().monitor_mut().save(&file, CaptureFormat::Log);

    let log = fs::read_to_string(&file).expect("it was saved");
    assert!(log.contains("2900BCE011050A03010081") && !log.contains(&ACCESS_KEY.replace(' ', "")));

    record(&mut harness, [switch(0)]);
    assert_ne!(rows(&harness), shown);
    harness.state_mut().monitor_mut().open(&file);
    harness.run();
    assert_eq!(rows(&harness), shown, "it is decrypted again");
}

#[test]
fn what_the_filter_shows_is_saved_with_its_interface() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = directory.path().join("house.xml");
    let mut source = Source::new("Line", CaptureMode::Telegrams);
    source.medium = Some(BusMedium::Tp1);
    let mut harness = monitor(Theme::Light, [Event::Connected(source), switch(1), from_another(1), switch(0)]);

    let menu = |harness: &mut Harness<'_, App>| {
        harness.get_by_label_contains(&format!("File  {}", icons::COLLAPSE)).click();
        harness.run();
        let is_offered = harness.query_by_label_contains("Save filtered telegrams").is_some();
        harness.key_press(Key::Escape);
        harness.run();

        is_offered
    };
    assert!(!menu(&mut harness), "everything is shown");
    type_filter(&mut harness, "source == 1.1.50");
    assert!(menu(&mut harness));
    harness.state_mut().save_shown_telegrams(&file, CaptureFormat::Log);

    let mut harness = monitor(Theme::Light, []);
    harness.state_mut().monitor_mut().open(&file);
    harness.run();
    assert_eq!(rows(&harness), ["1 Connected Line", "2 1.1.50 1/2/3 A_GroupValue_Write 01"]);
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_file_menu_and_the_filter_draw() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };

    // The suggestions for a value.
    let (_project, mut harness) = monitor_with_house(Theme::Light);
    record(&mut harness, [kitchen_light(&[0x81]), switch(1), from_another(1), switch(0)]);
    type_filter(&mut harness, "write source == ");
    press_key(&mut harness, Key::ArrowDown);
    let picture = harness.render().expect("the adapter draws");
    picture.save(directory.join("monitor-suggestions.png")).expect("the directory can be written to");

    // The filter with an error, and the menu of a field.
    let mut harness = monitor(Theme::Dark, [switch(1), from_another(1), switch(0)]);
    type_filter(&mut harness, "service ~ write and ldata.sorce == 1.1.5");
    click_entry(&mut harness, "2");
    fold(&mut harness, "cEMI");
    field(&harness, "Source").click_secondary();
    harness.run();
    let picture = harness.render().expect("the adapter draws");
    picture.save(directory.join("monitor-filter.png")).expect("the directory can be written to");

    for (language, name) in [(Language::English, "english"), (Language::German, "german")] {
        let mut harness = monitor(Theme::Light, [switch(1)]);
        set_language(language);
        harness.state_mut().monitor_mut().open(Path::new("/nowhere/house.xml"));
        harness.run();
        type_filter(&mut harness, "write");
        harness.get_by_label_contains(texts().monitor_file).click();
        harness.run();
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-file-{name}.png"))).expect("the directory can be written to");
        set_language(Language::English);
    }
}

#[test]
fn a_file_that_is_no_recording_leaves_the_one_there_is() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = directory.path().join("other.xml");
    fs::write(&file, "<project/>").expect("the directory can be written to");

    let mut harness = monitor(Theme::Light, [switch(1)]);
    let shown = rows(&harness);
    harness.state_mut().monitor_mut().open(&file);
    harness.run();
    harness.get_by_label_contains("The recording was not opened: This is not a KNX telegram log");
    assert_eq!(rows(&harness), shown);

    harness.get_by_label("OK").click();
    harness.run();
    assert!(harness.query_by_label_contains("The recording was not opened").is_none());
}

// ================================================================================
// Together with operations
// ================================================================================

/// The open house while the monitor listens through a USB interface, and the
/// program has just been told to program the actuator.
fn ask_beside_the_monitor<'a>(mode: CaptureMode, interface: FoundInterface) -> (Project, Harness<'a, App>, Bus) {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    harness.state_mut().monitor_mut().listen_to(interface, mode);
    wait_until(&mut harness, |harness| harness.state_mut().monitor_mut().is_running());
    harness.run_steps(3);

    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program address and application");

    (project, harness, bus)
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_question_about_the_monitor_draws_in_both_languages() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };

    let (_project, mut harness, _bus) = ask_beside_the_monitor(CaptureMode::Telegrams, stick());
    for (language, name) in [(Language::English, "english"), (Language::German, "german")] {
        set_language(language);
        harness.run_steps(3);
        let picture = harness.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-pause-{name}.png"))).expect("the directory can be written to");
    }

    let (_other, mut starting, _bus) = start_beside_an_operation(CaptureMode::Telegrams, stick());
    for (language, name) in [(Language::English, "english"), (Language::German, "german")] {
        set_language(language);
        starting.run_steps(3);
        let picture = starting.render().expect("the adapter draws");
        picture.save(directory.join(format!("monitor-start-{name}.png"))).expect("the directory can be written to");
    }

    harness.get_by_label(texts().monitor_pause).click();
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    let picture = harness.render().expect("the adapter draws");
    picture.save(directory.join("monitor-paused.png")).expect("the directory can be written to");
}

fn stick() -> FoundInterface {
    FoundInterface::new("Stick", InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: "1".into() })
}

fn wait_until(harness: &mut Harness<'_, App>, is_reached: impl Fn(&mut Harness<'_, App>) -> bool) {
    let end = Instant::now() + Duration::from_secs(10);

    while !is_reached(harness) {
        assert!(Instant::now() < end, "it does not come to that");
        thread::sleep(Duration::from_millis(5));
        harness.step();
    }
}

#[test]
fn an_operation_takes_the_interface_from_the_monitor_and_gives_it_back() {
    let (_project, mut harness, bus) = ask_beside_the_monitor(CaptureMode::Telegrams, stick());
    harness.get_by_label_contains("The monitor listens through Stick");
    assert!(bus.requests().is_empty(), "it asks first");

    harness.get_by_label("Pause monitor").click();
    wait_until(&mut harness, |_| !bus.requests().is_empty());
    assert_eq!(bus.requests(), [program("actuator", ProgrammingOperation::All)]);
    assert!(!harness.state_mut().monitor_mut().is_running(), "the interface is free before the operation starts");

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(3);
    harness.get_by_label_contains("Paused for an operation");

    // It goes on also after a failure.
    bus.say(WorkerMessage::Done(Err("there is no bus".into())));
    wait_until(&mut harness, |harness| harness.state_mut().monitor_mut().is_running());
    harness.run_steps(3);
    assert!(harness.query_by_label_contains("Paused for an operation").is_none());
}

#[test]
fn a_paused_monitor_that_is_stopped_stays_so() {
    let (_project, mut harness, bus) = ask_beside_the_monitor(CaptureMode::BusMonitor, server("Line", false));
    harness.get_by_label("Pause monitor").click();
    wait_until(&mut harness, |_| !bus.requests().is_empty());

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(3);
    harness.get_by_label_contains("Stop").click();
    harness.run_steps(3);
    bus.say(WorkerMessage::Done(Err("there is no bus".into())));
    wait_until(&mut harness, |harness| harness.state_mut().session_mut().running().is_none());
    harness.run_steps(5);
    assert!(!harness.state_mut().monitor_mut().is_running());
}

#[test]
fn the_monitor_goes_on_where_another_interface_does_or_the_user_gives_up() {
    // Whoever watches with one interface programs with another.
    let (_project, mut harness, bus) = ask_beside_the_monitor(CaptureMode::BusMonitor, server("Line", false));
    harness.get_by_label("Do not pause").click();
    harness.run_steps(3);
    assert_eq!(bus.requests().len(), 1);
    assert!(harness.state_mut().monitor_mut().is_running());

    let (_project, mut harness, bus) = ask_beside_the_monitor(CaptureMode::Telegrams, stick());
    harness.get_by_label("Cancel").click();
    harness.run_steps(3);
    assert!(bus.requests().is_empty() && harness.state_mut().monitor_mut().is_running());

    // A server has more tunnels than that of the monitor.
    let (_project, mut harness, bus) = ask_beside_the_monitor(CaptureMode::Telegrams, server("Line", false));
    assert_eq!(bus.requests().len(), 1);
    assert!(harness.state_mut().monitor_mut().is_running());
}

/// The open house while an operation runs, and the monitor is told to listen
/// through `interface`.
fn start_beside_an_operation<'a>(mode: CaptureMode, interface: FoundInterface) -> (Project, Harness<'a, App>, Bus) {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program address and application");
    wait_until(&mut harness, |_| !bus.requests().is_empty());

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.state_mut().monitor_mut().choose(interface, mode);
    harness.run_steps(3);
    harness.get_by_label(&format!("{} Start", icons::RUNNING)).click();
    harness.run_steps(3);

    (project, harness, bus)
}

#[test]
fn the_monitor_can_start_once_an_operation_is_done() {
    let (_project, mut harness, bus) = start_beside_an_operation(CaptureMode::Telegrams, stick());
    harness.get_by_label_contains("The operation may use Stick");
    assert!(!harness.state_mut().monitor_mut().is_running(), "it asks first");

    harness.get_by_label("Start afterwards").click();
    harness.run_steps(5);
    harness.get_by_label_contains("Starts after the operation");
    assert!(!harness.state_mut().monitor_mut().is_running());

    bus.say(WorkerMessage::Done(Err("there is no bus".into())));
    wait_until(&mut harness, |harness| harness.state_mut().monitor_mut().is_running());
    harness.run_steps(3);
    assert!(harness.query_by_label_contains("Starts after the operation").is_none());
}

#[test]
fn a_start_that_waits_can_be_called_off() {
    let (_project, mut harness, bus) = start_beside_an_operation(CaptureMode::BusMonitor, server("Line", false));
    harness.get_by_label("Start afterwards").click();
    harness.run_steps(5);
    harness.get_by_label(&format!("{} Stop", icons::STOP)).click();
    harness.run_steps(3);

    bus.say(WorkerMessage::Done(Err("there is no bus".into())));
    wait_until(&mut harness, |harness| harness.state_mut().session_mut().running().is_none());
    harness.run_steps(5);
    assert!(!harness.state_mut().monitor_mut().is_running());
}

#[test]
fn the_user_can_start_at_once_and_is_not_asked_without_need() {
    let (_project, mut harness, _bus) = start_beside_an_operation(CaptureMode::Telegrams, stick());
    harness.get_by_label("Cancel").click();
    harness.run_steps(3);
    assert!(!harness.state_mut().monitor_mut().is_running());

    harness.get_by_label(&format!("{} Start", icons::RUNNING)).click();
    harness.run_steps(3);
    harness.get_by_label("Start now").click();
    wait_until(&mut harness, |harness| harness.state_mut().monitor_mut().is_running());

    // A server has more tunnels than that of the operation.
    let (_project, mut harness, _bus) = start_beside_an_operation(CaptureMode::Telegrams, server("Line", false));
    assert!(harness.state_mut().monitor_mut().is_running());
}

// ================================================================================
// Sending
// ================================================================================

/// The group addresses of the open house, without an interface that is opened.
/// The hall light is not secured, unlike that of the kitchen.
fn group_addresses<'a>() -> (Project, Harness<'a, App>) {
    let (project, mut harness) = monitor_with_house(Theme::Light);
    harness.state_mut().monitor_mut().open_nothing();
    show_group_addresses(&mut harness);

    (project, harness)
}

fn show_group_addresses(harness: &mut Harness<'_, App>) {
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run();
    if harness.query_by_label("View: Group addresses").is_none() {
        press(harness, "View: Buildings");
        harness.get_all_by_label_contains("Group addresses").last().expect("the menu is open").click();
        harness.run();
    }
}

fn net_row<'h>(harness: &'h Harness<'_, App>, address: &str) -> egui_kittest::Node<'h> {
    let start = format!("{address} ");
    let mut rows = harness.query_all_by_role(Role::Row);

    rows.find(|row| row.accesskit_node().label().is_some_and(|label| label.starts_with(&start)))
        .expect("the group address is in sight")
}

fn ask_for(harness: &mut Harness<'_, App>, address: &str) {
    net_row(harness, address).click_secondary();
    harness.run_steps(3);
    harness.get_by_label_contains("Read or write value").click();
    harness.run_steps(3);
}

/// The button with `name`. One with an icon in front counts if there is none
/// without.
fn button<'h>(harness: &'h Harness<'_, App>, name: &'h str) -> egui_kittest::Node<'h> {
    if let Some(button) = harness.query_by_role_and_label(Role::Button, name) {
        return button;
    }

    let is_icon = |letter: char| ('\u{E000}'..='\u{F8FF}').contains(&letter) || letter == ' ';
    let has_name = |label: String| label.trim_start_matches(is_icon) == name;
    let mut buttons = harness.query_all_by_role(Role::Button);
    let found = buttons.find(|button| button.accesskit_node().label().is_some_and(has_name));

    found.unwrap_or_else(|| panic!("there is no button {name}"))
}

fn press_button(harness: &mut Harness<'_, App>, name: &str) {
    button(harness, name).click();
    harness.run_steps(3);
}

fn press_tab(harness: &mut Harness<'_, App>, name: &str) {
    harness.get_by_role_and_label(Role::Tab, name).click();
    harness.run_steps(3);
}

#[test]
fn a_group_address_is_written_where_it_stands_which_starts_the_monitor() {
    let (_project, mut harness) = group_addresses();
    let line = server("Line", false);
    harness.state_mut().interfaces_mut().take(vec![line.clone()]);
    let pinned = PinnedInterface::of(&line).expect("it can be kept");
    let selection = InterfaceSelection::Pinned(pinned);
    harness.state_mut().session_mut().use_interface(selection).expect("the interface is there");

    ask_for(&mut harness, "1/0/2");
    harness.get_by_label("Last value: not seen yet");
    harness.get_by_label_contains("This starts the monitor");
    assert!(!harness.state_mut().monitor_mut().is_running());

    // The first choice is there already.
    harness.get_by_role_and_label(Role::ComboBox, "Value").click();
    harness.run_steps(3);
    harness.get_all_by_label("On").last().expect("the list is open").click();
    harness.run_steps(3);
    press_button(&mut harness, "Write");
    wait_until(&mut harness, |harness| harness.query_by_label("Last value: On").is_some());
    assert!(harness.state_mut().monitor_mut().is_running());
    wait_until(&mut harness, |harness| harness.query_by_label("Sent").is_some());

    press_button(&mut harness, "Read");
    press_button(&mut harness, "Close");
    assert!(net_row(&harness, "1/0/2").accesskit_node().label().is_some_and(|label| label.ends_with(" On")));

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    let sent = rows(&harness);
    for (row, service) in sent.iter().zip(["A_GroupValue_Write On", "A_GroupValue_Read"]) {
        assert!(row.contains(" 1.1.250 1/0/2 Hall light ") && row.ends_with(service), "{sent:?}");
    }
    assert_eq!(sent.len(), 2);
}

#[test]
fn a_group_address_is_not_written_without_a_way_to_do_it_right() {
    let (_project, mut harness) = group_addresses();
    let is_disabled = |harness: &Harness<'_, App>, name: &str| {
        harness.get_by_role_and_label(Role::Button, name).accesskit_node().is_disabled()
    };

    // No interface is chosen, and none can be told from the project.
    ask_for(&mut harness, "1/0/2");
    press_button(&mut harness, "Write");
    harness.get_by_label("Choose an interface to see the traffic on its bus.");
    assert!(!harness.state_mut().monitor_mut().is_running());
    press_button(&mut harness, "Close");

    ask_for(&mut harness, "1/0/1");
    harness.get_by_label_contains("only secured telegrams");
    assert!(is_disabled(&harness, "Write") && is_disabled(&harness, "Read"));
    press_button(&mut harness, "Close");

    harness.state_mut().monitor_mut().listen_to(server("Line", false), CaptureMode::BusMonitor);
    wait_until(&mut harness, |harness| harness.state_mut().monitor_mut().is_running());
    ask_for(&mut harness, "1/0/2");
    harness.get_by_label("Nothing can be sent in bus monitor mode");
    assert!(is_disabled(&harness, "Write") && is_disabled(&harness, "Read"));
}

/// The secured house, saved so that it has its keys, and connected to an
/// interface that takes everything.
fn monitor_with_keys<'a>() -> (Project, Harness<'a, App>) {
    let project = secured_house();
    let mut harness = window(Theme::Light, Some(&project));
    harness.state_mut().editor_mut().save(None).expect("the save makes the keys");
    harness.run();
    harness.state_mut().monitor_mut().listen_to(server("Line", false), CaptureMode::Telegrams);
    wait_until(&mut harness, |harness| harness.state_mut().monitor_mut().is_running());

    (project, harness)
}

/// The next sequence number of the program in the project.
fn next_number(project: &Project) -> u64 {
    let store = ProjectStore::open(&project.path).expect("the project opens");

    store.state().expect("it has a counter").client_next
}

#[test]
fn a_secured_group_address_is_written_with_its_key() {
    let (project, mut harness) = monitor_with_keys();
    let before = next_number(&project);

    show_group_addresses(&mut harness);
    ask_for(&mut harness, "1/0/1");
    harness.get_by_label_contains("This is sent secured");
    // There are no data types here, so these are the octets.
    enter(&mut harness, "Value (hexadecimal)", "01");
    press_button(&mut harness, "Write");
    wait_until(&mut harness, |harness| harness.query_by_label("Sent").is_some());
    let after = next_number(&project);
    assert!(after > before, "it has a number of the project");
    press_button(&mut harness, "Close");

    // One that is not secured takes none.
    ask_for(&mut harness, "2/1/10");
    assert!(harness.query_by_label_contains("This is sent secured").is_none());
    press_button(&mut harness, "Read");
    wait_until(&mut harness, |harness| harness.query_by_label("Sent").is_some());
    assert_eq!(next_number(&project), after);
}

#[test]
fn an_edited_telegram_is_as_secured_as_it_was_unless_the_user_wants_otherwise() {
    let (project, mut harness) = monitor_with_keys();
    let key = EditableKey::DeviceToolKey("actuator".parse().expect("literal is an identifier"));
    harness.state_mut().editor_mut().replace_key(&key, &"11".repeat(16)).expect("the key can be stored");
    set_expert_mode(true);
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    record(&mut harness, [secured_key_write(&TOOL_KEY, 1)]);

    choose_in_menu(&mut harness, "1", "Edit and send");
    harness.run_steps(5);
    let security =
        |harness: &Harness<'_, App>| harness.get_by_role_and_label(Role::ComboBox, "Security").accesskit_node().value();
    assert_eq!(security(&harness).as_deref(), Some("Tool key of 1.1.100"));

    let before = next_number(&project);
    press_button(&mut harness, "Send");
    wait_until(&mut harness, |harness| harness.query_by_label("Sent").is_some());
    let after = next_number(&project);
    assert!(after > before);

    // In the name of another device, its number would do harm there.
    enter(&mut harness, "From", "1.1.5");
    harness.get_by_label_contains("only have our own address");
    assert!(harness.get_by_role_and_label(Role::Button, "Send").accesskit_node().is_disabled());

    harness.get_by_role_and_label(Role::ComboBox, "Security").click();
    harness.run_steps(3);
    harness.get_all_by_label("Not secured").last().expect("the list is open").click();
    harness.run_steps(3);
    harness.get_by_label_contains("This one will not be");
    press_button(&mut harness, "Send");
    wait_until(&mut harness, |harness| {
        rows(harness).iter().filter(|row| row.contains(" 1.1.5 ") && row.contains("A_Key_Write")).count() == 2
    });
    assert_eq!(next_number(&project), after);
}

/// A telegram that has to wait for an operation would go out when nobody
/// expects it any more.
#[test]
fn what_was_to_be_sent_is_forgotten_when_the_start_has_to_wait() {
    let (_project, mut harness, bus) = start_beside_an_operation(CaptureMode::Telegrams, stick());
    harness.get_by_label("Cancel").click();
    harness.run_steps(3);

    press_button(&mut harness, &format!("{} Send", icons::SEND));
    for (field, text) in [("To", "1/2/3"), ("Value (hexadecimal)", "01")] {
        harness.get_by_role_and_label(Role::TextInput, field).click();
        harness.run_steps(3);
        harness.event(egui::Event::Text(text.into()));
        harness.run_steps(3);
    }
    press_button(&mut harness, "Send");
    harness.get_by_label("Start afterwards").click();
    harness.run_steps(5);
    harness.get_by_label_contains("an operation uses the interface");

    bus.say(WorkerMessage::Done(Err("there is no bus".into())));
    wait_until(&mut harness, |harness| harness.state_mut().monitor_mut().is_running());
    harness.run_steps(5);
    assert!(rows(&harness).iter().all(|row| !row.contains("A_GroupValue")), "{:?}", rows(&harness));
}

#[test]
fn a_recorded_telegram_can_be_changed_and_sent_again() {
    let mut harness = monitor(Theme::Light, [switch(1)]);
    harness.state_mut().monitor_mut().listen_to(server("Line", false), CaptureMode::Telegrams);
    wait_until(&mut harness, |harness| harness.query_by_label_contains("Receiving").is_some());

    choose_in_menu(&mut harness, "1", "Send again");
    harness.run_steps(3);
    let value = |harness: &Harness<'_, App>| {
        harness.get_by_role_and_label(Role::TextInput, "Value (hexadecimal)").accesskit_node().value()
    };
    assert_eq!(value(&harness).as_deref(), Some("01"));

    press_button(&mut harness, "Send");
    wait_until(&mut harness, |harness| {
        rows(harness).iter().any(|row| row.contains(" 1.1.250 1/2/3 ") && row.ends_with("A_GroupValue_Write 01"))
    });
}

/// The monitor in the expert mode, connected to an interface that takes
/// everything.
fn expert_monitor<'a>(events: impl IntoIterator<Item = Event>) -> Harness<'a, App> {
    let mut harness = monitor(Theme::Light, events);
    set_expert_mode(true);
    harness.state_mut().monitor_mut().listen_to(server("Line", false), CaptureMode::Telegrams);
    wait_until(&mut harness, |harness| harness.query_by_label_contains("Receiving").is_some());

    harness
}

fn enter(harness: &mut Harness<'_, App>, field: &str, text: &str) {
    harness.get_by_role_and_label(Role::TextInput, field).click();
    harness.run_steps(3);
    harness.event(egui::Event::Text(text.into()));
    harness.run_steps(3);
}

fn choose_service(harness: &mut Harness<'_, App>, search: &str, service: &str) {
    harness.get_by_role_and_label(Role::ComboBox, "Service").click();
    harness.run_steps(3);
    harness.event(egui::Event::Text(search.into()));
    harness.run_steps(3);
    harness.get_all_by_label(service).last().expect("it is in the list").click();
    harness.run_steps(3);
}

#[test]
fn the_expert_mode_sends_any_service() {
    let mut harness = expert_monitor([]);
    press_button(&mut harness, &format!("{} Send", icons::SEND));
    // Values of group addresses are sent as ever.
    assert!(harness.query_by_label("Up to 6 bits").is_some());

    choose_service(&mut harness, "descriptor read", "A_DeviceDescriptor_Read");
    assert!(harness.query_by_label("Up to 6 bits").is_none());
    assert!(harness.get_by_role_and_label(Role::Button, "Send").accesskit_node().is_disabled());
    enter(&mut harness, "To", "1.1.5");
    // How it is read is shown before it goes out.
    press_button(&mut harness, "Fields");
    assert!(harness.query_all_by_role(Role::TreeItem).count() > 3);

    press_button(&mut harness, "Send");
    wait_until(&mut harness, |harness| {
        rows(harness).iter().any(|row| row.contains(" 1.1.250 1.1.5 ") && row.contains("A_DeviceDescriptor_Read"))
    });
}

#[test]
fn a_telegram_of_any_kind_can_be_edited_in_the_expert_mode() {
    // `T_Disconnect` from 1.1.5 to 1.1.9.
    let disconnect = [0x29, 0x00, 0xB0, 0x60, 0x11, 0x05, 0x11, 0x09, 0x00, 0x81];
    let disconnect = Event::Frame(Frame::new(disconnect, Some(BusMedium::Tp1)));
    let mut harness = expert_monitor([disconnect]);

    choose_in_menu(&mut harness, "1", "Edit and send");
    harness.run_steps(3);
    let to = harness.get_by_role_and_label(Role::TextInput, "To").accesskit_node().value();
    assert_eq!(to.as_deref(), Some("1.1.9"));
    press_button(&mut harness, "Send");
    wait_until(&mut harness, |harness| {
        rows(harness).iter().any(|row| row.contains(" 1.1.250 1.1.9 ") && row.contains("T_Disconnect"))
    });

    // Without the expert mode there are only the values of group addresses.
    set_expert_mode(false);
    harness.run_steps(3);
    assert!(harness.query_by_label("Up to 6 bits").is_some());
    open_menu(&mut harness, "1");
    assert!(harness.query_by_label_contains("Edit and send").is_none());
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_forms_for_sending_draw_in_both_languages() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };
    let save = |harness: &mut Harness<'_, App>, name: &str| {
        for (language, suffix) in [(Language::English, "english"), (Language::German, "german")] {
            set_language(language);
            harness.run_steps(5);
            let picture = harness.render().expect("the adapter draws");
            let file = directory.join(format!("{name}-{suffix}.png"));
            picture.save(file).expect("the directory can be written to");
        }
        set_language(Language::English);
        harness.run_steps(3);
    };

    let (_project, mut harness) = group_addresses();
    harness.state_mut().monitor_mut().choose(server("Line", false), CaptureMode::Telegrams);
    net_row(&harness, "1/0/2").click_secondary();
    harness.run_steps(3);
    save(&mut harness, "send-menu");
    harness.get_by_label_contains("Read or write value").click();
    harness.run_steps(3);
    press_button(&mut harness, "Write");
    wait_until(&mut harness, |harness| harness.query_by_label("Sent").is_some());
    save(&mut harness, "send-dialog");
    press_button(&mut harness, "Close");

    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    choose_in_menu(&mut harness, "1", "Send again");
    harness.run_steps(5);
    save(&mut harness, "send-bar");

    set_expert_mode(true);
    harness.run_steps(3);
    choose_service(&mut harness, "property write", "A_PropertyValue_Write");
    enter(&mut harness, "To", "1.1.100");
    enter(&mut harness, "Data", "01");
    save(&mut harness, "send-service");
    press_button(&mut harness, "Fields");
    save(&mut harness, "send-service-fields");

    let (_project, mut harness) = monitor_with_keys();
    let key = EditableKey::DeviceToolKey("actuator".parse().expect("literal is an identifier"));
    harness.state_mut().editor_mut().replace_key(&key, &"11".repeat(16)).expect("the key can be stored");
    show_group_addresses(&mut harness);
    ask_for(&mut harness, "1/0/1");
    save(&mut harness, "send-secured-dialog");
    press_button(&mut harness, "Close");
    set_expert_mode(true);
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    record(&mut harness, [secured_key_write(&TOOL_KEY, 1)]);
    choose_in_menu(&mut harness, "1", "Edit and send");
    harness.run_steps(5);
    save(&mut harness, "send-secured-service");
}

// ================================================================================
// Looking into a device
// ================================================================================

/// The page for a device, with the address of the one that the stand-in has.
fn device_page<'a>() -> Harness<'a, App> {
    let mut harness = expert_monitor([]);
    open_page(&mut harness, Page::Device);
    enter(&mut harness, "Device address", "1.1.5");

    harness
}

fn wait_for_device(harness: &mut Harness<'_, App>) {
    wait_until(harness, |harness| harness.query_by_label("Done").is_some());
    // A table has its rows in place only after it was drawn once.
    harness.run_steps(3);
}

/// How many rows, of the table or of the octets, have `text`.
fn device_rows(harness: &Harness<'_, App>, role: Role, text: &str) -> usize {
    let has_text = |label: String| label.contains(text);

    harness.query_all_by_role(role).filter(|row| row.accesskit_node().label().is_some_and(has_text)).count()
}

/// Show the properties of the object at `index`, or put them away.
fn fold_object(harness: &mut Harness<'_, App>, index: usize) {
    let [open, closed] = [icons::COLLAPSE, icons::EXPAND].map(|icon| format!("{icon} {index}"));
    let button = harness.query_by_label(&closed).or_else(|| harness.query_by_label(&open));
    button.expect("the object is in sight").click();
    harness.run_steps(3);
}

fn click_property(harness: &mut Harness<'_, App>, text: &str) {
    let has_text = |label: String| label.contains(text);
    let mut rows = harness.query_all_by_role(Role::Row);
    let row = rows.find(|row| row.accesskit_node().label().is_some_and(has_text)).unwrap_or_else(|| {
        let labels = harness.query_all_by_role(Role::Row).filter_map(|row| row.accesskit_node().label());

        panic!("{text} is not among {:#?}", labels.collect::<Vec<_>>())
    });
    row.click();
    drop(rows);
    harness.run_steps(3);
}

/// Replace the value of the selected property, whose field has the focus.
fn type_value(harness: &mut Harness<'_, App>, text: &str) {
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.event(egui::Event::Text(text.into()));
    harness.run_steps(3);
}

fn is_disabled(harness: &Harness<'_, App>, button: &str) -> bool {
    self::button(harness, button).accesskit_node().is_disabled()
}

#[test]
fn the_properties_of_a_device_are_scanned_read_and_written_in_one_place() {
    let mut harness = device_page();
    harness.get_by_label("A scan lists all properties of the device.");
    assert!(is_disabled(&harness, "Read all"));
    press_button(&mut harness, &format!("{} Scan", icons::SEARCH));
    wait_for_device(&mut harness);
    harness.get_by_label("Mask 07B0");
    let rows = |harness: &Harness<'_, App>, text: &str| device_rows(harness, Role::Row, text);
    assert_eq!(rows(&harness, "0 0 Device"), 1);
    assert_eq!(rows(&harness, "PID_"), 0, "the objects are closed");
    fold_object(&mut harness, 0);
    assert_eq!(rows(&harness, "1 11 PID_SERIAL_NUMBER 22 PDT_GENERIC_06"), 1);
    fold_object(&mut harness, 0);
    assert_eq!(rows(&harness, "PID_SERIAL_NUMBER"), 0);

    // The values are read when they are asked for.
    fold_object(&mut harness, 1);
    assert_eq!(rows(&harness, "Loaded"), 0);
    press_button(&mut harness, "Read all");
    wait_for_device(&mut harness);
    assert_eq!(rows(&harness, "1 1 01 Loaded"), 1, "the octets and what they mean");

    // The first table has two group addresses.
    click_property(&mut harness, "PID_TABLE");
    assert!(is_disabled(&harness, "Write"), "there is nothing to write");

    // Half an element is no value.
    type_value(&mut harness, "0A 03 0A");
    harness.get_by_label("Each element has 2 octets");
    assert!(is_disabled(&harness, "Write"));
    type_value(&mut harness, "0A 03");
    harness.get_by_label("The elements that are missing here stay in the device");
    assert!(is_disabled(&harness, "Write"));

    // Only the element that is another one is written, and a new one.
    type_value(&mut harness, "0A 03 0B 01 0B 02");
    harness.get_by_label("0A 04");
    harness.get_by_label("0B 01 0B 02");
    press_button(&mut harness, "Write");
    wait_for_device(&mut harness);
    wait_until(&mut harness, |harness| rows(harness, "0A 03 0B 01 0B 02 2563, 2817, 2818") == 1);
    assert!(is_disabled(&harness, "Write"), "it is written");
}

#[test]
fn a_function_property_is_called() {
    let mut harness = device_page();
    press_button(&mut harness, &format!("{} Scan", icons::SEARCH));
    wait_for_device(&mut harness);

    fold_object(&mut harness, 5);
    click_property(&mut harness, "PID_SECURITY_MODE");
    type_value(&mut harness, "00 00");
    press_button(&mut harness, "Read state");
    wait_until(&mut harness, |harness| {
        harness.query_by_label("Answer, with the return code in front: 00 01 00 00").is_some()
    });
}

#[test]
fn the_telegrams_and_their_fields_are_in_sight_below_a_device() {
    let mut harness = expert_monitor([secured_key_write(&TOOL_KEY, 1), key_write_on_rf()]);
    open_page(&mut harness, Page::Device);
    harness.run_steps(3);
    click_entry(&mut harness, "1");

    let device = harness.get_by_role_and_label(Role::TextInput, "Device address").rect();
    let entries: Vec<_> = harness.query_all_by_role(Role::Row).map(|row| row.rect()).collect();
    let fields = field(&harness, "Link layer").rect();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|entry| device.bottom() < entry.top() && entry.bottom() < fields.top()));

    // Nor can their pane be pushed out: drag the line above it down to the end
    // of the window.
    let head = |harness: &Harness<'_, App>| {
        harness.get_by_role_and_label(Role::Button, &(texts().view_named)(texts().monitor)).rect()
    };
    let before = head(&harness);
    let edge = egui::pos2(before.center().x, before.top() - 2.0);
    let far_down = egui::pos2(edge.x, 5000.0);
    let drag = |harness: &mut Harness<'_, App>, from: egui::Pos2, to: egui::Pos2| {
        harness.drag_at(from);
        harness.run_steps(2);
        harness.hover_at(to);
        harness.run_steps(3);
        harness.drop_at(to);
        harness.run_steps(3);
    };
    drag(&mut harness, edge, far_down);
    let moved = head(&harness);
    assert!(moved.top() > before.top() + 50.0, "the edge was dragged");
    assert!(moved.bottom() < harness.ctx.content_rect().bottom());
    drag(&mut harness, egui::pos2(edge.x, moved.top() - 2.0), edge);
    assert_eq!(harness.query_all_by_role(Role::Row).count(), 2);

    // The window can be lower the next time.
    let window = harness.ctx.content_rect().size();
    harness.set_size(egui::vec2(window.x, window.y - 250.0));
    harness.run_steps(3);
    let bottom = harness.ctx.content_rect().bottom();
    assert!(harness.query_all_by_role(Role::Row).any(|row| row.rect().bottom() < bottom));
    // The first of the fields, as there is no room for all.
    assert!(harness.query_by_label_contains("Message code").is_some_and(|it| it.rect().bottom() < bottom));
}

/// How many panes show the view `name`.
fn views(harness: &Harness<'_, App>, name: &str) -> usize {
    let name = (texts().view_named)(name);

    harness.query_all_by_role(Role::Button).filter(|it| it.accesskit_node().label().as_ref() == Some(&name)).count()
}

fn press_first(harness: &mut Harness<'_, App>, name: &str) {
    harness.query_all_by_role_and_label(Role::Button, name).next().expect("a pane has it").click();
    harness.run_steps(3);
}

/// Have the first pane that shows `from` show `to`.
fn switch_view(harness: &mut Harness<'_, App>, from: &str, to: &str) {
    press_first(harness, &(texts().view_named)(from));
    harness.get_all_by_label_contains(to).last().expect("the menu is open").click();
    harness.run_steps(5);
}

fn open_page(harness: &mut Harness<'_, App>, page: Page) {
    harness.state_mut().open_monitor_page(page);
    harness.run_steps(3);
}

#[test]
fn the_panes_of_the_monitor_are_split_and_closed() {
    let (monitor_view, device, keyring) = (texts().monitor, texts().inspect, texts().keyring_pane);
    let mut harness = monitor(Theme::Light, [secured_key_write(&TOOL_KEY, 1)]);
    press_first(&mut harness, texts().split_pane_beside);
    assert_eq!(views(&harness, monitor_view), 2);
    assert_eq!(harness.query_all_by_role(Role::Row).count(), 2, "each pane has the telegram");

    // Without the expert mode there is no device to choose.
    press_first(&mut harness, &(texts().view_named)(monitor_view));
    assert_eq!(harness.query_all_by_label_contains(device).count(), 0);
    harness.key_press(Key::Escape);
    harness.run_steps(3);

    // There is one page of each kind, which no other pane offers.
    set_expert_mode(true);
    harness.run_steps(3);
    switch_view(&mut harness, monitor_view, device);
    assert_eq!((views(&harness, monitor_view), views(&harness, device)), (1, 1));
    press_first(&mut harness, texts().split_pane_below);
    assert_eq!((views(&harness, monitor_view), views(&harness, device)), (2, 1), "a split has telegrams");
    switch_view(&mut harness, monitor_view, keyring);
    assert_eq!([monitor_view, device, keyring].map(|name| views(&harness, name)), [1, 1, 1]);

    // The keys stay without the expert mode.
    set_expert_mode(false);
    harness.run_steps(3);
    assert_eq!([monitor_view, device, keyring].map(|name| views(&harness, name)), [1, 0, 1]);
    press_first(&mut harness, texts().close_pane);
    assert_eq!(views(&harness, monitor_view) + views(&harness, keyring), 1);
}

/// The way from the project to a device stays in the project, and has what it
/// needs of the connection with it.
#[test]
fn the_pages_of_the_monitor_are_views_of_a_project() {
    let (device, keyring) = (texts().inspect, texts().keyring_pane);
    let (_project, mut harness) = house_with_masks();
    look_into_actuator(&mut harness);
    assert_eq!((views(&harness, texts().buildings), views(&harness, device)), (1, 1));
    harness.get_by_label_contains("Receiving");
    assert!(harness.query_by_label("Bus monitor").is_none(), "that is not for a device");

    // The keys go beside it, and the connection is there once.
    press_first(&mut harness, texts().split_pane_beside);
    switch_view(&mut harness, texts().topology, keyring);
    assert_eq!((views(&harness, device), views(&harness, keyring)), (1, 1));
    assert_eq!(harness.query_all_by_label_contains("Receiving").count(), 1);
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 Actuator"), 1);

    // Each tab is within reach, also where its title has no room.
    let end = harness.query_all_by_role_and_label(Role::Button, texts().close_pane).map(|it| it.rect().left());
    let end = end.fold(0.0, f32::max);
    for tab in [texts().properties, texts().memory, texts().ip_security] {
        assert!(harness.get_all_by_role_and_label(Role::Tab, tab).all(|it| it.rect().right() < end));
    }

    set_expert_mode(false);
    harness.run_steps(5);
    assert_eq!((views(&harness, device), views(&harness, keyring)), (0, 1));
}

/// It need not be in the list, and there need not be one.
#[test]
fn a_property_is_added_by_its_number_and_called() {
    let mut harness = device_page();
    enter(&mut harness, "Object", "0");
    enter(&mut harness, "ID", "242");
    press_button(&mut harness, &format!("{} Add", icons::ADD));
    wait_for_device(&mut harness);
    assert_eq!(device_rows(&harness, Role::Row, "Obj. 0 242"), 1);
    harness.get_by_label("The device does not describe this property. It can be a value or a function");

    // It has the focus.
    harness.event(egui::Event::Text("00".into()));
    harness.run_steps(3);
    assert!(!is_disabled(&harness, "Write"));
    press_button(&mut harness, "Call");
    wait_until(&mut harness, |harness| {
        harness.query_by_label("Answer, with the return code in front: 00 00 00").is_some()
    });

    // The other ones come with a scan, and this one stays.
    press_button(&mut harness, &format!("{} Scan", icons::SEARCH));
    wait_for_device(&mut harness);
    // Adding one opens its object, where it would be if it was listed.
    assert_eq!(device_rows(&harness, Role::Row, "PID_SERIAL_NUMBER"), 1);
    fold_object(&mut harness, 0);
    assert_eq!(device_rows(&harness, Role::Row, "Obj. 0 242"), 1);

    // One far down the list is scrolled to.
    for object in (1..5).rev() {
        fold_object(&mut harness, object);
    }
    enter(&mut harness, "ID", "0");
    press_button(&mut harness, &format!("{} Add", icons::ADD));
    wait_for_device(&mut harness);
    // The click into the field was in the middle of the number.
    assert_eq!(device_rows(&harness, Role::Row, "Obj. 0 2402"), 1);
}

#[test]
fn several_properties_or_a_whole_object_are_read_at_once() {
    let mut harness = device_page();
    press_button(&mut harness, &format!("{} Scan", icons::SEARCH));
    wait_for_device(&mut harness);
    fold_object(&mut harness, 0);
    fold_object(&mut harness, 1);
    let rows = |harness: &Harness<'_, App>, text: &str| device_rows(harness, Role::Row, text);
    let click = |harness: &mut Harness<'_, App>, text: &str, modifiers: Modifiers| {
        let has_text = |label: String| label.contains(text);
        let mut found = harness.query_all_by_role(Role::Row);
        let row = found.find(|row| row.accesskit_node().label().is_some_and(has_text)).expect("it is in sight");
        row.click_modifiers(modifiers);
        drop(found);
        harness.run_steps(3);
    };

    // The first object has 1, 11 and 14, and Shift takes what is between.
    click(&mut harness, "0 1 PID_OBJECT_TYPE", Modifiers::NONE);
    click(&mut harness, "PID_DEVICE_CONTROL", Modifiers::SHIFT);
    click(&mut harness, "PID_OBJECT_TYPE", Modifiers::COMMAND);
    assert!(is_disabled(&harness, "Write"), "only one can be changed at a time");
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    assert_eq!(rows(&harness, "3 2 1 1 00 FA 01 02 03 04"), 1);
    assert_eq!(rows(&harness, "PID_OBJECT_TYPE 4 PDT_UNSIGNED_INT 3 2 1 1"), 0, "it was taken out again");
    assert_eq!(rows(&harness, "Loaded"), 0);

    click(&mut harness, "1 1 AddressTable", Modifiers::NONE);
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    assert_eq!(rows(&harness, "Loaded"), 1);
    assert_eq!(rows(&harness, "0A 03 0A 04"), 1);
    assert_eq!(rows(&harness, "00 00 Device"), 0, "the other object is not read");
}

/// Ask for the octets from `start` to `end`. The first one can be typed over then.
fn read_octets(harness: &mut Harness<'_, App>, start: &str, end: &str) {
    enter(harness, "From address (hexadecimal)", start);
    enter(harness, "to", end);
    press_button(harness, "Read");
    wait_for_device(harness);
}

#[test]
fn octets_of_the_memory_are_typed_over_and_only_those_are_written() {
    let mut harness = device_page();
    harness.get_by_role_and_label(Role::Tab, "Memory").click();
    harness.run_steps(3);
    read_octets(&mut harness, "4000", "402F");
    let rows = |harness: &Harness<'_, App>, text: &str| device_rows(harness, Role::ListItem, text);
    assert_eq!(rows(&harness, "4020 20 21 22"), 1);
    assert_eq!(rows(&harness, "4030"), 0, "the last address is the end");
    assert!(is_disabled(&harness, "Write"));

    // The third octet stays, although it is typed again.
    harness.event(egui::Event::Text("EEFF02".into()));
    harness.key_press(Key::ArrowDown);
    harness.event(egui::Event::Text("AA".into()));
    harness.run_steps(3);
    assert_eq!(rows(&harness, "4000 EE FF 02 03"), 1);
    assert_eq!(rows(&harness, "4010 10 11 12 AA"), 1);
    for text in ["00 01", "EE FF", "13", "AA"] {
        harness.get_by_label(text);
    }

    press_button(&mut harness, "Write");
    wait_until(&mut harness, |harness| harness.query_by_label("AA").is_none());
    wait_for_device(&mut harness);
    assert!(is_disabled(&harness, "Write"), "all is written");
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    assert_eq!(rows(&harness, "4000 EE FF 02 03"), 1);
    assert_eq!(rows(&harness, "4010 10 11 12 AA"), 1);

    // What was typed can be taken back.
    harness.key_press(Key::ArrowUp);
    harness.key_press(Key::Home);
    harness.event(egui::Event::Text("77".into()));
    harness.run_steps(3);
    assert_eq!(rows(&harness, "4000 77 FF"), 1);
    press_button(&mut harness, "Discard changes");
    harness.run_steps(3);
    assert_eq!(rows(&harness, "4000 EE FF"), 1);

    // The same octets with another service, which has to be asked for them.
    harness.get_by_role_and_label(Role::ComboBox, "Service").click();
    harness.run_steps(3);
    harness.get_all_by_label("A_UserMemory").last().expect("the list is open").click();
    harness.run_steps(3);
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    assert_eq!(rows(&harness, "4000 EE FF 02 03"), 1);
}

/// The memory of the device begins at 4000h.
#[test]
fn octets_that_the_device_does_not_give_are_dashes_and_cannot_be_changed() {
    let mut harness = device_page();
    harness.get_by_role_and_label(Role::Tab, "Memory").click();
    harness.run_steps(3);
    read_octets(&mut harness, "3FFA", "4009");
    let rows = |harness: &Harness<'_, App>, text: &str| device_rows(harness, Role::ListItem, text);
    assert_eq!(rows(&harness, "3FFA -- -- -- -- -- -- 00 01 02 03 04 05 06 07 08 09"), 1);
    harness.get_by_label_contains("Some of it was not read");

    harness.event(egui::Event::Text("12".into()));
    harness.run_steps(3);
    assert_eq!(rows(&harness, "3FFA -- -- -- -- -- -- 00 01"), 1);
    assert!(is_disabled(&harness, "Write"));
}

#[test]
fn the_sequence_numbers_of_a_secured_device_are_synchronised_on_request() {
    let synchronize = format!("{} Synchronize selected", icons::RELOAD);

    // A keyring file has a key, and nowhere to keep numbers.
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = keyring(&directory);
    let mut harness = expert_monitor([]);
    open_page(&mut harness, Page::Keyring);
    harness.get_by_label(texts().keyring_empty);
    open_keyring(&mut harness, &file, "secret");
    open_page(&mut harness, Page::Device);
    enter(&mut harness, "Device address", "1.1.100");
    harness.get_by_label_contains("take the sequence numbers of a project");
    click_property(&mut harness, "1.1.100 ••••••••••••");
    assert!(is_disabled(&harness, &synchronize));

    let (project, mut harness) = monitor_with_keys();
    let key = EditableKey::DeviceToolKey("actuator".parse().expect("literal is an identifier"));
    harness.state_mut().editor_mut().replace_key(&key, &"11".repeat(16)).expect("the key can be stored");
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    open_page(&mut harness, Page::Keyring);
    assert!(is_disabled(&harness, &synchronize), "none is selected");

    click_property(&mut harness, "1.1.100 Actuator");
    press_button(&mut harness, &synchronize);
    wait_until(&mut harness, |harness| device_rows(harness, Role::Row, "synchronized") == 1);
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 Actuator"), 1);

    // What is stored is shown, a moment after it was written.
    let ours = format!("Our next number: {}", next_number(&project));
    wait_until(&mut harness, |harness| harness.query_by_label(&ours).is_some());
}

/// Somebody may look over the shoulder, and a screen reader is heard as well.
#[test]
fn keys_are_hidden_until_they_are_asked_for() {
    let key: String = TOOL_KEY.iter().map(|octet| format!("{octet:02X}")).collect();
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = keyring(&directory);
    let mut harness = monitor(Theme::Light, []);
    open_keyring(&mut harness, &file, "secret");
    open_page(&mut harness, Page::Keyring);
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 ••••••••••••"), 1);
    assert!(harness.query_by_label_contains(&key).is_none());

    press_button(&mut harness, &format!("{} {}", icons::REVEAL, texts().monitor_show_keys));
    assert_eq!(device_rows(&harness, Role::Row, &format!("1.1.100 {key}")), 1);
    press_button(&mut harness, &format!("{} {}", icons::HIDE, texts().monitor_hide_keys));
    assert!(harness.query_by_label_contains(&key).is_none());
}

#[test]
fn the_page_for_the_keys_lists_all_that_a_keyring_file_has() {
    let device = KeyringDevice::new(IndividualAddress([0x11, 100]))
        .with_tool_key(TOOL_KEY)
        .with_serial([0x00, 0xFA, 0x12, 0x34, 0x56, 0x78])
        .with_sequence_number(4711)
        .with_management_password("a password".into());
    let all = empty_keyring()
        .with_backbone(KeyringBackbone::new(None, None).with_key([0xAB; 16]))
        .with_group_keys([(0x0A03, [0xCD; 16])].into())
        .with_devices(vec![device]);
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let file = write_keyring(&directory, all);

    let mut harness = monitor(Theme::Light, []);
    open_keyring(&mut harness, &file, "secret");
    open_page(&mut harness, Page::Keyring);
    // The file has the last number that was seen.
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 00FA12345678 •••••••••••• 4712"), 1);

    let list = directory.path().join("list.csv");
    let written = |harness: &mut Harness<'_, App>| {
        harness.state_mut().monitor_mut().save_keys(&list);

        fs::read_to_string(&list).expect("it was written")
    };

    press_tab(&mut harness, texts().group_addresses);
    assert_eq!(device_rows(&harness, Role::Row, "1/2/3 Yes ••••••••••••"), 1);
    let group_key = "CD".repeat(16);
    assert_eq!(written(&mut harness), format!("Address,Name,Secured,Key,State\n1/2/3,,Yes,{group_key},\n"));

    // Nothing says a password but the button that shows it.
    press_tab(&mut harness, texts().ip_security);
    assert_eq!(device_rows(&harness, Role::Row, "Backbone key ••••••••••••"), 1);
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 Commissioning password ••••••••••••"), 1);
    press_button(&mut harness, &format!("{} {}", icons::REVEAL, texts().monitor_show_keys));
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 Commissioning password a password"), 1);
    assert!(written(&mut harness).contains("\n1.1.100,,Commissioning password,a password\n"));
}

/// The project does it, but stays where it is.
#[test]
fn the_keys_of_a_project_are_exported_and_imported_from_their_page() {
    let (project, mut harness) = monitor_with_two_keys();
    let file = project.path.with_file_name("house.knxkeys");

    harness.state_mut().workspace_mut().choose_keyring(KeyringUse::Export, file.clone());
    harness.run_steps(3);
    type_property(&mut harness, "Password", "secret");
    press_button(&mut harness, "Export");
    harness.get_by_label_contains("Keys exported to");
    assert!(file.exists());

    harness.state_mut().workspace_mut().choose_keyring(KeyringUse::Import, file);
    harness.run_steps(3);
    type_property(&mut harness, "Password", "secret");
    harness.key_press(Key::Enter);
    harness.run_steps(3);
    harness.get_by_label_contains("Keyring imported");
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 Actuator"), 1, "the page is still there");
}

/// The keys go with the project as it is on disk.
#[test]
fn the_keys_of_a_project_with_unsaved_edits_are_not_exported() {
    let (_project, mut harness) = monitor_with_two_keys();
    harness.state_mut().editor_mut().set_language(Some("de-DE")).expect("the language can be set");
    harness.run_steps(3);
    open_export_menu(&mut harness);
    press_button(&mut harness, texts().keyring);
    harness.get_by_label("The project must be saved first.");

    // Without a project there is nothing to export.
    let mut harness = monitor(Theme::Light, []);
    open_page(&mut harness, Page::Keyring);
    open_export_menu(&mut harness);
    assert!(is_disabled(&harness, texts().keyring));
    assert!(is_disabled(&harness, texts().keyring_as_csv), "there is no key either");
}

fn open_export_menu(harness: &mut Harness<'_, App>) {
    press_button(harness, &format!("{} Export  {}", icons::EXPORT, icons::COLLAPSE));
}

/// Each row has to stand for itself in a spreadsheet, also one of a replaced
/// key.
#[test]
fn the_list_of_keys_is_written_for_a_spreadsheet() {
    let (project, mut harness) = monitor_with_two_keys();
    let key = EditableKey::DeviceToolKey("actuator".parse().expect("literal is an identifier"));
    harness.state_mut().editor_mut().replace_key(&key, &"33".repeat(16)).expect("the key can be stored");
    harness.run_steps(5);
    open_export_menu(&mut harness);
    assert!(!is_disabled(&harness, texts().keyring_as_csv));

    let file = project.path.with_file_name("keys.csv");
    harness.state_mut().monitor_mut().save_keys(&file);
    harness.run_steps(3);
    harness.get_by_label_contains("Keys exported to");

    let written = fs::read_to_string(&file).expect("it was written");
    let [button, new, old] = ["22", "33", "11"].map(|octet| octet.repeat(16));
    let expected = format!(
        "Address,Name,Serial number,Tool key,FDSK,Next number,State\n\
         1.1.9,Hall button,,{button},,,\n\
         1.1.100,Actuator,,{new},,,\n\
         1.1.100,Actuator,,{old},,,replaced\n"
    );
    assert_eq!(written, expected);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::metadata(&file).expect("it is there").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "nobody else reads it");
    }
}

/// The old key is needed for a device that was not programmed since.
#[test]
fn a_replaced_key_has_a_row_of_its_own() {
    let (_project, mut harness) = monitor_with_two_keys();
    let key = EditableKey::DeviceToolKey("actuator".parse().expect("literal is an identifier"));
    harness.state_mut().editor_mut().replace_key(&key, &"33".repeat(16)).expect("the key can be stored");
    harness.run_steps(5);

    press_button(&mut harness, &format!("{} {}", icons::REVEAL, texts().monitor_show_keys));
    assert_eq!(device_rows(&harness, Role::Row, &format!("{} {}", texts().key_replaced, "11".repeat(16))), 1);
    let present = device_rows(&harness, Role::Row, &"33".repeat(16));
    assert_eq!((present, device_rows(&harness, Role::Row, "1.1.100 Actuator")), (1, 1));
}

/// A write to a device is not for everybody, and nothing asks a device without
/// a connection.
#[test]
fn the_page_for_a_device_needs_the_expert_mode_and_a_connection() {
    let mut harness = monitor(Theme::Light, []);
    open_page(&mut harness, Page::Device);
    assert_eq!(views(&harness, texts().inspect), 0);

    set_expert_mode(true);
    harness.run_steps(3);
    open_page(&mut harness, Page::Device);
    enter(&mut harness, "Device address", "1.1.5");
    harness.get_by_label("Start the monitor for telegrams to ask a device");
    let scan = format!("{} Scan", icons::SEARCH);
    let scan = harness.get_by_role_and_label(Role::Button, &scan);
    assert!(scan.accesskit_node().is_disabled());
}

// ================================================================================
// The device as a whole
// ================================================================================

/// Where a System B device has its tables for addresses and associations.
const SYSTEM_B: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Version="1"><MaskVersions>
      <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB"><HawkConfigurationData><Resources>
        <Resource Name="GroupAddressTablePtr" Access="remote">
          <Location AddressSpace="SystemProperty" InterfaceObjectRef="1" PropertyID="7" StartAddress="0" />
          <ResourceType Length="4" Flavour="Ptr_StandardMemory" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAddressTable" Access="remote">
          <Location AddressSpace="RelativeMemory" InterfaceObjectRef="1" PropertyID="7" StartAddress="0" />
          <ResourceType Length="2" Flavour="AddressTable_SystemB" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAssociationTablePtr" Access="remote">
          <Location AddressSpace="SystemProperty" InterfaceObjectRef="2" PropertyID="7" StartAddress="0" />
          <ResourceType Length="4" Flavour="Ptr_StandardMemory" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAssociationTable" Access="remote">
          <Location AddressSpace="RelativeMemory" InterfaceObjectRef="2" PropertyID="7" StartAddress="0" />
          <ResourceType Length="2" Flavour="AssociationTable_SystemB" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
      </Resources></HawkConfigurationData></MaskVersion>
    </MaskVersions></MasterData></KNX>"#;

#[test]
fn devices_are_searched_by_address_programming_mode_and_serial_number() {
    let (_project, mut harness) = house_with_masks();
    look_into_actuator(&mut harness);
    press_tab(&mut harness, "Search");
    let rows = |harness: &Harness<'_, App>, text: &str| device_rows(harness, Role::Row, text);

    // The line is that of the device that was open.
    press_button(&mut harness, &format!("{} Scan addresses", icons::SEARCH));
    wait_for_device(&mut harness);
    harness.get_by_label("256 of 256 addresses asked");
    assert_eq!(rows(&harness, "1.1.5 07B0"), 1);
    assert_eq!(rows(&harness, "1.1.100 Actuator 0705"), 1);
    assert_eq!(rows(&harness, "1.1.101 answers, but does not give its mask"), 1);
    assert_eq!(rows(&harness, "1.1.9 Hall button does not answer"), 1);

    // This one goes on, and shows what it has.
    press_button(&mut harness, "In programming mode");
    wait_until(&mut harness, |harness| rows(harness, "15.15.255") == 2);
    assert_eq!(rows(&harness, "15.15.255 00FA09090901 in programming mode, several"), 1);
    harness.get_by_label("Searching …");
    assert!(is_disabled(&harness, "Scan addresses"));
    press_button(&mut harness, "End request");
    wait_until(&mut harness, |harness| harness.query_by_label("Stopped").is_some());

    enter(&mut harness, "Serial number", "00FA01020305");
    press_button(&mut harness, "Find");
    wait_for_device(&mut harness);
    assert_eq!(rows(&harness, "1.1.100 Actuator 0705 00FA01020305"), 1);

    // A device can be opened during a search, which ends it.
    press_button(&mut harness, "In programming mode");
    wait_until(&mut harness, |harness| harness.query_by_label("Searching …").is_some());
    click_property(&mut harness, "1.1.5 07B0");
    wait_until(&mut harness, |harness| harness.query_by_label("Searching …").is_none());
    harness.run_steps(3);
    let address = harness.get_by_role_and_label(Role::TextInput, "Device address");
    assert_eq!(address.accesskit_node().value().as_deref(), Some("1.1.5"));
    harness.get_by_label_contains("asks the device what it is");
}

#[test]
fn a_serial_number_that_nobody_has_is_said_to_be_missing() {
    let mut harness = device_page();
    press_tab(&mut harness, "Search");
    assert!(is_disabled(&harness, "Find"));
    enter(&mut harness, "Serial number", "FFFFFFFFFFFF");
    press_button(&mut harness, "Find");
    wait_for_device(&mut harness);
    harness.get_by_label("No device has the serial number FFFFFFFFFFFF.");
}

#[test]
fn the_overview_says_what_a_device_is_and_switches_its_programming_mode() {
    let mut harness = device_page();
    press_tab(&mut harness, "Overview");
    harness.get_by_label_contains("asks the device what it is");
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    harness.get_by_label("Serial number");
    harness.get_by_label("00FA01020304");
    harness.get_by_label("1 AddressTable");
    assert!(harness.query_by_label("Order information").is_none(), "the device has none");

    press_button(&mut harness, "Programming mode on");
    wait_until(&mut harness, |harness| harness.query_by_label_contains("Programming mode off").is_some());
    harness.get_by_label("On");
    press_button(&mut harness, "Programming mode off");
    wait_until(&mut harness, |harness| harness.query_by_label_contains("Programming mode on").is_some());
}

#[test]
fn a_master_reset_names_what_is_lost_before_it_is_sent() {
    let mut harness = device_page();
    press_tab(&mut harness, "Overview");
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    press_button(&mut harness, "Master reset …");
    assert!(harness.query_by_label_contains("for good").is_none(), "nothing is erased by the first choice");
    harness.get_by_role_and_label(Role::ComboBox, "Erase").click();
    harness.run_steps(3);
    harness.get_all_by_label("Parameters").last().expect("the list is open").click();
    harness.run_steps(3);
    harness.get_by_label_contains("for good");
    assert!(harness.query_by_label_contains("delivered with").is_none(), "the key stays");

    enter(&mut harness, "Channel (0: all)", "300");
    assert!(is_disabled(&harness, "Master reset"));
    // The click into the field was at its end or in the middle.
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.event(egui::Event::Text("0".into()));
    harness.run_steps(3);
    press_button(&mut harness, "Master reset");
    wait_for_device(&mut harness);
    harness.get_by_label("The device needs up to 5 s to restart");
    assert!(harness.query_by_label_contains("for good").is_none(), "it asks again the next time");
}

fn type_access_key(harness: &mut Harness<'_, App>, key: &str) {
    harness.get_by_role_and_label(Role::PasswordInput, texts().access_key).focus();
    harness.run_steps(3);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.key_press(Key::Backspace);
    harness.event(egui::Event::Text(key.into()));
    harness.run_steps(3);
}

/// The stand-in is locked with `11223344`, and grants level 1 to anybody.
#[test]
fn a_device_is_asked_for_access_and_given_another_key() {
    let mut harness = device_page();
    press_tab(&mut harness, "Overview");
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    assert!(harness.query_by_label("Access level").is_none(), "there was no key to ask with");

    type_access_key(&mut harness, "1122");
    assert!(is_disabled(&harness, "Read"), "that is no key");
    let read_with = |harness: &mut Harness<'_, App>, key: &str, level: &str| {
        type_access_key(harness, key);
        press_button(harness, "Read");
        wait_for_device(harness);
        harness.get_by_label("Access level");
        harness.get_by_label(level);
    };
    read_with(&mut harness, "99999999", "1");

    let open_form = |harness: &mut Harness<'_, App>| press_button(harness, &format!("{} BCU keys …", icons::KEY));
    let set = format!("{} Set", icons::KEY);
    open_form(&mut harness);
    harness.get_by_label_contains("can no longer program");
    assert!(is_disabled(&harness, &set));
    enter(&mut harness, "New BCU key", "55667788");
    press_button(&mut harness, &set);
    wait_until(&mut harness, |harness| harness.query_by_label_contains("Failed").is_some());

    read_with(&mut harness, "11223344", "0 (full access)");
    open_form(&mut harness);
    enter(&mut harness, "New BCU key", "55667788");
    press_button(&mut harness, &set);
    wait_for_device(&mut harness);
    assert!(harness.query_by_label_contains("can no longer program").is_none(), "it asks again the next time");

    // The new key is in the field by now.
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    harness.get_by_label("0 (full access)");
    read_with(&mut harness, "11223344", "1");

    read_with(&mut harness, "55667788", "0 (full access)");
    open_form(&mut harness);
    press_button(&mut harness, &format!("{} Remove", icons::DELETE));
    wait_for_device(&mut harness);
    read_with(&mut harness, "FFFFFFFF", "0 (full access)");
}

#[test]
fn a_channel_of_the_converter_is_read() {
    let mut harness = device_page();
    press_tab(&mut harness, "Overview");
    press_button(&mut harness, &format!("{} A/D converter …", icons::MEASURE));
    let read = format!("{} Read channel", icons::MEASURE);
    press_button(&mut harness, &read);
    wait_for_device(&mut harness);
    harness.get_by_label("Channel 1: sum 1520, mean 190.0");

    let channel = texts().inspect_analog_channel;
    type_property(&mut harness, channel, "4");
    press_button(&mut harness, &read);
    wait_for_device(&mut harness);
    harness.get_by_label("Channel 4: sum 976, mean 122.0 · PEI type 10");

    type_property(&mut harness, channel, "64");
    assert!(is_disabled(&harness, &read), "there is no room for that");
    type_property(&mut harness, channel, "9");
    press_button(&mut harness, &read);
    wait_until(&mut harness, |harness| harness.query_by_label_contains("Failed").is_some());
    assert!(harness.query_by_label_contains("mean").is_none(), "that was another channel");
}

/// What the project programs a device with is what it is looked into with.
#[test]
fn the_access_keys_of_the_project_are_listed_and_used() {
    let (project, mut harness) = monitor_with_two_keys();
    let device = "actuator".parse().expect("literal is an identifier");
    let editor = harness.state_mut().editor_mut();
    editor.replace_key(&EditableKey::AccessKey(None), "99999999").expect("the key can be stored");
    editor.replace_key(&EditableKey::AccessKey(Some(device)), "11223344").expect("the key can be stored");
    harness.run_steps(5);

    press_tab(&mut harness, texts().access_keys);
    assert_eq!(device_rows(&harness, Role::Row, "All other devices ••••••••••••"), 1);
    assert_eq!(device_rows(&harness, Role::Row, "1.1.100 Actuator ••••••••••••"), 1);
    let file = project.path.with_file_name("keys.csv");
    harness.state_mut().monitor_mut().save_keys(&file);
    let written = fs::read_to_string(&file).expect("it was written");
    assert_eq!(written, "Device,Name,Key\n,All other devices,99999999\n1.1.100,Actuator,11223344\n");

    open_page(&mut harness, Page::Device);
    press_tab(&mut harness, "Overview");
    for (address, level) in [("1.1.100", "0 (full access)"), ("1.1.9", "1")] {
        harness.get_by_role_and_label(Role::TextInput, "Device address").focus();
        harness.run_steps(3);
        type_value(&mut harness, address);
        press_button(&mut harness, "Read");
        wait_for_device(&mut harness);
        harness.get_by_label(level);
    }
}

/// A window on the house, whose products say where devices have their tables,
/// with the interface `line` chosen for it.
fn house_with_masks<'a>() -> (Project, Harness<'a, App>) {
    let project = house(0);
    let line = server("Line", false);
    let mut harness = window_after(Theme::Light, Some(&project), |app| open_product_with(app, DIMMER, SYSTEM_B));
    harness.state_mut().monitor_mut().open_nothing();
    set_expert_mode(true);
    harness.state_mut().interfaces_mut().take(vec![line.clone()]);
    let selection = InterfaceSelection::Pinned(PinnedInterface::of(&line).expect("it can be kept"));
    harness.state_mut().session_mut().use_interface(selection).expect("the interface is there");
    harness.run();

    (project, harness)
}

/// Choose the entry for it in the menu of the actuator, and wait for the
/// interface that this starts to listen to.
fn look_into_actuator(harness: &mut Harness<'_, App>) {
    let pos = start_of(harness, Role::Row, "1.1.100 Actuator");
    harness.hover_at(pos);
    for pressed in [true, false] {
        let button = egui::PointerButton::Secondary;
        harness.event(egui::Event::PointerButton { pos, button, pressed, modifiers: Modifiers::NONE });
    }
    harness.run_steps(3);
    harness.get_by_label_contains("Look into the device").click();
    harness.run_steps(5);
    wait_until(harness, |harness| !is_disabled(harness, "Read"));
}

#[test]
fn a_device_of_the_project_is_looked_into_which_starts_the_monitor() {
    let (_project, mut harness) = house_with_masks();
    look_into_actuator(&mut harness);
    let address = harness.get_by_role_and_label(Role::TextInput, "Device address");
    assert_eq!(address.accesskit_node().value().as_deref(), Some("1.1.100"));
    assert!(!address.accesskit_node().is_disabled());
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    harness.get_by_label("00FA01020304");
}

/// They are not strays that the device does not list: nobody asked it yet.
#[test]
fn what_the_overview_read_is_under_its_object_before_a_scan() {
    let mut harness = device_page();
    press_tab(&mut harness, "Overview");
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    press_tab(&mut harness, "Properties");
    assert_eq!(device_rows(&harness, Role::Row, texts().inspect_by_number), 0);
    assert!(device_rows(&harness, Role::Row, texts().inspect_not_all) > 1, "each object says so");

    fold_object(&mut harness, 0);
    assert_eq!(device_rows(&harness, Role::Row, "PID_SERIAL_NUMBER"), 1);
    assert_eq!(device_rows(&harness, Role::Row, "Obj. 0"), 0, "that can be seen");

    press_button(&mut harness, &format!("{} Scan", icons::SEARCH));
    wait_until(&mut harness, |harness| device_rows(harness, Role::Row, texts().inspect_not_all) == 0);
    wait_for_device(&mut harness);
    if device_rows(&harness, Role::Row, "PID_SERIAL_NUMBER") == 0 {
        fold_object(&mut harness, 0);
    }
    assert_eq!(device_rows(&harness, Role::Row, "PID_SERIAL_NUMBER"), 1, "it is not there twice");
    assert_eq!(device_rows(&harness, Role::Row, texts().inspect_by_number), 0);
}

#[test]
fn the_tables_of_a_device_are_found_and_marked_in_its_memory() {
    let find = format!("{} Find tables", icons::SEARCH);
    // Nothing says where they are without a project.
    let mut harness = device_page();
    press_tab(&mut harness, "Memory");
    assert!(is_disabled(&harness, &find));

    let (_project, mut harness) = house_with_masks();
    look_into_actuator(&mut harness);
    press_tab(&mut harness, "Memory");
    press_button(&mut harness, &find);
    wait_for_device(&mut harness);

    press_button(&mut harness, "Address table 4080–4085");
    assert_eq!(device_rows(&harness, Role::ListItem, "4080 00 02 08 01 08 02"), 1);
    harness.get_by_label("Address table: 2 entries");
    for _ in 0..2 {
        harness.key_press(Key::ArrowRight);
    }
    harness.run_steps(3);
    harness.get_by_label("Address table: 1/0/1 Kitchen light");

    press_button(&mut harness, "Association table 40A0–40A5");
    for _ in 0..4 {
        harness.key_press(Key::ArrowRight);
    }
    harness.run_steps(3);
    harness.get_by_label(&format!("Association table: 1/0/2 Hall light {} Object 3", icons::FORWARD));
}

/// What was read before is not what it holds after that.
#[test]
fn a_write_by_hand_forgets_what_a_comparison_found() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    let actuator = "actuator".parse().expect("literal is an identifier");
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Compare with project");
    bus.finish("not shown", differing_dimmer());
    harness.run_steps(20);
    assert!(harness.state_mut().session_mut().reading(&actuator).is_some());

    set_expert_mode(true);
    harness.state_mut().monitor_mut().listen_to(server("Line", false), CaptureMode::Telegrams);
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    open_page(&mut harness, Page::Device);
    enter(&mut harness, "Device address", "1.1.100");
    press_tab(&mut harness, "Memory");
    wait_until(&mut harness, |harness| harness.query_by_label_contains("Receiving").is_some());
    read_octets(&mut harness, "4000", "400F");
    assert!(harness.state_mut().session_mut().reading(&actuator).is_some(), "reading changes nothing");

    harness.event(egui::Event::Text("EE".into()));
    harness.run_steps(3);
    press_button(&mut harness, "Write");
    wait_for_device(&mut harness);
    assert!(harness.state_mut().session_mut().reading(&actuator).is_none());
}

/// The page for the keys, with two devices of the project that have one.
fn monitor_with_two_keys<'a>() -> (Project, Harness<'a, App>) {
    let (project, mut harness) = monitor_with_keys();
    let editor = harness.state_mut().editor_mut();
    for (device, key) in [("actuator", "11"), ("hall_button", "22")] {
        let key_of = EditableKey::DeviceToolKey(device.parse().expect("literal is an identifier"));
        editor.replace_key(&key_of, &key.repeat(16)).expect("the key can be stored");
    }
    set_expert_mode(true);
    harness.get_by_role_and_label(Role::Tab, "Monitor").click();
    harness.run_steps(5);
    open_page(&mut harness, Page::Keyring);

    (project, harness)
}

#[test]
fn the_numbers_of_all_secured_devices_are_synchronized_one_after_the_other() {
    let (_project, mut harness) = monitor_with_two_keys();

    // It does not take a device that is selected.
    press_button(&mut harness, &format!("{} Synchronize all", icons::RELOAD));
    wait_until(&mut harness, |harness| harness.query_by_label("2 of 2 synchronized").is_some());
    harness.run_steps(3);
    assert_eq!(device_rows(&harness, Role::Row, "synchronized"), 2, "each has its result");
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_page_for_a_device_can_be_drawn() {
    let mut harness = expert_monitor((1..9).map(|sequence| secured_key_write(&TOOL_KEY, sequence)));
    click_entry(&mut harness, "3");
    open_page(&mut harness, Page::Device);
    enter(&mut harness, "Device address", "1.1.5");
    press_button(&mut harness, &format!("{} Scan", icons::SEARCH));
    wait_for_device(&mut harness);
    press_button(&mut harness, "Read all");
    wait_for_device(&mut harness);
    fold_object(&mut harness, 0);
    fold_object(&mut harness, 1);
    click_property(&mut harness, "PID_TABLE");
    type_value(&mut harness, "0A 03 0B 01");
    save_picture(&mut harness, "device-properties");
    enter(&mut harness, "Object", "0");
    enter(&mut harness, "ID", "242");
    press_button(&mut harness, &format!("{} Add", icons::ADD));
    wait_for_device(&mut harness);
    harness.event(egui::Event::Text("00".into()));
    harness.run_steps(3);
    press_button(&mut harness, "Call");
    wait_for_device(&mut harness);
    save_picture(&mut harness, "device-by-number");

    harness.get_by_role_and_label(Role::Tab, "Memory").click();
    harness.run_steps(3);
    read_octets(&mut harness, "3FF0", "4060");
    harness.key_press(Key::ArrowDown);
    harness.event(egui::Event::Text("EEFF".into()));
    harness.run_steps(3);
    save_picture(&mut harness, "device-memory");

    let (_project, mut harness) = house_with_masks();
    look_into_actuator(&mut harness);
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    press_button(&mut harness, "Master reset …");
    harness.get_by_role_and_label(Role::ComboBox, "Erase").click();
    harness.run_steps(3);
    harness.get_all_by_label("Parameters").last().expect("the list is open").click();
    harness.run_steps(3);
    save_picture(&mut harness, "device-overview");
    press_button(&mut harness, "Master reset …");
    type_access_key(&mut harness, "11223344");
    press_button(&mut harness, "Read");
    wait_for_device(&mut harness);
    press_button(&mut harness, &format!("{} BCU keys …", icons::KEY));
    save_picture(&mut harness, "device-access-key");
    press_button(&mut harness, &format!("{} BCU keys …", icons::KEY));
    press_button(&mut harness, &format!("{} A/D converter …", icons::MEASURE));
    press_button(&mut harness, &format!("{} Read channel", icons::MEASURE));
    wait_for_device(&mut harness);
    save_picture(&mut harness, "device-converter");
    press_tab(&mut harness, "Properties");
    fold_object(&mut harness, 0);
    save_picture(&mut harness, "device-before-a-scan");
    press_tab(&mut harness, "Search");
    press_button(&mut harness, &format!("{} Scan addresses", icons::SEARCH));
    wait_for_device(&mut harness);
    press_button(&mut harness, "In programming mode");
    wait_until(&mut harness, |harness| device_rows(harness, Role::Row, "15.15.255") == 2);
    save_picture(&mut harness, "device-search");
    press_button(&mut harness, "End request");
    wait_until(&mut harness, |harness| harness.query_by_label("Stopped").is_some());
    press_tab(&mut harness, "Memory");
    press_button(&mut harness, &format!("{} Find tables", icons::SEARCH));
    wait_for_device(&mut harness);
    read_octets(&mut harness, "4070", "40CF");
    for _ in 0..18 {
        harness.key_press(Key::ArrowRight);
    }
    harness.run_steps(3);
    save_picture(&mut harness, "device-tables");
    press_tab(&mut harness, "Overview");
    harness.state_mut().workspace_mut().open_page(Page::Keyring);
    harness.run_steps(3);
    save_picture(&mut harness, "project-pages");

    let (_project, mut harness) = monitor_with_two_keys();
    press_button(&mut harness, &format!("{} Synchronize all", icons::RELOAD));
    wait_until(&mut harness, |harness| harness.query_by_label("2 of 2 synchronized").is_some());
    click_property(&mut harness, "1.1.100 Actuator");
    assert!(!is_disabled(&harness, &format!("{} Synchronize selected", icons::RELOAD)));
    save_picture(&mut harness, "keyring");
    open_export_menu(&mut harness);
    save_picture(&mut harness, "keyring-export");
    harness.key_press(Key::Escape);
    let editor = harness.state_mut().editor_mut();
    editor.replace_key(&EditableKey::AccessKey(None), "99999999").expect("the key can be stored");
    harness.run_steps(5);
    press_tab(&mut harness, texts().access_keys);
    save_picture(&mut harness, "keyring-access-keys");
}

fn save_picture(harness: &mut Harness<'_, App>, name: &str) {
    let picture = harness.render().expect("the adapter draws");

    if let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) {
        picture.save(directory.join(format!("{name}.png"))).expect("the directory can be written to");
    }
}
