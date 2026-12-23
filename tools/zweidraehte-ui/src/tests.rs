//! The whole window without a screen: a project is opened, looked at and left
//! in both themes, and drawn into a picture.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use eframe::Storage;
use eframe::egui::accesskit::{Role, Toggled};
use eframe::egui::{self, Key, Modifiers, Theme};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use tempfile::TempDir;

use crate::app::App;
use crate::language::{Language, language, set_language, texts};
use crate::theme::{COLOURS, DEFAULT_COLOUR, Palette, install};

/// Two rooms on one floor, two lines, and nets of which one is secured.
const HOUSE: &str = r#"
group_range 1 "Lights"
group_range 1/0 "Switching"

ga kitchen_light = 1/0/1
net kitchen_light : 1.001 { name "Kitchen light" security authentication_confidentiality }
ga hall_light = 1/0/2
net hall_light : 1.001 { name "Hall light" security automatic }
ga blind = 2/1/10
net blind { name "Blind" security automatic }

space building house {
    name "House"
    space floor ground_floor {
        name "Ground floor"
        space room kitchen { name "Kitchen" }
        space room hall { name "Hall" }
    }
}
"#;

fn device(id: &str, address: &str, body: &str) -> String {
    let package = "a".repeat(64);

    format!(
        "device {id} {{ product package:\"sha256:{package}\" catalog_item \"item\" address {address} \
         data_secure disabled {body} }}\n"
    )
}

/// A project file in a directory of its own.
struct Project {
    _directory: TempDir,
    path: PathBuf,
}

/// The house with its devices, and `more_devices` after them.
fn house(more_devices: usize) -> Project {
    let mut topology = String::from("area 1 house {\nline 1 ground_floor { medium tp1\n");
    topology +=
        &device("kitchen_button", "1.1.10", "name \"Kitchen button\" location kitchen object 0 { on kitchen_light }");
    topology += &device("hall_button", "1.1.9", "name \"Hall button\" location hall object 0 { on hall_light }");
    topology +=
        &device("actuator", "1.1.100", "name \"Actuator\" object 0 { on kitchen_light } object 1 { on hall_light }");
    topology += "}\nline 2 garden { medium tp1\n";

    for number in 0..more_devices {
        topology += &device(&format!("lamp_{number}"), &format!("1.2.{}", number + 1), "");
    }
    topology += "}\n}\n";

    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let path = directory.path().join("house.knx");
    fs::write(&path, format!("{HOUSE}{topology}")).expect("a new file can be written");

    Project { path: path.canonicalize().expect("the file was just written"), _directory: directory }
}

fn window<'a>(theme: Theme, project: Option<&Project>) -> Harness<'a, App> {
    // The harness makes the context, so the window is set up in its first
    // frame, as it is by the launcher.
    let context = egui::Context::default();
    let mut app = App::new(&context, None, Language::English);
    if let Some(project) = project {
        app.open(&project.path);
        assert_eq!(app.problem(), None);
    }

    let mut harness = Harness::builder()
        .with_size([1440.0, 900.0])
        .with_theme(theme)
        // Frames as long as on a screen, so two clicks are a double click.
        .with_step_dt(1.0 / 60.0)
        .with_max_steps(120)
        .with_context_setup(|context| install(context, DEFAULT_COLOUR))
        .build_ui_state(|ui: &mut egui::Ui, app: &mut App| app.show(ui), app);
    harness.run();

    harness
}

/// How many rows of a table are drawn, over all panes.
fn drawn_rows(harness: &Harness<'_, App>) -> usize {
    harness.query_all_by_role(Role::Row).count()
}

#[test]
fn a_project_opens_in_both_themes() {
    let project = house(0);

    for theme in [Theme::Light, Theme::Dark] {
        let harness = window(theme, Some(&project));

        assert_eq!(harness.ctx.theme(), theme);
        harness.get_by_role_and_label(Role::Tab, "house");
        harness.get_by_role_and_label(Role::TreeItem, "Ground floor");

        // Three devices in the upper pane and three nets in the lower one.
        assert_eq!(drawn_rows(&harness), 6, "{theme:?}");
    }
}

#[test]
fn the_tree_chooses_what_the_table_lists_and_back_returns() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "In no room").click();
    harness.run();
    harness.get_by_role_and_label(Role::Row, "1.1.100 Actuator");
    assert_eq!(drawn_rows(&harness), 4);

    harness.key_press_modifiers(Modifiers::ALT, Key::ArrowLeft);
    harness.run();
    assert_eq!(drawn_rows(&harness), 6);

    harness.get_by_role_and_label(Role::Button, "Forward").click();
    harness.run();
    assert_eq!(drawn_rows(&harness), 4);
}

/// Clicks near the start of a row. The middle of a wide one can be scrolled
/// out of its pane, below something else.
fn double_click_row(harness: &Harness<'_, App>, label: &str) {
    let start = harness.get_by_role_and_label(Role::Row, label).rect().left_center() + egui::vec2(100.0, 0.0);

    for _ in 0..2 {
        harness.drag_at(start);
        harness.drop_at(start);
    }
}

/// A net opened from a device shows up in the pane for group addresses, and
/// leaves the device where it is.
#[test]
fn opening_a_row_goes_to_the_pane_that_has_it() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    double_click_row(&harness, "1.1.100 Actuator");
    // Long enough for the next clicks not to count as the third and fourth.
    harness.run_steps(60);

    double_click_row(&harness, "1 1/0/2 Hall light Sending 1.001 1 bit");
    harness.run();

    let selected: Vec<String> = harness
        .query_all_by_role(Role::TreeItem)
        .filter(|node| node.accesskit_node().toggled() == Some(Toggled::True))
        .filter_map(|node| node.accesskit_node().label())
        .collect();
    assert_eq!(selected, ["1.1.100 Actuator", "1/0/2 Hall light"]);
}

#[test]
fn a_line_full_of_devices_draws_only_those_in_sight() {
    let project = house(250);
    let harness = window(Theme::Light, Some(&project));

    let rows = drawn_rows(&harness);
    assert!((10..40).contains(&rows), "{rows} rows drawn of 256");
}

#[test]
fn the_other_theme_can_be_chosen_by_hand() {
    let mut harness = window(Theme::Light, None);

    harness.get_by_role_and_label(Role::Tab, "Settings").click();
    harness.run();
    harness.get_by_label_contains("Dark").click();
    harness.run();

    assert_eq!(harness.ctx.theme(), Theme::Dark);
}

#[test]
fn a_file_that_is_no_project_is_reported_and_opens_no_tab() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let path = directory.path().join("notes.knx");
    fs::write(&path, "buy milk").expect("a new file can be written");

    let mut harness = window(Theme::Light, None);
    harness.state_mut().open(&path);
    harness.run();

    harness.get_by_label_contains("cannot be opened");
    assert!(harness.query_by_role_and_label(Role::Tab, "notes").is_none());
}

#[test]
fn closing_a_project_leads_home_where_it_can_be_opened_again() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::Button, "Close house").click();
    harness.run();
    assert!(harness.query_by_role_and_label(Role::Tab, "house").is_none());

    harness.get_by_role_and_label(Role::Button, "Open house").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "house");
}

/// Every pane has a menu for its view.
fn open_panes(harness: &Harness<'_, App>) -> usize {
    harness.query_all_by_label_contains("View: ").count()
}

#[test]
fn panes_split_again_and_again_and_close() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    assert_eq!(open_panes(&harness), 2);

    // The upper pane is split twice: to the right, and the new one below.
    for name in ["Split pane to the right", "Split pane below"] {
        let button =
            harness.get_all_by_role_and_label(Role::Button, name).nth(if name.ends_with("below") { 1 } else { 0 });
        button.expect("every pane has the button").click();
        harness.run();
    }
    assert_eq!(open_panes(&harness), 4);

    // The first split brought the view that was missing. With every view on
    // screen, the second one shows the same place twice.
    assert_eq!(harness.query_all_by_role_and_label(Role::Button, "View: Topology").count(), 2);

    harness.get_all_by_role_and_label(Role::Button, "Close pane").next().expect("there are four").click();
    harness.run();
    assert_eq!(open_panes(&harness), 3);

    harness.get_by_label_contains("Split view").click();
    harness.run();
    harness.get_by_label_contains("Keep only this pane").click();
    harness.run();
    assert_eq!(open_panes(&harness), 1);
    assert!(harness.query_by_role_and_label(Role::Button, "Close pane").is_none(), "the last pane stays");
}

/// What the program keeps between runs.
#[derive(Default)]
struct Memory(HashMap<String, String>);

impl Storage for Memory {
    fn get_string(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }

    fn set_string(&mut self, key: &str, value: String) {
        self.0.insert(key.into(), value);
    }

    fn remove_string(&mut self, key: &str) {
        self.0.remove(key);
    }

    fn flush(&mut self) {}
}

#[test]
fn a_chosen_colour_changes_both_themes_and_is_kept() {
    let mut harness = window(Theme::Light, None);
    harness.get_by_role_and_label(Role::Tab, "Settings").click();
    harness.run();
    harness.get_by_role_and_label(Role::RadioButton, "Violet").click();
    harness.run();

    let violet = COLOURS[3];
    for theme in [Theme::Light, Theme::Dark] {
        let accent = harness.ctx.style_of(theme).visuals.hyperlink_color;
        assert_eq!(accent, Palette::new(theme, violet).accent, "{theme:?}");
    }

    let mut storage = Memory::default();
    harness.state().save(&mut storage);

    let context = egui::Context::default();
    App::new(&context, Some(&storage), Language::English);
    assert_eq!(
        context.style_of(Theme::Dark).visuals.hyperlink_color,
        Palette::new(Theme::Dark, violet).accent,
        "the next start has it again"
    );
}

fn has_tree_item(harness: &Harness<'_, App>, label: &str) -> bool {
    harness.query_by_role_and_label(Role::TreeItem, label).is_some()
}

#[test]
fn everything_in_a_view_is_under_its_root_and_the_search_folders_are_beside_it() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "house").click();
    harness.run();
    harness.key_press(Key::ArrowLeft);
    harness.run();
    assert!(!has_tree_item(&harness, "House"));
    assert!(has_tree_item(&harness, "In no room"));

    harness.get_by_role_and_label(Role::TreeItem, "Group addresses").click();
    harness.run();
    harness.key_press(Key::ArrowLeft);
    harness.run();
    assert!(!has_tree_item(&harness, "1 Lights"));

    harness.get_by_role_and_label(Role::TreeItem, "Linked with nothing").click();
    harness.run();
    harness.get_by_role_and_label(Role::Row, "2/1/10 Blind 0");
}

/// Type `text` into the property `label`, in place of what is there.
fn type_property(harness: &mut Harness<'_, App>, label: &str, text: &str) {
    harness.get_by_role_and_label(Role::TextInput, label).focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.get_by_role_and_label(Role::TextInput, label).type_text(text);
    harness.run();
}

#[test]
fn a_property_becomes_an_edit_that_can_be_undone_and_saved() {
    let project = house(0);

    // The devices do not use Data Secure, and a net that asks for it could
    // not be saved.
    let source = fs::read_to_string(&project.path).expect("the project is there");
    let source = source.replace("security authentication_confidentiality", "security automatic");
    fs::write(&project.path, source).expect("the project can be written");
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Ground floor").click();
    harness.run();
    type_property(&mut harness, "Name", "Basement");
    harness.key_press(Key::Enter);
    harness.run();
    assert!(has_tree_item(&harness, "Basement"));

    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert!(has_tree_item(&harness, "Ground floor"));

    harness.key_press_modifiers(Modifiers::COMMAND | Modifiers::SHIFT, Key::Z);
    harness.run();
    assert!(has_tree_item(&harness, "Basement"));

    assert!(!fs::read_to_string(&project.path).expect("the project is there").contains("Basement"));
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();
    assert!(fs::read_to_string(&project.path).expect("the project is there").contains("Basement"));
}

#[test]
fn a_text_still_being_typed_goes_to_the_item_it_was_typed_for() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Ground floor").click();
    harness.run();
    type_property(&mut harness, "Name", "Basement");
    harness.get_by_role_and_label(Role::TreeItem, "House").click();
    harness.run();

    assert!(has_tree_item(&harness, "Basement"));
    assert!(has_tree_item(&harness, "House"));
}

#[test]
fn a_wrong_address_is_refused_with_a_reason() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Linked with nothing").click();
    harness.run();
    harness.get_by_role_and_label(Role::Row, "2/1/10 Blind 0").click();
    harness.run();
    type_property(&mut harness, "Address", "99/1/1");
    harness.key_press(Key::Enter);
    harness.run();

    harness.get_by_label_contains("“99/1/1” is no group address");
    harness.get_by_role_and_label(Role::Row, "2/1/10 Blind 0");
}

#[test]
fn a_project_with_unsaved_edits_asks_before_it_closes() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Ground floor").click();
    harness.run();
    type_property(&mut harness, "Name", "Basement");

    harness.get_by_label_contains("Close house").click();
    harness.run();
    harness.get_by_label("Cancel").click();
    harness.run();
    assert!(has_tree_item(&harness, "House"), "the project is still open");

    harness.get_by_label_contains("Close house").click();
    harness.run();
    harness.get_by_label("Do not save").click();
    harness.run();
    assert!(!has_tree_item(&harness, "House"));
    assert!(!fs::read_to_string(&project.path).expect("the project is there").contains("Basement"));
}

#[test]
fn the_properties_leave_a_rail_that_leads_back_to_a_section() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_label("Hide the properties").click();
    harness.run();
    assert!(harness.query_by_role_and_label(Role::Tab, "Comment").is_none());

    harness.get_by_role_and_label(Role::Button, "Comment").click();
    harness.run();
    let comment = harness.get_by_role_and_label(Role::Tab, "Comment");
    assert_eq!(comment.accesskit_node().toggled(), Some(Toggled::True));

    harness.get_by_label("Hide the properties").click();
    harness.run();
    harness.get_by_label("Show the properties").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "Comment");
}

#[test]
fn the_language_changes_at_once_and_is_kept() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    open_settings(&mut harness);
    harness.get_by_label("Deutsch").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "Einstellungen");

    // What the panes show was made before.
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run();
    assert!(has_tree_item(&harness, "Keinem Raum zugewiesen"));
    harness.get_by_role_and_label(Role::Tab, "Geräte");

    let mut storage = Memory::default();
    harness.state().save(&mut storage);
    set_language(Language::English);
    App::new(&egui::Context::default(), Some(&storage), Language::English);
    assert_eq!(language(), Language::German, "the next start has it again");
}

/// The properties beside a project have a tab of this name as well.
fn open_settings(harness: &mut Harness<'_, App>) {
    harness.get_all_by_role_and_label(Role::Tab, "Settings").next().expect("the title bar is drawn first").click();
    harness.run();
}

/// Draws real pictures, and leaves them in the directory named by
/// `ZWEIDRAEHTE_UI_PICTURES` for a look at them. `ZWEIDRAEHTE_UI_PROJECT`
/// names a project to draw in place of the made-up house.
fn draw_in_every_colour(theme: Theme, name: &str) {
    let house = house(40);
    let path = std::env::var_os("ZWEIDRAEHTE_UI_PROJECT").map_or(house.path, PathBuf::from);
    let project = Project { path, _directory: house._directory };
    let pictures = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from);

    // Closed again, a project is a card on the start page.
    for page in ["project", "home"] {
        let mut harness = window(theme, Some(&project));
        if page == "home" {
            harness.get_by_label_contains("Close house").click();
            harness.run();
        } else {
            harness.get_all_by_label("Split pane to the right").next().expect("a pane has it").click();
            harness.run();
            harness.get_by_role_and_label(Role::TreeItem, "In no room").click();
            harness.run();
        }

        let picture = harness.render().expect("the adapter draws");

        if let Some(directory) = &pictures {
            let path = directory.join(format!("{page}-{name}.png"));
            picture.save(path).expect("the directory for the pictures can be written to");
        }

        // The corner at the top left is the bar with the tabs.
        let title = Palette::new(theme, DEFAULT_COLOUR).title;
        assert_eq!(picture.get_pixel(12, 12).0, title.to_array(), "{name} {page}");
    }

    let tab = project.path.file_stem().expect("the project is a file").to_string_lossy().into_owned();

    // The other colours, chosen in the settings.
    for (colour_name, colour) in texts().colours.into_iter().zip(COLOURS).skip(1) {
        let mut harness = window(theme, Some(&project));
        open_settings(&mut harness);
        harness.get_by_role_and_label(Role::RadioButton, colour_name).click();
        harness.run();

        // One picture is of the settings, the others are of the project.
        if colour != COLOURS[1] {
            harness.get_by_role_and_label(Role::Tab, &tab).click();
            harness.run();
        }

        let picture = harness.render().expect("the adapter draws");

        if let Some(directory) = &pictures {
            let path = directory.join(format!("{}-{name}.png", colour_name.to_lowercase()));
            picture.save(path).expect("the directory for the pictures can be written to");
        }

        let title = Palette::new(theme, colour).title;
        assert_eq!(picture.get_pixel(12, 12).0, title.to_array(), "{name} {colour_name}");
    }
}

// One test for each theme, since the pictures are slow to draw and the two
// can be drawn side by side.

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_light_theme_draws_in_every_colour() {
    draw_in_every_colour(Theme::Light, "light");
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_dark_theme_draws_in_every_colour() {
    draw_in_every_colour(Theme::Dark, "dark");
}
