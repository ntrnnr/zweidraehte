//! The whole window without a screen: a project is opened, looked at and left
//! in both themes, and drawn into a picture.

use std::fs;
use std::path::PathBuf;

use eframe::egui::accesskit::{Role, Toggled};
use eframe::egui::{self, Key, Modifiers, Theme};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use tempfile::TempDir;

use crate::app::App;
use crate::theme::Palette;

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
    let mut app = App::new(&context, None);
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
        .with_context_setup(crate::theme::install)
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
    harness.get_by_role_and_label(Role::Row, "1.1.100 Actuator   ");
    assert_eq!(drawn_rows(&harness), 4);

    harness.key_press_modifiers(Modifiers::ALT, Key::ArrowLeft);
    harness.run();
    assert_eq!(drawn_rows(&harness), 6);

    harness.get_by_role_and_label(Role::Button, "Forward").click();
    harness.run();
    assert_eq!(drawn_rows(&harness), 4);
}

/// A net opened from a device shows up in the pane for group addresses, and
/// leaves the device where it is.
#[test]
fn opening_a_row_goes_to_the_pane_that_has_it() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    let row = harness.get_by_role_and_label(Role::Row, "1.1.100 Actuator   ");
    row.click();
    row.click();
    harness.run_steps(60);
    let links = harness.get_by_role_and_label(Role::Row, "1 1/0/2 Hall light Sending");

    // Long enough after the first double click not to count as its third.
    links.click();
    links.click();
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

    harness.get_by_role_and_label(Role::Button, "Theme").click();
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

/// Draws real pictures, and leaves them in the directory named by
/// `ZWEIDRAEHTE_UI_PICTURES` for a look at them. `ZWEIDRAEHTE_UI_PROJECT`
/// names a project to draw in place of the made-up house.
#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn both_themes_draw_in_their_colours() {
    let house = house(40);
    let path = std::env::var_os("ZWEIDRAEHTE_UI_PROJECT").map_or(house.path, PathBuf::from);
    let project = Project { path, _directory: house._directory };
    let pictures = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from);

    for (theme, name) in [(Theme::Light, "light"), (Theme::Dark, "dark")] {
        // Closed again, a project is a card on the start page.
        for page in ["project", "home"] {
            let mut harness = window(theme, Some(&project));
            if page == "home" {
                harness.get_by_label_contains("Close ").click();
                harness.run();
            }

            let picture = harness.render().expect("the adapter draws");

            if let Some(directory) = &pictures {
                let path = directory.join(format!("{page}-{name}.png"));
                picture.save(path).expect("the directory for the pictures can be written to");
            }

            // The corner at the top left is the bar with the tabs.
            let chrome = Palette::of(theme).chrome;
            assert_eq!(picture.get_pixel(12, 12).0, chrome.to_array(), "{name} {page}");
        }
    }
}
