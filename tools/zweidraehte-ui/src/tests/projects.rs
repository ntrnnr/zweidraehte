//! Several projects: their tabs, and their cards on the start page.

use eframe::egui::Rect;

use super::*;

const NAMES: [&str; 9] = [
    "bakery",
    "clinic",
    "house",
    "library with a rather long name of its own",
    "office",
    "school",
    "station",
    "theatre",
    "workshop",
];

/// `names`, each a copy of the same project.
fn projects(names: &[&str]) -> (Project, Vec<PathBuf>) {
    let house = house(0);
    let paths = names.iter().map(|name| house.path.with_file_name(format!("{name}.knx"))).collect::<Vec<_>>();
    for path in paths.iter().filter(|path| **path != house.path) {
        fs::copy(&house.path, path).expect("a new file can be written");
    }

    (house, paths)
}

fn window_of<'a>(theme: Theme, names: &[&str]) -> (Harness<'a, App>, Project) {
    let (house, paths) = projects(names);
    let harness = window_after(theme, None, |app| {
        for path in &paths {
            app.open(path);
            assert_eq!(app.problem(), None);
        }
    });

    (harness, house)
}

#[test]
fn tabs_stand_apart() {
    for count in [2, NAMES.len()] {
        let (harness, _files) = window_of(Theme::Light, &NAMES[..count]);
        let tabs = ["Projects"].iter().chain(&NAMES[..count]).chain(&["Monitor", "Settings"]);
        // A pane of a project can have a tab of the same name further down.
        let areas = tabs
            .map(|name| {
                let in_bar = |area: &Rect| area.top() < 20.0;
                harness.get_all_by_role_and_label(Role::Tab, name).map(|tab| tab.rect()).find(in_bar)
            })
            .collect::<Option<Vec<_>>>()
            .expect("the bar has a tab for each");

        for pair in areas.windows(2) {
            assert!(pair[1].left() - pair[0].right() > 5.0, "{count} projects: {pair:?}");
        }
    }
}

#[test]
fn the_cards_of_the_start_page_stand_in_a_grid() {
    let (mut harness, _files) = window_of(Theme::Light, &NAMES);
    harness.get_by_role_and_label(Role::Tab, "Projects").click();
    harness.run();

    // The project opened last comes first.
    let card = |name| harness.get_by_role_and_label(Role::Button, &format!("Open {name}")).rect();
    let cards = NAMES.iter().rev().map(card).collect::<Vec<_>>();
    let in_a_row = cards.iter().filter(|card| card.top() == cards[0].top()).count();
    assert_eq!(in_a_row, 4);

    for (index, card) in cards.iter().enumerate() {
        let (column, row) = (index % in_a_row, index / in_a_row);
        assert_eq!(card.left(), cards[column].left(), "card {index}");
        assert_eq!(card.top(), cards[0].top() + row as f32 * (cards[0].height() + 12.0), "card {index}");
    }
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn several_projects_draw_in_both_themes() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };

    for (theme, theme_name) in [(Theme::Light, "light"), (Theme::Dark, "dark")] {
        for count in [3, NAMES.len()] {
            let (mut harness, _files) = window_of(theme, &NAMES[..count]);
            let draw = |harness: &mut Harness<'_, App>, page: &str| {
                let picture = harness.render().expect("the adapter draws");
                let file = directory.join(format!("projects-{count}-{page}-{theme_name}.png"));
                picture.save(file).expect("the directory for the pictures can be written to");
            };

            draw(&mut harness, "tab");
            harness.get_by_role_and_label(Role::Tab, "Projects").click();
            harness.run();
            draw(&mut harness, "home");
        }
    }
}
