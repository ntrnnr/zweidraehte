//! A new project, from the button on the start page to its tab.

use zweidraehte_project::SegmentRef;

use super::*;

/// The dialog for a project in `folder`, with `name` typed into it.
fn dialog_in<'a>(theme: Theme, folder: &TempDir, name: &str) -> Harness<'a, App> {
    let mut harness = window(theme, None);
    let parent = folder.path().canonicalize().expect("the folder is there");
    harness.state_mut().creation_mut().ask(parent);
    harness.run();

    // The name has the focus from the beginning.
    harness.event(egui::Event::Text(name.to_owned()));
    harness.run();

    harness
}

fn folder() -> TempDir {
    tempfile::tempdir().expect("a temporary directory can be made")
}

#[test]
fn a_new_project_is_made_and_opened() {
    let folder = folder();
    let mut harness = dialog_in(Theme::Light, &folder, "Villa: north");
    press(&mut harness, "Create");

    harness.get_by_role_and_label(Role::Tab, "Villa_ north");
    let target = folder.path().canonicalize().expect("the folder is there").join("Villa_ north/Villa_ north.knx");
    assert_eq!(harness.state_mut().editor_mut().path(), target);
    assert!(target.with_file_name("keys.toml").exists());

    let project = harness.state_mut().editor_mut().project();
    assert_eq!(project.information.labels.name.as_deref(), Some("Villa: north"));
    let line = project.segment(SegmentRef::main(1, 1)).expect("the line is there");
    assert_eq!(line.medium, Medium::Tp1);
    assert!(!has_text(&harness, "The keys of this project are missing"));
}

#[test]
fn the_start_page_asks_for_a_name_first() {
    let mut harness = window(Theme::Light, None);
    harness.get_by_label_contains("New project").click();
    harness.run();

    let create = |harness: &Harness<'_, App>| {
        harness.get_by_role_and_label(Role::Button, "Create").accesskit_node().is_disabled()
    };
    assert!(create(&harness));
    harness.event(egui::Event::Text("..".to_owned()));
    harness.run();
    assert!(create(&harness));
    harness.event(egui::Event::Text("house".to_owned()));
    harness.run();
    assert!(!create(&harness));

    press(&mut harness, "Cancel");
    assert!(!has_text(&harness, "Project name"));
}

#[test]
fn a_new_project_can_be_without_a_line_and_go_elsewhere() {
    let (folder, other) = (folder(), folder());
    let mut harness = dialog_in(Theme::Light, &folder, "office");
    harness.state_mut().creation_mut().set_folder(other.path());
    harness.run();

    harness.get_by_role_and_label(Role::ComboBox, "Medium of line 1.1").click();
    harness.run();
    harness.get_by_label("Do not create a line").click();
    harness.run();
    press(&mut harness, "Create");

    assert!(other.path().join("office/office.knx").exists());
    assert!(!folder.path().join("office").exists());
    assert!(harness.state_mut().editor_mut().project().topology_tree().is_empty());
}

#[test]
fn a_folder_with_a_project_is_refused_until_another_name_is_typed() {
    let folder = folder();
    press(&mut dialog_in(Theme::Light, &folder, "house"), "Create");

    let mut harness = dialog_in(Theme::Light, &folder, "house");
    press(&mut harness, "Create");
    assert!(has_text(&harness, "This folder already contains a project."));

    harness.get_by_role_and_label(Role::TextInput, "Project name").focus();
    harness.run();
    harness.event(egui::Event::Text("2".to_owned()));
    harness.run();
    assert!(!has_text(&harness, "This folder already contains a project."));
    harness.key_press(Key::Enter);
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "house2");
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_dialog_for_a_new_project_draws_in_both_languages() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };

    for (theme, language, name) in
        [(Theme::Light, Language::English, "english"), (Theme::Dark, Language::German, "german")]
    {
        let folder = folder();
        let mut harness = dialog_in(theme, &folder, "Villa north");
        set_language(language);
        harness.run();

        let picture = harness.render().expect("the adapter draws");
        picture
            .save(directory.join(format!("new-project-{name}.png")))
            .expect("the directory for the pictures can be written to");
    }
}
