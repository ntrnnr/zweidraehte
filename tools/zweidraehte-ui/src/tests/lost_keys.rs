//! A project whose keys were left behind.

use super::*;

const NOTICE: &str = "The keys of this project are missing. Restore its file";

fn has_keys(project: &Project) -> bool {
    project.path.with_file_name("keys.toml").exists()
}

fn save(harness: &mut Harness<'_, App>) {
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();
}

#[test]
fn new_keys_are_only_made_in_place_of_lost_ones_after_a_question() {
    let project = secured_house();
    let mut harness = window(Theme::Light, Some(&project));
    assert!(has_text(&harness, NOTICE));

    harness.state_mut().editor_mut().set_language(Some("de-DE")).expect("the language can be set");
    save(&mut harness);
    press(&mut harness, "Cancel");
    assert!(!has_keys(&project));
    assert!(harness.state_mut().editor_mut().has_unsaved_edits());

    save(&mut harness);
    press(&mut harness, "Create new keys");
    assert!(has_keys(&project));
    assert!(!harness.state_mut().editor_mut().has_unsaved_edits());
    assert!(!has_text(&harness, NOTICE));

    // There are keys now, so there is nothing to ask.
    harness.state_mut().editor_mut().set_language(Some("fr-FR")).expect("the language can be set");
    save(&mut harness);
    assert!(!harness.state_mut().editor_mut().has_unsaved_edits());
}

#[test]
fn a_project_that_needs_no_keys_is_saved_without_a_question() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));
    assert!(!has_text(&harness, NOTICE));

    harness.state_mut().editor_mut().set_language(Some("de-DE")).expect("the language can be set");
    save(&mut harness);
    assert!(!harness.state_mut().editor_mut().has_unsaved_edits());
}
