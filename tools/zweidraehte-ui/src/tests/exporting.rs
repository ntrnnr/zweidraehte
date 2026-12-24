//! A project written for ETS, from the button to the report.

use zweidraehte_ets_files::archive::PackageStore;
use zweidraehte_project::AuthoredProject;

use super::catalog::package;
use super::importing::wait_for;
use super::*;

const CONVERTER_KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../converter_key.xml");

/// A house whose devices are dimmers of a package that is there, as an export
/// takes the products along. One of them is inactive, which ETS has no word
/// for.
fn house_with_an_inactive_dimmer() -> Project {
    let project = plain_house();
    let packages = PackageStore::new(AuthoredProject::package_store_beside(&project.path));
    let imported = packages.import_bytes(&package(1)).expect("the package can be imported");

    let source = fs::read_to_string(&project.path).expect("the project is there");
    let source = source
        .replace(&format!("sha256:{}", "a".repeat(64)), &imported.package.digest().to_string())
        .replace("catalog_item \"item\"", "catalog_item \"M-00FA_CI-1\"")
        .replace("address 1.1.9 ", "active false address 1.1.9 ");
    fs::write(&project.path, source).expect("the project can be written");

    project
}

fn type_into(harness: &mut Harness<'_, App>, field: &str, text: &str) {
    harness.get_by_role_and_label(Role::TextInput, field).focus();
    harness.run();
    harness.get_by_role_and_label(Role::TextInput, field).type_text(text);
    harness.run();
}

/// Agree to the export. The window does not settle while it runs, as it shows
/// that something goes on.
fn start(harness: &mut Harness<'_, App>) {
    harness.get_by_role_and_label(Role::Button, "Export").click();
    harness.step();
}

#[test]
fn a_project_is_saved_exported_and_reported() {
    let project = house_with_an_inactive_dimmer();
    let mut harness = window(Theme::Light, Some(&project));
    harness.state_mut().editor_mut().set_language(Some("de-DE")).expect("the language can be set");
    harness.run();

    press(&mut harness, "Export ETS project");
    assert!(has_text(&harness, "The project is saved before the export."));

    // The first attempt has no key to read, and what was typed is still there
    // for the next one.
    type_into(&mut harness, "Converter key", "/nowhere");
    start(&mut harness);
    wait_for(&mut harness, "The converter key is not usable");
    assert!(!harness.state_mut().editor_mut().has_unsaved_edits());

    harness.get_by_role_and_label(Role::TextInput, "Converter key").focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    type_into(&mut harness, "Converter key", CONVERTER_KEY);
    start(&mut harness);
    wait_for(&mut harness, "Exported");
    assert!(has_text(&harness, "Inactive devices, which ETS does not support"));
    assert!(project.path.with_extension("knxproj").is_file());
    press(&mut harness, "Close");

    // The key is remembered, and the file is not replaced without a word.
    press(&mut harness, "Export ETS project");
    assert!(has_text(&harness, "will be replaced."));
    assert!(!harness.get_by_role_and_label(Role::Button, "Export").accesskit_node().is_disabled());
}
