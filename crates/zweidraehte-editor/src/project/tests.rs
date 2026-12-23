//! Edits of a project with several open devices.

use std::collections::BTreeSet;
use std::fs;

use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{NetId, NetSecurityPolicy, ObjectFlagOverrides, ObjectPriority};
use zweidraehte_proto::address::GroupAddress;

use super::render::draft_net;
use super::{ProjectEditor, SerialUpdates};
use crate::ObjectFlag;
use crate::fixture::{LEVEL, PROJECT, bench, id, level, links, open, set_level};
use crate::keys::EditableKey;
use crate::topology::TopologyAction;

#[test]
fn an_edit_of_one_device_is_in_the_draft_at_once_and_leaves_the_others_alone() {
    let (_directory, mut editor) = bench();
    let relay = editor.device(&id("relay")).expect("relay is open").revision();

    assert!(!editor.has_unsaved_edits());
    set_level(&mut editor, "button", 42).expect("level is in range");

    assert!(editor.has_unsaved_edits());
    assert_eq!(editor.project().devices["button"].parameters.len(), 1);
    assert!(editor.project().devices["relay"].parameters.is_empty());
    assert_eq!(editor.device(&id("relay")).expect("relay is open").revision(), relay);

    // Setting the value it has already is no edit.
    set_level(&mut editor, "button", 42).expect("level is in range");
    editor.undo().expect("undo").expect("one edit");
    assert_eq!(editor.undo_label(), None);
}

#[test]
fn an_edit_of_a_net_reaches_every_open_device_on_it() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 60).expect("level is in range");

    let net = NetId::new("lights").expect("literal is an identifier");
    let mut draft = draft_net(&editor.project().nets[&net]);
    draft.address = GroupAddress::from_three_level(7, 1, 1);
    editor.edit_project("Moved lights", |project| project.render_net_update(&draft)).expect("address is free");

    assert_eq!(links(&editor, "button"), "7/1/1");
    assert_eq!(links(&editor, "relay"), "7/1/1");

    editor.undo().expect("undo").expect("one edit");
    assert_eq!(links(&editor, "button"), "1/0/1");
    assert_eq!(links(&editor, "relay"), "1/0/1");
}

#[test]
fn a_link_and_the_nets_it_opens_are_one_step() {
    let (_directory, mut editor) = bench();
    let policies = |editor: &ProjectEditor| -> Vec<_> {
        editor.project().nets.values().map(|net| (net.address.to_string(), net.security)).collect()
    };
    let before = policies(&editor);

    // The second address has no net yet.
    let [old, new] = [1, 9].map(|number| GroupAddress::from_three_level(1, 0, number));
    editor.link_object(&id("button"), "Linked", 0, &[old, new], &BTreeSet::from([old, new])).expect("it is linked");
    let plain = ["1/0/1", "1/0/9"].map(|address| (address.to_owned(), NetSecurityPolicy::Plain));
    let mut opened = policies(&editor);
    opened.sort_by(|one, other| one.0.cmp(&other.0));
    assert_eq!(opened, plain);

    assert_eq!(editor.undo().expect("undo").as_deref(), Some("Linked"));
    assert_eq!(policies(&editor), before);
    assert_eq!(links(&editor, "button"), "1/0/1");
    assert_eq!(editor.undo_label(), None);
}

#[test]
fn undo_and_redo_go_through_the_edits_of_all_devices_in_order() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");
    set_level(&mut editor, "relay", 17).expect("level is in range");

    assert_eq!(editor.undo().expect("undo").as_deref(), Some("Changed relay"));
    assert_eq!(level(&editor, "relay"), Some(ParameterValue::Integer(60)));
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(42)));

    assert_eq!(editor.undo().expect("undo").as_deref(), Some("Changed button"));
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(60)));
    assert!(!editor.has_unsaved_edits(), "everything is taken back");
    assert_eq!(editor.undo().expect("undo"), None);

    assert_eq!(editor.redo_label(), Some("Changed button"));
    editor.redo().expect("redo").expect("first edit");
    editor.redo().expect("redo").expect("second edit");
    assert_eq!(level(&editor, "relay"), Some(ParameterValue::Integer(17)));

    // A new edit replaces what could have been made again.
    editor.undo().expect("undo").expect("second edit");
    set_level(&mut editor, "relay", 18).expect("level is in range");
    assert_eq!(editor.redo_label(), None);
}

#[test]
fn a_refused_edit_puts_the_device_back() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");
    let source = editor.project().source().to_owned();

    set_level(&mut editor, "button", 200).expect_err("the type ends at 100");

    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(42)));
    assert_eq!(links(&editor, "button"), "1/0/1");
    assert_eq!(editor.project().source(), source);

    editor.undo().expect("undo").expect("the edit before it");
    assert_eq!(editor.undo_label(), None, "a refused edit is no step");
}

#[test]
fn a_device_whose_linked_object_is_hidden_opens_and_keeps_the_link() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");
    editor.close_device(&id("button"));
    open(&mut editor, "button");

    assert!(editor.ensure_com_objects(&id("button")));
    let button = editor.device(&id("button")).expect("button is open");
    assert!(button.view().com_object_rows.is_empty(), "42 hides the object");
    assert_eq!(links(&editor, "button"), "1/0/1");

    set_level(&mut editor, "button", 60).expect("level is in range");
    assert!(!editor.project().devices["button"].objects[&0].memberships.is_empty());
}

#[test]
fn undo_keeps_the_serial_numbers_learned_since() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");

    let serial = [0, 0xFA, 0, 0, 0, 1];
    editor
        .apply_persisted_serial_updates(&SerialUpdates::from([(id("button"), Some(serial))]))
        .expect("serial number merges");

    editor.undo().expect("undo").expect("one edit");
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(60)));
    assert_eq!(editor.project().devices["button"].serial, Some(serial));
    assert!(!editor.has_unsaved_edits(), "the operation has stored the serial number");

    editor.redo().expect("redo").expect("one edit");
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(42)));
    assert_eq!(editor.project().devices["button"].serial, Some(serial));
}

#[test]
fn a_save_forgets_the_devices_that_are_gone_however_they_went() {
    let (_directory, mut editor) = bench();
    let keys_name_relay = |editor: &ProjectEditor| {
        fs::read_to_string(editor.path().with_file_name("keys.toml")).expect("keys").contains("relay")
    };

    let enter_key = |editor: &mut ProjectEditor| {
        editor
            .persist_key(&EditableKey::DeviceToolKey(id("relay")), "00112233445566778899AABBCCDDEEFF")
            .expect("the key is stored");
        assert!(keys_name_relay(editor));
    };

    enter_key(&mut editor);
    editor.apply_topology(&TopologyAction::RemoveDevice(id("relay"))).expect("relay is deleted");
    assert!(editor.device(&id("relay")).is_none(), "a deleted device is closed");
    assert!(keys_name_relay(&editor), "nothing is lost before the save");
    editor.save(None).expect("project saves");
    assert!(!keys_name_relay(&editor));

    // Saved in between, the device can have a key again by the time it
    // goes for the second time.
    editor.undo().expect("undo").expect("the deletion");
    editor.save(None).expect("project saves");
    enter_key(&mut editor);

    editor.redo().expect("redo").expect("the deletion");
    editor.save(None).expect("project saves");
    assert!(!keys_name_relay(&editor));
}

#[test]
fn a_save_leaves_a_project_edited_outside_alone() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");

    let outside = format!("{PROJECT}# edited outside\n");
    fs::write(editor.path(), &outside).expect("project is written");

    assert!(editor.saved_source_changed());
    editor.save(None).expect_err("the saved project is another one");
    assert_eq!(fs::read_to_string(editor.path()).expect("project reads"), outside);
    assert!(editor.has_unsaved_edits(), "the draft is kept");
}

#[test]
fn a_flag_of_an_object_without_a_link_is_kept() {
    let (_directory, mut editor) = bench();
    let flags = ObjectFlagOverrides { read: Some(true), ..Default::default() };

    editor
        .edit_device(&id("button"), "Changed button", |product| {
            product.set_group_addresses(0, &[]);
            product.set_object_flags(0, flags);
        })
        .expect("the object takes both");

    let object = &editor.project().devices["button"].objects[&0];
    assert!(object.memberships.is_empty());
    assert_eq!(object.flags, flags);
}

#[test]
fn an_override_that_says_what_the_product_does_is_dropped() {
    let (_directory, mut editor) = bench();
    let flags = |editor: &ProjectEditor| editor.project().devices["button"].objects[&0].flags;
    let switch = |editor: &mut ProjectEditor, on| {
        let label = "Changed button";
        editor.edit_device(&id("button"), label, |product| product.set_object_flag(0, ObjectFlag::Read, on))
    };

    assert!(switch(&mut editor, true).expect("the object has the flag"));
    assert_eq!(flags(&editor), ObjectFlagOverrides { read: Some(true), ..Default::default() });
    assert!(!switch(&mut editor, true).expect("the object has the flag"), "it is set already");

    assert!(switch(&mut editor, false).expect("the object has the flag"));
    assert_eq!(flags(&editor), ObjectFlagOverrides::default());

    for (priority, kept) in [(ObjectPriority::Alarm, Some(ObjectPriority::Alarm)), (ObjectPriority::Low, None)] {
        editor
            .edit_device(&id("button"), "Changed button", |product| product.set_object_priority(0, priority))
            .expect("the object has a priority");
        assert_eq!(flags(&editor).priority, kept);
    }
}

#[test]
fn a_reset_parameter_leaves_the_project() {
    let (_directory, mut editor) = bench();
    editor
        .edit_device(&id("button"), "Changed button", |product| {
            product.enter_parameter(LEVEL, ParameterValue::Integer(42))
        })
        .expect("the project takes the device")
        .expect("42 is in range");

    let ids = [LEVEL.to_owned(), "M-0000_unknown".to_owned()];
    let mut reset = || {
        editor
            .edit_device(&id("button"), "Reset button", |product| product.reset_parameters(&ids))
            .expect("the project takes the device")
            .expect("the product takes its default")
    };
    assert_eq!(reset(), 1);
    assert_eq!(reset(), 0, "it has its default");
    assert!(editor.project().devices[&id("button")].parameters.is_empty());

    assert_eq!(editor.undo().expect("undo").as_deref(), Some("Reset button"));
}

#[test]
fn a_value_the_product_refuses_changes_nothing() {
    let (_directory, mut editor) = bench();
    let mut enter = |level| {
        editor
            .edit_device(&id("button"), "Changed button", |product| {
                product.enter_parameter(LEVEL, ParameterValue::Integer(level))
            })
            .expect("the project takes the device")
    };

    enter(101).expect_err("the product ends at 100");
    assert!(!enter(60).expect("60 is in range"), "it is the default");
    assert!(enter(42).expect("42 is in range"));

    editor.undo().expect("undo").expect("one edit");
    assert_eq!(editor.undo_label(), None, "neither of the others is a step");
}
