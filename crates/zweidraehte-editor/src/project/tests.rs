//! Edits of a project with several open devices.

use std::collections::BTreeSet;
use std::fs;

use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{
    AuthoredProject, CredentialCommitment, DeviceProgrammingRecord, IpServiceSecurity, KeyEpoch, KeyKind,
    KeyMaterialSource, NetId, NetSecurityPolicy, ObjectFlagOverrides, ObjectPriority, ObjectTexts, ProjectEvent,
    ProjectStore, SegmentRef,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use super::render::draft_net;
use super::{ProjectEditor, SerialUpdates};
use crate::ets_rest::EtsRemains;
use crate::fixture::{DELAY, LEVEL, OBJECT, PROJECT, bench, id, level, links, open, set_level};
use crate::ip::{IpSide, first_configuration, free_addresses};
use crate::keys::EditableKey;
use crate::product::ProductEditor;
use crate::session::{Session, SessionSettings};
use crate::topology::TopologyAction;
use crate::{Error, ObjectFlag};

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
fn a_link_needs_a_data_type_that_the_object_has() {
    let (_directory, mut editor) = bench();
    let net = NetId::new("lights").expect("literal is an identifier");
    let mut lights = draft_net(&editor.project().nets[&net]);
    let mut change = |editor: &mut ProjectEditor, data_type: Option<&str>| {
        lights.dpt = data_type.map(str::to_owned);
        editor.edit_project("Changed lights", |project| project.render_net_update(&lights))
    };

    // The objects switch, and a temperature is more than one bit.
    let before = editor.project().source().to_owned();
    let refused = change(&mut editor, Some("9.001")).expect_err("two objects of one bit are linked");
    assert!(matches!(refused, Error::DataTypeMismatch { object: 0, .. }), "{refused}");
    assert_eq!(editor.project().source(), before);
    change(&mut editor, Some("1.002")).expect("one bit as well");
    change(&mut editor, None).expect("anything goes without a type");

    // Without its links the type is free, and then the link is refused.
    let lights = [GroupAddress::from_three_level(1, 0, 1)];
    for device in ["button", "relay"] {
        editor.link_object(&id(device), "Unlinked", 0, &[], &BTreeSet::new()).expect("it is unlinked");
    }
    change(&mut editor, Some("9.001")).expect("nothing is linked");
    let refused = editor.link_object(&id("button"), "Linked", 0, &lights, &BTreeSet::new());
    assert!(matches!(refused, Err(Error::DataTypeMismatch { .. })));
    assert_eq!(links(&editor, "button"), "", "the device is put back");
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
fn several_edits_are_one_step_or_none_at_all() {
    let (_directory, editor) = bench();
    let mut session = Session::new(editor, SessionSettings::default());
    set_level(session.editor_mut(), "button", 20).expect("level is in range");
    set_level(session.editor_mut(), "button", 30).expect("level is in range");
    session.editor_mut().undo().expect("undo").expect("second edit");

    // One that fails takes those before it along, and leaves the way back
    // and the way forward as they were.
    let failed = session.in_one_step("Changed both", |session| {
        set_level(session.editor_mut(), "relay", 17)?;
        session.editor_mut().rename_net(&NetId::new("nowhere").expect("literal is an identifier"), "Nowhere")
    });
    failed.expect_err("there is no such net");
    assert_ne!(level(session.editor(), "relay"), Some(ParameterValue::Integer(17)));
    assert_eq!(session.editor().undo_label(), Some("Changed button"));
    assert_eq!(session.editor().redo_label(), Some("Changed button"));

    // Nothing done is no step either.
    session.in_one_step("Changed nothing", |_| Ok::<_, Error>(())).expect("nothing fails");
    assert_eq!(session.editor().redo_label(), Some("Changed button"));

    let both = |session: &mut Session| {
        set_level(session.editor_mut(), "button", 40)?;
        set_level(session.editor_mut(), "relay", 17)
    };
    session.in_one_step("Changed both", both).expect("levels are in range");
    assert_eq!(session.editor().redo_label(), None);

    assert_eq!(session.editor_mut().undo().expect("undo").as_deref(), Some("Changed both"));
    assert_eq!(level(session.editor(), "button"), Some(ParameterValue::Integer(20)));
    assert_ne!(level(session.editor(), "relay"), Some(ParameterValue::Integer(17)));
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

    let mut remains = EtsRemains::new(None);
    remains.follow(editor.project());
    remains.save(editor.path()).expect("it can be written");
    let known_to_ets = |editor: &ProjectEditor| -> Vec<_> {
        let remains = EtsRemains::load(editor.path()).expect("it can be read").expect("it is there");
        remains.devices.into_keys().collect()
    };

    enter_key(&mut editor);
    editor.apply_topology(&TopologyAction::RemoveDevice(id("relay"))).expect("relay is deleted");
    assert!(editor.device(&id("relay")).is_none(), "a deleted device is closed");
    assert!(keys_name_relay(&editor), "nothing is lost before the save");
    assert_eq!(known_to_ets(&editor), ["button", "relay"]);
    editor.save(None).expect("project saves");
    assert!(!keys_name_relay(&editor));
    assert_eq!(known_to_ets(&editor), ["button"], "another device can be called that now");

    // Saved in between, the device can have a key again by the time it
    // goes for the second time.
    editor.undo().expect("undo").expect("the deletion");
    editor.save(None).expect("project saves");
    enter_key(&mut editor);

    editor.redo().expect("redo").expect("the deletion");
    editor.save(None).expect("project saves");
    assert!(!keys_name_relay(&editor));
}

const LABEL: &str = "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX";
const LABEL_SERIAL: [u8; 6] = [0x00, 0xFA, 0xDE, 0xAD, 0xBE, 0xEF];

#[test]
fn a_certificate_has_to_be_that_of_the_device_and_can_be_put_right() {
    let (_directory, mut editor) = bench();
    let certificate = EditableKey::DeviceFdsk(id("button"));
    let stored = |editor: &ProjectEditor| {
        let stored = editor.stored_keys(std::slice::from_ref(&certificate)).expect("the keys read").remove(0);
        stored.map(|key| key.text.as_str().expect("it is text").to_owned())
    };

    editor.persist_key(&certificate, &"11".repeat(16)).expect("nothing is there yet");
    editor.persist_key(&certificate, LABEL).expect_err("another one is there");
    editor.replace_key(&certificate, LABEL).expect("it is replaced");
    assert_eq!(stored(&editor).as_deref(), Some(LABEL));

    // The serial number counts from when it is typed, and not from the save.
    let with_serial = |editor: &mut ProjectEditor, serial| {
        editor.edit_project("Changed", |project| project.render_device_serial_update(&id("button"), Some(serial)))
    };
    with_serial(&mut editor, [0, 0xFA, 0, 0, 0, 1]).expect("the serial is changed");
    let error = editor.replace_key(&certificate, LABEL).expect_err("it is of another device");
    assert!(matches!(error, Error::SerialMismatch { embedded: LABEL_SERIAL, .. }), "{error}");

    editor.remove_key(&certificate).expect("it can go");
    assert_eq!(stored(&editor), None);
    editor.remove_key(&EditableKey::DeviceToolKey(id("button"))).expect_err("it is needed");
}

#[test]
fn a_certificate_waits_for_the_device_with_its_serial_number() {
    let (_directory, mut editor) = bench();
    let of_button = EditableKey::DeviceFdsk(id("button"));
    let by_serial = EditableKey::Certificate(LABEL_SERIAL);
    let known = |editor: &ProjectEditor| {
        let certificates = editor.certificates().expect("the keys read").into_iter();
        certificates.map(|it| (it.key, it.device, it.serial)).collect::<Vec<_>>()
    };
    let stored = |editor: &ProjectEditor| {
        editor.stored_keys(std::slice::from_ref(&of_button)).expect("the keys read").remove(0).is_some()
    };

    editor.add_certificates([LABEL]).expect("no device is needed");
    assert_eq!(known(&editor), [(by_serial.clone(), None, Some(LABEL_SERIAL))]);
    assert!(!stored(&editor));

    // Now the project comes to know which device it is.
    let serial = |project: &AuthoredProject| project.render_device_serial_update(&id("button"), Some(LABEL_SERIAL));
    editor.edit_project("Changed", serial).expect("the serial is set");
    assert_eq!(known(&editor), [(by_serial, Some(id("button")), Some(LABEL_SERIAL))]);
    assert!(stored(&editor));

    // The device can have its own copy as well. It is still one certificate,
    // and both go together.
    editor.persist_key(&of_button, LABEL).expect("it is the same");
    assert_eq!(known(&editor), [(of_button.clone(), Some(id("button")), Some(LABEL_SERIAL))]);
    editor.remove_key(&of_button).expect("it can go");
    assert_eq!(known(&editor), []);
    assert!(!stored(&editor));
}

#[test]
fn a_project_without_a_key_store_gets_one_with_its_first_key() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("project.knx");
    fs::write(&path, PROJECT).expect("project is written");
    let mut editor = ProjectEditor::open(path).expect("project opens");
    let key = EditableKey::AccessKey(None);

    assert_eq!(editor.stored_keys(std::slice::from_ref(&key)).expect("there is no file"), [None]);
    editor.persist_key(&key, "0000BEEF").expect("the store is made");
    assert!(editor.stored_keys(&[key]).expect("the keys read")[0].is_some());
}

/// Whoever has a group key is known before it is changed, and afterwards who
/// still has the previous one.
#[test]
fn new_group_keys_name_everybody_who_needs_them() {
    let (_directory, mut editor) = bench();
    let lights: NetId = NetId::new("lights").expect("literal is an identifier");
    let nets = BTreeSet::from([lights.clone()]);
    let key = EditableKey::GroupKey { net: lights, epoch: KeyEpoch(1) };
    editor.save(None).expect("the save makes the keys");
    let stored = |editor: &ProjectEditor| {
        let stored = editor.stored_keys(std::slice::from_ref(&key)).expect("the keys read").remove(0);
        stored.expect("a secured net has a key").text
    };
    let before = stored(&editor);

    let holders = editor.group_key_holders(&nets).expect("the project reads");
    assert_eq!((holders.devices, holders.unprogrammed), (vec![], vec![id("button"), id("relay")]));

    // The button is loaded with the key, and the relay at another address.
    let store = ProjectStore::open(editor.path()).expect("the project opens");
    let metadata = store.keys().expect("it has keys").list().expect("they read").into_iter();
    let commitment = metadata.filter_map(|key| CredentialCommitment::from_metadata(&key));
    let loaded: Vec<_> = commitment.filter(|loaded| loaded.id.kind == KeyKind::GroupKey).collect();
    let mut writer = store.into_writer().expect("nobody else writes");
    writer.begin_mutation().expect("the state can be written");
    for (device, address) in [("button", [0x11, 10]), ("relay", [0x11, 99])] {
        let record = DeviceProgrammingRecord {
            individual_address_loaded: true,
            individual_address: Some(address),
            loaded_credentials: loaded.clone(),
            ..Default::default()
        };
        writer.record(ProjectEvent::RecordProgrammingState { device: device.into(), record }).expect("it is recorded");
    }
    drop(writer);

    let holders = editor.group_key_holders(&nets).expect("the project reads");
    assert_eq!((holders.devices, holders.unprogrammed), (vec![id("button")], vec![id("relay")]));
    assert_eq!(editor.devices_with_other_key(&key).expect("the keys read"), []);

    editor.renew_group_keys(&nets).expect("a group key can be changed");
    assert_ne!(stored(&editor), before);
    assert_eq!(editor.devices_with_other_key(&key).expect("the keys read"), [id("button"), id("relay")]);

    // Neither has to be loaded for the key that it has.
    editor.replace_key(&key, before.as_str().expect("it is text")).expect("the change is taken back");
    assert_eq!(editor.devices_with_other_key(&key).expect("the keys read"), []);
}

/// The backbone key is one for the project, and only those that route securely
/// have it.
#[test]
fn a_new_backbone_key_is_for_the_devices_that_route_securely() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("project.knx");
    let device = |name: &str, address: &str, ip: &str| {
        let package = "a".repeat(64);
        format!(
            "device {name} {{ product package:\"sha256:{package}\" catalog_item \"router\" address {address} \
             data_secure enabled {ip} }}\n"
        )
    };
    let ip = "ip_assignment dhcp multicast_ttl 16 friendly_name \"Router\" \
              ip_device_management plain ip_tunnelling plain";
    let source = format!(
        "area 1 bench {{ line 0 main {{ medium ip domain \"224.0.23.12\" project_installation_id 1.0 \
         ip_routing secure\n{} }} line 1 first {{ medium tp1\n{} }} }}",
        device("router", "1.0.1", ip),
        device("button", "1.1.1", ""),
    );
    fs::write(&path, source).expect("project is written");
    let mut editor = ProjectEditor::open(path).expect("project opens");
    let key = EditableKey::BackboneKey;
    editor.persist_key(&key, &"0A".repeat(16)).expect("it is a key");

    let holders = editor.backbone_key_holders().expect("the project reads");
    assert_eq!((holders.devices, holders.unprogrammed), (vec![], vec![id("router")]));

    // Nobody was loaded with the one before, so nobody has to follow.
    editor.replace_key(&key, &"0B".repeat(16)).expect("it can be changed");
    assert_eq!(editor.devices_with_other_key(&key).expect("the keys read"), []);
    let stored = editor.stored_keys(&[key]).expect("the keys read").remove(0).expect("it is there");
    assert_eq!(stored.text.as_str(), Ok("0B".repeat(16).as_str()));
}

#[test]
fn keys_go_into_a_keyring_and_come_back() {
    let (directory, mut editor) = bench();
    let file = directory.path().join("bench.knxkeys");
    let tool_key = EditableKey::DeviceToolKey(id("relay"));
    let text = "00112233445566778899AABBCCDDEEFF";
    editor.persist_key(&tool_key, text).expect("the key is stored");

    set_level(&mut editor, "button", 42).expect("level is in range");
    assert!(matches!(editor.export_keyring(&file, "secret"), Err(Error::UnsavedEdits)));
    editor.save(None).expect("project saves");
    editor.export_keyring(&file, "secret").expect("the keyring is written");
    editor.export_keyring(&file, "secret").expect("it is written again");

    let (_other, mut other) = bench();
    other.import_keyring(&file, "wrong").expect_err("the password is wrong");
    let summary = other.import_keyring(&file, "secret").expect("the keys are taken over");
    assert_eq!((summary.matched_devices, summary.matched_groups), (2, 1));
    let stored = other.stored_keys(&[tool_key]).expect("the keys read").remove(0).expect("it was in the file");
    assert_eq!(stored.text.as_str(), Ok(text));
}

/// An interface on twisted pair next to a KNX/IP line. The project had a
/// problem before: two devices have one address.
const WITH_INTERFACE: &str = r#"area 1 bench {
line 0 backbone { medium ip domain "224.0.23.12" project_installation_id 1.0 }
line 1 main { medium tp1
  device relay { product package:"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" catalog_item "relay" address 1.1.20 data_secure enabled }
  device lamp { product package:"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" catalog_item "relay" address 1.1.20 data_secure disabled }
} }
"#;

#[test]
fn the_ip_side_is_set_up_secured_and_follows_data_secure() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("project.knx");
    fs::write(&path, WITH_INTERFACE).expect("project is written");
    let mut editor = ProjectEditor::open(path).expect("project opens");
    open(&mut editor, "relay");

    let relay = id("relay");
    let side = IpSide { additional_addresses: 2, users: 3, tunnelling_users: 2, is_secure: true };
    let device = &editor.project().devices[&relay];
    let mut ip = first_configuration(editor.project(), device, &side, "Interface");
    let free = free_addresses(editor.project(), device, 2);
    assert_eq!(free, [IndividualAddress::new(1, 1, 21), IndividualAddress::new(1, 1, 22)]);

    // What was wrong before is in nobody's way.
    ip.additional_individual_addresses = free;
    let security = ip.security.as_mut().expect("the product has IP Secure");
    security.device_management = IpServiceSecurity::Secure;
    security.tunnelling = IpServiceSecurity::Secure;
    editor.set_ip_configuration(&relay, "Set up", ip.clone(), &side).expect("it is a valid configuration");
    let stored = editor.project().devices[&relay].ip.clone().expect("it is configured");
    assert_eq!(stored.password_users.len(), 3);

    // Something new is.
    ip.additional_individual_addresses.push(IndividualAddress::new(1, 2, 1));
    let error = editor.set_ip_configuration(&relay, "Changed", ip, &side).expect_err("it is on another line");
    assert!(error.to_string().contains("outside its area/line"), "{error}");
    assert!(!error.to_string().contains("lamp"), "{error}");

    editor.set_data_secure(&relay, "Switched off", false).expect("the device follows");
    let device = &editor.project().devices[&relay];
    let plain = device.ip.clone().expect("it is still configured");
    assert!(!device.data_secure.is_enabled());
    assert!(plain.password_users.is_empty());
    assert_eq!(plain.security.expect("the product has it").tunnelling, IpServiceSecurity::Plain);

    editor.undo().expect("undo").expect("one step");
    assert_eq!(editor.project().devices[&relay].ip, Some(stored));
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
fn the_texts_of_an_object_stay_while_it_is_hidden() {
    let (_directory, mut editor) = bench();
    let texts = ObjectTexts { name: Some("Ceiling".into()), ..ObjectTexts::default() };
    editor.set_object_texts(&id("button"), "Renamed the object", 0, texts.clone()).expect("the project takes them");

    // Without a link the texts are all that is said of the object, and with 42
    // the product does not have it.
    let unlink = |product: &mut ProductEditor| product.set_group_addresses(0, &[]);
    editor.edit_device(&id("button"), "Changed button", unlink).expect("the link can go");
    set_level(&mut editor, "button", 42).expect("level is in range");
    let button = &editor.project().devices["button"];
    assert!(button.objects.is_empty(), "a load would refuse the object");
    assert_eq!(button.inactive_objects[OBJECT].texts, texts);

    editor.close_device(&id("button"));
    open(&mut editor, "button");
    set_level(&mut editor, "button", 60).expect("level is in range");
    assert_eq!(editor.project().devices["button"].objects[&0].texts, texts);

    let label = "Renamed the object";
    editor.set_object_texts(&id("button"), label, 0, ObjectTexts::default()).expect("the project takes them");
    assert!(!editor.project().devices["button"].objects.contains_key(&0), "there is nothing left to say of it");
}

/// An import puts links of hidden objects there, which an edit does not.
#[test]
fn an_object_that_is_shown_again_has_its_links_and_flags() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");
    let hidden = format!("inactive object \"{OBJECT}\" {{ on lights flags {{ read true }} }}");
    let source = editor.project().source().to_owned();
    let (before, after) = source.split_once("object 0 {").expect("the button has an object");
    let (_, after) = after.split_once('}').expect("it ends");
    editor.edit_project("Hid the object", |_| Ok(format!("{before}{hidden}{after}"))).expect("the project takes it");

    let read = ObjectFlagOverrides { read: Some(true), ..Default::default() };
    let state = |editor: &ProjectEditor| {
        let button = &editor.project().devices["button"];
        let flags = editor.device(&id("button")).expect("button is open").view().object_flag_overrides.get(&0).copied();
        (button.objects.len(), button.inactive_objects.len(), links(editor, "button"), flags)
    };
    let (is_hidden, is_shown) = ((0, 1, String::new(), None), (1, 0, "1/0/1".to_owned(), Some(read)));
    assert_eq!(state(&editor), is_hidden);

    set_level(&mut editor, "button", 60).expect("level is in range");
    assert_eq!(state(&editor), is_shown, "the open device follows the project");
    editor.undo().expect("undo").expect("an edit");
    assert_eq!(state(&editor), is_hidden);
    editor.redo().expect("redo").expect("an edit");
    assert_eq!(state(&editor), is_shown);

    // Unlinked, it can be hidden without a trace of it in the next load.
    let unlink = |product: &mut ProductEditor| product.set_group_addresses(0, &[]);
    editor.edit_device(&id("button"), "Changed button", unlink).expect("the link can go");
    set_level(&mut editor, "button", 42).expect("level is in range");
    assert_eq!(state(&editor), is_hidden);
    assert_eq!(editor.project().devices["button"].inactive_objects[OBJECT].flags, read);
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

/// A value stays with the project while its parameter is hidden. The device
/// has the default then, as it has after a load.
#[test]
fn the_value_of_a_hidden_parameter_waits_for_it() {
    let (_directory, mut editor) = bench();
    let enter = |editor: &mut ProjectEditor, parameter: &str, value| {
        let edit = |product: &mut crate::ProductEditor| {
            product.enter_parameter(parameter, ParameterValue::Integer(value)).expect("the product takes it")
        };
        editor.edit_device(&id("button"), "Changed button", edit).expect("the project takes it")
    };
    let state = |editor: &ProjectEditor| {
        let device = &editor.project().devices[&id("button")];
        let ids = |list: &[zweidraehte_project::ParameterAssignment]| {
            list.iter().map(|parameter| parameter.id.clone()).collect::<Vec<_>>()
        };
        let shown =
            editor.device(&id("button")).expect("button is open").view().device.get_parameter_value(DELAY).cloned();

        (ids(&device.parameters), ids(&device.inactive_parameters), shown)
    };
    let delay = |value| Some(ParameterValue::Integer(value));
    let both = [LEVEL, DELAY].map(str::to_owned).to_vec();

    enter(&mut editor, LEVEL, 70);
    enter(&mut editor, DELAY, 9);
    assert_eq!(state(&editor), (both.clone(), Vec::new(), delay(9)));

    enter(&mut editor, LEVEL, 42);
    assert_eq!(state(&editor), (vec![LEVEL.into()], vec![DELAY.into()], delay(0)));
    assert!(editor.project().source().contains(&format!("inactive param \"{DELAY}\" = 9")));

    // The device is made again from the project, which knows of the value.
    editor.undo().expect("undo").expect("an edit");
    assert_eq!(state(&editor), (both.clone(), Vec::new(), delay(9)));
    editor.redo().expect("redo").expect("an edit");
    assert_eq!(state(&editor), (vec![LEVEL.into()], vec![DELAY.into()], delay(0)));

    enter(&mut editor, LEVEL, 70);
    assert_eq!(state(&editor), (both, Vec::new(), delay(9)));
}

/// What a coupler passes on belongs to its address, so it comes and goes with
/// that.
#[test]
fn the_coupler_of_a_line_can_leave_it_and_come_back() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("project.knx");
    let source = PROJECT.replace(
        "address 1.1.20 data_secure enabled object 0 { on lights }",
        "address 1.1.0 routing filter data_secure enabled",
    );
    assert_ne!(source, PROJECT);
    fs::write(&path, &source).expect("project is written");
    let mut editor = ProjectEditor::open(path).expect("project opens");

    let relay = id("relay");
    let line = SegmentRef::main(1, 1);
    let head = Some(IndividualAddress::new(1, 1, 0));
    let before = editor.project().devices[&relay].clone();
    let back = editor.placing(&relay, Some(line), head).expect("it has a policy already");

    let away = editor.placing(&relay, None, None).expect("any device can leave its line");
    editor.apply_topology(&away).expect("nothing holds it");
    let device = &editor.project().devices[&relay];
    assert_eq!((device.place, device.address, device.routing, device.medium), (None, None, None, None));

    editor.apply_topology(&back).expect("its address is free");
    let device = &editor.project().devices[&relay];
    assert_eq!((device.place, device.address, device.routing), (before.place, before.address, before.routing));

    // Any other address has no policy.
    let along = editor.placing(&relay, Some(line), Some(IndividualAddress::new(1, 1, 5))).expect("no product is asked");
    editor.apply_topology(&along).expect("the address is free");
    assert_eq!(editor.project().devices[&relay].routing, None);
}
