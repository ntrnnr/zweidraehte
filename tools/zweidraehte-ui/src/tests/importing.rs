//! A project of ETS, from the dialog to the report.

use std::io::{Cursor, Write as _};

use zip::write::{FileOptions, SimpleFileOptions};
use zip::{AesMode, ZipWriter};

use super::*;

const INFORMATION: &str = r#"<KNX xmlns="http://knx.org/xml/project/13"><Project Id="P-0001"><ProjectInformation Name="School"/></Project></KNX>"#;
const INSTALLATION: &str = r#"<KNX xmlns="http://knx.org/xml/project/13"><Project Id="P-0001"><Installations><Installation Name="">
  <Topology><Area Address="1" Name="Ground"><Line Address="1" Name="Class rooms" MediumTypeRefId="MT-0"/></Area>
    <UnassignedDevices><DeviceInstance Id="P-0001-0_DI-1" Name="Spare"/></UnassignedDevices></Topology>
  <Buildings><BuildingPart Type="Building" Name="Main building"></BuildingPart></Buildings><P2PLinks><P2PLink/></P2PLinks>
  <GroupAddresses><GroupRanges><GroupRange RangeStart="1" RangeEnd="2047" Name="Lights"><GroupRange RangeStart="1" RangeEnd="255" Name="Switching">
    <GroupAddress Id="P-0001-0_GA-1" Address="1" Name="Class room light" DatapointType="DPST-1-1"/>
  </GroupRange></GroupRange></GroupRanges></GroupAddresses>
</Installation></Installations></Project></KNX>"#;

fn zipped(files: &[(&str, &[u8])], options: FileOptions<'_, ()>) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, contents) in files {
        writer.start_file(*path, options).expect("entry starts");
        writer.write_all(contents).expect("entry writes");
    }

    writer.finish().expect("archive finishes").into_inner()
}

/// `school.knxproj` in a directory of its own.
fn school(password: Option<&str>) -> Project {
    let plain = SimpleFileOptions::default();
    let bytes = match password {
        None => {
            zipped(&[("P-0001/project.xml", INFORMATION.as_bytes()), ("P-0001/0.xml", INSTALLATION.as_bytes())], plain)
        }
        Some(password) => {
            let files = [("project.xml", INFORMATION.as_bytes()), ("0.xml", INSTALLATION.as_bytes())];
            let inner = zipped(&files, plain.with_aes_encryption(AesMode::Aes256, password));
            zipped(&[("P-0001.zip", &inner)], plain)
        }
    };

    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let path = directory.path().join("school.knxproj");
    fs::write(&path, bytes).expect("a new file can be written");

    Project { path, _directory: directory }
}

/// Agree to the import. The window does not settle while it runs, as it shows
/// that something goes on.
fn start(harness: &mut Harness<'_, App>) {
    harness.get_by_role_and_label(Role::Button, "Import").click();
    harness.step();
}

/// Go on until `text` is there: the import is on a thread of its own.
pub(super) fn wait_for(harness: &mut Harness<'_, App>, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !has_text(harness, text) {
        assert!(Instant::now() < deadline, "no {text:?}");
        thread::sleep(Duration::from_millis(10));
        harness.step();
    }
    harness.run();
}

#[test]
fn a_file_is_imported_opened_and_reported() {
    let file = school(None);
    let mut harness = window(Theme::Light, None);
    harness.state_mut().import(file.path.clone());
    harness.run();
    start(&mut harness);

    wait_for(&mut harness, "school is imported");
    assert!(has_text(&harness, "Devices: 0 · Group addresses: 1"));
    assert!(has_text(&harness, "Devices that are missing because they were on no line"));
    assert!(has_text(&harness, "P2PLinks (1)"));

    let target = file.path.with_file_name("school").join("school.knx");
    let target = target.canonicalize().expect("the project is there");
    assert_eq!(harness.state_mut().editor_mut().path(), target);
    assert!(source_of(&mut harness).contains("net class_room_light : 1.001"));

    press(&mut harness, "Close");
    assert!(!has_text(&harness, "school is imported"));
}

#[test]
fn a_protected_file_asks_for_its_password_and_a_taken_folder_for_another() {
    let file = school(Some("open sesame"));
    let mut harness = window(Theme::Dark, None);
    harness.state_mut().import(file.path.clone());
    harness.run();
    assert!(harness.query_by_label("Project password").is_none());

    start(&mut harness);
    wait_for(&mut harness, "The file is protected.");
    for (password, answer) in [("sesame", "The password is wrong."), ("open sesame", "school is imported")] {
        let field = harness.get_by_role_and_label(Role::PasswordInput, "Project password");
        field.focus();
        harness.run();
        harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
        harness.get_by_role_and_label(Role::PasswordInput, "Project password").type_text(password);
        harness.run();
        start(&mut harness);
        wait_for(&mut harness, answer);
    }
    press(&mut harness, "Close");

    harness.state_mut().import(school(None).path.clone());
    harness.state_mut().import(file.path.clone());
    harness.run();
    start(&mut harness);
    wait_for(&mut harness, "There is a project in this folder already.");
}
