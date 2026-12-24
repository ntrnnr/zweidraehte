//! The file of the import tests, which is imported, exported and imported
//! again.

use std::path::PathBuf;

use zweidraehte_ets_files::archive::{KnxprojArchive, RawArchive};
use zweidraehte_ets_files::installation::Secret;
use zweidraehte_ets_files::signing::verify_directory_signature;

use super::*;
use crate::ets_import::import_ets_project;
use crate::ets_import::tests::file;

fn converter_key() -> ConverterKey {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../converter_key.xml");
    ConverterKey::from_file(path).expect("converter key loads")
}

/// Import `file` into the directory `name` of `directory`.
fn import(file: &Path, password: Option<&str>, directory: &tempfile::TempDir, name: &str) -> PathBuf {
    let project = directory.path().join(name).join("project.knx");
    std::fs::create_dir(project.parent().expect("it is in a directory")).expect("directory is made");
    import_ets_project(file, password, None, &project).expect("the file can be imported");

    project
}

/// The project in the file at `path`, without its products.
fn read(path: &Path, password: Option<&str>) -> EtsProject {
    let bytes = std::fs::read(path).expect("the file is there");
    KnxprojArchive::from_bytes(&bytes).expect("it is an archive").read_project(password).expect("it has a project")
}

/// The signature of each directory in the archive at `path` is right.
fn check_signatures(path: &Path) {
    let bytes = std::fs::read(path).expect("the file is there");
    let archive = RawArchive::from_bytes(&bytes).expect("it is an archive");

    for directory in ["P-0001", "M-00FA"] {
        let entries = archive.entries().iter();
        let files: Vec<_> = entries
            .filter_map(|entry| {
                Some((entry.path().strip_prefix(directory)?.strip_prefix('/')?.to_owned(), entry.bytes()))
            })
            .collect();
        let signature = archive.entry(&format!("{directory}.signature")).expect("the directory is signed").bytes();
        let signature = std::str::from_utf8(signature).expect("it is Base64");

        assert!(files.len() > 1, "{directory} has {files:?}");
        assert!(verify_directory_signature(&files, signature).expect("it can be checked").valid, "{directory}");
    }
}

/// The source of a project. The packages of its products are put together
/// anew by an export, so their digests are left out.
fn source(project: &Path) -> String {
    let source = std::fs::read_to_string(project).expect("the project is there");
    let lines = source.lines().filter(|line| !line.trim_start().starts_with("product package:"));

    lines.collect::<Vec<_>>().join("\n")
}

#[test]
fn a_project_comes_back_as_the_same_one() {
    let (directory, original) = file();
    let first = import(&original, None, &directory, "first");
    let exported = directory.path().join("exported.knxproj");

    let report = export_ets_project(&first, &exported, None, &converter_key()).expect("the project can be exported");
    assert_eq!((report.devices, report.nets, report.spaces, report.links), (7, 2, 3, 4));
    assert_eq!(report.notes, []);
    check_signatures(&exported);

    let second = import(&exported, None, &directory, "second");
    assert_eq!(source(&second), source(&first));
    assert_eq!(EtsRemains::load(&second).expect("it loads"), EtsRemains::load(&first).expect("it loads"));

    let [first, second] = [first, second].map(|project| ProjectStore::open(&project).expect("the project opens"));
    let tool_key = KeyId { scope: KeyScope::Device("kuechentaster".into()), kind: KeyKind::ToolKey };
    let password = |user_id: u8| KeyId {
        scope: KeyScope::IpUser {
            interface: "interface".into(),
            user_id: user_id.try_into().expect("literal is not zero"),
        },
        kind: KeyKind::IpPasswordHash,
    };
    for id in [tool_key, password(1), password(2), password(3)] {
        let [first, second] = [&first, &second].map(|store| {
            let keys = store.keys().expect("the project has keys");
            keys.read(&id, None).expect("the key can be read").expect("it is there").value.as_slice().to_vec()
        });
        assert_eq!(first, second, "{id:?}");
    }
}

#[test]
fn a_device_keeps_what_ets_knows_it_by() {
    let (directory, original) = file();
    let project = import(&original, None, &directory, "project");
    let exported = directory.path().join("exported.knxproj");
    export_ets_project(&project, &exported, None, &converter_key()).expect("the project can be exported");

    let project = read(&exported, None);
    assert_eq!(project.number, 1);
    assert_eq!(project.files["UserFiles/Plan.txt"], b"The plan");

    let installation = &project.installations[0];
    let line = &installation.areas[0].lines[1];
    let without_address = line.segments[0].devices.iter().filter(|device| device.address.is_none());
    assert_eq!(without_address.map(|device| device.id.as_str()).collect::<Vec<_>>(), ["DI-7", "DI-2"]);
    let unassigned: Vec<_> =
        installation.unassigned.iter().map(|device| (device.id.as_str(), device.address)).collect();
    assert_eq!(unassigned, [("DI-6", None)]);
    let button = line.segments[0].devices.iter().find(|device| device.address == Some(2)).expect("it is at 1.1.2");
    assert_eq!(button.id, "DI-1");
    assert_eq!(button.loaded_tool_key, button.tool_key, "without it ETS tries the key of the factory");
    assert_eq!(button.sequence_number, Some(4711));

    // One address is set and the other one was only seen. Both have the MAC
    // address that ETS has seen.
    let backbone = &installation.areas[0].lines[0].segments[0].devices;
    let ip = |address: u8| {
        let device = backbone.iter().find(|device| device.address == Some(address)).expect("it is on the backbone");
        let ip = device.ip.as_ref().expect("it has a configuration");
        (ip.is_fixed, ip.address, device.rest.to_xml())
    };
    let (is_fixed, address, rest) = ip(1);
    assert_eq!((is_fixed, address), (true, Some([192, 0, 2, 7])));
    assert!(rest.contains("00:00:5E:00:53:01") && !rest.contains("192.0.2.7"), "{rest}");
    let (is_fixed, address, rest) = ip(9);
    assert_eq!((is_fixed, address), (false, Some([192, 0, 2, 8])));
    assert!(rest.contains("00:00:5E:00:53:02"), "{rest}");

    // ETS has every value that is not the declared one, wherever it is from.
    // Its parameters are named with the application program and its objects
    // without it. ETS cannot read them otherwise.
    assert!(button.parameters.iter().all(|parameter| parameter.reference.starts_with("M-00FA_A-1_")));
    assert!(!button.objects.is_empty() && button.objects.iter().all(|object| !object.reference.contains("_A-")));
    let value = |reference: &str| {
        let reference = format!("M-00FA_A-1_{reference}");
        let parameter = button.parameters.iter().find(|parameter| parameter.reference == reference);
        parameter.map(|parameter| parameter.value.as_str())
    };
    assert_eq!([value("P-4_R-4"), value("P-5_R-5"), value("P-6_R-6")], [Some("7"), Some("3"), Some("Mo")]);

    // The module inside the second page has the rounds of the page as well.
    let modules: Vec<_> = button.modules.iter().map(|module| module.id.as_str()).collect();
    assert_eq!(modules, ["MD-1_M-1_MI-1", "MD-1_M-1_MI-2", "MD-1_M-1_MI-2_SM-1_M-3_MI-1"]);

    // It has the part of the number that it adds to the one of the page.
    let arguments = |module: usize| button.modules[module].arguments.as_slice();
    assert_eq!(arguments(1), [("MD-1_A-1".to_owned(), "11".to_owned())]);
    assert_eq!(arguments(2), [("SM-1_A-1".to_owned(), "50".to_owned())]);
}

#[test]
fn a_password_protects_the_project() {
    let (directory, original) = file();
    let project = import(&original, None, &directory, "project");
    let exported = directory.path().join("exported.knxproj");
    export_ets_project(&project, &exported, Some("hidden"), &converter_key()).expect("the project can be exported");

    let bytes = std::fs::read(&exported).expect("the file is there");
    for password in [None, Some("wrong")] {
        let archive = KnxprojArchive::from_bytes(&bytes).expect("it is an archive");
        assert!(archive.read_project(password).is_err(), "{password:?} opens it");
    }

    let again = import(&exported, Some("hidden"), &directory, "again");
    assert_eq!(source(&again), source(&project));
}

#[test]
fn a_hidden_object_keeps_its_links_in_ets() {
    let (directory, original) = file();
    let project = import(&original, None, &directory, "project");
    let exported = directory.path().join("exported.knxproj");

    // A level of 0 hides the objects of the second page.
    let source = std::fs::read_to_string(&project).expect("the project is there");
    let changed = source.replacen("::", "\u{0}", 1);
    let level = changed.lines().find(|line| line.contains('\u{0}')).expect("a page has a level");
    let hidden = level.replace("= 5", "= 0");
    assert_ne!(level, hidden);
    let source = changed.replace(level, &hidden).replace('\u{0}', "::");
    std::fs::write(&project, source).expect("the project is written");

    let report = export_ets_project(&project, &exported, None, &converter_key()).expect("the project can be exported");
    let button = ProjectDeviceId::new("kuechentaster").expect("literal is an identifier");
    // The status is in a module that the page now has none of, and ETS has no
    // name for it. The project keeps it.
    let status = ExportNote::ObjectInactive { device: button.clone(), object: "61".into() };
    assert_eq!((report.notes, report.links), (vec![status], 1), "the link is that of the other push button");

    let again = ProjectStore::open(import(&exported, None, &directory, "again")).expect("the project opens");
    let button = &again.authored().devices[&button];
    let links: Vec<_> = button.inactive_objects.values().map(|object| object.memberships.len()).collect();
    assert_eq!((button.objects.len(), links), (0, vec![1, 2]));
}

/// A device that is not commissioned securely has passwords all the same.
#[test]
fn passwords_that_are_not_in_use_come_back() {
    let (directory, original) = file();
    let project = import(&original, None, &directory, "project");
    let exported = directory.path().join("exported.knxproj");
    export_ets_project(&project, &exported, None, &converter_key()).expect("the project can be exported");

    let project = read(&exported, None);
    let devices = &project.installations[0].areas[0].lines[0].segments[0].devices;
    let open = devices.iter().find(|device| device.address == Some(9)).expect("it is at 1.0.9");
    assert!(open.tool_key.is_none());
    assert!(open.are_passwords_loaded, "ETS would load them again");
    let spelled = |secret: &Option<Secret>| secret.as_ref().map(|secret| secret.expose().to_owned());
    assert_eq!(spelled(&open.authentication_code).as_deref(), Some("unused"));
    assert_eq!(spelled(&open.management_password).as_deref(), Some("unused"));
    let tunnels: Vec<_> = open.interfaces.iter().map(|tunnel| (tunnel.number, spelled(&tunnel.password))).collect();
    assert_eq!(tunnels, [(2, Some("spare tunnel".to_owned()))]);
}

#[test]
fn a_date_gets_the_time_that_ets_writes_with_it() {
    assert_eq!(date_time("2026-01-31"), "2026-01-31T00:00:00Z");
    assert_eq!(date_time("2026-01-31T10:00:00Z"), "2026-01-31T10:00:00Z");
}
