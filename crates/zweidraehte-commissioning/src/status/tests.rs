use super::*;
use crate::tests::secure_fixture;
use std::path::PathBuf;
use zweidraehte_project::{KeyOrigin, MutableProjectState};

#[test]
fn partial_scopes_merge_only_with_the_same_complete_input_revision() {
    let fixture = secure_fixture();
    let receiver = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let sender = ProjectDeviceId::new("sender").expect("literal is an identifier");
    let planner = ProjectPlanner::new(&fixture.project, &fixture.products)
        .with_state(&fixture.state)
        .with_keyring(&fixture.keyring)
        .with_master_data(&fixture.catalogs);
    let mut first = planner.programming_snapshot_for(&BTreeSet::from([receiver.clone()])).expect("receiver status");
    let second = planner.programming_snapshot_for(&BTreeSet::from([sender.clone()])).expect("sender status");
    assert_eq!(first.revision(), second.revision());
    first.merge(second);
    assert_eq!(first.scope(), &BTreeSet::from([receiver.clone(), sender.clone()]));
    assert!(first.view().statuses.contains_key(&sender));

    // state_id and format version deliberately stay fixed.
    let mut changed = fixture.state.clone();
    changed.client_next += 1;
    let newer = ProjectPlanner::new(&fixture.project, &fixture.products)
        .with_state(&changed)
        .with_keyring(&fixture.keyring)
        .with_master_data(&fixture.catalogs)
        .programming_snapshot_for(&BTreeSet::from([receiver.clone()]))
        .expect("new durable evidence");
    assert_ne!(first.revision(), newer.revision());
    first.merge(newer);
    assert_eq!(first.scope(), &BTreeSet::from([receiver]));
    assert!(!first.view().statuses.contains_key(&sender), "cross-revision rows must become unknown");
}

#[test]
fn snapshot_retains_the_catalog_resolution_diagnostic_of_each_device() {
    let fixture = secure_fixture();
    let catalog: zweidraehte_ets_files::MasterData =
        r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Version="1" /></KNX>"#
            .parse()
            .expect("inspectable empty catalog");
    let catalogs = ProjectMasterData::with_installation(std::sync::Arc::new(catalog));
    let scope = fixture.project.devices.keys().cloned().collect();
    let snapshot = ProjectPlanner::new(&fixture.project, &fixture.products)
        .with_keyring(&fixture.keyring)
        .with_master_data(&catalogs)
        .programming_snapshot_for(&scope)
        .expect("an unbuildable device still has a status");

    // A device the catalog cannot build has nothing current, and says why.
    for id in &scope {
        assert_eq!(snapshot.view().statuses[id], zweidraehte_project::DeviceProgrammingStatus::NONE);
        assert!(snapshot.view().unbuildable[id].contains("MV-0705"), "{}", snapshot.view().unbuildable[id]);
    }
}

#[test]
fn revision_tracks_drafts_catalog_bytes_and_redacted_keyring_credentials() {
    let mut fixture = secure_fixture();
    let scope = fixture.project.devices.keys().cloned().collect();
    let snapshot = |project: &AuthoredProject, catalogs: &ProjectMasterData, keyring: &Keyring| {
        ProjectPlanner::new(project, &fixture.products)
            .with_keyring(keyring)
            .with_master_data(catalogs)
            .programming_snapshot_for(&scope)
            .expect("snapshot")
    };
    let original = snapshot(&fixture.project, &fixture.catalogs, &fixture.keyring);
    let mut draft = fixture.project.clone();
    draft.language = Some("de-DE".into());

    assert_eq!(draft.source(), fixture.project.source(), "model edits need not change source text");
    assert_ne!(original.revision(), snapshot(&draft, &fixture.catalogs, &fixture.keyring).revision());

    let changed_catalog: zweidraehte_ets_files::MasterData = std::sync::Arc::clone(&fixture.catalog)
        .source_xml()
        .replace("Version=\"1\"", "Version=\"2\"")
        .parse()
        .expect("another catalog revision");

    let changed_catalogs = ProjectMasterData::with_installation(std::sync::Arc::new(changed_catalog));
    assert_ne!(original.revision(), snapshot(&fixture.project, &changed_catalogs, &fixture.keyring).revision());

    fixture.keyring.devices[0] = fixture.keyring.devices[0].clone().with_tool_key([0x55; 16]);

    let changed = snapshot(&fixture.project, &fixture.catalogs, &fixture.keyring);
    assert_ne!(original.revision(), changed.revision());
    assert!(!format!("{changed:?}").contains("5555555555555555"));

    // A group key is an input of its own: its address was there before,
    // and only its octets change.
    let (address, key) =
        fixture.keyring.group_keys().next().map(|(address, key)| (address, *key)).expect("a group key");
    let mut rekeyed: std::collections::BTreeMap<u16, [u8; 16]> =
        fixture.keyring.group_keys().map(|(address, key)| (address, *key)).collect();
    rekeyed.insert(address, key.map(|octet| !octet));

    let equal = snapshot(&fixture.project, &fixture.catalogs, &fixture.keyring);
    assert_eq!(changed.revision(), equal.revision(), "equal inputs make one revision");

    fixture.keyring = fixture.keyring.with_group_keys(rekeyed);

    assert_ne!(changed.revision(), snapshot(&fixture.project, &fixture.catalogs, &fixture.keyring).revision());
}

fn empty_project() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, "# status test\n").expect("project source");
    (directory, path)
}

fn request(path: &Path) -> ProjectStatusRequest<'_> {
    ProjectStatusRequest { project_path: path, draft: None, scope: None, master_data: None, keyring_path: None }
}

#[test]
fn acquisition_is_read_only_and_checks_changes_during_loading_and_before_delivery() {
    let (directory, path) = empty_project();
    let mut cache = ProjectStatusCache::default();
    let inputs = cache.load(request(&path), || Ok(None), |_, _, _| {}).expect("read-only inputs");
    let snapshot = inputs.snapshot().expect("empty snapshot");

    assert!(!directory.path().join(".zweidraehte").exists());

    let changed = cache.load(
        request(&path),
        || {
            std::fs::write(&path, "# changed while loading\n").expect("external change");
            Ok(None)
        },
        |_, _, _| {},
    );

    assert!(matches!(changed, Err(Error::StatusInputsChanged)));
    assert!(
        matches!(snapshot.verify_current(), Err(Error::StatusInputsChanged)),
        "a queued response is rechecked on delivery"
    );

    // The keyring's file is an input like the project's: one that is
    // exported anew while it is being decrypted changes the acquisition.
    let keyring = directory.path().join("project.knxkeys");
    std::fs::write(&keyring, "first export").expect("keyring file");

    let keyed = || ProjectStatusRequest { keyring_path: Some(&keyring), ..request(&path) };
    cache.load(keyed(), || Ok(None), |_, _, _| {}).expect("unchanged keyring file");
    let exported = cache.load(
        keyed(),
        || {
            std::fs::write(&keyring, "second export").expect("external export");
            Ok(None)
        },
        |_, _, _| {},
    );

    assert!(matches!(exported, Err(Error::StatusInputsChanged)));
}

#[test]
fn draft_base_key_changes_and_partial_operation_evidence_invalidate_status() {
    let (_directory, path) = empty_project();
    let mut store = ProjectStore::open(&path).expect("project");
    store = store.initialize().expect("state");
    let mut cache = ProjectStatusCache::default();
    let first = cache.load(request(&path), || Ok(None), |_, _, _| {}).expect("inputs").snapshot().expect("snapshot");
    let mut writer = store.into_writer().expect("key writer");
    writer
        .keys_mut()
        .expect("keys")
        .put_device_tool_key("button", &"55".repeat(16), KeyOrigin::Manual)
        .expect("key edit");
    let store = writer.into_store();
    assert!(first.verify_current().is_err());
    let second = cache
        .load(request(&path), || Ok(None), |_, _, _| {})
        .expect("changed key inputs")
        .snapshot()
        .expect("changed key snapshot");
    assert_ne!(first.revision(), second.revision());

    let session = super::super::ProjectCommissioningSession::begin(store).expect("writer");
    session.observe_device_outgoing("00FA:00000001".into(), 500).expect("persist partial observation");
    session.finish().expect("compact");
    let third = cache
        .load(request(&path), || Ok(None), |_, _, _| {})
        .expect("evidence inputs")
        .snapshot()
        .expect("evidence snapshot");
    assert_ne!(second.revision(), third.revision());

    let draft =
        ProjectStore::open(&path).expect("saved project").authored().reparse("# unsaved intent\n").expect("draft");
    let mut accepted = request(&path);
    accepted.draft = Some((&draft, "# status test\n"));
    let inputs = cache.load(accepted, || Ok(None), |_, _, _| {}).expect("unsaved intent");
    assert_ne!(third.revision(), inputs.snapshot().expect("draft status").revision());
    assert_eq!(inputs.store().authored().source(), "# status test\n", "acquisition never saves a draft");
    let mut request = request(&path);
    request.draft = Some((&draft, "# obsolete saved source\n"));
    assert!(matches!(cache.load(request, || Ok(None), |_, _, _| {}), Err(Error::StatusInputsChanged)));
}

#[test]
fn same_state_identity_and_version_do_not_hide_changed_observations() {
    let first = MutableProjectState::new("same".into());
    let mut second = first.clone();
    second.inconsistent_devices.push("button".into());
    let project = AuthoredProject::parse("# no devices\n").expect("source");
    let products = BTreeMap::new();
    let scope = BTreeSet::new();
    let snapshot = |state| {
        ProjectPlanner::new(&project, &products)
            .with_state(state)
            .programming_snapshot_for(&scope)
            .expect("empty revision")
    };
    assert_ne!(snapshot(&first).revision(), snapshot(&second).revision());
}

/// `project` with one more device that has nothing to do with the secured net.
fn with_bystander(project: &AuthoredProject) -> AuthoredProject {
    let bystander = r#"device bystander {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "switch"
            address 1.1.12
        }
        device sender {"#;

    AuthoredProject::parse(project.source().replace("device sender {", bystander)).expect("source")
}

#[test]
fn a_missing_group_key_leaves_only_its_own_devices_unknown() {
    let fixture = secure_fixture();
    let project = with_bystander(&fixture.project);
    let product = fixture.products.values().next().expect("the fixture has products").clone();
    let products: BTreeMap<_, _> = project.devices.keys().map(|id| (id.clone(), product.clone())).collect();
    let keyring = Keyring::new("bench".into(), "test".into(), "test".into());

    let planner = ProjectPlanner::new(&project, &products).with_keyring(&keyring).with_master_data(&fixture.catalogs);
    let scope = project.devices.keys().cloned().collect();
    let snapshot = planner.programming_snapshot_for(&scope).expect("the others have a status");
    let view = snapshot.view();

    assert_eq!(view.statuses.len(), 3);
    assert_eq!(view.impact.affected.len(), 3);
    for id in ["receiver", "sender"] {
        assert!(view.unbuildable[id].contains("`lighting`"), "{}", view.unbuildable[id]);
    }
    assert!(!view.unbuildable.contains_key("bystander"), "{:?}", view.unbuildable);

    // Programming is as strict as before.
    let receiver = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let plan = planner.plan(&[receiver], BatchSelection::Selected, crate::ProjectTask::Update);
    assert!(plan.is_err_and(|error| error.to_string().contains("`lighting`")));
}

/// The receiver has to know who sends on the secured net. The bystander does
/// not.
#[test]
fn a_missing_product_leaves_only_those_unknown_that_depend_on_it() {
    let fixture = secure_fixture();
    let project = with_bystander(&fixture.project);
    let id = |name: &str| ProjectDeviceId::new(name).expect("literal is an identifier");
    let product = fixture.products.values().next().expect("the fixture has products").clone();
    let products = BTreeMap::from([(id("receiver"), product.clone()), (id("bystander"), product)]);
    let unavailable = BTreeMap::from([(id("sender"), "the archive is cut off".to_owned())]);

    let planner = ProjectPlanner::new(&project, &products)
        .with_keyring(&fixture.keyring)
        .with_master_data(&fixture.catalogs)
        .with_unavailable(&unavailable);
    let scope = project.devices.keys().cloned().collect();
    let snapshot = planner.programming_snapshot_for(&scope).expect("the others have a status");
    let view = snapshot.view();

    assert_eq!(view.statuses.len(), 3);
    assert!(view.unbuildable["sender"].contains("the archive is cut off"), "{}", view.unbuildable["sender"]);
    assert!(view.unbuildable["receiver"].contains("`sender`"), "{}", view.unbuildable["receiver"]);
    assert!(!view.unbuildable.contains_key("bystander"), "{:?}", view.unbuildable);

    // A plan needs all of them, and says what is wrong and not who else has to
    // suffer from it.
    let plan = |name| planner.plan(&[id(name)], BatchSelection::Selected, crate::ProjectTask::Update);
    assert!(plan("receiver").is_err_and(|error| error.to_string().contains("the archive is cut off")));
    plan("bystander").expect("nothing is missing for this one");
}

/// Nothing is said of the packages in the project, since there are none.
#[test]
fn a_status_is_calculated_without_the_packages() {
    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");
    let catalog = directory.path().join("knx_master.xml");
    std::fs::write(&catalog, fixture.catalog.source_xml()).expect("master data");

    let mut status = ProjectStatusRequest::new(&path);
    status.master_data = Some(&catalog);
    let inputs = ProjectStatusCache::default().load(status, || Ok(None), |_, _, _| {}).expect("the project is there");
    let snapshot = inputs.snapshot().expect("each device has a status");

    assert!(inputs.products().is_empty());
    for id in ["receiver", "sender"] {
        let reason = &snapshot.view().unbuildable[id];
        assert!(reason.contains("could not be loaded"), "{reason}");
    }
}
