use super::*;
use crate::tests::secure_fixture;
use crate::{ProjectStatusCache, ProjectStatusRequest, SerialAddressingSupport};
use std::fs;
use zweidraehte_download::DownloadOptions;
use zweidraehte_ets_files::MasterData;
use zweidraehte_project::ProjectStoreError;

fn empty_project() -> (tempfile::TempDir, ProjectOperationInputs) {
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    fs::write(&path, "# project\n").expect("source");

    let inputs = ProjectOperationInputs::load(
        ProjectStore::open(&path).expect("reader"),
        ProjectInputRequest {
            selected: &[],
            selection: BatchSelection::All,
            task: ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
            sources: Default::default(),
        },
        || Ok(None),
    )
    .expect("read-only acquisition");
    (directory, inputs)
}

fn secure_inputs(selection: BatchSelection, task: ProjectTask) -> (tempfile::TempDir, ProjectOperationInputs) {
    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    fs::write(&path, fixture.project.source()).expect("source");

    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let selected = vec![ProjectDeviceId::new("receiver").expect("literal is an identifier")];
    let scope = crate::product_scope(store.authored(), &selected, selection, task);

    // Reuse semantic product fixtures; their package-reader contract is tested
    // by ETS-files. Filesystem acquisition itself is exercised independently.
    let inputs = ProjectOperationInputs {
        store,
        resources: ProductInputs {
            products: fixture.products,
            unavailable: BTreeMap::new(),
            master_data: fixture.catalogs,
        },
        keyring: Some(fixture.keyring),
        selected,
        selection,
        task,
        scope,
        files: FileRevision::capture(ProjectStore::input_files(&path)).expect("revision"),
    };
    (directory, inputs)
}

#[test]
fn acquisition_and_planning_require_explicit_initialization_and_retain_exclusion() {
    let (directory, mut inputs) = empty_project();
    let plan = inputs.plan().expect("empty plan");
    assert_eq!(inputs.requirements(&plan), [ProjectSetupRequirement::InitializeProject]);
    assert!(!directory.path().join(".zweidraehte").exists());
    assert!(!directory.path().join("keys.toml").exists());
    assert!(matches!(inputs.begin_session(), Err(Error::ProjectSetup(ProjectSetupRequirement::InitializeProject))));

    inputs.initialize().expect("authorized initialization");
    assert_eq!(inputs.state_requirement(), None);
    let session = inputs.begin_session().expect("acquire writer");
    assert!(matches!(inputs.begin_session(), Err(Error::ProjectStore(ProjectStoreError::Locked))));
    drop(session);
    inputs.begin_session().expect("released writer");
}

#[test]
fn operation_acquisition_rejects_changed_saved_source_and_loader_inputs() {
    let (_directory, inputs) = empty_project();
    let path = inputs.store().project_path();

    let request = ProjectInputRequest {
        selected: &[],
        selection: BatchSelection::All,
        task: ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
        sources: Default::default(),
    };

    let stale = ProjectStore::open(path).expect("old source");

    fs::write(path, "# newer source\n").expect("external editor");

    assert!(matches!(ProjectOperationInputs::load(stale, request, || Ok(None)), Err(Error::OperationInputsChanged)));

    let current = ProjectStore::open(path).expect("current source");
    let changed = ProjectOperationInputs::load(current, request, || {
        fs::write(path, "# changed during loading\n").expect("external editor");
        Ok(None)
    });

    assert!(matches!(changed, Err(Error::OperationInputsChanged)));

    // The keyring's file is watched like the project's.
    let keyring = path.with_file_name("project.knxkeys");
    fs::write(&keyring, "first export").expect("keyring file");

    let mut keyed = request;
    keyed.sources.keyring_path = Some(&keyring);

    let current = ProjectStore::open(path).expect("current source");
    ProjectOperationInputs::load(current, keyed, || Ok(None)).expect("unchanged keyring file");

    let current = ProjectStore::open(path).expect("current source");
    let exported = ProjectOperationInputs::load(current, keyed, || {
        fs::write(&keyring, "second export").expect("external export");
        Ok(None)
    });

    assert!(matches!(exported, Err(Error::OperationInputsChanged)));
}

#[test]
fn partial_initialization_requires_recovery_without_creating_missing_files() {
    for missing_index in [1, 2] {
        let (_directory, mut inputs) = empty_project();
        inputs.initialize().expect("initialize");
        let path = inputs.store().project_path();
        let missing = ProjectStore::input_files(path).nth(missing_index).expect("sidecar path");
        fs::remove_file(&missing).expect("lost sidecar");

        if missing_index == 2 {
            // A surviving journal with no snapshot is corrupt, not merely
            // uninitialized. Exercise loss of the complete state here.
            fs::remove_file(ProjectStore::input_files(path).nth(3).expect("journal path")).expect("lost journal");
        }

        let inputs = ProjectOperationInputs::load(
            ProjectStore::open(path).expect("partial project"),
            ProjectInputRequest {
                selected: &[],
                selection: BatchSelection::All,
                task: ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
                sources: Default::default(),
            },
            || Ok(None),
        )
        .expect("read-only acquisition");

        assert_eq!(inputs.state_requirement(), Some(ProjectSetupRequirement::RecoverProject));
        assert!(matches!(inputs.begin_session(), Err(Error::ProjectSetup(ProjectSetupRequirement::RecoverProject))));
        assert!(!missing.exists());
    }
}

#[test]
fn queued_inputs_cannot_silently_accept_new_credentials_or_state() {
    for input in 0..4 {
        let (_directory, mut inputs) = empty_project();
        inputs.initialize().expect("initialize");
        let path = ProjectStore::input_files(inputs.store().project_path()).nth(input).expect("input path");
        let mut bytes = fs::read(&path).expect("original input");
        bytes.push(b'\n');
        fs::write(&path, bytes).expect("external edit");
        assert!(matches!(inputs.begin_session(), Err(Error::OperationInputsChanged)));
        assert!(
            ProjectStore::open(inputs.store().project_path()).expect("reader").into_writer().is_ok(),
            "failed setup releases the writer"
        );
    }
}

#[test]
fn keyring_revision_survives_explicit_project_initialization() {
    let (_directory, inputs) = empty_project();
    let path = inputs.store().project_path();
    let keyring_path = path.with_file_name("import.knxkeys");
    fs::write(&keyring_path, "decrypted by caller").expect("keyring input");

    let mut inputs = ProjectOperationInputs::load(
        ProjectStore::open(path).expect("reader"),
        ProjectInputRequest {
            selected: &[],
            selection: BatchSelection::All,
            task: ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
            sources: ProjectInputSources { keyring_path: Some(&keyring_path), ..Default::default() },
        },
        || Ok(None),
    )
    .expect("inputs");
    inputs.initialize().expect("initialize");
    fs::write(keyring_path, "different credentials").expect("external keyring edit");

    assert!(matches!(inputs.begin_session(), Err(Error::OperationInputsChanged)));
}

#[test]
fn operation_and_status_loading_share_read_only_empty_scope_policy() {
    let (directory, inputs) = empty_project();
    let unused = directory.path().join("unused-master.xml");
    let mut cache = ProjectStatusCache::default();
    let status = cache
        .load(
            ProjectStatusRequest {
                project_path: inputs.store().project_path(),
                draft: None,
                scope: None,
                master_data: Some(&unused),
                keyring_path: None,
            },
            || Ok(None),
            |_, _, _| {},
        )
        .expect("empty status");
    assert!(inputs.plan().expect("plan").devices().is_empty());
    assert!(status.snapshot().expect("snapshot").scope().is_empty());
    assert!(!directory.path().join(".zweidraehte").exists());
}

#[test]
fn owned_and_borrowed_planning_keep_selection_task_catalogs_and_requirements() {
    for selection in [BatchSelection::Selected, BatchSelection::All, BatchSelection::AllStale] {
        for task in [
            ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
            ProjectTask::Update,
            ProjectTask::Load(DownloadOptions::APPLICATION),
            ProjectTask::Unload(DownloadOptions::APPLICATION),
        ] {
            let (_directory, inputs) = secure_inputs(selection, task);
            let owned = inputs.plan().expect("owned plan");

            let borrowed = inputs.planner().plan(&inputs.selected, selection, task).expect("borrowed plan");

            assert_eq!(owned.devices().len(), if selection == BatchSelection::Selected { 1 } else { 2 });
            assert_eq!(inputs.requirements(&owned), inputs.requirements(&borrowed));

            for (left, right) in owned.devices().iter().zip(borrowed.devices()) {
                assert_eq!(left.id(), right.id());
                assert_eq!(left.task(), task);
                assert_eq!(left.options(), right.options());
                assert_eq!(left.status(), right.status());
                assert_eq!(left.serial_target(), right.serial_target());
                assert_eq!(left.serial_addressing(), SerialAddressingSupport::Supported);

                let catalog =
                    inputs.programming_inputs().master_data.for_product(left.device().product()).expect("catalog");

                assert!(std::sync::Arc::ptr_eq(
                    &std::sync::Arc::clone(&catalog),
                    left.device().product().master_data().expect("bound catalog")
                ));
            }
        }
    }
}

#[test]
fn the_programming_button_is_a_physical_requirement_only_while_chosen() {
    let (_directory, inputs) =
        secure_inputs(BatchSelection::Selected, ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS));
    let mut plan = inputs.plan().expect("plan");
    let id = inputs.selected[0].clone();
    let physical = |plan: &ProgrammingBatchPlan| {
        inputs
            .requirements(plan)
            .iter()
            .any(|requirement| matches!(requirement, ProjectSetupRequirement::PhysicalTarget { .. }))
    };

    assert!(!physical(&plan), "the known serial number reaches the device");

    plan.use_programming_button(&id, true).expect("button");

    assert!(inputs.requirements(&plan).contains(&ProjectSetupRequirement::PhysicalTarget { device: id.clone() }));

    plan.use_programming_button(&id, false).expect("serial number again");

    assert!(!physical(&plan));
}

#[test]
fn bcu1_and_unknown_masks_keep_serial_metadata_without_selecting_serial_management() {
    use zweidraehte_ets_files::product::SelectedProduct;

    for (mask, model, expected) in [
        ("MV-0012", "Bcu1", SerialAddressingSupport::Unsupported),
        ("MV-FFFF", "Future", SerialAddressingSupport::Unknown),
        ("", "SystemB", SerialAddressingSupport::Unknown),
    ] {
        for task in
            [ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS), ProjectTask::Unload(DownloadOptions::APPLICATION)]
        {
            let (_directory, mut inputs) = secure_inputs(BatchSelection::Selected, task);
            let id = inputs.selected[0].clone();
            let mut document = inputs.resources.products[&id].document().clone();
            document.manufacturer_data.manufacturer.application_programs.programs[0].mask_version = mask.into();

            let product = ProjectProduct::new(SelectedProduct::from_document(document, None, None).expect("product"));
            inputs.resources.products.insert(id.clone(), product);

            let catalog: MasterData = format!(
                r#"
                <KNX xmlns="http://knx.org/xml/project/23"><MasterData Version="1"><MaskVersions>
                  <MaskVersion Id="{}" MaskVersion="65535" Name="target" ManagementModel="{model}"/>
                </MaskVersions></MasterData></KNX>"#,
                if mask.is_empty() { "MV-07B0" } else { mask }
            )
            .parse()
            .expect("catalog");

            inputs.resources.master_data = ProjectMasterData::with_installation(std::sync::Arc::new(catalog));

            let plan = inputs.plan().expect("management-only plan");
            let device = plan.device(&id).expect("target");
            assert!(device.serial_number().is_some(), "metadata remains available");
            assert_eq!(device.serial_addressing(), expected);
            assert_eq!(device.serial_target(), None);

            let physical = inputs.requirements(&plan).contains(&ProjectSetupRequirement::PhysicalTarget { device: id });
            assert_eq!(physical, device.mutates_address(), "only an address needs the programming button");
        }
    }
}

#[test]
fn a_tool_key_is_generated_whether_or_not_the_certificate_is_known() {
    let (_directory, mut inputs) =
        secure_inputs(BatchSelection::Selected, ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS));

    let receiver = zweidraehte_client::IndividualAddress::new(1, 1, 10);

    inputs.keyring = Some(Keyring::new("fixture".into(), "test".into(), "test".into()));

    let generation = ProjectSetupRequirement::GenerateToolKey {
        device: ProjectDeviceId::new("receiver").expect("literal is an identifier"),
    };

    // The load asks for the certificate once it has the serial number.
    let plan = inputs.plan().expect("the device is planned without its certificate");
    assert!(inputs.requirements(&plan).contains(&generation));

    inputs.keyring = Some(
        inputs
            .keyring
            .take()
            .expect("keyring")
            .with_devices(vec![zweidraehte_client::security::KeyringDevice::new(receiver).with_fdsk([0x11; 16])]),
    );
    let plan = inputs.plan().expect("FDSK permits initial commissioning");

    assert!(inputs.requirements(&plan).contains(&generation));
}

/// An installation that imported a project has seen every device's package.
/// Whatever scope a request compiles, the rest of the project advances the
/// installation too, through a reused cache as through a fresh one.
#[test]
fn every_scope_selects_the_master_data_of_the_whole_project() {
    use zweidraehte_ets_files::MasterDataError;
    use zweidraehte_ets_files::product::SelectedProduct;

    let xml = |schema: u16, version: u64| {
        format!(r#"<KNX xmlns="http://knx.org/xml/project/{schema}"><MasterData Version="{version}" /></KNX>"#)
    };
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("knx_master.xml");
    fs::write(&path, xml(23, 198)).expect("installation catalog writes");

    // Products whose packages carry Master Data of their own: one as old as
    // the installation, one a table newer, one of a newer project schema.
    let packaged = |schema: u16, version: u64| {
        let document = zweidraehte_ets_files::runtime::parser::parse_application_program(
            zweidraehte_ets_files::product::fixtures::SYSTEM7_MTXML,
        )
        .expect("product parses");
        let package = xml(schema, version);
        ProjectProduct::new(SelectedProduct::from_document(document, None, Some(&package)).expect("product"))
    };
    let id = |name: &str| ProjectDeviceId::new(name).expect("literal is an identifier");
    let (old, newer, newer_schema) = (packaged(23, 198), packaged(23, 199), packaged(24, 1));

    let select = |cache: &mut ProjectResourceCache, scope: &[&ProjectProduct], others: &[ProjectProduct]| {
        let products = scope.iter().enumerate().map(|(index, product)| (id(&format!("d{index}")), (*product).clone()));
        let mut files = FileRevision::capture(std::iter::empty()).expect("empty revision");
        cache.master_data(&products.collect(), others, Some(&path), CatalogAcquisition::Automatic, &mut files)
    };
    let version = |selected: Result<ProjectMasterData>| {
        selected.expect("selects").for_product(old.product()).expect("installation").document_version().to_owned()
    };

    // Without the newer package anywhere in the project, the installation stays.
    assert_eq!(version(select(&mut ProjectResourceCache::default(), &[&old], &[])), "198");

    // With it in the project, every scope compiles against its table, through
    // one cache in either order and through a fresh cache each time.
    let scopes: [(&[&ProjectProduct], Vec<ProjectProduct>); 2] =
        [(&[&old], vec![newer.clone()]), (&[&old, &newer], vec![])];
    for order in [[0, 1], [1, 0]] {
        let mut reused = ProjectResourceCache::default();
        for index in order {
            let (scope, others) = &scopes[index];
            assert_eq!(version(select(&mut ProjectResourceCache::default(), scope, others)), "199", "fresh cache");
            assert_eq!(version(select(&mut reused, scope, others)), "199", "reused cache");
        }
    }

    // A package the installation refuses fails only the work that compiles it.
    let mut reused = ProjectResourceCache::default();
    assert_eq!(version(select(&mut reused, &[&old], std::slice::from_ref(&newer_schema))), "198");
    assert!(matches!(
        select(&mut reused, &[&old, &newer_schema], &[]),
        Err(Error::MasterDataLoad(MasterDataError::NewerPackageSchema { package: 24, installation: 23 }))
    ));
}
