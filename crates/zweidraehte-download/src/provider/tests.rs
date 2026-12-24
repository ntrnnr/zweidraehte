use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use zweidraehte_ets_files::product::fixtures::{BCU1_MTXML, SYSTEM7_MTXML};
use zweidraehte_ets_files::product::{MaterializedModule, MaterializedModuleArgument, SelectedProduct};
use zweidraehte_ets_files::runtime::Device as Editor;
use zweidraehte_ets_files::schema::*;

// ------------------------------------------------------------------------
// The whole provider path on fixture products
// ------------------------------------------------------------------------

/// Evaluate `xml` with default settings and normalize it with `links`.
fn device(xml: &str, links: Vec<ObjectMembership>) -> Device {
    let document = zweidraehte_ets_files::runtime::parser::parse_application_program(xml).expect("fixture parses");
    let selected = SelectedProduct::from_document(document, None, None).expect("product selection");
    let editor = Editor::from_product(Arc::new(selected), None, None);
    let evaluated = editor.evaluate(&[]).expect("default evaluation");

    let encoded = encode(&evaluated).expect("fixture encodes");

    let installation = InstallationConfiguration {
        object_memberships: links,
        ..InstallationConfiguration::new(IndividualAddress::new(1, 1, 7))
    };

    Device::new(evaluated.product(), installation, &encoded, ResolvedKeyMaterial::default())
        .expect("fixture normalizes")
}

/// The records without the option set, whose debug form is mostly defaults.
fn summary(device: &Device) -> String {
    let applications: Vec<_> = device
        .applications
        .iter()
        .map(|application| {
            (
                &application.id,
                application.identity,
                &application.mask_version,
                application.load_style,
                &application.segments,
                &application.fixups,
                &application.tables,
                &application.declared_objects,
                &application.parameters,
                &application.fragments,
            )
        })
        .collect();
    format!("{:#?}\n{:#?}\n{:#?}", applications, device.objects, device.selectors)
}

const BYTE_TYPE: &str = r#"<ParameterTypes>
          <ParameterType Id="PT-BYTE" Name="Byte"><TypeNumber SizeInBit="8" Type="unsignedInt" minInclusive="0" maxInclusive="255" /></ParameterType>
        </ParameterTypes>
        <Parameters>"#;

#[test]
fn system7_records() {
    let xml = SYSTEM7_MTXML
        .replace("        <Parameters>", BYTE_TYPE)
        .replace(r#"ParameterType="M-00FA_A-0306-02-0000_PT-1""#, r#"ParameterType="PT-BYTE""#)
        .replace(r#"Text="Mode" Value="0""#, r#"Text="Mode" Value="5""#);
    let group = |main, sub| GroupAddress::from_three_level(1, main, sub);
    let device =
        device(&xml, vec![ObjectMembership::additional(group(0, 2), 1), ObjectMembership::primary(group(0, 1), 1)]);

    // Position 0 is a numbering gap; object 1 is the effective one.
    assert!(!device.objects[0].active);
    assert!(device.objects[1].active);

    // The sending link comes first although it was authored second.
    assert_eq!(device.objects[1].links, [GroupLink { address: group(0, 1), sending: true }, GroupLink {
        address: group(0, 2),
        sending: false
    }]);
    insta::assert_snapshot!(summary(&device));
}

#[test]
fn bcu1_records() {
    let xml = BCU1_MTXML
        .replace("        <Parameters>", BYTE_TYPE)
        .replace(r#"ParameterType="M-00FA_A-0310-01-0000_PT-1""#, r#"ParameterType="PT-BYTE""#);
    let device = device(&xml, Vec::new());

    // The fixup lands at its absolute address inside the segment.
    assert_eq!(device.applications[0].fixups[0].location, ResourceLocation::standard_memory(0x100 + 239));
    insta::assert_snapshot!(summary(&device));
}

#[test]
fn links_must_name_an_effective_object_and_send_once() {
    let xml = SYSTEM7_MTXML
        .replace("        <Parameters>", BYTE_TYPE)
        .replace(r#"ParameterType="M-00FA_A-0306-02-0000_PT-1""#, r#"ParameterType="PT-BYTE""#);
    let document = zweidraehte_ets_files::runtime::parser::parse_application_program(&xml).expect("fixture parses");
    let selected = SelectedProduct::from_document(document, None, None).expect("product selection");
    let editor = Editor::from_product(Arc::new(selected), None, None);
    let evaluated = editor.evaluate(&[]).expect("default evaluation");

    let encoded = encode(&evaluated).expect("fixture encodes");

    let group = GroupAddress::from_three_level(1, 0, 1);

    for links in [vec![ObjectMembership::primary(group, 9)], vec![
        ObjectMembership::primary(group, 1),
        ObjectMembership::primary(group, 1),
    ]] {
        let installation = InstallationConfiguration {
            object_memberships: links,
            ..InstallationConfiguration::new(IndividualAddress::new(1, 1, 7))
        };
        let error = Device::new(evaluated.product(), installation, &encoded, ResolvedKeyMaterial::default())
            .expect_err("inconsistent links are refused");

        assert!(matches!(error, ProviderError::ProductData(_)), "{error}");
    }
}

// ------------------------------------------------------------------------
// Module procedure instantiation
// ------------------------------------------------------------------------

fn module_product(controls: Vec<LoadControl>) -> ProductData {
    let program = ApplicationProgram {
        id: "M-00FA_A-0001-01-0000".into(),
        mask_version: "MV-0705".into(),
        module_defs: Some(ModuleDefs {
            module_defs: vec![ModuleDef {
                id: "channel".into(),
                name: "Channel".into(),
                internal_description: None,
                sub_module_defs: None,
                dynamic: None,
                arguments: Some(ModuleDefArguments {
                    arguments: ["Index", "Occurrence", "Element"]
                        .into_iter()
                        .map(|name| ModuleDefArgument {
                            id: name.to_lowercase(),
                            name: name.into(),
                            allocates: None,
                            alignment: None,
                            arg_type: None,
                        })
                        .collect(),
                }),
                static_section: ModuleDefStatic {
                    load_procedures: Some(LoadProcedures {
                        procedures: vec![LoadProcedure { merge_id: Some(4), controls }],
                    }),
                    ..Default::default()
                },
            }],
        }),
        ..Default::default()
    };
    ProductData::from_program(&program).expect("synthetic module product")
}

fn relative_controls() -> Vec<LoadControl> {
    vec![
        LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
            obj_idx: Some(1),
            prop_id: 208,
            base_obj_idx: Some("index".into()),
            count: Some(164),
            inline_data: Some("".into()),
            applies_to: Some("par".into()),
            ..Default::default()
        }),
        LoadControl::LdCtrlCompareProp(LdCtrlCompareProp {
            obj_type: Some(9),
            occurrence: Some(2),
            prop_id: 208,
            start_element: Some(12),
            base_occurrence: Some("occurrence".into()),
            base_start_element: Some("element".into()),
            ..Default::default()
        }),
    ]
}

fn module(id: &str, index: i64) -> MaterializedModule {
    MaterializedModule {
        instance_id: id.into(),
        definition_id: "channel".into(),
        arguments: BTreeMap::from([
            ("Index".into(), MaterializedModuleArgument::Numeric(index)),
            ("Occurrence".into(), MaterializedModuleArgument::Numeric(10)),
            ("Element".into(), MaterializedModuleArgument::Numeric(20)),
        ]),
    }
}

#[test]
fn module_instances_add_their_arguments_in_roster_order() {
    let product = module_product(relative_controls());
    let fragments =
        application::module_fragments(&product, &[module("second", 7), module("first", 6)]).expect("bounded bases");

    for (fragment, expected, id) in [(&fragments[0], 8, "second"), (&fragments[1], 7, "first")] {
        assert_eq!(fragment.module_instance.as_deref(), Some(id));
        assert_eq!(fragment.merge_id, Some(4));
        assert!(matches!(&fragment.controls[0], LoadControl::LdCtrlWriteProp(value)
            if value.obj_idx == Some(expected) && value.base_obj_idx.is_none()
                && value.inline_data.as_deref() == Some("") && value.count == Some(164)
                && value.applies_to.as_deref() == Some("par")));
        assert!(matches!(&fragment.controls[1], LoadControl::LdCtrlCompareProp(value)
            if value.occurrence == Some(12) && value.start_element == Some(32)
                && value.base_occurrence.is_none() && value.base_start_element.is_none()));
    }

    // The authored definition is unchanged.
    assert!(matches!(&product.module_load_procedures("channel").expect("known definition")[0].controls[0],
        LoadControl::LdCtrlWriteProp(value) if value.obj_idx == Some(1) && value.base_obj_idx.as_deref() == Some("index")));
}

#[test]
fn module_arguments_must_be_numeric_in_range_and_instances_unique() {
    let product = module_product(relative_controls());

    for (name, value) in [
        ("Index", MaterializedModuleArgument::Numeric(-1)),
        ("Index", MaterializedModuleArgument::Numeric(255)),
        ("Occurrence", MaterializedModuleArgument::Numeric(65535)),
        ("Element", MaterializedModuleArgument::Numeric(65535)),
        ("Index", MaterializedModuleArgument::Text("six".into())),
    ] {
        let mut instance = module("channel-1", 6);
        instance.arguments.insert(name.into(), value);

        assert!(application::module_fragments(&product, &[instance]).is_err(), "{name}");
    }

    let mut instance = module("channel-1", 6);
    instance.arguments.remove("Index");

    assert!(application::module_fragments(&product, &[instance]).is_err());
    assert!(application::module_fragments(&product, &[module("same", 6), module("same", 7)]).is_err());
}

#[test]
fn conditional_module_fragments_are_unsupported() {
    let product = module_product(vec![LoadControl::Choose(LdCtrlChoose {
        param_ref_id: "channel_P-1_R-1".into(),
        ..Default::default()
    })]);

    let error = application::module_fragments(&product, &[module("channel-1", 6)]).expect_err("no instance selectors");

    assert!(matches!(error, ProviderError::Unsupported(_)), "{error}");
}
