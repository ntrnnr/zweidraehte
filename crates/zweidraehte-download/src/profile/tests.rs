use super::*;

/// A synthetic catalogue: a BCU2-like mask with resources in several
/// realizations, a System B-like mask with typed objects, a mask without
/// configuration data, and a mask with a second legacy configuration.
const MASTER_DATA: &str = r#"<KNX xmlns="http://knx.org/xml/project/23">
  <MasterData Id="MD-1" Version="1"><MaskVersions>
    <MaskVersion Id="MV-0020" MaskVersion="32" Name="BCU 2" ManagementModel="Bcu2">
      <DownwardCompatibleMasks><DownwardCompatibleMask RefId="MV-0012" /></DownwardCompatibleMasks>
      <MaskEntries><MaskEntry Id="MV-0020_ME-U.5Fdeb30" Name="U_deb30" Address="20579" /></MaskEntries>
      <HawkConfigurationData>
        <Features>
          <Feature Name="FirstAppObjectIdx" Value="4" />
          <Feature Name="AuthorizeLevels" Value="4" />
          <Feature Name="VerifyMode" Value="1" />
        </Features>
        <Resources>
          <Resource Name="ManagementStyle" Access="remote">
            <Location AddressSpace="StandardMemory" StartAddress="277" />
            <ResourceType Length="1" Flavour="ManagementStyle_Bcu2" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </Resource>
          <Resource Name="ApplicationId" Access="remote" MgmtStyle="lsm">
            <Location AddressSpace="SystemProperty" InterfaceObjectRef="3" PropertyID="13" />
            <ImgLocation AddressSpace="StandardMemory" StartAddress="259" />
            <ResourceType Length="5" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </Resource>
          <Resource Name="ApplicationId" Access="remote local2">
            <Location AddressSpace="StandardMemory" StartAddress="259" />
            <ResourceType Length="5" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </Resource>
          <Resource Name="GroupAssociationTable" Access="remote" Optional="true">
            <Location AddressSpace="StandardMemory" StartAddress="256" />
            <ResourceType Length="255" Flavour="AssociationTable_Bcu2" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </Resource>
          <Resource Name="GroupObjectTable" Access="remote">
            <Location AddressSpace="StandardMemory" StartAddress="512" />
            <ResourceType Length="255" Flavour="GroupObjectTable_Bcu2" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </Resource>
        </Resources>
        <Procedures>
          <Procedure ProcedureType="Load" ProcedureSubType="all" Access="remote">
            <LdCtrlConnect />
            <LdCtrlDisconnect />
          </Procedure>
        </Procedures>
        <MemorySegments>
          <MemorySegment Length="880" MemoryType="EEPROM">
            <Location AddressSpace="StandardMemory" StartAddress="256" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </MemorySegment>
          <MemorySegment Length="16" MemoryType="EEPROM" Optional="true">
            <Location AddressSpace="StandardMemory" StartAddress="4096" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </MemorySegment>
          <MemorySegment Length="16" MemoryType="RAM">
            <Location AddressSpace="StandardMemory" StartAddress="96" />
            <AccessRights Read="Configuration" Write="Runtime" />
          </MemorySegment>
          <MemorySegment Length="16" MemoryType="EEPROM">
            <Location AddressSpace="StandardMemory" StartAddress="8192" />
            <AccessRights Read="Configuration" Write="Manufacturer" />
          </MemorySegment>
        </MemorySegments>
      </HawkConfigurationData>
    </MaskVersion>
    <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB">
      <HawkConfigurationData>
        <Features>
          <Feature Name="FirstAppObjectIdx" Value="6" />
          <Feature Name="PropertyMappedLsms" Value="1" />
        </Features>
        <Resources>
          <Resource Name="GroupAssociationTable" Access="remote" MgmtStyle="lsm">
            <Location AddressSpace="RelativeMemory" InterfaceObjectRef="2" PropertyID="7" StartAddress="0" />
            <ResourceType Length="2" Flavour="AssociationTable_SystemB" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </Resource>
          <Resource Name="DeviceSerialNumber" Access="remote">
            <Location AddressSpace="Pointer" PtrResource="ApplicationId" />
            <ResourceType Length="6" />
            <AccessRights Read="Configuration" Write="Configuration" />
          </Resource>
        </Resources>
        <InterfaceObjects>
          <InterfaceObject Index="6" ObjectType="50">
            <Property PropertyID="51" PropertyDataType="PDT_UNSIGNED_INT" />
          </InterfaceObject>
          <InterfaceObject ObjectType="17">
            <Property PropertyID="53" PropertyDataType="PDT_GENERIC_08" />
          </InterfaceObject>
        </InterfaceObjects>
      </HawkConfigurationData>
    </MaskVersion>
    <MaskVersion Id="MV-0001" MaskVersion="1" Name="Dummy" ManagementModel="None" />
    <MaskVersion Id="MV-0912" MaskVersion="2322" Name="Coupler" ManagementModel="Bcu1">
      <HawkConfigurationData LegacyVersion="1">
        <Features><Feature Name="UnloadedIndividualAddress" Value="65280" /></Features>
      </HawkConfigurationData>
      <HawkConfigurationData>
        <Features><Feature Name="RestartTime" Value="5000" /></Features>
      </HawkConfigurationData>
    </MaskVersion>
  </MaskVersions></MasterData>
</KNX>"#;

fn master_data() -> MasterData {
    MASTER_DATA.parse().expect("fixture Master Data parses")
}

fn profile(mask: &str, builtins: Vec<BuiltinProfile>) -> DeviceProfile {
    DeviceProfile::from_master_data(&master_data(), mask, 0, builtins).expect("fixture profile resolves")
}

// ------------------------------------------------------------------------
// Resources
// ------------------------------------------------------------------------

#[test]
fn resource_lookup_takes_the_first_realization_for_access_and_style() {
    let bcu2 = profile("MV-0020", Vec::new());

    // Unrestricted: the first ApplicationId in document order.
    let any = bcu2.resource(ResourceName::ApplicationId, DeviceAccess::Remote, None).unwrap();
    assert_eq!(any.location, Some(ResourceLocation::system_property(3, 13, 0)));
    assert_eq!(any.image_location, Some(ResourceLocation::standard_memory(259)));
    assert_eq!(any.length, 5);

    // A style restriction skips realizations declaring only other styles,
    // but not undeclared ones.
    let simple =
        bcu2.resource(ResourceName::ApplicationId, DeviceAccess::Remote, Some(ManagementStyle::Simple)).unwrap();

    assert_eq!(simple.location, Some(ResourceLocation::standard_memory(259)));

    // local2 is declared explicitly for the second realization.
    let local = bcu2.resource(ResourceName::ApplicationId, DeviceAccess::Local2, None).unwrap();
    assert_eq!(local.location, Some(ResourceLocation::standard_memory(259)));
}

#[test]
fn local2_falls_back_to_remote_but_local1_does_not() {
    let bcu2 = profile("MV-0020", Vec::new());

    let local2 = bcu2.resource(ResourceName::GroupObjectTable, DeviceAccess::Local2, None).unwrap();

    assert_eq!(local2.location, Some(ResourceLocation::standard_memory(512)));
    assert_eq!(bcu2.resource(ResourceName::GroupObjectTable, DeviceAccess::Local1, None), None);
}

#[test]
fn builtin_profiles_fill_missing_resources_only_with_configuration_data() {
    let bcu2 = profile("MV-0020", vec![BuiltinProfile::DataSecurity]);
    let serial = bcu2.remote_resource(ResourceName::DeviceSerialNumber).unwrap();
    assert_eq!(serial.location, Some(ResourceLocation::system_property(0, 11, 0)));
    assert_eq!(serial.length, 6);

    // Master Data wins where it defines the resource, even as a pointer.
    let system_b = profile("MV-07B0", vec![BuiltinProfile::DataSecurity]);
    let pointer = system_b.remote_resource(ResourceName::DeviceSerialNumber).unwrap().location.unwrap();
    assert_eq!(pointer.space(), AddressSpace::Pointer);
    assert_eq!(pointer.pointer_resource(), ResourceName::ApplicationId as u32);

    // Without configuration data nothing is found, not even built-ins.
    assert_eq!(DeviceProfile::locked().remote_resource(ResourceName::DeviceSerialNumber), None);
    assert_eq!(
        profile("MV-0001", vec![BuiltinProfile::DataSecurity]).remote_resource(ResourceName::DeviceSerialNumber),
        None
    );
}

// ------------------------------------------------------------------------
// Features
// ------------------------------------------------------------------------

#[test]
fn features_come_from_master_data_then_profiles_then_defaults() {
    let bcu2 = profile("MV-0020", vec![BuiltinProfile::DataSecurity]);
    assert_eq!(bcu2.first_app_object_index(), 4);
    assert_eq!(bcu2.authorize_levels(), 4);
    assert!(bcu2.supports_memory_verify_mode());
    assert!(bcu2.discovers_objects_by_io_list());
    assert_eq!(bcu2.restart_time(), 200);
    assert_eq!(bcu2.unloaded_individual_address(), 0xFFFF);
    assert_eq!(bcu2.download_stamp_flavour(), 0);

    // Table flavours derive from the table resources when not declared.
    assert_eq!(bcu2.association_table_flavour(), 2);
    assert_eq!(bcu2.group_object_table_flavour(), 4);

    let dummy = profile("MV-0001", Vec::new());
    assert_eq!(dummy.association_table_flavour(), 1);
    assert_eq!(dummy.group_object_table_flavour(), 2);
    assert_eq!(dummy.first_app_object_index(), 1);
}

#[test]
fn memory_mapped_load_controls_need_an_explicit_zero() {
    assert!(!profile("MV-07B0", Vec::new()).has_memory_mapped_load_controls());
    assert!(!profile("MV-0020", Vec::new()).has_memory_mapped_load_controls());
}

#[test]
fn legacy_version_selects_its_own_configuration() {
    let master = master_data();
    let current = DeviceProfile::from_master_data(&master, "MV-0912", 0, Vec::new()).unwrap();
    let legacy = DeviceProfile::from_master_data(&master, "MV-0912", 1, Vec::new()).unwrap();

    let missing = DeviceProfile::from_master_data(&master, "MV-0912", 2, Vec::new()).unwrap();

    assert_eq!(current.restart_time(), 5000);
    assert_eq!(current.unloaded_individual_address(), 0xFFFF);
    assert_eq!(legacy.unloaded_individual_address(), 0xFF00);
    assert_eq!(missing.restart_time(), 200);
    assert!(missing.procedures().is_empty());
}

// ------------------------------------------------------------------------
// Capabilities
// ------------------------------------------------------------------------

#[test]
fn capabilities_follow_the_family_and_profiles() {
    let bcu2 = profile("MV-0020", Vec::new());
    assert!(bcu2.supports_interface_objects());
    assert!(bcu2.may_support_long_frames());
    assert!(!bcu2.supports_confirmed_restart());
    assert!(bcu2.has_group_communication());
    assert!(!bcu2.has_filter_table());

    // Coupler 1.2 is the first coupler firmware with interface objects. It
    // carries long frames, but takes no long memory services.
    let coupler = profile("MV-0912", Vec::new());
    assert!(coupler.is_coupler());
    assert!(coupler.supports_interface_objects());
    assert!(coupler.may_support_long_frames());
    assert!(!coupler.may_support_long_memory_services());
    assert!(!bcu2.is_coupler());

    let secure_coupler = profile("MV-0912", vec![BuiltinProfile::DataSecurity]);
    assert!(secure_coupler.supports_interface_objects());
    assert!(secure_coupler.may_support_long_memory_services());
    assert!(secure_coupler.supports_confirmed_restart());
    assert!(secure_coupler.supports_memory_extended_services());

    let system_b = profile("MV-07B0", Vec::new());
    assert!(system_b.may_have_4_byte_association_entries());
    assert!(!bcu2.may_have_4_byte_association_entries());

    let locked = DeviceProfile::locked();
    assert!(locked.may_support_long_frames());
    assert!(locked.supports_confirmed_restart());
}

#[test]
fn management_style_for_building() {
    let bcu2 = profile("MV-0020", Vec::new());

    assert_eq!(bcu2.build_management_style(DeviceAccess::Remote, LoadProcedureStyle::Default), ManagementStyle::Simple);
    assert_eq!(
        bcu2.build_management_style(DeviceAccess::Remote, LoadProcedureStyle::Merged),
        ManagementStyle::LoadStateMachine
    );
    assert_eq!(
        profile("MV-07B0", Vec::new()).build_management_style(DeviceAccess::Remote, LoadProcedureStyle::Default),
        ManagementStyle::LoadStateMachine
    );
}

// ------------------------------------------------------------------------
// Interface objects and memory
// ------------------------------------------------------------------------

#[test]
fn builtin_interface_objects_merge_by_type_without_overriding() {
    let system_b = profile("MV-07B0", vec![BuiltinProfile::DataSecurity]);
    let security = system_b.interface_objects().iter().find(|object| object.object_type == 17).unwrap();

    // Master Data's GENERIC_08 for PID 53 stays; the profile adds the rest.
    assert_eq!(security.properties[0], (53, PropertyDataType::from_name("PDT_GENERIC_08")));
    assert_eq!(security.properties.len(), 12);
    assert_eq!(system_b.property_element_size(&ResourceLocation::property(17, 0, 53, 0)), 8);
    assert_eq!(system_b.property_element_size(&ResourceLocation::property(17, 0, 52, 0)), 18);
}

#[test]
fn property_widths_resolve_indexed_application_objects() {
    let system_b = profile("MV-07B0", Vec::new());

    assert_eq!(system_b.property_element_size(&ResourceLocation::system_property(6, 51, 0)), 2);
    assert_eq!(system_b.property_element_size(&ResourceLocation::app_property(0, 51, 0)), 2);
    assert_eq!(system_b.property_element_size(&ResourceLocation::app_property(0, 52, 0)), 0);
    assert_eq!(system_b.object_type_from_index(6), Some(50));
    assert_eq!(system_b.object_type_from_index(5), None);
}

#[test]
fn canvases_are_mandatory_configurable_eeprom() {
    let canvases = profile("MV-0020", Vec::new()).memory_segments();

    assert_eq!(canvases, [Segment::canvas(ResourceLocation::standard_memory(256), 880)]);
}

#[test]
fn identity_and_compatibility() {
    let bcu2 = profile("MV-0020", Vec::new());

    // Entries are keyed by their ID, which product fixups reference, not by
    // their display name.
    assert_eq!(bcu2.mask_entry("U.5Fdeb30"), Some(20579));
    assert_eq!(bcu2.mask_entry("U_deb30"), None);
    assert!(bcu2.is_downward_compatible_to("MV-0012"));
    assert!(bcu2.is_downward_compatible_to("MV-0020"));
    assert!(!bcu2.is_downward_compatible_to("MV-0011"));
    assert_eq!(bcu2.procedures().len(), 1);
    assert_eq!(bcu2.procedures()[0].access, [DeviceAccess::Remote]);
}

#[test]
fn unknown_values_and_masks_are_errors() {
    let bad = MASTER_DATA.replace("Name=\"GroupObjectTable\"", "Name=\"GroupObjectTabel\"");
    let master: MasterData = bad.parse().unwrap();

    assert!(matches!(
        DeviceProfile::from_master_data(&master, "MV-0020", 0, Vec::new()),
        Err(ProfileError::UnknownValue { .. })
    ));
    assert_eq!(
        DeviceProfile::from_master_data(&master_data(), "MV-9999", 0, Vec::new()),
        Err(ProfileError::UnknownMask("MV-9999".into()))
    );
}

// ------------------------------------------------------------------------
// Installed Master Data
// ------------------------------------------------------------------------

/// Check the mask matrix against an installed `knx_master.xml`.
///
/// Run with `ZWEIDRAEHTE_MASTER_DATA=/path/to/knx_master.xml cargo test -p
/// zweidraehte-download -- --ignored installed`. The file is licensed data
/// and not part of the repository.
#[test]
#[ignore = "needs ZWEIDRAEHTE_MASTER_DATA"]
fn installed_master_data_matches_the_mask_matrix() {
    let path = std::env::var("ZWEIDRAEHTE_MASTER_DATA").expect("ZWEIDRAEHTE_MASTER_DATA names knx_master.xml");
    let master: MasterData = std::fs::read_to_string(path).expect("Master Data is readable").parse().expect("parses");

    // Every mask and legacy configuration parses.
    for mask in &master.mask_versions().unwrap().versions {
        for configuration in &mask.hawk_configs {
            let legacy = configuration.legacy_version.unwrap_or(0) as u32;
            DeviceProfile::from_mask(mask, legacy, Vec::new()).unwrap_or_else(|error| panic!("{}: {error}", mask.id));
        }
    }

    let get = |mask: &str| DeviceProfile::from_master_data(&master, mask, 0, Vec::new()).unwrap();

    // First application object, authorization levels and stamps.
    for (mask, first, levels, stamp) in [
        ("MV-0020", 4, 4, 0),
        ("MV-0700", 1, 16, 0),
        ("MV-0701", 5, 16, 0),
        ("MV-0705", 5, 16, 1),
        ("MV-07B0", 6, 4, 1),
        ("MV-27B0", 6, 4, 1),
        ("MV-57B0", 6, 4, 1),
        ("MV-2705", 5, 16, 1),
    ] {
        let profile = get(mask);

        assert_eq!(profile.first_app_object_index(), first, "{mask} first application object");
        assert_eq!(profile.authorize_levels(), levels, "{mask} authorization levels");
        assert_eq!(profile.download_stamp_flavour(), stamp, "{mask} stamp");
    }

    // Load state machine realization.
    assert!(get("MV-0700").has_memory_mapped_load_controls());
    assert!(get("MV-0701").has_memory_mapped_load_controls());
    assert!(!get("MV-0705").has_memory_mapped_load_controls());

    // Unload addresses and restart time.
    assert_eq!(get("MV-0900").unloaded_individual_address(), 0xFF00);
    assert_eq!(get("MV-0912").unloaded_individual_address(), 0xFF00);
    assert_eq!(get("MV-1900").unloaded_individual_address(), 0x7F00);
    assert_eq!(get("MV-0300-01000001000000000000").unloaded_individual_address(), 0x02FF);
    assert_eq!(get("MV-091A").restart_time(), 5000);
    assert!(get("MV-2920").discovers_objects_by_io_list());

    // Masks without a default Load procedure.
    for mask in ["MV-0025", "MV-0700", "MV-0701", "MV-0705"] {
        assert!(
            !get(mask).procedures().iter().any(|procedure| procedure.kind == ProcedureKind::Load),
            "{mask} has a default Load procedure"
        );
    }

    // What the families say beyond Master Data: whether the device is a
    // coupler, has interface objects, takes long memory services and has a
    // second router object.
    for (mask, coupler, objects, long_memory, second_router) in [
        ("MV-0012", false, false, false, false),
        ("MV-1012", false, false, false, false),
        ("MV-0021", false, true, true, false),
        ("MV-0700", false, false, false, false),
        ("MV-0705", false, true, true, false),
        ("MV-07B0", false, true, true, false),
        ("MV-17B0", false, true, false, false),
        ("MV-0300-01000001000000000000", false, true, true, false),
        ("MV-0900", true, false, false, false),
        ("MV-0911", true, false, false, false),
        ("MV-0912", true, true, false, false),
        ("MV-091A", true, true, false, false),
        ("MV-1900", true, false, false, false),
        ("MV-2920", true, true, true, true),
    ] {
        let profile = get(mask);

        assert_eq!(profile.is_coupler(), coupler, "{mask} coupler");
        assert_eq!(profile.supports_interface_objects(), objects, "{mask} interface objects");
        assert_eq!(profile.may_support_long_memory_services(), long_memory, "{mask} long memory services");
        assert_eq!(profile.has_secondary_router_object(), second_router, "{mask} second router object");
    }

    // The first BIM M112 mask numbers its lowest objects by type without
    // declaring any.
    assert_eq!(get("MV-0700").object_type_from_index(4), Some(4));
    assert_eq!(get("MV-0700").object_type_from_index(5), None);

    // The layout of the group tables, which Master Data names as the
    // flavour of the group object table and the family repeats.
    for (mask, format) in [
        ("MV-0010", Some(TableFormat::Bcu1)),
        ("MV-0012", Some(TableFormat::Bcu1)),
        ("MV-1012", Some(TableFormat::Bcu1)),
        ("MV-0020", Some(TableFormat::Bcu2)),
        ("MV-0025", Some(TableFormat::Bcu2)),
        ("MV-0700", Some(TableFormat::System7)),
        ("MV-0705", Some(TableFormat::System7)),
        ("MV-5705", Some(TableFormat::System7)),
        ("MV-07B0", Some(TableFormat::SystemB)),
        ("MV-57B0", Some(TableFormat::SystemB)),
        ("MV-0300-01000001000000000000", Some(TableFormat::System300)),
        ("MV-0911", None),
        ("MV-091A", None),
        ("MV-1900", None),
        ("MV-2920", None),
    ] {
        assert_eq!(get(mask).table_format(), format, "{mask} table layout");
    }

    // What a build does to the image by family: where the individual
    // address lies in it, and whether registers get fixed values.
    for (mask, individual_address, fixed) in [
        ("MV-0012", Some(0x117), false),
        ("MV-1011", Some(0x117), false),
        ("MV-0025", Some(0x117), false),
        ("MV-0700", Some(0x4001), false),
        ("MV-2705", Some(0x4001), false),
        ("MV-5705", Some(0x4001), false),
        ("MV-07B0", None, false),
        ("MV-0300-01000001000000000000", None, false),
        ("MV-0900", None, true),
        ("MV-0910", None, true),
        ("MV-0912", None, true),
        ("MV-091A", None, true),
        ("MV-1900", None, false),
        ("MV-2920", None, false),
    ] {
        let profile = get(mask);

        assert_eq!(profile.individual_address_in_image(), individual_address, "{mask} individual address");
        assert_eq!(!profile.fixed_memory().is_empty(), fixed, "{mask} fixed memory");
    }

    // Where the property-based mask keeps its group tables. The builder
    // takes the three properties from here; they are the ones it had
    // written down for itself before.
    for (table, object_type, property) in [
        (ResourceName::GroupAddressTable, 1, 23),
        (ResourceName::GroupAssociationTable, 2, 23),
        (ResourceName::GroupObjectTable, 9, 51),
    ] {
        let location = get("MV-0300-01000001000000000000").remote_resource(table).and_then(|table| table.location);

        assert_eq!(location, Some(ResourceLocation::property(object_type, 0, property, 0)), "{table:?}");
    }
}
