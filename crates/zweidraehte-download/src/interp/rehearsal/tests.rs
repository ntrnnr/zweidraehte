use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::schema::{
    LdCtrlAbsSegment, LdCtrlCompareProp, LdCtrlConnect, LdCtrlDisconnect, LdCtrlLoad, LdCtrlLoadCompleted,
    LdCtrlRelSegment, LdCtrlRestart, LdCtrlUnload, LdCtrlWriteMem, LdCtrlWriteProp, LdCtrlWriteRelMem,
};

use super::*;
use crate::image::Segment;
use crate::profile::BuiltinProfile;

const MASTER_DATA: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Id="MD-1" Version="1"><MaskVersions>
  <MaskVersion Id="MV-0012" MaskVersion="18" Name="BCU 1" ManagementModel="Bcu1"><HawkConfigurationData/></MaskVersion>
  <MaskVersion Id="MV-0700" MaskVersion="1792" Name="BIM M112" ManagementModel="BimM112"><HawkConfigurationData>
    <Features><Feature Name="PropertyMappedLsms" Value="0" /></Features>
    <Resources>
      <Resource Name="ApplicationLoadControl" Access="remote">
        <Location AddressSpace="StandardMemory" StartAddress="260"/><ResourceType Length="11"/>
        <AccessRights Read="None" Write="Configuration"/></Resource>
      <Resource Name="ApplicationLoadStatus" Access="remote">
        <Location AddressSpace="StandardMemory" StartAddress="46826"/><ResourceType Length="1"/>
        <AccessRights Read="Runtime" Write="None"/></Resource>
    </Resources>
  </HawkConfigurationData></MaskVersion>
  <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB"><HawkConfigurationData>
    <Features><Feature Name="PropertyMappedLsms" Value="1" /><Feature Name="FirstAppObjectIdx" Value="6" /></Features>
  </HawkConfigurationData></MaskVersion>
</MaskVersions></MasterData></KNX>"#;

fn profile(mask: &str, builtins: Vec<BuiltinProfile>) -> DeviceProfile {
    let master: MasterData = MASTER_DATA.parse().expect("fixture Master Data parses");
    DeviceProfile::from_master_data(&master, mask, 0, builtins).expect("fixture profile resolves")
}

fn procedure(records: Vec<LoadControl>) -> Procedure {
    Procedure::from_controls(
        records.into_iter().map(|record| Control::record(record).expect("a valid record")).collect(),
    )
}

fn plain(records: Vec<LoadControl>, image: Vec<Segment>, profile: &DeviceProfile, max_apdu: u16) -> Rehearsal {
    in_session(records, image, profile, max_apdu, Session::new(Credential::Plain))
}

fn in_session(
    records: Vec<LoadControl>,
    segments: Vec<Segment>,
    profile: &DeviceProfile,
    max_apdu: u16,
    session: Session,
) -> Rehearsal {
    let mut image = Image::new();
    for segment in segments {
        image.add(segment).expect("the segments are apart");
    }

    perform(&procedure(records), image, profile, Arc::default(), session, max_apdu)
}

/// The names of the services of each step, and how long it waits.
fn names(rehearsal: &Rehearsal) -> Vec<Vec<String>> {
    let name = |service: &Service| match service {
        Service::Wait { milliseconds } => format!("{milliseconds} ms"),
        service => service.name().expect("only a wait has no name").to_owned(),
    };

    rehearsal.steps.iter().map(|step| step.services.iter().map(name).collect()).collect()
}

fn write_memory(address: u32, size: u32, verify: bool) -> LoadControl {
    LoadControl::LdCtrlWriteMem(LdCtrlWriteMem { address, size, verify, ..Default::default() })
}

#[test]
fn a_connection_is_open_before_the_procedure_and_again_after_a_restart() {
    let records = vec![
        LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
        write_memory(0x100, 4, false),
        LoadControl::LdCtrlRestart(LdCtrlRestart::default()),
        write_memory(0x104, 4, false),
        LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()),
    ];
    let segment = Segment::unmasked(ResourceLocation::standard_memory(0x100), (1..9).collect());
    let rehearsal = plain(records, vec![segment], &profile("MV-0012", Vec::new()), 15);

    assert_eq!(rehearsal.stopped, None);
    assert_eq!(names(&rehearsal), [
        vec![],
        vec!["A_Memory_Write"],
        vec!["A_Restart", "T_Disconnect"],
        vec!["3000 ms", "T_Connect", "A_Memory_Write"],
        vec!["T_Disconnect"],
    ]);
    assert_eq!(rehearsal.steps[1].services[0].data(), Some(&[1, 2, 3, 4][..]));
}

/// The device holds nothing of the image, so an optimistic write finds a
/// difference in all it reads, and soon stops reading.
#[test]
fn a_verified_write_gives_up_to_look_for_what_the_device_holds() {
    let segment = Segment::unmasked(ResourceLocation::standard_memory(0x100), vec![0; 100]);
    let rehearsal = plain(vec![write_memory(0x100, 100, true)], vec![segment], &profile("MV-0012", Vec::new()), 15);
    let services = &rehearsal.steps[0].services;

    let looks = ["A_Memory_Read", "A_Memory_Write"].repeat(3);
    assert_eq!(names(&rehearsal)[0], [looks, vec!["A_Memory_Write"]].concat());

    let last = services.last().expect("the rest is written");
    assert_eq!(last.data().map(<[u8]>::len), Some(100 - 3 * 12));
    assert!(matches!(last, Service::WriteMemory { verify: true, .. }));
}

#[test]
fn a_load_state_machine_in_memory_goes_where_it_is_told_to() {
    let machine = Some(3);
    let records = vec![
        LoadControl::LdCtrlUnload(LdCtrlUnload { lsm_idx: machine, ..Default::default() }),
        LoadControl::LdCtrlLoad(LdCtrlLoad { lsm_idx: machine, ..Default::default() }),
        LoadControl::LdCtrlAbsSegment(LdCtrlAbsSegment { lsm_idx: machine, address: 0x4000, ..Default::default() }),
        LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted { lsm_idx: machine, ..Default::default() }),
    ];
    let rehearsal = plain(records, Vec::new(), &profile("MV-0700", Vec::new()), 15);

    assert_eq!(rehearsal.stopped, None);
    assert_eq!(names(&rehearsal), vec![vec!["A_Memory_Write", "100 ms", "A_Memory_Read"]; 4]);
}

fn relative_load() -> (Vec<LoadControl>, Vec<Segment>) {
    let (object_type, occurrence) = (Some(3), Some(0));
    let records = vec![
        LoadControl::LdCtrlLoad(LdCtrlLoad { obj_type: object_type, occurrence, ..Default::default() }),
        LoadControl::LdCtrlRelSegment(LdCtrlRelSegment {
            obj_type: object_type,
            occurrence,
            size: 8,
            ..Default::default()
        }),
        LoadControl::LdCtrlWriteRelMem(LdCtrlWriteRelMem {
            obj_type: object_type,
            occurrence,
            offset: 2,
            size: 6,
            verify: true,
            ..Default::default()
        }),
    ];
    let segment = Segment::unmasked(ResourceLocation::relative_memory_by_object_type(3, 0, 0), (0..8).collect());

    (records, vec![segment])
}

/// Neither the index of the object nor the address of its memory is known
/// without the device, and the service still says what it is about.
#[test]
fn relative_memory_is_named_by_its_object() {
    let (records, image) = relative_load();
    let rehearsal = plain(records, image, &profile("MV-07B0", Vec::new()), 55);

    assert_eq!(rehearsal.stopped, None);
    let written = rehearsal.steps[2].services.last().expect("the segment is written");
    let location = written.location().expect("memory has a place");
    assert_eq!((location.space(), location.start()), (AddressSpace::RelativeMemory, 2));
    assert_eq!(written.data(), Some(&[2, 3, 4, 5, 6, 7][..]));

    // The base is asked for once the segment is allocated.
    let Service::ReadProperty { property, .. } = &rehearsal.steps[2].services[0] else {
        panic!("the table reference is read first: {:?}", rehearsal.steps[2].services);
    };
    assert_eq!(property.property, TABLE_REFERENCE);
    assert_eq!(property.object, ObjectSelector::Index(location.object()));
}

#[test]
fn a_device_with_extended_services_is_addressed_by_them() {
    let extended = BuiltinProfile::Options { extended_memory: true, extended_property: true };
    let (records, image) = relative_load();
    let rehearsal = plain(records, image, &profile("MV-07B0", vec![extended]), 55);

    assert_eq!(rehearsal.stopped, None);
    assert!(names(&rehearsal)[0].contains(&"A_FunctionPropertyExtCommand".to_owned()));
    assert_eq!(names(&rehearsal)[2].last().map(String::as_str), Some("A_MemoryExtended_Write"));
}

fn compare_version(expected: &str) -> LoadControl {
    LoadControl::LdCtrlCompareProp(LdCtrlCompareProp {
        obj_idx: Some(0),
        prop_id: 78,
        inline_data: Some(expected.into()),
        retry_interval: Some(100),
        time_out: Some(10),
        ..Default::default()
    })
}

/// The property is of no known type, so the device is asked. What it answers
/// has to be as wide as the octets the control brings along.
#[test]
fn a_comparison_reads_once_and_holds() {
    let rehearsal = plain(vec![compare_version("000102030405")], Vec::new(), &profile("MV-07B0", Vec::new()), 55);

    assert_eq!(rehearsal.stopped, None);
    assert_eq!(names(&rehearsal), [["A_PropertyDescription_Read", "A_PropertyValue_Read"]]);
}

#[test]
fn an_inline_property_is_sent_in_full() {
    let write = LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
        obj_idx: Some(3),
        prop_id: 200,
        inline_data: Some("0A0B0C0D".into()),
        ..Default::default()
    });
    let rehearsal = plain(vec![write], Vec::new(), &profile("MV-07B0", Vec::new()), 55);

    assert_eq!(rehearsal.steps[0].services.last().and_then(Service::data), Some(&[10, 11, 12, 13][..]));
}

#[test]
fn a_procedure_the_interpreter_refuses_stops_at_its_control() {
    let unknown = LoadControl::LdCtrlUnload(LdCtrlUnload { lsm_idx: Some(9), ..Default::default() });
    let records = vec![write_memory(0x100, 1, false), unknown, write_memory(0x100, 1, false)];
    let rehearsal = plain(records, Vec::new(), &profile("MV-0700", Vec::new()), 15);

    assert_eq!(rehearsal.steps.len(), 2);
    assert_eq!(rehearsal.stopped.expect("no such machine").control, 1);
}

/// A secured connection opened in the middle is synchronised, and authorized
/// where the project has a key. A plain one leaves the controls out that are
/// for a secured one.
#[test]
fn security_decides_which_services_there_are() {
    let restart = || vec![LoadControl::LdCtrlRestart(LdCtrlRestart::default()), write_memory(0x100, 1, false)];
    let segment = || vec![Segment::unmasked(ResourceLocation::standard_memory(0x100), vec![1])];
    let profile = profile("MV-07B0", vec![BuiltinProfile::DataSecurity]);

    let secured = Session::new(Credential::secure([0; 16], None));
    let rehearsal = in_session(restart(), segment(), &profile, 55, secured);
    let reconnected = &names(&rehearsal)[1];
    assert_eq!(reconnected[1..3], ["T_Connect", "S-A_Sync_Req"]);

    let rehearsal = plain(restart(), segment(), &profile, 55);
    assert!(!names(&rehearsal)[1].contains(&"S-A_Sync_Req".to_owned()));

    let mut only_secured = Control::record(restart().remove(0)).expect("a valid record");
    only_secured.set_secure_only(true);
    let rehearsal = perform(
        &Procedure::from_controls(vec![only_secured]),
        Image::new(),
        &profile,
        Arc::default(),
        Session::new(Credential::Plain),
        55,
    );
    assert_eq!(rehearsal.steps, [RehearsedStep { services: Vec::new(), is_skipped: true }]);
}

#[test]
fn a_service_tells_which_of_its_octets_are_keys() {
    let key_table = |object, start| Service::WriteProperty {
        property: PropertyPlace { object, object_type: Some(17), property: 53 },
        start,
        count: 1,
        data: if start == 0 { vec![0, 0] } else { vec![0xA5; 18] },
    };

    let key = std::slice::from_ref(&(2..18));

    // Each key follows the number of its group address, whichever way the
    // object is named.
    let by_type = ObjectSelector::Type { object_type: 17, occurrence: 0 };
    assert_eq!(key_table(by_type, 3).key_octets(), key);
    assert_eq!(key_table(ObjectSelector::Index(7), 1).key_octets(), key);
    assert!(key_table(by_type, 0).key_octets().is_empty());
}
