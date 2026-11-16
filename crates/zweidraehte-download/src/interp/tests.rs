use std::collections::{BTreeMap, HashMap};

use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::schema::{
    LdCtrlConnect, LdCtrlDisconnect, LdCtrlLoad, LdCtrlWriteMem, LoadControl, OnError,
};

use super::*;
use crate::access::{AccessResult, MemorySpace, PropertyDescription};
use crate::image::Segment;
use crate::location::ResourceLocation;

/// A device that answers from plain maps and records every call.
#[derive(Default)]
struct Recording {
    memory: BTreeMap<u32, u8>,
    properties: HashMap<(u16, u16), Vec<u8>>,
    /// The state each control property write leaves.
    load_state: u8,
    /// The connection's maximum APDU length; `None` is a standard frame.
    max_apdu: Option<u16>,
    open: bool,
    /// Whether the device leaves a synchronisation unanswered, as one
    /// that does not hold the key.
    ignores_synchronisation: bool,
    /// The access level each key grants; any other key grants level 3.
    access: HashMap<u32, u8>,
    calls: Vec<String>,
}

impl DeviceManagement for Recording {
    async fn connect(&mut self, _connectionless: bool, _credential: &Credential) -> AccessResult<ConnectionFacts> {
        self.calls.push("connect".into());
        self.open = true;

        Ok(ConnectionFacts { descriptor: 0x0012, max_apdu: self.max_apdu.unwrap_or(15) })
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.calls.push("disconnect".into());
        self.open = false;

        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.open
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        self.calls.push("synchronize".into());

        if self.ignores_synchronisation {
            return Err(AccessError::new(AccessErrorKind::NoSecureResponse, "no answer"));
        }

        Ok(())
    }

    async fn read_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        count: u32,
        _extended: bool,
    ) -> AccessResult<Vec<u8>> {
        self.calls.push(format!("read {address:#x} {count}"));
        Ok((address..address + count).map(|at| *self.memory.get(&at).unwrap_or(&0)).collect())
    }

    async fn write_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        data: &[u8],
        verify: bool,
        _extended: bool,
    ) -> AccessResult<()> {
        self.calls.push(format!("write {address:#x} {} {verify}", hex(data)));

        for (offset, byte) in data.iter().enumerate() {
            self.memory.insert(address + offset as u32, *byte);
        }

        Ok(())
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        _element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.calls.push(format!("read {object:?} pid {pid} {start}+{count}"));

        let ObjectSelector::Index(index) = object else { unreachable!("the tests address objects by index") };

        self.properties
            .get(&(index, pid))
            .cloned()
            .ok_or_else(|| AccessError::new(AccessErrorKind::ResourceUnavailable, "no such property"))
    }

    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        data: &[u8],
        verify: bool,
    ) -> AccessResult<()> {
        self.calls.push(format!("write {object:?} pid {pid} {start}+{count} {} {verify}", hex(data)));
        Ok(())
    }

    async fn describe_property(&mut self, _object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        Err(AccessError::new(AccessErrorKind::ResourceNotFound, format!("no description of {pid}")))
    }

    async fn control_property(&mut self, object: ObjectSelector, pid: u16, data: &[u8]) -> AccessResult<u8> {
        self.calls.push(format!("control {object:?} pid {pid} {}", hex(data)));
        Ok(self.load_state)
    }

    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>> {
        // A load control written as a function answers its new state.
        if pid == 5 && !read {
            self.calls.push(format!("function {object:?} pid {pid} {}", hex(data)));

            return Ok(vec![0, self.load_state]);
        }

        if !read {
            self.calls.push(format!("function {object:?} pid {pid} {}", hex(data)));
        }

        Ok(vec![0])
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.calls.push("restart".into());
        Ok(())
    }

    async fn master_reset(&mut self, erase_code: u8, _channel: u8) -> AccessResult<u16> {
        self.calls.push(format!("master reset {erase_code}"));
        Ok(0)
    }

    async fn authorize(&mut self, key: u32) -> AccessResult<u8> {
        self.calls.push(format!("authorize {key:08x}"));
        Ok(self.access.get(&key).copied().unwrap_or(3))
    }

    async fn write_key(&mut self, level: u8, _key: u32) -> AccessResult<u8> {
        Ok(level)
    }

    async fn write_tool_key(&mut self, _key: [u8; 16]) -> AccessResult<()> {
        Ok(())
    }

    async fn read_adc(&mut self, _channel: u8, _count: u8) -> AccessResult<u16> {
        Ok(0)
    }

    async fn delay(&mut self, _milliseconds: u32) {}
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const MASTER_DATA: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Id="MD-1" Version="1"><MaskVersions>
  <MaskVersion Id="MV-0012" MaskVersion="18" Name="BCU 1" ManagementModel="Bcu1"><HawkConfigurationData/></MaskVersion>
  <MaskVersion Id="MV-0020" MaskVersion="32" Name="BCU 2" ManagementModel="Bcu2"><HawkConfigurationData>
    <Features><Feature Name="AuthorizeLevels" Value="4" /></Features>
  </HawkConfigurationData></MaskVersion>
  <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB"><HawkConfigurationData>
    <Features><Feature Name="PropertyMappedLsms" Value="1" /><Feature Name="FirstAppObjectIdx" Value="6" /></Features>
  </HawkConfigurationData></MaskVersion>
</MaskVersions></MasterData></KNX>"#;

fn profile(mask: &str) -> DeviceProfile {
    let master: MasterData = MASTER_DATA.parse().expect("fixture Master Data parses");
    DeviceProfile::from_master_data(&master, mask, 0, Vec::new()).expect("fixture profile resolves")
}

fn procedure(records: Vec<LoadControl>) -> Procedure {
    Procedure::from_controls(
        records.into_iter().map(|record| Control::record(record).expect("a valid record")).collect(),
    )
}

fn run(
    procedure: &Procedure,
    image: &mut Image,
    mask: &str,
    device: &mut Recording,
) -> Result<Executed, ExecutionError> {
    let profile = profile(mask);
    futures_lite_block_on(execute(
        procedure,
        image,
        &profile,
        &PropertyTypes::default(),
        device,
        ExecutionOptions::default(),
    ))
}

/// Drive a future that never waits on anything but the recording device.
fn futures_lite_block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context as TaskContext, Poll, RawWaker, RawWakerVTable, Waker};
    fn noop(_: *const ()) {}
    fn clone(data: *const ()) -> RawWaker {
        RawWaker::new(data, &VTABLE)
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);

    // SAFETY: the vtable's functions ignore their data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut context = TaskContext::from_waker(&waker);
    let mut future = std::pin::pin!(future);

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

#[test]
fn a_connection_that_cannot_be_secured_is_closed_again() {
    let mut device = Recording { ignores_synchronisation: true, ..Default::default() };
    let procedure = procedure(vec![LoadControl::LdCtrlConnect(LdCtrlConnect::default())]);
    let profile = profile("MV-0012");
    let failed = futures_lite_block_on(execute(
        &procedure,
        &mut Image::default(),
        &profile,
        &PropertyTypes::default(),
        &mut device,
        ExecutionOptions { credential: Credential::secure([0x22; 16], None), ..Default::default() },
    ));

    assert!(failed.is_err());
    assert_eq!(device.calls, ["connect", "synchronize", "disconnect"]);
    assert!(!device.is_connected());
}

/// Access-level requests observed by the simulated device, in order.
fn authorized(
    device: &mut Recording,
    mask: &str,
    key: Option<u32>,
    quirks: &crate::QuirkSet,
) -> (Option<Granted>, Vec<String>) {
    let profile = profile(mask);
    let granted =
        futures_lite_block_on(authorize_connection(device, &profile, key, quirks)).expect("the device answers");
    (granted, std::mem::take(&mut device.calls))
}

#[test]
fn a_connection_is_authorized_with_the_first_key_that_grants_the_download_level() {
    let quirks = crate::QuirkSet::default();
    let mut locked = Recording { access: HashMap::from([(0x1122_3344, 0)]), ..Default::default() };
    assert_eq!(
        authorized(&mut locked, "MV-0020", Some(0x1122_3344), &quirks),
        (Some(Granted { level: 0, key: 0x1122_3344 }), vec!["authorize 11223344".to_owned()])
    );

    // A device that was never locked grants the unset key everything.
    let mut open = Recording { access: HashMap::from([(NO_ACCESS_KEY, 0)]), ..Default::default() };
    assert_eq!(
        authorized(&mut open, "MV-0020", Some(0x1122_3344), &quirks),
        (Some(Granted { level: 0, key: NO_ACCESS_KEY }), vec![
            "authorize 11223344".to_owned(),
            "authorize ffffffff".to_owned()
        ])
    );
}

#[test]
fn a_connection_no_key_opens_is_left_under_the_best_one() {
    let quirks = crate::QuirkSet::default();

    // The unset key grants more than the project's, and was asked last.
    let mut device = Recording { access: HashMap::from([(NO_ACCESS_KEY, 3), (0x1122_3344, 15)]), ..Default::default() };
    let (granted, asked) = authorized(&mut device, "MV-0020", Some(0x1122_3344), &quirks);

    assert_eq!(granted, Some(Granted { level: 3, key: NO_ACCESS_KEY }));
    assert_eq!(asked, ["authorize 11223344", "authorize ffffffff"]);

    // Of two equally bad keys the first asked stays, and is asked again.
    let mut device = Recording::default();
    let (granted, asked) = authorized(&mut device, "MV-0020", Some(0x1122_3344), &quirks);

    assert_eq!(granted, Some(Granted { level: 3, key: 0x1122_3344 }));
    assert_eq!(asked, ["authorize 11223344", "authorize ffffffff", "authorize 11223344"]);
}

#[test]
fn a_project_without_a_key_or_a_mask_without_levels_authorizes_nothing() {
    let quirks = crate::QuirkSet::default();
    let mut device = Recording::default();

    assert_eq!(authorized(&mut device, "MV-0020", None, &quirks), (None, vec![]));
    assert_eq!(authorized(&mut device, "MV-0020", Some(NO_ACCESS_KEY), &quirks), (None, vec![]));
    assert_eq!(authorized(&mut device, "MV-0012", Some(0x1122_3344), &quirks), (None, vec![]));
}

#[test]
fn every_connection_a_procedure_opens_is_authorized_anew() {
    let mut device = Recording { access: HashMap::from([(0x1122_3344, 0)]), ..Default::default() };
    let procedure = procedure(vec![
        LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
        LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()),
        LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
    ]);
    let profile = profile("MV-0020");

    let mut session = Session::new(Credential::Plain);
    session.access_key = Some(0x1122_3344);

    let property_types = PropertyTypes::default();
    let mut target = Target::new(&mut device, &profile, &property_types, session);
    futures_lite_block_on(target.execute(&procedure, &mut Image::default(), &mut |_, _| {})).unwrap();

    assert_eq!(device.calls, ["connect", "authorize 11223344", "disconnect", "connect", "authorize 11223344"]);
}

#[test]
fn a_property_write_of_no_element_sends_nothing() {
    use zweidraehte_ets_files::schema::LdCtrlWriteProp;

    let mut device = Recording::default();

    // The count is the image's to give, and the image holds nothing.
    let write = LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
        obj_idx: Some(0),
        prop_id: 200,
        count: Some(0),
        inline_data: Some("00000000000000".into()),
        ..Default::default()
    });
    run(&with_declared("PDT_UNSIGNED_INT", 200, write), &mut Image::default(), "MV-07B0", &mut device).unwrap();

    assert!(!device.calls.iter().any(|call| call.starts_with("write")), "{:?}", device.calls);
}

fn write_mem(address: u32, size: u32, inline: Option<&str>) -> LoadControl {
    LoadControl::LdCtrlWriteMem(LdCtrlWriteMem {
        address_space: Some("Standard".into()),
        address,
        size,
        verify: true,
        inline_data: inline.map(Into::into),
        ..Default::default()
    })
}

#[test]
fn optimistic_writes_skip_equal_data_and_give_up_on_mostly_differing_runs() {
    // Two valid runs separated by undefined bytes. The first run is short
    // and never tests 32 bytes; the second mostly differs and gives up after
    // its third chunk, writing the rest unread.
    let mut data = vec![0x11u8; 200];
    let mut mask = vec![0xFFu8; 200];
    mask[29..73].fill(0);
    data[0] = 0;

    let mut device = Recording::default();
    let mut image = Image::new();
    image.add(Segment::new(ResourceLocation::standard_memory(0x119), data, Some(mask)).unwrap()).unwrap();

    // The device already holds the last 11 bytes of the second run's third chunk.
    for at in 0x119 + 73 + 25..0x119 + 73 + 36 {
        device.memory.insert(at, 0x11);
    }

    let procedure = procedure(vec![
        LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
        write_mem(0x119, 200, None),
        write_mem(0x10D, 1, Some("00")),
        LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()),
    ]);
    run(&procedure, &mut image, "MV-0012", &mut device).unwrap();

    assert_eq!(device.calls, [
        "connect",
        "read 0x119 12",
        "write 0x11a 1111111111111111111111 true",
        "read 0x125 12",
        "write 0x125 111111111111111111111111 true",
        "read 0x131 5",
        "write 0x131 1111111111 true",
        "read 0x162 12",
        "write 0x162 111111111111111111111111 true",
        "read 0x16e 12",
        "write 0x16e 111111111111111111111111 true",
        "read 0x17a 12",
        "write 0x17a 11 true",
        // 36 bytes tested, 25 of them differing: the rest is written unread.
        &format!("write 0x186 {} true", "11".repeat(0x119 + 200 - 0x186)),
        // Equal inline data is not written.
        "read 0x10d 1",
        "disconnect",
    ]);
}

#[test]
fn load_state_machines_check_their_state_and_handlers_absorb_refusals() {
    let load = |index| LoadControl::LdCtrlLoad(LdCtrlLoad { lsm_idx: Some(index), ..Default::default() });
    let mut device = Recording { load_state: 2, ..Default::default() };
    run(&procedure(vec![load(4)]), &mut Image::new(), "MV-07B0", &mut device).unwrap();

    assert_eq!(device.calls, ["connect", "control Index(4) pid 5 01000000000000000000"]);

    // The security object's machine is driven as a function on its type
    // where an extended frame fits...
    let secure_load = LoadControl::LdCtrlLoad(LdCtrlLoad { obj_type: Some(17), ..Default::default() });

    let mut device = Recording { load_state: 2, max_apdu: Some(55), ..Default::default() };
    run(&procedure(vec![secure_load.clone()]), &mut Image::new(), "MV-07B0", &mut device).unwrap();

    assert_eq!(device.calls, [
        "connect",
        "function Type { object_type: 17, occurrence: 0 } pid 5 01000000000000000000"
    ]);

    // ...and on a standard frame takes a control write at its located index.
    let mut device = Recording {
        load_state: 2,
        properties: (0..=6u16)
            .map(|index| ((index, 1), vec![0x00, if index == 6 { 0x11 } else { index as u8 }]))
            .collect(),
        ..Default::default()
    };
    run(&procedure(vec![secure_load]), &mut Image::new(), "MV-07B0", &mut device).unwrap();

    assert_eq!(device.calls.last().map(String::as_str), Some("control Index(6) pid 5 01000000000000000000"));

    // A machine left in another state fails the control...
    let mut device = Recording { load_state: 3, ..Default::default() };
    let error = run(&procedure(vec![load(4)]), &mut Image::new(), "MV-07B0", &mut device).unwrap_err();

    assert_eq!(error.kind, ExecutionErrorKind::UnexpectedLoadState { expected: 2, actual: 3 });

    // ...and a refusal its handler names is ignored.
    let mut write = zweidraehte_ets_files::schema::LdCtrlWriteProp {
        obj_idx: Some(0),
        prop_id: 200,
        verify: true,
        inline_data: Some("00".into()),
        ..Default::default()
    };
    write.on_errors.push(OnError { cause: "ResourceNotFound".into(), ignore: Some(true), message_ref: None });

    let mut device = Recording::default();
    run(&procedure(vec![LoadControl::LdCtrlWriteProp(write)]), &mut Image::new(), "MV-07B0", &mut device).unwrap();
}

#[test]
fn a_procedure_tolerates_the_failures_it_declares() {
    use crate::procedure::{InternalAction, ToleranceScope};
    use zweidraehte_ets_files::schema::{LdCtrlMapError, LdCtrlWriteProp};
    /// The number Master Data names a refused write by.
    const REFUSED_WRITE: u32 = 3_221_498_632;

    // The device describes no property, so every write below fails as a
    // missing property before it reaches the bus.
    let write = |verify| {
        Control::record(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
            obj_idx: Some(0),
            prop_id: 200,
            verify,
            inline_data: Some("00".into()),
            ..Default::default()
        }))
        .expect("a valid record")
    };
    let map = |filter, original, mapped| {
        Control::record(LoadControl::LdCtrlMapError(LdCtrlMapError {
            ld_ctrl_filter: filter,
            original_error: original,
            mapped_error: mapped,
            ..Default::default()
        }))
        .expect("a valid record")
    };
    let outcome = |controls: Vec<Control>| {
        run(&Procedure::from_controls(controls), &mut Image::new(), "MV-07B0", &mut Recording::default())
    };

    let error = outcome(vec![write(false)]).unwrap_err();

    assert_eq!(error.kind, ExecutionErrorKind::Access(AccessErrorKind::ResourceNotFound));

    // A map of the refused write to zero tolerates it, and with it the
    // property an index-addressed write does not find...
    outcome(vec![map(None, REFUSED_WRITE, 0), write(false)]).unwrap();

    // ...a map to another number keeps it a failure...
    outcome(vec![map(None, REFUSED_WRITE, 1), write(false)]).unwrap_err();

    // ...and a map to itself withdraws an earlier map.
    outcome(vec![map(None, REFUSED_WRITE, 0), map(None, REFUSED_WRITE, REFUSED_WRITE), write(false)]).unwrap_err();

    // A number no procedure is known to use, and a filtered map, tolerate
    // nothing.
    outcome(vec![map(None, 7, 0), write(false)]).unwrap_err();
    outcome(vec![map(Some(5), REFUSED_WRITE, 0), write(false)]).unwrap_err();

    // The builder's own tolerance covers only the writes of its scope.
    let unverified = Control::internal(InternalAction::Tolerate {
        failure: AccessErrorKind::WriteProtected,
        scope: ToleranceScope::UnverifiedIndexedPropertyWrites,
        tolerated: true,
    });
    outcome(vec![unverified.clone(), write(false)]).unwrap();
    outcome(vec![unverified, write(true)]).unwrap_err();
}

#[test]
fn an_optimistic_give_up_lasts_until_a_long_gap() {
    // Three valid runs: the first differs entirely and gives up, the
    // second follows closely and is written verified without reading, the
    // third follows a 256-byte gap and is optimistic again.
    let mut data = vec![0x22u8; 700];
    let mut mask = vec![0xFFu8; 700];
    mask[100..110].fill(0);
    mask[130..386].fill(0);
    data[386..].fill(0);

    let mut device = Recording::default();
    let mut image = Image::new();
    image.add(Segment::new(ResourceLocation::standard_memory(0x1000), data, Some(mask)).unwrap()).unwrap();

    let procedure = procedure(vec![write_mem(0x1000, 700, None)]);
    run(&procedure, &mut image, "MV-0012", &mut device).unwrap();

    let reads: Vec<&str> = device.calls.iter().filter(|call| call.starts_with("read")).map(String::as_str).collect();

    // 36 tested bytes, all differing, give up the first run; the second is
    // not read; the third, equal to the erased device, is only read.
    assert_eq!(reads[..4], ["read 0x1000 12", "read 0x100c 12", "read 0x1018 12", "read 0x1182 12"]);
    assert_eq!(reads.len(), 4 + 314 / 12);
    assert!(device.calls.contains(&format!("write 0x1024 {} true", "22".repeat(100 - 0x24))));
    assert!(device.calls.contains(&format!("write 0x106e {} true", "22".repeat(20))));
}

/// A property declared as `pdt`, then `control`, against `device`.
fn with_declared(pdt: &str, pid: u16, control: LoadControl) -> Procedure {
    procedure(vec![
        LoadControl::LdCtrlDeclarePropDesc(zweidraehte_ets_files::schema::LdCtrlDeclarePropDesc {
            obj_idx: Some(0),
            prop_id: pid,
            prop_type: pdt.into(),
            ..Default::default()
        }),
        control,
    ])
}

#[test]
fn an_empty_compare_mask_leaves_every_octet_compared() {
    let compare = LoadControl::LdCtrlCompareProp(zweidraehte_ets_files::schema::LdCtrlCompareProp {
        obj_idx: Some(0),
        prop_id: 15,
        inline_data: Some("BB".into()),
        mask: Some(String::new()),
        ..Default::default()
    });

    let mut device = Recording { properties: HashMap::from([((0, 15), vec![0xAA])]), ..Default::default() };
    let error = run(&with_declared("PDT_GENERIC_01", 15, compare), &mut Image::new(), "MV-07B0", &mut device)
        .expect_err("AA differs from BB");

    assert_eq!(error.kind, ExecutionErrorKind::CompareMismatch, "{error:?}");
}

#[test]
fn a_property_comparison_reads_only_what_the_image_holds() {
    // Count 6 elements of six octets, but the image holds one element.
    let compare = LoadControl::LdCtrlCompareProp(zweidraehte_ets_files::schema::LdCtrlCompareProp {
        obj_idx: Some(0),
        prop_id: 78,
        count: Some(6),
        inline_data: Some("00000000200003".into()),
        ..Default::default()
    });

    let mut image = Image::new();
    image.merge(Segment::unmasked(ResourceLocation::system_property(0, 78, 0), vec![0, 0, 0, 0x20, 0, 3]));

    let mut device =
        Recording { properties: HashMap::from([((0, 78), vec![0, 0, 0, 0x20, 0, 3])]), ..Default::default() };
    run(&with_declared("PDT_GENERIC_06", 78, compare), &mut image, "MV-07B0", &mut device)
        .expect("the element matches");

    assert_eq!(device.calls, ["connect", "read Index(0) pid 78 1+1"]);
}

#[test]
fn a_write_ending_inside_an_element_keeps_the_rest_of_it() {
    // Three octets of two-octet elements: the second element's last octet
    // is the device's, read before the write.
    let write = LoadControl::LdCtrlWriteProp(zweidraehte_ets_files::schema::LdCtrlWriteProp {
        obj_idx: Some(0),
        prop_id: 200,
        count: Some(2),
        ..Default::default()
    });

    let mut image = Image::new();
    image.merge(Segment::unmasked(ResourceLocation::system_property(0, 200, 0), vec![1, 2, 3]));

    let mut device = Recording { properties: HashMap::from([((0, 200), vec![9, 9, 9, 9])]), ..Default::default() };
    run(&with_declared("PDT_UNSIGNED_INT", 200, write), &mut image, "MV-07B0", &mut device).expect("the write runs");

    assert_eq!(device.calls, ["connect", "read Index(0) pid 200 1+2", "write Index(0) pid 200 1+2 01020309 false"]);
}

#[test]
fn a_master_reset_of_links_or_parameters_is_a_function_of_the_application_where_the_device_takes_it_so() {
    use zweidraehte_ets_files::schema::LdCtrlMasterReset;

    let reset = |erase_code| {
        LoadControl::LdCtrlMasterReset(LdCtrlMasterReset { erase_code, channel_number: 0, ..Default::default() })
    };
    let procedure = procedure(vec![reset(5), reset(6), reset(2)]);
    let calls = |quirks: crate::QuirkSet| {
        let mut device = Recording::default();
        let profile = profile("MV-07B0");
        futures_lite_block_on(execute(
            &procedure,
            &mut Image::new(),
            &profile,
            &PropertyTypes::default(),
            &mut device,
            ExecutionOptions { quirks: quirks.clone(), ..Default::default() },
        ))
        .expect("every reset is taken");

        let resets: Vec<String> = device
            .calls
            .into_iter()
            .filter(|call| call.starts_with("function") || call.starts_with("master"))
            .collect();
        (resets, quirks.applied())
    };
    let quirk = crate::Quirk::MasterResetAsApplicationFunction;
    let mut catalog = crate::QuirkCatalog::none();
    catalog
        .extend_from_toml(
            "[[rule]]\nid = \"t\"\nreason = \"\"\nmatch = {}\nquirks = [{ kind = \"master_reset_as_application_function\" }]",
        )
        .expect("the table parses");

    let (plain, applied) = calls(crate::QuirkSet::default());

    assert_eq!(plain, ["master reset 5", "master reset 6", "master reset 2"]);
    assert_eq!(applied, []);

    // The fixture mask's first application object is at index 4. Erase
    // code 2 is no reset of links or parameters and stays a master reset.
    let (mapped, applied) = calls(catalog.select(&crate::quirks::Subject::default()));

    let first = profile("MV-07B0").first_app_object_index();
    assert_eq!(mapped, [
        format!("function Index({first}) pid 52 10"),
        format!("function Index({first}) pid 52 04"),
        "master reset 2".to_owned()
    ]);
    assert_eq!(applied, [quirk]);
}
