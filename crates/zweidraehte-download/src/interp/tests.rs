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
    /// The octets the connection's security adds around each APDU.
    envelope: u16,
    open: bool,
    /// Whether the device leaves a synchronisation unanswered, as one
    /// that does not hold the key.
    ignores_synchronisation: bool,
    /// The access level each key grants; any other key grants level 3.
    access: HashMap<u32, u8>,
    /// What a coupler leaves in the state cell of its filter memory when
    /// it restarts asked to clear its table; `None` leaves the request.
    clears_filter_table: Option<u8>,
    /// Replacement value for the coupler configuration at address 283 after a
    /// restart, if it changes.
    configuration_after_restart: Option<u8>,
    /// Whether the device leaves the extended memory services unanswered.
    no_extended_memory: bool,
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

    fn envelope(&self) -> u16 {
        self.envelope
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
        extended: bool,
    ) -> AccessResult<()> {
        self.calls.push(format!("write {address:#x} {} {verify}", hex(data)));

        if extended && self.no_extended_memory {
            return Err(AccessError::new(AccessErrorKind::Failed, "no extended memory service"));
        }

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

    async fn set_rf_coupler_frames(
        &mut self,
        _coupler: zweidraehte_proto::address::IndividualAddress,
        _unicast: Option<crate::access::RfFrames>,
        _broadcast: Option<crate::access::RfFrames>,
    ) -> AccessResult<()> {
        unreachable!("a procedure tells no coupler")
    }

    async fn keep_fast_reception(&mut self, seconds: u8, _credential: &Credential) -> AccessResult<()> {
        self.calls.push(format!("fast reception {seconds}"));
        Ok(())
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.calls.push("restart".into());

        if self.memory.get(&0x424) == Some(&0xFF) {
            if let Some(state) = self.clears_filter_table {
                self.memory.insert(0x424, state);
            }

            if let Some(configuration) = self.configuration_after_restart.take() {
                self.memory.insert(283, configuration);
            }
        }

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
  <MaskVersion Id="MV-0911" MaskVersion="2321" Name="Coupler" ManagementModel="Bcu1"><HawkConfigurationData/></MaskVersion>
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
    futures_lite_block_on(target.execute(&procedure, &mut Image::default(), &mut |_, _, _| {})).unwrap();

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

// ================================================================================
// Filter table clear by memory
// ================================================================================

fn clear_by_memory(device: &mut Recording) -> Result<Executed, ExecutionError> {
    use zweidraehte_ets_files::schema::LdCtrlClearLCFilterTable;

    let clear = LoadControl::LdCtrlClearLCFilterTable(LdCtrlClearLCFilterTable {
        use_function_prop: Some(false),
        ..Default::default()
    });
    run(&procedure(vec![clear]), &mut Image::default(), "MV-0911", device)
}

#[test]
fn a_coupler_without_the_function_clears_its_filter_table_as_it_restarts() {
    let mut device = Recording { clears_filter_table: Some(0x02), ..Default::default() };
    device.memory.insert(281, 0x03);
    device.memory.insert(283, 0xDE);
    clear_by_memory(&mut device).expect("the coupler clears its table");

    // The table is declared invalid (bit 0 of the mode alone), the clear
    // asked for, and the request taken back once the coupler answered it.
    assert_eq!(device.calls, [
        "connect",
        "read 0x11b 1",
        "read 0x119 1",
        "write 0x119 02 true",
        "write 0x424 ff true",
        "restart",
        "disconnect",
        "connect",
        "read 0x424 1",
        "write 0x424 00 true",
        "read 0x11b 1",
    ]);
}

#[test]
fn a_coupler_configuration_a_restart_changed_is_written_again() {
    let mut device =
        Recording { clears_filter_table: Some(0x02), configuration_after_restart: Some(0xFF), ..Default::default() };
    device.memory.insert(283, 0xDE);
    clear_by_memory(&mut device).expect("the coupler clears its table");

    let tail: Vec<&str> =
        device.calls.iter().map(String::as_str).skip_while(|call| *call != "write 0x424 00 true").collect();

    // Both sides of the coupler get the configuration and a cleared error
    // cell, and the coupler restarts to take them.
    assert_eq!(tail, [
        "write 0x424 00 true",
        "read 0x11b 1",
        "write 0x11b de true",
        "write 0x11b de true",
        "write 0x11a ff true",
        "write 0x11a ff true",
        "restart",
        "disconnect",
        "connect",
    ]);
}

#[test]
fn a_coupler_that_does_not_clear_its_filter_table_fails_the_control() {
    let mut device = Recording::default();
    let error = clear_by_memory(&mut device).expect_err("the request is still there");

    assert_eq!(error.kind, ExecutionErrorKind::Unsupported);
}

#[test]
fn a_coupler_at_a_device_address_is_not_asked_to_clear_its_filter_table_through_its_memory() {
    use zweidraehte_ets_files::schema::LdCtrlClearLCFilterTable;

    let clear = LoadControl::LdCtrlClearLCFilterTable(LdCtrlClearLCFilterTable {
        use_function_prop: Some(false),
        ..Default::default()
    });

    let mut device = Recording::default();
    let profile = profile("MV-0911");

    let options = ExecutionOptions {
        individual_address: Some(zweidraehte_proto::address::IndividualAddress([0x11, 0x05])),
        ..Default::default()
    };
    futures_lite_block_on(execute(
        &procedure(vec![clear]),
        &mut Image::default(),
        &profile,
        &PropertyTypes::default(),
        &mut device,
        options,
    ))
    .expect("the control does nothing");

    // The control is active, so the device is connected to; nothing is
    // read or written, and the coupler is not restarted.
    assert_eq!(device.calls, ["connect"]);
}

// ================================================================================
// Comparisons
// ================================================================================

fn compare_property(pid: u16, expected: &str, allow_cached: bool) -> LoadControl {
    LoadControl::LdCtrlCompareProp(zweidraehte_ets_files::schema::LdCtrlCompareProp {
        obj_idx: Some(0),
        prop_id: pid,
        inline_data: Some(expected.into()),
        allow_cached_value: Some(allow_cached),
        ..Default::default()
    })
}

fn declared(pid: u16) -> LoadControl {
    LoadControl::LdCtrlDeclarePropDesc(zweidraehte_ets_files::schema::LdCtrlDeclarePropDesc {
        obj_idx: Some(0),
        prop_id: pid,
        prop_type: "PDT_GENERIC_01".into(),
        ..Default::default()
    })
}

#[test]
fn a_comparison_that_allows_a_cached_value_takes_what_an_earlier_one_read() {
    let controls = vec![declared(15), compare_property(15, "AA", false), compare_property(15, "AA", true)];
    let mut device = Recording { properties: HashMap::from([((0, 15), vec![0xAA])]), ..Default::default() };
    run(&procedure(controls), &mut Image::new(), "MV-07B0", &mut device).expect("both comparisons hold");

    assert_eq!(device.calls, ["connect", "read Index(0) pid 15 1+1"]);

    // One that does not allow it asks the device again.
    let controls = vec![declared(15), compare_property(15, "AA", false), compare_property(15, "AA", false)];

    let mut device = Recording { properties: HashMap::from([((0, 15), vec![0xAA])]), ..Default::default() };
    run(&procedure(controls), &mut Image::new(), "MV-07B0", &mut device).expect("both comparisons hold");

    assert_eq!(device.calls, ["connect", "read Index(0) pid 15 1+1", "read Index(0) pid 15 1+1"]);
}

#[test]
fn a_cached_value_that_does_not_hold_fails_the_comparison_without_another_read() {
    let controls = vec![declared(15), compare_property(15, "AA", false), compare_property(15, "BB", true)];
    let mut device = Recording { properties: HashMap::from([((0, 15), vec![0xAA])]), ..Default::default() };
    let error = run(&procedure(controls), &mut Image::new(), "MV-07B0", &mut device).expect_err("AA is not BB");

    assert_eq!(error.kind, ExecutionErrorKind::CompareMismatch, "{error:?}");
    assert_eq!(device.calls, ["connect", "read Index(0) pid 15 1+1"]);
}

#[test]
fn only_the_last_three_comparison_reads_are_kept() {
    let mut controls: Vec<_> =
        [15, 16, 17, 18].into_iter().flat_map(|pid| [declared(pid), compare_property(pid, "AA", false)]).collect();

    // The first of four ranges is forgotten, the second is still there.
    controls.push(compare_property(16, "AA", true));
    controls.push(compare_property(15, "AA", true));

    let properties = [15, 16, 17, 18].into_iter().map(|pid| ((0, pid), vec![0xAA])).collect();
    let mut device = Recording { properties, ..Default::default() };
    run(&procedure(controls), &mut Image::new(), "MV-07B0", &mut device).expect("every comparison holds");

    assert_eq!(device.calls, [
        "connect",
        "read Index(0) pid 15 1+1",
        "read Index(0) pid 16 1+1",
        "read Index(0) pid 17 1+1",
        "read Index(0) pid 18 1+1",
        "read Index(0) pid 15 1+1",
    ]);
}

#[test]
fn a_relative_memory_comparison_reads_the_objects_memory_where_its_table_reference_points() {
    let compare = LoadControl::LdCtrlCompareRelMem(zweidraehte_ets_files::schema::LdCtrlCompareRelMem {
        obj_idx: Some(4),
        offset: 2,
        size: 2,
        inline_data: Some("C0DE".into()),
        ..Default::default()
    });

    // The object's memory starts at 4100h.
    let mut device = Recording { properties: HashMap::from([((4, 7), vec![0x41, 0x00])]), ..Default::default() };
    device.memory.insert(0x4102, 0xC0);
    device.memory.insert(0x4103, 0xDE);
    run(&procedure(vec![compare.clone()]), &mut Image::new(), "MV-07B0", &mut device).expect("the memory matches");

    assert_eq!(device.calls, ["connect", "read Index(4) pid 7 1+1", "read 0x4102 2"]);

    device.memory.insert(0x4103, 0x00);

    let error = run(&procedure(vec![compare]), &mut Image::new(), "MV-07B0", &mut device).expect_err("C000 differs");

    assert_eq!(error.kind, ExecutionErrorKind::CompareMismatch, "{error:?}");
}

#[test]
fn a_resource_in_an_objects_memory_is_read_where_its_table_reference_points() {
    // The object's memory starts at 4100h.
    let mut device = Recording { properties: HashMap::from([((4, 7), vec![0x41, 0x00])]), ..Default::default() };
    device.memory.insert(0x4102, 0xC0);
    device.memory.insert(0x4103, 0xDE);

    let profile = profile("MV-07B0");

    let property_types = PropertyTypes::default();
    let mut target = Target::new(&mut device, &profile, &property_types, Session::new(Credential::Plain));

    let location = crate::ResourceLocation::relative_memory(4, 2);

    let read = futures_lite_block_on(target.read_resource(&location, 2)).expect("the memory is read");

    assert_eq!(read, [0xC0, 0xDE]);

    // The table reference is asked once for the session.
    futures_lite_block_on(target.read_resource(&location, 2)).expect("the memory is read");

    assert_eq!(device.calls, ["read Index(4) pid 7 1+1", "read 0x4102 2", "read 0x4102 2"]);
}

#[test]
fn a_constant_resource_is_its_value_and_asks_the_device_nothing() {
    use crate::{AddressSpace, ResourceLocation};

    let mut device = Recording::default();
    let profile = profile("MV-0020");

    let property_types = PropertyTypes::default();
    let mut target = Target::new(&mut device, &profile, &property_types, Session::new(Credential::Plain));

    // A mask that keeps its address table at a fixed place says so with
    // a pointer of the constant 0116h.
    let pointer = ResourceLocation::memory(AddressSpace::Constant, 0x0116);

    let read = futures_lite_block_on(target.read_resource(&pointer, 2)).expect("a constant is read");

    assert_eq!(read, [0x01, 0x16]);
    assert!(device.calls.is_empty(), "{:?}", device.calls);
}

#[test]
fn a_relative_write_repeated_by_the_standard_service_looks_its_object_up_again() {
    use crate::profile::BuiltinProfile;
    use zweidraehte_ets_files::schema::LdCtrlWriteRelMem;

    // The second router object, behind an object that does not say what
    // it is and is therefore asked on every lookup. Its memory starts at
    // 4100h.
    let write = LoadControl::LdCtrlWriteRelMem(LdCtrlWriteRelMem {
        obj_type: Some(6),
        occurrence: Some(1),
        offset: 0,
        size: 2,
        inline_data: Some("C0DE".into()),
        ..Default::default()
    });

    let mut device = Recording {
        properties: HashMap::from([
            ((0, 1), vec![0, 0]),
            ((1, 1), vec![0xFF, 0xFF]),
            ((2, 1), vec![0, 6]),
            ((3, 1), vec![0, 6]),
            ((3, 7), vec![0, 0, 0x41, 0]),
        ]),
        no_extended_memory: true,
        ..Default::default()
    };
    let master: MasterData = MASTER_DATA.parse().expect("fixture Master Data parses");

    let extended = BuiltinProfile::Options { extended_memory: true, extended_property: false };
    let profile =
        DeviceProfile::from_master_data(&master, "MV-07B0", 0, vec![extended]).expect("fixture profile resolves");

    let quirks =
        crate::QuirkCatalog::shipped().select(&crate::quirks::Subject::of_product("M-0071_A-0001-10-0000", "MV-07B0"));

    assert!(quirks.has(crate::Quirk::StandardMemoryAfterFailedExtended));

    futures_lite_block_on(execute(
        &procedure(vec![write]),
        &mut Image::new(),
        &profile,
        &PropertyTypes::default(),
        &mut device,
        ExecutionOptions { quirks, ..Default::default() },
    ))
    .expect("the standard service answers");

    // The repeated access starts over: the object is looked up again, and
    // where its memory lies is still known from the first attempt.
    let failed = device.calls.iter().position(|call| call.starts_with("write 0x4100")).expect("a first write");
    let repeated = &device.calls[failed + 1..];
    assert_eq!(repeated.last().map(String::as_str), Some("write 0x4100 c0de false"), "{:?}", device.calls);
    assert!(repeated.iter().any(|call| call.starts_with("read Index(1) pid 1 ")), "{:?}", device.calls);
    assert!(!repeated.iter().any(|call| call.contains("pid 7 ")), "{:?}", device.calls);
    assert_eq!(device.memory.get(&0x4100), Some(&0xC0));
}

#[test]
fn a_disconnect_inside_a_procedure_closes_a_connection_the_caller_opened() {
    use zweidraehte_ets_files::schema::{LdCtrlConnect, LdCtrlDisconnect};

    let controls = vec![
        LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
        LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()),
        declared(15),
        compare_property(15, "AA", false),
    ];

    let mut device = Recording { properties: HashMap::from([((0, 15), vec![0xAA])]), ..Default::default() };
    let profile = profile("MV-07B0");
    let facts = futures_lite_block_on(device.connect(false, &Credential::Plain)).expect("the caller connects");
    futures_lite_block_on(execute(
        &procedure(controls),
        &mut Image::new(),
        &profile,
        &PropertyTypes::default(),
        &mut device,
        ExecutionOptions { connection: Some(facts), ..Default::default() },
    ))
    .expect("the procedure runs");

    // The procedure's connect reuses the caller's connection; its
    // disconnect ends it, and the comparison connects anew.
    assert_eq!(device.calls, ["connect", "disconnect", "connect", "read Index(0) pid 15 1+1"]);
}

/// A procedure run without a task opens its own connections, and a slow
/// receiver is owed the same around them as around a task's: the request
/// to receive fast before each, and the time to stay awake after it.
#[test]
fn a_procedure_run_without_a_task_keeps_a_slow_receiver_awake() {
    use zweidraehte_ets_files::schema::{LdCtrlConnect, LdCtrlDisconnect};

    let controls = || {
        vec![
            LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
            LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()),
        ]
    };
    let profile = profile("MV-07B0");
    let run = |receives_slowly: bool| {
        let mut device = Recording::default();
        futures_lite_block_on(execute(
            &procedure(controls()),
            &mut Image::new(),
            &profile,
            &PropertyTypes::default(),
            &mut device,
            ExecutionOptions { receives_slowly, ..Default::default() },
        ))
        .expect("the procedure runs");
        device.calls
    };

    assert_eq!(run(true), ["fast reception 30", "connect", "disconnect", "fast reception 5"]);
    assert_eq!(run(false), ["connect", "disconnect"]);
}

/// The type of an RF device (RF medium object, PID 51) is written only
/// where it changes, and then on a connection of its own without a
/// transport connection: the open one is closed for it and opened again
/// behind it.
#[test]
fn a_changed_rf_device_type_is_written_on_a_connection_of_its_own() {
    use zweidraehte_ets_files::schema::{LdCtrlConnect, LdCtrlDeclarePropDesc, LdCtrlWriteProp};

    let profile = profile("MV-07B0");
    let run = |held: u8| {
        let mut device = Recording::default();

        // The device has no IO list; its objects are found by their types.
        for index in 0..12 {
            device.properties.insert((index, 1), vec![0, if index == 9 { 19 } else { 0x50 }]);
        }

        device.properties.insert((9, 51), vec![held]);

        let write = LdCtrlWriteProp {
            obj_type: Some(19),
            prop_id: 51,
            verify: true,
            inline_data: Some("01".into()),
            ..Default::default()
        };
        let declared = LdCtrlDeclarePropDesc {
            obj_type: Some(19),
            prop_id: 51,
            prop_type: "PDT_GENERIC_01".into(),
            ..Default::default()
        };
        let controls = vec![
            LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
            LoadControl::LdCtrlDeclarePropDesc(declared),
            LoadControl::LdCtrlWriteProp(write),
        ];
        futures_lite_block_on(execute(
            &procedure(controls),
            &mut Image::new(),
            &profile,
            &PropertyTypes::default(),
            &mut device,
            ExecutionOptions::default(),
        ))
        .expect("the procedure runs");

        let from = device.calls.iter().position(|call| call.ends_with("pid 51 1+1")).expect("the type is read");
        device.calls.split_off(from)
    };

    assert_eq!(run(1), ["read Index(9) pid 51 1+1"]);

    let changed = run(0);
    assert_eq!(changed[..3], ["read Index(9) pid 51 1+1", "disconnect", "connect"]);
    assert_eq!(changed.last().map(String::as_str), Some("connect"));
    assert_eq!(changed[changed.len() - 3..changed.len() - 1], ["write Index(9) pid 51 1+1 01 true", "disconnect"]);
}

// ================================================================================
// Factory data
// ================================================================================

/// A master reset to factory data and the step that follows it: the device
/// then holds `segments`, once it has shown `proof`.
fn reset_to(proof: crate::factory::FactoryProof, segments: Vec<Segment>) -> Vec<Control> {
    use zweidraehte_ets_files::schema::LdCtrlMasterReset;

    let reset = LdCtrlMasterReset { erase_code: 7, channel_number: 0, ..Default::default() };
    vec![
        Control::record(LoadControl::LdCtrlMasterReset(reset)).expect("a valid record"),
        Control::internal(InternalAction::FactoryDataOptimization {
            erase_code: 7,
            restored: std::sync::Arc::new(crate::factory::Restored { proof, segments }),
        }),
    ]
}

/// Forty octets of image at 200h, all the image's own, and what the device
/// holds there from the factory. They agree in five octets at the start,
/// four at 10, ten at 20 and four at the end.
fn image_and_factory_memory() -> (Image, Segment) {
    let location = ResourceLocation::standard_memory(0x200);
    let held = vec![0xAA; 40];
    let mut data = held.clone();

    for differing in [5..10, 14..20, 30..36] {
        data[differing].fill(0x11);
    }

    let mut image = Image::new();
    image.add(Segment::unmasked(location, data)).expect("one segment cannot overlap");
    (image, Segment::unmasked(location, held))
}

/// Run `before`, then an unverified write of the forty octets, and return
/// the offsets the device was written at.
fn offsets_written(before: Vec<Control>, device: &mut Recording) -> Vec<u32> {
    let (mut image, _) = image_and_factory_memory();
    let mut write = write_mem(0x200, 40, None);

    if let LoadControl::LdCtrlWriteMem(write) = &mut write {
        write.verify = false;
    }

    let mut controls = before;
    controls.push(Control::record(write).expect("a valid record"));
    run(&Procedure::from_controls(controls), &mut image, "MV-0012", device).expect("the procedure runs");
    device.memory.keys().filter(|address| (0x200..0x228).contains(*address)).map(|address| address - 0x200).collect()
}

#[test]
fn a_write_after_a_reset_to_factory_data_leaves_out_what_the_device_holds() {
    let (_, held) = image_and_factory_memory();

    // A standard frame carries eight octets of such a write, so an equal
    // run of fewer inside the data goes along; at either end any run is
    // left out.
    let written = offsets_written(reset_to(crate::factory::FactoryProof::None, vec![held]), &mut Recording::default());

    assert_eq!(written, (5..20).chain(30..36).collect::<Vec<u32>>());

    // Without the reset nothing is known of the device.
    assert_eq!(offsets_written(Vec::new(), &mut Recording::default()), (0..40).collect::<Vec<u32>>());
}

#[test]
fn factory_data_counts_only_once_the_device_has_shown_its_checksums() {
    use crate::load::{DownloadStamp, ObjectStamp, SegmentStamp};

    let (_, held) = image_and_factory_memory();

    // Object 3 has a protected segment with checksum 1D5Fh and an
    // unprotected one, whose checksum says nothing.
    let stamp = DownloadStamp {
        objects: vec![ObjectStamp {
            object_index: 3,
            segments: vec![SegmentStamp { protected: true, checksum: 0x1D5F }, SegmentStamp {
                protected: false,
                checksum: 0,
            }],
        }],
    };
    let table = |checksum: [u8; 2]| {
        let mut rows = vec![0, 0, 0, 40, 0, 0, checksum[0], checksum[1]];
        rows.extend([0, 0, 0, 8, 1, 0, 0x77, 0x77]);
        HashMap::from([((3, 27), rows)])
    };
    let proof = || reset_to(crate::factory::FactoryProof::Checksums(stamp.clone()), vec![held.clone()]);

    let mut holding = Recording { properties: table([0x1D, 0x5F]), ..Default::default() };
    assert_eq!(offsets_written(proof(), &mut holding), (5..20).chain(30..36).collect::<Vec<u32>>());
    assert!(holding.calls.contains(&"read Index(3) pid 27 1+2".to_owned()), "{:?}", holding.calls);

    // Another checksum, or no table at all: the device may hold anything.
    let mut changed = Recording { properties: table([0x1D, 0x60]), ..Default::default() };
    assert_eq!(offsets_written(proof(), &mut changed), (0..40).collect::<Vec<u32>>());
    assert_eq!(offsets_written(proof(), &mut Recording::default()), (0..40).collect::<Vec<u32>>());

    // A proof that cannot be checked never holds.
    let unverifiable = reset_to(crate::factory::FactoryProof::Unverifiable, vec![held.clone()]);
    assert_eq!(offsets_written(unverifiable, &mut Recording::default()), (0..40).collect::<Vec<u32>>());
}

#[test]
fn a_property_the_device_holds_from_the_factory_is_left_out_or_completed_from_it() {
    let location = ResourceLocation::system_property(0, 200, 0);
    let write = || {
        LoadControl::LdCtrlWriteProp(zweidraehte_ets_files::schema::LdCtrlWriteProp {
            obj_idx: Some(0),
            prop_id: 200,
            count: Some(4),
            ..Default::default()
        })
    };
    let calls = |image: Segment, held: Option<Vec<u8>>| {
        let mut controls = match held {
            Some(held) => reset_to(crate::factory::FactoryProof::None, vec![Segment::unmasked(location, held)]),
            None => Vec::new(),
        };

        controls.extend(with_declared("PDT_UNSIGNED_CHAR", 200, write()).into_controls());

        let mut device = Recording { properties: HashMap::from([((0, 200), vec![9; 4])]), ..Default::default() };
        let mut built = Image::new();
        built.add(image).expect("one segment cannot overlap");
        run(&Procedure::from_controls(controls), &mut built, "MV-07B0", &mut device).expect("the write runs");
        device.calls.into_iter().filter(|call| call.contains("pid 200")).collect::<Vec<_>>()
    };

    // What the image defines is what the device holds: nothing is sent.
    let equal = Segment::new(location, vec![1, 2, 0, 4], Some(vec![0xFF, 0xFF, 0, 0xFF])).unwrap();
    assert_eq!(calls(equal, Some(vec![1, 2, 3, 4])), [] as [&str; 0]);

    // The image differs in its second octet and leaves the third open. The
    // open octet is the factory's, so the device is not asked for it.
    let partly = || Segment::new(location, vec![1, 7, 0, 4], Some(vec![0xFF, 0xFF, 0, 0xFF])).unwrap();
    assert_eq!(calls(partly(), Some(vec![1, 2, 3, 4])), ["write Index(0) pid 200 1+4 01070304 false"]);

    // Without factory data the open octet is read from the device first.
    assert_eq!(calls(partly(), None), ["read Index(0) pid 200 1+4", "write Index(0) pid 200 1+4 01070904 false"]);

    // Factory data that ends before the write says nothing of the rest:
    // the last octet differs from nothing known, so all of it is sent.
    let whole = Segment::unmasked(location, vec![1, 2, 3, 4]);
    assert_eq!(calls(whole, Some(vec![1, 2, 3])), ["write Index(0) pid 200 1+4 01020304 false"]);
}

#[test]
fn factory_data_proven_by_a_value_counts_while_the_device_reports_that_value() {
    let (_, held) = image_and_factory_memory();
    let proof = || {
        let values = vec![(ResourceLocation::standard_memory(0x300), vec![0xC0, 0xDE, 0x01])];
        reset_to(crate::factory::FactoryProof::Values(values), vec![held.clone()])
    };
    let reporting = |value: [u8; 3]| Recording { memory: (0x300..).zip(value).collect(), ..Default::default() };

    assert_eq!(
        offsets_written(proof(), &mut reporting([0xC0, 0xDE, 0x01])),
        (5..20).chain(30..36).collect::<Vec<u32>>()
    );
    assert_eq!(offsets_written(proof(), &mut reporting([0xC0, 0xDE, 0x02])), (0..40).collect::<Vec<u32>>());
}

#[test]
fn a_property_addressed_by_type_is_described_once_for_every_instance() {
    // The second router object's property is known from the first one's
    // description.
    let instance = |occurrence| ObjectSelector::Type { object_type: 6, occurrence };
    assert_eq!(Session::descriptor_key(instance(0), 207), Session::descriptor_key(instance(1), 207));

    // Another property, another object type, or an object addressed by its
    // index is described on its own.
    assert_ne!(Session::descriptor_key(instance(0), 207), Session::descriptor_key(instance(0), 208));

    let other_type = ObjectSelector::Type { object_type: 11, occurrence: 0 };
    assert_ne!(Session::descriptor_key(instance(0), 207), Session::descriptor_key(other_type, 207));
    assert_ne!(
        Session::descriptor_key(ObjectSelector::Index(1), 207),
        Session::descriptor_key(ObjectSelector::Index(2), 207)
    );
}

/// A secured connection on 40-octet frames carries 27 octets inside its
/// envelope. The service is still chosen by the 40: an 18-octet
/// security key table element is written by the object's type over the
/// extended services, and the object is not
/// looked for by index, which a device that refuses one object's type
/// would end.
#[test]
fn a_secured_connection_chooses_its_service_by_the_frame_before_the_envelope() {
    use crate::profile::BuiltinProfile;
    use zweidraehte_ets_files::schema::LdCtrlWriteProp;

    let write = LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
        obj_type: Some(17),
        prop_id: 53,
        count: Some(1),
        inline_data: Some("00".repeat(18)),
        ..Default::default()
    });
    let master: MasterData = MASTER_DATA.parse().expect("fixture Master Data parses");
    let profile = DeviceProfile::from_master_data(&master, "MV-07B0", 0, vec![BuiltinProfile::DataSecurity])
        .expect("fixture profile resolves");

    for (envelope, by_type) in [(13, true), (0, false)] {
        let mut device = Recording { max_apdu: Some(27), envelope, ..Default::default() };
        let outcome = futures_lite_block_on(execute(
            &procedure(vec![write.clone()]),
            &mut Image::new(),
            &profile,
            // PDT_GENERIC_18, as Master Data defines PID 53 of the
            // security object.
            &PropertyTypes { definitions: vec![(Some(17), 53, Some(0x22))] },
            &mut device,
            ExecutionOptions::default(),
        ));

        // Without the envelope the object is looked for, and this device
        // has none of the type.
        assert_eq!(outcome.is_ok(), by_type, "envelope {envelope}: {:?}", outcome.err());

        let written = device.calls.iter().any(|call| call.starts_with("write Type { object_type: 17"));
        assert_eq!(written, by_type, "envelope {envelope}: {:?}", device.calls);

        let scanned = device.calls.iter().any(|call| call.contains("pid 1 "));
        assert_eq!(scanned, !by_type, "envelope {envelope}: {:?}", device.calls);
    }
}
