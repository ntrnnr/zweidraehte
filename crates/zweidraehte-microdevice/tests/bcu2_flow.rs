//! End-to-end conversations against the BCU2 micro stack: the
//! MV-0020-shaped management dialogue and the group communication
//! paths, driven frame-by-frame the way the bus would.

mod common;
use common::{CLIENT, DUT, apdu, canonical, connect, data_frame, exchange, to_wire};

use zweidraehte_microdevice::SecureBcu2 as DataSecureBcu2;
use zweidraehte_microdevice::device::{DeviceIdentity, Microdevice, PollInput};
use zweidraehte_microdevice::families::bcu2::{Bcu2CoDescriptor, Bcu2DeviceDefinition, Bcu2Family};
use zweidraehte_microdevice::family::MicroDeviceFamily;
use zweidraehte_microdevice::frame::{
    ApciCode, EXTENDED_FRAME, FrameBuf, FrameError, FrameView, MAX_FRAME, SECURE_EXTENDED_FRAME, Tpci,
    disconnect_frame, normalize,
};
use zweidraehte_microdevice::security::{DataSecure, DataSecureState, MicroSecurityResources, SecurityModule};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::encoding::tp1::{NPCI_HOP_COUNT_6, TP1_STD_CTRL_BASE};
use zweidraehte_proto::messages::apdu::load_control::{AbsSegment, LoadControlRecord, LoadEvent, LoadState, RunState};
use zweidraehte_proto::messages::apdu::property_ext::PropertyReturnCode;
use zweidraehte_proto::messages::apdu::restart::{EraseCode, RestartType};
use zweidraehte_proto::pid;
use zweidraehte_proto::properties::PropertyAccess;
use zweidraehte_proto::security::{DEFAULT_SENDING, SecurityTable, SequenceNumberStorage, SiatAccess};

static COS: &[Bcu2CoDescriptor] = &[
    // ASAP 0: 1-bit switch input, write+update enabled.
    Bcu2CoDescriptor { data_ptr: 0xC6, config: 0x9F, value_type: 0x00 },
    // ASAP 1: 1-bit status output, transmit+read enabled.
    Bcu2CoDescriptor { data_ptr: 0xC7, config: 0x4F, value_type: 0x00 },
];

static GAS: &[GroupAddress] = &[
    GroupAddress::from_three_level(1, 0, 1),
    GroupAddress::from_three_level(1, 0, 2),
    GroupAddress::from_three_level(1, 0, 3),
];

fn definition() -> Bcu2DeviceDefinition {
    Bcu2DeviceDefinition {
        manufacturer_id: 0x0083,
        app_manufacturer_id: 0x0083,
        device_type: 0x1234,
        version: 1,
        pei_type: 0,
        individual_address: DUT,
        max_group_addresses: 4,
        max_associations: 4,
        ram_flags_ptr: 0xD0,
        comm_objects: COS,
        group_addresses: GAS,
        // RT2 slots 0 and 1 are the objects' sending associations. TSAP 3
        // is a second, receive-only address of ASAP 1.
        associations: &[(1, 0), (2, 1), (3, 1)],
        app_params: None,
    }
}

fn device() -> Microdevice<Bcu2Family> {
    let def = definition();
    let identity = DeviceIdentity { serial_number: [0, 0x83, 0, 0, 0, 1], order_info: [0; 10], hardware_type: [0; 6] };
    let mut dev = Microdevice::new(def.build_eeprom(), identity);
    // Factory image with the application marked loaded, like a
    // programmed device fresh off the line.
    dev.mgmt.lsm[0].state = LoadState::Loaded;
    dev.mgmt.lsm[1].state = LoadState::Loaded;
    dev.mgmt.lsm[2].state = LoadState::Loaded;
    dev
}

fn configure_mandatory_bcu2_properties(dev: &mut Microdevice<Bcu2Family>) {
    for (seq, object, property, written, expected) in [
        (0, 0, pid::SERVICE_CONTROL, &[0xA5, 0x04][..], &[0xFF, 0x04][..]),
        (1, 0, pid::PORT_CONFIGURATION, &[0x5A][..], &[0x5A][..]),
        (2, 0, pid::POLL_GROUP_SETTINGS, &[0x12, 0x34, 0x8A][..], &[0x12, 0x34, 0x8A][..]),
        (3, 3, pid::PEI_TYPE, &[0x11][..], &[0x11][..]),
    ] {
        let mut request = vec![object, property as u8, 0x10, 0x01];
        request.extend_from_slice(written);
        let response = exchange(dev, seq, ApciCode::PropertyValueWrite, 0, &request, 0)
            .unwrap_or_else(|| panic!("PID {property} write answered"));
        assert_eq!(&apdu(&response)[6..], expected, "PID {property} readback");
    }
}

#[test]
fn dd0_user_save_pointer_and_authorize() {
    let mut dev = device();
    connect(&mut dev);

    // DD0 → 0020h.
    let rsp = exchange(&mut dev, 0, ApciCode::DeviceDescriptorRead, 0, &[], 0).expect("DD0 answered");
    assert_eq!(apdu(&rsp), &[0x43, 0x40, 0x00, 0x20]);

    // The ETS mask procedure's 0115h compatibility probe → 48h.
    let rsp = exchange(&mut dev, 1, ApciCode::MemoryRead, 1, &[0x01, 0x15], 0).expect("memory answered");
    assert_eq!(apdu(&rsp), &[0x46, 0x41, 0x01, 0x15, 0x48]);

    // A_Authorize with the FF key → level 0 (factory keys).
    let rsp = exchange(&mut dev, 2, ApciCode::AuthorizeRequest, 0, &[0x00, 0xFF, 0xFF, 0xFF, 0xFF], 0)
        .expect("authorize answered");
    assert_eq!(apdu(&rsp)[1], 0xD2, "A_Authorize_Response");
    assert_eq!(apdu(&rsp)[2], 0x00, "granted level 0");

    // Like System 7's level 15, BCU2's free level 3 owns no key.
    let rsp = exchange(&mut dev, 3, ApciCode::KeyWrite, 0, &[0x03, 1, 2, 3, 4], 0).expect("key response");
    assert_eq!(apdu(&rsp)[2], 0xFF);
}

#[test]
fn option_reg_reads_inverted() {
    let mut dev = device();
    connect(&mut dev);
    // Raw cell is 00h (factory erased); the bus sees FFh.
    let rsp = exchange(&mut dev, 0, ApciCode::MemoryRead, 1, &[0x01, 0x00], 0).expect("answered");
    assert_eq!(apdu(&rsp)[4], 0xFF);
}

/// EEPROT, bit 1 of the option register as the bus sees it, guards
/// 0300h–04DFh while it is 0 (09/04/01 §5.1.2.12.5, Figure 21). The
/// register itself, at 0100h, stays writable, so a tool can lift it again.
#[test]
fn eeprot_guards_the_upper_eeprom() {
    let mut dev = device();
    connect(&mut dev);
    // Verify Mode makes every write answer, accepted or refused.
    exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &[0, 14, 0x10, 0x01, 0x04], 0).expect("answered");
    let mut seq = 1;
    let write = |dev: &mut Microdevice<Bcu2Family>, seq: &mut u8, data: &[u8]| {
        let rsp = exchange(dev, *seq, ApciCode::MemoryWrite, data.len() as u8 - 2, data, 0).expect("answered");
        *seq += 1;
        apdu(&rsp)[1] & 0x0F
    };

    assert_eq!(write(&mut dev, &mut seq, &[0x03, 0x00, 0x12]), 1, "a factory register leaves the block writable");

    assert_eq!(write(&mut dev, &mut seq, &[0x01, 0x00, 0xFD]), 1, "clearing EEPROT is itself a write");
    assert_eq!(write(&mut dev, &mut seq, &[0x03, 0x00, 0x34]), 0, "the first guarded octet is refused");
    assert_eq!(write(&mut dev, &mut seq, &[0x04, 0xDF, 0x34]), 0, "the last guarded octet is refused");
    assert_eq!(write(&mut dev, &mut seq, &[0x02, 0xFF, 0x34, 0x34]), 0, "a write reaching into the block is refused");
    assert_eq!(write(&mut dev, &mut seq, &[0x02, 0xFF, 0x56]), 1, "the octet below the block stays writable");
    let rsp = exchange(&mut dev, seq, ApciCode::MemoryRead, 1, &[0x03, 0x00], 0).expect("answered");
    seq += 1;
    assert_eq!(apdu(&rsp)[4], 0x12, "the refused writes left the block unchanged");

    assert_eq!(write(&mut dev, &mut seq, &[0x01, 0x00, 0xFF]), 1, "setting EEPROT again");
    assert_eq!(write(&mut dev, &mut seq, &[0x03, 0x00, 0x78]), 1, "lifts the protection");
}

#[test]
fn lsm_cycle_via_property_path() {
    let mut dev = device();
    connect(&mut dev);
    let mut seq = 0u8;
    let mut send_record = |dev: &mut Microdevice<Bcu2Family>, obj: u8, record: &[u8]| -> Vec<u8> {
        let mut payload = vec![obj, 5, 0x10, 0x01];
        payload.extend_from_slice(record);
        let rsp = exchange(dev, seq, ApciCode::PropertyValueWrite, 0, &payload, 0).expect("property write answered");
        seq = (seq + 1) & 0x0F;
        rsp
    };

    // Unload machines 1..=3, then run machine 3 through a load cycle
    // with the record set the MV-0020 template sends.
    for obj in 1..=3u8 {
        let rsp = send_record(&mut dev, obj, &LoadControlRecord::event(LoadEvent::Unload));
        assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Unloaded), "unloaded readback");
    }
    let rsp = send_record(&mut dev, 3, &LoadControlRecord::event(LoadEvent::StartLoading));
    assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Loading));
    let seg = AbsSegment::eeprom(0x011E, 0x0080);
    let rsp = send_record(&mut dev, 3, &LoadControlRecord::abs_segment(&seg));
    assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Loading));
    let rsp = send_record(&mut dev, 3, &LoadControlRecord::task_segment(0x011E, 0, [0, 0x83, 0x12, 0x34, 1]));
    assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Loading));
    let rsp = send_record(&mut dev, 3, &LoadControlRecord::task_ptr(284, 285, 0));
    assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Loading));
    let rsp = send_record(&mut dev, 3, &LoadControlRecord::task_ctrl1(0, 0));
    assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Loading));
    let rsp = send_record(&mut dev, 3, &LoadControlRecord::task_ctrl2(0x5081, 282, 208, 208));
    assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Loading));
    let rsp = send_record(&mut dev, 3, &LoadControlRecord::event(LoadEvent::LoadCompleted));
    assert_eq!(apdu(&rsp)[6], u8::from(LoadState::Loaded));

    // PID_TABLE_REFERENCE reads back the allocated segment address.
    let rsp = exchange(&mut dev, seq, ApciCode::PropertyValueRead, 0, &[3, 7, 0x10, 0x01], 0).expect("answered");
    assert_eq!(&apdu(&rsp)[6..10], &[0x00, 0x00, 0x01, 0x1E]);
}

#[test]
fn run_control_accepts_the_ten_octet_control_record() {
    let mut dev = device();
    connect(&mut dev);

    let mut stop = vec![3, 6, 0x10, 0x01, 0x02];
    stop.extend_from_slice(&[0; 9]);
    let rsp = exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &stop, 0).expect("run control answered");
    assert_eq!(apdu(&rsp)[4] >> 4, 1, "one property element was written");
    assert_eq!(apdu(&rsp)[6], u8::from(RunState::Terminated));
    assert!(!dev.is_running());

    let mut invalid = vec![3, 6, 0x10, 0x01, 0xFF];
    invalid.extend_from_slice(&[0; 9]);
    let rsp = exchange(&mut dev, 1, ApciCode::PropertyValueWrite, 0, &invalid, 0).expect("ignored event answered");
    assert_eq!(apdu(&rsp)[4] >> 4, 1, "unknown event leaves a successful write");
    assert_eq!(apdu(&rsp)[6], u8::from(RunState::Terminated));
}

/// 03/06/02 §2: the application only runs while the PEI type it requires is
/// the connected one — none on this device. The EEPROM byte is the live
/// requirement, so changing it stops and restarts the application; the Run
/// State Machine reports the unfulfilled run condition as Ready (03/05/01
/// §4.24.2.3.3 Figure 65 note f).
#[test]
fn a_required_pei_type_that_is_not_connected_keeps_the_application_ready() {
    let mut dev = device();
    connect(&mut dev);
    assert!(dev.is_running());

    // Type 1 is the software type reserved for keeping the application stopped.
    exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &[3, 16, 0x10, 0x01, 0x01], 0).expect("answered");
    assert!(!dev.is_running());
    let rsp = exchange(&mut dev, 1, ApciCode::PropertyValueRead, 0, &[3, 6, 0x10, 0x01], 0).expect("answered");
    assert_eq!(apdu(&rsp)[6], u8::from(RunState::Ready));

    // The memory-mapped EE_PEI_Type (0109h) is the same byte. Outside
    // Verify Mode the write is not answered.
    let _ = exchange(&mut dev, 2, ApciCode::MemoryWrite, 1, &[0x01, 0x09, 0x00], 0);
    assert!(dev.is_running());
    let rsp = exchange(&mut dev, 3, ApciCode::PropertyValueRead, 0, &[3, 6, 0x10, 0x01], 0).expect("answered");
    assert_eq!(apdu(&rsp)[6], u8::from(RunState::Running));
}

#[test]
fn verify_mode_echoes_memory_writes() {
    let mut dev = device();
    connect(&mut dev);
    // Enable verify mode: PID_DEVICE_CONTROL bit 2.
    let rsp = exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &[0, 14, 0x10, 0x01, 0x04], 0).expect("answered");
    assert_eq!(apdu(&rsp)[6], 0x04, "device control readback");

    // A verified write answers with the bytes as stored.
    let rsp = exchange(&mut dev, 1, ApciCode::MemoryWrite, 2, &[0x01, 0x0D, 0x00, 0x00], 0);
    let rsp = rsp.expect("verify mode answers the write");
    assert_eq!(apdu(&rsp), &[0x46, 0x42, 0x01, 0x0D, 0x00, 0x00]);
    assert!(!dev.is_running(), "RunError 00h halts the application");

    // Clearing RunError back to FFh revives it.
    exchange(&mut dev, 2, ApciCode::MemoryWrite, 1, &[0x01, 0x0D, 0xFF], 0).expect("echoed");
    assert!(dev.is_running());

    // In Verify Mode both forms of count/data mismatch receive the standard
    // count-zero error response and must leave the target untouched.
    for (seq, count, data) in [(3, 3, &[0x01, 0x80, 0x12, 0x34][..]), (4, 1, &[0x01, 0x80, 0x12, 0x34][..])] {
        let rsp = exchange(&mut dev, seq, ApciCode::MemoryWrite, count, data, 0).expect("verified error response");
        assert_eq!(&apdu(&rsp)[1..], &[0x40, 0x01, 0x80]);
    }
    let rsp = exchange(&mut dev, 5, ApciCode::MemoryRead, 1, &[0x01, 0x80], 0).expect("memory read");
    assert_eq!(apdu(&rsp)[4], 0x00);
}

#[test]
fn mandatory_bcu2_configuration_properties_roundtrip() {
    let mut dev = device();
    connect(&mut dev);
    configure_mandatory_bcu2_properties(&mut dev);

    // Device-object PEI is the actual connected interface (none); object 3
    // carries the application-required PEI that was configured above.
    let actual =
        exchange(&mut dev, 4, ApciCode::PropertyValueRead, 0, &[0, 16, 0x10, 0x01], 0).expect("device PEI read");
    assert_eq!(&apdu(&actual)[6..], &[0]);
}

#[test]
fn segment_selected_object_values_use_eeprom() {
    let mut dev = device();

    assert!(dev.set_object_config(0, 0xBF));
    dev.write_value(0, &[1]);

    assert_eq!(dev.eeprom_image()[0xC6], 1);

    let mut value = [0];
    assert_eq!(dev.read_value(0, &mut value), 1);
    assert_eq!(value, [1]);
}

#[test]
fn outgoing_frame_capacity_errors_surface_in_poll_output() {
    let def = definition();
    let identity = DeviceIdentity { serial_number: [0, 0x83, 0, 0, 0, 1], order_info: [0; 10], hardware_type: [0; 6] };

    let mut dev: Microdevice<Bcu2Family, 7> = Microdevice::new(def.build_eeprom(), identity);

    dev.mgmt.lsm[0].state = LoadState::Loaded;
    dev.mgmt.lsm[1].state = LoadState::Loaded;
    dev.mgmt.lsm[2].state = LoadState::Loaded;

    dev.write_value(1, &[1]);
    dev.set_transmit_request(1);

    let output = dev.poll(PollInput::Timer, 10);

    assert!(output.frames.is_empty());
    assert_eq!(output.frame_error, Some(FrameError::ApduTooLong { length: 1, maximum: 0 }));
}

#[test]
#[cfg(feature = "std")]
fn mandatory_bcu2_configuration_properties_persist() {
    use zweidraehte_microdevice::snapshot::MicroSnapshot;

    let mut dev = device();
    connect(&mut dev);
    configure_mandatory_bcu2_properties(&mut dev);

    let snapshot = MicroSnapshot::capture(&dev);
    let identity = DeviceIdentity { serial_number: [0, 0x83, 0, 0, 0, 1], order_info: [0; 10], hardware_type: [0; 6] };
    let mut restored: Microdevice<Bcu2Family> = snapshot.restore(identity);
    connect(&mut restored);
    for (seq, object, property, expected) in [
        (0, 0, pid::SERVICE_CONTROL, &[0xFF, 0x04][..]),
        (1, 0, pid::PORT_CONFIGURATION, &[0x5A][..]),
        (2, 0, pid::POLL_GROUP_SETTINGS, &[0x12, 0x34, 0x8A][..]),
        (3, 3, pid::PEI_TYPE, &[0x11][..]),
    ] {
        let response =
            exchange(&mut restored, seq, ApciCode::PropertyValueRead, 0, &[object, property as u8, 0x10, 0x01], 0)
                .unwrap_or_else(|| panic!("PID {property} persisted read answered"));
        assert_eq!(&apdu(&response)[6..], expected, "PID {property} persisted value");
    }
}

#[test]
fn service_control_gates_plain_individual_address_writes() {
    let mut dev = device();
    connect(&mut dev);
    let new_ia = IndividualAddress::new(2, 3, 4);
    let write = data_frame::<MAX_FRAME>(
        0,
        CLIENT,
        [0, 0],
        true,
        Tpci::DataGroup,
        ApciCode::IndividualAddressWrite,
        0,
        new_ia.as_bytes(),
    );
    dev.set_programming_mode(true);

    exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &[0, 8, 0x10, 0x01, 0, 0], 0).expect("disable IA writes");
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&write)), 0);
    assert_eq!(dev.individual_address(), DUT);

    let mut serial_payload = vec![0, 0x83, 0, 0, 0, 1];
    serial_payload.extend_from_slice(IndividualAddress::new(4, 5, 6).as_bytes());
    serial_payload.extend_from_slice(&[0; 4]);
    let serial_write = data_frame::<MAX_FRAME>(
        0,
        CLIENT,
        [0, 0],
        true,
        Tpci::DataBroadcast,
        ApciCode::IndividualAddressSerialNumberWrite,
        0,
        &serial_payload,
    );
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&serial_write)), 0);
    assert_eq!(dev.individual_address(), DUT, "the same gate covers serial-number addressing");

    exchange(&mut dev, 1, ApciCode::PropertyValueWrite, 0, &[0, 8, 0x10, 0x01, 0, 4], 0).expect("enable IA writes");
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&write)), 0);
    assert_eq!(dev.individual_address(), new_ia);
}

#[test]
fn receiving_our_source_address_latches_device_control_duplication() {
    let mut dev = device();
    assert_eq!(dev.mgmt.device_control, 0);

    let duplicate = data_frame::<MAX_FRAME>(
        0,
        DUT,
        GroupAddress::from_three_level(2, 0, 0).0,
        true,
        Tpci::DataGroup,
        ApciCode::GroupValueWrite,
        1,
        &[],
    );
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&duplicate)), 0);
    assert_eq!(
        dev.mgmt.device_control & pid::device_control::ADDRESS_DUPLICATION,
        pid::device_control::ADDRESS_DUPLICATION,
    );

    // The management client clears the latched diagnostic by writing zero.
    connect(&mut dev);
    exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &[0, 14, 0x10, 0x01, 0], 0).expect("device control write");
    assert_eq!(dev.mgmt.device_control, 0);

    exchange(
        &mut dev,
        1,
        ApciCode::PropertyValueWrite,
        0,
        &[0, 14, 0x10, 0x01, pid::device_control::ADDRESS_DUPLICATION],
        1,
    )
    .expect("device control status-bit write");
    assert_eq!(dev.mgmt.device_control, 0, "the client cannot manufacture a duplication status");
}

#[test]
fn disconnect_clears_verify_mode_but_keeps_latched_diagnostics() {
    let mut dev = device();
    dev.mgmt.device_control = pid::device_control::ADDRESS_DUPLICATION;
    connect(&mut dev);
    exchange(
        &mut dev,
        0,
        ApciCode::PropertyValueWrite,
        0,
        &[0, 14, 0x10, 0x01, pid::device_control::ADDRESS_DUPLICATION | pid::device_control::VERIFY_MODE],
        0,
    )
    .expect("verify mode write");

    let disconnect = disconnect_frame::<MAX_FRAME>(CLIENT, DUT);
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&disconnect)), 1);
    assert_eq!(dev.mgmt.device_control, pid::device_control::ADDRESS_DUPLICATION);
}

#[test]
fn verify_mode_also_confirms_user_memory_writes() {
    let mut dev = device();
    connect(&mut dev);
    exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &[0, 14, 0x10, 0x01, 0x04], 0).expect("verify mode enabled");

    let rsp = exchange(&mut dev, 1, ApciCode::UserMemoryWrite, 0, &[2, 0x01, 0x80, 0x42, 0x24], 0)
        .expect("verified user-memory write");
    assert_eq!(&apdu(&rsp)[1..], &[0xC1, 2, 0x01, 0x80, 0x42, 0x24]);

    let rsp = exchange(&mut dev, 2, ApciCode::UserMemoryRead, 0, &[2, 0x01, 0x80], 0).expect("user-memory read");
    assert_eq!(&apdu(&rsp)[1..], &[0xC1, 2, 0x01, 0x80, 0x42, 0x24]);

    // A malformed verified write reports count zero and leaves memory
    // untouched, as required for UserMemory's only error indication.
    let rsp = exchange(&mut dev, 3, ApciCode::UserMemoryWrite, 0, &[2, 0x01, 0x80, 0x99], 0)
        .expect("verified error response");
    assert_eq!(&apdu(&rsp)[1..], &[0xC1, 0, 0x01, 0x80]);
    let rsp = exchange(&mut dev, 4, ApciCode::UserMemoryRead, 0, &[1, 0x01, 0x80], 0).expect("user-memory read");
    assert_eq!(apdu(&rsp)[5], 0x42);
}

#[test]
fn verify_mode_reports_memory_bit_write_results_and_errors() {
    let mut dev = device();
    connect(&mut dev);
    exchange(&mut dev, 0, ApciCode::PropertyValueWrite, 0, &[0, 14, 0x10, 0x01, 0x04], 0).expect("verify mode enabled");

    exchange(&mut dev, 1, ApciCode::MemoryWrite, 5, &[0x09, 0x70, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F], 0)
        .expect("verified seed write");
    let rsp = exchange(
        &mut dev,
        2,
        ApciCode::MemoryBitWrite,
        0,
        &[5, 0x09, 0x70, 0x33, 0x33, 0x33, 0x33, 0x33, 0x55, 0x55, 0x55, 0x55, 0x55],
        0,
    )
    .expect("verified memory-bit response");
    assert_eq!(&apdu(&rsp)[1..], &[0x45, 0x09, 0x70, 0x56, 0x56, 0x56, 0x56, 0x56]);

    exchange(&mut dev, 3, ApciCode::MemoryWrite, 1, &[0x09, 0xCF, 0x0F], 0).expect("verified seed write");
    let rsp = exchange(&mut dev, 4, ApciCode::MemoryBitWrite, 0, &[2, 0x09, 0xCF, 0x33, 0x33, 0x55, 0x55], 0)
        .expect("verified boundary error");
    assert_eq!(&apdu(&rsp)[1..], &[0x40, 0x09, 0xCF]);
    let rsp = exchange(&mut dev, 5, ApciCode::MemoryRead, 1, &[0x09, 0xCF], 0).expect("memory read");
    assert_eq!(apdu(&rsp)[4], 0x0F, "rejected range remains untouched");

    // The protocol restricts the operation to five octets. A malformed
    // count-six request still carries enough header to identify the error.
    let rsp = exchange(
        &mut dev,
        6,
        ApciCode::MemoryBitWrite,
        0,
        &[6, 0x09, 0xA0, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x55, 0x55, 0x55, 0x55, 0x55],
        0,
    )
    .expect("verified illegal-count error");
    assert_eq!(&apdu(&rsp)[1..], &[0x40, 0x09, 0xA0]);
}

#[test]
fn restart_is_signalled_after_the_ack() {
    let mut dev = device();
    connect(&mut dev);
    let request =
        data_frame::<MAX_FRAME>(0x00, CLIENT, DUT.0, false, Tpci::DataConnected(0), ApciCode::Restart, 0, &[]);
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&request)), 0);
    assert!(out.restart.is_some(), "A_Restart must surface to the embedder");
    let ack_frame = canonical(&out.frames[0]);
    let ack = FrameView::parse(&ack_frame).expect("parsable");
    assert_eq!(ack.tpci(), Some(Tpci::Ack(0)));
}

#[test]
fn individual_address_write_needs_programming_mode() {
    let mut dev = device();
    let new_ia = IndividualAddress::new(2, 3, 4);
    let write = data_frame::<MAX_FRAME>(
        0x00,
        CLIENT,
        [0, 0],
        true,
        Tpci::DataGroup,
        ApciCode::IndividualAddressWrite,
        0,
        new_ia.as_bytes(),
    );
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&write)), 0);
    assert_eq!(dev.individual_address(), DUT, "ignored outside programming mode");

    dev.set_programming_mode(true);
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&write)), 0);
    assert_eq!(dev.individual_address(), new_ia);

    // And the read answers with a broadcast response.
    let read =
        data_frame::<MAX_FRAME>(0x00, CLIENT, [0, 0], true, Tpci::DataGroup, ApciCode::IndividualAddressRead, 0, &[]);
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&read)), 0);
    let rsp_frame = canonical(&out.frames[0]);
    let rsp = FrameView::parse(&rsp_frame).expect("parsable");
    assert!(rsp.is_group);
    assert_eq!(rsp.source, new_ia);
    assert_eq!(rsp.apci(), Some(ApciCode::IndividualAddressResponse.wire10_base()));
}

#[test]
fn serial_number_address_write_is_verified_by_read() {
    let mut dev = device();
    let serial = [0, 0x83, 0, 0, 0, 1];
    let new_ia = IndividualAddress::new(15, 15, 255);

    // ETS includes the four reserved octets after the serial and IA. A
    // shortened test telegram would miss the actual Falcon wire shape.
    let mut write_payload = serial.to_vec();
    write_payload.extend_from_slice(new_ia.as_bytes());
    write_payload.extend_from_slice(&[0; 4]);
    let write = data_frame::<MAX_FRAME>(
        0,
        CLIENT,
        [0, 0],
        true,
        Tpci::DataBroadcast,
        ApciCode::IndividualAddressSerialNumberWrite,
        0,
        &write_payload,
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&write)), 0);
    assert!(out.frames.is_empty(), "the write has no application response");
    assert_eq!(dev.individual_address(), new_ia);

    let read = data_frame::<MAX_FRAME>(
        0,
        CLIENT,
        [0, 0],
        true,
        Tpci::DataBroadcast,
        ApciCode::IndividualAddressSerialNumberRead,
        0,
        &serial,
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&read)), 1);
    let response = canonical(&out.frames[0]);
    let response = FrameView::parse(&response).expect("serial response");
    assert_eq!(response.source, new_ia);
    assert_eq!(response.dest_raw, [0, 0]);
    assert_eq!(response.apci(), Some(ApciCode::IndividualAddressSerialNumberResponse.wire10_base()));
    assert_eq!(&response.payload()[..6], &serial);
    assert_eq!(&response.payload()[6..], &[0; 4]);
}

#[test]
fn group_write_updates_the_object_and_read_answers() {
    let mut dev = device();

    // A bus write to 1/0/1 lands in ASAP 0's RAM slot.
    let write = data_frame::<MAX_FRAME>(
        0x0C,
        CLIENT,
        GroupAddress::from_three_level(1, 0, 1).0,
        true,
        Tpci::DataGroup,
        ApciCode::GroupValueWrite,
        1,
        &[],
    );
    dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&write)), 0);
    let mut value = [0u8; 1];
    assert_eq!(dev.read_value(0, &mut value), 1);
    assert_eq!(value[0], 1);
    assert!(dev.object_flags(0) & zweidraehte_microdevice::co_flags::UPDATE != 0);

    // A read of 1/0/2 answers with ASAP 1's value.
    dev.write_value(1, &[1]);
    let read = data_frame::<MAX_FRAME>(
        0x0C,
        CLIENT,
        GroupAddress::from_three_level(1, 0, 2).0,
        true,
        Tpci::DataGroup,
        ApciCode::GroupValueRead,
        0,
        &[],
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&read)), 0);

    assert_eq!(out.frames.len(), 1);

    let rsp_frame = canonical(&out.frames[0]);
    let rsp = FrameView::parse(&rsp_frame).expect("parsable");

    assert!(rsp.is_group);
    assert_eq!(rsp.dest_group(), GroupAddress::from_three_level(1, 0, 2));
    assert_eq!(rsp.priority_bits(), 0x0C, "the response preserves the request priority");
    assert_eq!(rsp.apci(), Some(ApciCode::GroupValueResponse.wire10_base() | 0x01));

    // A transmit request on ASAP 1 produces a group write on the next
    // timer tick.
    dev.set_transmit_request(1);
    let out = dev.poll(PollInput::Timer, 10);
    let tx_frame = canonical(&out.frames[0]);
    let tx = FrameView::parse(&tx_frame).expect("parsable");
    assert_eq!(tx.apci(), Some(ApciCode::GroupValueWrite.wire10_base() | 0x01));
    assert_eq!(tx.dest_group(), GroupAddress::from_three_level(1, 0, 2));
}

#[test]
fn group_read_rejects_payload_bits_and_octets() {
    let mut dev = device();

    let overlong = data_frame::<MAX_FRAME>(
        0x0C,
        CLIENT,
        GroupAddress::from_three_level(1, 0, 2).0,
        true,
        Tpci::DataGroup,
        ApciCode::GroupValueRead,
        0,
        &[0xAA],
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&overlong)), 0);

    assert!(out.frames.is_empty());

    let nonzero_payload_bits = data_frame::<MAX_FRAME>(
        0x0C,
        CLIENT,
        GroupAddress::from_three_level(1, 0, 2).0,
        true,
        Tpci::DataGroup,
        ApciCode::GroupValueRead,
        1,
        &[],
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&nonzero_payload_bits)), 1);

    assert!(out.frames.is_empty());
}

#[test]
fn group_write_rejects_a_payload_that_does_not_match_the_object_type() {
    let mut dev = device();
    let mut value = [0u8; 1];

    let overlong = data_frame::<MAX_FRAME>(
        0x0C,
        CLIENT,
        GroupAddress::from_three_level(1, 0, 1).0,
        true,
        Tpci::DataGroup,
        ApciCode::GroupValueWrite,
        1,
        &[0xAA],
    );

    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&overlong)), 0);

    assert!(out.frames.is_empty());
    assert_eq!(dev.read_value(0, &mut value), 1);
    assert_eq!(value[0], 0, "an overlong write does not change the value");
    assert_eq!(dev.object_flags(0), 0, "an overlong write raises no application flags");
}

#[test]
fn outgoing_group_requests_require_communication_and_transmit_enable() {
    let mut dev = device();

    // ASAP 0 receives normally but has Transmit Enable clear.
    dev.set_read_request(0);
    let out = dev.poll(PollInput::Timer, 0);

    assert!(out.frames.is_empty());
    assert_eq!(
        zweidraehte_microdevice::co_flags::tx_state(dev.object_flags(0)),
        zweidraehte_microdevice::co_flags::TX_IDLE_ERROR,
    );

    // ASAP 1 normally transmits. Clearing Communication Enable must gate the
    // application request just as strictly as clearing Transmit Enable.
    assert!(dev.set_object_config(1, 0x4B));
    dev.set_transmit_request(1);
    let out = dev.poll(PollInput::Timer, 1);

    assert!(out.frames.is_empty());
    assert_eq!(
        zweidraehte_microdevice::co_flags::tx_state(dev.object_flags(1)),
        zweidraehte_microdevice::co_flags::TX_IDLE_ERROR,
    );
}

#[test]
fn halted_device_ignores_group_traffic() {
    let mut dev = device();
    dev.eeprom_image(); // silence unused-api lints in this test file
    // Halt via RunError.
    connect(&mut dev);
    exchange(&mut dev, 0, ApciCode::MemoryWrite, 1, &[0x01, 0x0D, 0x00], 0);
    let read = data_frame::<MAX_FRAME>(
        0x0C,
        CLIENT,
        GroupAddress::from_three_level(1, 0, 2).0,
        true,
        Tpci::DataGroup,
        ApciCode::GroupValueRead,
        0,
        &[],
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&read)), 0);
    assert!(out.frames.is_empty(), "halted devices answer no group reads");
}

#[test]
#[cfg(feature = "std")]
fn snapshot_round_trip_preserves_persistent_state() {
    use zweidraehte_microdevice::snapshot::MicroSnapshot;
    let mut dev = device();
    connect(&mut dev);
    exchange(&mut dev, 0, ApciCode::MemoryWrite, 1, &[0x01, 0x1B, 0x42], 0);
    dev.mgmt.device_control = pid::device_control::ADDRESS_DUPLICATION | pid::device_control::VERIFY_MODE;
    let snap = MicroSnapshot::capture(&dev);
    let bytes = postcard::to_allocvec(&snap).expect("serializes");
    let back: MicroSnapshot = postcard::from_bytes(&bytes).expect("deserializes");
    let identity = DeviceIdentity { serial_number: [0; 6], order_info: [0; 10], hardware_type: [0; 6] };
    let restored: Microdevice<Bcu2Family> = back.restore(identity);
    assert_eq!(restored.eeprom_image()[0x1B], 0x42);
    assert_eq!(restored.mgmt.lsm[2].state, LoadState::Loaded);
    assert!(!restored.is_programming_mode(), "RAM state does not survive");
    assert_eq!(restored.mgmt.device_control, 0, "Device Control is reset on power-up");
}

// ============================================================================
// The profile-module seam
// ============================================================================
//
// The bench MV-0021 reaches its Security Interface Object as
// `ObjectType=17 Instance=1`; its known product description means ETS does
// not need to scan the object's compatibility index. 03/05/02 §3.28.2 still
// requires that index when optional PID_IO_LIST is absent, so the composed
// device appends it without changing the base mask's four-object roster.
//
// The module here is a stand-in for the Security Interface Object, which
// arrives with its real property roster next. What it proves is both routes.

/// Object Type 17: the Security Interface Object.
const SECURITY_IO: u16 = 0x0011;

#[derive(Default)]
struct StubSecurityState {
    mode: u8,
}

struct StubSecurity;

impl SecurityModule for StubSecurity {
    type State = StubSecurityState;
    type ReplyContext = ();
    const ENABLED: bool = true;
    const OBJECT_COUNT: u8 = 1;

    fn object_type(index: u8) -> Option<u16> {
        (index == 0).then_some(SECURITY_IO)
    }

    fn plain_reply_context() {}

    fn property_descriptor(
        object: u8,
        prop_id: u16,
    ) -> Option<(u16, zweidraehte_proto::properties::PropertyDescriptor)> {
        (object == 0 && prop_id == 51).then(|| {
            (
                0,
                zweidraehte_proto::properties::PropertyDescriptor::new(
                    51,
                    2,
                    zweidraehte_proto::properties::PropertyAccess::ReadWrite,
                    3,
                    3,
                    zweidraehte_proto::access::AccessPolicy::OPEN,
                ),
            )
        })
    }

    fn property_descriptor_at(object: u8, index: u16) -> Option<zweidraehte_proto::properties::PropertyDescriptor> {
        (object == 0 && index == 0).then(|| Self::property_descriptor(0, 51).expect("PID 51 exists").1)
    }

    fn property_read<const N: usize>(
        state: &Self::State,
        object: u8,
        prop_id: u16,
        count: u8,
        start: u16,
    ) -> Option<heapless::Vec<u8, N>> {
        let mut v = heapless::Vec::new();
        if object != 0 {
            return None;
        }
        if start == 0 {
            // Element-count probe.
            let _ = v.extend_from_slice(&1u16.to_be_bytes());
            return (count != 0).then_some(v);
        }
        // PID_SECURITY_MODE (51).
        (prop_id == 51).then(|| {
            let _ = v.push(state.mode);
            v
        })
    }

    fn property_write(
        state: &mut Self::State,
        object: u8,
        prop_id: u16,
        _count: u8,
        _start: u16,
        data: &[u8],
    ) -> PropertyReturnCode {
        if object != 0 || prop_id != 51 || data.is_empty() {
            return PropertyReturnCode::DataTypeConflict;
        }
        state.mode = data[0];
        PropertyReturnCode::Success
    }
}

type SecureBcu2 = Microdevice<Bcu2Family<0x0021>, EXTENDED_FRAME, StubSecurity>;

fn stub_identity() -> DeviceIdentity {
    DeviceIdentity { serial_number: [0, 0x83, 0, 0, 0, 1], order_info: [0; 10], hardware_type: [0; 6] }
}

fn secure_device() -> SecureBcu2 {
    let mut dev: SecureBcu2 = Microdevice::new(definition().build_eeprom_for_mask(0x0021), stub_identity());
    for machine in 0..3 {
        dev.mgmt.lsm[machine].state = LoadState::Loaded;
    }
    dev
}

fn ext_payload(object_type: u16, instance: u16, pid: u16, count: u8, start: u16, data: &[u8]) -> Vec<u8> {
    let ot = object_type.to_be_bytes();
    let mut p = vec![
        ot[0],
        ot[1],
        (instance >> 4) as u8,
        (((instance & 0x0F) << 4) | (pid >> 8)) as u8,
        pid as u8,
        count,
        (start >> 8) as u8,
        start as u8,
    ];
    p.extend_from_slice(data);
    p
}

fn function_ext_payload(object_type: u16, instance: u16, pid: u16, data: &[u8]) -> Vec<u8> {
    let ot = object_type.to_be_bytes();
    let mut p = vec![ot[0], ot[1], (instance >> 4) as u8, (((instance & 0x0F) << 4) | (pid >> 8)) as u8, pid as u8];
    p.extend_from_slice(data);
    p
}

/// Most BCU2 management exchanges remain connection-oriented. Property
/// procedures may also be connectionless, and the secure composition adds
/// the DD0 bootstrap observed in ETS; these helpers exercise the numbered
/// path independently.
fn tl_connect(dev: &mut SecureBcu2) {
    let connect =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Connect.octet()];
    assert!(dev.poll(PollInput::Frame(&connect), 0).frames.is_empty(), "connect is accepted silently");
}

fn ext_exchange(dev: &mut SecureBcu2, apci: ApciCode, payload: &[u8], seq: u8, now: u32) -> Vec<u8> {
    let req = data_frame::<EXTENDED_FRAME>(0x00, CLIENT, DUT.0, false, Tpci::DataConnected(seq), apci, 0, payload);
    let out = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&req)), now);
    assert_eq!(out.frames.len(), 2, "expected a T_ACK and one reply");

    let c = normalize::<EXTENDED_FRAME>(&out.frames[1]).expect("well-formed");
    let view = FrameView::parse(&c).expect("parsable");
    let Some(Tpci::DataConnected(rsp_seq)) = view.tpci() else {
        panic!("a numbered response was expected, got {:?}", view.tpci());
    };
    let reply = view.payload().to_vec();

    // Acknowledge it. The device sits in OPEN_WAIT until we do; BCU2 Style 1
    // closes the connection if the AL tries to send another response there.
    let ack =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Ack(rsp_seq).octet()];
    assert!(dev.poll(PollInput::Frame(&ack), now + 1).frames.is_empty(), "a T_ACK draws no further frames");
    reply
}

#[test]
fn style1_disconnects_when_a_second_reply_is_requested_in_open_wait() {
    let mut dev = device();
    connect(&mut dev);

    let first =
        data_frame::<MAX_FRAME>(0, CLIENT, DUT.0, false, Tpci::DataConnected(0), ApciCode::DeviceDescriptorRead, 0, &[
        ]);
    let first_out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&first)), 0);
    assert_eq!(first_out.frames.len(), 2, "ACK and first response enter OPEN_WAIT");

    let second =
        data_frame::<MAX_FRAME>(0, CLIENT, DUT.0, false, Tpci::DataConnected(1), ApciCode::DeviceDescriptorRead, 0, &[
        ]);
    let second_out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&second)), 1);
    assert_eq!(second_out.frames.len(), 2, "ACK followed by Style-1 A6 disconnect");

    let ack = canonical(&second_out.frames[0]);
    assert_eq!(FrameView::parse(&ack).expect("ACK parses").tpci(), Some(Tpci::Ack(1)));
    let disconnect = canonical(&second_out.frames[1]);
    assert_eq!(FrameView::parse(&disconnect).expect("disconnect parses").tpci(), Some(Tpci::Disconnect));
}

#[test]
fn the_module_object_answers_by_type_and_its_composed_index() {
    let mut dev = secure_device();
    tl_connect(&mut dev);

    // It answers by type at occurrence 1 …
    let reply =
        ext_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 51, 1, 1, &[]), 0, 10);
    assert_eq!(reply[5], 1, "one element");
    assert_eq!(reply[8], 0x00, "PID_SECURITY_MODE reads back");

    // The family still publishes only the four mask-defined objects …
    assert_eq!(Bcu2Family::<0x0021>::OBJECT_COUNT, 4, "the indexed roster does not grow");
    for idx in 0..Bcu2Family::<0x0021>::OBJECT_COUNT {
        assert_ne!(Bcu2Family::<0x0021>::object_type(idx), SECURITY_IO, "index {idx} must not be the Security IO");
    }

    // … while the composed server appends the module at index 4, allowing
    // DMP_InterfaceObjectScan_R to find it when PID_IO_LIST is absent.
    let reply = ext_exchange(&mut dev, ApciCode::PropertyValueRead, &[4, 51, 0x10, 0x01], 1, 20);
    assert_eq!(reply, &[4, 51, 0x10, 0x01, 0x00]);
}

#[test]
fn the_module_object_has_exactly_one_occurrence() {
    let mut dev = secure_device();
    tl_connect(&mut dev);
    for (seq, instance) in [(0u8, 0u16), (1, 2)] {
        let reply = ext_exchange(
            &mut dev,
            ApciCode::PropertyExtValueRead,
            &ext_payload(SECURITY_IO, instance, 51, 1, 1, &[]),
            seq,
            10 + u32::from(seq),
        );
        assert_eq!(reply[8], 0xFD, "occurrence {instance} is not the module's");
    }
}

#[test]
fn a_write_reaches_the_modules_state() {
    let mut dev = secure_device();
    tl_connect(&mut dev);
    let reply = ext_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 51, 1, 1, &[0x01]),
        0,
        10,
    );
    assert_eq!(reply[8], 0x00, "E_SUCCESS");

    let reply =
        ext_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 51, 1, 1, &[]), 1, 20);
    assert_eq!(reply[8], 0x01, "the write landed in the module's state");
}

/// Without a module there is no second address space at all, which is what
/// keeps a plain BCU2 exactly as it was.
#[test]
fn without_a_module_the_type_address_space_is_empty() {
    let mut dev: Microdevice<Bcu2Family<0x0021>, EXTENDED_FRAME> =
        Microdevice::new(definition().build_eeprom_for_mask(0x0021), stub_identity());
    for machine in 0..3 {
        dev.mgmt.lsm[machine].state = LoadState::Loaded;
    }
    let connect =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Connect.octet()];
    assert!(dev.poll(PollInput::Frame(&connect), 0).frames.is_empty());

    let req = data_frame::<EXTENDED_FRAME>(
        0x00,
        CLIENT,
        DUT.0,
        false,
        Tpci::DataConnected(0),
        ApciCode::PropertyExtValueRead,
        0,
        &ext_payload(SECURITY_IO, 1, 51, 1, 1, &[]),
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&req)), 10);
    let c = normalize::<EXTENDED_FRAME>(&out.frames[1]).expect("well-formed");
    let view = FrameView::parse(&c).expect("parsable");
    assert_eq!(view.payload()[8], 0xFD, "E_ADDRESS_VOID");
}

// ============================================================================
// The Security Interface Object
// ============================================================================
//
// The real module now, over `zweidraehte_proto::security::SecurityState` —
// the same state type the full stack runs on. Capacities match the bench
// MV-0021's product file where they matter: it declares 64 group-key entries
// and no P2P capacity at all.

/// A RAM-backed sequence store, deliberately test-only.
///
/// Real firmware needs a wear-resistant medium — the counter moves on every
/// secure frame — so shipping something that looks like a store but forgets
/// on power loss would invite exactly the mistake `MICRO_SECURE_PLAN.md`
/// lists as its first risk.
#[derive(Default, Clone)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
struct RamSeqStore {
    sending: Option<[u8; 6]>,
    tool: Option<[u8; 6]>,
    siat: Vec<(u16, [u8; 6])>,
    fail_tool_save: bool,
    fail_sending_load: bool,
    fail_sending_save: bool,
    fail_siat_clear: bool,
}

impl SequenceNumberStorage for RamSeqStore {
    type Error = ();

    fn load_sending_seq(&self) -> Result<[u8; 6], ()> {
        if self.fail_sending_load {
            return Err(());
        }
        Ok(self.sending.unwrap_or(DEFAULT_SENDING))
    }
    fn save_sending_seq(&mut self, seq: &[u8; 6]) -> Result<(), ()> {
        if self.fail_sending_save {
            return Err(());
        }
        self.sending = Some(*seq);
        Ok(())
    }
    fn load_receiving_seq(&self, peer_ia: u16) -> Result<Option<[u8; 6]>, ()> {
        Ok(self.siat.iter().find(|(ia, _)| *ia == peer_ia).map(|(_, s)| *s))
    }
    fn save_receiving_seq(&mut self, peer_ia: u16, seq: &[u8; 6]) -> Result<(), ()> {
        if let Some(entry) = self.siat.iter_mut().find(|(ia, _)| *ia == peer_ia) {
            entry.1 = *seq;
        }
        Ok(())
    }
    fn load_tool_receiving_seq(&self) -> Result<Option<[u8; 6]>, ()> {
        Ok(self.tool)
    }
    fn save_tool_receiving_seq(&mut self, seq: &[u8; 6]) -> Result<(), ()> {
        if self.fail_tool_save {
            return Err(());
        }
        self.tool = Some(*seq);
        Ok(())
    }
}

impl SiatAccess for RamSeqStore {
    type Error = ();

    fn siat_count(&self) -> u16 {
        self.siat.len() as u16
    }
    fn siat_index_of(&self, ia: u16) -> Option<u16> {
        self.siat.iter().position(|(a, _)| *a == ia).map(|i| i as u16 + 1)
    }
    fn siat_read_entry(&self, idx: u16) -> Option<(u16, [u8; 6])> {
        self.siat.get(idx as usize).copied()
    }
    fn siat_write_entry(&mut self, idx: u16, ia: u16, seq: [u8; 6]) -> Result<(), ()> {
        if self.siat.len() <= idx as usize {
            self.siat.resize(idx as usize + 1, (0, [0; 6]));
        }
        self.siat[idx as usize] = (ia, seq);
        Ok(())
    }
    fn siat_set_count(&mut self, count: u16) -> Result<(), ()> {
        self.siat.resize(count as usize, (0, [0; 6]));
        Ok(())
    }
    fn siat_clear(&mut self) -> Result<(), ()> {
        if self.fail_siat_clear {
            return Err(());
        }
        self.siat.clear();
        Ok(())
    }
}

impl MicroSecurityResources for RamSeqStore {
    fn fill_random(&mut self, random: &mut [u8; 6]) {
        *random = [0xA5; 6];
    }
}

const FDSK: [u8; 16] = [0x11; 16];

type SecureDev = DataSecureBcu2<RamSeqStore, 8, 4>;

fn data_secure_device() -> SecureDev {
    let mut dev: SecureDev = Microdevice::with_security(
        definition().build_eeprom_for_mask(0x0021),
        stub_identity(),
        DataSecureState::new(FDSK, RamSeqStore::default()),
    );
    for machine in 0..3 {
        dev.mgmt.lsm[machine].state = LoadState::Loaded;
    }
    dev
}

fn plain_connectionless(
    dev: &mut SecureDev,
    apci: ApciCode,
    small6: u8,
    payload: &[u8],
    now: u32,
) -> FrameBuf<EXTENDED_FRAME> {
    let request = data_frame::<EXTENDED_FRAME>(0x00, CLIENT, DUT.0, false, Tpci::DataIndividual, apci, small6, payload);
    let output = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&request)), now);
    assert_eq!(output.frames.len(), 1, "connectionless request gets one reply");
    normalize::<EXTENDED_FRAME>(&output.frames[0]).expect("well-formed connectionless reply")
}

fn sec_exchange(dev: &mut SecureDev, apci: ApciCode, payload: &[u8], seq: u8, now: u32) -> Vec<u8> {
    let request_key = dev.security_state().security.tool_key();
    let security_seq = zweidraehte_proto::security::u64_to_seq6(u64::from(now.max(1)));
    let req = secure_tool_frame(apci, 0, payload, &request_key, &security_seq, seq);
    let out = dev.poll(PollInput::Frame(&req), now);
    assert_eq!(out.frames.len(), 2, "expected a T_ACK and one reply");
    // A Tool Key write takes effect before its confirmation is wrapped, so
    // resolve the key again after dispatch rather than caching the request's.
    let response_key = dev.security_state().security.tool_key();
    let c = unwrap_secure_response(&out.frames[1], &response_key);
    let view = FrameView::parse(&c).expect("parsable plaintext response");
    let Some(Tpci::DataConnected(rsp_seq)) = view.tpci() else { panic!("numbered response expected") };
    let reply = view.payload().to_vec();
    let ack =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Ack(rsp_seq).octet()];
    assert!(dev.poll(PollInput::Frame(&ack), now + 1).frames.is_empty());
    reply
}

fn plain_sec_exchange(dev: &mut SecureDev, apci: ApciCode, payload: &[u8], seq: u8, now: u32) -> Vec<u8> {
    let req = data_frame::<EXTENDED_FRAME>(0x00, CLIENT, DUT.0, false, Tpci::DataConnected(seq), apci, 0, payload);
    let out = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&req)), now);
    assert_eq!(out.frames.len(), 2, "expected a T_ACK and one plain reply");
    let canonical = normalize::<EXTENDED_FRAME>(&out.frames[1]).expect("well-formed");
    let view = FrameView::parse(&canonical).expect("parsable response");
    let Some(Tpci::DataConnected(rsp_seq)) = view.tpci() else { panic!("numbered response expected") };
    let reply = view.payload().to_vec();
    let ack =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Ack(rsp_seq).octet()];
    assert!(dev.poll(PollInput::Frame(&ack), now + 1).frames.is_empty());
    reply
}

#[test]
fn mv0021_bootstrap_selects_plain_or_secure_management() {
    const {
        assert!(Bcu2Family::<0x0020>::CONNECTIONLESS_PROPERTIES);
        assert!(Bcu2Family::<0x0021>::CONNECTIONLESS_PROPERTIES);
        assert!(!Bcu2Family::<0x0020>::CONNECTIONLESS_DEVICE_DESCRIPTOR);
        assert!(!Bcu2Family::<0x0021>::CONNECTIONLESS_DEVICE_DESCRIPTOR);
    }

    let mut dev = data_secure_device();

    // The secure composition implements the optional connectionless DD0
    // extension ETS uses. PID 56 is a normal Property procedure and is
    // connectionless-capable on every BCU2 mask.
    let reply = plain_connectionless(&mut dev, ApciCode::DeviceDescriptorRead, 0, &[], 1);
    let view = FrameView::parse(&reply).expect("DD0 response parses");
    assert_eq!(view.tpci(), Some(Tpci::DataIndividual));
    assert_eq!(view.payload(), &[0x00, 0x21]);

    let reply = plain_connectionless(&mut dev, ApciCode::PropertyValueRead, 0, &[0, 56, 0x10, 0x01], 2);
    let view = FrameView::parse(&reply).expect("PID_MAX_APDULENGTH response parses");
    assert_eq!(view.payload(), &[0, 56, 0x10, 0x01, 0x00, 0x28]);

    let memory =
        data_frame::<EXTENDED_FRAME>(0x00, CLIENT, DUT.0, false, Tpci::DataIndividual, ApciCode::MemoryRead, 1, &[
            0x01, 0x15,
        ]);
    assert!(
        dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&memory)), 3).frames.is_empty(),
        "classic direct memory access is connection-oriented"
    );

    // Once Security Mode is on, FFFFh tells ETS to synchronize and retry
    // under the Tool Key. The APDU-length bootstrap remains public.
    dev.security_state().security.set_security_mode_enabled(true);
    let reply = plain_connectionless(&mut dev, ApciCode::DeviceDescriptorRead, 0, &[], 4);
    assert_eq!(FrameView::parse(&reply).expect("masked DD0 parses").payload(), &[0xFF, 0xFF]);

    let reply = plain_connectionless(&mut dev, ApciCode::PropertyValueRead, 0, &[0, 56, 0x10, 0x01], 5);
    assert_eq!(FrameView::parse(&reply).expect("public PID_MAX_APDULENGTH parses").payload(), &[
        0, 56, 0x10, 0x01, 0x00, 0x28
    ]);

    let output = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&memory)), 6);
    assert!(output.frames.is_empty(), "connectionless classic memory remains unavailable");

    // 03/04/01 §6.2.6.3.5 assigns DD0 access policy 3FF/0CC: while
    // Security Mode is on, authentication without confidentiality is denied
    // just like plain access and therefore also returns FFFFh (TSSJ 3.7.2.6).
    let request = secure_connectionless_tool_frame_with_confidentiality(
        ApciCode::DeviceDescriptorRead,
        0,
        &[],
        &FDSK,
        &[0, 0, 0, 0, 0, 7],
        false,
    );
    let output = dev.poll(PollInput::Frame(&request), 7);
    assert_eq!(output.frames.len(), 1, "auth-only connectionless DD0 gets one response");
    let response = unwrap_secure_response(&output.frames[0], &FDSK);
    assert_eq!(FrameView::parse(&response).expect("auth-only DD0 response parses").payload(), &[0xFF, 0xFF]);

    let request = secure_connectionless_tool_frame(ApciCode::DeviceDescriptorRead, 0, &[], &FDSK, &[0, 0, 0, 0, 0, 8]);
    let output = dev.poll(PollInput::Frame(&request), 8);
    assert_eq!(output.frames.len(), 1, "secure connectionless DD0 gets one response");
    let response = unwrap_secure_response(&output.frames[0], &FDSK);
    let view = FrameView::parse(&response).expect("secure DD0 response parses");
    assert_eq!(view.tpci(), Some(Tpci::DataIndividual));
    assert_eq!(view.payload(), &[0x00, 0x21], "secure management sees the real mask");
}

fn sec_connect(dev: &mut SecureDev) {
    let connect =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Connect.octet()];
    assert!(dev.poll(PollInput::Frame(&connect), 0).frames.is_empty());
}

#[test]
fn apdu_length_memory_error_uses_the_required_extended_response() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    // APDU 40 leaves room for 37 memory octets. The count-zero error for a
    // larger request is itself short, but 08/03/07 case 2.6.7 requires it in
    // EFF so the response identifies the extended-capable branch.
    let request =
        data_frame::<EXTENDED_FRAME>(0, CLIENT, DUT.0, false, Tpci::DataConnected(0), ApciCode::MemoryRead, 63, &[
            0x09, 0x70,
        ]);
    let output = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&request)), 10);
    assert_eq!(output.frames.len(), 2, "T_ACK and count-zero response");
    assert_eq!(output.frames[1][0] & 0x80, 0, "the error response uses EFF");
    let response = normalize::<SECURE_EXTENDED_FRAME>(&output.frames[1]).expect("valid extended response");
    let view = FrameView::parse(&response).expect("response parses");
    assert_eq!(view.apci().map(ApciCode::from_wire10), Some(ApciCode::MemoryReadResponse));
    assert_eq!(view.apci().map(|apci| apci & 0x3F), Some(0));
    assert_eq!(view.payload(), &[0x09, 0x70]);
}

fn secure_restart(
    dev: &mut SecureDev,
    small6: u8,
    erase_code: u8,
    now: u32,
) -> zweidraehte_microdevice::PollOutput<SECURE_EXTENDED_FRAME> {
    let key = dev.security_state().security.tool_key();
    let seq_nr = zweidraehte_proto::security::u64_to_seq6(u64::from(now.max(1)));
    let payload = (small6 != 0).then_some([erase_code, 0]);
    let request = secure_tool_frame(
        ApciCode::Restart,
        small6,
        payload.as_ref().map_or(&[], |value| value.as_slice()),
        &key,
        &seq_nr,
        0,
    );
    dev.poll(PollInput::Frame(&request), now)
}

#[test]
fn secure_basic_restart_signals_without_a_response() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let out = secure_restart(&mut dev, 0, 0, 10);

    assert_eq!(out.restart, Some(RestartType::Basic));
    assert_eq!(out.frames.len(), 1, "only the transport acknowledgement is sent");
}

#[test]
fn secure_confirmed_restart_answers_and_restarts() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let out = secure_restart(&mut dev, 1, 0x01, 10);

    assert_eq!(out.restart, Some(RestartType::MasterReset(EraseCode::Confirmed)));
    assert_eq!(out.frames.len(), 2, "transport acknowledgement and restart response");
    let response = unwrap_secure_response(&out.frames[1], &FDSK);
    assert_eq!(FrameView::parse(&response).expect("restart response parses").payload(), &[0, 0, 0]);
}

#[test]
fn secure_factory_reset_wipes_state_and_reverts_to_the_fdsk() {
    let mut dev = data_secure_device();
    dev.security_state().security.set_tool_key([0x5A; 16]);
    sec_connect(&mut dev);

    let out = secure_restart(&mut dev, 1, 0x02, 10);

    assert_eq!(out.restart, Some(RestartType::MasterReset(EraseCode::FactoryReset)));
    assert_eq!(dev.security_state().security.tool_key(), FDSK);
    for machine in 0..3 {
        assert_eq!(dev.mgmt.lsm[machine].state, LoadState::Unloaded);
    }
    let ia_offset = Bcu2Family::<0x0021>::ia_eeprom_offset();
    assert_eq!(&dev.eeprom()[ia_offset..ia_offset + 2], &[0xFF, 0xFF]);
    let response = unwrap_secure_response(&out.frames[1], &[0x5A; 16]);
    assert_eq!(FrameView::parse(&response).expect("restart response parses").payload(), &[0, 0, 0]);
}

#[test]
fn plain_factory_reset_is_allowed_while_security_mode_is_off() {
    let mut dev = data_secure_device();
    dev.security_state().security.set_tool_key([0x5A; 16]);

    let request =
        data_frame::<SECURE_EXTENDED_FRAME>(0, CLIENT, DUT.0, false, Tpci::DataIndividual, ApciCode::Restart, 0x21, &[
            0x02, 0x00,
        ]);
    let out = dev.poll(PollInput::Frame(&to_wire::<SECURE_EXTENDED_FRAME>(&request)), 10);

    assert_eq!(out.restart, Some(RestartType::MasterReset(EraseCode::FactoryReset)));
    assert_eq!(out.frames.len(), 1, "the unnumbered request has one plain response");
    let response = FrameView::parse(&out.frames[0]).expect("restart response parses");
    assert_eq!(response.tpci(), Some(Tpci::DataIndividual));
    assert_eq!(response.payload(), &[0, 0, 0]);
    assert_eq!(dev.security_state().security.tool_key(), FDSK);
}

#[test]
fn secure_factory_reset_keep_ia_preserves_the_address() {
    let mut dev = data_secure_device();
    let ia_offset = Bcu2Family::<0x0021>::ia_eeprom_offset();
    let before = [dev.eeprom()[ia_offset], dev.eeprom()[ia_offset + 1]];
    dev.security_state().security.set_security_mode_enabled(true);
    dev.security_state().security.set_tool_key([0x5A; 16]);
    sec_connect(&mut dev);

    let out = secure_restart(&mut dev, 1, 0x07, 10);

    assert_eq!(out.restart, Some(RestartType::MasterReset(EraseCode::FactoryResetKeepIA)));
    assert_eq!(&dev.eeprom()[ia_offset..ia_offset + 2], &before);
    assert!(dev.security_state().security.security_mode_enabled());
    assert_eq!(dev.security_state().security.tool_key(), [0x5A; 16]);
}

#[test]
fn secure_profile_refuses_the_excluded_erase_codes() {
    for code in [0x03, 0x04] {
        let mut dev = data_secure_device();
        sec_connect(&mut dev);

        let out = secure_restart(&mut dev, 1, code, 10);

        assert!(out.restart.is_none(), "erase code {code:#04X} must not restart");
        let response = unwrap_secure_response(&out.frames[1], &FDSK);
        assert_eq!(
            FrameView::parse(&response).expect("restart response parses").payload()[0],
            0x02,
            "E_UNSUPPORTED_ERASE_CODE"
        );
    }
}

#[test]
fn unsupported_restart_code_is_reported_before_secure_access_policy() {
    let mut dev = data_secure_device();
    dev.security_state().security.set_security_mode_enabled(true);
    let request =
        data_frame::<SECURE_EXTENDED_FRAME>(0, CLIENT, DUT.0, false, Tpci::DataIndividual, ApciCode::Restart, 0x21, &[
            0xFE, 0x00,
        ]);

    let out = dev.poll(PollInput::Frame(&to_wire::<SECURE_EXTENDED_FRAME>(&request)), 10);
    assert!(out.restart.is_none());
    assert_eq!(out.frames.len(), 1);
    let response = FrameView::parse(&out.frames[0]).expect("restart response");
    assert_eq!(response.payload(), &[0x02, 0x00, 0x00], "unsupported code is not misreported as access denied");
}

#[test]
fn the_security_object_identifies_itself() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]), 0, 10);
    assert_eq!(&reply[8..], &[0x00, 0x11], "PID_OBJECT_TYPE reads 0011h");
}

#[test]
fn the_security_object_is_discoverable_by_classic_property_scan() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let description = plain_sec_exchange(&mut dev, ApciCode::PropertyDescriptionRead, &[4, 0, 0], 0, 10);
    assert_eq!(&description[..3], &[4, pid::OBJECT_TYPE as u8, 0]);

    let value = plain_sec_exchange(&mut dev, ApciCode::PropertyValueRead, &[4, 1, 0x10, 0x01], 1, 20);
    assert_eq!(value, &[4, 1, 0x10, 0x01, 0x00, 0x11]);

    let end = plain_sec_exchange(&mut dev, ApciCode::PropertyDescriptionRead, &[5, 0, 0], 2, 30);
    assert_eq!(&end[3..], &[0; 4], "the first index after the module terminates the scan");
}

#[test]
fn secure_bcu2_publishes_the_composed_interface_object_list() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let count = plain_sec_exchange(&mut dev, ApciCode::PropertyValueRead, &[0, 71, 0x10, 0x00], 0, 10);
    assert_eq!(count, &[0, 71, 0x10, 0x00, 0x00, 0x05]);

    let values = plain_sec_exchange(&mut dev, ApciCode::PropertyValueRead, &[0, 71, 0x50, 0x01], 1, 20);
    assert_eq!(
        values,
        &[0, 71, 0x50, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x11],
        "the four BCU2 objects are followed by the composed Security IO",
    );

    let description = plain_sec_exchange(&mut dev, ApciCode::PropertyDescriptionRead, &[0, 71, 0], 2, 30);
    assert_eq!(&description[..3], &[0, 71, 15], "PID_IO_LIST follows the three other secure overlays");
    assert_eq!(u16::from_be_bytes([description[4], description[5]]) & 0x0FFF, 5, "five entries are advertised");
}

#[test]
fn data_secure_contributes_progmode_with_its_profile_policy() {
    let spec = <DataSecure<RamSeqStore, 8, 4> as SecurityModule>::device_property_spec(0)
        .expect("Data Secure contributes PID_PROGMODE");
    assert_eq!(spec.descriptor.pid, pid::device::PROGMODE);
    assert_eq!(spec.descriptor.read_level, 3);
    assert_eq!(spec.descriptor.write_level, 2);
    assert_eq!(spec.descriptor.policy, zweidraehte_proto::access::AccessPolicy::READ_OPEN_WRITE_TOOL);

    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let enabled = plain_sec_exchange(&mut dev, ApciCode::PropertyValueWrite, &[0, 54, 0x10, 0x01, 0x01], 0, 10);
    assert_eq!(enabled, &[0, 54, 0x10, 0x01, 0x01]);
    assert!(dev.is_programming_mode());

    dev.security_state_mut().security.set_security_mode_enabled(true);
    let denied = plain_sec_exchange(&mut dev, ApciCode::PropertyValueWrite, &[0, 54, 0x10, 0x01, 0x00], 1, 20);
    assert_eq!(denied, &[0, 54, 0x00, 0x01], "plain write gets the normal negative response");
    assert!(dev.is_programming_mode());

    let disabled = sec_exchange(&mut dev, ApciCode::PropertyValueWrite, &[0, 54, 0x10, 0x01, 0x00], 2, 30);
    assert_eq!(disabled, &[0, 54, 0x10, 0x01, 0x00]);
    assert!(!dev.is_programming_mode());
}

#[test]
fn data_secure_overrides_only_its_mandatory_identity_properties() {
    for (property, expected) in [
        (pid::SERIAL_NUMBER, PropertyAccess::ReadOnly),
        (pid::MANUFACTURER_ID, PropertyAccess::ReadOnly),
        (pid::ORDER_INFO, PropertyAccess::ReadWrite),
        (pid::MANUFACTURER_DATA, PropertyAccess::ReadWrite),
    ] {
        let base = Bcu2Family::<0x0021>::property_spec_by_id(0, property)
            .unwrap_or_else(|| panic!("mask 0021h lacks PID {property}"))
            .1;
        let composed = <DataSecure<RamSeqStore, 8, 4> as SecurityModule>::adjust_family_property(0, base);

        assert_eq!(composed.descriptor.access, expected, "PID {property}");
    }
}

#[test]
fn data_secure_ignores_a_plain_serial_override() {
    let mut plain: Microdevice<Bcu2Family<0x0021>> =
        Microdevice::new(definition().build_eeprom_for_mask(0x0021), stub_identity());
    connect(&mut plain);

    exchange(
        &mut plain,
        0,
        ApciCode::PropertyValueWrite,
        0,
        &[0, pid::SERIAL_NUMBER as u8, 0x10, 0x01, 1, 2, 3, 4, 5, 6],
        0,
    )
    .expect("plain serial write answered");

    let eeprom = plain.eeprom_image().try_into().expect("BCU2 EEPROM has fixed length");
    let mut secure: SecureDev =
        Microdevice::with_security(eeprom, stub_identity(), DataSecureState::new(FDSK, RamSeqStore::default()));
    sec_connect(&mut secure);

    let response =
        plain_sec_exchange(&mut secure, ApciCode::PropertyValueRead, &[0, pid::SERIAL_NUMBER as u8, 0x10, 0x01], 0, 10);

    assert_eq!(&response[4..], &stub_identity().serial_number);
}

/// PID_TOOL_KEY is write-only: 06 Profiles §9.1.2.6.4 gives it access
/// `008/008` and levels `X/2` — there is no read level at all. Answering a
/// read with the key would hand it to anyone who asks.
#[test]
fn the_tool_key_is_write_only() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let key = [0x5A; 16];
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueWriteCon, &ext_payload(SECURITY_IO, 1, 56, 1, 1, &key), 0, 10);
    assert_eq!(reply[8], 0x00, "E_SUCCESS");

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 56, 1, 1, &[]), 1, 20);
    assert_eq!(reply[5], 0, "count zero");
    assert_eq!(reply[8], 0xFC, "the existing property refuses read access");
}

#[test]
fn classic_tool_key_write_takes_effect_but_reports_failed_readback() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let key = [0xA5; 16];
    let mut request = vec![4, pid::security::TOOL_KEY as u8, 0x10, 0x01];
    request.extend_from_slice(&key);
    let reply = sec_exchange(&mut dev, ApciCode::PropertyValueWrite, &request, 0, 10);

    assert_eq!(dev.security_state().security.tool_key(), key, "the permitted write takes effect");
    assert_eq!(reply, &[4, pid::security::TOOL_KEY as u8, 0x00, 0x01], "write-only read-back is an error");
}

/// The group key table is an array property: element 0 is the count probe,
/// elements are one-based, and each row is `GA_Index(2) + Key(16)`.
#[test]
fn the_group_key_table_addresses_by_element() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    // Empty to begin with.
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 53, 1, 0, &[]), 0, 10);
    assert_eq!(&reply[8..], &[0x00, 0x00], "no entries yet");

    // Write one row, then read it back by element.
    let mut row = vec![0x00, 0x07];
    row.extend_from_slice(&[0xC0; 16]);
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueWriteCon, &ext_payload(SECURITY_IO, 1, 53, 1, 1, &row), 1, 20);
    assert_eq!(reply[8], 0x00, "E_SUCCESS");

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 53, 1, 0, &[]), 2, 30);
    assert_eq!(&reply[8..], &[0x00, 0x01], "one entry now");

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 53, 1, 1, &[]), 3, 40);
    assert_eq!(&reply[8..], &row[..], "the row reads back verbatim");
}

/// PID 52 (P2P keys) and PID 62 (roles) are `Cc` in §9.1.2.6.4 — mandatory
/// only when non-tool point-to-point is supported. This device is
/// tool-access-only, so they are absent rather than present-and-empty, and
/// the bench MV-0021 exposes neither.
#[test]
fn the_point_to_point_properties_do_not_exist() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    for (seq, pid) in [(0u8, 52u16), (1, 62)] {
        let reply = sec_exchange(
            &mut dev,
            ApciCode::PropertyExtValueRead,
            &ext_payload(SECURITY_IO, 1, pid, 1, 1, &[]),
            seq,
            10 + u32::from(seq) * 10,
        );
        assert_eq!(reply[8], 0xFD, "PID {pid} is not implemented");
    }
}

/// `Loaded` is not reachable in one step. PID 5 takes load *events*, and the
/// RT1 transition table is what stands between a client and an armed-but-empty
/// Security IO: the tables are evaluated only in `Loaded` (03/05/01
/// §6.3.6-8), so a single write that lands there would be a way to arm them.
#[test]
fn loaded_is_not_reachable_in_one_write() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    // One running sequence number: the transport layer reads a repeat as a
    // retransmission and answers it with the acknowledgement alone.
    let mut seq = 0u8;
    let mut now = 10u32;
    let mut step = |dev: &mut SecureDev, apci, payload: &[u8]| {
        let reply = sec_exchange(dev, apci, payload, seq & 0x0F, now);
        seq = seq.wrapping_add(1);
        now += 10;
        reply
    };

    // Every single-octet write from Unloaded, including the one whose value
    // *names* the Loaded state.
    for byte in [0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05] {
        step(&mut dev, ApciCode::PropertyExtValueWriteCon, &ext_payload(SECURITY_IO, 1, 5, 1, 1, &[byte]));
        let reply = step(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 5, 1, 1, &[]));
        assert_ne!(reply[8], u8::from(LoadState::Loaded), "byte {byte:#04X} must not reach Loaded from Unloaded");

        // Put it back to Unloaded for the next probe.
        step(
            &mut dev,
            ApciCode::PropertyExtValueWriteCon,
            &ext_payload(SECURITY_IO, 1, 5, 1, 1, &[LoadEvent::Unload.into()]),
        );
    }
}

/// The Security IO's load state machine. PID 5 is written with load
/// *events* — the RT1 machine's — and `Unload` empties the tables the S-AL
/// would otherwise evaluate.
#[test]
fn the_load_machine_cycles_and_unload_empties_the_tables() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    // StartLoading, then a group key row, then LoadCompleted.
    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 5, 1, 1, &[LoadEvent::StartLoading.into()]),
        0,
        10,
    );
    assert_eq!(reply[8], 0x00, "E_SUCCESS");

    let mut row = vec![0x00, 0x07];
    row.extend_from_slice(&[0xC0; 16]);
    sec_exchange(&mut dev, ApciCode::PropertyExtValueWriteCon, &ext_payload(SECURITY_IO, 1, 53, 1, 1, &row), 1, 20);

    let mut siat_row = CLIENT.0.to_vec();
    siat_row.extend_from_slice(&[0, 0, 0, 0, 0, 9]);
    sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 54, 1, 1, &siat_row),
        2,
        30,
    );

    sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 5, 1, 1, &[LoadEvent::LoadCompleted.into()]),
        3,
        40,
    );
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 5, 1, 1, &[]), 4, 50);
    assert_eq!(reply[8], u8::from(LoadState::Loaded), "loaded");

    // ETS uses the mandatory extended-function path for PDT_CONTROL. Its
    // ten-octet write must answer with both E_SUCCESS and the resulting
    // one-octet state; omitting that state makes Falcon reject the APDU.
    let reply = sec_exchange(
        &mut dev,
        ApciCode::FunctionPropertyExtCommand,
        &function_ext_payload(SECURITY_IO, 1, 5, &LoadControlRecord::event(LoadEvent::Unload)),
        5,
        60,
    );
    assert_eq!(&reply[5..], &[0x00, u8::from(LoadState::Unloaded)]);

    // Unload empties the tables …
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 53, 1, 0, &[]), 6, 70);
    assert_eq!(&reply[8..], &[0x00, 0x00], "the group keys are gone");
    assert_eq!(dev.security_state().seq.siat_count(), 0, "the durable SIAT is gone");

    // … and deliberately leaves the tool key alone: a device whose Security
    // IO was just unloaded must stay reachable by the tool that did it.
    let key = [0x5A; 16];
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueWriteCon, &ext_payload(SECURITY_IO, 1, 56, 1, 1, &key), 7, 80);
    assert_eq!(reply[8], 0x00, "the tool key is still writable after an unload");
}

#[test]
fn siat_rows_extend_the_table_after_ets_clears_its_count() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    // ETS replaces an array by clearing element zero and then streaming the
    // new rows. The first entry write therefore has to grow a zero-length
    // SIAT; it is not an overwrite of an already allocated element.
    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 54, 1, 0, &[0, 0]),
        0,
        10,
    );
    assert_eq!(reply[8], 0x00, "count-zero clear succeeds");

    let rows = [
        0x00, 0x02, 0, 0, 0, 0, 0, 0, // 0.0.2, initial sequence zero
        0x10, 0x32, 0, 0, 0, 0, 0, 9, // 1.0.50
    ];
    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 54, 2, 1, &rows),
        1,
        20,
    );

    assert_eq!(reply[8], 0x00, "the first replacement chunk succeeds");
    assert_eq!(dev.security_state().seq.siat_count(), 2);
    assert_eq!(dev.security_state().seq.siat_read_entry(0), Some((0x0002, [0; 6])));
    assert_eq!(dev.security_state().seq.siat_read_entry(1), Some((0x1032, [0, 0, 0, 0, 0, 9])));
}

#[test]
fn group_key_element_zero_clears_the_array() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let mut row = vec![0x00, 0x07];
    row.extend_from_slice(&[0xC0; 16]);
    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueWriteCon, &ext_payload(SECURITY_IO, 1, 53, 1, 1, &row), 0, 10);
    assert_eq!(reply[8], 0x00, "the setup row is accepted");

    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 53, 1, 0, &[0, 0]),
        1,
        20,
    );
    assert_eq!(reply[8], 0x00, "the element-zero reset is accepted");

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 53, 1, 0, &[]), 2, 30);
    assert_eq!(&reply[8..], &[0x00, 0x00], "the group-key array is empty");
}

#[test]
fn an_unload_is_not_published_when_the_siat_cannot_be_cleared() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    dev.security_state().security.set_load_state(LoadState::Loaded);
    dev.security_state_mut().seq.siat_write_entry(0, u16::from_be_bytes(CLIENT.0), [0; 6]).expect("SIAT row fits");
    dev.security_state_mut().seq.fail_siat_clear = true;

    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 5, 1, 1, &[LoadEvent::Unload.into()]),
        0,
        10,
    );

    assert_eq!(reply[8], 0xF1, "the storage failure is reported as E_MEMORY_ERROR");
    assert_eq!(dev.security_state().security.load_state(), LoadState::Loaded);
    assert_eq!(dev.security_state().seq.siat_count(), 1, "the existing durable state is unchanged");
}

/// PID_SECURITY_MODE is a function property: `[Reserved, ServiceID,
/// ServiceInfo]` to set, `[Reserved, ReadServiceID]` to read back.
#[test]
fn the_security_mode_is_a_function_property() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let fp = |ot: u16, pid: u16, data: &[u8]| {
        let mut p = vec![(ot >> 8) as u8, ot as u8, 0x00, 0x10, pid as u8];
        p.extend_from_slice(data);
        p
    };

    // Off to begin with.
    let reply =
        sec_exchange(&mut dev, ApciCode::FunctionPropertyExtStateRead, &fp(SECURITY_IO, 51, &[0x00, 0x00]), 0, 10);
    assert_eq!(&reply[5..], &[0x00, 0x00, 0x00], "return code, service id, mode off");

    // Enable it.
    let reply =
        sec_exchange(&mut dev, ApciCode::FunctionPropertyExtCommand, &fp(SECURITY_IO, 51, &[0x00, 0x00, 0x01]), 1, 20);
    assert_eq!(reply[5], 0x00, "E_SUCCESS");
    assert!(dev.security_state().security.security_mode_enabled(), "mode now on");

    // Disable it (a plain exchange, so we need security off to read back).
    let reply =
        sec_exchange(&mut dev, ApciCode::FunctionPropertyExtCommand, &fp(SECURITY_IO, 51, &[0x00, 0x00, 0x00]), 2, 30);
    assert_eq!(reply[5], 0x00, "E_SUCCESS");

    let reply =
        sec_exchange(&mut dev, ApciCode::FunctionPropertyExtStateRead, &fp(SECURITY_IO, 51, &[0x00, 0x00]), 3, 40);
    assert_eq!(&reply[5..], &[0x00, 0x00, 0x00], "mode off again");

    // An undefined ServiceInfo is void request data.
    let reply =
        sec_exchange(&mut dev, ApciCode::FunctionPropertyExtCommand, &fp(SECURITY_IO, 51, &[0x00, 0x00, 0x09]), 4, 50);
    assert_eq!(reply[5], 0xF8, "E_DATA_VOID");
    assert_eq!(reply[6], 0x00, "the service id is echoed");

    // A non-zero Reserved octet is likewise refused.
    let reply =
        sec_exchange(&mut dev, ApciCode::FunctionPropertyExtCommand, &fp(SECURITY_IO, 51, &[0x01, 0x00, 0x01]), 5, 60);
    assert_eq!(reply[5], 0xF8, "E_DATA_VOID");
}

/// The failures log answers its counters through the same service.
#[test]
fn the_failure_log_reads_its_counters() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    let payload = vec![0x00, 0x11, 0x00, 0x10, 55, 0x00, 0x00, 0x00];
    let reply = sec_exchange(&mut dev, ApciCode::FunctionPropertyExtStateRead, &payload, 0, 10);
    assert_eq!(reply[5], 0x00, "E_SUCCESS");
    assert_eq!(&reply[6..], &[0u8; 10], "service ID, service info, and four zero counters");
}

/// A factory device answers under its FDSK: until ETS writes a tool key, the
/// FDSK *is* the tool key (03/05/01 §6.1.4). Defaulting it to zero instead
/// would ship a device nothing could reach.
#[test]
fn the_fdsk_stands_in_as_the_tool_key_until_one_is_written() {
    let dev = data_secure_device();
    assert_eq!(dev.security_state().security.tool_key(), FDSK);
}

/// PID_SEQUENCE_NUMBER_SENDING is one counter for all outgoing secure
/// communication (03/03/07 §5.3), served from the store rather than the
/// security tables.
#[test]
fn the_sending_sequence_number_reads_and_writes() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 59, 1, 1, &[]), 0, 10);
    assert_eq!(&reply[8..], &DEFAULT_SENDING, "a fresh device starts at the spec default");

    let next = [0x00, 0x00, 0x00, 0x00, 0x12, 0x34];
    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 59, 1, 1, &next),
        1,
        20,
    );
    assert_eq!(reply[8], 0x00, "E_SUCCESS");

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 59, 1, 1, &[]), 2, 30);
    assert_eq!(
        &reply[8..],
        &zweidraehte_proto::security::u64_to_seq6(zweidraehte_proto::security::seq6_to_u64(&next) + 1),
        "the write confirmation consumed the written outgoing number",
    );

    // Zero is never a valid sequence number: a remote S-AL ignores it
    // (§5.3.1), so accepting it would arm the device to send frames nobody
    // will take.
    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 59, 1, 1, &[0u8; 6]),
        3,
        40,
    );
    assert_ne!(reply[8], 0x00, "sequence number zero is refused");
}

/// The SIAT is served live out of the sequence store — one element is a
/// sender address and its Last Valid SeqNr, not a second copy of either.
#[test]
fn the_siat_is_the_sequence_store() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 54, 1, 0, &[]), 0, 10);
    assert_eq!(&reply[8..], &[0x00, 0x00], "empty to begin with");

    // Two senders, written positionally the way ETS writes them.
    let mut rows = vec![0x11, 0x01];
    rows.extend_from_slice(&[0, 0, 0, 0, 0, 7]);
    rows.extend_from_slice(&[0x11, 0x02]);
    rows.extend_from_slice(&[0, 0, 0, 0, 0, 9]);
    let reply = sec_exchange(
        &mut dev,
        ApciCode::PropertyExtValueWriteCon,
        &ext_payload(SECURITY_IO, 1, 54, 2, 1, &rows),
        1,
        20,
    );
    assert_eq!(reply[8], 0x00, "E_SUCCESS");

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 54, 1, 0, &[]), 2, 30);
    assert_eq!(&reply[8..], &[0x00, 0x02], "two entries");

    let reply =
        sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 54, 2, 1, &[]), 3, 40);
    assert_eq!(&reply[8..], &rows[..], "both rows read back verbatim");

    // The same number the property serves is the one the S-AL will consult
    // for replay decisions; there is no second copy to drift.
    assert_eq!(dev.security_state().seq.load_receiving_seq(0x1101).expect("store"), Some([0, 0, 0, 0, 0, 7]));
}

// ============================================================================
// The Secure Application Layer
// ============================================================================

use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::messages::apdu::secure;

fn secure_tool_frame(
    apci: ApciCode,
    small6: u8,
    payload: &[u8],
    key: &[u8; 16],
    seq_nr: &[u8; 6],
    tl_seq: u8,
) -> Vec<u8> {
    secure_individual_frame(apci, small6, payload, key, seq_nr, tl_seq, true)
}

fn secure_connectionless_tool_frame(
    apci: ApciCode,
    small6: u8,
    payload: &[u8],
    key: &[u8; 16],
    seq_nr: &[u8; 6],
) -> Vec<u8> {
    secure_connectionless_tool_frame_with_confidentiality(apci, small6, payload, key, seq_nr, true)
}

fn secure_connectionless_tool_frame_with_confidentiality(
    apci: ApciCode,
    small6: u8,
    payload: &[u8],
    key: &[u8; 16],
    seq_nr: &[u8; 6],
    confidentiality: bool,
) -> Vec<u8> {
    secure_individual_frame_with_tpci(apci, small6, payload, key, seq_nr, Tpci::DataIndividual, true, confidentiality)
}

fn secure_individual_frame(
    apci: ApciCode,
    small6: u8,
    payload: &[u8],
    key: &[u8; 16],
    seq_nr: &[u8; 6],
    tl_seq: u8,
    tool_access: bool,
) -> Vec<u8> {
    secure_individual_frame_with_tpci(
        apci,
        small6,
        payload,
        key,
        seq_nr,
        Tpci::DataConnected(tl_seq),
        tool_access,
        true,
    )
}

// Each field independently changes the S-A_Data wire image; bundling them
// would make this test builder harder to compare with the specification.
#[allow(clippy::too_many_arguments)]
fn secure_individual_frame_with_tpci(
    apci: ApciCode,
    small6: u8,
    payload: &[u8],
    key: &[u8; 16],
    seq_nr: &[u8; 6],
    tpci: Tpci,
    tool_access: bool,
    confidentiality: bool,
) -> Vec<u8> {
    let plain: FrameBuf<EXTENDED_FRAME> = data_frame(0x00, CLIENT, DUT.0, false, tpci, apci, small6, payload);
    let plain_len = plain.len();
    let scf_byte: u8 = (if tool_access { 0x80 } else { 0x00 }) | (if confidentiality { 0x10 } else { 0x00 }); // SAI=01, service=data

    let mut frame = Vec::from(plain.as_slice());
    frame.resize(plain_len + secure::OVERHEAD, 0);
    let layout = secure::wrap_plaintext(&mut frame, plain_len, scf_byte, seq_nr).expect("fits");

    let src = u16::from_be_bytes(CLIENT.0);
    let ccm_ctx = secure::SecureApduRef::parse(&frame).expect("valid").ccm_context(src);

    let mac = if confidentiality {
        ccm::encrypt_and_mac(key, &ccm_ctx, scf_byte, &mut frame[layout.payload_start..layout.payload_end])
    } else {
        ccm::compute_mac_auth_only(key, &ccm_ctx, scf_byte, &frame[layout.payload_start..layout.payload_end])
    };
    frame[layout.mac_start..layout.mac_start + 4].copy_from_slice(&mac);
    to_wire::<SECURE_EXTENDED_FRAME>(&frame).to_vec()
}

fn unwrap_secure_response(frame: &[u8], key: &[u8; 16]) -> FrameBuf<EXTENDED_FRAME> {
    unwrap_secure_response_from(frame, key, DUT)
}

fn unwrap_secure_response_from(frame: &[u8], key: &[u8; 16], source: IndividualAddress) -> FrameBuf<EXTENDED_FRAME> {
    let mut canonical = normalize::<EXTENDED_FRAME>(frame).expect("well-formed secure response");
    let (scf_byte, scf, mac, context) = {
        let secure_ref = secure::SecureApduRef::parse(&canonical).expect("secure response");
        (
            secure_ref.scf_byte(),
            secure_ref.scf().expect("valid SCF"),
            secure_ref.mac(),
            secure_ref.ccm_context(u16::from_be_bytes(source.0)),
        )
    };
    let mut secure_mut = secure::SecureApduMut::parse(&mut canonical).expect("secure response");
    if scf.confidentiality {
        ccm::verify_and_decrypt(key, &context, scf_byte, secure_mut.payload_mut(), &mac)
            .expect("response authenticates with the current Tool Key");
    } else {
        ccm::verify_mac_auth_only(key, &context, scf_byte, secure_mut.payload(), &mac)
            .expect("response authenticates with the current Tool Key");
    }
    let len = secure_mut.unwrap_to_plaintext();
    canonical.truncate(len);
    canonical
}

#[test]
fn a_secure_tool_key_write_round_trips() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let new_key = [0x5A; 16];
    let payload = ext_payload(SECURITY_IO, 1, 56, 1, 1, &new_key);
    let seq_nr = [0, 0, 0, 0, 0, 42];
    let secure_frame = secure_tool_frame(ApciCode::PropertyExtValueWriteCon, 0, &payload, &FDSK, &seq_nr, 0);

    let out = dev.poll(PollInput::Frame(&secure_frame), 10);

    assert!(out.frames.len() >= 2, "expected ACK + secure response, got {}", out.frames.len());
    assert_eq!(dev.security_state().security.tool_key(), new_key, "the tool key was written");
}

/// The largest write produced by a secure APDU-40 downloader must survive the
/// extended TP1 wire conversion. The 13-octet S-A_Data envelope leaves a
/// 27-octet plaintext APDU; the extended-memory header leaves 22 data octets.
#[test]
fn maximum_secure_extended_memory_write_round_trips() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let mut data = [0xA5; 22];
    data[0] = 3;
    data[1..3].copy_from_slice(&DUT.0);
    let mut payload = vec![data.len() as u8, 0x00, 0x01, 0x16];
    payload.extend_from_slice(&data);

    let reply = sec_exchange(&mut dev, ApciCode::MemoryExtendedWrite, &payload, 0, 10);

    assert_eq!(reply, &[u8::from(PropertyReturnCode::Success), 0x00, 0x01, 0x16]);
    assert_eq!(&dev.eeprom()[0x16..0x16 + data.len()], &data);
    assert_eq!(dev.individual_address(), DUT, "the address-table block retained the live IA");
}

/// A plain (non-secure) frame is still accepted when security mode is off.
#[test]
fn plain_management_works_when_security_mode_is_off() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    // A plain (non-secure) property read — should work since security mode is off.
    let reply =
        plain_sec_exchange(&mut dev, ApciCode::PropertyExtValueRead, &ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]), 0, 10);
    assert_eq!(&reply[8..], &[0x00, 0x11], "PID_OBJECT_TYPE answers plain");
}

/// 03/04/01 §6.2.6.3.4 makes a Property Description readable only
/// when the requester may read or write the value. Descriptions are not a
/// public side channel around the value policy.
#[test]
fn property_descriptions_follow_the_value_access_policy() {
    let mut dev = data_secure_device();
    dev.security_state().security.set_security_mode_enabled(true);

    let serial = plain_connectionless(&mut dev, ApciCode::PropertyDescriptionRead, 0, &[0, 11, 0], 1);
    let serial = FrameView::parse(&serial).expect("serial description response");
    assert_eq!(&serial.payload()[3..], &[0; 4], "plain access gets the standard empty descriptor");

    let max_apdu = plain_connectionless(&mut dev, ApciCode::PropertyDescriptionRead, 0, &[0, 56, 0], 2);
    let max_apdu = FrameView::parse(&max_apdu).expect("Max APDU description response");
    assert_ne!(&max_apdu.payload()[3..], &[0; 4], "the 3FF/1FF bootstrap property remains describable");

    sec_connect(&mut dev);
    // Object type 17, occurrence 1, PID 56, description type/index zero.
    let tool_key_description = [0x00, 0x11, 0x00, 0x10, 56, 0x00, 0x00];
    let reply = sec_exchange(&mut dev, ApciCode::PropertyExtDescriptionRead, &tool_key_description, 0, 10);
    assert_ne!(&reply[7..], &[0; 8], "A+C Tool access may describe the write-only Tool Key");
}

#[test]
fn a_secure_property_permission_failure_is_logged() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    let request = secure_individual_frame_with_tpci(
        ApciCode::PropertyExtValueRead,
        0,
        &ext_payload(SECURITY_IO, 1, 59, 1, 0, &[]),
        &FDSK,
        &[0, 0, 0, 0, 0, 1],
        Tpci::DataConnected(0),
        true,
        false,
    );
    let out = dev.poll(PollInput::Frame(&request), 10);
    assert_eq!(out.frames.len(), 2, "transport ACK plus protected access-denied response");
    assert_eq!(dev.security_state().security.failures_log().borrow().counters()[3], 1);
}

/// A replay (same sequence number twice) is silently dropped.
#[test]
fn a_replay_is_dropped() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);
    let seq_nr = [0, 0, 0, 0, 0, 1];
    let frame1 = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &seq_nr, 0);

    let out = dev.poll(PollInput::Frame(&frame1), 10);
    assert!(out.frames.len() >= 2, "first secure read gets ACK + response");

    // The transport layer accepts and acknowledges the outer numbered frame
    // before the S-AL rejects the replay.
    let frame2 = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &seq_nr, 1);
    let out2 = dev.poll(PollInput::Frame(&frame2), 20);
    assert_eq!(out2.frames.len(), 1, "replay gets only its transport ACK");
}

/// A secure read with a fresh sequence number after the first succeeds.
#[test]
fn a_fresh_sequence_number_is_accepted() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);

    let frame1 = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0, 0, 0, 0, 0, 1], 0);
    let out1 = dev.poll(PollInput::Frame(&frame1), 10);
    assert!(out1.frames.len() >= 2);

    // ACK the device's response so the TL leaves OPEN_WAIT.
    let ack = [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Ack(0).octet()];
    dev.poll(PollInput::Frame(&ack), 15);

    let frame2 = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0, 0, 0, 0, 0, 2], 1);
    let out2 = dev.poll(PollInput::Frame(&frame2), 20);
    assert!(out2.frames.len() >= 2, "fresh seq accepted");
}

/// Sequence number zero is always invalid.
#[test]
fn sequence_zero_is_dropped() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);
    let frame = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0, 0, 0, 0, 0, 0], 0);
    let out = dev.poll(PollInput::Frame(&frame), 10);
    assert_eq!(out.frames.len(), 1, "seq zero gets only its transport ACK");
    assert_eq!(dev.security_state().security.security_report(), 0x01, "every logged failure sets PID 57");
}

/// With PID_SECURITY_REPORT_CONTROL enabled, every logged failure also emits
/// the plaintext urgent broadcast fixed by 03/05/01 §6.3.11.4.
#[test]
fn enabled_security_reporting_emits_the_standard_plain_broadcast() {
    let mut dev = data_secure_device();
    dev.security_state().security.set_security_report_enabled(true);
    sec_connect(&mut dev);

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);
    let frame = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0; 6], 0);
    let out = dev.poll(PollInput::Frame(&frame), 10);

    assert_eq!(out.frames.len(), 2, "transport ACK then spontaneous report");
    assert_eq!(out.frames[1].as_slice(), &[
        0xB8, DUT.0[0], DUT.0[1], 0x00, 0x00, 0xE6, 0x03, 0xDB, 0x00, 0x11, 57, 0x00, 0x01
    ],);
}

/// A frame encrypted with the wrong key is dropped (MAC mismatch).
#[test]
fn wrong_key_is_dropped() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);
    let wrong_key = [0xDE; 16];
    let frame = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &wrong_key, &[0, 0, 0, 0, 0, 1], 0);
    let out = dev.poll(PollInput::Frame(&frame), 10);
    assert_eq!(out.frames.len(), 1, "wrong key gets only its transport ACK");
}

/// A well-formed frame whose MAC was changed after encryption is dropped.
#[test]
fn bad_mac_is_dropped() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);
    let mut frame = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0, 0, 0, 0, 0, 1], 0);
    *frame.last_mut().expect("secure frame has a MAC") ^= 0x01;
    let out = dev.poll(PollInput::Frame(&frame), 10);
    assert_eq!(out.frames.len(), 1, "bad MAC gets only its transport ACK");
}

#[test]
fn sequence_diagnostics_precede_mac_without_advancing_replay_state() {
    for confidentiality in [false, true] {
        for tool in [false, true] {
            for (received, counters) in [(0, [0, 1, 0, 0]), (9, [0, 1, 0, 0]), (10, [0; 4]), (11, [0, 0, 1, 0])] {
                let mut dev = data_secure_device();
                let floor = [0, 0, 0, 0, 0, 10];
                let sequence = [0, 0, 0, 0, 0, received];
                let frame = if tool {
                    dev.security_state_mut().seq.tool = Some(floor);
                    secure_connectionless_tool_frame_with_confidentiality(
                        ApciCode::DeviceDescriptorRead,
                        0,
                        &[],
                        &FDSK,
                        &sequence,
                        confidentiality,
                    )
                } else {
                    configure_secure_group(&mut dev, 0, 1, FDSK, if confidentiality { 3 } else { 1 });
                    dev.security_state_mut()
                        .seq
                        .save_receiving_seq(u16::from_be_bytes(CLIENT.0), &floor)
                        .expect("SIAT row");
                    secure_group_frame(GAS[0], ApciCode::GroupValueWrite, 1, &FDSK, &sequence, confidentiality)
                };
                let mut corrupt = normalize::<EXTENDED_FRAME>(&frame).expect("secure frame").to_vec();
                *corrupt.last_mut().expect("MAC") ^= 1;
                let wire = to_wire::<EXTENDED_FRAME>(&corrupt);
                assert!(dev.poll(PollInput::Frame(&wire), 10).frames.is_empty());
                assert_eq!(
                    dev.security_state().security.failures_log().borrow().counters(),
                    &counters,
                    "tool={tool}, confidentiality={confidentiality}, sequence={received}"
                );
                let stored = if tool {
                    dev.security_state().seq.load_tool_receiving_seq()
                } else {
                    dev.security_state().seq.load_receiving_seq(u16::from_be_bytes(CLIENT.0))
                };
                assert_eq!(stored, Ok(Some(floor)), "a rejected frame cannot advance replay state");

                if received == 11 {
                    // The authentic original still works after the bad-MAC
                    // copy: validation must not reserve its untrusted SeqNr.
                    let out = dev.poll(PollInput::Frame(&frame), 20);
                    if tool {
                        assert_eq!(out.frames.len(), 1);
                    }
                    let stored = if tool {
                        dev.security_state().seq.load_tool_receiving_seq()
                    } else {
                        dev.security_state().seq.load_receiving_seq(u16::from_be_bytes(CLIENT.0))
                    };
                    assert_eq!(stored, Ok(Some(sequence)));
                }
            }
        }
    }
}

/// P2P capacity is zero: even a cryptographically valid non-tool individual
/// frame has no role/key context and must be refused.
#[test]
fn non_tool_individual_data_is_dropped() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    // Reach the missing-key path rather than the earlier missing-SIAT gate.
    dev.security_state().security.set_load_state(LoadState::Loaded);
    dev.security_state_mut().seq.siat_write_entry(0, u16::from_be_bytes(CLIENT.0), [0; 6]).expect("SIAT row fits");

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);
    // Missing key selection wins even over an invalid zero sequence.
    let frame = secure_individual_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0; 6], 0, false);
    let out = dev.poll(PollInput::Frame(&frame), 10);
    assert_eq!(out.frames.len(), 1, "non-tool P2P gets only its transport ACK");
    assert!(dev.security_state().security.failures_log().borrow().get_by_index(0).is_none());
    assert_eq!(dev.security_state().security.security_report(), 0);
}

/// The only individual-security wrapper this profile exposes is the reply
/// path. A non-tool request context must neither mutate the plaintext nor
/// consume the device's sending sequence number.
#[test]
fn spontaneous_non_tool_individual_protection_is_refused_without_side_effects() {
    use zweidraehte_microdevice::DataSecure;
    use zweidraehte_microdevice::sal::{ReplyKey, ReplySecurity};
    use zweidraehte_proto::access::SecurityMode;

    let mut dev = data_secure_device();
    let before_sequence = dev.security_state().seq.load_sending_seq().expect("RAM store reads");
    let mut frame: FrameBuf<SECURE_EXTENDED_FRAME> =
        data_frame(0, DUT, CLIENT.0, false, Tpci::DataIndividual, ApciCode::PropertyExtValueResponse, 0, &[]);
    let plaintext = frame.clone();
    let reply = Some(ReplySecurity {
        security: SecurityMode::AuthConf,
        tool_access: false,
        system_broadcast: false,
        key: ReplyKey::Live,
    });

    assert!(!<DataSecure<RamSeqStore, 8, 4> as SecurityModule>::protect_reply(
        dev.security_state_mut(),
        reply,
        &mut frame,
    ));
    assert_eq!(frame, plaintext, "refusal leaves the caller's frame untouched");
    assert_eq!(dev.security_state().seq.load_sending_seq().expect("RAM store reads"), before_sequence);
}

/// An SBC-marked request may produce an individual response. Table 8 in
/// 03/03/07 §5.2.1.3 requires SBC=0 for both point-to-point modes.
#[test]
fn secure_individual_reply_clears_the_request_sbc() {
    use zweidraehte_microdevice::DataSecure;
    use zweidraehte_microdevice::sal::{ReplyKey, ReplySecurity};
    use zweidraehte_proto::access::SecurityMode;

    for security in [SecurityMode::AuthOnly, SecurityMode::AuthConf] {
        for tpci in [Tpci::DataIndividual, Tpci::DataConnected(3)] {
            let mut dev = data_secure_device();
            let mut frame: FrameBuf<SECURE_EXTENDED_FRAME> =
                data_frame(0, DUT, CLIENT.0, false, tpci, ApciCode::PropertyExtValueResponse, 0, &[0; 9]);
            let plaintext = frame.clone();
            let reply =
                Some(ReplySecurity { security, tool_access: true, system_broadcast: true, key: ReplyKey::Live });

            assert!(<DataSecure<RamSeqStore, 8, 4> as SecurityModule>::protect_reply(
                dev.security_state_mut(),
                reply,
                &mut frame,
            ));
            let scf = secure::SecureApduRef::parse(&frame).expect("secure response").scf().expect("valid SCF");
            assert!(!scf.system_broadcast, "{security:?}, {tpci:?}");
            assert!(scf.tool_access);
            assert_eq!(scf.confidentiality, security == SecurityMode::AuthConf);
            let wire = to_wire::<SECURE_EXTENDED_FRAME>(&frame);
            let decrypted = unwrap_secure_response(&wire, &FDSK);
            // Wrapping can promote the wire format to extended; compare the
            // restored TPDU independently of that control-byte change.
            assert_eq!(
                FrameView::parse(&decrypted).expect("decrypted response").tpdu,
                FrameView::parse(&plaintext).expect("plain response").tpdu,
            );
        }
    }
}

/// Broadcast replies still need the separate communication-mode metadata:
/// the zero group destination alone cannot distinguish system broadcast.
#[test]
fn secure_reply_preserves_the_system_broadcast_mode() {
    use zweidraehte_microdevice::DataSecure;
    use zweidraehte_microdevice::sal::{ReplyKey, ReplySecurity};
    use zweidraehte_proto::access::SecurityMode;

    let mut dev = data_secure_device();
    let mut frame: FrameBuf<SECURE_EXTENDED_FRAME> = data_frame(
        0,
        DUT,
        [0, 0],
        true,
        Tpci::DataSystemBroadcast,
        ApciCode::SystemNetworkParameterResponse,
        0,
        &[0; 11],
    );
    let reply = Some(ReplySecurity {
        security: SecurityMode::AuthConf,
        tool_access: true,
        system_broadcast: true,
        key: ReplyKey::Live,
    });

    assert!(<DataSecure<RamSeqStore, 8, 4> as SecurityModule>::protect_reply(
        dev.security_state_mut(),
        reply,
        &mut frame,
    ));
    assert!(
        secure::SecureApduRef::parse(&frame)
            .expect("secure response parses")
            .scf()
            .expect("valid SCF")
            .system_broadcast
    );
}

/// The response to a secure request is itself encrypted, and a retransmit
/// is byte-identical (no new sequence number consumed).
#[test]
fn the_response_is_encrypted_and_retransmits_are_identical() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);
    let frame = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0, 0, 0, 0, 0, 1], 0);
    let out = dev.poll(PollInput::Frame(&frame), 10);
    assert_eq!(out.frames.len(), 2, "ACK + encrypted response");

    // The response (frame 1) must be a SecureService frame.
    let resp = &out.frames[1];
    let canonical = normalize::<EXTENDED_FRAME>(resp).expect("well-formed");
    let apci10 = (((canonical[6] & 0x03) as u16) << 8) | canonical[7] as u16;
    assert_eq!(ApciCode::from_wire10(apci10), ApciCode::SecureService, "response is encrypted");

    // A TL retransmit (NACK the response) must produce the exact same bytes.
    let nack =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Nack(0).octet()];
    let out2 = dev.poll(PollInput::Frame(&nack), 20);
    assert_eq!(out2.frames.len(), 1, "retransmit produces one frame");
    assert_eq!(out2.frames[0].as_slice(), resp.as_slice(), "retransmit is byte-identical");
}

/// With security mode enabled, a plain (non-secure) property read is
/// refused — §9.1.2.4 footnote a: application parameters shall not be
/// accessible in plain while Security Mode is enabled.
#[test]
fn plain_access_is_refused_when_security_mode_is_on() {
    let mut dev = data_secure_device();

    // Enable security mode through the function property.
    sec_connect(&mut dev);
    let ip: [u8; 3] = [0x00, 0x10, 51]; // instance=1, PID=51 (SECURITY_MODE)
    let fp_payload = vec![0x00, 0x11, ip[0], ip[1], ip[2], 0x00, 0x00, 0x01];
    sec_exchange(&mut dev, ApciCode::FunctionPropertyExtCommand, &fp_payload, 0, 10);
    assert!(dev.security_state().security.security_mode_enabled(), "mode is now on");

    // A plain property read against the Device Object should now fail.
    // The device is still connected, so send a numbered read.
    let req = data_frame::<EXTENDED_FRAME>(
        0x00,
        CLIENT,
        DUT.0,
        false,
        Tpci::DataConnected(1),
        ApciCode::PropertyValueRead,
        0,
        &[0x00, 11u8, 0x10, 0x01],
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&req)), 20);
    // The regular property service renders denial as its standard negative
    // response (element count zero); it must not expose the value.
    assert_eq!(out.frames.len(), 2, "ACK plus negative property response");
    let response = normalize::<EXTENDED_FRAME>(&out.frames[1]).expect("well-formed");
    let response = FrameView::parse(&response).expect("parsable");
    assert_eq!(response.payload()[2] >> 4, 0, "plain read returns no elements");
}

fn secure_group_frame(
    destination: GroupAddress,
    apci: ApciCode,
    small6: u8,
    key: &[u8; 16],
    sequence: &[u8; 6],
    confidentiality: bool,
) -> Vec<u8> {
    let plain: FrameBuf<EXTENDED_FRAME> =
        data_frame(0x0C, CLIENT, destination.0, true, Tpci::DataGroup, apci, small6, &[]);
    let plain_len = plain.len();
    let scf = if confidentiality { 0x10 } else { 0x00 };
    let mut frame = plain.to_vec();
    frame.resize(plain_len + secure::OVERHEAD, 0);
    let layout = secure::wrap_plaintext(&mut frame, plain_len, scf, sequence).expect("secure group frame fits");
    let context =
        secure::SecureApduRef::parse(&frame).expect("secure group frame").ccm_context(u16::from_be_bytes(CLIENT.0));
    let mac = if confidentiality {
        ccm::encrypt_and_mac(key, &context, scf, &mut frame[layout.payload_start..layout.payload_end])
    } else {
        ccm::compute_mac_auth_only(key, &context, scf, &frame[layout.payload_start..layout.payload_end])
    };
    frame[layout.mac_start..layout.mac_start + secure::MAC_LEN].copy_from_slice(&mac);
    to_wire::<EXTENDED_FRAME>(&frame).to_vec()
}

fn configure_secure_group(dev: &mut SecureDev, asap: u8, group_index: u16, key: [u8; 16], flags: u8) {
    let state = dev.security_state_mut();
    state.security.set_load_state(LoadState::Loaded);
    let mut key_row = [0u8; 18];
    key_row[..2].copy_from_slice(&group_index.to_be_bytes());
    key_row[2..].copy_from_slice(&key);
    state.security.grp_keys().borrow_mut().write_elements(group_index, &key_row).expect("group key row fits");
    state.security.go_flags().borrow_mut().write_elements(u16::from(asap) + 1, &[flags]).expect("GO flag row fits");
    state.seq.siat_write_entry(0, u16::from_be_bytes(CLIENT.0), [0; 6]).expect("SIAT entry fits");
}

#[test]
fn a_group_read_responds_through_the_rt2_sending_association() {
    let mut dev = device();
    dev.write_value(1, &[1]);
    let receive_only = GroupAddress::from_three_level(1, 0, 3);
    let request =
        data_frame::<MAX_FRAME>(0x0C, CLIENT, receive_only.0, true, Tpci::DataGroup, ApciCode::GroupValueRead, 0, &[]);

    let out = dev.poll(PollInput::Frame(&to_wire::<MAX_FRAME>(&request)), 10);
    assert_eq!(out.frames.len(), 1);
    let response = canonical(&out.frames[0]);
    let response = FrameView::parse(&response).expect("group response");
    assert_eq!(response.dest_group(), GroupAddress::from_three_level(1, 0, 2));
    assert_eq!(response.apci(), Some(ApciCode::GroupValueResponse.wire10_base() | 1));
}

#[test]
fn a_secure_group_read_uses_the_sending_associations_key() {
    let mut dev = data_secure_device();
    let incoming_key = [0x33; 16];
    let outgoing_key = [0x22; 16];
    configure_secure_group(&mut dev, 1, 3, incoming_key, 0x01);

    let mut key_rows = [0u8; 36];
    key_rows[..2].copy_from_slice(&2u16.to_be_bytes());
    key_rows[2..18].copy_from_slice(&outgoing_key);
    key_rows[18..20].copy_from_slice(&3u16.to_be_bytes());
    key_rows[20..].copy_from_slice(&incoming_key);
    let binding = dev.security_state().security.grp_keys();
    let mut keys = binding.borrow_mut();
    keys.clear();
    keys.write_entries(0, &key_rows).expect("two sorted group-key rows fit");
    drop(keys);

    dev.write_value(1, &[1]);
    let request = secure_group_frame(
        GroupAddress::from_three_level(1, 0, 3),
        ApciCode::GroupValueRead,
        0,
        &incoming_key,
        &[0, 0, 0, 0, 0, 1],
        false,
    );
    let out = dev.poll(PollInput::Frame(&request), 10);
    assert_eq!(out.frames.len(), 1);

    let response = unwrap_secure_response(&out.frames[0], &outgoing_key);
    let response = FrameView::parse(&response).expect("secure group response");
    assert_eq!(response.dest_group(), GroupAddress::from_three_level(1, 0, 2));
    assert_eq!(response.apci(), Some(ApciCode::GroupValueResponse.wire10_base() | 1));
}

#[test]
fn bench_pid61_trace_pins_zero_based_asap_mapping() {
    // `BCU2_app_sec_prog.log` writes the bench device's 71 PID 61 elements in
    // chunks 18/18/18/17 at starts 1/19/37/55. Only wire ASAP 0 is A+C; the
    // remaining slots are plain. Keeping this fixture independent of our
    // four-object DUT catches an accidental one-based shift in either table
    // addressing or the ASAP-to-slot mapping.
    const TRACE_FLAGS: [u8; 71] = {
        let mut flags = [0; 71];
        flags[0] = 0x03;
        flags
    };

    let mut table = SecurityTable::<71, 1>::new();
    table.write_elements(1, &TRACE_FLAGS[..18]).expect("first trace chunk fits");
    table.write_elements(19, &TRACE_FLAGS[18..36]).expect("second trace chunk fits");
    table.write_elements(37, &TRACE_FLAGS[36..54]).expect("third trace chunk fits");
    table.write_elements(55, &TRACE_FLAGS[54..]).expect("final trace chunk fits");

    assert_eq!(table.count(), 71);
    for (asap, expected) in TRACE_FLAGS.into_iter().enumerate() {
        assert_eq!(table.get(asap as u16).map(|entry| entry[0]), Some(expected), "wire ASAP {asap}");
    }
}

#[test]
fn group_security_is_an_exact_pre_mutation_gate() {
    let mut dev = data_secure_device();
    let group = GroupAddress::from_three_level(1, 0, 1);
    let key = [0x33; 16];
    configure_secure_group(&mut dev, 0, 1, key, 0x03);

    let plain =
        data_frame::<EXTENDED_FRAME>(0x0C, CLIENT, group.0, true, Tpci::DataGroup, ApciCode::GroupValueWrite, 1, &[]);
    dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&plain)), 10);
    let mut value = [0u8; 1];
    dev.read_value(0, &mut value);
    assert_eq!(value[0], 0, "plain telegram cannot mutate an A+C object");

    let auth_only = secure_group_frame(group, ApciCode::GroupValueWrite, 1, &key, &[0, 0, 0, 0, 0, 1], false);
    dev.poll(PollInput::Frame(&auth_only), 20);
    dev.read_value(0, &mut value);
    assert_eq!(value[0], 0, "auth-only is not treated as at-least secure enough");

    let auth_conf = secure_group_frame(group, ApciCode::GroupValueWrite, 1, &key, &[0, 0, 0, 0, 0, 2], true);
    dev.poll(PollInput::Frame(&auth_conf), 30);
    dev.read_value(0, &mut value);
    assert_eq!(value[0], 1, "exact A+C protection admits the write");
}

#[test]
fn an_unprovisioned_secure_group_sender_is_silently_dropped() {
    let mut dev = data_secure_device();
    let group = GroupAddress::from_three_level(1, 0, 1);
    let key = [0x33; 16];
    configure_secure_group(&mut dev, 0, 1, key, 0x03);

    dev.security_state_mut().seq.siat_clear().expect("RAM SIAT clears");

    // Missing SIAT membership must win over an invalid zero sequence.
    let frame = secure_group_frame(group, ApciCode::GroupValueWrite, 1, &key, &[0; 6], true);
    let output = dev.poll(PollInput::Frame(&frame), 10);

    let mut value = [0u8; 1];
    dev.read_value(0, &mut value);

    assert!(output.frames.is_empty(), "the group frame is discarded");
    assert_eq!(value[0], 0, "the discarded frame cannot mutate the object");
    assert_eq!(dev.security_state().security.failures_log().borrow().counters(), &[0; 4]);
    assert_eq!(dev.security_state().security.security_report(), 0);
}

#[test]
fn group_security_logging_distinguishes_missing_keys_from_forbidden_tool_access() {
    let key = [0x33; 16];
    for (provisioned, tool_access, expected_access_errors) in [(false, false, 0), (false, true, 0), (true, true, 1)] {
        let mut dev = data_secure_device();
        configure_secure_group(&mut dev, 0, 1, key, 0x03);
        if !provisioned {
            dev.security_state().security.grp_keys().borrow_mut().clear();
        }
        // Secure-link selection and forbidden tool access precede the zero
        // sequence check as well as MAC verification.
        let request = secure_group_frame(GAS[0], ApciCode::GroupValueWrite, 1, &key, &[0; 6], true);
        let mut frame = normalize::<EXTENDED_FRAME>(&request).expect("group frame").to_vec();
        if tool_access {
            // The configured-group access check precedes MAC verification;
            // even this now-invalid MAC must not turn it into a crypto error.
            frame[secure::SCF] |= 0x80;
        }
        let wire = to_wire::<EXTENDED_FRAME>(&frame);
        assert!(dev.poll(PollInput::Frame(&wire), 10).frames.is_empty());
        let state = &dev.security_state().security;
        let log = state.failures_log().borrow();
        assert_eq!(log.counters(), &[0, 0, 0, expected_access_errors]);
        assert_eq!(log.get_by_index(0).map(|entry| entry.failure_type), (expected_access_errors != 0).then_some(4));
        assert_eq!(state.security_report(), expected_access_errors as u8);
    }
}

#[test]
fn required_secure_group_transmits_once_or_reports_an_error() {
    let mut dev = data_secure_device();
    let key = [0x44; 16];
    configure_secure_group(&mut dev, 1, 2, key, 0x03);
    dev.write_value(1, &[1]);
    dev.set_transmit_request(1);
    let out = dev.poll(PollInput::Timer, 10);
    assert_eq!(out.frames.len(), 1);
    let plaintext = unwrap_secure_response(&out.frames[0], &key);
    let view = FrameView::parse(&plaintext).expect("decrypted group write");
    assert_eq!(view.dest_group(), GroupAddress::from_three_level(1, 0, 2));
    assert_eq!(view.apci(), Some(ApciCode::GroupValueWrite.wire10_base() | 1));

    let mut missing_key = data_secure_device();
    missing_key.security_state().security.go_flags().borrow_mut().write_elements(2, &[0x03]).expect("flag fits");
    missing_key.set_transmit_request(1);
    let out = missing_key.poll(PollInput::Timer, 10);
    assert!(out.frames.is_empty(), "required security never falls back to plaintext");
    assert_eq!(
        zweidraehte_microdevice::co_flags::tx_state(missing_key.object_flags(1)),
        zweidraehte_microdevice::co_flags::TX_IDLE_ERROR,
    );
}

#[test]
fn receiving_sequence_persistence_precedes_property_side_effects() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    dev.security_state_mut().seq.fail_tool_save = true;
    let new_key = [0x77; 16];
    let request = secure_tool_frame(
        ApciCode::PropertyExtValueWriteCon,
        0,
        &ext_payload(SECURITY_IO, 1, 56, 1, 1, &new_key),
        &FDSK,
        &[0, 0, 0, 0, 0, 1],
        0,
    );
    let out = dev.poll(PollInput::Frame(&request), 10);
    assert_eq!(out.frames.len(), 1, "the outer frame is acknowledged, then dropped");
    assert_eq!(dev.security_state().security.tool_key(), FDSK, "the write was never dispatched");
}

#[test]
fn failed_response_protection_does_not_wedge_the_transport() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    let payload = ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]);

    dev.security_state_mut().seq.fail_sending_load = true;
    let first = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0, 0, 0, 0, 0, 1], 0);
    let out = dev.poll(PollInput::Frame(&first), 10);
    assert_eq!(out.frames.len(), 1, "the accepted request gets T_ACK, but no unprotected response");

    dev.security_state_mut().seq.fail_sending_load = false;
    let second = secure_tool_frame(ApciCode::PropertyExtValueRead, 0, &payload, &FDSK, &[0, 0, 0, 0, 0, 2], 1);
    let out = dev.poll(PollInput::Frame(&second), 20);
    assert_eq!(out.frames.len(), 2, "the failed wrap left the connection ready for the next request");
    let response = unwrap_secure_response(&out.frames[1], &FDSK);
    assert_eq!(FrameView::parse(&response).expect("response").tpci(), Some(Tpci::DataConnected(0)));
}

#[test]
fn a_request_without_a_reply_cannot_secure_the_next_plain_response() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);
    let secure_unconfirmed = secure_tool_frame(
        ApciCode::PropertyExtValueWriteUnCon,
        0,
        &ext_payload(SECURITY_IO, 1, 58, 1, 1, &[1]),
        &FDSK,
        &[0, 0, 0, 0, 0, 1],
        0,
    );
    let out = dev.poll(PollInput::Frame(&secure_unconfirmed), 10);
    assert_eq!(out.frames.len(), 1, "unconfirmed write only draws a TL ACK");

    let plain = data_frame::<EXTENDED_FRAME>(
        0,
        CLIENT,
        DUT.0,
        false,
        Tpci::DataConnected(1),
        ApciCode::PropertyExtValueRead,
        0,
        &ext_payload(SECURITY_IO, 1, 1, 1, 1, &[]),
    );
    let out = dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&plain)), 20);
    assert_eq!(out.frames.len(), 2);
    let response = normalize::<EXTENDED_FRAME>(&out.frames[1]).expect("plain response");
    assert_ne!(
        ApciCode::from_wire10((((response[6] & 0x03) as u16) << 8) | u16::from(response[7])),
        ApciCode::SecureService,
        "security context does not leak across requests",
    );
}

fn secure_broadcast_tool_frame(apci: ApciCode, payload: &[u8], key: &[u8; 16], sequence: &[u8; 6]) -> Vec<u8> {
    secure_broadcast_tool_frame_with_confidentiality(apci, payload, key, sequence, true)
}

fn secure_broadcast_tool_frame_with_confidentiality(
    apci: ApciCode,
    payload: &[u8],
    key: &[u8; 16],
    sequence: &[u8; 6],
    confidentiality: bool,
) -> Vec<u8> {
    let plain: FrameBuf<EXTENDED_FRAME> = data_frame(0, CLIENT, [0, 0], true, Tpci::DataBroadcast, apci, 0, payload);
    let plain_len = plain.len();
    let scf = 0x88 | if confidentiality { 0x10 } else { 0x00 }; // Tool, System Broadcast, S-A_Data.
    let mut frame = plain.to_vec();
    frame.resize(plain_len + secure::OVERHEAD, 0);
    let layout = secure::wrap_plaintext(&mut frame, plain_len, scf, sequence).expect("secure broadcast fits");
    let context =
        secure::SecureApduRef::parse(&frame).expect("secure broadcast").ccm_context(u16::from_be_bytes(CLIENT.0));
    let mac = if confidentiality {
        ccm::encrypt_and_mac(key, &context, scf, &mut frame[layout.payload_start..layout.payload_end])
    } else {
        ccm::compute_mac_auth_only(key, &context, scf, &frame[layout.payload_start..layout.payload_end])
    };
    frame[layout.mac_start..layout.mac_start + secure::MAC_LEN].copy_from_slice(&mac);
    to_wire::<EXTENDED_FRAME>(&frame).to_vec()
}

#[test]
fn individual_address_broadcasts_follow_the_service_access_policy() {
    let mut dev = data_secure_device();
    dev.set_programming_mode(true);
    dev.security_state().security.set_security_mode_enabled(true);
    let new_ia = IndividualAddress::new(2, 3, 4);

    let plain = data_frame::<EXTENDED_FRAME>(
        0,
        CLIENT,
        [0, 0],
        true,
        Tpci::DataBroadcast,
        ApciCode::IndividualAddressWrite,
        0,
        new_ia.as_bytes(),
    );
    dev.poll(PollInput::Frame(&to_wire::<EXTENDED_FRAME>(&plain)), 1);
    assert_eq!(dev.individual_address(), DUT, "3FF/00C denies a plain write while Security Mode is on");

    let auth_only = secure_broadcast_tool_frame_with_confidentiality(
        ApciCode::IndividualAddressWrite,
        new_ia.as_bytes(),
        &FDSK,
        &[0, 0, 0, 0, 0, 2],
        false,
    );
    dev.poll(PollInput::Frame(&auth_only), 2);
    assert_eq!(dev.individual_address(), DUT, "3FF/00C denies authentication without confidentiality");

    let protected =
        secure_broadcast_tool_frame(ApciCode::IndividualAddressWrite, new_ia.as_bytes(), &FDSK, &[0, 0, 0, 0, 0, 3]);
    dev.poll(PollInput::Frame(&protected), 3);
    assert_eq!(dev.individual_address(), new_ia, "Tool A+C may write while programming mode is active");

    let read = secure_broadcast_tool_frame(ApciCode::IndividualAddressRead, &[], &FDSK, &[0, 0, 0, 0, 0, 4]);
    let out = dev.poll(PollInput::Frame(&read), 4);
    assert_eq!(out.frames.len(), 1);
    let response = unwrap_secure_response_from(&out.frames[0], &FDSK, new_ia);
    let response = FrameView::parse(&response).expect("decrypted IA response");
    assert_eq!(response.apci(), Some(ApciCode::IndividualAddressResponse.wire10_base()));
}

#[test]
fn secure_broadcast_can_assign_the_matching_serial_number() {
    let mut dev = data_secure_device();
    let serial = stub_identity().serial_number;
    let new_ia = IndividualAddress::new(2, 3, 4);
    let mut payload = serial.to_vec();
    payload.extend_from_slice(new_ia.as_bytes());
    payload.extend_from_slice(&[0; 4]);
    let request =
        secure_broadcast_tool_frame(ApciCode::IndividualAddressSerialNumberWrite, &payload, &FDSK, &[0, 0, 0, 0, 0, 1]);
    let out = dev.poll(PollInput::Frame(&request), 10);
    assert!(out.frames.is_empty());
    assert_eq!(dev.individual_address(), new_ia);

    let read =
        secure_broadcast_tool_frame(ApciCode::IndividualAddressSerialNumberRead, &serial, &FDSK, &[0, 0, 0, 0, 0, 2]);
    let out = dev.poll(PollInput::Frame(&read), 20);
    assert_eq!(out.frames.len(), 1, "the secure read gets one secure broadcast response");
    let response = unwrap_secure_response_from(&out.frames[0], &FDSK, new_ia);
    let response = FrameView::parse(&response).expect("decrypted serial response");
    assert_eq!(response.source, new_ia);
    assert_eq!(response.dest_raw, [0, 0]);
    assert_eq!(response.apci(), Some(ApciCode::IndividualAddressSerialNumberResponse.wire10_base()));
    assert_eq!(&response.payload()[..6], &serial);
    assert_eq!(&response.payload()[6..], &[0; 4]);
}

fn sync_request(serial_number: [u8; 6], sequence: [u8; 6], challenge: [u8; 6]) -> Vec<u8> {
    sync_request_with_access(serial_number, sequence, challenge, true)
}

fn sync_request_with_access(
    serial_number: [u8; 6],
    sequence: [u8; 6],
    challenge: [u8; 6],
    tool_access: bool,
) -> Vec<u8> {
    let scf = if tool_access { 0x9A } else { 0x1A }; // A+C, System Broadcast, S-A_Sync_Req.
    let mut frame = [0u8; secure::sync::FRAME_LEN];
    let mac_offset = secure::build_sync_request(
        &mut frame,
        TP1_STD_CTRL_BASE,
        u16::from_be_bytes(CLIENT.0),
        0,
        0xE0,
        Tpci::DataBroadcast.octet(),
        scf,
        &sequence,
        &serial_number,
        &challenge,
    );
    let context = secure::SyncReqRef::parse(&frame).expect("sync request").ccm_context();
    let mac = ccm::encrypt_and_mac_sync_req(
        &FDSK,
        &context,
        scf,
        &serial_number,
        &mut frame[secure::sync::CHALLENGE..secure::sync::CHALLENGE + 6],
    );
    frame[mac_offset..mac_offset + secure::MAC_LEN].copy_from_slice(&mac);
    to_wire::<EXTENDED_FRAME>(&frame).to_vec()
}

fn connected_sync_request(sequence: [u8; 6], challenge: [u8; 6], tl_seq: u8) -> Vec<u8> {
    let scf = 0x92; // Tool + A+C, S-A_Sync_Req without SBC.
    let mut frame = [0u8; secure::sync::FRAME_LEN];
    let mac_offset = secure::build_sync_request(
        &mut frame,
        TP1_STD_CTRL_BASE,
        u16::from_be_bytes(CLIENT.0),
        u16::from_be_bytes(DUT.0),
        NPCI_HOP_COUNT_6,
        Tpci::DataConnected(tl_seq).octet(),
        scf,
        &sequence,
        &[0; 6],
        &challenge,
    );
    let context = secure::SyncReqRef::parse(&frame).expect("sync request").ccm_context();
    let mac = ccm::encrypt_and_mac_sync_req(
        &FDSK,
        &context,
        scf,
        &[0; 6],
        &mut frame[secure::sync::CHALLENGE..secure::sync::CHALLENGE + 6],
    );
    frame[mac_offset..mac_offset + secure::MAC_LEN].copy_from_slice(&mac);
    to_wire::<EXTENDED_FRAME>(&frame).to_vec()
}

#[test]
fn non_tool_sync_is_dropped() {
    let mut dev = data_secure_device();
    let request =
        sync_request_with_access(stub_identity().serial_number, [0, 0, 0, 0, 0, 1], [1, 2, 3, 4, 5, 6], false);

    assert!(dev.poll(PollInput::Frame(&request), 10).frames.is_empty());
}

#[test]
fn security_diagnostics_count_malformed_frames_and_retain_sender_sequences() {
    let sequence = [1, 2, 3, 4, 5, 6];
    let request = sync_request(stub_identity().serial_number, sequence, [6, 5, 4, 3, 2, 1]);
    let request = normalize::<EXTENDED_FRAME>(&request).expect("sync request").to_vec();
    let mut overlong = request.clone();
    overlong.push(0);
    let mut bad_mac = request.clone();
    *bad_mac.last_mut().expect("sync MAC") ^= 1;

    for frame in [&request[..15], &request[..30], &overlong, &bad_mac] {
        let mut dev = data_secure_device();
        let wire = to_wire::<EXTENDED_FRAME>(frame);
        assert!(dev.poll(PollInput::Frame(&wire), 10).frames.is_empty());

        let log = dev.security_state().security.failures_log().borrow();
        assert_eq!(log.counters(), &[0, 0, 1, 0], "length {}", frame.len());
        let entry = log.get_by_index(0).expect("cryptographic failure is recorded");
        assert_eq!(entry.source_addr, u16::from_be_bytes(CLIENT.0));
        assert_eq!(entry.failure_type, 3);
        assert_eq!(&entry.frame_fragment[3..], &sequence, "record the sender's sequence");
    }
}

#[test]
fn invalid_scf_does_not_create_a_failure_or_emit_a_security_report() {
    let mut dev = data_secure_device();
    dev.security_state().security.set_security_report_enabled(true);
    let request = sync_request(stub_identity().serial_number, [1; 6], [2; 6]);
    let mut frame = normalize::<EXTENDED_FRAME>(&request).expect("sync request").to_vec();
    frame[secure::SCF] |= 0x40; // Reserved bit: ignore before checking the MAC.
    let wire = to_wire::<EXTENDED_FRAME>(&frame);
    assert!(dev.poll(PollInput::Frame(&wire), 10).frames.is_empty());
    let state = &dev.security_state().security;
    assert_eq!(state.security_report(), 0);
    assert!(state.failures_log().borrow().get_by_index(0).is_none());
}

#[test]
fn overlong_sync_request_cannot_change_sequences_or_consume_the_rate_limit() {
    let mut dev = data_secure_device();
    let request = sync_request(stub_identity().serial_number, [0, 0, 0, 0, 0, 5], [1, 2, 3, 4, 5, 6]);
    let mut overlong = normalize::<EXTENDED_FRAME>(&request).expect("sync request").to_vec();

    // Repeating the genuine MAC defeats a parser that takes the final four
    // bytes without rejecting the gap after the fixed-size challenge.
    let mac = secure::SyncReqRef::parse(&overlong).expect("sync request").mac();
    overlong.extend_from_slice(&mac);
    let overlong = to_wire::<EXTENDED_FRAME>(&overlong);
    let before = dev.security_state().seq.tool;
    assert!(dev.poll(PollInput::Frame(&overlong), 10).frames.is_empty(), "overlong request is dropped");
    assert_eq!(dev.security_state().seq.tool, before, "malformed request must not raise the replay floor");

    assert_eq!(dev.poll(PollInput::Frame(&request), 20).frames.len(), 1, "valid request can still synchronize");
    assert_eq!(dev.security_state().seq.tool, Some([0, 0, 0, 0, 0, 4]));
}

#[test]
fn unsupported_formats_cannot_change_sequences_or_consume_the_sync_rate_limit() {
    let mut dev = data_secure_device();
    let challenge = [1, 2, 3, 4, 5, 6];
    let sequence = [0, 0, 0, 0, 0, 5];
    let request = sync_request(stub_identity().serial_number, sequence, challenge);
    let canonical = normalize::<EXTENDED_FRAME>(&request).expect("ordinary sync request");
    let before = dev.security_state().seq.tool;

    for eff in 1..16 {
        let mut frame = canonical.to_vec();
        frame[5] |= eff;
        // Authenticate the unsupported format correctly: rejection must come
        // from frame-format handling, not a fortuitous MAC mismatch.
        let context = ccm::CcmContext {
            seq_nr: sequence,
            src: u16::from_be_bytes(CLIENT.0),
            dst: u16::from_be_bytes([frame[3], frame[4]]),
            addr_type: 0x80 | eff,
            tpci_apci: 0x03F1,
        };
        let mut encrypted = challenge;
        let mac =
            ccm::encrypt_and_mac_sync_req(&FDSK, &context, frame[8], &stub_identity().serial_number, &mut encrypted);
        frame[21..27].copy_from_slice(&encrypted);
        frame[27..31].copy_from_slice(&mac);
        let wire = to_wire::<EXTENDED_FRAME>(&frame);
        assert!(dev.poll(PollInput::Frame(&wire), 10).frames.is_empty());
        assert_eq!(dev.security_state().seq.tool, before);
        assert!(dev.security_state().security.failures_log().borrow().get_by_index(0).is_none());
    }
    assert_eq!(dev.poll(PollInput::Frame(&request), 10).frames.len(), 1, "valid sync still works immediately");
}

#[test]
fn broadcast_sync_reconciles_sequences_and_is_rate_limited() {
    let mut dev = data_secure_device();
    let challenge = [1, 2, 3, 4, 5, 6];
    let request = sync_request(stub_identity().serial_number, [0, 0, 0, 0, 0, 5], challenge);
    let out = dev.poll(PollInput::Frame(&request), 10);
    assert_eq!(out.frames.len(), 1, "sync response is connectionless");
    assert_eq!(dev.security_state().seq.tool, Some([0, 0, 0, 0, 0, 4]));

    let response = normalize::<EXTENDED_FRAME>(&out.frames[0]).expect("sync response");
    let sync = secure::SyncResRef::parse(&response).expect("sync response");
    let xor = sync.challenge_xor_random();
    let mut random = [0u8; 6];
    for i in 0..6 {
        random[i] = challenge[i] ^ xor[i];
    }
    assert_eq!(random, [0xA5; 6], "entropy comes from MicroSecurityResources");
    let mut payload = sync.payload_enc();
    let mac = sync.mac();
    let scf = sync.scf_byte();
    ccm::verify_and_decrypt_sync_res(
        &FDSK,
        &random,
        sync.src(),
        sync.dst(),
        sync.ctrl2_field().ccm_at(),
        sync.tpci_apci(),
        scf,
        &mut payload,
        &mac,
    )
    .expect("sync response authenticates");
    assert_eq!(&payload[..6], &DEFAULT_SENDING);
    assert_eq!(&payload[6..], &[0, 0, 0, 0, 0, 5]);

    let second = sync_request(stub_identity().serial_number, [0, 0, 0, 0, 0, 6], challenge);
    assert!(dev.poll(PollInput::Frame(&second), 20).frames.is_empty(), "one-second rate limit");
    assert_eq!(dev.poll(PollInput::Frame(&second), 1_011).frames.len(), 1, "accepted after the window");
}

#[test]
fn connected_sync_uses_the_devices_transport_sequence_and_retransmit_slot() {
    let mut dev = data_secure_device();
    sec_connect(&mut dev);

    // Advance only the request direction. ETS can legitimately send a sync
    // after an unconfirmed request, so the two TL sequence numbers need not
    // match even though ordinary request/response traffic keeps them aligned.
    let unconfirmed = secure_tool_frame(
        ApciCode::PropertyExtValueWriteUnCon,
        0,
        &ext_payload(SECURITY_IO, 1, 58, 1, 1, &[1]),
        &FDSK,
        &[0, 0, 0, 0, 0, 1],
        0,
    );
    assert_eq!(dev.poll(PollInput::Frame(&unconfirmed), 10).frames.len(), 1, "unconfirmed request gets only T_ACK");

    let challenge = [1, 2, 3, 4, 5, 6];
    let request = connected_sync_request([0, 0, 0, 0, 0, 5], challenge, 1);
    let out = dev.poll(PollInput::Frame(&request), 20);
    assert_eq!(out.frames.len(), 2, "connected sync gets T_ACK and S-A_Sync_Res");

    let response = normalize::<EXTENDED_FRAME>(&out.frames[1]).expect("sync response");
    let view = FrameView::parse(&response).expect("sync response frame");
    assert_eq!(view.tpci(), Some(Tpci::DataConnected(0)), "the response uses the device's independent TL sequence");
    let sync = secure::SyncResRef::parse(&response).expect("sync response");
    let xor = sync.challenge_xor_random();
    let mut random = [0u8; 6];
    for i in 0..6 {
        random[i] = challenge[i] ^ xor[i];
    }
    let mut payload = sync.payload_enc();
    ccm::verify_and_decrypt_sync_res(
        &FDSK,
        &random,
        sync.src(),
        sync.dst(),
        sync.ctrl2_field().ccm_at(),
        sync.tpci_apci(),
        sync.scf_byte(),
        &mut payload,
        &sync.mac(),
    )
    .expect("connected sync response authenticates");
    assert_eq!(&payload[..6], &DEFAULT_SENDING);
    assert_eq!(&payload[6..], &[0, 0, 0, 0, 0, 5]);

    let nack =
        [TP1_STD_CTRL_BASE, CLIENT.0[0], CLIENT.0[1], DUT.0[0], DUT.0[1], NPCI_HOP_COUNT_6, Tpci::Nack(0).octet()];
    let retransmit = dev.poll(PollInput::Frame(&nack), 21);
    assert_eq!(retransmit.frames.len(), 1);
    assert_eq!(retransmit.frames[0], out.frames[1], "the TL retains the protected sync response");
}

#[test]
#[cfg(feature = "std")]
fn secure_snapshot_round_trip_preserves_config_and_sequences_without_debugging_keys() {
    use zweidraehte_microdevice::snapshot::SecureMicroSnapshot;

    let mut dev = data_secure_device();
    dev.security_state().security.set_tool_key([0x66; 16]);
    dev.security_state_mut().seq.sending = Some([0, 0, 0, 0, 4, 2]);
    let snapshot = SecureMicroSnapshot::capture(&dev);
    let debug = format!("{snapshot:?}");
    assert!(!debug.contains("102, 102"), "Tool Key bytes are redacted");
    assert!(!debug.contains("17, 17"), "FDSK bytes are redacted");
    let bytes = postcard::to_allocvec(&snapshot).expect("serializes");
    let restored_snapshot: SecureMicroSnapshot<RamSeqStore, 8, 4> = postcard::from_bytes(&bytes).expect("deserializes");
    let restored: SecureDev = restored_snapshot.restore(stub_identity());
    assert_eq!(restored.security_state().security.tool_key(), [0x66; 16]);
    assert_eq!(restored.security_state().seq.sending, Some([0, 0, 0, 0, 4, 2]));
}

// ── NM_Read_SerialNumber_By_ProgrammingMode (03/05/02 §2.20.1.4) ─────

/// ETS's programming-mode scan exactly as the conformance suite sends it:
/// system-broadcast control byte, Device Object, PID_SERIAL_NUMBER and the
/// single test_info octet 01h, as TP1 wire bytes without the checksum.
const SERIAL_SCAN: [u8; 13] = [0xAC, 0x00, 0x01, 0x00, 0x00, 0xE6, 0x01, 0xC8, 0x00, 0x00, 0x00, 0xB0, 0x01];

/// The wait `data_secure_device` picks for a scan received at `now_ms`.
fn scan_wait_ms(now_ms: u32) -> u32 {
    use zweidraehte_proto::messages::apdu::system_network_parameter::programming_mode_scan_wait_ms;

    programming_mode_scan_wait_ms(&stub_identity().serial_number, now_ms)
}

/// The answer follows a random wait of 0–1 s instead of the request, so
/// several devices in programming mode do not answer at once.
#[test]
fn the_serial_number_scan_is_answered_after_its_random_wait() {
    const RECEIVED_MS: u32 = 1_000;
    let mut dev = data_secure_device();
    dev.set_programming_mode(true);
    let due_ms = RECEIVED_MS + scan_wait_ms(RECEIVED_MS);

    assert!(dev.poll(PollInput::Frame(&SERIAL_SCAN), RECEIVED_MS).frames.is_empty(), "nothing answers at once");
    if due_ms > RECEIVED_MS {
        assert!(dev.poll(PollInput::Timer, due_ms - 1).frames.is_empty(), "nothing answers early");
    }

    let out = dev.poll(PollInput::Timer, due_ms);
    assert_eq!(out.frames.len(), 1);
    let mut expected = vec![0x01, 0xC9, 0x00, 0x00, 0x00, 0xB0, 0x01];
    expected.extend_from_slice(&stub_identity().serial_number);
    assert_eq!(apdu(&out.frames[0]), expected.as_slice());

    assert!(dev.poll(PollInput::Timer, due_ms + 1).frames.is_empty(), "the answer is sent once");
}

/// A repeated scan during the wait keeps the first schedule: one answer.
#[test]
fn a_repeated_scan_during_the_wait_is_answered_once() {
    let mut dev = data_secure_device();
    dev.set_programming_mode(true);
    let due_ms = 1_000 + scan_wait_ms(1_000);

    dev.poll(PollInput::Frame(&SERIAL_SCAN), 1_000);
    dev.poll(PollInput::Frame(&SERIAL_SCAN), due_ms);

    let answers =
        dev.poll(PollInput::Timer, due_ms).frames.len() + dev.poll(PollInput::Timer, due_ms + 1_000).frames.len();
    assert_eq!(answers, 1);
}

/// "The MaS shall only reply … if its Programming Mode is active": a
/// device taken out of it during the wait stays silent.
#[test]
fn leaving_programming_mode_during_the_wait_drops_the_answer() {
    let mut dev = data_secure_device();
    dev.set_programming_mode(true);

    dev.poll(PollInput::Frame(&SERIAL_SCAN), 1_000);
    dev.set_programming_mode(false);

    assert!(dev.poll(PollInput::Timer, 2_000).frames.is_empty());
}

/// The procedure's test_info "shall consist of a single octet operand
/// 01h"; a request with more is one this device does not support, and
/// §2.20.1.2 says to ignore it.
#[test]
fn a_scan_with_extra_test_info_is_ignored() {
    let mut dev = data_secure_device();
    dev.set_programming_mode(true);
    let mut extended = SERIAL_SCAN.to_vec();
    extended[5] += 1; // one more APDU octet in the length field
    extended.push(0x00);

    dev.poll(PollInput::Frame(&extended), 1_000);

    assert!(dev.poll(PollInput::Timer, 2_000).frames.is_empty());
}
