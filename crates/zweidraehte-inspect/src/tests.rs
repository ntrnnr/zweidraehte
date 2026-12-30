//! Looks into an assumed device that answers as real ones do, the unfriendly
//! ways included.

use std::future::Future;
use std::ops::ControlFlow;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use zweidraehte_download::access::{AccessErrorKind, Credential};
use zweidraehte_download::build::{RowContent, TableKind};
use zweidraehte_download::profile::DeviceProfile;
use zweidraehte_ets_files::MasterData;
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::restart::EraseCode;

use crate::fixture::{
    Assumed, AssumedBus, FUNCTION, GENERIC_16, Held, UNSIGNED_INT, device_object, families, held, object, table,
};
use crate::search::merge_programming_mode;
use crate::{
    AccessKey, AnalogMeaning, AnalogReading, Findings, InProgrammingMode, Inspector, MemoryService, Presence, Reading,
    ScanEnd, Snapshot,
};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut context = Context::from_waker(Waker::noop());

    match pin!(future).poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => unreachable!("the assumed device answers at once"),
    }
}

fn go_on(_: &Snapshot) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn scan(device: &mut Assumed, snapshot: &mut Snapshot) -> ScanEnd {
    block_on(async {
        let mut inspector = Inspector::open(device, Credential::Plain).await.expect("the device is there");

        inspector.scan(snapshot, go_on).await
    })
}

/// Read what a scan found.
fn read_all(device: &mut Assumed, snapshot: &mut Snapshot) -> ScanEnd {
    let numbers = listed(snapshot).into_iter().zip(0..);
    let all: Vec<_> = numbers.flat_map(|(ids, object)| ids.into_iter().map(move |id| (object, id))).collect();

    block_on(async {
        let mut inspector = Inspector::open(device, Credential::Plain).await.expect("the device is there");

        inspector.read_properties(snapshot, &all, go_on).await.expect("they are all in the snapshot")
    })
}

/// The numbers of the properties of each object.
fn listed(snapshot: &Snapshot) -> Vec<Vec<u16>> {
    let numbers = |object: &crate::Object| object.properties.iter().map(|it| it.description.property_id).collect();

    snapshot.objects.iter().map(numbers).collect()
}

fn there(device: &Assumed) -> Vec<Vec<u16>> {
    device.objects.iter().map(|object| object.iter().map(|property| property.id).collect()).collect()
}

// ================================================================================
// Properties
// ================================================================================

#[test]
fn all_properties_of_every_mask_family_are_listed() {
    for mut device in families() {
        let mut snapshot = Snapshot::new(device.descriptor);

        assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
        assert!(snapshot.is_scanned());
        assert_eq!(listed(&snapshot), there(&device), "{:#06X}", device.descriptor);

        // The list takes no longer than it has to.
        assert_eq!(snapshot.property(0, 11).expect("it was found").value, Reading::NotRead);

        assert_eq!(read_all(&mut device, &mut snapshot), ScanEnd::Complete);
        let serial = snapshot.property(0, 11).and_then(|property| property.value.value());
        assert_eq!(serial.expect("it is not secret").octets, [0, 0xFA, 1, 2, 3, 4]);
    }
}

#[test]
fn a_device_without_interface_objects_is_no_lost_one() {
    let mut device = Assumed::new(0x0012, Vec::new());
    device.knows_properties = false;
    let mut snapshot = Snapshot::new(device.descriptor);

    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
    assert!(snapshot.is_scanned());
    assert!(snapshot.objects.is_empty());
}

#[test]
fn a_table_says_how_many_elements_it_has() {
    let mut device = Assumed::new(0x07B0, vec![device_object(), table(1)]);
    // More than is read at once.
    device.objects[1][2].value = Some(vec![0x0A; 600]);
    device.objects[1].push(held(24, UNSIGNED_INT, 10, &[]));
    let mut snapshot = Snapshot::new(device.descriptor);
    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
    assert_eq!(read_all(&mut device, &mut snapshot), ScanEnd::Complete);

    let long = snapshot.property(1, 23).expect("the table was found");
    assert_eq!(long.description.max_elements, 254, "without the reserved bits");
    let value = long.value.value().expect("the table was read");
    assert_eq!((value.elements, value.read_elements, value.octets.len()), (300, 128, 256));
    assert!(!value.is_whole());

    // An empty one was read, too.
    let empty = snapshot.property(1, 24).and_then(|property| property.value.value()).expect("the table was read");
    assert_eq!((empty.elements, empty.is_whole()), (0, true));
}

#[test]
fn values_that_are_missing_say_why() {
    let security = object(17, vec![
        held(53, GENERIC_16, 10, &[0xAB; 16]),
        held(56, GENERIC_16, 1, &[0xAB; 16]),
        held(51, FUNCTION, 1, &[]),
        Held { id: 59, pdt: UNSIGNED_INT, max_elements: 1, value: None },
    ]);
    let mut device = Assumed::new(0x07B0, vec![device_object(), security]);
    let mut snapshot = Snapshot::new(device.descriptor);
    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
    assert_eq!(snapshot.property(1, 56).expect("it was found").value, Reading::Withheld, "nobody needs to ask");
    assert_eq!(read_all(&mut device, &mut snapshot), ScanEnd::Complete);

    let value = |id| &snapshot.property(1, id).expect("the property was found").value;
    assert_eq!(*value(56), Reading::Withheld, "the tool key");
    assert_eq!(*value(51), Reading::NotRead, "a function has no value");
    assert!(matches!(value(59), Reading::Refused(_)));
    assert!(!format!("{snapshot:?}").contains("171, 171"), "no key is in it");
}

#[test]
fn one_lost_telegram_leaves_nothing_out() {
    let mut whole = families().swap_remove(2);
    let mut expected = Snapshot::new(whole.descriptor);
    assert_eq!(scan(&mut whole, &mut expected), ScanEnd::Complete);

    for lost in 0..whole.requests {
        let mut device = families().swap_remove(2);
        device.loses = Some(lost);
        let mut snapshot = Snapshot::new(device.descriptor);

        assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete, "without request {lost}");
        assert_eq!(listed(&snapshot), listed(&expected), "without request {lost}");
    }
}

#[test]
fn a_scan_goes_on_where_the_device_was_lost() {
    let mut whole = families().swap_remove(2);
    let mut expected = Snapshot::new(whole.descriptor);
    assert_eq!(scan(&mut whole, &mut expected), ScanEnd::Complete);

    for answers in 1..whole.requests {
        let mut device = families().swap_remove(2);
        device.answers_left = Some(answers);
        let mut snapshot = Snapshot::new(device.descriptor);
        let end = scan(&mut device, &mut snapshot);
        assert!(matches!(end, ScanEnd::Lost(_)), "after {answers} answers: {end:?}");
        assert!(!snapshot.is_scanned(), "after {answers} answers");

        device.answers_left = None;
        assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
        assert_eq!(listed(&snapshot), listed(&expected), "after {answers} answers");
    }
}

#[test]
fn a_scan_can_be_stopped() {
    let mut device = families().swap_remove(0);
    let mut snapshot = Snapshot::new(device.descriptor);

    let end = block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");

        inspector.scan(&mut snapshot, |it| if it.objects.len() < 2 { go_on(it) } else { ControlFlow::Break(()) }).await
    });
    assert_eq!(end, ScanEnd::Stopped);
    assert_eq!(snapshot.objects.len(), 2);

    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
    assert_eq!(listed(&snapshot), there(&device));
}

#[test]
fn a_written_property_is_read_again() {
    let mut device = families().swap_remove(0);
    let mut snapshot = Snapshot::new(device.descriptor);
    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");

        inspector.write_property(&mut snapshot, 1, 23, 2, 1, &[0x0B, 0x01]).await.expect("it can be written");
        let value = snapshot.property(1, 23).and_then(|property| property.value.value()).expect("it was read again");
        assert_eq!(value.octets, [0x0A, 0x03, 0x0B, 0x01]);

        // Behind its end the table takes nothing, and stays known.
        let before = snapshot.clone();
        let error = inspector.write_property(&mut snapshot, 1, 23, 255, 1, &[1, 2]).await.expect_err("it is full");
        assert_eq!(error.kind, AccessErrorKind::WriteProtected);
        assert_eq!(snapshot, before);

        let answer = inspector.call_function(4, 51, &[7], true).await.expect("it answers");
        assert_eq!(answer, [0, 1, 7]);
    });
}

/// Manufacturers have properties that a scan does not find.
#[test]
fn a_property_that_is_not_listed_is_asked_for_by_its_number() {
    let mut device = Assumed::new(0x07B0, vec![device_object(), object(17, vec![held(56, GENERIC_16, 1, &[1; 16])])]);
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");

        // Without a scan, or one that does not describe itself.
        inspector.find_property(&mut snapshot, 0, 11).await.expect("the device answers");
        inspector.find_property(&mut snapshot, 0, 242).await.expect("the device answers");
        // One that is a key is that also without knowing its object.
        inspector.find_property(&mut snapshot, 1, 56).await.expect("the device answers");
    });

    let serial = snapshot.property(0, 11).expect("it is kept");
    assert!(serial.is_described);
    assert_eq!(serial.value.value().expect("it was read").octets, [0, 0xFA, 1, 2, 3, 4]);
    let hidden = snapshot.property(0, 242).expect("it is kept, to be called");
    assert!(!hidden.is_described);
    assert_eq!(hidden.value, Reading::NotRead);
    assert_eq!(snapshot.property(1, 56).expect("it is kept").value, Reading::Withheld);

    // A scan is not misled by them.
    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
    assert_eq!(listed(&snapshot), there(&device));
    assert_eq!(snapshot.unlisted().map(|(object, _)| object).collect::<Vec<_>>(), [0], "the others are listed now");
}

#[test]
fn properties_have_the_names_of_their_object() {
    let mut device = Assumed::new(0x07B0, vec![device_object()]);
    let mut snapshot = Snapshot::new(device.descriptor);
    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);

    let object = snapshot.object(0).expect("the device object was found");
    assert_eq!(object.object_type, Reading::Read(InterfaceObjectType::Device));
    assert_eq!(object.property_name(11), Some("PID_SERIAL_NUMBER"));
    assert_eq!(object.property_name(56), Some("PID_MAX_APDU_LENGTH"));
}

// ================================================================================
// Memory
// ================================================================================

fn with_memory(octets: impl IntoIterator<Item = u32>) -> Assumed {
    let mut device = Assumed::new(0x07B0, Vec::new());
    device.memory = octets.into_iter().map(|at| (at, at as u8)).collect();

    device
}

#[test]
fn a_changed_octet_is_read_back() {
    let mut device = with_memory(0x100..0x140);
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");

        for service in MemoryService::ALL {
            let end = inspector.read_memory(&mut snapshot, service, 0x100, 0x40, go_on).await;
            assert_eq!(end, Ok(ScanEnd::Complete));
            assert_eq!(snapshot.memory.octets(service).count(), 0x40);

            inspector.write_memory(&mut snapshot, service, 0x105, &[0xEE]).await.expect("it can be written");
            assert_eq!(*snapshot.memory.octet(service, 0x105), Reading::Read(0xEE));
            assert_eq!(*snapshot.memory.octet(service, 0x106), Reading::Read(0x06));
        }
    });
    assert_eq!(device.memory[&0x105], 0xEE);
}

#[test]
fn memory_that_does_not_take_a_value_is_told() {
    let mut device = with_memory(0x100..0x110);
    device.stuck_bits = 0x0F;
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");

        let written = inspector.write_memory(&mut snapshot, MemoryService::Memory, 0x101, &[0xFF]).await;
        assert_eq!(written.expect_err("four bits do not change").kind, AccessErrorKind::VerificationMismatch);
    });
    // What is shown is what it has, not what it should have.
    assert_eq!(*snapshot.memory.octet(MemoryService::Memory, 0x101), Reading::Read(0xF1));
}

#[test]
fn a_gap_in_the_memory_does_not_end_the_reading() {
    // The gap begins and ends within what one service asks for.
    let mut device = with_memory((0x100..0x10D).chain(0x113..0x11E));
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");
        let end = inspector.read_memory(&mut snapshot, MemoryService::Memory, 0x100, 30, go_on).await;
        assert_eq!(end, Ok(ScanEnd::Complete));

        // No service was used for what it cannot name.
        let beyond = inspector.read_memory(&mut snapshot, MemoryService::Memory, 0xFFFF, 2, go_on).await;
        assert!(beyond.is_err());
    });

    let octet = |at| snapshot.memory.octet(MemoryService::Memory, at);
    for at in 0x100..0x11E {
        match octet(at) {
            Reading::Read(held) => assert!(!(0x10D..0x113).contains(&at) && *held == at as u8),
            Reading::Refused(_) => assert!((0x10D..0x113).contains(&at)),
            other => panic!("{at:#X} is {other:?}"),
        }
    }
    // Ten octets at a time, and six octets that are not there.
    assert!(device.requests < 20, "{} requests", device.requests);
    assert_eq!(device.connections, 1, "a refusal does not end the connection");
    assert_eq!(*octet(0x200), Reading::NotRead);
    assert_eq!(*snapshot.memory.octet(MemoryService::UserMemory, 0x109), Reading::NotRead);
}

#[test]
fn a_longer_reading_takes_long_frames_where_they_get_through() {
    // How many requests, and on how many connections.
    let effort = |max_apdu: u16, passes: u32, length: usize| {
        let mut device = with_memory(0x100..0x500);
        (device.max_apdu, device.passes) = (max_apdu, passes);
        let mut snapshot = Snapshot::new(device.descriptor);

        for _ in 0..2 {
            let end = block_on(async {
                let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");

                inspector.read_memory(&mut snapshot, MemoryService::Memory, 0x100, length, go_on).await
            });
            assert_eq!(end, Ok(ScanEnd::Complete));
            let read =
                snapshot.memory.octets(MemoryService::Memory).filter(|(at, held)| held.value() == Some(&(*at as u8)));
            assert_eq!(read.count(), length);
        }

        (device.requests, device.connections)
    };

    assert_eq!(effort(15, u32::MAX, 0x200), (2 * 52, 2));
    assert_eq!(effort(254, u32::MAX, 0x200), (2 * 9, 4));
    // A coupler drops them, which is found out only once.
    assert_eq!(effort(254, 10, 0x200), (1 + 2 * 52, 4));
    // It is not worth to try for a few octets.
    assert_eq!(effort(254, u32::MAX, 0x40), (2 * 7, 2));
}

#[test]
fn the_tables_are_found_without_a_scan() {
    let reference = |object_type, address: u8| object(object_type, vec![held(7, 20, 1, &[0, 0, 0x40, address])]);
    let mut device = Assumed::new(0x07B0, vec![device_object(), reference(1, 0x00), reference(2, 0x20)]);
    let associations = held(23, 20, 254, &[]);
    device.objects[2].push(associations);
    let mut memory = [0u8; 0x40];
    memory[..6].copy_from_slice(&[0, 2, 0x08, 0x01, 0x08, 0x02]);
    memory[0x20..0x26].copy_from_slice(&[0, 1, 0x00, 0x02, 0x00, 0x05]);
    device.memory = (0x4000..).zip(memory).collect();
    let mut snapshot = Snapshot::new(device.descriptor);
    let profile = system_b();

    let end = block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");

        inspector.read_tables(&mut snapshot, &profile, go_on).await
    });
    assert_eq!(end, Ok(ScanEnd::Complete));

    let found = snapshot.tables(&profile);
    assert_eq!(found.wanted, []);
    let kinds: Vec<_> = found.tables.iter().map(|table| (table.kind, table.range.location.start())).collect();
    assert_eq!(kinds, [(TableKind::GroupAddresses, 0x4000), (TableKind::Associations, 0x4020)]);
    // Four octets each, as the device says by the type of its table.
    assert!(matches!(found.tables[1].rows[0].content, RowContent::Association { connection: 2, object: 5, .. }));
}

fn system_b() -> DeviceProfile {
    let resource = |name: &str, space: &str, object: u8, length: u8, flavour: &str| {
        format!(
            r#"<Resource Name="{name}" Access="remote">
              <Location AddressSpace="{space}" InterfaceObjectRef="{object}" PropertyID="7" StartAddress="0" />
              <ResourceType Length="{length}" Flavour="{flavour}" />
              <AccessRights Read="Configuration" Write="Configuration" />
            </Resource>"#
        )
    };
    let resources = [
        resource("GroupAddressTablePtr", "SystemProperty", 1, 4, "Ptr_StandardMemory"),
        resource("GroupAddressTable", "RelativeMemory", 1, 2, "AddressTable_SystemB"),
        resource("GroupAssociationTablePtr", "SystemProperty", 2, 4, "Ptr_StandardMemory"),
        resource("GroupAssociationTable", "RelativeMemory", 2, 2, "AssociationTable_SystemB"),
    ];
    let master: MasterData = format!(
        r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Id="MD-1" Version="1"><MaskVersions>
          <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB">
            <HawkConfigurationData><Resources>{}</Resources></HawkConfigurationData>
          </MaskVersion>
        </MaskVersions></MasterData></KNX>"#,
        resources.concat()
    )
    .parse()
    .expect("literal is Master Data");

    DeviceProfile::from_master_data(&master, "MV-07B0", 0, Vec::new()).expect("the mask is in it")
}

#[test]
fn the_service_to_begin_with_can_name_the_address() {
    assert_eq!(MemoryService::for_address(0xFFFF), MemoryService::Memory);
    assert_eq!(MemoryService::for_address(0x1_0000), MemoryService::MemoryExtended);
}

// ================================================================================
// The device as a whole
// ================================================================================

#[test]
fn an_overview_needs_no_scan_and_lists_only_what_is_there() {
    let mut tables = vec![device_object(), table(1), table(2)];
    tables[0].push(held(54, 17, 1, &[0]));
    let mut device = Assumed::new(0x07B0, tables);
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");
        assert_eq!(inspector.read_overview(&mut snapshot, go_on).await, Ok(ScanEnd::Complete));

        inspector.set_programming_mode(&mut snapshot, true).await.expect("it has one");
    });

    let value = |object, id| snapshot.property(object, id).and_then(|it| it.value.value()).map(|it| it.octets.clone());
    assert_eq!(value(0, 11), Some(vec![0, 0xFA, 1, 2, 3, 4]));
    assert_eq!(value(0, 54), Some(vec![1]), "it was read again");
    assert_eq!(value(2, 5), Some(vec![1]));
    assert!(!snapshot.is_scanned());
    assert!(snapshot.unlisted().all(|(_, property)| property.is_described), "nobody asked for the others");
}

#[test]
fn a_reset_makes_what_was_read_worthless_and_a_restart_does_not() {
    let mut device = with_memory(0x100..0x104);
    device.objects = vec![device_object()];
    let mut snapshot = Snapshot::new(device.descriptor);
    assert_eq!(scan(&mut device, &mut snapshot), ScanEnd::Complete);
    assert_eq!(read_all(&mut device, &mut snapshot), ScanEnd::Complete);

    let serial = |snapshot: &Snapshot| snapshot.property(0, 11).expect("it was found").value.clone();
    let reset = |device: &mut Assumed, snapshot: &mut Snapshot, erase_code| {
        block_on(async {
            let mut inspector = Inspector::open(device, Credential::Plain).await.expect("the device is there");

            inspector.master_reset(snapshot, erase_code, 0).await.expect("it answers")
        })
    };

    assert_eq!(reset(&mut device, &mut snapshot, EraseCode::Confirmed), Duration::from_secs(5));
    assert!(matches!(serial(&snapshot), Reading::Read(_)));

    reset(&mut device, &mut snapshot, EraseCode::ResetParam);
    assert_eq!(serial(&snapshot), Reading::NotRead);
    assert!(snapshot.memory.is_empty());
    assert!(snapshot.is_scanned());
    assert_eq!(device.resets, [(1, 0), (5, 0)]);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");
        inspector.restart().await.expect("it is sent");
    });
    assert_eq!(device.restarts, 1);
}

// ================================================================================
// Searches
// ================================================================================

fn on_line(device: u8) -> IndividualAddress {
    IndividualAddress::new(1, 1, device)
}

#[test]
fn a_scan_of_addresses_goes_on_where_it_ended_and_begins_anew_once_it_is_complete() {
    let device = |device, mask_version| (on_line(device), mask_version, None);
    let mut bus = AssumedBus {
        devices: vec![device(2, Some(0x07B0)), device(4, None), device(9, Some(0x0705))],
        probes_left: Some(3),
        ..AssumedBus::default()
    };
    let mut findings = Findings::default();
    let range = on_line(0)..=on_line(5);

    // An interface that is gone does not make the other addresses vacant.
    let end = block_on(findings.scan(&mut bus, range.clone(), |_| ControlFlow::Continue(())));
    assert!(matches!(end, ScanEnd::Lost(_)));
    assert_eq!((findings.present.len(), findings.vacant.len()), (1, 2));

    bus.probes_left = None;
    let end = block_on(findings.scan(&mut bus, range.clone(), |_| ControlFlow::Break(())));
    assert_eq!(end, ScanEnd::Stopped);
    let end = block_on(findings.scan(&mut bus, range.clone(), |_| ControlFlow::Continue(())));
    assert_eq!(end, ScanEnd::Complete);
    assert_eq!(bus.probed, (0..=5).map(on_line).collect::<Vec<_>>(), "none is asked twice");
    assert_eq!(findings.known_in(&range), 6);
    assert_eq!(findings.present.into_iter().collect::<Vec<_>>(), [
        (on_line(2), Presence::Device { mask_version: Some(0x07B0) }),
        (on_line(4), Presence::Device { mask_version: None }),
    ]);

    // One that left meanwhile is not there the next time.
    let mut findings = Findings { vacant: (0..=5).map(on_line).collect(), ..Findings::default() };
    let end = block_on(findings.scan(&mut bus, range, |_| ControlFlow::Continue(())));
    assert_eq!((end, findings.present.len()), (ScanEnd::Complete, 2));
}

#[test]
fn a_scan_takes_the_last_address_there_is_and_no_range_backwards() {
    let mut bus = AssumedBus::default();
    let mut findings = Findings::default();
    let last = IndividualAddress::new(15, 15, 255);

    let end = block_on(findings.scan(&mut bus, last..=last, |_| ControlFlow::Continue(())));
    assert_eq!((end, bus.probed.len()), (ScanEnd::Complete, 1));
    let end = block_on(findings.scan(&mut bus, last..=on_line(1), |_| ControlFlow::Continue(())));
    assert_eq!((end, bus.probed.len()), (ScanEnd::Complete, 1));
}

#[test]
fn devices_in_programming_mode_are_listed_as_they_answer() {
    let factory = IndividualAddress::new(15, 15, 255);
    let [one, two] = [1, 2].map(|last| [0, 0xFA, 0, 0, 0, last]);
    let device = |address, serial, is_active| InProgrammingMode { address, serial, is_active };

    let mut bus = AssumedBus {
        rounds: [
            Vec::new(),
            vec![(factory, Some(one))],
            vec![(factory, Some(one))],
            // Another one with the same address, and one without a serial number.
            vec![(factory, Some(one)), (factory, Some(two)), (on_line(7), None)],
            vec![(factory, Some(two))],
        ]
        .into(),
        ..AssumedBus::default()
    };
    let mut findings = Findings::default();
    let mut seen = Vec::new();
    let mut calls = 0;
    let end = block_on(findings.watch_programming_mode(&mut bus, |findings| {
        let now = findings.in_programming_mode.clone().expect("it was asked for");
        if seen.last() != Some(&now) {
            seen.push(now);
        }
        calls += 1;

        // Some rounds more than there are different ones.
        if calls < 100 { ControlFlow::Continue(()) } else { ControlFlow::Break(()) }
    }));

    assert_eq!(end, ScanEnd::Stopped);
    assert_eq!(seen, [
        vec![],
        vec![device(factory, None, true)],
        vec![device(factory, Some(one), true)],
        // The second one at the same address needs its serial number to be seen.
        vec![device(on_line(7), None, true), device(factory, Some(one), true)],
        vec![device(on_line(7), None, true), device(factory, Some(one), true), device(factory, Some(two), true)],
        vec![device(on_line(7), None, false), device(factory, Some(one), false), device(factory, Some(two), true)],
    ]);
    assert_eq!(bus.asked_serials, 3, "only when somebody came, or left a shared address");
}

/// Copies of a telegram that circles between couplers, or a device that repeats
/// itself, are never the same number twice.
#[test]
fn a_device_that_answers_many_times_is_asked_for_its_serial_number_once() {
    let serial = [0, 0xFA, 0, 0, 0, 1];
    let answers = |count| vec![(on_line(12), Some(serial)); count];

    let mut bus = AssumedBus {
        rounds: [answers(50), answers(47), answers(53), answers(1), answers(49)].into(),
        ..AssumedBus::default()
    };
    let mut findings = Findings::default();
    let mut most_listed = 0;
    let mut calls = 0;
    let end = block_on(findings.watch_programming_mode(&mut bus, |findings| {
        most_listed = most_listed.max(findings.in_programming_mode.as_ref().map_or(0, Vec::len));
        calls += 1;

        if calls < 1000 { ControlFlow::Continue(()) } else { ControlFlow::Break(()) }
    }));

    assert_eq!(end, ScanEnd::Stopped);
    assert!(bus.rounds.is_empty(), "each round was asked for");
    assert_eq!(bus.asked_serials, 1);
    assert!(most_listed <= 2, "{most_listed} rows for one device");
}

#[test]
fn each_device_in_programming_mode_is_listed_once() {
    let factory = IndividualAddress::new(15, 15, 255);
    let device = |address, serial| InProgrammingMode { address, serial, is_active: true };
    let [new, newer] = [1, 2].map(|last| [0, 0xFA, 0, 0, 0, last]);

    // Three share an address, one of them without a serial number. The answer
    // of one came twice.
    let addresses = vec![factory, on_line(7), factory, factory];
    let found = merge_programming_mode(Vec::new(), addresses, vec![(factory, newer), (factory, new), (factory, new)]);
    let expected =
        [device(on_line(7), None), device(factory, None), device(factory, Some(new)), device(factory, Some(newer))];
    assert_eq!(found, expected);
}

// ================================================================================
// Access levels
// ================================================================================

const KEY: AccessKey = AccessKey::new(0x1234_5678);

/// What a device with these keys grants for [`KEY`].
fn granted(access_keys: Option<Vec<u32>>) -> Reading<u8> {
    let mut device = Assumed::new(0x0701, vec![device_object()]);
    device.access_keys = access_keys;
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");
        inspector.authorize(&mut snapshot, KEY).await.expect("the device stays");
        inspector.find_property(&mut snapshot, 0, 11).await.expect("it answers to the next request");
    });
    if let Reading::Read(level) = snapshot.access_level {
        assert_eq!(device.level, usize::from(level), "the connection was left with something else");
    }

    snapshot.access_level
}

#[test]
fn a_connection_has_the_better_of_its_key_and_none() {
    let (unset, key) = (AccessKey::UNSET.get(), KEY.get());

    assert_eq!(granted(Some(vec![key, unset, unset])), Reading::Read(0));
    assert_eq!(granted(Some(vec![unset, unset, unset])), Reading::Read(0), "it was never locked");
    assert_eq!(granted(Some(vec![5, key, unset])), Reading::Read(1));
    assert_eq!(granted(Some(vec![5, 6, 7])), Reading::Read(3), "nobody knows the key");
}

#[test]
fn a_device_without_access_levels_goes_on_without_a_key() {
    let level = granted(None);

    assert!(matches!(level, Reading::Failed(_)), "{level:?}");
}

/// The device forgets it with the connection.
#[test]
fn a_reconnection_is_authorized_again() {
    let mut device = Assumed::new(0x0701, vec![device_object()]);
    device.access_keys = Some(vec![KEY.get(), 7, 8]);
    // Two are for the key and for what it found, the third one is lost.
    device.loses = Some(1);
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");
        inspector.authorize(&mut snapshot, KEY).await.expect("the device stays");
        inspector.find_property(&mut snapshot, 0, 11).await.expect("it comes back");
    });

    assert_eq!((device.connections, device.level), (2, 0));
}

#[test]
fn an_access_key_is_set_from_the_level_that_was_granted() {
    let mut device = Assumed::new(0x0701, vec![device_object()]);
    device.access_keys = Some(vec![5, KEY.get(), u32::MAX]);
    let mut snapshot = Snapshot::new(device.descriptor);

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");
        inspector.authorize(&mut snapshot, KEY).await.expect("the device stays");
        assert!(inspector.set_access_key(0, AccessKey::UNSET).await.is_err(), "that is above it");
        inspector.set_access_key(1, AccessKey::UNSET).await.expect("that is its own");
    });

    assert_eq!(device.access_keys, Some(vec![5, u32::MAX, u32::MAX]));
}

#[test]
fn a_key_does_not_get_into_a_log() {
    assert!(!format!("{KEY:?}").contains("1234"));
}

// ================================================================================
// A/D converter
// ================================================================================

#[test]
fn a_channel_is_read_and_one_that_is_missing_is_refused() {
    let mut device = Assumed::new(0x0012, Vec::new());
    device.channels = vec![(1, 190)];

    block_on(async {
        let mut inspector = Inspector::open(&mut device, Credential::Plain).await.expect("the device is there");
        assert!(inspector.read_analog(2, 8).await.is_err());

        let reading = inspector.read_analog(1, 8).await.expect("the device has it");
        assert_eq!(reading, AnalogReading::new(1, 8, 1520));
    });
    assert_eq!(device.connections, 1, "a refusal does not end the connection");
}

#[test]
fn a_measured_value_has_a_unit_where_one_is_laid_down() {
    let voltage = AnalogReading::new(1, 8, 1520);
    for mask_version in [0x0010, 0x0012, 0x0021, 0x1012] {
        let Some(AnalogMeaning::BusVoltage(volts)) = voltage.meaning(mask_version) else {
            panic!("{mask_version:04X}")
        };
        assert!((volts - 28.5).abs() < 0.001, "{volts}");
    }
    assert_eq!(voltage.meaning(0x07B0), None);

    let pei = |sum| AnalogReading::new(4, 2, sum).meaning(0x07B0);
    assert_eq!(pei(0), Some(AnalogMeaning::PeiType(0)));
    assert_eq!(pei(244), Some(AnalogMeaning::PeiType(10)));
    assert_eq!(pei(1022), None, "this converter has more than 8 bits");
    assert_eq!(AnalogReading::new(2, 1, 100).meaning(0x0012), None);
}
