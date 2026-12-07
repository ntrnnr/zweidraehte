//! The RF Multi tables of a device's group communication.
//!
//! In RF Multi a group telegram is acknowledged: every receiver of a group
//! address answers in a slot of its own, and the sender repeats until the
//! slots it expects have answered. An RF Multi device is therefore told,
//! per group address, whom it expects (its transmit table) and in which
//! slot it answers (its receive table). A media coupler holds the same two
//! for the telegrams it carries between twisted pair and RF.
//!
//! ```text
//! RF medium object (type 19)
//!   an end device
//!     PID 76  transmit   index in the address table:u16, modes:u8,
//!                        expected slots:64 bits
//!     PID 77  receive    index in the address table:u16,
//!                        40h | slot:u8
//!     PID 88  0 = RF Ready frames are received too, 1 = fast frames only
//!   a coupler
//!     PID 82  to RF      group address:u16, modes:u8, expected slots:64 bits
//!     PID 83  from RF    group address:u16, acknowledges:u8
//!                          01h fast, 02h slowly
//!
//!   modes        01h  the slots answer fast
//!                02h  the slots answer slowly
//!                04h  an RF Ready device receives the address too
//!   slots        octet k, bit j: slot 8k + j
//! ```
//!
//! An address that is acknowledged both fast and slowly has a row for
//! each. A download empties both tables behind the unload that starts it
//! and writes their rows before the first completed load.

use zweidraehte_ets_files::schema::{LdCtrlWriteProp, LoadControl, OnError};

use crate::build::{Builder, before_restart, control};
use crate::image::Segment;
use crate::location::ResourceLocation;
use crate::procedure::Procedure;
use crate::provider::{RfMultiAcknowledgers, RfMultiTables};

/// The RF medium interface object.
const RF_MEDIUM: u16 = 19;
/// The router interface object.
const ROUTER: u16 = 6;
/// The transmit and receive table of an end device.
const END_DEVICE: (u16, u16) = (76, 77);
/// The table towards RF and the one from RF of a coupler.
const COUPLER: (u16, u16) = (82, 83);
/// Whether an end device ignores RF Ready frames.
const RECEIVE_FAST_ONLY: u16 = 88;
/// The load state machine of the address table.
const ADDRESS_TABLE: u8 = 1;
/// The octets of a transmit row and of a receive row.
const TRANSMIT_ROW: usize = 11;
const RECEIVE_ROW: usize = 3;

/// The rows of the two tables, as the octets of their properties.
#[derive(Debug, Default, PartialEq, Eq)]
struct Rows {
    transmit: Vec<u8>,
    receive: Vec<u8>,
}

impl Rows {
    /// The rows of an acknowledged address under `key`: one for the slots
    /// that answer fast, one for those that answer slowly, and where
    /// neither has a slot one row that only says an RF Ready device
    /// receives the address.
    fn expect(&mut self, key: u16, expected: &RfMultiAcknowledgers) {
        let ready = if expected.ready { 0x04 } else { 0x00 };

        let mut row = |modes: u8, slots: u64| {
            self.transmit.extend(key.to_be_bytes());
            self.transmit.push(modes | ready);
            self.transmit.extend(slots.to_le_bytes());
        };

        if expected.fast != 0 {
            row(0x01, expected.fast);
        }

        if expected.slow != 0 {
            row(0x02, expected.slow);
        }

        if expected.ready && expected.fast == 0 && expected.slow == 0 {
            row(0x00, 0);
        }
    }

    fn answer(&mut self, key: u16, answer: u8) {
        self.receive.extend(key.to_be_bytes());
        self.receive.push(answer);
    }

    /// An end device's rows. They name a group address by its place in
    /// the address table, from 1, and an address the device does not have
    /// there has no row.
    fn of_end_device(tables: &RfMultiTables, addresses: &[u16]) -> Self {
        let mut rows = Self::default();

        for (index, address) in addresses.iter().enumerate() {
            let group = zweidraehte_proto::address::GroupAddress(address.to_be_bytes());
            let key = index as u16 + 1;

            if let Some(expected) = tables.transmit.get(&group) {
                rows.expect(key, expected);
            }

            if let Some(slot) = tables.receive.get(&group) {
                rows.answer(key, 0x40 | (slot & 0x3F));
            }
        }

        rows
    }

    /// A coupler's rows, by group address in ascending order. Only an
    /// address the coupler passes has one.
    fn of_coupler(tables: &RfMultiTables, passed: impl Iterator<Item = u16>) -> Self {
        let mut passed: Vec<u16> = passed.filter(|address| *address != 0).collect();
        passed.sort_unstable();

        let mut rows = Self::default();

        for address in passed {
            let group = zweidraehte_proto::address::GroupAddress(address.to_be_bytes());

            if let Some(expected) = tables.to_rf.get(&group) {
                rows.expect(address, expected);
            }

            if let Some(coupling) = tables.from_rf.get(&group) {
                rows.answer(address, u8::from(coupling.acknowledges_fast) | u8::from(coupling.acknowledges_slow) << 1);
            }
        }

        rows
    }
}

impl Builder<'_> {
    /// Add the RF Multi tables of an RF Multi program that has the table they
    /// are keyed by: an end device its address table (`addresses`, in table
    /// order), a coupler its filter table.
    // TODO: an interface device's receive table (interface object 8, PID 70).
    pub(super) fn apply_rf_multi_tables(&mut self, coupler: bool, addresses: &[u16]) {
        if !self.device().rf.multi_program {
            return;
        }

        let receives_slowly = self.device().rf.receives_slowly();
        let topology = &self.device().topology;

        let rows = if !coupler {
            Rows::of_end_device(&topology.rf_multi, addresses)
        } else if self.is_rf_media_coupler() {
            let passed = topology.group_filter.iter().flat_map(|filter| &filter.addresses);
            Rows::of_coupler(&topology.rf_multi, passed.map(|group| u16::from_be_bytes(group.0)))
        } else {
            // A device of a coupler mask that couples nothing has the two
            // tables emptied and no rows for them.
            Rows::default()
        };

        let (transmit, receive) = if coupler { COUPLER } else { END_DEVICE };

        // The rows are the image's, every octet of them; their writes name
        // how many there are.
        for (table, octets) in [(transmit, &rows.transmit), (receive, &rows.receive)] {
            if !octets.is_empty() {
                let location = ResourceLocation::property(RF_MEDIUM, 0, table, 0);
                let written = Segment::new(location, octets.clone(), Some(vec![0xFF; octets.len()]))
                    .expect("a mask as long as its data");
                self.image.merge(written);
            }
        }

        if let Some(procedure) = self.procedure.as_mut() {
            add(procedure, coupler, receives_slowly, &rows);
        }
    }
}

fn add(procedure: &mut Procedure, coupler: bool, receives_slowly: bool, rows: &Rows) {
    let (transmit, receive) = if coupler { COUPLER } else { END_DEVICE };

    // Both tables are emptied right behind the unload that starts the
    // download: of the router object for a coupler, of the address table
    // for an end device. A procedure without that unload empties nothing.
    let unload = procedure.find_first(|c| match c.as_record() {
        Some(LoadControl::LdCtrlUnload(unload)) if coupler => unload.obj_type == Some(ROUTER),
        Some(LoadControl::LdCtrlUnload(unload)) => unload.lsm_idx == Some(ADDRESS_TABLE),
        _ => false,
    });

    if let Some(mut cursor) = unload {
        cursor.advance();

        for table in [transmit, receive] {
            let write = LdCtrlWriteProp {
                obj_type: Some(RF_MEDIUM),
                occurrence: Some(0),
                prop_id: table,
                start_element: Some(0),
                count: Some(1),
                verify: true,
                inline_data: Some("0000".into()),
                ..Default::default()
            };
            procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
        }
    }

    // What the device is told goes before the first completed load: the
    // rows of each table that has any, and then the switch below.
    let mut cursor = procedure
        .find_first(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlLoadCompleted(_))))
        .unwrap_or_else(|| before_restart(procedure));

    for (table, octets, row) in [(transmit, &rows.transmit, TRANSMIT_ROW), (receive, &rows.receive, RECEIVE_ROW)] {
        if octets.is_empty() {
            continue;
        }

        let write = LdCtrlWriteProp {
            obj_type: Some(RF_MEDIUM),
            occurrence: Some(0),
            prop_id: table,
            start_element: Some(1),
            count: Some((octets.len() / row) as u16),
            verify: true,
            ..Default::default()
        };
        procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
    }

    // An end device is told to go on receiving RF Ready frames. A tool
    // never asks for fast frames only. A slow receiver may lack the
    // switch: it receives neither kind while it runs.
    if !coupler {
        let write = LdCtrlWriteProp {
            obj_type: Some(RF_MEDIUM),
            prop_id: RECEIVE_FAST_ONLY,
            start_element: Some(1),
            count: Some(1),
            verify: true,
            inline_data: Some("00".into()),
            on_errors: match receives_slowly {
                true => vec![OnError { cause: "ResourceNotFound".into(), ignore: Some(true), message_ref: None }],
                false => Vec::new(),
            },
            ..Default::default()
        };
        procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::schema::{
        LdCtrlConnect, LdCtrlDisconnect, LdCtrlLoad, LdCtrlLoadCompleted, LdCtrlRestart, LdCtrlUnload,
    };

    use super::*;

    /// The procedure `records` make with the RF Multi tables added, as
    /// `control`, or `property[ length] data handlers` for a write.
    fn added(records: Vec<LoadControl>, coupler: bool, receives_slowly: bool) -> Vec<String> {
        added_with(records, coupler, receives_slowly, &Rows::default())
    }

    fn added_with(records: Vec<LoadControl>, coupler: bool, receives_slowly: bool, rows: &Rows) -> Vec<String> {
        let mut procedure = Procedure::from_controls(records.into_iter().map(control).collect());
        add(&mut procedure, coupler, receives_slowly, rows);

        let named = |control: &crate::Control| match control.as_record() {
            Some(LoadControl::LdCtrlWriteProp(write)) => {
                assert_eq!((write.obj_type, write.verify), (Some(RF_MEDIUM), true));

                // A write without data of its own takes its rows from the
                // image.
                match &write.inline_data {
                    Some(data) => format!(
                        "{}{} {data} {}",
                        write.prop_id,
                        if write.start_element == Some(0) { " length" } else { "" },
                        write.on_errors.len()
                    ),
                    None => format!("{} rows {}", write.prop_id, write.count.unwrap_or(0)),
                }
            }
            Some(LoadControl::LdCtrlUnload(_)) => "unload".into(),
            Some(LoadControl::LdCtrlLoad(_)) => "load".into(),
            Some(LoadControl::LdCtrlLoadCompleted(_)) => "completed".into(),
            Some(LoadControl::LdCtrlRestart(_)) => "restart".into(),
            _ => "other".into(),
        };
        procedure.controls().iter().map(named).collect()
    }

    fn machine(index: u8) -> (LoadControl, LoadControl, LoadControl) {
        (
            LoadControl::LdCtrlUnload(LdCtrlUnload { lsm_idx: Some(index), ..Default::default() }),
            LoadControl::LdCtrlLoad(LdCtrlLoad { lsm_idx: Some(index), ..Default::default() }),
            LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted { lsm_idx: Some(index), ..Default::default() }),
        )
    }

    #[test]
    fn an_end_device_gets_its_tables_emptied_behind_the_address_table_unload() {
        let (unload_3, load_3, completed_3) = machine(3);
        let (unload_1, load_1, completed_1) = machine(1);
        let records = vec![unload_3, unload_1, load_1, load_3, completed_1, completed_3];

        // Both tables behind the unload of the address table, and the
        // switch for RF Ready frames before the first completed load.
        assert_eq!(added(records.clone(), false, false), [
            "unload",
            "unload",
            "76 length 0000 0",
            "77 length 0000 0",
            "load",
            "load",
            "88 00 0",
            "completed",
            "completed"
        ]);

        // Only a slow receiver may lack the switch.
        assert!(added(records, false, true).contains(&"88 00 1".to_owned()));
    }

    #[test]
    fn a_procedure_without_the_unload_empties_nothing_and_configures_before_its_restart() {
        let records = vec![
            LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
            LoadControl::LdCtrlRestart(LdCtrlRestart::default()),
            LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()),
        ];

        assert_eq!(added(records, false, false), ["other", "88 00 0", "restart", "other"]);
    }

    #[test]
    fn a_coupler_gets_its_own_two_tables_emptied_behind_the_router_unload() {
        let router = |occurrence| LdCtrlUnload { obj_type: Some(ROUTER), occurrence, ..Default::default() };
        let records = vec![
            LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
            LoadControl::LdCtrlUnload(router(None)),
            LoadControl::LdCtrlUnload(router(Some(1))),
            LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted { obj_type: Some(ROUTER), ..Default::default() }),
        ];

        // Behind the first of them, and no switch: a coupler carries
        // both kinds of frames.
        assert_eq!(added(records, true, false), [
            "other",
            "unload",
            "82 length 0000 0",
            "83 length 0000 0",
            "unload",
            "completed"
        ]);
    }

    fn group(main: u8, middle: u8, sub: u8) -> zweidraehte_proto::address::GroupAddress {
        zweidraehte_proto::address::GroupAddress::from_three_level(main, middle, sub)
    }

    /// An end device's rows name an address by its place in the address
    /// table, and an acknowledged address has a row for each way it is
    /// acknowledged.
    #[test]
    fn an_end_devices_rows_follow_its_address_table() {
        let (first, second, third) = (group(0, 0, 1), group(0, 0, 2), group(0, 0, 3));
        let mut tables = RfMultiTables::default();

        // The second address: slots 1 and 9 answer fast, slot 63 slowly,
        // and an RF Ready device receives it too.
        tables.transmit.insert(second, RfMultiAcknowledgers { ready: true, fast: 1 << 1 | 1 << 9, slow: 1 << 63 });

        // The third: RF Ready devices only.
        tables.transmit.insert(third, RfMultiAcknowledgers { ready: true, ..Default::default() });

        // An address nobody acknowledges, and one the device does not have.
        tables.transmit.insert(first, RfMultiAcknowledgers::default());
        tables.transmit.insert(group(1, 0, 0), RfMultiAcknowledgers { fast: 1, ..Default::default() });
        tables.receive.insert(first, 5);
        tables.receive.insert(group(1, 0, 0), 6);

        let rows = Rows::of_end_device(&tables, &[1, 2, 3]);
        assert_eq!(
            rows.transmit,
            [[0, 2, 0x05, 0x02, 0x02, 0, 0, 0, 0, 0, 0], [0, 2, 0x06, 0, 0, 0, 0, 0, 0, 0, 0x80], [
                0, 3, 0x04, 0, 0, 0, 0, 0, 0, 0, 0
            ],]
            .concat()
        );
        assert_eq!(rows.receive, [0, 1, 0x45]);

        // The rows are written before the first completed load, ahead of
        // the switch, and the tables are still emptied first.
        let (unload, load, completed) = machine(1);

        assert_eq!(added_with(vec![unload, load, completed], false, false, &rows), [
            "unload",
            "76 length 0000 0",
            "77 length 0000 0",
            "load",
            "76 rows 3",
            "77 rows 1",
            "88 00 0",
            "completed"
        ]);
    }

    /// A coupler's rows name the group address itself, in ascending order,
    /// and only an address it passes.
    #[test]
    fn a_couplers_rows_follow_the_addresses_it_passes() {
        use crate::provider::RfMultiCoupling;

        let (low, high) = (group(0, 0, 7), group(1, 0, 0));

        let mut tables = RfMultiTables::default();
        tables.to_rf.insert(high, RfMultiAcknowledgers { fast: 1, ..Default::default() });
        tables.to_rf.insert(low, RfMultiAcknowledgers { slow: 1 << 8, ..Default::default() });
        tables.to_rf.insert(group(2, 0, 0), RfMultiAcknowledgers { fast: 1, ..Default::default() });
        tables.from_rf.insert(low, RfMultiCoupling { acknowledges_fast: true, acknowledges_slow: true });
        tables.from_rf.insert(high, RfMultiCoupling { acknowledges_fast: true, acknowledges_slow: false });

        // An end device's tables are not a coupler's.
        tables.receive.insert(low, 1);

        let rows = Rows::of_coupler(&tables, [0x0800, 0, 0x0007].into_iter());

        assert_eq!(
            rows.transmit,
            [[0x00, 0x07, 0x02, 0, 1, 0, 0, 0, 0, 0, 0], [0x08, 0x00, 0x01, 1, 0, 0, 0, 0, 0, 0, 0],].concat()
        );
        assert_eq!(rows.receive, [0x00, 0x07, 0x03, 0x08, 0x00, 0x01]);
    }
}
