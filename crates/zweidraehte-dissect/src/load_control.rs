//! Load controls (03/05/02 §3.31), which a device takes in a property or in
//! its memory.

use zweidraehte_proto::messages::apdu::load_control::{
    AbsSegment, LoadEvent, LoadSegment, LsmMachine, MemLoadControlRecord, RelSegment, TaskControl1, TaskControl2,
    TaskPointers, TaskSegment,
};

use crate::dissect::Dissect;
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::scope::Scope;

/// An event for a load state machine, with its record up to the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoadControl {
    /// The property belongs to the state machine, so the event is alone in the
    /// first octet.
    InProperty { event: LoadEvent },
    /// Memory is the same for all machines. The record names the machine, and
    /// the segment by a number.
    InMemory { machine: u8, event: LoadEvent },
}

impl LoadControl {
    /// Where a System 7 device takes load controls in its memory (03/05/02
    /// §3.31.2).
    const ADDRESS: u16 = 0x0104;

    /// The load control in a write to memory, if it is one.
    ///
    /// Older devices have ordinary memory at the same address, and a telegram
    /// does not tell the mask of its receiver. So the data has to be a complete
    /// record in all respects: length, state machine, event and the octets that
    /// are 0.
    pub fn in_memory(address: u16, data: &[u8]) -> Option<Self> {
        if address != Self::ADDRESS || data.len() != MemLoadControlRecord::RECORD_LEN {
            return None;
        }
        let (machine, event) = MemLoadControlRecord::split_tag(data[0]);

        let is_record = LsmMachine::try_from(machine).is_ok()
            && match event {
                LoadEvent::AdditionalLoadControls => {
                    !matches!(LoadSegment::from(data[1]), LoadSegment::Other(_)) && data[2] == 0
                }
                LoadEvent::Other(_) => false,
                _ => data[1..].iter().all(|&octet| octet == 0),
            };

        is_record.then_some(Self::InMemory { machine, event })
    }

    fn event(self) -> LoadEvent {
        match self {
            Self::InProperty { event } | Self::InMemory { event, .. } => event,
        }
    }

    /// The segment that an event with a record is about.
    fn segment(self, scope: &mut Scope<'_>) {
        let record = scope.remaining();
        let Some(&segment_type) = record.first() else {
            scope.finding(FindingKind::CutOff);
            return;
        };
        let segment_type = LoadSegment::from(segment_type);
        scope.named("load.segment", "Segment type", 8, u8::from(segment_type), segment_type);

        // The parsers take the form without a number.
        let mut body = record.to_vec();
        if matches!(self, Self::InMemory { .. }) && body.len() > 1 {
            scope.number("load.segment_id", "Segment ID", 8, body.remove(1));
        }

        match segment_type {
            LoadSegment::AbsoluteData | LoadSegment::AbsoluteStack => add_segment(scope, &body, AbsSegment::parse),
            LoadSegment::AbsoluteTask => add_segment(scope, &body, TaskSegment::parse),
            LoadSegment::AbsolutePointer => add_segment(scope, &body, TaskPointers::parse),
            LoadSegment::TaskCtrl1 => add_segment(scope, &body, TaskControl1::parse),
            LoadSegment::TaskCtrl2 => add_segment(scope, &body, TaskControl2::parse),
            LoadSegment::RelativeData => add_segment(scope, &body, RelSegment::parse),
            LoadSegment::Err | LoadSegment::Other(_) => scope.undissected(FindingKind::NotUnderstood),
        }
    }
}

impl Dissect for LoadControl {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let event = self.event();

        scope.group("load", "Load control", FieldValue::Text(event.to_string().into()), |scope| {
            match *self {
                Self::InProperty { event } => scope.named("load.event", "Load event", 8, u8::from(event), event),
                Self::InMemory { machine, event } => {
                    match LsmMachine::try_from(machine) {
                        Ok(name) => scope.named("load.machine", "State machine", 4, machine, name),
                        Err(_) => scope.number("load.machine", "State machine", 4, machine),
                    }
                    scope.named("load.event", "Load event", 4, u8::from(event), event);
                }
            }

            if event == LoadEvent::AdditionalLoadControls {
                self.segment(scope);
            } else {
                // A record has the same length for every event.
                scope.padding();
            }
        });
    }
}

// ================================================================================
// Segments
// ================================================================================

/// Adds a segment if its record has the length that they all have, with
/// reserved octets at its end.
fn add_segment<S: Dissect>(scope: &mut Scope<'_>, body: &[u8], parse: impl FnOnce(&[u8]) -> Option<S>) {
    match parse(body).filter(|_| body.len() == AbsSegment::RECORD_LEN) {
        Some(segment) => scope.add(&segment),
        None => scope.undissected(FindingKind::NotUnderstood),
    }
}

impl Dissect for AbsSegment {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.hex("load.start", "Start address", 16, self.start_address);
        scope.number("load.length", "Length", 16, self.length);
        scope.number("load.read_level", "Read level", 4, self.access_attributes >> 4);
        scope.number("load.write_level", "Write level", 4, self.access_attributes & 0x0F);
        scope.hex("load.memory_type", "Memory type", 8, self.memory_type);
        scope.hex("load.memory_attributes", "Memory attributes", 8, self.memory_attributes);
        scope.reserved(8);
    }
}

impl Dissect for TaskSegment {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let [m0, m1, a0, a1, version] = self.application_id;

        scope.hex("load.start", "Start address", 16, self.start_address);
        scope.number("load.pei_type", "PEI type", 8, self.pei_type);
        scope.hex("load.manufacturer", "Manufacturer", 16, u16::from_be_bytes([m0, m1]));
        scope.hex("load.application", "Application number", 16, u16::from_be_bytes([a0, a1]));
        scope.hex("load.version", "Application version", 8, version);
    }
}

impl Dissect for TaskPointers {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.hex("load.init", "Init address", 16, self.init);
        scope.hex("load.save", "Save address", 16, self.save);
        scope.hex("load.pei_handler", "PEI handler address", 16, self.pei_handler);
        scope.reserved(16);
    }
}

impl Dissect for TaskControl1 {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.hex("load.objects", "Interface object address", 16, self.address);
        scope.number("load.object_count", "Number of interface objects", 8, self.count);
        scope.reserved(40);
    }
}

impl Dissect for TaskControl2 {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.hex("load.callback", "Callback address", 16, self.callback);
        scope.hex("load.object_table", "Group object table address", 16, self.object_table);
        scope.hex("load.segment_0", "Group object segment 0", 16, self.segment_0);
        scope.hex("load.segment_1", "Group object segment 1", 16, self.segment_1);
    }
}

impl Dissect for RelSegment {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("load.size", "Requested memory size", 32, self.requested_memory_size);
        scope.hex("load.mode", "Mode", 8, self.mode);
        scope.hex("load.fill", "Fill octet", 8, self.fill);
        // The device calculates it, so a client sends 0.
        scope.octets("load.crc", "CRC", 2);
    }
}
