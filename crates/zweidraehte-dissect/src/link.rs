//! What L_Data has in common in cEMI and on the media.

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::messages::knx::{AddressType, Ctrl1Field, Ctrl2Field, FrameType, Priority};

use crate::dissect::Dissect;
use crate::field::{Destination, FieldValue};
use crate::finding::FindingKind;
use crate::scope::Scope;
use crate::tpdu::Tpdu;

/// Control fields, addresses and length, wherever they are in the frame.
pub(crate) struct LinkHeader {
    pub control_1: Ctrl1Field,
    pub control_2: Ctrl2Field,
    pub addresses: Addresses,
    /// Counts from the octet after the TPCI.
    pub length: u8,
}

impl LinkHeader {
    pub fn summarize(&self, scope: &mut Scope<'_>) {
        scope.summary.source = Some(self.addresses.source);
        scope.summary.destination = Some(self.addresses.destination);
        scope.summary.priority = Some(self.control_1.priority());
    }

    /// The TPDU behind this header, with `trailer_len` octets after it.
    pub fn tpdu(&self, trailer_len: usize) -> Tpdu {
        let [s0, s1, d0, d1] = self.addresses.octets();

        // Bit 6 is reserved and always 0 in the internal format. Bit 4 is the
        // flag for system broadcasts, which only cEMI has in this octet.
        let mut control_1 = u8::from(self.control_1) & 0xBF;
        if self.addresses.destination == Destination::SystemBroadcast {
            control_1 &= 0xEF;
        }

        Tpdu {
            len: usize::from(self.length) + 1,
            trailer_len,
            // The fields of an extended frame are where a standard one has them.
            header: [control_1, s0, s1, d0, d1, u8::from(self.control_2)],
            address_type: self.addresses.address_type(),
        }
    }
}

// ================================================================================
// Control fields
// ================================================================================

impl Dissect for FrameType {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.named("ldata.frame_type", "Frame type", 1, bool::from(*self), self);
    }
}

impl Dissect for Priority {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.named("ldata.priority", "Priority", 2, u8::from(*self), self);
    }
}

/// Address type and hop count, without the extended frame format that they
/// share an octet with in an extended frame.
pub(crate) struct AddressFlags(pub Ctrl2Field);

impl Dissect for AddressFlags {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&AddressTypeFlag(self.0));
        scope.number("ldata.hop_count", "Hop count", 3, self.0.hop_count());
    }
}

pub(crate) struct AddressTypeFlag(pub Ctrl2Field);

impl Dissect for AddressTypeFlag {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.flag("ldata.address_type", "Address type", self.0.is_group_addressed(), ["Individual", "Group"]);
    }
}

pub(crate) struct ExtendedFormat(pub Ctrl2Field);

impl Dissect for ExtendedFormat {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let format = self.0.extended_frame_format();
        let name = match (self.0.is_group_addressed(), format) {
            (_, 0b0000) => "Standard",
            (true, 0b0100..=0b0111) => "Zone addressed",
            _ => "Reserved",
        };
        scope.named("ldata.format", "Extended frame format", 4, format, name);
    }
}

impl Dissect for Ctrl2Field {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&AddressFlags(*self));
        scope.add(&ExtendedFormat(*self));
    }
}

/// The length octet of all frames but the standard one of TP1.
pub(crate) struct LengthOctet(pub u8);

impl Dissect for LengthOctet {
    fn dissect(&self, scope: &mut Scope<'_>) {
        /// Escape code for later extensions (03/02/02 §2.2.5.6).
        const ESCAPE: u8 = 0xFF;

        scope.number("ldata.length", "Length", 8, self.0);
        if self.0 == ESCAPE {
            scope.finding_here(FindingKind::UndefinedValue);
        }
    }
}

// ================================================================================
// Addresses
// ================================================================================

/// Who sent a frame and whom it is for.
pub(crate) struct Addresses {
    pub source: IndividualAddress,
    pub destination: Destination,
    destination_octets: [u8; 2],
}

impl Addresses {
    pub fn new(source: [u8; 2], destination: [u8; 2], control: Ctrl2Field, is_system_broadcast: bool) -> Self {
        // The extended frame formats 01xxb address a zone (03/02/02 §2.2.5.3,
        // Figure 34).
        let is_zone = control.is_group_addressed() && control.extended_frame_format() & 0b1100 == 0b0100;

        Self {
            source: IndividualAddress::from_bytes(&source),
            destination: if is_zone {
                Destination::Zone(u16::from_be_bytes(destination))
            } else if !control.is_group_addressed() {
                Destination::Individual(IndividualAddress::from_bytes(&destination))
            } else if destination != [0, 0] {
                Destination::Group(GroupAddress::from_bytes(&destination))
            } else if is_system_broadcast {
                Destination::SystemBroadcast
            } else {
                Destination::Broadcast
            },
            destination_octets: destination,
        }
    }

    /// As they are in every kind of frame: source, then destination.
    fn octets(&self) -> [u8; 4] {
        let [s0, s1] = [self.source.as_bytes()[0], self.source.as_bytes()[1]];
        let [d0, d1] = self.destination_octets;

        [s0, s1, d0, d1]
    }

    fn address_type(&self) -> AddressType {
        match self.destination {
            Destination::Individual(_) => AddressType::Individual,
            Destination::Broadcast => AddressType::Broadcast,
            Destination::SystemBroadcast => AddressType::SystemBroadcast,
            Destination::Group(_) | Destination::Zone(_) | Destination::PollGroup(_) => AddressType::Group,
        }
    }
}

impl Dissect for Addresses {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.individual("ldata.source", "Source", self.source);

        let broadcast = |name: &'static str| FieldValue::Named { code: 0, name: name.into() };
        let value = match self.destination {
            Destination::Individual(address) => FieldValue::Individual(address),
            Destination::Group(address) => FieldValue::Group(address),
            Destination::Broadcast => broadcast("Broadcast"),
            Destination::SystemBroadcast => broadcast("System broadcast"),
            Destination::Zone(_) | Destination::PollGroup(_) => {
                FieldValue::Hex(u16::from_be_bytes(self.destination_octets).into())
            }
        };
        scope.value("ldata.destination", "Destination", 16, value);
    }
}

// ================================================================================
// L_Poll_Data
// ================================================================================

/// What the slaves said in each of the slots of a poll.
pub(crate) struct PollAnswers {
    pub slots: u8,
}

impl Dissect for PollAnswers {
    fn dissect(&self, scope: &mut Scope<'_>) {
        /// Stands for no answer.
        const FILL: u8 = 0xFE;

        for &answer in scope.remaining().iter().take(self.slots.into()) {
            if answer == FILL {
                scope.named_hex("poll.data", "Slot", 8, answer, "No answer");
            } else {
                scope.hex("poll.data", "Slot", 8, answer);
            }
        }
    }
}

/// Sender, group and number of slots of a poll.
pub(crate) struct PollHeader {
    pub source: IndividualAddress,
    pub poll_group: u16,
    pub slots: u8,
}

impl PollHeader {
    pub fn new([s0, s1, d0, d1, slots]: [u8; 5]) -> Self {
        Self {
            source: IndividualAddress::from_bytes(&[s0, s1]),
            poll_group: u16::from_be_bytes([d0, d1]),
            slots: slots & 0x0F,
        }
    }

    pub fn answers(&self) -> PollAnswers {
        PollAnswers { slots: self.slots }
    }

    pub fn summarize(&self, scope: &mut Scope<'_>) {
        scope.summary.source = Some(self.source);
        scope.summary.destination = Some(Destination::PollGroup(self.poll_group));
    }
}

impl Dissect for PollHeader {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.individual("poll.source", "Source", self.source);
        scope.hex("poll.group", "Poll group address", 16, self.poll_group);
        scope.reserved(4);
        scope.number("poll.slots", "Number of slots", 4, self.slots);
    }
}
