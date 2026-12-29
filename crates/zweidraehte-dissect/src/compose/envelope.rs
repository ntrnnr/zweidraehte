//! What a telegram has around its service.

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::encoding::cemi::{CemiMessageCode, knx_to_cemi_message};
use zweidraehte_proto::messages::knx::{
    AckType, Confirm, DestinationAddress, FrameType, KnxMessageBuffer, Priority, Repetition, ServiceType, Tpci, offsets,
};

use crate::field::{Destination, Dissection, Field, FieldValue};

use super::NO_SOURCE;

/// The longest TPDU: its length octet does not count the first one, and FFh is
/// an escape code (03/03/02 §2.2.5).
pub const MAX_TPDU_LEN: usize = 255;

/// Octets behind the first one that fit into a standard frame.
const STANDARD_FRAME_LEN: usize = 15;

/// Hop count of a telegram that nobody chose another one for.
const DEFAULT_HOP_COUNT: u8 = 6;

/// How a telegram finds whom it is for (03/03/04 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CommunicationMode {
    Group,
    Broadcast,
    SystemBroadcast,
    /// To a device, without a connection.
    Individual,
    /// To a device, in a connection.
    Connected,
}

/// Whom a telegram is for, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Recipient {
    Group(GroupAddress),
    Broadcast,
    SystemBroadcast,
    Individual(IndividualAddress),
    /// The sequence number, 0 to 15, is that of a data telegram. A control
    /// telegram has its own.
    Connected {
        address: IndividualAddress,
        sequence: u8,
    },
}

impl Recipient {
    pub const fn mode(self) -> CommunicationMode {
        match self {
            Self::Group(_) => CommunicationMode::Group,
            Self::Broadcast => CommunicationMode::Broadcast,
            Self::SystemBroadcast => CommunicationMode::SystemBroadcast,
            Self::Individual(_) => CommunicationMode::Individual,
            Self::Connected { .. } => CommunicationMode::Connected,
        }
    }

    /// The device that the telegram is for, if it is for one.
    pub const fn device(self) -> Option<IndividualAddress> {
        match self {
            Self::Individual(address) | Self::Connected { address, .. } => Some(address),
            Self::Group(_) | Self::Broadcast | Self::SystemBroadcast => None,
        }
    }

    const fn data_control(self) -> Tpci {
        match self {
            Self::Group(_) => Tpci::DataGroup,
            Self::Broadcast => Tpci::DataBroadcast,
            Self::SystemBroadcast => Tpci::DataSystemBroadcast,
            Self::Individual(_) => Tpci::DataIndividual,
            Self::Connected { sequence, .. } => Tpci::DataConnected(sequence & 0x0F),
        }
    }

    const fn destination(self) -> DestinationAddress {
        match self {
            Self::Group(address) => DestinationAddress::Group(address),
            Self::Broadcast => DestinationAddress::Broadcast,
            Self::SystemBroadcast => DestinationAddress::SystemBroadcast,
            Self::Individual(address) | Self::Connected { address, .. } => DestinationAddress::Individual(address),
        }
    }
}

/// Addresses and flags of an `L_Data.req`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Envelope {
    /// With 0.0.0, the interface sends with its own address.
    pub source: IndividualAddress,
    pub recipient: Recipient,
    pub priority: Priority,
    /// 0 to 7. Couplers do not pass a telegram with 0 on.
    pub hop_count: u8,
}

impl Envelope {
    /// An envelope without addresses. Group telegrams have a low priority, and
    /// all others that of the system.
    pub fn new(mode: CommunicationMode) -> Self {
        let nobody = IndividualAddress([0, 0]);
        let recipient = match mode {
            CommunicationMode::Group => Recipient::Group(GroupAddress([0, 0])),
            CommunicationMode::Broadcast => Recipient::Broadcast,
            CommunicationMode::SystemBroadcast => Recipient::SystemBroadcast,
            CommunicationMode::Individual => Recipient::Individual(nobody),
            CommunicationMode::Connected => Recipient::Connected { address: nobody, sequence: 0 },
        };
        let priority = if mode == CommunicationMode::Group { Priority::Low } else { Priority::System };

        Self { source: NO_SOURCE, recipient, priority, hop_count: DEFAULT_HOP_COUNT }
    }

    /// The envelope of a telegram that was seen.
    pub(super) fn of(dissection: &Dissection) -> Option<Self> {
        let number = |key: &str| {
            let mut fields = dissection.layers.iter().flat_map(Field::descendants);

            match fields.find(|field| field.key.as_str() == key)?.value {
                FieldValue::Number(value) | FieldValue::Named { code: value, .. } => u8::try_from(value).ok(),
                _ => None,
            }
        };
        let summary = &dissection.summary;
        let is_numbered = number("tpci.numbered")? != 0;

        let recipient = match summary.destination? {
            Destination::Group(address) => Recipient::Group(address),
            Destination::Broadcast => Recipient::Broadcast,
            Destination::SystemBroadcast => Recipient::SystemBroadcast,
            Destination::Individual(address) if is_numbered => {
                Recipient::Connected { address, sequence: number("tpci.sequence")? }
            }
            Destination::Individual(address) => Recipient::Individual(address),
            Destination::PollGroup(_) | Destination::Zone(_) => return None,
        };

        Some(Self {
            source: summary.source?,
            recipient,
            // A frame on RF has neither of them.
            priority: summary.priority.unwrap_or(Self::new(recipient.mode()).priority),
            hop_count: number("ldata.hop_count").unwrap_or(DEFAULT_HOP_COUNT),
        })
    }

    /// The same for a control telegram. Only some of them are numbered, and all
    /// are about a connection.
    pub(super) fn of_connection(self) -> Self {
        let recipient = match self.recipient.device() {
            Some(address) => Recipient::Connected { address, sequence: 0 },
            None => self.recipient,
        };

        Self { recipient, ..self }
    }

    /// The cEMI message with a service. `apdu` starts with the octet that has
    /// the first two bits of the APCI; its others are not used.
    ///
    /// `None` if it is empty or too long for a frame.
    pub fn message(&self, apdu: &[u8]) -> Option<Vec<u8>> {
        self.frame(self.recipient.data_control(), apdu)
    }

    /// The cEMI message with a control telegram. It goes to a device, and has
    /// no address for any other recipient.
    pub(super) fn control_message(&self, control: Tpci) -> Option<Vec<u8>> {
        let address = self.recipient.device().unwrap_or(NO_SOURCE);

        Self { recipient: Recipient::Individual(address), ..self.clone() }.frame(control, &[0])
    }

    fn frame(&self, control: Tpci, tpdu: &[u8]) -> Option<Vec<u8>> {
        if tpdu.is_empty() || tpdu.len() > MAX_TPDU_LEN {
            return None;
        }
        let is_standard = tpdu.len() - 1 <= STANDARD_FRAME_LEN;

        let mut octets = vec![0; offsets::MSG_TPCI];
        octets.extend(tpdu);
        let mut telegram = KnxMessageBuffer::new(octets, ServiceType::L_Data_Req);

        let field = telegram.ctrl_field_mut();
        field.set_ft(if is_standard { FrameType::Standard } else { FrameType::Extended });
        field.set_r(Repetition::AllowRepetition);
        field.set_priority(self.priority);
        field.set_a(AckType::AckDontCare);
        field.set_c(Confirm::NoError);

        telegram.set_hop_count(self.hop_count & 0x07);
        telegram.set_source_addr(self.source);
        telegram.set_dest_addr(self.recipient.destination());
        telegram.set_tpci(control);

        let mut octets = telegram.into_inner();
        let len = octets.len();
        octets.resize(len + 3, 0);
        knx_to_cemi_message(&mut octets, 0, len, CemiMessageCode::LDataReq);

        Some(octets)
    }
}
