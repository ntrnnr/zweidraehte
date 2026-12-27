//! The transport layer (03/03/04 §2).

use zweidraehte_proto::messages::knx::{AddressType, ControlType, DataControl, Numbered, Tpci, TpciField};

use crate::apdu::Apdu;
use crate::dissect::Dissect;
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::scope::Scope;

/// A TPCI, and what it carries.
pub(crate) struct Tpdu {
    /// Octets that the frame announces.
    pub len: usize,
    /// Octets that have to come after the TPDU.
    pub trailer_len: usize,
    /// What the parsers of `proto` have in front of a TPDU: control field,
    /// source, destination, and address type with hop count.
    pub header: [u8; 6],
    pub address_type: AddressType,
}

impl Dissect for Tpdu {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let present = scope.remaining().len();
        let octets = &scope.remaining()[..self.len.min(present)];

        if let Some(&first) = octets.first() {
            let tpci = TransportControl::new(first, self.address_type);
            scope.add(&tpci);

            match tpci.field.dc() {
                DataControl::Control => {
                    scope.summary.service = tpci.name().into();

                    // Nothing comes after the TPCI of a control telegram.
                    let surplus = octets.len() - 1;
                    if surplus > 0 {
                        let label = "Behind the control telegram";
                        scope.group_of(surplus, "tpci.surplus", label, FieldValue::None, |_| ());
                    }
                }
                DataControl::Data => scope.add(&Apdu::new(self.header, octets)),
            }
        }

        if present < self.len + self.trailer_len {
            scope.finding(FindingKind::CutOff);
            // A part of a value looks like another value.
            scope.summary.value = None;
            scope.summary.value_text = None;
        }
    }
}

/// The TPCI.
struct TransportControl {
    field: TpciField,
    service: Option<Tpci>,
    /// `T_Data_Tag_Group` (03/03/04 §2), which `proto` does not know, as no
    /// stack of ours has a use for it.
    is_tag_group: bool,
}

impl TransportControl {
    fn new(octet: u8, address_type: AddressType) -> Self {
        Self {
            field: TpciField::new(octet),
            service: Tpci::from_octet(octet, address_type),
            is_tag_group: address_type != AddressType::Individual && octet & 0xFC == 0b0000_0100,
        }
    }

    fn name(&self) -> &'static str {
        match self.service {
            Some(Tpci::DataBroadcast) => "T_Data_Broadcast",
            Some(Tpci::DataSystemBroadcast) => "T_Data_SystemBroadcast",
            Some(Tpci::DataGroup) => "T_Data_Group",
            Some(Tpci::DataIndividual) => "T_Data_Individual",
            Some(Tpci::DataConnected(_)) => "T_Data_Connected",
            Some(Tpci::Connect) => "T_Connect",
            Some(Tpci::Disconnect) => "T_Disconnect",
            Some(Tpci::Ack(_)) => "T_ACK",
            Some(Tpci::Nack(_)) => "T_NAK",
            None if self.is_tag_group => "T_Data_Tag_Group",
            None => "Reserved TPCI",
        }
    }
}

impl Dissect for TransportControl {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let field = &self.field;

        scope.group("tpci", "Transport layer", FieldValue::Text(self.name().into()), |scope| {
            scope.named("tpci.type", "Type", 1, bool::from(field.dc()), field.dc());
            scope.named("tpci.numbered", "Numbering", 1, bool::from(field.n()), field.n());

            match field.n() {
                Numbered::Numbered => scope.number("tpci.sequence", "Sequence number", 4, field.seqno()),
                Numbered::Unnumbered if self.is_tag_group => {
                    scope.named("tpci.kind", "Kind", 4, field.seqno(), "Tag group");
                }
                Numbered::Unnumbered => scope.reserved(4),
            }

            if field.dc() == DataControl::Control {
                let control: ControlType = field.ctrl_type();
                scope.named("tpci.control", "Control", 2, u8::from(control), control);
            }
        });
        if self.service.is_none() && !self.is_tag_group {
            scope.finding_here(FindingKind::UndefinedValue);
        }
    }
}
