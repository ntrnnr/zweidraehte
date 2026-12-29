//! Frames as they are on TP1 (03/02/02 §2.2) and PL110 (03/02/03 §4.1.7).

use zweidraehte_proto::encoding::tp1::calculate_tp1_checksum;
use zweidraehte_proto::messages::knx::{Ctrl1Field, Ctrl2Field, FrameType};

use crate::dissect::Dissect;
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::link::{AddressFlags, Addresses, LengthOctet, LinkHeader, PollHeader};
use crate::scope::Scope;

/// A frame of any kind. The control field tells them apart (03/02/02 §2.2.2,
/// Figure 28).
///
/// The data frames of PL110 are those of TP1 with one octet more. It has
/// acknowledgements of its own, and no polling.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawFrame {
    Tp1,
    Pl110,
}

impl Dissect for RawFrame {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let frame = scope.remaining();
        let Some(&control) = frame.first() else {
            scope.finding(FindingKind::CutOff);
            return;
        };

        if *self == Self::Pl110 && frame.len() == 1 {
            scope.add(&PowerLineAcknowledgement(control));
        } else if *self == Self::Tp1 && control & 0b0011_0011 == 0 {
            scope.add(&Acknowledgement(control));
        } else if *self == Self::Tp1 && control == PollFrame::CONTROL {
            scope.summary.service = "L_Poll_Data".into();
            scope.add_parsed(PollFrame::parse(frame));
        } else if control & 0b0101_0011 == 0b0001_0000 {
            scope.summary.service = "L_Data".into();
            scope.add_parsed(DataFrame::parse(frame, *self));
        } else {
            scope.undissected(FindingKind::NotUnderstood);
        }
    }
}

/// 03/02/02 §2.2.7
struct Acknowledgement(u8);

impl Dissect for Acknowledgement {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let (name, is_defined) = match self.0 {
            0xCC => ("ACK", true),
            0x0C => ("NAK", true),
            0xC0 => ("BUSY", true),
            // Two devices answered at the same time. It counts as BUSY.
            0x00 => ("NAK + BUSY", true),
            _ => ("Unknown acknowledgement", false),
        };
        scope.summary.service = name.into();

        scope.named_hex("ack", "Acknowledgement", 8, self.0, name);
        if !is_defined {
            scope.finding_here(FindingKind::UndefinedValue);
        }
        scope.surplus();
    }
}

/// 03/02/03 §4.2.3
struct PowerLineAcknowledgement(u8);

impl Dissect for PowerLineAcknowledgement {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let name = if self.0 == 0xCC { "ACK" } else { "NAK" };
        scope.summary.service = name.into();

        scope.named_hex("ack", "Acknowledgement", 8, self.0, name);
        // Anything that is not an ACK counts as a NAK, and only one octet is
        // sent for it.
        if !matches!(self.0, 0xCC | 0x0C) {
            scope.finding_here(FindingKind::UndefinedValue);
        }
    }
}

/// The octet behind a frame, over all `checked` ones before it
/// (03/02/02 §2.2.4.6). Nothing is added if the frame ends without it.
struct CheckOctet<'a> {
    checked: &'a [u8],
}

impl CheckOctet<'_> {
    const LEN: usize = 1;
}

impl Dissect for CheckOctet<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let Some(&found) = scope.remaining().first() else { return };
        let expected = calculate_tp1_checksum(self.checked);

        scope.hex("tp1.check", "Check octet", 8, found);
        if found != expected {
            scope.finding_here(FindingKind::WrongChecksum { expected, found });
        }
    }
}

/// The low octet of the domain address, which PL110 has behind the check octet
/// (03/02/03 §4.1.7.2).
struct PowerLineDomain;

impl PowerLineDomain {
    const LEN: usize = 1;
}

impl Dissect for PowerLineDomain {
    fn dissect(&self, scope: &mut Scope<'_>) {
        if let Some(&domain) = scope.remaining().first() {
            scope.hex("pl110.domain", "Domain address", 8, domain);
        }
    }
}

// ================================================================================
// L_Data (03/02/02 §2.2.4 and §2.2.5)
// ================================================================================

struct DataFrame<'a> {
    frame: &'a [u8],
    line: RawFrame,
    /// Octets in front of the TPDU.
    header_len: usize,
    header: LinkHeader,
}

impl<'a> DataFrame<'a> {
    /// Both kinds have the same fields. The extended one has the address type
    /// and the hop count in an octet of their own, and a longer length.
    fn parse(frame: &'a [u8], line: RawFrame) -> Option<Self> {
        let control_1 = Ctrl1Field::new(*frame.first()?);

        let (header_len, control_2, source, destination, length) = match (control_1.ft(), frame) {
            // The low bits are the length, and no extended frame format.
            (FrameType::Standard, &[_, s0, s1, d0, d1, flags, ..]) => {
                (6, Ctrl2Field::new(flags & 0xF0), [s0, s1], [d0, d1], flags & 0x0F)
            }
            (FrameType::Extended, &[_, control_2, s0, s1, d0, d1, length, ..]) => {
                (7, Ctrl2Field::new(control_2), [s0, s1], [d0, d1], length)
            }
            _ => return None,
        };
        // TP1 has no flag for system broadcasts, and PL110 a domain of its own.
        let domain_at = header_len + usize::from(length) + 1 + CheckOctet::LEN;
        let is_system_broadcast = line == RawFrame::Pl110 && frame.get(domain_at) == Some(&0);
        let addresses = Addresses::new(source, destination, control_2, is_system_broadcast);

        Some(Self { frame, line, header_len, header: LinkHeader { control_1, control_2, addresses, length } })
    }
}

impl Dissect for DataFrame<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let LinkHeader { control_1, control_2, addresses, length } = &self.header;
        self.header.summarize(scope);
        scope.summary.is_repeated = !bool::from(control_1.r());

        scope.group("ldata", "Link layer", FieldValue::None, |scope| {
            scope.add(&control_1.ft());
            scope.reserved(1);
            scope.flag("ldata.repeat", "Repeat", bool::from(control_1.r()), ["Repeated", "Not repeated"]);
            // What makes this a data frame.
            scope.number("ldata.fixed", "Always 1", 1, 1u8);
            scope.add(&control_1.priority());
            scope.reserved(2);

            match control_1.ft() {
                FrameType::Standard => {
                    scope.add(addresses);
                    scope.add(&AddressFlags(*control_2));
                    scope.number("ldata.length", "Length", 4, *length);
                }
                FrameType::Extended => {
                    scope.add(control_2);
                    scope.add(addresses);
                    scope.add(&LengthOctet(*length));
                }
            }
        });

        let trailer_len = match self.line {
            RawFrame::Tp1 => CheckOctet::LEN,
            RawFrame::Pl110 => CheckOctet::LEN + PowerLineDomain::LEN,
        };
        let tpdu = self.header.tpdu(trailer_len);
        scope.add(&tpdu);

        let checked_len = (self.header_len + tpdu.len).min(self.frame.len());
        scope.add(&CheckOctet { checked: &self.frame[..checked_len] });
        if self.line == RawFrame::Pl110 {
            scope.add(&PowerLineDomain);
        }
        scope.surplus();
    }
}

// ================================================================================
// L_Poll_Data (03/02/02 §2.2.6)
// ================================================================================

struct PollFrame<'a> {
    /// Everything in front of the check octet.
    request: &'a [u8],
    header: PollHeader,
}

impl<'a> PollFrame<'a> {
    const CONTROL: u8 = 0b1111_0000;

    fn parse(frame: &'a [u8]) -> Option<Self> {
        let (_, rest) = frame.split_first()?;
        let header = PollHeader::new(*rest.first_chunk()?);

        Some(Self { request: &frame[..6], header })
    }
}

impl Dissect for PollFrame<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.header.summarize(scope);

        scope.group("poll", "Poll", FieldValue::None, |scope| {
            scope.hex("poll.control", "Control field", 8, Self::CONTROL);
            scope.add(&self.header);
        });
        if scope.remaining().is_empty() {
            scope.finding(FindingKind::CutOff);
        }
        scope.add(&CheckOctet { checked: self.request });

        // The slaves answer right behind the request, so an interface may take
        // both for one frame.
        if !scope.remaining().is_empty() {
            scope.group("poll.answers", "Poll data", FieldValue::None, |scope| scope.add(&self.header.answers()));
        }
        scope.surplus();
    }
}
