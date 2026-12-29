//! Frames as they are on RF (03/02/05 §6.1.2), with the check octets of their
//! blocks and without preamble and postamble, as bus monitor mode delivers them
//! (03/06/03 §4.1.5.8.2.2).
//!
//! ```text
//! | first block      | 2 | second block: header, data | 2 | data      | 2 |
//!   10 octets          ^   up to 16 octets              ^   up to 16
//!                      └── check octets ────────────────┴───────────────┘
//! ```
//!
//! A telegram that ends in the second block is read where it is. The check
//! octets interrupt a longer one, so what it carries is put together as a source
//! of its own, and the frame shows the data of each block as octets.

use zweidraehte_proto::encoding::cemi::RfSignalStrength;
use zweidraehte_proto::encoding::rf;
use zweidraehte_proto::messages::knx::{Ctrl1Field, Ctrl2Field};

use crate::dissect::Dissect;
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::link::{AddressTypeFlag, Addresses, ExtendedFormat, LinkHeader};
use crate::scope::Scope;

/// A frame of any kind.
pub(crate) struct RawFrame;

impl Dissect for RawFrame {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let Some(first) = FirstBlock::parse(scope.remaining()) else {
            scope.undissected(FindingKind::CutOff);
            return;
        };
        scope.add(&first);

        // Another system on the same frequency.
        if !first.is_knx() {
            scope.undissected(FindingKind::NotUnderstood);
            return;
        }

        let rest = Blocks { octets: scope.remaining(), len: first.len_behind() };
        let Some(&control) = rest.octets.first() else {
            scope.finding(FindingKind::CutOff);
            return;
        };

        match DataFrame::parse(rest) {
            Some(frame) => scope.add(&frame),
            None => scope.add(&OtherFrame { control, blocks: rest }),
        }
        scope.surplus();
    }
}

// ================================================================================
// Blocks
// ================================================================================

/// 03/02/05 §6.1.2.4
struct FirstBlock<'a> {
    octets: &'a [u8; rf::BLOCK1_LEN],
}

impl<'a> FirstBlock<'a> {
    /// `None` if the block or its check octets are not complete.
    fn parse(frame: &'a [u8]) -> Option<Self> {
        let (octets, behind) = frame.split_first_chunk()?;

        (behind.len() >= rf::BLOCK_CRC_LEN).then_some(Self { octets })
    }

    fn length(&self) -> u8 {
        self.octets[rf::LEN_IDX]
    }

    fn is_knx(&self) -> bool {
        self.octets[rf::C_FIELD_IDX] == rf::C_FIELD && self.octets[rf::ESC_IDX] == rf::ESC
    }

    /// Octets in the blocks after this one, without check octets. The length
    /// counts all but itself.
    fn len_behind(&self) -> usize {
        (usize::from(self.length()) + 1).saturating_sub(rf::BLOCK1_LEN)
    }
}

impl Dissect for FirstBlock<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        /// Reserved for a later use of the length.
        const RESERVED_LENGTH: u8 = 0xFF;

        let info = self.octets[rf::RF_INFO1_IDX];
        let strength = RfSignalStrength::from(info >> 2 & 0b11);

        scope.group("rf.first_block", "First block", FieldValue::None, |scope| {
            scope.number("rf.length", "Length", 8, self.length());
            if self.is_knx() && (self.len_behind() == 0 || self.length() == RESERVED_LENGTH) {
                scope.finding_here(FindingKind::UndefinedValue);
            }
            scope.hex("rf.c_field", "C field", 8, self.octets[rf::C_FIELD_IDX]);
            scope.hex("rf.escape", "Esc", 8, self.octets[rf::ESC_IDX]);

            if !self.is_knx() {
                scope.octets("rf.data", "Data", rf::BLOCK1_LEN - rf::RF_INFO1_IDX);
                scope.add(&CheckOctets { block: self.octets });
                return;
            }

            scope.flag("rf.route_last", "Route last", info & 0x80 != 0, ["No", "Yes"]);
            scope.reserved(3);
            scope.named("rf.strength", "Signal strength at retransmitter", 2, u8::from(strength), strength);
            scope.flag("rf.battery", "Battery", info & rf::RF_INFO1_BATTERY_OK != 0, ["Weak", "OK"]);
            let is_unidirectional = info & rf::RF_INFO1_UNIDIR != 0;
            scope.flag("rf.unidirectional", "Sender", is_unidirectional, ["Bidirectional", "Unidirectional"]);

            // The second block says which of the two it is.
            scope.octets("rf.sender", "Serial number or domain address", rf::SN_DOA_LEN);
            scope.add(&CheckOctets { block: self.octets });
        });
    }
}

/// The octets behind a whole `block`. There may be less than both of them.
struct CheckOctets<'a> {
    block: &'a [u8],
}

impl Dissect for CheckOctets<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        const KEY: &str = "rf.check";
        const LABEL: &str = "Check octets";

        match *scope.remaining() {
            [] => {}
            [first] => scope.hex(KEY, LABEL, 8, first),
            [high, low, ..] => {
                let found = u16::from_be_bytes([high, low]);
                let expected = rf::block_crc(self.block);

                scope.hex(KEY, LABEL, 16, found);
                if found != expected {
                    scope.finding_here(FindingKind::WrongBlockChecksum { expected, found });
                }
            }
        }
    }
}

/// The blocks behind the first one.
#[derive(Clone, Copy)]
struct Blocks<'a> {
    /// As received, up to the end of the frame.
    octets: &'a [u8],
    /// Octets that the frame announces, without check octets.
    len: usize,
}

impl<'a> Blocks<'a> {
    /// Each block as far as it is there, without its check octets, and the
    /// length that it should have.
    fn iter(self) -> impl Iterator<Item = (&'a [u8], usize)> {
        self.octets.chunks(rf::BLOCK_LEN + rf::BLOCK_CRC_LEN).zip(0..self.len.div_ceil(rf::BLOCK_LEN)).map(
            move |(chunk, index)| {
                let len = (self.len - index * rf::BLOCK_LEN).min(rf::BLOCK_LEN);

                (&chunk[..len.min(chunk.len())], len)
            },
        )
    }

    fn is_complete(self) -> bool {
        self.octets.len() >= self.len + self.len.div_ceil(rf::BLOCK_LEN) * rf::BLOCK_CRC_LEN
    }

    /// Adds the data of each block and its check octets. The first `shown`
    /// octets have fields already.
    fn dissect(self, scope: &mut Scope<'_>, mut shown: usize, is_secret: bool) {
        for (block, len) in self.iter() {
            let count = block.len().saturating_sub(shown);
            shown = 0;
            // The frame ended with the header.
            if scope.remaining().is_empty() {
                break;
            }

            scope.group("rf.block", "Block", FieldValue::None, |scope| {
                scope.octets("rf.data", "Data", count);
                if is_secret && count > 0 {
                    scope.mark_secret();
                }
                if block.len() == len {
                    scope.add(&CheckOctets { block });
                }
            });
        }
    }
}

// ================================================================================
// L_Data (03/02/05 §6.1.2.5 and §6.1.2.6)
// ================================================================================

/// The upper half of the KNX control field (03/02/05 §6.1.3, Table 18). Returns
/// whether it is a frame with an `L_Data` in it, too.
fn frame_type(control: u8) -> (&'static str, bool) {
    match control >> 4 {
        0x0 => ("Asynchronous", true),
        0x1 => ("Fast_ACK", false),
        0x4 => ("Synchronous", true),
        0x5 => ("BiBat Sync", false),
        0x6 => ("BiBat Help Call", false),
        0x7 => ("BiBat Help Call Response", false),
        0x8 => ("RF Multi, asynchronous", true),
        0x9 => ("RF Multi, asynchronous, Fast_ACK requested", true),
        0xA => ("RF Multi Repeater Acknowledge", false),
        _ => ("Reserved", false),
    }
}

/// Octets of the second block in front of the TPDU.
const HEADER_LEN: usize = rf::BLOCK2_PAYLOAD_IDX - rf::BLOCK1_LEN;

struct DataFrame<'a> {
    blocks: Blocks<'a>,
    control: u8,
    lpci: u8,
    header: LinkHeader,
}

impl<'a> DataFrame<'a> {
    /// `None` if it is a frame of another type, or not even has the header.
    fn parse(blocks: Blocks<'a>) -> Option<Self> {
        /// RF has no priority and no flag for repetitions. These are the bits
        /// of a standard frame that is neither urgent nor a repetition.
        const CONTROL_1: u8 = 0xBC;

        let &[control, s0, s1, d0, d1, lpci] = blocks.octets.first_chunk::<HEADER_LEN>()?;
        let length = blocks.len.checked_sub(HEADER_LEN + 1)?;
        if !frame_type(control).1 {
            return None;
        }

        // The repetition counter is where other media have the hop count.
        let control_2 = Ctrl2Field::new(lpci & (rf::LPCI1_AT | rf::LPCI1_RC_MASK) | control & 0x0F);
        // With the serial number of its sender, a broadcast is for every domain.
        let is_system_broadcast = lpci & rf::LPCI1_AET == 0;

        Some(Self {
            blocks,
            control,
            lpci,
            header: LinkHeader {
                control_1: Ctrl1Field::new(CONTROL_1),
                control_2,
                addresses: Addresses::new([s0, s1], [d0, d1], control_2, is_system_broadcast),
                length: u8::try_from(length).expect("the length field has one octet"),
            },
        })
    }
}

impl Dissect for DataFrame<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let LinkHeader { control_2, addresses, .. } = &self.header;
        scope.summary.service = "L_Data".into();
        // The summary has no priority, as the frame has none.
        scope.summary.source = Some(addresses.source);
        scope.summary.destination = Some(addresses.destination);

        scope.group("ldata", "Link layer", FieldValue::None, |scope| {
            let frame_number = (self.lpci & rf::LPCI1_LFN_MASK) >> rf::LPCI1_LFN_SHIFT;
            let has_domain = self.lpci & rf::LPCI1_AET != 0;

            scope.named("rf.frame_type", "RF frame type", 4, self.control >> 4, frame_type(self.control).0);
            scope.add(&ExtendedFormat(*control_2));
            scope.add(addresses);
            scope.add(&AddressTypeFlag(*control_2));
            scope.number("rf.repetition", "Repetition counter", 3, control_2.hop_count());
            scope.number("rf.frame_number", "Frame number", 3, frame_number);
            let kinds = ["Serial number", "Domain address"];
            scope.flag("rf.extension_type", "Address extension type", has_domain, kinds);
        });

        if self.blocks.len <= rf::BLOCK_LEN {
            let present = self.blocks.len.min(self.blocks.octets.len());

            scope.add(&self.header.tpdu(rf::BLOCK_CRC_LEN));
            scope.add(&CheckOctets { block: &self.blocks.octets[..present] });
        } else {
            let octets: Vec<u8> = self.blocks.iter().flat_map(|(block, _)| block).copied().collect();
            // Where only check octets are missing, the telegram is cut off all
            // the same.
            let trailer_len = usize::from(!self.blocks.is_complete());
            let tpdu = self.header.tpdu(trailer_len);

            let has_secret = scope.reassembled(&octets[HEADER_LEN..], |scope| scope.add(&tpdu));
            self.blocks.dissect(scope, HEADER_LEN, has_secret);
        }
    }
}

// ================================================================================
// Frames without L_Data
// ================================================================================

/// Its blocks have their check octets, whatever is in them.
///
/// TODO: The fields of Fast_ACK (03/02/05 §6.5.4), BiBat (§6.3.6) and the
/// repeater acknowledge of RF Multi (§6.6).
struct OtherFrame<'a> {
    control: u8,
    blocks: Blocks<'a>,
}

impl Dissect for OtherFrame<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let (name, is_data) = frame_type(self.control);
        if !is_data {
            scope.summary.service = name.into();
        }
        if !self.blocks.is_complete() {
            scope.finding(FindingKind::CutOff);
        }

        // Nothing is announced behind the first block, which has a finding.
        if self.blocks.len == 0 {
            return;
        }
        scope.named_hex("rf.control", "KNX control field", 8, self.control, name);
        scope.finding_here(FindingKind::NotUnderstood);
        self.blocks.dissect(scope, 1, false);
    }
}
