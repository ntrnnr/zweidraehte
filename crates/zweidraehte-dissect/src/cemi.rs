//! cEMI messages (03/06/03 §4.1).

use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::encoding::cemi::{
    AdditionalInfo, AdditionalInfoIter, AdditionalInfoType, BusmonitorStatus, CemiErrorCode, CemiFuncProp,
    CemiLocalMgmt, CemiMessageCode, RfMediumInfo,
};
use zweidraehte_proto::messages::knx::{AckType, AddressType, Confirm, Ctrl1Field, Ctrl2Field, SystemBroadcast};
use zweidraehte_proto::util::packets::ParseBuffer;

use crate::contents::{Access, PropertyData, PropertyId, ReturnCode};
use crate::dissect::Dissect;
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::link::{Addresses, LengthOctet, LinkHeader, PollHeader};
use crate::scope::Scope;
use crate::tpdu::Tpdu;
use crate::{rf, tp1};

/// The medium behind an interface. It decides how the raw frames of bus
/// monitor mode are built, which do not say it themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Medium {
    Tp1,
    Pl110,
    Rf,
    Ip,
    Unknown,
}

/// A message of any kind, which its first octet tells.
pub(crate) struct Message {
    pub medium: Medium,
}

impl Dissect for Message {
    fn dissect(&self, scope: &mut Scope<'_>) {
        use CemiMessageCode as Code;

        let mut octets = scope.remaining();
        let Some(&first) = octets.first() else {
            scope.finding(FindingKind::CutOff);
            return;
        };
        let code = Code::from(first);
        scope.summary.service = code.to_string().into();

        match code {
            // Local management has no additional information (03/06/03 §4.1.7).
            Code::MPropReadReq
            | Code::MPropReadCon
            | Code::MPropWriteReq
            | Code::MPropWriteCon
            | Code::MPropInfoInd => {
                let message = octets.parse::<CemiLocalMgmt<_>>().ok();
                cemi_group(scope, code, |scope| scope.add_parsed(message));
            }
            Code::MFuncPropCommandReq | Code::MFuncPropCommandCon | Code::MFuncPropStateReadReq => {
                let message = octets.parse::<CemiFuncProp<_>>().ok();
                cemi_group(scope, code, |scope| scope.add_parsed(message));
            }
            Code::MResetReq | Code::MResetInd => {
                cemi_group(scope, code, |_| ());
                scope.surplus();
            }
            Code::Other(_) => cemi_group(scope, code, |scope| scope.undissected(FindingKind::NotUnderstood)),

            _ => {
                let mut is_complete = false;
                cemi_group(scope, code, |scope| is_complete = additional_information(scope));

                if is_complete {
                    self.behind_additional_information(scope, code);
                }
            }
        }
    }
}

impl Message {
    fn behind_additional_information(&self, scope: &mut Scope<'_>, code: CemiMessageCode) {
        use CemiMessageCode as Code;

        let octets = scope.remaining();
        match code {
            Code::LDataReq | Code::LDataCon | Code::LDataInd => scope.add_parsed(LinkData::parse(code, octets)),
            Code::LPollDataReq | Code::LPollDataCon => scope.add_parsed(PollData::parse(code, octets)),
            Code::LRawReq | Code::LRawCon | Code::LRawInd | Code::LBusmonInd => match self.medium {
                Medium::Tp1 => scope.add(&tp1::RawFrame::Tp1),
                Medium::Pl110 => scope.add(&tp1::RawFrame::Pl110),
                Medium::Rf => scope.add(&rf::RawFrame),
                // KNX IP has no raw frames.
                Medium::Ip | Medium::Unknown => scope.undissected(FindingKind::NotUnderstood),
            },
            _ => scope.add_parsed(TransportData::parse(octets)),
        }
    }
}

/// The part of a message that only cEMI has, which starts with its code.
fn cemi_group<'a>(scope: &mut Scope<'a>, code: CemiMessageCode, build: impl FnOnce(&mut Scope<'a>)) {
    scope.group("cemi", "cEMI", FieldValue::Text(code.to_string().into()), |scope| {
        scope.named_hex("cemi.code", "Message code", 8, u8::from(code), code);
        build(scope);
    });
}

// ================================================================================
// Additional information (03/06/03 §4.1.4.3)
// ================================================================================

/// Returns whether the message goes on behind the additional information.
fn additional_information(scope: &mut Scope<'_>) -> bool {
    let Some(&len) = scope.remaining().first() else {
        scope.finding(FindingKind::CutOff);
        return false;
    };
    scope.number("cemi.info_length", "Additional information length", 8, len);

    let len = usize::from(len);
    if len == 0 {
        return true;
    }
    let Some(octets) = scope.remaining().get(..len) else {
        scope.undissected(FindingKind::CutOff);
        return false;
    };

    scope.group_of(len, "cemi.info", "Additional information", FieldValue::None, |scope| {
        let mut infos = AdditionalInfoIter::new(octets);

        for info in infos.by_ref() {
            let name = FieldValue::Text(info.info_type.to_string().into());
            scope.group_of(AdditionalInfo::HEADER_LEN + info.data.len(), "info", "Information", name, |scope| {
                scope.named("info.type", "Type", 8, u8::from(info.info_type), info.info_type);
                scope.number("info.length", "Length", 8, info.data.len() as u64);
                scope.add(&info);
            });
        }

        // A piece that is longer than what is left for it.
        if !infos.rest().is_empty() {
            scope.undissected(FindingKind::CutOff);
        }
    });

    true
}

impl Dissect for AdditionalInfo<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        match (self.info_type, self.data) {
            (AdditionalInfoType::PlMedium, &[high, low]) => {
                scope.hex("info.pl_domain", "Domain address", 16, u16::from_be_bytes([high, low]));
            }
            (AdditionalInfoType::RfMedium, data) => scope.add_parsed(RfMediumInfo::parse(data)),
            (AdditionalInfoType::BusmonitorStatus, &[status]) => scope.add(&BusmonitorStatus::from(status)),
            (AdditionalInfoType::RelativeTimestamp, &[high, low]) => {
                scope.number("info.timestamp", "Timestamp", 16, u16::from_be_bytes([high, low]));
            }
            (AdditionalInfoType::TimeDelay, &[a, b, c, d]) => {
                scope.number("info.delay", "Time delay", 32, u32::from_be_bytes([a, b, c, d]));
            }
            (AdditionalInfoType::ExtendedTimestamp, &[a, b, c, d]) => {
                scope.number("info.extended_timestamp", "Timestamp", 32, u32::from_be_bytes([a, b, c, d]));
            }
            (AdditionalInfoType::BiBat, &[control, block]) => {
                scope.hex("info.bibat_control", "BiBat control", 8, control);
                scope.number("info.bibat_block", "BiBat block", 8, block);
            }
            (AdditionalInfoType::RfMulti, &[transmission, call_channel, fast_ack, reception]) => {
                scope.number("info.rf_transmission", "Transmission frequency", 8, transmission);
                scope.number("info.rf_call_channel", "Call channel", 8, call_channel);
                scope.number("info.rf_fast_ack", "Fast Ack", 8, fast_ack);
                scope.number("info.rf_reception", "Reception frequency", 8, reception);
            }
            (AdditionalInfoType::Manufacturer, &[high, low, subfunction, ..]) => {
                scope.hex("info.manufacturer", "Manufacturer", 16, u16::from_be_bytes([high, low]));
                scope.number("info.subfunction", "Subfunction", 8, subfunction);
                scope.octets("info.data", "Data", self.data.len() - 3);
            }
            // Known types with a length of their own choosing, too.
            _ => scope.octets("info.data", "Data", self.data.len()),
        }
    }
}

impl Dissect for BusmonitorStatus {
    fn dissect(&self, scope: &mut Scope<'_>) {
        const ERROR: [&str; 2] = ["No", "Yes"];

        let flags = [
            ("info.frame_error", "Frame error", self.frame_error, FindingKind::FrameError),
            ("info.bit_error", "Bit error", self.bit_error, FindingKind::BitError),
            ("info.parity_error", "Parity error", self.parity_error, FindingKind::ParityError),
        ];
        for (key, label, is_set, finding) in flags {
            scope.flag(key, label, is_set, ERROR);
            if is_set {
                scope.finding_here(finding);
            }
        }

        scope.flag("info.overflow", "Overflow", self.overflow, ERROR);
        scope.flag("info.lost", "Frames lost", self.lost, ERROR);
        if self.lost {
            scope.finding_here(FindingKind::FramesLost);
        }

        scope.number("info.sequence", "Sequence number", 3, self.sequence_number);
    }
}

impl Dissect for RfMediumInfo {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.flag("info.rf_route_last", "Route last", self.route_last, ["Not routed", "Routed"]);
        scope.reserved(1);
        scope.named("info.rf_strength", "Signal strength", 2, u8::from(self.received_strength), self.received_strength);
        scope.named(
            "info.rf_retransmitter_strength",
            "Signal strength at retransmitter",
            2,
            u8::from(self.retransmitter_strength),
            self.retransmitter_strength,
        );
        scope.flag("info.rf_battery", "Battery", self.battery_ok, ["Weak", "OK"]);
        scope.flag("info.rf_unidirectional", "Sender", self.unidirectional, ["Bidirectional", "Unidirectional"]);
        scope.octets("info.rf_serial", "Serial number or domain address", self.serial_or_domain.len());
        scope.number("info.rf_frame_number", "Frame number", 8, self.frame_number);
    }
}

// ================================================================================
// L_Data (03/06/03 §4.1.5.3)
// ================================================================================

struct LinkData {
    code: CemiMessageCode,
    header: LinkHeader,
}

impl LinkData {
    fn parse(code: CemiMessageCode, octets: &[u8]) -> Option<Self> {
        let &[control_1, control_2, s0, s1, d0, d1, length] = octets.first_chunk()?;

        let control_1 = Ctrl1Field::new(control_1);
        let control_2 = Ctrl2Field::new(control_2);
        let is_system_broadcast = control_1.sb() == SystemBroadcast::SysBroadcast;
        let addresses = Addresses::new([s0, s1], [d0, d1], control_2, is_system_broadcast);

        Some(Self { code, header: LinkHeader { control_1, control_2, addresses, length } })
    }

    /// What the flags mean depends on the message (03/06/03 §4.1.5.3.2).
    fn control_field_1(&self, scope: &mut Scope<'_>) {
        let control = &self.header.control_1;

        scope.add(&control.ft());
        scope.reserved(1);

        // The flag tells a request what to do, and otherwise what happened. In
        // a confirmation it is not to be interpreted (03/06/03 §4.1.5.3.4).
        let repeat = bool::from(control.r());
        match self.code {
            CemiMessageCode::LDataReq => {
                scope.flag("ldata.repeat", "Repeat", repeat, ["Do not repeat", "Repeat on error"]);
            }
            CemiMessageCode::LDataCon => scope.unused(1),
            _ => {
                scope.flag("ldata.repeat", "Repeat", repeat, ["Repeated", "Not repeated"]);
                scope.summary.is_repeated = !repeat;
            }
        }
        scope.named("ldata.system_broadcast", "System broadcast", 1, bool::from(control.sb()), control.sb());
        scope.add(&control.priority());

        if self.code == CemiMessageCode::LDataReq {
            scope.flag("ldata.ack", "Acknowledge", control.a() == AckType::AckRequested, ["Don't care", "Requested"]);
        } else {
            scope.unused(1);
        }
        if self.code == CemiMessageCode::LDataCon {
            scope.named("ldata.confirm", "Confirm", 1, bool::from(control.c()), control.c());
            if control.c() == Confirm::Err {
                scope.finding_here(FindingKind::NotConfirmed);
            }
        } else {
            scope.unused(1);
        }
    }
}

impl Dissect for LinkData {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.header.summarize(scope);

        scope.group("ldata", "Link layer", FieldValue::None, |scope| {
            self.control_field_1(scope);
            scope.add(&self.header.control_2);
            scope.add(&self.header.addresses);
            scope.add(&LengthOctet(self.header.length));
        });
        scope.add(&self.header.tpdu(0));
        scope.surplus();
    }
}

// ================================================================================
// L_Poll_Data (03/06/03 §4.1.5.6)
// ================================================================================

struct PollData {
    code: CemiMessageCode,
    control_1: u8,
    control_2: u8,
    header: PollHeader,
}

impl PollData {
    fn parse(code: CemiMessageCode, octets: &[u8]) -> Option<Self> {
        let (&[control_1, control_2], rest) = octets.split_first_chunk()?;

        Some(Self { code, control_1, control_2, header: PollHeader::new(*rest.first_chunk()?) })
    }
}

impl Dissect for PollData {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let is_confirmation = self.code == CemiMessageCode::LPollDataCon;
        self.header.summarize(scope);

        scope.group("poll", "Poll", FieldValue::None, |scope| {
            scope.hex("poll.control_1", "Control field 1", 8, self.control_1);
            // Here the confirm flag is set for success, other than in L_Data.con.
            if is_confirmation && Ctrl1Field::new(self.control_1).c() == Confirm::NoError {
                scope.finding_here(FindingKind::NotConfirmed);
            }
            scope.hex("poll.control_2", "Control field 2", 8, self.control_2);
            scope.add(&self.header);

            if is_confirmation {
                scope.add(&self.header.answers());
            }
        });
        scope.surplus();
    }
}

// ================================================================================
// T_Data_Individual, T_Data_Connected (03/06/03 §4.1.6)
// ================================================================================

struct TransportData {
    length: u8,
}

impl TransportData {
    /// Where L_Data has control fields and addresses.
    const RESERVED_LEN: usize = 6;

    fn parse(octets: &[u8]) -> Option<Self> {
        octets.get(Self::RESERVED_LEN).map(|&length| Self { length })
    }
}

impl Dissect for TransportData {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.group("tdata", "Transport layer message", FieldValue::None, |scope| {
            scope.reserved(8 * Self::RESERVED_LEN);
            scope.add(&LengthOctet(self.length));
        });
        scope.add(&Tpdu {
            len: usize::from(self.length) + 1,
            trailer_len: 0,
            header: [0; 6],
            address_type: AddressType::Individual,
        });
        scope.surplus();
    }
}

// ================================================================================
// Local device management (03/06/03 §4.1.7)
// ================================================================================

/// The property that a message is about.
struct LocalProperty {
    object_type: InterfaceObjectType,
    object_instance: u8,
    property_id: u8,
}

impl Dissect for LocalProperty {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.object_type);
        scope.number("property.object_instance", "Object instance", 8, self.object_instance);
        scope.add(&PropertyId { bits: 8, object: Some(self.object_type), id: self.property_id.into() });
    }
}

impl Dissect for CemiLocalMgmt<&[u8]> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let object_type = InterfaceObjectType::from(self.object_type);
        let is_confirmation =
            matches!(self.message_code, CemiMessageCode::MPropReadCon | CemiMessageCode::MPropWriteCon);

        scope.add(&LocalProperty { object_type, object_instance: self.object_instance, property_id: self.property_id });
        scope.number("property.count", "Number of elements", 4, self.count);
        scope.number("property.start", "Start index", 12, self.start_index);

        match *self.data {
            [error] if is_confirmation && self.count == 0 => {
                let error = CemiErrorCode::from(error);
                scope.named("property.error", "Error code", 8, u8::from(error), error);
                scope.finding_here(FindingKind::Refused);
            }
            _ => scope.add(&PropertyData {
                object: Some(object_type),
                property_id: self.property_id.into(),
                start_index: self.start_index,
                access: if self.message_code == CemiMessageCode::MPropWriteReq {
                    Access::Write
                } else {
                    Access::Response
                },
            }),
        }
    }
}

impl Dissect for CemiFuncProp<&[u8]> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let object_type = InterfaceObjectType::from(self.object_type);
        let property_id = self.property_id;

        scope.add(&LocalProperty { object_type, object_instance: self.object_instance, property_id });

        if let Some(code) = self.return_code() {
            scope.add(&ReturnCode { object: Some(object_type), property_id: property_id.into(), code });
        } else if self.message_code == CemiMessageCode::MFuncPropCommandCon {
            // Neither a return code nor data: it is not a function property.
            scope.finding(FindingKind::Refused);
        }
        scope.octets("function.data", "Data", scope.remaining().len());
    }
}
