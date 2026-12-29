//! What is wrong with a frame, or worth knowing about it.

use std::fmt;

use crate::field::BitRange;

/// Something a user should notice about a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    pub kind: FindingKind,
    pub at: Option<BitRange>,
}

/// The kinds of [`Finding`]. They are typed so that a front end can translate
/// them; their `Display` is English.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FindingKind {
    /// The frame ends before what it announces, or before a service of this
    /// kind can end.
    CutOff,
    /// There are more octets than the frame or the service has.
    SurplusOctets,
    /// A service announces more data octets than there are. For more than
    /// announced there is [`SurplusOctets`](Self::SurplusOctets).
    CountMismatch { announced: usize, present: usize },
    /// The check octet does not fit the frame.
    WrongChecksum { expected: u8, found: u8 },
    /// The check octets do not fit their block of an RF frame.
    WrongBlockChecksum { expected: u16, found: u16 },
    /// The interface found a frame error.
    FrameError,
    /// The interface found an invalid bit.
    BitError,
    /// The interface found a parity error.
    ParityError,
    /// The interface lost at least one frame before this one.
    FramesLost,
    /// The message could not be sent, or was not acknowledged.
    NotConfirmed,
    /// The answer refuses what was asked for.
    Refused,
    /// Bits that have to be 0 are not.
    ReservedBitsSet,
    /// A value that the standard does not define at this place.
    UndefinedValue,
    /// The value has another length than the datapoint type of its group
    /// address.
    OtherDataType,
    /// A message code, control octet or service whose contents are not known
    /// here.
    NotUnderstood,
    /// No key is known that the telegram could be secured with.
    NoKey,
    /// The MAC is wrong with all keys that are known: the telegram was altered,
    /// or the sender has another key.
    NoKeyFits,
    /// The answer to a synchronisation cannot be read without its request,
    /// which was not seen or not opened.
    SyncRequestUnseen,
    /// The sender had used a higher sequence number before, or this one for
    /// another telegram. Receivers discard the telegram.
    OldSequenceNumber { highest: u64 },
    /// The telegram is plain, and its group address is secured.
    NotSecured,
}

/// How much a finding matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// For the curious.
    Note,
    /// Something did not work, or does not fit.
    Warning,
    /// The frame is damaged, or some are missing.
    Error,
}

impl FindingKind {
    pub fn severity(&self) -> Severity {
        match self {
            Self::ReservedBitsSet | Self::NotUnderstood | Self::NoKey | Self::SyncRequestUnseen => Severity::Note,
            Self::CountMismatch { .. }
            | Self::SurplusOctets
            | Self::NotConfirmed
            | Self::Refused
            | Self::OtherDataType
            | Self::NoKeyFits
            | Self::OldSequenceNumber { .. }
            | Self::NotSecured
            | Self::UndefinedValue => Severity::Warning,
            Self::CutOff
            | Self::WrongChecksum { .. }
            | Self::WrongBlockChecksum { .. }
            | Self::FrameError
            | Self::BitError
            | Self::ParityError
            | Self::FramesLost => Severity::Error,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CutOff => f.write_str("The frame is cut off"),
            Self::SurplusOctets => f.write_str("There are more octets than expected"),
            Self::CountMismatch { announced, present } => {
                write!(f, "The frame announces {announced} data octets and has only {present}")
            }
            Self::WrongChecksum { expected, found } => {
                write!(f, "The check octet is {found:02X} and should be {expected:02X}")
            }
            Self::WrongBlockChecksum { expected, found } => {
                write!(f, "The check octets of the block are {found:04X} and should be {expected:04X}")
            }
            Self::FrameError => f.write_str("The interface reports a frame error"),
            Self::BitError => f.write_str("The interface reports an invalid bit"),
            Self::ParityError => f.write_str("The interface reports a parity error"),
            Self::FramesLost => f.write_str("The interface lost frames before this one"),
            Self::NotConfirmed => f.write_str("The message was not sent or not acknowledged"),
            Self::Refused => f.write_str("The request was refused"),
            Self::ReservedBitsSet => f.write_str("Reserved bits are set"),
            Self::UndefinedValue => f.write_str("The value is not defined"),
            Self::OtherDataType => f.write_str("The value does not fit the data type"),
            Self::NotUnderstood => f.write_str("The contents are not understood"),
            Self::NoKey => f.write_str("No key is known for the telegram"),
            Self::NoKeyFits => f.write_str("The MAC is wrong with all known keys"),
            Self::SyncRequestUnseen => f.write_str("The request for this synchronisation was not seen"),
            Self::OldSequenceNumber { highest } => {
                write!(f, "The sequence number is not new, the sender was at {highest}")
            }
            Self::NotSecured => f.write_str("The telegram is plain, but its group address is secured"),
        }
    }
}
