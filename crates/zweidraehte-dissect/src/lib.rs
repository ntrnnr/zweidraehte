//! Takes KNX frames apart into fields, for a bus monitor or a command line
//! tool to show.
//!
//! [`dissect_cemi`] and [`dissect_tp1`] turn the octets of a frame into a
//! [`Dissection`]: a tree of [`Field`]s that each have a name, a value and the
//! bits they were read from, a [`Summary`] for one line of a list, and the
//! [`Finding`]s of what is wrong with the frame.
//!
//! ```
//! use zweidraehte_dissect::{Medium, dissect_cemi};
//!
//! // 1.1.5 switches 1/2/3 on.
//! let frame = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81];
//! let dissection = dissect_cemi(&frame, Medium::Tp1);
//!
//! assert_eq!(dissection.summary.service, "A_GroupValue_Write");
//! assert!(dissection.findings.is_empty());
//! println!("{dissection}");
//! ```
//!
//! A [`Dissector`] also reads the values of group services, given somebody who
//! knows the datapoint types of the group addresses: see [`Values`].
//!
//! Telegrams of Data Secure are shown as they are on the bus. A [`Decrypter`]
//! opens them, given somebody who has [`Keys`], and the [`Dissector`] shows what
//! was in them as a [`Source`] of its own.
//!
//! An [`Expression`] finds telegrams by their fields. The way back from fields
//! to a telegram is in [`compose`].
//!
//! # What can be relied on
//!
//! - No input panics. What cannot be understood is shown as octets, with a
//!   finding that says why.
//! - The innermost fields that have a position cover every bit of the
//!   frame, and of what was decrypted, exactly once, so nothing goes unnoticed.
//! - Values come from the parsers in `zweidraehte-proto`. This crate adds
//!   where they are and what they are called, and never reads a service in a
//!   way of its own.
//!
//! Labels are the terms of the KNX standard and are not translated.
//!
//! This is a crate of its own and not a part of `zweidraehte-proto`, as that
//! runs on microcontrollers without allocation, and a tree of fields needs it.

mod apdu;
mod cemi;
mod completion;
pub mod compose;
mod contents;
mod decrypter;
mod dissect;
mod dissector;
mod expression;
mod field;
mod finding;
mod keys;
mod link;
mod load_control;
mod property_value;
mod render;
mod rf;
mod scope;
mod tp1;
mod tpdu;
mod values;

pub use cemi::Medium;
pub use completion::{Completion, Wanted, complete};
pub use decrypter::{Decrypter, Opening};
pub use dissector::{Dissector, dissect_cemi, dissect_tp1};
pub use expression::{Expression, ExpressionError, ExpressionErrorKind, Subject};
pub use field::{BitRange, Destination, Dissection, Field, FieldKey, FieldValue, Source, SourceKind, Summary, Value};
pub use finding::{Finding, FindingKind, Severity};
pub use keys::{KeyKind, KeyName, KeyOwner, Keys, KnownKey};
pub use property_value::interpret_property;
pub use values::{DecodedValue, Undecoded, ValuePart, Values};
