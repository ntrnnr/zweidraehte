//! Where a dissection starts.

use crate::cemi::{Medium, Message};
use crate::decrypter::Opening;
use crate::field::Dissection;
use crate::scope::Scope;
use crate::tp1::RawFrame;
use crate::values::Values;

/// Takes frames apart with what is known about the installation they are from.
#[derive(Clone, Copy)]
pub struct Dissector<'a> {
    values: &'a dyn Values,
    opening: Option<&'a Opening>,
}

impl Default for Dissector<'_> {
    /// One that knows nothing but the frame.
    fn default() -> Self {
        Self { values: &(), opening: None }
    }
}

impl<'a> Dissector<'a> {
    /// Read the values of group services by the datapoint types that `values`
    /// knows.
    pub fn with_values(mut self, values: &'a dyn Values) -> Self {
        self.values = values;

        self
    }

    /// Show what a [`Decrypter`](crate::Decrypter) found out about the frame.
    pub fn with_opening(mut self, opening: Option<&'a Opening>) -> Self {
        self.opening = opening;

        self
    }

    /// Take a cEMI message apart, as a KNXnet/IP or USB interface delivers it.
    pub fn dissect_cemi(&self, message: &[u8], medium: Medium) -> Dissection {
        Scope::dissect_frame(message, self.values, self.opening, &Message { medium }).0
    }

    /// Take a frame apart as it is on TP1, with its check octet. An
    /// acknowledgement is a frame of one octet.
    pub fn dissect_tp1(&self, frame: &[u8]) -> Dissection {
        Scope::dissect_frame(frame, self.values, self.opening, &RawFrame::Tp1).0
    }
}

/// [`Dissector::dissect_cemi`] without knowledge about the installation.
pub fn dissect_cemi(message: &[u8], medium: Medium) -> Dissection {
    Dissector::default().dissect_cemi(message, medium)
}

/// [`Dissector::dissect_tp1`] without knowledge about the installation.
pub fn dissect_tp1(frame: &[u8]) -> Dissection {
    Dissector::default().dissect_tp1(frame)
}
