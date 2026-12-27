//! What everything that can be taken apart has in common.

use crate::scope::Scope;

/// A part of a frame that knows the fields it consists of.
///
/// It is implemented for the types that the parsers of `proto` return, and for
/// the pieces that several of them share. An implementation adds its fields in
/// the order they have in the frame, from where `scope` is; see [`Scope`] for
/// how that leads to their positions.
pub(crate) trait Dissect {
    fn dissect(&self, scope: &mut Scope<'_>);
}

/// A service of the application layer: what comes behind its APCI.
pub(crate) trait Service<'a>: Dissect + Sized {
    /// Whether the octets have to be hidden even if the service cannot be
    /// parsed, as a key is among them.
    const HAS_KEY: bool = false;

    /// `message` is the telegram in the internal format, which all parsers of
    /// `proto` take. `None` means that it is too short.
    fn parse(message: &'a [u8]) -> Option<Self>;
}

/// Says that `T` is what a service asks for.
///
/// This and the two below tell services apart that `proto` has one type for,
/// such as the three that access memory.
pub(crate) struct Read<T>(pub T);

/// Says that `T` is what a service sets.
pub(crate) struct Write<T>(pub T);

/// Says that `T` is what a service answers or reports.
pub(crate) struct Response<T>(pub T);
