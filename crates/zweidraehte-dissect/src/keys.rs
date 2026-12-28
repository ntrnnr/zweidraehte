//! The keys of Data Secure that an installation uses.

use std::fmt;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

/// Knows keys of Data Secure, such as from a project or a keyring file.
///
/// Keys that were replaced belong to it as well: a device has the old one until
/// it is loaded. The likeliest key comes first, but no order leads to a wrong
/// result, as the MAC of a telegram tells whether a key fits.
///
/// `()` knows none.
pub trait Keys {
    /// The keys for telegrams to `group`.
    fn of_group(&self, group: GroupAddress) -> Vec<KnownKey<'_>>;

    /// Whether telegrams to `group` have to be secured. It can have a key and
    /// be plain, as when its security was turned off.
    fn is_secured(&self, group: GroupAddress) -> bool;

    /// The tool keys and the FDSK of the device with `address`.
    fn of_device(&self, address: IndividualAddress) -> Vec<KnownKey<'_>>;

    /// The same for the device with a serial number, which is how a telegram
    /// names a device that has no address yet.
    fn of_serial_number(&self, serial: [u8; 6]) -> Vec<KnownKey<'_>>;

    /// The tool keys and FDSKs of all devices. A broadcast does not always say
    /// which device it is about, and a device can have another address than it
    /// is known by.
    fn of_all_devices(&self) -> Vec<KnownKey<'_>>;
}

impl Keys for () {
    fn of_group(&self, _group: GroupAddress) -> Vec<KnownKey<'_>> {
        Vec::new()
    }

    fn is_secured(&self, _group: GroupAddress) -> bool {
        false
    }

    fn of_device(&self, _address: IndividualAddress) -> Vec<KnownKey<'_>> {
        Vec::new()
    }

    fn of_serial_number(&self, _serial: [u8; 6]) -> Vec<KnownKey<'_>> {
        Vec::new()
    }

    fn of_all_devices(&self) -> Vec<KnownKey<'_>> {
        Vec::new()
    }
}

/// A key, and what to call it.
#[derive(Clone, Copy)]
pub struct KnownKey<'a> {
    pub key: &'a [u8; 16],
    pub name: KeyName,
}

impl fmt::Debug for KnownKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnownKey").field("key", &"[REDACTED]").field("name", &self.name).finish()
    }
}

/// What a user calls a key. Its `Display` is English, such as
/// `Tool key of 1.1.5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyName {
    pub kind: KeyKind,
    pub owner: KeyOwner,
    /// Another key took its place.
    pub is_replaced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyKind {
    GroupKey,
    ToolKey,
    /// The key that a device has from its manufacturer.
    Fdsk,
}

/// Whose key it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyOwner {
    Group(GroupAddress),
    Device(IndividualAddress),
    /// A device without an address that is known.
    SerialNumber([u8; 6]),
}

impl fmt::Display for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let replaced = if self.is_replaced { " (replaced)" } else { "" };

        write!(f, "{} of {}{replaced}", self.kind, self.owner)
    }
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::GroupKey => "Group key",
            Self::ToolKey => "Tool key",
            Self::Fdsk => "FDSK",
        })
    }
}

impl fmt::Display for KeyOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Group(group) => write!(f, "{group}"),
            Self::Device(address) => write!(f, "{address}"),
            Self::SerialNumber(serial) => serial.iter().try_for_each(|octet| write!(f, "{octet:02X}")),
        }
    }
}
