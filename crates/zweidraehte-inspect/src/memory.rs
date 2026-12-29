//! The services that memory can be read and written with.

use std::ops::Range;

use zweidraehte_download::access::{AccessError, AccessErrorKind, AccessResult, MemorySpace};

/// An application layer service for memory (03/03/07 §3.5).
///
/// Which of them a device has, and whether they lead to the same memory, is up
/// to the device, so the choice is left to whoever asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MemoryService {
    /// `A_Memory_Read` and `A_Memory_Write`, with addresses of 16 bits.
    Memory,
    /// `A_UserMemory_Read` and `A_UserMemory_Write`, with addresses of 20 bits.
    UserMemory,
    /// `A_MemoryExtended_Read` and `A_MemoryExtended_Write`, with addresses of
    /// 24 bits.
    MemoryExtended,
}

impl MemoryService {
    pub const ALL: [Self; 3] = [Self::Memory, Self::UserMemory, Self::MemoryExtended];

    /// What the standard calls it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Memory => "A_Memory",
            Self::UserMemory => "A_UserMemory",
            Self::MemoryExtended => "A_MemoryExtended",
        }
    }

    /// The first address that the service cannot name.
    pub const fn end(self) -> u32 {
        match self {
            Self::Memory => 1 << 16,
            Self::UserMemory => 1 << 20,
            Self::MemoryExtended => 1 << 24,
        }
    }

    /// The most octets that one request can ask for, by the bits it has for
    /// their number.
    pub(crate) const fn most_octets(self) -> u32 {
        match self {
            Self::Memory => 63,
            Self::UserMemory => 15,
            // What is left of the longest APDU, which has 254 octets.
            Self::MemoryExtended => 249,
        }
    }

    /// The service to begin with for `address`: the one all devices have, as
    /// long as it can name the address.
    pub const fn for_address(address: u32) -> Self {
        if address < Self::Memory.end() { Self::Memory } else { Self::MemoryExtended }
    }

    /// The octets from `address` on, if the service can name all of them.
    pub(crate) fn range(self, address: u32, length: usize) -> AccessResult<Range<u32>> {
        u32::try_from(length)
            .ok()
            .and_then(|length| address.checked_add(length))
            .filter(|end| *end <= self.end())
            .map(|end| address..end)
            .ok_or_else(|| {
                AccessError::new(
                    AccessErrorKind::Failed,
                    format!("{} cannot address {length} octets at {address:#06X}", self.name()),
                )
            })
    }

    /// The space of the management services, and whether it is asked for with
    /// the extended service.
    pub(crate) const fn space(self) -> (MemorySpace, bool) {
        match self {
            Self::Memory => (MemorySpace::Standard, false),
            Self::UserMemory => (MemorySpace::User, false),
            Self::MemoryExtended => (MemorySpace::Standard, true),
        }
    }
}
