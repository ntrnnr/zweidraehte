//! The keys that a device grants access levels for.

use std::fmt;

/// What a device is asked with for an access level (`A_Authorize_Request`,
/// 03/03/07). A telegram has it in the clear, but a log need not.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccessKey(u32);

impl AccessKey {
    /// What each level has that nobody set a key for. It opens a device that was
    /// never locked.
    pub const UNSET: Self = Self(0xFFFF_FFFF);

    pub const fn new(key: u32) -> Self {
        Self(key)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Debug for AccessKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessKey([REDACTED])")
    }
}
