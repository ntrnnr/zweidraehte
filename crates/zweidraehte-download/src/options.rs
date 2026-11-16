//! The download option word and per-control applicability.
//!
//! One `u32` drives three decisions at once: which build tasks run, which
//! load controls a control's `AppliesTo` admits, and which Master Data
//! procedure ranks best for the request. The bit values are therefore part of
//! the contract, not an implementation detail.

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::str::FromStr;

/// The requested download, as a set of option bits.
///
/// Any bit pattern is representable: procedure ranking scores bits outside the
/// application byte too, so the word is not restricted to the named flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DownloadOptions(u32);

impl DownloadOptions {
    pub const NONE: Self = Self(0);

    /// Download parameters.
    pub const PARAMETERS: Self = Self(0x0000_0001);

    /// Download group address, association and object tables.
    pub const GROUP_COMMUNICATION: Self = Self(0x0000_0002);

    /// Download tool-managed IP configuration.
    pub const IP_CONFIGURATION: Self = Self(0x0000_0008);

    /// Include the second application program. Building clears it for a
    /// device without one.
    pub const SECOND_APPLICATION: Self = Self(0x0000_0040);

    /// Full download: code and every segment.
    pub const FULL_APPLICATION: Self = Self(0x0000_0080);

    /// Every application bit.
    pub const APPLICATION: Self = Self(0x0000_00FF);

    /// Lock the device with its access key before building the image.
    pub const LOCK_DEVICE: Self = Self(0x0000_0100);

    /// Leave customer-adjustable parameters as the device has them.
    pub const EXCLUDE_CUSTOMER_ADJUSTABLE: Self = Self(0x0000_0400);

    pub const INDIVIDUAL_ADDRESS: Self = Self(0x0001_0000);
    pub const DOMAIN_ADDRESS: Self = Self(0x0002_0000);
    pub const PL_REPEATER_CONFIGURATION: Self = Self(0x0008_0000);

    /// Individual- and domain-address programming options. If neither is set,
    /// contact the device at its configured address even when other network options
    /// are set.
    pub const ADDRESSES: Self = Self(0x0003_0000);

    /// IP configuration plus the medium bits 18 and 19.
    pub const MEDIUM_CONFIGURATION: Self = Self(0x000C_0008);

    /// Every network-configuration bit.
    pub const NETWORK_CONFIGURATION: Self = Self(0x00FF_0000);

    pub const EXPECT_PROGRAMMING_MODE: Self = Self(0x0200_0000);

    /// Building an unload procedure rather than a download.
    pub const INTERNAL_UNLOAD: Self = Self(0x2000_0000);

    /// The stored serial number is known to match the individual address.
    pub const SERIAL_NUMBER_AND_ADDRESS_VALID: Self = Self(0x4000_0000);

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any bit of `other` is set.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// A full application download.
    pub const fn full() -> Self {
        Self::APPLICATION
    }

    /// A partial download of parameters only.
    pub const fn parameters() -> Self {
        Self::PARAMETERS
    }

    /// A partial download of group communication only.
    pub const fn group_communication() -> Self {
        Self::GROUP_COMMUNICATION
    }

    /// Programming the individual address only.
    pub const fn individual_address() -> Self {
        Self::INDIVIDUAL_ADDRESS
    }
}

impl BitOr for DownloadOptions {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOrAssign for DownloadOptions {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl BitAnd for DownloadOptions {
    type Output = Self;

    fn bitand(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl fmt::Display for DownloadOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010X}", self.0)
    }
}

/// The scope a load control declares through its `AppliesTo` attribute.
///
/// The schema default is [`AppliesTo::Auto`]. It behaves like
/// [`AppliesTo::All`] when filtering, but partial downloads later transform
/// `auto` controls, so the two are kept apart. Exhaustive by design: the
/// schema enumeration is closed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum AppliesTo {
    /// `full`
    Full,
    /// `par`
    Parameters,
    /// `grp`
    GroupCommunication,
    /// `full,par`
    FullOrParameters,
    /// `full,grp`
    FullOrGroupCommunication,
    /// `par,grp`
    ParametersAndGroupCommunication,
    /// `all`
    All,
    /// `auto`
    #[default]
    Auto,
}

impl AppliesTo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Parameters => "par",
            Self::GroupCommunication => "grp",
            Self::FullOrParameters => "full,par",
            Self::FullOrGroupCommunication => "full,grp",
            Self::ParametersAndGroupCommunication => "par,grp",
            Self::All => "all",
            Self::Auto => "auto",
        }
    }

    /// Whether a control with this scope takes part in a download requested
    /// with `options`.
    ///
    /// The partial scopes exclude full downloads: a `par` control belongs to a
    /// parameter-only download, not to a full one that happens to include
    /// parameters.
    pub const fn includes(self, options: DownloadOptions) -> bool {
        let full = options.intersects(DownloadOptions::FULL_APPLICATION);
        let parameters = options.intersects(DownloadOptions::PARAMETERS);
        let group = options.intersects(DownloadOptions::GROUP_COMMUNICATION);

        match self {
            Self::All | Self::Auto => true,
            Self::Full => full,
            Self::Parameters => !full && parameters,
            Self::GroupCommunication => !full && group,
            Self::ParametersAndGroupCommunication => !full && parameters && group,
            Self::FullOrParameters => full || parameters,
            Self::FullOrGroupCommunication => full || group,
        }
    }
}

impl fmt::Display for AppliesTo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An `AppliesTo` value outside the schema enumeration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown AppliesTo value `{0}`")]
pub struct UnknownAppliesTo(pub String);

impl FromStr for AppliesTo {
    type Err = UnknownAppliesTo;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "full" => Self::Full,
            "par" => Self::Parameters,
            "grp" => Self::GroupCommunication,
            "full,par" => Self::FullOrParameters,
            "full,grp" => Self::FullOrGroupCommunication,
            "par,grp" => Self::ParametersAndGroupCommunication,
            "all" => Self::All,
            "auto" => Self::Auto,
            other => return Err(UnknownAppliesTo(other.to_owned())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPES: [AppliesTo; 8] = [
        AppliesTo::Full,
        AppliesTo::Parameters,
        AppliesTo::GroupCommunication,
        AppliesTo::FullOrParameters,
        AppliesTo::FullOrGroupCommunication,
        AppliesTo::ParametersAndGroupCommunication,
        AppliesTo::All,
        AppliesTo::Auto,
    ];

    /// Each row is the scope's inclusion for the requests
    /// full (FF), parameters (01), group (02), parameters + group (03).
    #[test]
    fn applies_to_filter_table() {
        let requests = [
            DownloadOptions::full(),
            DownloadOptions::parameters(),
            DownloadOptions::group_communication(),
            DownloadOptions::PARAMETERS | DownloadOptions::GROUP_COMMUNICATION,
        ];
        let expected = [
            [true, false, false, false],
            [false, true, false, true],
            [false, false, true, true],
            [true, true, false, true],
            [true, false, true, true],
            [false, false, false, true],
            [true, true, true, true],
            [true, true, true, true],
        ];

        for (scope, row) in SCOPES.iter().zip(expected) {
            let actual = requests.map(|request| scope.includes(request));
            assert_eq!(actual, row, "{scope}");
        }
    }

    #[test]
    fn applies_to_round_trips_and_defaults_to_auto() {
        for scope in SCOPES {
            assert_eq!(scope.as_str().parse::<AppliesTo>(), Ok(scope));
        }

        assert_eq!(AppliesTo::default(), AppliesTo::Auto);
        assert!("full, par".parse::<AppliesTo>().is_err());
    }

    #[test]
    fn option_word_values_match_the_contract() {
        assert_eq!(DownloadOptions::full().bits(), 0xFF);
        assert_eq!(DownloadOptions::full().without(DownloadOptions::SECOND_APPLICATION).bits(), 0xBF);
        assert_eq!(DownloadOptions::MEDIUM_CONFIGURATION.bits(), 0x000C_0008);
        assert!(DownloadOptions::MEDIUM_CONFIGURATION.contains(DownloadOptions::IP_CONFIGURATION));
        assert!(DownloadOptions::NETWORK_CONFIGURATION.contains(DownloadOptions::INDIVIDUAL_ADDRESS));
        assert_eq!(DownloadOptions::ADDRESSES, DownloadOptions::INDIVIDUAL_ADDRESS | DownloadOptions::DOMAIN_ADDRESS);

        // The medium configuration addresses nothing.
        assert!(!DownloadOptions::MEDIUM_CONFIGURATION.intersects(DownloadOptions::ADDRESSES));
    }
}
