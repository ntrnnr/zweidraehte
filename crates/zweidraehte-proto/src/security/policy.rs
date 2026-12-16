//! GO security flag matching — the one admission rule worth sharing.
//!
//! Every other S-AL decision (`tables_evaluable`, `tool_access_allowed`,
//! `received_security_bits`) is a single boolean expression that reads
//! clearer inline at the call site than as a named function here. The GO
//! flag check is different: the exact-match rule across multiple associated
//! objects is genuinely non-obvious, and the two stacks must agree on it.

use crate::access::{AccessLevel, AccessPolicy, SecurityMode};
use crate::messages::apdu::restart::{EraseCode, RestartType};

/// Mask selecting the security requirement from a `PID_GO_SECURITY_FLAGS` byte.
const GO_FLAG_SECURITY_MASK: u8 = 0x03;

/// The security bits of one `PID_GO_SECURITY_FLAGS` entry (03/05/01
/// §6.3.15): bit 0 `auth`, bit 1 `conf`. The bits above them are not
/// part of the requirement and are dropped on construction.
///
/// This is a bit pair rather than an enum of security levels because the
/// table can hold the reserved `10b` (conf without auth), and its users
/// deliberately disagree about it: the receive check matches it against
/// nothing, the Group Object Diagnostics floor demands A+C for it, a
/// sender degrades it to plain, and the configuration report shows the
/// bits as stored. The same coding also describes what a received frame
/// or a request carries, which is never `10b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct GoSecurityFlags(u8);

impl GoSecurityFlags {
    /// No security.
    pub const PLAIN: Self = Self(0x00);
    /// Authentication only.
    pub const AUTH: Self = Self(0x01);
    /// Authentication and confidentiality.
    pub const AUTH_CONF: Self = Self(0x03);

    /// The requirement in a stored table entry.
    pub const fn from_entry(entry: u8) -> Self {
        Self(entry & GO_FLAG_SECURITY_MASK)
    }

    /// What a frame or request of `security` carries.
    pub const fn of(security: SecurityMode) -> Self {
        match security {
            SecurityMode::Plain => Self::PLAIN,
            SecurityMode::AuthOnly => Self::AUTH,
            SecurityMode::AuthConf => Self::AUTH_CONF,
        }
    }

    /// The `auth` bit.
    pub const fn auth(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// The `conf` bit.
    pub const fn conf(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// Whether neither bit is set.
    pub const fn is_plain(self) -> bool {
        self.0 == 0
    }

    /// The two bits as stored, for logs and wire encodings.
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// Whether every group object associated with one group address accepts a
/// frame arriving at `received` security.
///
/// `required` yields the flags of each associated object, in any order,
/// with `None` for an object the flag table does not cover. When several
/// objects share the group address they must *all* accept — the weakest one
/// does not win.
///
/// The rule is **exact match**, not "at least as strong": a plain-configured
/// object rejects an authenticated frame just as an authenticated one rejects
/// a plain frame. An object with no flag entry has no requirement and accepts
/// anything.
pub fn go_flags_accept(required: impl IntoIterator<Item = Option<GoSecurityFlags>>, received: GoSecurityFlags) -> bool {
    required.into_iter().all(|flags| flags.is_none_or(|flags| flags == received))
}

/// Whether a caller of `security` may reach, through Group Object
/// Diagnostics, what requires `required`.
///
/// GO Diagnostics "shall not have lower security access conditions to a
/// GO than the access through the group services" (03/05/01 §4.8.1): a GO
/// the group services admit only with A+C is not reached with less through
/// its diagnostics either. Unlike [`go_flags_accept`], this is a floor, not
/// an exact match — management may exceed the object's requirement. `None`
/// is an object without a flag entry.
pub const fn go_diagnostics_accept(required: Option<GoSecurityFlags>, security: SecurityMode) -> bool {
    let Some(required) = required else {
        return true;
    };
    let offered = GoSecurityFlags::of(security);
    // Confidentiality implies authentication, so the offered bits must
    // cover every required bit; an invalid `10b` demands A+C.
    required.0 & !offered.0 == 0 && (!required.conf() || offered.0 == GoSecurityFlags::AUTH_CONF.0)
}

/// Data Secure access policy of one `A_Restart` (AN193 v04 §2.2.4.3).
///
/// AN193 omits ResetAP (04h); it gets the other erasing codes' `3FF/00C`.
/// Codes a server does not implement are answered "Unsupported Erase
/// Code" before any policy applies, so their `00C/00C` is never consulted.
pub const fn restart_access_policy(restart: RestartType) -> AccessPolicy {
    match restart {
        RestartType::Basic | RestartType::MasterReset(EraseCode::Confirmed) => AccessPolicy::READ_OPEN_WRITE_TOOL,
        RestartType::MasterReset(EraseCode::ResetIA) => AccessPolicy::OPEN_OFF_DENY_ON,
        RestartType::MasterReset(
            EraseCode::FactoryReset
            | EraseCode::ResetAP
            | EraseCode::ResetParam
            | EraseCode::ResetLinks
            | EraseCode::FactoryResetKeepIA,
        ) => AccessPolicy::OPEN_OFF_TOOL_ON,
        RestartType::MasterReset(EraseCode::Other(_)) => AccessPolicy::TOOL_ONLY,
    }
}

/// Legacy authorisation audience required by one `A_Restart`.
///
/// A restart that erases nothing (basic, or the confirmed restart 01h) is
/// free to everyone; every master reset that erases needs level 0.
/// 03/05/02 §3.7 Table 5 leaves the protection of Master Reset to the
/// device ("protected by authorization"), so level 0 is our choice.
///
/// An audience rather than a number: "free" is level 3 on a 4-level
/// profile and level 15 on a 16-level one, so the caller resolves it with
/// [`AccessLevel::for_levels`].
pub const fn restart_required_level(restart: RestartType) -> AccessLevel {
    match restart {
        RestartType::Basic | RestartType::MasterReset(EraseCode::Confirmed) => AccessLevel::Runtime,
        RestartType::MasterReset(_) => AccessLevel::SystemManufacturer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Option<GoSecurityFlags> = Some(GoSecurityFlags::PLAIN);
    const AUTH: Option<GoSecurityFlags> = Some(GoSecurityFlags::AUTH);
    const AUTH_CONF: Option<GoSecurityFlags> = Some(GoSecurityFlags::AUTH_CONF);

    #[test]
    fn exact_match_in_both_directions() {
        assert!(!go_flags_accept([AUTH_CONF], GoSecurityFlags::AUTH), "auth-only rejected by auth+conf");
        assert!(!go_flags_accept([AUTH], GoSecurityFlags::AUTH_CONF), "auth+conf rejected by auth-only");
        assert!(!go_flags_accept([PLAIN], GoSecurityFlags::AUTH), "secured rejected by plain");
        assert!(!go_flags_accept([AUTH], GoSecurityFlags::PLAIN), "plain rejected by auth-only");
    }

    #[test]
    fn upper_bits_are_not_part_of_an_entry() {
        assert_eq!(GoSecurityFlags::from_entry(0xFC | 0x01), GoSecurityFlags::AUTH);
        assert_eq!(GoSecurityFlags::from_entry(0x90), GoSecurityFlags::PLAIN);
    }

    #[test]
    fn no_entry_means_no_requirement() {
        assert!(go_flags_accept([None], GoSecurityFlags::PLAIN));
        assert!(go_flags_accept([None], GoSecurityFlags::AUTH_CONF));
    }

    #[test]
    fn shared_addresses_take_strictest() {
        assert!(!go_flags_accept([AUTH, AUTH_CONF], GoSecurityFlags::AUTH));
        assert!(go_flags_accept([AUTH, AUTH], GoSecurityFlags::AUTH));
    }

    #[test]
    fn empty_means_nothing_to_object() {
        assert!(go_flags_accept(core::iter::empty(), GoSecurityFlags::PLAIN));
    }

    /// The reserved conf-without-auth entry matches no received frame.
    #[test]
    fn the_reserved_entry_accepts_nothing() {
        let reserved = Some(GoSecurityFlags::from_entry(0x02));
        for received in [GoSecurityFlags::PLAIN, GoSecurityFlags::AUTH, GoSecurityFlags::AUTH_CONF] {
            assert!(!go_flags_accept([reserved], received), "{received:?}");
        }
    }

    /// GO Diagnostics access is a floor: at least what the group services
    /// require, and more is fine.
    #[test]
    fn diagnostics_need_at_least_the_group_security() {
        use SecurityMode::{AuthConf, AuthOnly, Plain};

        for security in [Plain, AuthOnly, AuthConf] {
            assert!(go_diagnostics_accept(None, security), "no entry, {security:?}");
            assert!(go_diagnostics_accept(PLAIN, security), "plain object, {security:?}");
        }
        assert!(!go_diagnostics_accept(AUTH, Plain));
        assert!(go_diagnostics_accept(AUTH, AuthOnly));
        assert!(go_diagnostics_accept(AUTH, AuthConf));
        assert!(!go_diagnostics_accept(AUTH_CONF, Plain));
        assert!(!go_diagnostics_accept(AUTH_CONF, AuthOnly));
        assert!(go_diagnostics_accept(AUTH_CONF, AuthConf));
        // The invalid confidentiality-only coding demands A+C.
        let reserved = Some(GoSecurityFlags::from_entry(0x02));
        assert!(!go_diagnostics_accept(reserved, AuthOnly));
        assert!(go_diagnostics_accept(reserved, AuthConf));
    }
}
