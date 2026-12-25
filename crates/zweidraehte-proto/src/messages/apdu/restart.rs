//! Restart APDUs (`A_Restart`, `A_Restart_Response`).
//!
//! Basic restart has no payload. Master reset (bit 0 set) carries an erase
//! code and channel number. The response has a special APCI encoding (0x03A1)
//! that doesn't map cleanly to a single `ApciCode` variant.

use crate::messages::knx::offsets;

// ============================================================================
// Wire enums
// ============================================================================

create_protocol_enum!(
    /// Erase codes of an A_Restart Master Reset (03/05/02 §3.7.1.2.3
    /// Table 4).
    ///
    /// Only a Master Reset carries one; the Basic Restart has none (see
    /// [`RestartType`]). 00h and 09h-FFh are reserved and parse as
    /// `Other`, which a server answers "Unsupported Erase Code"; 08h
    /// (erase persistently stored application data) is optional and not
    /// named here.
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum EraseCode: u8 {
        Confirmed,          0x01, "Confirmed restart";
        FactoryReset,       0x02, "Factory reset";
        ResetIA,            0x03, "Reset IA";
        ResetAP,            0x04, "Reset application program";
        ResetParam,         0x05, "Reset parameters";
        ResetLinks,         0x06, "Reset links";
        FactoryResetKeepIA, 0x07, "Factory reset (keep IA)";
        _, "Unknown erase code 0x{:x}";
    }
);

impl EraseCode {
    /// Whether this code is one of the two factory-reset variants
    /// (03/05/02 §3.7.1: `FactoryReset` (02h) resets to ex-factory state
    /// including the IA, `FactoryResetKeepIA` (07h) everything but the
    /// IA). The erase scopes of persistent security material (mc_timer
    /// watermark, sending-SeqNr re-init) key off this grouping.
    pub fn is_factory_reset(self) -> bool {
        matches!(self, EraseCode::FactoryReset | EraseCode::FactoryResetKeepIA)
    }
}

/// The two kinds of A_Restart (03/03/07 §3.4.2.2, 03/05/02 §3.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RestartType {
    /// restart_type 0: restart without erasing anything, not answered.
    Basic,
    /// restart_type 1: a Master Reset with its erase code, always answered
    /// with an A_Restart_Response.
    MasterReset(EraseCode),
}

create_protocol_enum!(
    /// Error codes for A_Restart_Response.
    ///
    /// These codes indicate the result of a master reset operation.
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum RestartError: u8 {
        NoError,              0x00, "No error";
        AccessDenied,         0x01, "Access denied";
        UnsupportedEraseCode, 0x02, "Unsupported erase code";
        InvalidChannel,       0x03, "Invalid channel number";
        _, "Unknown error code 0x{:x}";
    }
);

// ============================================================================
// Restart (Request parsing)
// ============================================================================

/// Parsed fields from `A_Restart`; [`restart_type`](Self::restart_type)
/// gives the typed request.
///
/// ## Wire format
///
/// Basic restart:
/// ```text
/// APDU[0-1]: APCI (0x0380, bit 0 = 0)
/// ```
///
/// Master reset:
/// ```text
/// APDU[0-1]: APCI (0x0381, bit 0 = 1)
/// APDU[2]:   Erase code
/// APDU[3]:   Channel number
/// ```
#[derive(Debug, Clone, Copy)]
pub struct RestartParsed {
    pub is_master_reset: bool,
    pub erase_code: u8,
    pub channel: u8,
}

impl RestartParsed {
    /// Minimum message length for basic restart.
    pub const BASIC_MIN_MSG_LEN: usize = offsets::MSG_APCI + 2;
    /// Minimum message length for master reset.
    pub const MASTER_MIN_MSG_LEN: usize = offsets::MSG_APCI + 4;

    /// Parse a restart request from a full message buffer.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::BASIC_MIN_MSG_LEN {
            return None;
        }
        let is_master_reset = (buf[offsets::MSG_APCI + 1] & 0x01) == 1;

        if is_master_reset {
            if buf.len() < Self::MASTER_MIN_MSG_LEN {
                return None;
            }
            Some(Self {
                is_master_reset: true,
                erase_code: buf[offsets::MSG_APCI + 2],
                channel: buf[offsets::MSG_APCI + 3],
            })
        } else {
            Some(Self { is_master_reset: false, erase_code: 0, channel: 0 })
        }
    }

    /// The request as a [`RestartType`]; a Master Reset's channel is in
    /// [`channel`](Self::channel).
    pub fn restart_type(&self) -> RestartType {
        if self.is_master_reset {
            RestartType::MasterReset(EraseCode::from(self.erase_code))
        } else {
            RestartType::Basic
        }
    }

    /// Write a master-reset request into the message buffer (client side).
    ///
    /// Sets the master-reset bit (APCI bit 0) and writes the erase code and
    /// channel. A *basic* restart needs no writer: it is APCI-only, the
    /// builder's `with_application(ApciCode::Restart)` already produces it at
    /// [`BASIC_MIN_MSG_LEN`](Self::BASIC_MIN_MSG_LEN).
    pub fn write_master_reset(buf: &mut [u8], erase_code: EraseCode, channel: u8) {
        buf[offsets::MSG_APCI + 1] |= 0x01;
        buf[offsets::MSG_APCI + 2] = erase_code.into();
        buf[offsets::MSG_APCI + 3] = channel;
    }
}

// ============================================================================
// Restart Response
// ============================================================================

/// Writer/parser for `A_Restart_Response` (master reset response).
///
/// The response uses a special APCI encoding (0x03A1) that differs from the
/// request. The writer sets the raw APCI bytes directly.
pub struct RestartResponse;

impl RestartResponse {
    /// Response: APCI(2) + Error(1) + ProcessTime(2) = 5 bytes APDU.
    pub const MSG_LEN: usize = offsets::MSG_APCI + 5;

    /// Parse a restart response (client side).
    ///
    /// Returns the error code and the process time in seconds (03/05/02
    /// §3.7.1.2.2), the time the device says it needs before it is reachable
    /// again.
    /// Returns `None` if the buffer is too short or APCI byte 1 is not the
    /// A_Restart_Response encoding (0xA1).
    pub fn parse(buf: &[u8]) -> Option<(RestartError, u16)> {
        if buf.len() < Self::MSG_LEN || buf[offsets::MSG_APCI + 1] != 0xA1 {
            return None;
        }
        let error = RestartError::from(buf[offsets::MSG_APCI + 2]);
        let process_time = ((buf[offsets::MSG_APCI + 3] as u16) << 8) | buf[offsets::MSG_APCI + 4] as u16;
        Some((error, process_time))
    }

    /// Write a restart response into the message buffer.
    ///
    /// Overrides the APCI byte 1 to 0xA1 (A_Restart_Response encoding),
    /// then writes the error code and process time into the data fields.
    ///
    /// The caller should have called `with_application(ApciCode::Restart)`
    /// first, which sets the APCI high bits in byte 0. This writer then
    /// overrides byte 1 (MSG_APCI+1) with 0xA1 for the response variant.
    pub fn write(buf: &mut [u8], error: u8, process_time_seconds: u16) {
        buf[offsets::MSG_APCI + 1] = 0xA1;
        buf[offsets::MSG_APCI + 2] = error;
        buf[offsets::MSG_APCI + 3] = (process_time_seconds >> 8) as u8;
        buf[offsets::MSG_APCI + 4] = process_time_seconds as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_restart_parse() {
        let mut buf = [0u8; 8];
        buf[offsets::MSG_APCI + 1] = 0x80; // bit 0 = 0 → basic
        let r = RestartParsed::parse(&buf).unwrap();
        assert!(!r.is_master_reset);
        assert_eq!(r.restart_type(), RestartType::Basic);
    }

    #[test]
    fn master_reset_parse() {
        let mut buf = [0u8; 10];
        buf[offsets::MSG_APCI + 1] = 0x81; // bit 0 = 1 → master reset
        buf[offsets::MSG_APCI + 2] = 0x01; // ConfirmedRestart erase code
        buf[offsets::MSG_APCI + 3] = 0x00; // channel 0
        let r = RestartParsed::parse(&buf).unwrap();
        assert!(r.is_master_reset);
        assert_eq!(r.erase_code, 0x01);
        assert_eq!(r.channel, 0x00);
        assert_eq!(r.restart_type(), RestartType::MasterReset(EraseCode::Confirmed));
    }

    #[test]
    fn master_reset_erase_code_00h_is_reserved() {
        let mut buf = [0u8; 10];
        buf[offsets::MSG_APCI + 1] = 0x81;
        let r = RestartParsed::parse(&buf).unwrap();
        assert_eq!(r.restart_type(), RestartType::MasterReset(EraseCode::Other(0x00)));
    }

    #[test]
    fn master_reset_too_short() {
        let mut buf = [0u8; 9];
        buf[offsets::MSG_APCI + 1] = 0x81; // master reset but buffer too short
        assert!(RestartParsed::parse(&buf).is_none());
    }

    #[test]
    fn master_reset_write_roundtrip() {
        let mut buf = [0u8; RestartParsed::MASTER_MIN_MSG_LEN];
        buf[offsets::MSG_APCI + 1] = 0x80; // APCI low byte from ApciCode::Restart
        RestartParsed::write_master_reset(&mut buf, EraseCode::FactoryReset, 4);
        let r = RestartParsed::parse(&buf).unwrap();
        assert!(r.is_master_reset);
        assert_eq!(EraseCode::from(r.erase_code), EraseCode::FactoryReset);
        assert_eq!(r.channel, 4);
    }

    #[test]
    fn restart_response_roundtrip() {
        let mut buf = [0u8; RestartResponse::MSG_LEN];
        RestartResponse::write(&mut buf, RestartError::AccessDenied.into(), 300);
        let (error, time) = RestartResponse::parse(&buf).unwrap();
        assert_eq!(error, RestartError::AccessDenied);
        assert_eq!(time, 300);
    }

    #[test]
    fn restart_response_parse_rejects_wrong_apci() {
        let mut buf = [0u8; RestartResponse::MSG_LEN];
        RestartResponse::write(&mut buf, 0, 100);
        buf[offsets::MSG_APCI + 1] = 0x81; // request encoding, not response
        assert!(RestartResponse::parse(&buf).is_none());
    }

    #[test]
    fn restart_response_write() {
        let mut buf = [0u8; 12];
        RestartResponse::write(&mut buf, 0x00, 150);
        // APCI byte 1 is overridden to 0xA1 (A_Restart_Response encoding).
        // The APCI high byte (MSG_APCI + 0) is set by MessageBuilder before
        // this writer runs, so we don't check it here.
        assert_eq!(buf[offsets::MSG_APCI + 1], 0xA1);
        assert_eq!(buf[offsets::MSG_APCI + 2], 0x00); // NoError
        assert_eq!(buf[offsets::MSG_APCI + 3], 0x00); // 150 >> 8
        assert_eq!(buf[offsets::MSG_APCI + 4], 150); // 150 & 0xFF
    }
}
