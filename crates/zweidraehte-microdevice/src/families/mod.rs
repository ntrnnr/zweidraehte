//! One module per BCU-era management model.
//!
//! Each family owns everything the core is generic over: the
//! [`crate::family::MicroDeviceFamily`] impl, the family's fixed EEPROM
//! offsets, and the device-definition type whose `build_eeprom` bakes
//! the boot image.

pub mod bcu1;
pub mod bcu2;
pub mod builder;
pub mod system7;

use crate::frame::ApciCode;
use crate::management::{Reply, ServiceResult};

/// One group object as the RT1/RT2 tables store it — the same three
/// octets on BCU1 and BCU2. (The System 7 table widens the data
/// pointer to 16 bits and has its own descriptor.)
#[derive(Debug, Clone, Copy)]
pub struct CoDescriptor {
    /// Low value-address octet. Config bit 5 selects segment 0000h or 0100h.
    pub data_ptr: u8,
    /// Raw RT1/RT2 config octet.
    pub config: u8,
    /// Type octet (`ComObjectType` coding).
    pub value_type: u8,
}

/// Whether the option register's write protection refuses a write of
/// `len` octets at `addr`.
///
/// Bit 1 of the option register guards a block of EEPROM: BCU1's EE1P
/// 0120h–01FFh (09/04/01 §3.1.10.3.2), BCU2's EEPROT 0300h–04DFh
/// (§5.1.2.12.5, Figure 21), each writable while the bit is 1. The bit is
/// read as a tool sees the register, after the inversion: both clauses ask
/// for the register to be FFh, a BCU2 that has been through initialisation
/// mode is set to FFh (§4.1.10.3.3), and a BCU2 on the bench presents FFh
/// while accepting downloads into the guarded block. Read before the
/// inversion, FFh would leave that block protected on every device.
///
/// A write that only partly reaches into the block is refused whole, as
/// the access-level check refuses a write that crosses a region boundary.
pub(crate) fn option_reg_protects(
    addr: u16,
    len: usize,
    guarded: core::ops::RangeInclusive<u16>,
    offset: usize,
    eeprom: &[u8],
) -> bool {
    const PROTECTION_BIT: u8 = 0x02;

    let visible = !eeprom[offset];
    if visible & PROTECTION_BIT != 0 || len == 0 {
        return false;
    }
    let first = u32::from(addr);
    let last = first + len as u32 - 1;
    first <= u32::from(*guarded.end()) && last >= u32::from(*guarded.start())
}

/// Read the option register through the BCU's bit inversion: the
/// hardware stores the complement of what the bus sees, so a
/// factory-erased cell reads FFh. Shared by the BCU1 and BCU2
/// `special_byte_read` hooks.
pub(crate) fn option_reg_read(addr: u16, base: u16, offset: usize, eeprom: &[u8]) -> Option<u8> {
    (addr == base + offset as u16).then(|| !eeprom[offset])
}

/// The write half of the option-register inversion. Returns whether
/// the write was consumed.
pub(crate) fn option_reg_write(addr: u16, value: u8, base: u16, offset: usize, eeprom: &mut [u8]) -> bool {
    if addr == base + offset as u16 {
        eeprom[offset] = !value;
        true
    } else {
        false
    }
}

/// The BCU-era `A_ADC_Read` answer BCU1 and BCU2 share: this stack has
/// no analog hardware behind the service, so every channel converts to
/// zero. The reply shape is what matters — clients use the service as
/// a liveness probe on the connection.
pub(crate) fn adc_read_stub<const N: usize>(code: ApciCode, small6: u8, payload: &[u8]) -> Option<ServiceResult<N>> {
    if code != ApciCode::AdcRead {
        return None;
    }
    let read_count = payload.first().copied().unwrap_or(1);
    // 06 Profiles §4.6.3 requires channels 1 (bus voltage) and 4 (PEI
    // type). An unsupported channel is still answered, but with count zero;
    // claiming every channel exists defeats the management conformance test
    // and gives applications invented hardware resources.
    let count = if matches!(small6, 1 | 4) { read_count } else { 0 };
    Some(ServiceResult::Reply(Reply::new(ApciCode::AdcResponse, small6, &[count, 0x00, 0x00])))
}
