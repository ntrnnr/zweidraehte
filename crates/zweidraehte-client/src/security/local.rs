//! Data Secure over a connection to the device itself.
//!
//! The MAC of a Secure APDU covers the addresses of its frame and the
//! transport layer's sequence number. A device's local transport layer has
//! none of these: 03/03/07 §5.1.3 (block B0) has them set to zero there. The
//! bus task works with whole frames all the same, whose stand-in addresses and
//! numbers never leave the tool. They are taken out of a frame while it is
//! secured or verified, and put back for the transport layer afterwards.

use zweidraehte_proto::messages::knx::offsets;

/// The bits of the first TPDU octet that belong to the transport layer. The
/// other two are the application layer's.
const TPCI_BITS: u8 = 0xFC;

/// The addressing of a frame, taken out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TakenAddressing {
    /// Source and destination.
    addresses: [u8; 4],
    tpci: u8,
}

impl TakenAddressing {
    /// Take the addressing out of a complete internal-format frame.
    pub fn take(frame: &mut [u8]) -> Self {
        let addresses = &mut frame[offsets::MSG_SOURCE_ADDR..offsets::MSG_SOURCE_ADDR + 4];
        let taken = addresses.try_into().expect("the slice has four octets");
        addresses.fill(0);

        let tpci = frame[offsets::MSG_TPCI] & TPCI_BITS;
        frame[offsets::MSG_TPCI] &= !TPCI_BITS;

        Self { addresses: taken, tpci }
    }

    pub fn put_back(self, frame: &mut [u8]) {
        frame[offsets::MSG_SOURCE_ADDR..offsets::MSG_SOURCE_ADDR + 4].copy_from_slice(&self.addresses);
        frame[offsets::MSG_TPCI] = self.tpci | (frame[offsets::MSG_TPCI] & !TPCI_BITS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_without_its_addressing_keeps_its_service() {
        // A_PropertyValue_Read (03D5) as connected data number 3.
        let frame = [0xB0, 0x0F, 0xFA, 0x11, 0x2A, 0x65, 0x4F, 0xD5, 0x00, 0x0B, 0x10, 0x01];

        let mut taken_from = frame;
        let addressing = TakenAddressing::take(&mut taken_from);
        assert_eq!(taken_from, [0xB0, 0, 0, 0, 0, 0x65, 0x03, 0xD5, 0x00, 0x0B, 0x10, 0x01]);

        addressing.put_back(&mut taken_from);
        assert_eq!(taken_from, frame);
    }
}
