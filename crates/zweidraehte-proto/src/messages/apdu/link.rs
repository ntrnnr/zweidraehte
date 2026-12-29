//! `A_Link_*`: the group addresses of a group object (03/03/07 §3.4.6).
//!
//! ```text
//!   A_Link_Read (Figure 56)
//!   +0..+1   APCI                  0x3E5
//!   +2       group_object_number
//!   +3       reserved | start_index            4 bits each
//!
//!   A_Link_Response (Figure 57)
//!   +0..+1   APCI                  0x3E6
//!   +2       group_object_number
//!   +3       sending_address | start_index     4 bits each
//!   +4..+N   group_address_list    2 octets each
//!
//!   A_Link_Write (Figure 58)
//!   +0..+1   APCI                  0x3E7
//!   +2       group_object_number
//!   +3       reserved | d | s                  6 bits, 1 bit, 1 bit
//!   +4..+5   group_address
//! ```
//!
//! Offsets are relative to [`offsets::MSG_APCI`]. Group objects and the entries
//! of the list are counted from 1.

use crate::address::GroupAddress;
use crate::messages::knx::offsets;

/// The most group addresses in an answer without extended frames.
pub const MAX_LINKS_IN_STANDARD_FRAME: usize = 6;

const LIST: usize = offsets::MSG_APCI + 4;

// ============================================================================
// A_Link_Read
// ============================================================================

/// Asks for the group addresses of a group object, from `start_index` on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkRead {
    pub group_object: u8,
    /// 1 to 15.
    pub start_index: u8,
}

impl LinkRead {
    pub const MSG_LEN: usize = offsets::MSG_APCI + 4;

    pub fn parse(buf: &[u8]) -> Option<Self> {
        let &[group_object, indices] = buf.get(offsets::MSG_APCI + 2..Self::MSG_LEN)? else { return None };

        Some(Self { group_object, start_index: indices & 0x0F })
    }

    pub fn write(self, buf: &mut [u8]) {
        buf[offsets::MSG_APCI + 2] = self.group_object;
        buf[offsets::MSG_APCI + 3] = self.start_index & 0x0F;
    }
}

// ============================================================================
// A_Link_Response
// ============================================================================

/// The answer to both the read and the write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkResponse<'a> {
    pub group_object: u8,
    /// Which entry of the whole list the object sends with. 0 is for none.
    pub sending_address: u8,
    /// The index of the first group address that follows. 0 refuses the
    /// request.
    pub start_index: u8,
    list: &'a [u8],
}

impl<'a> LinkResponse<'a> {
    pub const MIN_MSG_LEN: usize = LIST;

    pub const fn msg_len(links: usize) -> usize {
        LIST + links * 2
    }

    /// An octet that is left over behind the list is not part of it.
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        let &[group_object, indices] = buf.get(offsets::MSG_APCI + 2..LIST)? else { return None };
        let list = &buf[LIST..];
        let list = &list[..list.len() / 2 * 2];

        Some(Self { group_object, sending_address: indices >> 4, start_index: indices & 0x0F, list })
    }

    pub fn group_addresses(&self) -> impl ExactSizeIterator<Item = GroupAddress> + 'a {
        self.list.chunks_exact(2).map(GroupAddress::from_bytes)
    }

    pub fn write(buf: &mut [u8], group_object: u8, sending_address: u8, start_index: u8, links: &[GroupAddress]) {
        buf[offsets::MSG_APCI + 2] = group_object;
        buf[offsets::MSG_APCI + 3] = sending_address << 4 | start_index & 0x0F;
        for (octets, link) in buf[LIST..].chunks_exact_mut(2).zip(links) {
            octets.copy_from_slice(link.as_bytes());
        }
    }
}

// ============================================================================
// A_Link_Write
// ============================================================================

/// Adds a group address to a group object, or removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkWrite {
    pub group_object: u8,
    /// The object shall send with the address. Has no meaning for one that is
    /// removed.
    pub is_sending: bool,
    pub is_removed: bool,
    pub group_address: GroupAddress,
}

impl LinkWrite {
    pub const MSG_LEN: usize = offsets::MSG_APCI + 6;

    const DELETE: u8 = 0x02;
    const SENDING: u8 = 0x01;

    pub fn parse(buf: &[u8]) -> Option<Self> {
        let &[group_object, flags, ref address @ ..] = buf.get(offsets::MSG_APCI + 2..Self::MSG_LEN)? else {
            return None;
        };

        Some(Self {
            group_object,
            is_sending: flags & Self::SENDING != 0,
            is_removed: flags & Self::DELETE != 0,
            group_address: GroupAddress::from_bytes(address),
        })
    }

    pub fn write(self, buf: &mut [u8]) {
        let sending = if self.is_sending { Self::SENDING } else { 0 };
        let delete = if self.is_removed { Self::DELETE } else { 0 };

        buf[offsets::MSG_APCI + 2] = self.group_object;
        buf[offsets::MSG_APCI + 3] = delete | sending;
        buf[offsets::MSG_APCI + 4..Self::MSG_LEN].copy_from_slice(self.group_address.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_round_trips() {
        let read = LinkRead { group_object: 7, start_index: 15 };
        let mut buf = [0u8; LinkRead::MSG_LEN];
        read.write(&mut buf);

        assert_eq!(buf[offsets::MSG_APCI + 2..], [0x07, 0x0F]);
        assert_eq!(LinkRead::parse(&buf), Some(read));
        assert_eq!(LinkRead::parse(&buf[..LinkRead::MSG_LEN - 1]), None);
    }

    #[test]
    fn a_response_has_its_list_behind_the_indices() {
        let links = [GroupAddress::from_three_level(1, 2, 3), GroupAddress::from_three_level(4, 5, 6)];
        let mut buf = [0u8; LinkResponse::msg_len(2)];
        LinkResponse::write(&mut buf, 7, 2, 1, &links);
        assert_eq!(buf[offsets::MSG_APCI + 2..], [0x07, 0x21, 0x0A, 0x03, 0x25, 0x06]);

        let response = LinkResponse::parse(&buf).expect("the response is complete");
        assert_eq!((response.group_object, response.sending_address, response.start_index), (7, 2, 1));
        assert!(response.group_addresses().eq(links));

        // Half an address is none.
        let response = LinkResponse::parse(&buf[..buf.len() - 1]).expect("the indices are there");
        assert!(response.group_addresses().eq([links[0]]));
        assert_eq!(LinkResponse::parse(&buf[..LinkResponse::MIN_MSG_LEN - 1]), None);
    }

    #[test]
    fn a_write_has_the_delete_flag_above_the_sending_flag() {
        let group_address = GroupAddress::from_three_level(1, 2, 3);

        for (is_removed, is_sending, flags) in [(false, false, 0), (false, true, 1), (true, false, 2)] {
            let write = LinkWrite { group_object: 7, is_sending, is_removed, group_address };
            let mut buf = [0u8; LinkWrite::MSG_LEN];
            write.write(&mut buf);

            assert_eq!(buf[offsets::MSG_APCI + 2..], [0x07, flags, 0x0A, 0x03]);
            assert_eq!(LinkWrite::parse(&buf), Some(write));
        }
        assert_eq!(LinkWrite::parse(&[0; LinkWrite::MSG_LEN - 1]), None);
    }
}
