//! Telegrams that are sent by hand, over the connection that is listened to.

use std::sync::Arc;

use zweidraehte_client::{BusError, BusResult, GroupAddress, GroupValueEncoding, KnxBus};
use zweidraehte_dissect::Value;

/// A telegram to a group address, for [`Capture::send`](super::Capture::send).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRequest {
    pub group: GroupAddress,
    pub service: GroupCommand,
}

/// What to send to a group address. Exhaustive by design: these are the three
/// services that there are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupCommand {
    /// The answer is a telegram like any other.
    Read,
    Write(Value),
    /// Answer as a device would.
    Respond(Value),
}

/// Why a telegram was not even tried to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SendRefusal {
    /// There is no connection now. It is not kept for later, since a light that
    /// goes on by itself after an hour is no good.
    #[error("the interface is not connected")]
    NotConnected,
    /// An interface in bus monitor mode sends nothing (03/08/04 §2.2.4), and
    /// over routing there is no address of our own to send from.
    ///
    /// TODO: Routing with an address that the user chooses.
    #[error("the connection can only listen")]
    ListensOnly,
}

/// What became of the last telegram.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum Sending {
    /// There was none since the start.
    #[default]
    Idle,
    /// It waits for the interface.
    UnderWay,
    /// The interface has taken it. Whether it got to the bus is in the
    /// confirmation, which is recorded.
    Done,
    Failed(Arc<BusError>),
}

impl GroupRequest {
    pub(super) async fn send_over(&self, bus: &KnxBus) -> BusResult<()> {
        match &self.service {
            GroupCommand::Read => bus.group_read(self.group).await,
            GroupCommand::Write(value) => {
                let (octets, encoding) = encoded(value)?;

                bus.group_write(self.group, octets, encoding).await
            }
            GroupCommand::Respond(value) => {
                let (octets, encoding) = encoded(value)?;

                bus.group_respond(self.group, octets, encoding).await
            }
        }
    }

    /// The confirmation of a TP1 interface with the address 1.1.250, for a
    /// [stand-in](super::Capture::stand_in).
    pub(super) fn confirmation(&self) -> Vec<u8> {
        let (service, value) = match &self.service {
            GroupCommand::Read => (0x00, &Value::Short(0)),
            GroupCommand::Write(value) => (0x80, value),
            GroupCommand::Respond(value) => (0x40, value),
        };
        let (short, octets) = match value {
            Value::Short(value) => (*value, &[][..]),
            Value::Octets(octets) => (0, octets.as_slice()),
            _ => (0, &[][..]),
        };
        let length = u8::try_from(1 + octets.len()).expect("a test sends a value that fits a standard frame");

        let head = [0x2E, 0x00, 0xBC, 0xE0, 0x11, 0xFA, self.group.0[0], self.group.0[1], length, 0x00];
        [&head[..], &[service | short], octets].concat()
    }
}

fn encoded(value: &Value) -> BusResult<(&[u8], GroupValueEncoding)> {
    match value {
        Value::Short(value) => Ok((std::slice::from_ref(value), GroupValueEncoding::Short)),
        Value::Octets(octets) => Ok((octets, GroupValueEncoding::Full)),
        _ => Err(BusError::Unsupported("a value of this kind")),
    }
}
