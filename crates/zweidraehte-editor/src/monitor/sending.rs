//! Telegrams that are sent by hand, over the connection that is listened to.

use std::fmt;
use std::sync::Arc;

use zweidraehte_client::{BusError, BusResult, GroupAddress, GroupValueEncoding, KnxBus};
use zweidraehte_dissect::Value;
use zweidraehte_dissect::compose::{CommunicationMode, Envelope, Recipient};
use zweidraehte_util::secret::SecretBytes;

/// What [`Capture::send`](super::Capture::send) sends.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendRequest {
    Group(GroupRequest),
    /// A cEMI message that goes out as it is, for
    /// [`KnxBus::send_frame`](zweidraehte_client::KnxBus::send_frame). It is not
    /// secured.
    Message(Vec<u8>),
    /// The telegram in a cEMI message, to be secured with `key` by
    /// [`KnxBus::send_frame_secured`](zweidraehte_client::KnxBus::send_frame_secured).
    Secured {
        message: Vec<u8>,
        key: SecretBytes,
    },
}

/// A telegram to a group address.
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
    /// A device is being asked for something else.
    #[error("the last request to a device is not through")]
    Busy,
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

impl From<GroupRequest> for SendRequest {
    fn from(request: GroupRequest) -> Self {
        Self::Group(request)
    }
}

/// Without the octets, which can be a key.
impl fmt::Debug for SendRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Group(request) => f.debug_tuple("Group").field(request).finish(),
            Self::Message(octets) => write!(f, "Message({} octets)", octets.len()),
            Self::Secured { message, .. } => write!(f, "Secured({} octets)", message.len()),
        }
    }
}

impl SendRequest {
    pub(super) async fn send_over(&self, bus: &KnxBus) -> BusResult<()> {
        match self {
            Self::Group(request) => request.send_over(bus).await,
            Self::Message(octets) => bus.send_frame(octets).await,
            Self::Secured { message, key } => {
                let key = key.key16_ref().map_err(|_| BusError::SecurityMissingKey)?;

                bus.send_frame_secured(message, key).await
            }
        }
    }

    /// What a TP1 interface with the address 1.1.250 says to it, for a
    /// [stand-in](super::Capture::stand_in): that a telegram was sent, and
    /// nothing to a message for itself. A secured one is recorded without its
    /// security.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub(super) fn confirmation(&self) -> Option<Vec<u8>> {
        /// Behind the message code, an empty additional information and the
        /// control octets.
        const SOURCE: std::ops::Range<usize> = 4..6;

        let mut confirmation = match self {
            Self::Group(request) => request.message()?,
            Self::Message(octets) | Self::Secured { message: octets, .. } => octets.clone(),
        };
        *confirmation.first_mut().filter(|code| **code == 0x11)? = 0x2E;
        let source = confirmation.get_mut(SOURCE).filter(|source| **source == [0, 0]);
        if let Some(source) = source {
            source.copy_from_slice(&[0x11, 0xFA]);
        }

        Some(confirmation)
    }
}

impl GroupRequest {
    async fn send_over(&self, bus: &KnxBus) -> BusResult<()> {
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

    /// The same as a cEMI message without a source. `None` if the value is too
    /// long for a telegram.
    pub fn message(&self) -> Option<Vec<u8>> {
        let (service, value) = match &self.service {
            GroupCommand::Read => (0x00, &Value::Short(0)),
            GroupCommand::Write(value) => (0x80, value),
            GroupCommand::Respond(value) => (0x40, value),
        };
        let apdu = match value {
            Value::Short(value) => vec![0x00, service | value],
            Value::Octets(octets) => [&[0x00, service], octets.as_slice()].concat(),
            _ => return None,
        };

        let mut envelope = Envelope::new(CommunicationMode::Group);
        envelope.recipient = Recipient::Group(self.group);

        envelope.message(&apdu)
    }

    /// The same, to be secured with `key`.
    ///
    /// # Errors
    ///
    /// [`BusError::Unsupported`] where there is no [`message`](Self::message).
    pub fn secured(&self, key: SecretBytes) -> BusResult<SendRequest> {
        let message = self.message().ok_or(BusError::Unsupported("a value of this length"))?;

        Ok(SendRequest::Secured { message, key })
    }
}

fn encoded(value: &Value) -> BusResult<(&[u8], GroupValueEncoding)> {
    match value {
        Value::Short(value) => Ok((std::slice::from_ref(value), GroupValueEncoding::Short)),
        Value::Octets(octets) => Ok((octets, GroupValueEncoding::Full)),
        _ => Err(BusError::Unsupported("a value of this kind")),
    }
}
