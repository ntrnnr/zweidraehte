//! Telegrams that the caller put together, instead of a procedure of the bus.

use std::time::Duration;

use tokio::time::Instant;

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::encoding::cemi::CemiMessageCode;
use zweidraehte_proto::messages::knx::{DestinationAddress, KnxMessageBuffer, Tpci};

use super::driver::{self, BusCommand};
use super::{BusResult, KnxBus};

impl KnxBus {
    /// Send a cEMI message as it is: an `L_Data.req`, or a request of local
    /// device management to the interface itself.
    ///
    /// With 0.0.0 as its source, a telegram gets the address of this bus. Any
    /// other source is kept here, but most interfaces put their own in its
    /// place. Nothing is secured, also not to a group address with a key.
    ///
    /// The result says that the interface took the message, and for reads and
    /// writes of local device management that it confirmed them, even if with
    /// a refusal. What a device answers is seen by the tap
    /// ([`KnxBusBuilder::with_tap`](super::KnxBusBuilder::with_tap)).
    ///
    /// It waits until a procedure that is under way has ended. A telegram whose
    /// future is dropped before that is not sent.
    ///
    /// # The transport layer
    ///
    /// Who sends a `T_Connect` has the connection, with all acknowledgements
    /// and sequence numbers. The bus then answers nothing by itself to that
    /// device, until one side disconnects or the connection has timed out.
    /// [`connect_device`](Self::connect_device) to it fails with
    /// [`BusError::ConnectionBusy`] for as long.
    ///
    /// # Errors
    ///
    /// [`BusError::ConnectionInUse`] for a telegram of the transport layer to
    /// the device that a [`DeviceConnection`](super::DeviceConnection) is open
    /// to: it would disturb the sequence numbers there.
    /// [`BusError::Unsupported`] for any other kind of message, and for local
    /// device management where the interface has none
    /// ([`local_interface`](Self::local_interface)). [`BusError::Parse`] for a
    /// message that is not complete.
    ///
    /// [`BusError::ConnectionBusy`]: super::BusError::ConnectionBusy
    /// [`BusError::ConnectionInUse`]: super::BusError::ConnectionInUse
    /// [`BusError::Unsupported`]: super::BusError::Unsupported
    /// [`BusError::Parse`]: super::BusError::Parse
    pub async fn send_frame(&self, cemi: &[u8]) -> BusResult<()> {
        let code = cemi.first().map(|&code| CemiMessageCode::from(code));
        let frame = cemi.to_vec();

        // A confirmed request takes the way of all others, so that the bus
        // notices a new address of the interface.
        if code.and_then(CemiMessageCode::to_confirmation).is_some() {
            return self.local_request(frame).await.map(drop);
        }

        driver::request(&self.cmd_tx, |tx| BusCommand::SendFrame { frame, tx }).await?
    }
}

/// The device that `telegram`, in the internal format, has a transport
/// connection with, if it is part of one or opens it.
pub(super) fn connected_device(telegram: &[u8]) -> Option<(IndividualAddress, Tpci)> {
    let message = KnxMessageBuffer::from_buffer(telegram);

    match (message.get_dest_addr(), message.get_tpci()?) {
        (
            DestinationAddress::Individual(device),
            control @ (Tpci::Connect | Tpci::Disconnect | Tpci::DataConnected(_) | Tpci::Ack(_) | Tpci::Nack(_)),
        ) => Some((device, control)),
        _ => None,
    }
}

/// Transport connections that the caller holds by hand.
///
/// They are not in the state machine of the bus, which has one connection. All
/// that is known of them is that they are there.
#[derive(Default)]
pub(super) struct HeldConnections(Vec<Held>);

struct Held {
    device: IndividualAddress,
    /// A device closes a connection that is silent for so long. Without this,
    /// a `T_Connect` to an address without a device would block it for good.
    until: Instant,
}

impl HeldConnections {
    /// Note a telegram of the transport layer to `device`.
    pub(super) fn sent(&mut self, device: IndividualAddress, control: Tpci, timeout: Duration) {
        match control {
            Tpci::Connect => {
                self.0.retain(|held| held.device != device);
                self.0.push(Held { device, until: Instant::now() + timeout });
            }
            Tpci::Disconnect => self.0.retain(|held| held.device != device),
            _ => self.extend(device, timeout),
        }
    }

    /// Note one from `device`. Returns whether the connection with it is held
    /// by hand, so that the bus has to leave the telegram alone.
    pub(super) fn received(&mut self, device: IndividualAddress, control: Tpci, timeout: Duration) -> bool {
        let is_held = self.has(device);

        if control == Tpci::Disconnect {
            self.0.retain(|held| held.device != device);
        } else if is_held {
            self.extend(device, timeout);
        }

        is_held
    }

    pub(super) fn has(&mut self, device: IndividualAddress) -> bool {
        let now = Instant::now();
        self.0.retain(|held| held.until > now);

        self.0.iter().any(|held| held.device == device)
    }

    /// Restart the timeout of a connection that is still there.
    fn extend(&mut self, device: IndividualAddress, timeout: Duration) {
        let now = Instant::now();

        for held in self.0.iter_mut().filter(|held| held.device == device && held.until > now) {
            held.until = now + timeout;
        }
    }
}
