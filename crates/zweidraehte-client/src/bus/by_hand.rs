//! Telegrams that the caller put together, instead of a procedure of the bus.

use std::time::Duration;

use tokio::time::Instant;

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::encoding::cemi::CemiMessageCode;
use zweidraehte_proto::messages::apdu::device::APCI_ONLY_MSG_LEN;
use zweidraehte_proto::messages::knx::{ApciCode, DestinationAddress, KnxMessageBuffer, Tpci};
use zweidraehte_util::secret::SecretBytes;

use super::driver::{self, BusCommand};
use super::management::validate_apdu_length;
use super::{BusError, BusResult, KnxBus};

impl KnxBus {
    /// Send a cEMI message as it is: an `L_Data.req`, or a request of local
    /// device management to the interface itself.
    ///
    /// With 0.0.0 as its source, a telegram gets the address of this bus. Any
    /// other source is kept here, but most interfaces put their own in its
    /// place. Nothing is secured, also not to a group address with a key:
    /// [`send_frame_secured`](Self::send_frame_secured) does that.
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

        driver::request(&self.cmd_tx, |tx| BusCommand::SendFrame { frame, key: None, tx }).await?
    }

    /// Send the telegram in the `L_Data.req` `cemi` as [`send_frame`] does, but
    /// in an `S-A_Data` that is authenticated and encrypted with `key`
    /// (03/03/07 §5.2.1).
    ///
    /// The recipient decides what `key` has to be: the group key for a group
    /// address, and the tool key or FDSK of a device for that device or a
    /// broadcast. It does not have to be one that the bus knows. The sequence
    /// number is taken from the store of the [`SecurityStore`] that the bus was
    /// built with, when it is the turn of the telegram.
    ///
    /// The device is not asked for its sequence number before, as there may be
    /// none that answers. One that has seen a higher number ignores the
    /// telegram. For a group address, it also has to know this bus as a sender.
    ///
    /// # Errors
    ///
    /// Those of [`send_frame`], and [`BusError::Unsupported`] for
    ///
    /// - a telegram without a service of the application layer, as these cannot
    ///   be secured, or with one that is secured already;
    /// - one from an address other than that of this bus. Whoever accepts it
    ///   would remember our sequence number for that device, and from then on
    ///   ignore what the device itself sends with its lower ones.
    ///
    /// [`BusError::Io`] if no sequence number could be reserved. Nothing was
    /// sent then.
    ///
    /// [`send_frame`]: Self::send_frame
    /// [`SecurityStore`]: crate::SecurityStore
    /// [`BusError::Unsupported`]: super::BusError::Unsupported
    /// [`BusError::Io`]: super::BusError::Io
    pub async fn send_frame_secured(&self, cemi: &[u8], key: &[u8; 16]) -> BusResult<()> {
        let frame = cemi.to_vec();
        let key = Some(SecretBytes::from(*key));

        driver::request(&self.cmd_tx, |tx| BusCommand::SendFrame { frame, key, tx }).await?
    }
}

/// Whether `telegram`, in the internal format and with its source filled in,
/// can be secured by the bus with the address `own`.
pub(super) fn check_securable(telegram: &[u8], own: IndividualAddress) -> BusResult<()> {
    let message = KnxMessageBuffer::from_buffer(telegram);

    let has_service =
        !matches!(message.get_tpci(), None | Some(Tpci::Connect | Tpci::Disconnect | Tpci::Ack(_) | Tpci::Nack(_)));
    if !has_service || telegram.len() < APCI_ONLY_MSG_LEN {
        return Err(BusError::Unsupported("securing a telegram without an application service"));
    }
    if message.get_apci_code() == ApciCode::SecureService {
        return Err(BusError::Unsupported("securing a telegram that is secured already"));
    }
    if message.get_source_addr() != own {
        return Err(BusError::Unsupported("securing a telegram in the name of another device"));
    }

    validate_apdu_length(telegram.len(), true)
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
