//! Local management of the KNX interface itself.
//!
//! USB bus traffic addressed to the interface's own address does not loop back to
//! the tool. Use local cEMI management (`M_PropRead` and `M_PropWrite`, 03/06/03
//! §4.1.7.3) to access the interface's address, serial number, programming mode and
//! RF domain. The cEMI server also accepts these requests in data-link-layer mode.
//!
//! The bus task sends each request and matches the confirmation by its
//! message code and the request's object type, instance and property. A
//! write of the interface's address changes the address the bus sends
//! from at once; nothing has to be reopened.
//!
//! Tunnelling and routing connections offer no local management to the
//! interface (KNXnet/IP has its own device management connection for
//! that); every call here then fails with [`BusError::Unsupported`].

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::encoding::cemi::{CemiLocalMgmt, CemiLocalMgmtBuilder, CemiMessageCode};
use zweidraehte_proto::util::packets::{ParseBuffer as _, SerializablePacket as _, SerializeBuffer as _};

use super::driver::{self, BusCommand};
use super::{BusError, BusResult, KnxBus};
use crate::connector::LocalAccess;

/// Device interface object used for local management.
const DEVICE_OBJECT: u16 = 0;
/// Subnetwork address octet of the interface's individual address.
const PID_SUBNET_ADDR: u8 = 57;
/// Device address octet of the interface's individual address.
const PID_DEVICE_ADDR: u8 = 58;
/// Programming mode, bit 0; the other bits are reserved and 0 (03/05/01
/// §4.3.5).
const PID_PROGMODE: u8 = 54;
/// The RF domain address on the device object, written when an RF
/// interface's domain is loaded locally.
const PID_RF_DOMAIN_ADDRESS: u8 = 82;

impl KnxBus {
    /// The interface's local device management, if the bus runs through
    /// an interface that offers it (USB).
    pub fn local_interface(&self) -> Option<LocalAccess> {
        self.info.local
    }

    /// Read `count` elements from `start` of a property of the interface
    /// itself.
    ///
    /// # Errors
    ///
    /// [`BusError::Unsupported`] without local management,
    /// [`BusError::LocalPropertyRefused`] when the interface counts no
    /// element in its confirmation, [`BusError::Timeout`] without one.
    pub async fn read_local_property(
        &self,
        object_type: u16,
        instance: u8,
        property_id: u8,
        start: u16,
        count: u8,
    ) -> BusResult<Vec<u8>> {
        let request = LocalProperty { object_type, instance, property_id, start, count };
        let confirmation = self.local_request(request.frame(CemiMessageCode::MPropReadReq, &[])).await?;
        request.data_of(&confirmation).map(<[u8]>::to_vec)
    }

    /// Write `count` elements from `start` of a property of the interface
    /// itself. As [`Self::read_local_property`] for its errors.
    pub async fn write_local_property(
        &self,
        object_type: u16,
        instance: u8,
        property_id: u8,
        start: u16,
        count: u8,
        data: &[u8],
    ) -> BusResult<()> {
        let request = LocalProperty { object_type, instance, property_id, start, count };
        let confirmation = self.local_request(request.frame(CemiMessageCode::MPropWriteReq, data)).await?;
        request.data_of(&confirmation).map(drop)
    }

    /// Whether the interface itself is in programming mode.
    pub async fn local_programming_mode(&self) -> BusResult<bool> {
        let value = self.read_local_property(DEVICE_OBJECT, 1, PID_PROGMODE, 1, 1).await?;
        Ok(value.first().is_some_and(|mode| mode & 0x01 != 0))
    }

    /// Put the interface itself into programming mode, or take it out, as
    /// its programming button would.
    ///
    /// 03/05/01 §4.3.5 lets a management client set the mode through
    /// `PID_PROGMODE`, and AN203 makes the local write mandatory for a
    /// KNX device with a cEMI server over USB, with or without Data
    /// Security. An older interface may refuse it
    /// ([`BusError::LocalPropertyRefused`]). The mode is read back, as an
    /// interface may confirm a write it does not carry out.
    pub async fn set_local_programming_mode(&self, on: bool) -> BusResult<()> {
        self.write_local_property(DEVICE_OBJECT, 1, PID_PROGMODE, 1, 1, &[u8::from(on)]).await?;

        if self.local_programming_mode().await? != on {
            return Err(BusError::ProgrammingVerification(format!(
                "the interface is {} programming mode after it was switched",
                if on { "not in" } else { "still in" }
            )));
        }

        Ok(())
    }

    /// Write the interface's own individual address.
    ///
    /// Both halves are written and read back. From the first confirmed
    /// write on, the bus sends from what the interface holds, which
    /// [`Self::assigned_address`] reports. An interface that confirms a
    /// write it did not carry out, or that holds another address
    /// afterwards, is an error; it may then hold either half.
    pub async fn set_interface_address(&self, address: IndividualAddress) -> BusResult<()> {
        let [subnet, device] = address.0;

        self.write_local_property(DEVICE_OBJECT, 1, PID_SUBNET_ADDR, 1, 1, &[subnet]).await?;
        self.write_local_property(DEVICE_OBJECT, 1, PID_DEVICE_ADDR, 1, 1, &[device]).await?;

        let held = [
            self.read_local_property(DEVICE_OBJECT, 1, PID_SUBNET_ADDR, 1, 1).await?,
            self.read_local_property(DEVICE_OBJECT, 1, PID_DEVICE_ADDR, 1, 1).await?,
        ];
        if held != [vec![subnet], vec![device]] {
            return Err(BusError::ProgrammingVerification(format!(
                "the interface does not hold {address} after it was written"
            )));
        }

        Ok(())
    }

    /// Read the interface's RF domain address. Return `None` if the interface does
    /// not provide the property.
    pub async fn interface_rf_domain(&self) -> BusResult<Option<[u8; 6]>> {
        match self.read_local_property(DEVICE_OBJECT, 1, PID_RF_DOMAIN_ADDRESS, 1, 1).await {
            Ok(value) => Ok(<[u8; 6]>::try_from(value.as_slice()).ok()),
            Err(BusError::LocalPropertyRefused { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Write the interface's RF domain address.
    pub async fn set_interface_rf_domain(&self, domain: [u8; 6]) -> BusResult<()> {
        self.write_local_property(DEVICE_OBJECT, 1, PID_RF_DOMAIN_ADDRESS, 1, 1, &domain).await
    }

    pub(super) async fn local_request(&self, frame: Vec<u8>) -> BusResult<Vec<u8>> {
        driver::request(&self.cmd_tx, |tx| BusCommand::Local { frame, tx }).await?
    }
}

/// The addressing of one local property request.
struct LocalProperty {
    object_type: u16,
    instance: u8,
    property_id: u8,
    start: u16,
    count: u8,
}

impl LocalProperty {
    fn frame(&self, code: CemiMessageCode, data: &[u8]) -> Vec<u8> {
        let builder = CemiLocalMgmtBuilder {
            message_code: code,
            object_type: self.object_type,
            object_instance: self.instance,
            property_id: self.property_id,
            count: u16::from(self.count),
            start_index: self.start,
            data,
        };
        let mut frame = vec![0; builder.bytes_len()];
        let mut cursor = frame.as_mut_slice();
        cursor.serialize(&builder);

        frame
    }

    /// Extract the confirmation payload. A zero element count indicates refusal and
    /// may be followed by an error code (03/06/03 §4.1.7.3.7).
    fn data_of<'a>(&self, confirmation: &'a [u8]) -> BusResult<&'a [u8]> {
        let mut bytes = confirmation;

        let parsed = bytes.parse::<CemiLocalMgmt<_>>().map_err(|_| BusError::Parse("local property confirmation"))?;
        if parsed.count == 0 {
            return Err(BusError::LocalPropertyRefused {
                object_type: self.object_type,
                property_id: self.property_id,
                code: parsed.data.first().copied(),
            });
        }

        // The data follows the 7-octet header the parse just checked.
        Ok(&confirmation[confirmation.len() - parsed.data.len()..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::frames;
    use crate::connector::{ConnectorInfo, KnxConnector};
    use std::collections::HashMap;
    use tokio::sync::mpsc;
    use zweidraehte_proto::address::GroupAddress;
    use zweidraehte_proto::messages::apdu::group_value::GroupValueEncoding;
    use zweidraehte_proto::messages::knx::offsets;

    /// A USB interface's cEMI server: it answers local property requests
    /// from its properties, refuses the ones it does not have, and hands
    /// every L_Data frame to the test.
    struct Interface {
        properties: HashMap<(u16, u8), Vec<u8>>,
        sent: mpsc::UnboundedSender<Vec<u8>>,
        answers: Vec<Vec<u8>>,
    }

    impl KnxConnector for Interface {
        async fn send_cemi(&mut self, cemi: &[u8]) -> BusResult<()> {
            let mut bytes = cemi;

            let Ok(request) = bytes.parse::<CemiLocalMgmt<_>>() else {
                let _ = self.sent.send(cemi.to_vec());

                return Ok(());
            };

            let key = (request.object_type, request.property_id);
            let reply = |count, data: &[u8]| {
                let builder = request.response_builder(count, request.start_index, data);
                let mut frame = vec![0; builder.bytes_len()];
                let mut cursor = frame.as_mut_slice();
                cursor.serialize(&builder);

                frame
            };

            let answer = match request.message_code {
                CemiMessageCode::MPropReadReq => match self.properties.get(&key) {
                    Some(value) => reply(1, value),
                    None => reply(0, &[0x07]),
                },
                CemiMessageCode::MPropWriteReq if self.properties.contains_key(&key) => {
                    self.properties.insert(key, request.data.to_vec());
                    reply(1, request.data)
                }
                CemiMessageCode::MPropWriteReq => reply(0, &[0x07]),
                _ => {
                    let _ = self.sent.send(cemi.to_vec());

                    return Ok(());
                }
            };

            self.answers.push(answer);

            Ok(())
        }

        async fn recv_cemi(&mut self) -> BusResult<Vec<u8>> {
            loop {
                if !self.answers.is_empty() {
                    return Ok(self.answers.remove(0));
                }

                // Nothing to answer yet. The task drops this receive to
                // send the next request, so a short poll is enough and
                // loses nothing (the answers stay queued in `self`).
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }

        async fn close(&mut self) -> BusResult<()> {
            Ok(())
        }
    }

    fn interface(local: Option<LocalAccess>) -> (KnxBus, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (sent, frames) = mpsc::unbounded_channel();
        let properties =
            HashMap::from([((0, 57), vec![0x11]), ((0, 58), vec![0xFF]), ((0, 54), vec![0x01]), ((0, 11), vec![0; 6])]);
        let interface = Interface { properties, sent, answers: Vec::new() };
        let info = ConnectorInfo::new(IndividualAddress::new(1, 1, 255), 15).with_local(local);
        (KnxBus::builder().attach(interface, info), frames)
    }

    #[tokio::test]
    async fn the_interfaces_new_address_is_where_the_bus_sends_from_at_once() {
        let (bus, mut frames) = interface(Some(LocalAccess::new(Some([0; 6]), true)));

        assert!(bus.local_programming_mode().await.expect("a readable programming mode"));

        bus.set_interface_address(IndividualAddress::new(1, 2, 7)).await.expect("the interface takes the address");

        assert_eq!(bus.assigned_address(), IndividualAddress::new(1, 2, 7));

        // The next frame leaves from the new address, without reopening.
        bus.group_write(GroupAddress::from_three_level(1, 0, 1), &[1], GroupValueEncoding::Short)
            .await
            .expect("a group write");

        let cemi = frames.recv().await.expect("the group write");
        let internal = frames::cemi_to_internal(&cemi).expect("an L_Data frame");
        assert_eq!(&internal[offsets::MSG_SOURCE_ADDR..offsets::MSG_SOURCE_ADDR + 2], &[0x12, 0x07]);
    }

    #[tokio::test]
    async fn requests_by_hand_reach_the_interface() {
        let (bus, mut frames) = interface(Some(LocalAccess::new(Some([0; 6]), true)));

        // The bus notices the new address, whoever writes it.
        let write = LocalProperty { object_type: 0, instance: 1, property_id: PID_DEVICE_ADDR, start: 1, count: 1 };
        bus.send_frame(&write.frame(CemiMessageCode::MPropWriteReq, &[0x07])).await.expect("a confirmed write");
        assert_eq!(bus.assigned_address(), IndividualAddress::new(1, 1, 7));

        // A refusal is an answer too, and is seen as one by the tap.
        let missing = LocalProperty { object_type: 0, instance: 1, property_id: 200, start: 1, count: 1 };
        bus.send_frame(&missing.frame(CemiMessageCode::MPropReadReq, &[])).await.expect("a confirmation");

        let reset = [u8::from(CemiMessageCode::MResetReq)];
        bus.send_frame(&reset).await.expect("the interface takes it");
        assert_eq!(frames.recv().await.expect("the reset"), reset);
    }

    #[tokio::test]
    async fn the_tool_switches_the_interfaces_programming_mode_as_its_button_would() {
        let (bus, _frames) = interface(Some(LocalAccess::new(Some([0; 6]), true)));
        bus.set_local_programming_mode(false).await.expect("the interface leaves programming mode");

        assert!(!bus.local_programming_mode().await.expect("a readable programming mode"));

        bus.set_local_programming_mode(true).await.expect("the interface enters programming mode");

        assert!(bus.local_programming_mode().await.expect("a readable programming mode"));
    }

    #[tokio::test]
    async fn a_property_the_interface_lacks_is_refused_and_a_tunnel_has_none() {
        let (bus, _frames) = interface(Some(LocalAccess::new(None, false)));

        assert_eq!(bus.interface_rf_domain().await.expect("a domain read answered"), None);
        assert!(matches!(
            bus.set_interface_rf_domain([1, 2, 3, 4, 5, 6]).await,
            Err(BusError::LocalPropertyRefused { property_id: PID_RF_DOMAIN_ADDRESS, .. })
        ));

        let (bus, _frames) = interface(None);

        assert!(matches!(bus.local_programming_mode().await, Err(BusError::Unsupported(_))));
    }

    #[test]
    fn a_confirmation_counting_no_element_is_the_interface_refusing() {
        let request = LocalProperty { object_type: 0, instance: 1, property_id: 57, start: 1, count: 1 };
        assert_eq!(request.frame(CemiMessageCode::MPropWriteReq, &[0x11]), [
            0xF6, 0x00, 0x00, 0x01, 0x39, 0x10, 0x01, 0x11
        ]);

        // One element at index 1 of PID 57: written.
        let written = [0xF5, 0x00, 0x00, 0x01, 0x39, 0x10, 0x01, 0x11];
        assert_eq!(request.data_of(&written).expect("a confirmed write"), &[0x11]);

        // No element, and the error code that says why: refused.
        let refused = [0xF5, 0x00, 0x00, 0x01, 0x39, 0x00, 0x01, 0x05];
        assert!(matches!(
            request.data_of(&refused),
            Err(BusError::LocalPropertyRefused { object_type: 0, property_id: 57, code: Some(0x05) })
        ));

        // Too short to say anything is no confirmation.
        assert!(matches!(request.data_of(&[0xF5, 0x00, 0x00]), Err(BusError::Parse(_))));
    }
}
