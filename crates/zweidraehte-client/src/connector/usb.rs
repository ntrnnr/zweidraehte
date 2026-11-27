//! KNX USB interface connector.
//!
//! Talks to a KNX USB interface (an HID device) using the shared framing
//! from [`zweidraehte_proto::usb_hid`]: 64-byte HID reports carrying the
//! KNX USB Transfer Protocol, with cEMI as the negotiated EMI format.
//!
//! Opening the connector runs the interface bring-up the device stack's
//! USB link layer uses too: query supported EMI types, activate cEMI,
//! switch the cEMI server into data-link-layer mode, then read the
//! interface's individual address and max APDU length via local device
//! management (M_PropRead). After that, `send_cemi`/`recv_cemi` exchange
//! plain L_Data frames.
//!
//! async-hid runs its own backend threads, so it composes with tokio
//! without a dedicated bridge; timeouts use `tokio::time`.

use std::time::Duration;

use async_hid::{AsyncHidRead, AsyncHidWrite, DeviceReader, DeviceReaderWriter, DeviceWriter, HidBackend};
use futures_lite::StreamExt;

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::apdu::limits::MAX_APDU_LENGTH_EXTENDED;
use zweidraehte_proto::usb_hid::bus_access::{BusAccessFrameBuilder, BusAccessResponse, FeatureId, SupportedEmiTypes};
use zweidraehte_proto::usb_hid::hid::{HidReport, MAX_REPORT_SIZE, ReassemblyBuffer, fragment_frame};
use zweidraehte_proto::usb_hid::is_known_knx_device;
use zweidraehte_proto::usb_hid::protocol::{EmiId, TransferFrame, encode_cemi_frame};

use crate::bus::{BusError as Error, BusResult as Result};
use crate::connector::BusMedium;
use crate::connector::{ConnectorInfo, KnxConnector};

/// Timeout for Bus Access Server and local device management exchanges
/// (both specify a 1 s response time; 09/03 Couplers v01.04.03 §3.5.3.2.1
/// and §3.4.2).
const LOCAL_MGMT_TIMEOUT: Duration = Duration::from_secs(1);

/// Transfer frame buffer size: 8-byte header + largest KNX frame (264).
const TRANSFER_BUF_SIZE: usize = 272;

// Local device management addresses on the interface (03/06/03; same
// values the device stack's USB link layer uses).
mod interface {
    /// Device Object (object index 0).
    pub const DEVICE_OBJECT: u8 = 0x00;
    /// cEMI Server Object (object index 8).
    pub const CEMI_SERVER_OBJECT: u8 = 0x08;
    /// Communication mode on the cEMI Server Object (PID 52).
    pub const PID_COMM_MODE: u8 = 0x34;
    /// Data-link-layer communication mode value.
    pub const COMM_MODE_DATA_LINK_LAYER: u8 = 0x00;
    /// Raw bus-monitor mode; received cEMI messages are L_Busmon.ind.
    pub const COMM_MODE_BUS_MONITOR: u8 = 0x01;
    /// Max APDU length on the Device Object (PID 56).
    pub const PID_MAX_APDU_LENGTH: u8 = 0x38;
    /// Subnetwork address octet of the interface IA (PID 57).
    pub const PID_SUBNET_ADDR: u8 = 0x39;
    /// Device address octet of the interface IA (PID 58).
    pub const PID_DEVICE_ADDR: u8 = 0x3A;
}

/// How to pick the KNX USB interface to open.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum UsbSelector {
    /// First interface whose VID/PID is in the
    /// [`KNOWN_KNX_DEVICES`](zweidraehte_proto::usb_hid::KNOWN_KNX_DEVICES)
    /// table.
    #[default]
    AutoDiscover,
    /// Match by vendor and product ID.
    VidPid { vendor_id: u16, product_id: u16 },
}

pub struct UsbConnector {
    reader: DeviceReader,
    writer: DeviceWriter,
    reassembly: ReassemblyBuffer,
    bus_monitor: bool,
}

impl UsbConnector {
    /// Open and bring up a KNX USB interface.
    pub async fn connect(selector: &UsbSelector) -> Result<(Self, ConnectorInfo)> {
        let backend = HidBackend::default();
        let mut devices = backend.enumerate().await.map_err(|e| Error::Usb(format!("enumeration failed: {e:?}")))?;

        while let Some(device) = devices.next().await {
            log::trace!(
                "HID device: {} ({:04X}:{:04X}) usage_page={:04X} usage_id={:04X} id={:?}",
                device.name,
                device.vendor_id,
                device.product_id,
                device.usage_page,
                device.usage_id,
                device.id
            );

            let matches = match selector {
                UsbSelector::AutoDiscover => is_known_knx_device(device.vendor_id, device.product_id),
                UsbSelector::VidPid { vendor_id, product_id } => {
                    device.vendor_id == *vendor_id && device.product_id == *product_id
                }
            };
            if !matches {
                continue;
            }

            log::info!(
                "Opening KNX USB interface: {} ({:04X}:{:04X}) usage_page={:04X} usage_id={:04X}",
                device.name,
                device.vendor_id,
                device.product_id,
                device.usage_page,
                device.usage_id
            );

            let (reader, writer): DeviceReaderWriter =
                device.open().await.map_err(|e| Error::Usb(format!("open failed: {e:?}")))?;

            let mut connector = Self { reader, writer, reassembly: ReassemblyBuffer::new(), bus_monitor: false };
            let info = connector.bring_up().await?;

            return Ok((connector, info));
        }

        Err(Error::Usb("no matching KNX USB interface found".into()))
    }

    /// Open a USB interface as a passive cEMI bus monitor.
    ///
    /// `recv_cemi` then yields raw L_Busmon.ind messages (code 0x2B),
    /// including link-layer ACKs where the interface supports them.
    pub async fn connect_bus_monitor(selector: &UsbSelector) -> Result<Self> {
        let (mut connector, _) = Self::connect(selector).await?;
        connector
            .prop_write(interface::CEMI_SERVER_OBJECT, interface::PID_COMM_MODE, &[interface::COMM_MODE_BUS_MONITOR])
            .await?;

        connector.bus_monitor = true;

        let mode = match connector.prop_read(interface::CEMI_SERVER_OBJECT, interface::PID_COMM_MODE).await {
            Ok(mode) => mode,
            Err(error) => {
                let _ = connector.close().await;

                return Err(error);
            }
        };
        if mode.first() != Some(&interface::COMM_MODE_BUS_MONITOR) {
            let _ = connector.close().await;

            return Err(Error::Usb(format!("USB interface refused bus-monitor mode: {mode:02X?}")));
        }

        Ok(connector)
    }

    // ========================================================================
    // Interface bring-up
    // ========================================================================

    async fn bring_up(&mut self) -> Result<ConnectorInfo> {
        // EMI negotiation: the interface must speak cEMI.
        log::debug!("Bring-up: querying supported EMI types");

        let supported = self.supported_emi_types().await?;
        if !supported.supports_cemi() {
            return Err(Error::Usb("interface does not support cEMI".into()));
        }

        log::debug!("Bring-up: querying active EMI type");

        let active = self.active_emi_type().await?;

        if active != EmiId::CEmi {
            log::info!("Activating cEMI mode (was {:?})", active);

            // Device Feature Set is unconfirmed by design — 09/03 Couplers
            // v01.04.03 §3.5.3.2.1: "only the Device Feature Get service is
            // confirmed by a Device Feature Response service. The Device
            // Feature Set- and the Device Feature Info services shall not be
            // answered by the receiver." So send the Set without expecting
            // anything back and verify through a fresh Get.
            let mut buf = [0u8; TRANSFER_BUF_SIZE];
            let len = BusAccessFrameBuilder::set_active_emi_type(EmiId::CEmi, &mut buf)
                .map_err(|e| Error::Usb(format!("request build failed: {e:?}")))?;
            self.write_transfer(&buf[..len]).await?;

            if self.active_emi_type().await? != EmiId::CEmi {
                return Err(Error::Usb("failed to activate cEMI mode".into()));
            }
        }

        // Data-link-layer mode on the cEMI server, so L_Data flows.
        log::debug!("Bring-up: setting comm mode to data link layer");
        self.prop_write(interface::CEMI_SERVER_OBJECT, interface::PID_COMM_MODE, &[
            interface::COMM_MODE_DATA_LINK_LAYER,
        ])
        .await?;

        // The interface's own individual address and APDU limit.
        log::debug!("Bring-up: reading interface individual address");

        let subnet = self.prop_read(interface::DEVICE_OBJECT, interface::PID_SUBNET_ADDR).await?;
        let device_addr = self.prop_read(interface::DEVICE_OBJECT, interface::PID_DEVICE_ADDR).await?;

        let (&subnet, &device_addr) = match (subnet.first(), device_addr.first()) {
            (Some(s), Some(d)) => (s, d),
            _ => return Err(Error::Parse("empty interface address property")),
        };

        let assigned_address = IndividualAddress::from_bytes(&[subnet, device_addr]);

        let max_apdu = match self.prop_read(interface::DEVICE_OBJECT, interface::PID_MAX_APDU_LENGTH).await {
            Ok(data) if data.len() >= 2 => u16::from_be_bytes([data[0], data[1]]),
            Ok(data) if data.len() == 1 => data[0] as u16,
            _ => {
                log::warn!("Interface did not report max APDU length; assuming {}", MAX_APDU_LENGTH_EXTENDED);
                MAX_APDU_LENGTH_EXTENDED
            }
        };

        // The bus medium, from the top nibble of the interface's device
        // descriptor. An interface that does not answer leaves it unknown.
        let medium = match self.device_descriptor().await {
            Ok(mask_version) => BusMedium::from_mask_version(mask_version),
            Err(error) => {
                log::warn!("Interface did not report its device descriptor: {error}");
                None
            }
        };

        log::info!("KNX USB interface ready: address {}, max APDU {}, medium {:?}", assigned_address, max_apdu, medium);

        Ok(ConnectorInfo::new(assigned_address, max_apdu).with_medium(medium))
    }

    /// The interface's device descriptor type 0 (Bus Access Server feature
    /// 02h), whose top nibble is the medium of its bus.
    async fn device_descriptor(&mut self) -> Result<u16> {
        let mut buf = [0u8; TRANSFER_BUF_SIZE];
        let len = BusAccessFrameBuilder::feature_get(FeatureId::DeviceDescriptorType0, &mut buf)
            .map_err(|e| Error::Usb(format!("request build failed: {e:?}")))?;
        let body = self.exchange(&buf[..len], |kind, _| kind == FrameKind::BusAccess).await?;
        BusAccessResponse::parse(&body)
            .ok()
            .filter(|response| response.feature_id == FeatureId::DeviceDescriptorType0)
            .and_then(|response| <[u8; 2]>::try_from(response.data.get(..2)?).ok())
            .map(u16::from_be_bytes)
            .ok_or(Error::Parse("DeviceDescriptorType0 response"))
    }

    // ========================================================================
    // Bus Access Server + local device management
    // ========================================================================

    /// Feature Get: the EMI types the interface supports.
    async fn supported_emi_types(&mut self) -> Result<SupportedEmiTypes> {
        let mut buf = [0u8; TRANSFER_BUF_SIZE];
        let len = BusAccessFrameBuilder::get_supported_emi_type(&mut buf)
            .map_err(|e| Error::Usb(format!("request build failed: {e:?}")))?;
        let body = self.exchange(&buf[..len], |kind, _| kind == FrameKind::BusAccess).await?;
        BusAccessResponse::parse(&body)
            .ok()
            .and_then(|r| r.get_supported_emi_types())
            .ok_or(Error::Parse("SupportedEmiType response"))
    }

    /// Feature Get: the currently active EMI type.
    async fn active_emi_type(&mut self) -> Result<EmiId> {
        let mut buf = [0u8; TRANSFER_BUF_SIZE];
        let len = BusAccessFrameBuilder::get_active_emi_type(&mut buf)
            .map_err(|e| Error::Usb(format!("request build failed: {e:?}")))?;
        let body = self.exchange(&buf[..len], |kind, _| kind == FrameKind::BusAccess).await?;
        BusAccessResponse::parse(&body)
            .ok()
            .and_then(|r| r.get_active_emi_type())
            .ok_or(Error::Parse("ActiveEmiType response"))
    }

    /// Local M_PropRead on the interface. Returns the property data bytes.
    async fn prop_read(&mut self, object_type: u8, property_id: u8) -> Result<Vec<u8>> {
        // M_PropRead.req: msg_code, obj_type(2, BE), instance(1-based),
        // PID, count(4 bits) | start index (12 bits) = 1 element at 1.
        let request = [0xFC, 0x00, object_type, 0x01, property_id, 0x10, 0x01];

        let response = self.local_mgmt_request(&request, 0xFB).await?;

        // Response: 7-byte device management header, then the data.
        if response.len() < 7 {
            return Err(Error::Parse("M_PropRead.con too short"));
        }

        Ok(response[7..].to_vec())
    }

    /// Local M_PropWrite on the interface.
    async fn prop_write(&mut self, object_type: u8, property_id: u8, data: &[u8]) -> Result<()> {
        let mut request = vec![0xF6, 0x00, object_type, 0x01, property_id, 0x10, 0x01];
        request.extend_from_slice(data);
        self.local_mgmt_request(&request, 0xF5).await?;
        Ok(())
    }

    // ========================================================================
    // The interface's own address
    // ========================================================================

    /// Give the interface `address` as its own individual address.
    ///
    /// A USB interface is a device of its own, and it is the one device a
    /// tool cannot address through the bus: it is not found by its
    /// programming mode through itself. Its address is the two halves of
    /// it in the interface's device object, written locally.
    ///
    /// Both halves are written and read back. An interface that confirms
    /// a write it did not carry out, or that holds another address
    /// afterwards, is an error; it may then hold either half.
    ///
    /// Whoever holds this connector as an open bus still sends from the
    /// address the interface had when it was opened: the bus is to be
    /// closed and opened again ([`readdress`] does both).
    pub async fn set_individual_address(&mut self, address: IndividualAddress) -> Result<()> {
        let [subnet, device] = address.0;

        for (property, octet) in [(interface::PID_SUBNET_ADDR, subnet), (interface::PID_DEVICE_ADDR, device)] {
            let mut request = vec![0xF6, 0x00, interface::DEVICE_OBJECT, 0x01, property, 0x10, 0x01];
            request.push(octet);

            let confirmation = self.local_mgmt_request(&request, 0xF5).await?;
            if !property_written(&confirmation) {
                return Err(Error::Usb(format!("the interface refused to write property {property} of its address")));
            }
        }

        let held = [
            self.prop_read(interface::DEVICE_OBJECT, interface::PID_SUBNET_ADDR).await?,
            self.prop_read(interface::DEVICE_OBJECT, interface::PID_DEVICE_ADDR).await?,
        ];
        if held[0].first() != Some(&subnet) || held[1].first() != Some(&device) {
            return Err(Error::Usb(format!("the interface does not hold {address} after it was written")));
        }

        Ok(())
    }

    /// Send a local-management cEMI frame and wait for the confirmation
    /// with the given message code.
    async fn local_mgmt_request(&mut self, cemi: &[u8], expected_con: u8) -> Result<Vec<u8>> {
        let mut buf = [0u8; TRANSFER_BUF_SIZE];
        let len = encode_cemi_frame(cemi, &mut buf).map_err(|e| Error::Usb(format!("frame encode failed: {e:?}")))?;
        self.exchange(&buf[..len], |kind, body| kind == FrameKind::Cemi && body.first() == Some(&expected_con)).await
    }

    /// Send a transfer frame and wait for the response `accept` matches.
    ///
    /// One attempt, no retransmission: USB interrupt transfers don't lose
    /// reports the way UDP loses datagrams, and the confirmed services
    /// (Feature Get, tunnelled M_Prop) answer within their 1 s spec window
    /// (09/03 Couplers v01.04.03 §3.5.3.2.1, §3.4.2) or not at all.
    async fn exchange(&mut self, request: &[u8], accept: impl Fn(FrameKind, &[u8]) -> bool) -> Result<Vec<u8>> {
        self.write_transfer(request).await?;

        let deadline = tokio::time::Instant::now() + LOCAL_MGMT_TIMEOUT;
        loop {
            match self.read_transfer_frame(Some(deadline)).await? {
                (kind, body) if accept(kind, &body) => return Ok(body),
                _ => log::debug!("Ignoring frame while waiting for local mgmt response"),
            }
        }
    }

    // ========================================================================
    // Transfer-frame I/O
    // ========================================================================

    /// Fragment a transfer frame into HID reports and write them.
    async fn write_transfer(&mut self, frame: &[u8]) -> Result<()> {
        log::trace!("TX transfer frame ({} bytes): {:02X?}", frame.len(), frame);
        for report in fragment_frame(frame) {
            log::trace!("TX HID report: {:02X?}", &report[..(3 + report[2] as usize).min(report.len())]);
            self.writer.write_output_report(&report).await.map_err(|e| Error::Usb(format!("write failed: {e:?}")))?;
        }
        Ok(())
    }

    /// Read HID reports until a complete transfer frame reassembles.
    ///
    /// With a deadline, times out with [`Error::Timeout`]; without one,
    /// waits indefinitely (the `recv_cemi` path).
    async fn read_transfer_frame(&mut self, deadline: Option<tokio::time::Instant>) -> Result<(FrameKind, Vec<u8>)> {
        let mut report_buf = [0u8; MAX_REPORT_SIZE];
        loop {
            let read = self.reader.read_input_report(&mut report_buf);
            let result = match deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, read).await {
                    Ok(result) => result,
                    Err(_) => return Err(Error::Timeout),
                },
                None => read.await,
            };
            let len = result.map_err(|e| Error::Usb(format!("read failed: {e:?}")))?;
            log::trace!("RX HID report ({} bytes): {:02X?}", len, &report_buf[..len.min(MAX_REPORT_SIZE)]);

            let Ok(report) = HidReport::parse(&report_buf) else {
                log::warn!("Dropping malformed HID report");
                continue;
            };
            match self.reassembly.process(&report) {
                Ok(Some(data)) => {
                    let Ok(frame) = TransferFrame::parse(data) else {
                        log::warn!("Dropping malformed USB transfer frame");
                        continue;
                    };
                    let kind = if frame.is_cemi_tunnel() {
                        FrameKind::Cemi
                    } else if frame.is_bus_access_server() {
                        FrameKind::BusAccess
                    } else {
                        log::debug!("Ignoring transfer frame with protocol {:?}", frame.header.protocol_id);
                        continue;
                    };
                    return Ok((kind, frame.body.to_vec()));
                }
                Ok(None) => {} // partial, keep reading
                Err(e) => {
                    log::warn!("HID reassembly error: {:?}", e);
                    self.reassembly.reset();
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Cemi,
    BusAccess,
}

/// Whether an M_PropWrite.con confirms the write. A confirmation has the
/// request's header: message code, object type, instance, property, then
/// the number of elements in the high nibble before the start index. A
/// write that failed is confirmed with no element and an error code.
fn property_written(confirmation: &[u8]) -> bool {
    confirmation.get(5).is_some_and(|counted| counted >> 4 != 0)
}

/// Open the USB interface `selector` picks, give it `address` as its own
/// individual address, and close it again. Returns the address it had.
///
/// Nothing is sent to the bus: the address is written locally
/// ([`UsbConnector::set_individual_address`]). The interface answers at
/// `address` from then on, and a bus opened through it sends from there.
///
/// # Errors
///
/// No such interface, one that does not come up, and a write the
/// interface refused or did not keep.
pub async fn readdress(selector: &UsbSelector, address: IndividualAddress) -> Result<IndividualAddress> {
    let (mut connector, info) = UsbConnector::connect(selector).await?;
    let written = connector.set_individual_address(address).await;

    // The interface is closed whatever became of the write.
    let closed = connector.close().await;
    written.and(closed)?;

    Ok(info.assigned_address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_property_write_is_confirmed_by_the_element_it_counts() {
        // One element at index 1 of PID 57: written.
        assert!(property_written(&[0xF5, 0x00, 0x00, 0x01, 0x39, 0x10, 0x01]));

        // No element, and the error code that says why: refused.
        assert!(!property_written(&[0xF5, 0x00, 0x00, 0x01, 0x39, 0x00, 0x01, 0x05]));

        // Too short to say anything is no confirmation of a write.
        assert!(!property_written(&[0xF5, 0x00, 0x00]));
    }
}

impl KnxConnector for UsbConnector {
    async fn send_cemi(&mut self, cemi: &[u8]) -> Result<()> {
        if self.bus_monitor {
            return Err(Error::Usb("cannot send cEMI while USB bus monitoring is active".into()));
        }

        let mut buf = [0u8; TRANSFER_BUF_SIZE];
        let len = encode_cemi_frame(cemi, &mut buf).map_err(|e| Error::Usb(format!("frame encode failed: {e:?}")))?;
        self.write_transfer(&buf[..len]).await
    }

    async fn recv_cemi(&mut self) -> Result<Vec<u8>> {
        loop {
            let (kind, body) = self.read_transfer_frame(None).await?;
            match kind {
                FrameKind::Cemi => return Ok(body),
                // Unsolicited feature infos (e.g. bus status changes).
                FrameKind::BusAccess => log::debug!("Ignoring unsolicited Bus Access Server frame"),
            }
        }
    }

    async fn close(&mut self) -> Result<()> {
        // Restore ordinary data-link mode so the USB interface is usable by
        // other applications immediately after a bus-monitor session.
        if self.bus_monitor {
            self.prop_write(interface::CEMI_SERVER_OBJECT, interface::PID_COMM_MODE, &[
                interface::COMM_MODE_DATA_LINK_LAYER,
            ])
            .await?;
            self.bus_monitor = false;
        }
        Ok(())
    }
}
