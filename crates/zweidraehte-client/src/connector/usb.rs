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

#[cfg(target_os = "linux")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_hid::{AsyncHidRead, AsyncHidWrite, DeviceId, DeviceReader, DeviceReaderWriter, DeviceWriter, HidBackend};
use futures_lite::StreamExt;

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::encoding::cemi::{CemiLocalMgmt, CemiLocalMgmtBuilder, CemiMessageCode};
use zweidraehte_proto::messages::apdu::limits::MAX_APDU_LENGTH_EXTENDED;
use zweidraehte_proto::usb_hid::bus_access::{BusAccessFrameBuilder, BusAccessResponse, FeatureId, SupportedEmiTypes};
use zweidraehte_proto::usb_hid::hid::{HidReport, MAX_REPORT_SIZE, ReassemblyBuffer, fragment_frame};
use zweidraehte_proto::usb_hid::is_known_knx_device;
use zweidraehte_proto::usb_hid::protocol::{EmiId, TransferFrame, encode_cemi_frame};
use zweidraehte_proto::util::packets::{ParseBuffer as _, SerializablePacket as _, SerializeBuffer as _};

use crate::bus::{BusError as Error, BusResult as Result};
use crate::connector::BusMedium;
use crate::connector::capture::time_base_from;
use crate::connector::{ConnectorInfo, KnxConnector, LocalAccess};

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
    pub const DEVICE_OBJECT: u16 = 0x00;
    /// cEMI Server Object (object index 8).
    pub const CEMI_SERVER_OBJECT: u16 = 0x08;
    /// Communication mode on the cEMI Server Object (PID 52).
    pub const PID_COMM_MODE: u8 = 0x34;
    /// Nanoseconds per tick of the extended timestamps, on the cEMI Server
    /// Object (PID 55).
    pub const PID_TIME_BASE: u8 = 0x37;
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
    /// Serial number on the Device Object (PID 11).
    pub const PID_SERIAL_NUMBER: u8 = 0x0B;
    /// Programming mode on the Device Object (PID 54).
    pub const PID_PROGMODE: u8 = 0x36;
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
    /// Match by vendor and product ID. Of several interfaces of one model it is
    /// the first.
    VidPid { vendor_id: u16, product_id: u16 },
    /// Exactly the interface that a search found here, as
    /// [`InterfaceAccess::Usb`](super::InterfaceAccess::Usb) names it.
    Path(String),
}

/// The name of a HID device in [`UsbSelector::Path`]. It is the system's own,
/// and good until the interface is unplugged.
pub(super) fn path_of(id: &DeviceId) -> String {
    match id {
        #[cfg(target_os = "linux")]
        DeviceId::DevPath(path) => path.to_string_lossy().into_owned(),
        #[cfg(target_os = "windows")]
        DeviceId::UncPath(path) => path.to_string(),
        #[cfg(target_os = "macos")]
        DeviceId::RegistryEntryId(id) => id.to_string(),
        #[allow(unreachable_patterns, reason = "the enum is non-exhaustive")]
        other => format!("{other:?}"),
    }
}

/// Whether a program has the interface at `path` open, as far as that can be
/// seen: on Linux those of the same user, and this one. Elsewhere it is never
/// known, and the answer is no.
///
/// The system lets several programs open one interface, and each of them gets
/// the answers to the others' requests. So this is to be asked before anything
/// is opened without the operator's request.
pub fn is_usb_in_use(path: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        let name = Path::new(path).file_name();

        name.is_some_and(|name| is_open(&Path::new("/dev").join(name)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;

        false
    }
}

/// Whether a process that this one may look into has `file` open.
#[cfg(target_os = "linux")]
fn is_open(file: &Path) -> bool {
    // A process that ends in the meantime, or belongs to somebody else, has
    // nothing to say.
    let entries = |directory: PathBuf| std::fs::read_dir(directory).into_iter().flatten().flatten();
    let is_process = |name: &OsStr| name.as_encoded_bytes().iter().all(u8::is_ascii_digit);

    entries("/proc".into())
        .filter(|process| is_process(&process.file_name()))
        .flat_map(|process| entries(process.path().join("fd")))
        .any(|descriptor| std::fs::read_link(descriptor.path()).is_ok_and(|target| target == file))
}

/// What a USB interface is, as it says itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UsbIdentity {
    pub individual_address: Option<IndividualAddress>,
    pub serial_number: Option<[u8; 6]>,
    pub medium: Option<BusMedium>,
}

/// How far [`identify_usb`] goes to learn what an interface is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UsbIdentification {
    /// Only ask, and change nothing: another program may be using it. An
    /// interface that is not in cEMI mode already cannot be asked this way.
    Passive,
    /// Bring it up as for the bus, for a program that is about to use it.
    BringUp,
}

/// Ask the USB interface at `path` for its address and serial number. Nothing
/// reaches the bus.
///
/// # Errors
///
/// It cannot be opened, or does not answer.
pub async fn identify_usb(path: &str, how: UsbIdentification) -> Result<UsbIdentity> {
    let selector = UsbSelector::Path(path.to_owned());

    if how == UsbIdentification::BringUp {
        let (mut connector, info) = UsbConnector::connect(&selector).await?;
        let identity = UsbIdentity {
            individual_address: Some(info.assigned_address),
            serial_number: info.local.and_then(|local| local.serial),
            medium: info.medium,
        };
        connector.close().await?;

        return Ok(identity);
    }

    let mut connector = UsbConnector::open(&selector).await?;
    if !connector.supported_emi_types().await?.supports_cemi() || connector.active_emi_type().await? != EmiId::CEmi {
        return Err(Error::Usb("the interface is not in cEMI mode".into()));
    }

    Ok(UsbIdentity {
        individual_address: connector.individual_address().await.ok(),
        serial_number: connector.serial_number().await,
        medium: connector.device_descriptor().await.ok().and_then(BusMedium::from_mask_version),
    })
}

pub struct UsbConnector {
    reader: DeviceReader,
    writer: DeviceWriter,
    reassembly: ReassemblyBuffer,
    bus_monitor: bool,
    /// See [`read_time_base`](Self::read_time_base).
    time_base: Option<u32>,
}

impl UsbConnector {
    /// Open and bring up a KNX USB interface.
    pub async fn connect(selector: &UsbSelector) -> Result<(Self, ConnectorInfo)> {
        let mut connector = Self::open(selector).await?;
        let info = connector.bring_up().await?;

        Ok((connector, info))
    }

    /// Open the interface and leave it as it is.
    async fn open(selector: &UsbSelector) -> Result<Self> {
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
                UsbSelector::Path(path) => path_of(&device.id) == *path,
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

            return Ok(Self {
                reader,
                writer,
                reassembly: ReassemblyBuffer::new(),
                bus_monitor: false,
                time_base: None,
            });
        }

        Err(Error::Usb("no matching KNX USB interface found".into()))
    }

    /// Open a USB interface as a passive cEMI bus monitor, until
    /// [`close`](KnxConnector::close) puts it back.
    ///
    /// `recv_cemi` then yields raw L_Busmon.ind messages (code 0x2B),
    /// including link-layer ACKs where the interface supports them.
    ///
    /// # Errors
    ///
    /// [`BusMonitorRefused`](Error::BusMonitorRefused) from an interface
    /// without the mode, which is optional (03/06/03 §4.2.2.4.2).
    pub async fn connect_bus_monitor(selector: &UsbSelector) -> Result<(Self, ConnectorInfo)> {
        let (mut connector, info) = Self::connect(selector).await?;

        // The interface may answer nothing but the way back once it is in bus
        // monitor mode (03/08/04 §2.2.4).
        connector.read_time_base().await;

        // Set before the answer: an interface may have switched although its
        // confirmation got lost, and is then put back below.
        connector.bus_monitor = true;

        let switched = connector
            .prop_write(interface::CEMI_SERVER_OBJECT, interface::PID_COMM_MODE, &[interface::COMM_MODE_BUS_MONITOR])
            .await;
        if let Err(error) = switched {
            let _ = connector.close().await;

            return Err(match error {
                Error::LocalPropertyRefused { .. } => Error::BusMonitorRefused,
                error => error,
            });
        }

        let mode = match connector.prop_read(interface::CEMI_SERVER_OBJECT, interface::PID_COMM_MODE).await {
            Ok(mode) => mode,
            Err(error) => {
                let _ = connector.close().await;

                return Err(error);
            }
        };
        if mode.first() != Some(&interface::COMM_MODE_BUS_MONITOR) {
            let _ = connector.close().await;

            return Err(Error::BusMonitorRefused);
        }

        Ok((connector, info))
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

        let assigned_address = self.individual_address().await?;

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

        // The interface as a device of its own: its serial number, and
        // whether it can say that it is in programming mode. An interface
        // that answers neither is still opened: it is then never taken for
        // the device a load is looking for.
        let serial = self.serial_number().await;

        let programming_mode_readable =
            self.prop_read(interface::DEVICE_OBJECT, interface::PID_PROGMODE).await.is_ok_and(|data| !data.is_empty());
        let local = LocalAccess::new(serial, programming_mode_readable);

        log::info!(
            "KNX USB interface ready: address {}, max APDU {}, medium {:?}, {:?}",
            assigned_address,
            max_apdu,
            medium,
            local
        );

        Ok(ConnectorInfo::new(assigned_address, max_apdu).with_medium(medium).with_local(Some(local)))
    }

    /// The individual address of the interface itself.
    async fn individual_address(&mut self) -> Result<IndividualAddress> {
        let subnet = self.prop_read(interface::DEVICE_OBJECT, interface::PID_SUBNET_ADDR).await?;
        let device = self.prop_read(interface::DEVICE_OBJECT, interface::PID_DEVICE_ADDR).await?;

        match (subnet.first(), device.first()) {
            (Some(subnet), Some(device)) => Ok(IndividualAddress::from_bytes(&[*subnet, *device])),
            _ => Err(Error::Parse("empty interface address property")),
        }
    }

    /// The serial number of the interface. `None` for one that does not say.
    async fn serial_number(&mut self) -> Option<[u8; 6]> {
        match self.prop_read(interface::DEVICE_OBJECT, interface::PID_SERIAL_NUMBER).await {
            Ok(data) => <[u8; 6]>::try_from(data.as_slice()).ok(),
            Err(error) => {
                log::debug!("Interface did not report its serial number: {error}");
                None
            }
        }
    }

    /// Ask the interface how long a tick of its extended timestamps is. This is
    /// not a part of the bring-up, as only a capture has a use for it.
    pub(super) async fn read_time_base(&mut self) {
        // Optional: an interface that has none sends no such timestamps
        // (03/06/03 §4.1.4.3.3).
        self.time_base = match self.prop_read(interface::CEMI_SERVER_OBJECT, interface::PID_TIME_BASE).await {
            Ok(value) => time_base_from(&value),
            Err(error) => {
                log::debug!("Interface did not report its time base: {error}");
                None
            }
        };
    }

    /// Nanoseconds per tick, as far as the interface was asked and said it.
    pub(super) fn time_base(&self) -> Option<u32> {
        self.time_base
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

    /// Local M_PropRead of one element at index 1 of a property on the
    /// interface's first instance of `object_type`. Returns the element.
    ///
    /// Bring-up only: once the bus is open, local management goes through
    /// the bus task, which owns this connector's receive path.
    async fn prop_read(&mut self, object_type: u16, property_id: u8) -> Result<Vec<u8>> {
        let request = local_property_frame(CemiMessageCode::MPropReadReq, object_type, property_id, &[]);
        let response = self.local_mgmt_request(&request, CemiMessageCode::MPropReadCon).await?;
        let mut bytes = response.as_slice();

        let confirmation = bytes.parse::<CemiLocalMgmt<_>>().map_err(|_| Error::Parse("M_PropRead.con"))?;

        // A read the interface refused counts no element (03/06/03
        // §4.1.7.3.7); what follows is the error code, not a value.
        if confirmation.count == 0 {
            let code = confirmation.data.first().copied();

            return Err(Error::LocalPropertyRefused { object_type, property_id, code });
        }

        Ok(confirmation.data.to_vec())
    }

    /// Local M_PropWrite of one element at index 1, as [`Self::prop_read`].
    async fn prop_write(&mut self, object_type: u16, property_id: u8, data: &[u8]) -> Result<()> {
        let request = local_property_frame(CemiMessageCode::MPropWriteReq, object_type, property_id, data);
        let response = self.local_mgmt_request(&request, CemiMessageCode::MPropWriteCon).await?;
        let mut bytes = response.as_slice();

        let confirmation = bytes.parse::<CemiLocalMgmt<_>>().map_err(|_| Error::Parse("M_PropWrite.con"))?;
        if confirmation.count == 0 {
            let code = confirmation.data.first().copied();

            return Err(Error::LocalPropertyRefused { object_type, property_id, code });
        }

        Ok(())
    }

    /// Send a local-management cEMI frame and wait for the confirmation
    /// with the given message code.
    async fn local_mgmt_request(&mut self, cemi: &[u8], expected_con: CemiMessageCode) -> Result<Vec<u8>> {
        let mut buf = [0u8; TRANSFER_BUF_SIZE];
        let len = encode_cemi_frame(cemi, &mut buf).map_err(|e| Error::Usb(format!("frame encode failed: {e:?}")))?;
        let expected_con = u8::from(expected_con);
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

/// A local property frame for one element at index 1 of `property_id` on
/// the first instance of `object_type`.
fn local_property_frame(code: CemiMessageCode, object_type: u16, property_id: u8, data: &[u8]) -> Vec<u8> {
    let builder = CemiLocalMgmtBuilder {
        message_code: code,
        object_type,
        object_instance: 1,
        property_id,
        count: 1,
        start_index: 1,
        data,
    };
    let mut frame = vec![0; builder.bytes_len()];
    let mut cursor = frame.as_mut_slice();
    cursor.serialize(&builder);

    frame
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn an_open_file_is_in_use() {
        let path = std::env::temp_dir().join(format!("zweidraehte-usb-{}", std::process::id()));
        let file = std::fs::File::create(&path).expect("the file can be made");
        let path = path.canonicalize().expect("it is there");
        assert!(is_open(&path));

        drop(file);
        assert!(!is_open(&path));
        std::fs::remove_file(path).expect("it is ours");
    }
}
