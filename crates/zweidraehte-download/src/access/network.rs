//! Network configuration: the broadcast services that find a device and give
//! it its individual address, before any connection to it exists, and the
//! services that reach devices other than the one being loaded.
//!
//! The telegram sequences, retries and medium specifics stay behind this
//! trait; the load task only decides which device gets which address.

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::apdu::device::{OpenMediumDomainAddress, SerialDomainAddress};

use super::AccessResult;
use crate::path::{BroadcastForm, OpenedPath};

/// Additional device information requested by a programming-mode scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgrammingModeScan {
    Address,
    /// Its PL110 or RF domain address.
    Domain,
    /// Its serial number.
    Serial,
}

/// A device that answered a scan for devices in programming mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgrammingModeDevice {
    pub address: IndividualAddress,
    /// Reported to a [`ProgrammingModeScan::Serial`] scan.
    pub serial: Option<[u8; 6]>,
    /// Reported to a [`ProgrammingModeScan::Domain`] scan, by a device
    /// that has a domain.
    pub domain: Option<OpenMediumDomainAddress>,
}

impl ProgrammingModeDevice {
    /// A device that reported its address alone.
    pub fn at(address: IndividualAddress) -> Self {
        Self { address, serial: None, domain: None }
    }
}

/// Local interface identity and management capabilities.
///
/// An interface has an individual address, a serial number and, on RF, a
/// domain address like any device, and a project may hold it as one of
/// its devices. It is the one device the tool cannot reach over the bus it
/// opens through it, so what it holds is read and written through its
/// local management instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalInterface {
    /// The address the interface sends from.
    pub address: IndividualAddress,
    /// Interface serial number, if available.
    pub serial: Option<[u8; 6]>,
    /// Whether it answers a local read of its programming mode. Only then
    /// can a search for the device in programming mode find the interface.
    pub programming_mode_readable: bool,
    /// Scope of the tool's connection.
    pub connection: LocalConnection,
}

/// Whether the connection reaches the interface itself or the bus behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalConnection {
    /// The bus behind the interface: frames go through it. The interface
    /// itself answers its local management alone.
    LinkLayer,
    /// The interface as a device: the connection is to it (a USB
    /// interface in local mode, a KNXnet/IP device management
    /// connection), and every service of a load goes to it.
    Local,
}

/// Broadcast address services on the bus the device is on, the couplers
/// between the tool and that bus, and services on the device's secure
/// peers.
#[allow(async_fn_in_trait)]
pub trait NetworkConfiguration {
    /// Enable the forwarding action specified for each coupler in `path`. Refresh
    /// forwarding while the path is open because couplers disable it ten minutes
    /// after the last command. [`close_path`] ends forwarding.
    ///
    /// An opening that fails leaves no coupler open: the task is refused
    /// its path as a whole and does not call [`close_path`] for it.
    ///
    /// [`close_path`]: Self::close_path
    async fn open_path(&mut self, path: &OpenedPath) -> AccessResult<()>;

    /// Disable system-broadcast forwarding at `coupler`. Preserve ordinary broadcast
    /// forwarding if the path also requires it.
    async fn close_for_system_broadcast(&mut self, coupler: IndividualAddress) -> AccessResult<()>;

    /// Disable forwarding on the couplers enabled by [`open_path`].
    ///
    /// [`open_path`]: Self::open_path
    async fn close_path(&mut self) -> AccessResult<()>;

    /// Scan for devices in programming mode, waiting up to `wait_ms` for a response.
    /// Each result includes the information requested by `scan`.
    ///
    /// The serial-number read and the domain read are sent as `form`; the
    /// address read is always an ordinary broadcast. A domain scan reads
    /// addresses too: a device that answers with its address alone has no
    /// domain.
    async fn programming_mode_devices(
        &mut self,
        scan: ProgrammingModeScan,
        wait_ms: u32,
        form: BroadcastForm,
    ) -> AccessResult<Vec<ProgrammingModeDevice>>;

    /// Set the PL110 or RF domain address on devices in programming mode using a
    /// system broadcast.
    async fn write_domain(&mut self, domain: OpenMediumDomainAddress) -> AccessResult<()>;

    /// Whether a device other than the tool's own interface answers at
    /// `address`.
    async fn is_present(&mut self, address: IndividualAddress) -> AccessResult<bool>;

    /// The address of the device with `serial`, when it answers.
    async fn address_of_serial(&mut self, serial: [u8; 6]) -> AccessResult<Option<IndividualAddress>>;

    /// Assign `address` to the device selected by programming mode.
    async fn write_address(&mut self, address: IndividualAddress) -> AccessResult<()>;

    /// Synchronise with the device with `serial`, which answers at
    /// `current`, by a serial-addressed broadcast under `key`
    /// (DM_SecureSync). `system_broadcast` sets the request's SBC flag, which
    /// a device that is reached only by system broadcasts needs; `form` is
    /// the frame's form on the tool's medium. A device that does not hold
    /// the key leaves the request unanswered: [`NoSecureResponse`].
    ///
    /// [`NoSecureResponse`]: super::AccessErrorKind::NoSecureResponse
    async fn synchronize_by_serial(
        &mut self,
        serial: [u8; 6],
        current: IndividualAddress,
        key: [u8; 16],
        system_broadcast: bool,
        form: BroadcastForm,
    ) -> AccessResult<()>;

    /// Assign `address` by serial number using an ordinary broadcast. If supplied,
    /// use the key verified by [`synchronize_by_serial`].
    ///
    /// [`synchronize_by_serial`]: Self::synchronize_by_serial
    async fn write_address_by_serial(
        &mut self,
        serial: [u8; 6],
        address: IndividualAddress,
        key: Option<[u8; 16]>,
    ) -> AccessResult<()>;

    /// Write `domain` to the device identified by `serial` using broadcast `form`.
    /// When a key is supplied, use the preceding [`synchronize_by_serial`] result
    /// for this write and the following address write. A domain containing a KNX/IP
    /// backbone key requires secured delivery.
    ///
    /// [`synchronize_by_serial`]: Self::synchronize_by_serial
    async fn write_domain_by_serial(
        &mut self,
        serial: [u8; 6],
        domain: SerialDomainAddress,
        key: Option<[u8; 16]>,
        form: BroadcastForm,
    ) -> AccessResult<()>;

    /// Restart the device at `address` using a separate plaintext connection. The
    /// restart terminates that connection.
    async fn restart_device(&mut self, address: IndividualAddress) -> AccessResult<()>;

    /// The sequence number the secure device at `peer` answers a Data
    /// Secure synchronisation under its tool `key` with, as its response
    /// carries it. The serial number binds the sequence counters where it
    /// is known.
    async fn read_sequence_number(
        &mut self,
        peer: IndividualAddress,
        key: [u8; 16],
        serial: Option<[u8; 6]>,
    ) -> AccessResult<u64>;

    /// The interface the tool is plugged into, where it offers local
    /// management. The default has none: the interface is then never the
    /// device a load looks for.
    fn local_interface(&self) -> Option<LocalInterface> {
        None
    }

    /// Whether the interface itself is in programming mode. Asked only of
    /// an interface whose programming mode is readable.
    async fn local_programming_mode(&mut self) -> AccessResult<bool> {
        Ok(false)
    }

    /// Put the interface itself into programming mode, or take it out.
    /// The default has no interface to switch.
    async fn write_local_programming_mode(&mut self, on: bool) -> AccessResult<()> {
        let _ = on;
        Err(super::AccessError::new(super::AccessErrorKind::Failed, "the interface offers no local management"))
    }

    /// RF domain address of the local interface, if available.
    async fn local_rf_domain(&mut self) -> AccessResult<Option<[u8; 6]>> {
        Ok(None)
    }

    /// Write the local interface's individual address. Subsequent tool frames use it
    /// as their source.
    async fn write_local_address(&mut self, address: IndividualAddress) -> AccessResult<()> {
        Err(no_local_interface(address))
    }

    /// Write the RF domain address through the interface's local management service.
    async fn write_local_rf_domain(&mut self, domain: [u8; 6]) -> AccessResult<()> {
        let _ = domain;
        Err(super::AccessError::new(super::AccessErrorKind::Failed, "the interface offers no local management"))
    }
}

fn no_local_interface(address: IndividualAddress) -> super::AccessError {
    super::AccessError::new(
        super::AccessErrorKind::Failed,
        format!("the interface offers no local management to take {address}"),
    )
}
