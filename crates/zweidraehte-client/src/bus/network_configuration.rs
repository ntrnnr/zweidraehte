//! Address discovery and programming for the download engine.

use std::time::Duration;

use zweidraehte_download::access::{
    AccessError, AccessErrorKind, AccessResult, LocalConnection, LocalInterface, NetworkConfiguration,
    ProgrammingModeDevice, ProgrammingModeScan,
};
use zweidraehte_download::path::{BroadcastForm as LoadForm, OpenedPath};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::apdu::device::{OpenMediumDomainAddress, SerialDomainAddress};

use crate::bus::couplers::OpenCouplers;
use crate::bus::driver::LinkCredential;
use crate::bus::{AddressTarget, BroadcastForm, BusError, KnxBus, Protection, SegmentRegistration};
use crate::security::{DeviceSecurityMode, SecurityEntry, SerialSync};

/// Time allowed for responses to one broadcast scan.
const SCAN_WINDOW: Duration = Duration::from_secs(1);

/// [`NetworkConfiguration`] for devices reached through `bus`.
pub struct BusNetworkConfiguration<'a> {
    /// Serial number, individual address and key verified by the last
    /// system-broadcast synchronization. A secured serial-number write requires all
    /// three.
    synchronized: Option<([u8; 6], IndividualAddress, [u8; 16])>,
    /// Couplers with broadcast forwarding enabled for this load. Network services
    /// refresh forwarding before using the bus.
    couplers: OpenCouplers<'a>,
    /// Bus handle for querying the local interface.
    bus: &'a KnxBus,
}

impl<'a> BusNetworkConfiguration<'a> {
    pub fn new(bus: &'a KnxBus) -> Self {
        Self { synchronized: None, couplers: OpenCouplers::new(bus), bus }
    }

    /// Renew the upstream segment registration between network services.
    #[must_use]
    pub fn below(mut self, registration: Option<&'a SegmentRegistration>) -> Self {
        self.couplers.below(registration);
        self
    }
}

impl BusNetworkConfiguration<'_> {
    /// Refuse a service that has to leave the device the bus is connected to.
    /// A connection to a device itself takes a broadcast without a word and
    /// hands the device whatever is meant for another one, so either would
    /// look done.
    fn require_a_bus(&self) -> AccessResult<()> {
        if self.bus.local_interface().is_some_and(|local| local.direct.is_some()) {
            return Err(AccessError::new(
                AccessErrorKind::Failed,
                "the connection is to one device itself, and this needs the bus",
            ));
        }

        Ok(())
    }

    /// Select plaintext or secured delivery for a serial-number write. A secured
    /// write requires a matching device and key from the last successful
    /// synchronization.
    fn protection(&self, serial: [u8; 6], key: Option<[u8; 16]>) -> AccessResult<Protection> {
        match (key, self.synchronized) {
            (None, _) => Ok(Protection::Plain),
            (Some(key), Some((synchronized, current, proved))) if synchronized == serial && proved == key => {
                Ok(Protection::Secure { current, key })
            }
            (Some(_), _) => Err(AccessError::new(
                AccessErrorKind::Failed,
                "a secured serial-number write needs a synchronisation under its key",
            )),
        }
    }
}

/// An interface that rejects a scan's request has found no device.
fn none_found<T>(found: Result<Vec<T>, BusError>) -> Result<Vec<T>, BusError> {
    match found {
        Err(BusError::NegativeConfirmation) => Ok(Vec::new()),
        found => found,
    }
}

impl BusNetworkConfiguration<'_> {
    /// Run one programming-mode scan using the requested service.
    async fn scan_once(
        bus: &KnxBus,
        scan: ProgrammingModeScan,
        form: BroadcastForm,
    ) -> Result<Vec<ProgrammingModeDevice>, BusError> {
        let management = bus.network_management();
        let target = AddressTarget::ProgrammingMode;

        Ok(match scan {
            ProgrammingModeScan::Address => {
                none_found(management.read_individual_addresses(target, SCAN_WINDOW).await)?
                    .into_iter()
                    .map(ProgrammingModeDevice::at)
                    .collect()
            }
            ProgrammingModeScan::Serial => {
                none_found(management.read_programming_mode_devices(SCAN_WINDOW, form).await)?
                    .into_iter()
                    .map(|device| ProgrammingModeDevice {
                        address: device.address,
                        serial: Some(device.serial_number),
                        domain: None,
                    })
                    .collect()
            }
            // Domains are asked for first, then addresses; a device that
            // answers with its address alone has no domain.
            // TODO: overlap the address scan with the domain scan's window
            // once the bus runs more than one scan at a time.
            ProgrammingModeScan::Domain => {
                let domains = none_found(management.read_domain_addresses(target, SCAN_WINDOW, form).await)?;
                let addresses = none_found(management.read_individual_addresses(target, SCAN_WINDOW).await)?;
                let mut found: Vec<_> = domains
                    .into_iter()
                    .map(|(address, domain)| ProgrammingModeDevice { address, serial: None, domain: Some(domain) })
                    .collect();

                for address in addresses {
                    if !found.iter().any(|known| known.address == address) {
                        found.push(ProgrammingModeDevice::at(address));
                    }
                }

                found
            }
        })
    }
}

fn form(form: LoadForm) -> BroadcastForm {
    match form {
        LoadForm::Ordinary => BroadcastForm::Ordinary,
        LoadForm::System => BroadcastForm::System,
    }
}

fn failed(error: BusError) -> AccessError {
    let kind = match error {
        BusError::SecuritySequenceBehind { serial, reported, .. } => {
            AccessErrorKind::SequenceNumberBehind { serial, reported }
        }
        _ => AccessErrorKind::Failed,
    };

    AccessError::new(kind, error.to_string())
}

impl NetworkConfiguration for BusNetworkConfiguration<'_> {
    async fn open_path(&mut self, path: &OpenedPath) -> AccessResult<()> {
        self.couplers.open(path).await.map_err(failed)
    }

    async fn close_for_system_broadcast(&mut self, coupler: IndividualAddress) -> AccessResult<()> {
        self.couplers.close_for_system_broadcast(coupler).await.map_err(failed)
    }

    async fn close_path(&mut self) -> AccessResult<()> {
        self.couplers.close().await.map_err(failed)
    }

    /// Repeat complete scans until a device responds or the wait expires. Always
    /// allow the first scan its full response window.
    async fn programming_mode_devices(
        &mut self,
        scan: ProgrammingModeScan,
        wait_ms: u32,
        load_form: LoadForm,
    ) -> AccessResult<Vec<ProgrammingModeDevice>> {
        let bus = self.couplers.bus().await;
        let wait = Duration::from_millis(u64::from(wait_ms));

        // A domain scan listens twice: for domains, then for addresses.
        let scan_time = if scan == ProgrammingModeScan::Domain { 2 * SCAN_WINDOW } else { SCAN_WINDOW };

        let started = std::time::Instant::now();

        loop {
            let found = Self::scan_once(bus, scan, form(load_form)).await.map_err(failed)?;
            if !found.is_empty() || started.elapsed() + scan_time > wait {
                return Ok(found);
            }
        }
    }

    async fn write_domain(&mut self, domain: OpenMediumDomainAddress) -> AccessResult<()> {
        let bus = self.couplers.bus().await;
        bus.network_management()
            .write_domain_address(AddressTarget::ProgrammingMode, domain, Protection::Plain, BroadcastForm::System)
            .await
            .map_err(failed)
    }

    /// Synchronize by serial number in a temporary session using the supplied FDSK,
    /// SBC flag and broadcast form. Close the session after the handshake and
    /// preserve the device's existing keyring entry.
    async fn synchronize_by_serial(
        &mut self,
        serial: [u8; 6],
        current: IndividualAddress,
        key: [u8; 16],
        system_broadcast: bool,
        load_form: LoadForm,
    ) -> AccessResult<()> {
        let bus = self.couplers.bus().await;
        self.synchronized = None;

        let sync = SerialSync { sbc: system_broadcast, system_broadcast_frame: load_form == LoadForm::System };
        let entry = SecurityEntry::secure_with_fdsk(key, serial).with_serial_sync(sync);
        let network = bus.network_management();

        match network.open_session_under(current, LinkCredential::Entry(Box::new(entry))).await {
            Ok(_) => {}
            Err(BusError::SecuritySyncTimeout) => {
                return Err(AccessError::new(
                    AccessErrorKind::NoSecureResponse,
                    format!("{current} did not synchronise"),
                ));
            }
            Err(error) => return Err(failed(error)),
        }

        network.close_session().await.map_err(failed)?;
        self.synchronized = Some((serial, current, key));

        Ok(())
    }

    async fn is_present(&mut self, address: IndividualAddress) -> AccessResult<bool> {
        let bus = self.couplers.bus().await;
        bus.network_management().is_device_present(address, SCAN_WINDOW).await.map_err(failed)
    }

    async fn address_of_serial(&mut self, serial: [u8; 6]) -> AccessResult<Option<IndividualAddress>> {
        let bus = self.couplers.bus().await;
        let found = bus
            .network_management()
            .read_individual_addresses(AddressTarget::Serial(serial), SCAN_WINDOW)
            .await
            .map_err(failed)?;

        Ok(found.first().copied())
    }

    async fn write_address(&mut self, address: IndividualAddress) -> AccessResult<()> {
        self.require_a_bus()?;

        let bus = self.couplers.bus().await;
        bus.network_management()
            .write_individual_address(AddressTarget::ProgrammingMode, address, Protection::Plain)
            .await
            .map_err(failed)
    }

    async fn write_address_by_serial(
        &mut self,
        serial: [u8; 6],
        address: IndividualAddress,
        key: Option<[u8; 16]>,
    ) -> AccessResult<()> {
        self.require_a_bus()?;

        let bus = self.couplers.bus().await;
        let protection = self.protection(serial, key)?;
        bus.network_management()
            .write_individual_address(AddressTarget::Serial(serial), address, protection)
            .await
            .map_err(failed)?;

        // The synchronisation was proved at the address the device has
        // just left.
        if matches!(protection, Protection::Secure { .. }) {
            self.synchronized = None;
        }

        Ok(())
    }

    async fn write_domain_by_serial(
        &mut self,
        serial: [u8; 6],
        domain: SerialDomainAddress,
        key: Option<[u8; 16]>,
        load_form: LoadForm,
    ) -> AccessResult<()> {
        let bus = self.couplers.bus().await;
        let protection = self.protection(serial, key)?;
        let management = bus.network_management();
        let form = form(load_form);
        match domain {
            SerialDomainAddress::OpenMedium(domain) => {
                management.write_domain_address(AddressTarget::Serial(serial), domain, protection, form).await
            }
            SerialDomainAddress::Ip(domain) => {
                management.write_ip_domain_address(serial, domain, protection, form).await
            }
        }
        .map_err(failed)
    }

    async fn restart_device(&mut self, address: IndividualAddress) -> AccessResult<()> {
        let bus = self.couplers.bus().await;

        // Plainly, whatever the keyring holds for the address: the device
        // has just been given it, and an entry there is of another device
        // or of this one before it was unloaded.
        let mut connection = bus.connect_device_under(address, LinkCredential::Plain, false).await.map_err(failed)?;
        connection.restart().await.map_err(failed)?;

        // The restart takes the connection with it; closing succeeds locally.
        connection.close().await.map_err(failed)
    }

    // The peer is synchronised under the given key alone; what the keyring
    // holds for it stays.
    // TODO: synchronise connectionlessly, without opening a transport
    // connection to the peer.
    async fn read_sequence_number(
        &mut self,
        peer: IndividualAddress,
        key: [u8; 16],
        serial: Option<[u8; 6]>,
    ) -> AccessResult<u64> {
        self.require_a_bus()?;

        let bus = self.couplers.bus().await;
        let entry = SecurityEntry::with_credentials(DeviceSecurityMode::Secure, Some(key), None, serial)
            .map_err(|error| AccessError::new(AccessErrorKind::Failed, error.to_string()))?;
        let under = LinkCredential::Entry(Box::new(entry));
        let connection = bus.connect_device_under(peer, under, true).await.map_err(failed)?;
        let sequence = connection.last_security_sync_remote_sequence();

        connection.close().await.map_err(failed)?;
        sequence
            .ok_or_else(|| AccessError::new(AccessErrorKind::NoSecureResponse, format!("{peer} did not synchronise")))
    }

    /// Return the local management interface, if available. USB provides access to
    /// the interface separately from traffic on its bus. A KNXnet/IP
    /// device-management connection addresses the device itself.
    fn local_interface(&self) -> Option<LocalInterface> {
        let local = self.bus.local_interface()?;
        Some(LocalInterface {
            address: self.bus.interface_address()?,
            serial: local.serial,
            programming_mode_readable: local.programming_mode_readable,
            connection: match local.direct {
                Some(_) => LocalConnection::Local,
                None => LocalConnection::LinkLayer,
            },
        })
    }

    async fn local_programming_mode(&mut self) -> AccessResult<bool> {
        self.couplers.bus().await.local_programming_mode().await.map_err(failed)
    }

    async fn write_local_programming_mode(&mut self, on: bool) -> AccessResult<()> {
        self.couplers.bus().await.set_local_programming_mode(on).await.map_err(failed)
    }

    async fn local_rf_domain(&mut self) -> AccessResult<Option<[u8; 6]>> {
        self.couplers.bus().await.interface_rf_domain().await.map_err(failed)
    }

    async fn write_local_address(&mut self, address: IndividualAddress) -> AccessResult<()> {
        self.couplers.bus().await.set_interface_address(address).await.map_err(failed)
    }

    async fn write_local_rf_domain(&mut self, domain: [u8; 6]) -> AccessResult<()> {
        self.couplers.bus().await.set_interface_rf_domain(domain).await.map_err(failed)
    }
}
