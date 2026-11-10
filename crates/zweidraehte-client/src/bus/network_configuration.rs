//! Address discovery and programming for the download engine.

use std::time::Duration;

use zweidraehte_download::access::{
    AccessError, AccessErrorKind, AccessResult, NetworkConfiguration, ProgrammingModeDevice, ProgrammingModeScan,
};
use zweidraehte_download::path::{BroadcastForm as LoadForm, OpenedPath};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::apdu::device::{OpenMediumDomainAddress, SerialDomainAddress};

use crate::bus::couplers::OpenCouplers;
use crate::bus::driver::LinkCredential;
use crate::bus::{AddressTarget, BroadcastForm, BusError, KnxBus, Protection};
use crate::security::{DeviceSecurityMode, SecurityEntry, SerialSync};

/// Time allowed for responses to one broadcast scan.
const SCAN_WINDOW: Duration = Duration::from_secs(1);

/// [`NetworkConfiguration`] for devices reached through `bus`.
pub struct BusNetworkConfiguration<'a> {
    bus: &'a KnxBus,
    /// Serial number, individual address and key verified by the last
    /// system-broadcast synchronization. A secured serial-number write requires all
    /// three.
    synchronized: Option<([u8; 6], IndividualAddress, [u8; 16])>,
    /// The couplers on the way the load opened; told again as their
    /// opening runs out while the load still uses them.
    couplers: OpenCouplers,
}

impl<'a> BusNetworkConfiguration<'a> {
    pub fn new(bus: &'a KnxBus) -> Self {
        Self { bus, synchronized: None, couplers: OpenCouplers::default() }
    }
}

impl BusNetworkConfiguration<'_> {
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
        &self,
        scan: ProgrammingModeScan,
        form: BroadcastForm,
    ) -> Result<Vec<ProgrammingModeDevice>, BusError> {
        let management = self.bus.network_management();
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
    AccessError::new(AccessErrorKind::Failed, error.to_string())
}

impl NetworkConfiguration for BusNetworkConfiguration<'_> {
    async fn open_path(&mut self, path: &OpenedPath) -> AccessResult<()> {
        self.couplers.open(self.bus, path).await.map_err(failed)
    }

    async fn close_for_system_broadcast(&mut self, coupler: IndividualAddress) -> AccessResult<()> {
        self.couplers.close_for_system_broadcast(self.bus, coupler).await.map_err(failed)
    }

    async fn close_path(&mut self) -> AccessResult<()> {
        self.couplers.close(self.bus).await.map_err(failed)
    }

    /// Repeat complete scans until a device responds or the wait expires. Always
    /// allow the first scan its full response window.
    async fn programming_mode_devices(
        &mut self,
        scan: ProgrammingModeScan,
        wait_ms: u32,
        load_form: LoadForm,
    ) -> AccessResult<Vec<ProgrammingModeDevice>> {
        self.couplers.keep_open(self.bus).await;

        let wait = Duration::from_millis(u64::from(wait_ms));

        // A domain scan listens twice: for domains, then for addresses.
        let scan_time = if scan == ProgrammingModeScan::Domain { 2 * SCAN_WINDOW } else { SCAN_WINDOW };

        let started = std::time::Instant::now();

        loop {
            let found = self.scan_once(scan, form(load_form)).await.map_err(failed)?;
            if !found.is_empty() || started.elapsed() + scan_time > wait {
                return Ok(found);
            }
        }
    }

    async fn write_domain(&mut self, domain: OpenMediumDomainAddress) -> AccessResult<()> {
        self.couplers.keep_open(self.bus).await;
        self.bus
            .network_management()
            .write_domain_address(AddressTarget::ProgrammingMode, domain, Protection::Plain, BroadcastForm::System)
            .await
            .map_err(failed)
    }

    /// The bus synchronises a factory-keyed entry by serial number, so the
    /// key is registered as the device's FDSK for the address it answers
    /// at, with the sync's SBC flag and frame form, and a session opened and
    /// closed there.
    async fn synchronize_by_serial(
        &mut self,
        serial: [u8; 6],
        current: IndividualAddress,
        key: [u8; 16],
        system_broadcast: bool,
        load_form: LoadForm,
    ) -> AccessResult<()> {
        self.couplers.keep_open(self.bus).await;
        self.synchronized = None;

        let sync = SerialSync { sbc: system_broadcast, system_broadcast_frame: load_form == LoadForm::System };
        let entry = SecurityEntry::secure_with_fdsk(key, serial).with_serial_sync(sync);
        self.bus.set_device_security(current, entry).await.map_err(failed)?;
        let network = self.bus.network_management();

        match network.open_session(current).await {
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
        self.couplers.keep_open(self.bus).await;
        self.bus.network_management().is_device_present(address, SCAN_WINDOW).await.map_err(failed)
    }

    async fn address_of_serial(&mut self, serial: [u8; 6]) -> AccessResult<Option<IndividualAddress>> {
        self.couplers.keep_open(self.bus).await;
        let found = self
            .bus
            .network_management()
            .read_individual_addresses(AddressTarget::Serial(serial), SCAN_WINDOW)
            .await
            .map_err(failed)?;

        Ok(found.first().copied())
    }

    async fn write_address(&mut self, address: IndividualAddress) -> AccessResult<()> {
        self.couplers.keep_open(self.bus).await;
        self.bus
            .network_management()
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
        self.couplers.keep_open(self.bus).await;
        let protection = self.protection(serial, key)?;
        self.bus
            .network_management()
            .write_individual_address(AddressTarget::Serial(serial), address, protection)
            .await
            .map_err(failed)?;

        // The device's security entry follows it to its new address.
        if let Protection::Secure { current, .. } = protection {
            self.bus.move_device_security(current, address).await.map_err(failed)?;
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
        self.couplers.keep_open(self.bus).await;
        let protection = self.protection(serial, key)?;
        let management = self.bus.network_management();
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
        self.couplers.keep_open(self.bus).await;
        let mut connection = self.bus.connect_device(address).await.map_err(failed)?;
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
        self.couplers.keep_open(self.bus).await;

        let entry = SecurityEntry::with_credentials(DeviceSecurityMode::Secure, Some(key), None, serial)
            .map_err(|error| AccessError::new(AccessErrorKind::Failed, error.to_string()))?;
        let under = LinkCredential::Entry(Box::new(entry));
        let connection = self.bus.connect_device_under(peer, under, true).await.map_err(failed)?;
        let sequence = connection.last_security_sync_remote_sequence();

        connection.close().await.map_err(failed)?;
        sequence
            .ok_or_else(|| AccessError::new(AccessErrorKind::NoSecureResponse, format!("{peer} did not synchronise")))
    }
}
