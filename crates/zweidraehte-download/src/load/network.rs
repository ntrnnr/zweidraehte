//! Individual and domain address programming: find the device, make sure
//! no other device answers at its address, secure a Data Secure device by
//! system broadcast, give an RF, PL110 or tool-managed KNXnet/IP device its
//! domain, and give it the address.
//!
//! The order matters: the address is checked
//! before the programming button is awaited, and again only after a long
//! wait. A known serial number selects the device in programming mode by
//! its serial number, which a secure-capable device then synchronises
//! under; otherwise its address alone selects it. Another device already
//! at the address is a conflict the caller resolves; it is never
//! readdressed or unloaded on the tool's own initiative.

use std::time::Duration;
use zweidraehte_project::DomainAddress;
use zweidraehte_project::IpServiceSecurity;
use zweidraehte_project::Medium;
use zweidraehte_proto::address::IndividualAddress;

use super::link::DeviceLink;
use super::record::Record;
use super::security::{DeviceKeys, Security};
use super::stages::{LoadParameters, Loading};
use super::task::TaskRequest;
use super::{LoadCallbacks, LoadError, ProgrammingModeWait};
use crate::DeviceProfile;
use crate::access::{
    AccessErrorKind, Credential, DeviceManagement, InterfaceControl, IpDomainAddress, LocalConnection, LocalInterface,
    NetworkConfiguration, ObjectSelector, OpenMediumDomainAddress, ProgrammingModeDevice, ProgrammingModeScan, RfWay,
    SerialDomainAddress, ToolAccess,
};
use crate::options::DownloadOptions;
use crate::path::{
    BroadcastForm, BroadcastRequirements, DeviceDomains, Domain, OpenedPath, broadcast_requirements,
    load_system_broadcast,
};

/// How long one scan for a device in programming mode listens before the
/// caller is asked whether to go on waiting. Short, so that the caller can
/// switch to the serial number or give up while the user is at the device.
const PROGRAMMING_MODE_SCAN: Duration = Duration::from_secs(1);
/// A wait for the programming button this long may have let another
/// device take the address meanwhile, so it is checked again.
const RECHECK_ADDRESS_AFTER: Duration = Duration::from_secs(60);
/// The Master Data medium types of KNX PL110, RF and KNX/IP.
const PL110: &str = "MT-1";
const RF: &str = "MT-2";
const IP: &str = "MT-5";
/// The KNXnet/IP system setup multicast address, which routing uses
/// where no other is configured.
const SYSTEM_SETUP_MULTICAST: [u8; 4] = [224, 0, 23, 12];
/// Delay, polling interval and timeout for rediscovering a KNX/IP device after a
/// domain write.
const IP_DOMAIN_SETTLE_MS: u32 = 1000;
const IP_DOMAIN_POLL_MS: u32 = 500;
const IP_DOMAIN_POLL_LIMIT_MS: u32 = 60_000;

/// Device identity and addressing information established during address
/// programming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Addressed {
    /// The serial number the device reported, or was addressed by.
    pub serial: Option<[u8; 6]>,
    /// The key a system-broadcast synchronisation proved before the
    /// address was written; the address session runs under it.
    pub key: Option<[u8; 16]>,
    /// Whether the device is the tool's own interface, addressed through
    /// its local management. No address session runs for it: there is no
    /// connection over the bus to the interface itself.
    pub local: bool,
    /// Whether direct local management refused the requested configuration. The load
    /// continues after a refusal.
    pub local_refused: bool,
}

/// How the device was found: by its serial number, or at the address it
/// answers at in programming mode, with the domain it reported there.
struct Found {
    current: IndividualAddress,
    serial: Option<[u8; 6]>,
    domain: Option<OpenMediumDomainAddress>,
    waited: Duration,
    /// Whether the device in programming mode is the tool's own interface.
    local: bool,
}

/// Coupler forwarding actions and broadcast types for this network stage.
pub(super) struct Broadcasts {
    pub path: OpenedPath,
    requirements: BroadcastRequirements,
    /// Whether the device's mask is on PL110 or RF, the medium its line is
    /// taken to have.
    mask_on_open_medium: bool,
    /// Target domain and optional secondary domain.
    domains: DeviceDomains,
}

impl Broadcasts {
    /// Plan coupler forwarding and select the tool's broadcast formats for the
    /// network configuration stage.
    pub(super) fn of(request: &TaskRequest<'_>, local: &Domain) -> Self {
        // Whether the device is reached only by system broadcasts decides what
        // the couplers on the way are opened for; those, the device's domains
        // and the interface's decide whether the tool sends system broadcasts
        // itself. That in turn decides the form of the serial and domain
        // broadcasts below, and the SBC flag of the synchronisation.
        // A product handles system broadcasts on KNX/IP when it says so, and
        // when it is an IP Secure product whose IP configuration the tool
        // manages.
        // The device's declared mask says which medium it is built for; its
        // profile is looked up once for everything addressing asks of it.
        let device = request.device;
        let profile = device
            .applications
            .first()
            .and_then(|first| crate::build::device_profile(request.master_data, &first.mask_version, device).ok());
        let domains = device_domains(device, profile.as_ref());

        let product_ip_system_broadcast =
            request.device.applications.first().is_some_and(|first| first.options.supports_ip_system_broadcast().value)
                || super::security::ip_secure_capable(request.device);
        let path = request.path.for_broadcast(load_system_broadcast(&domains, product_ip_system_broadcast));
        let requirements = broadcast_requirements(&domains, local, product_ip_system_broadcast, &path);
        let mask_on_open_medium = profile.is_some_and(|profile| matches!(profile.medium_type(), Some(PL110 | RF)));

        Broadcasts { path, requirements, mask_on_open_medium, domains }
    }

    /// Whether the tool sends the system broadcasts that find the device as
    /// such on its own medium.
    pub(super) fn local_system_broadcast(&self) -> bool {
        self.requirements.local_system_broadcast
    }
}

/// The device object and its serial number property.
const DEVICE_OBJECT: u16 = 0;
const SERIAL_NUMBER: u16 = 11;
/// The individual address of a device that has none.
const NO_ADDRESS: IndividualAddress = IndividualAddress([0xFF, 0xFF]);

// ================================================================================
// The stage
// ================================================================================

/// Requested identity and discovery method for one programming-mode scan.
#[derive(Clone, Copy)]
struct Search {
    target: IndividualAddress,
    known_serial: Option<[u8; 6]>,
    scan: ProgrammingModeScan,
    form: BroadcastForm,
    /// The tool's interface, where the search can ask it for its
    /// programming mode.
    interface: Option<LocalInterface>,
}

/// A load finding its device and giving it its address.
pub(super) struct Addressing<'s, 'l, D, N, C> {
    link: &'s mut DeviceLink<'l, D>,
    network: &'s mut N,
    callbacks: &'s mut C,
    record: &'s mut Record,
    request: TaskRequest<'l>,
    what: LoadParameters,
    /// Coupler forwarding settings for the duration of the search.
    broadcasts: &'s Broadcasts,
    /// RF format selections used during discovery. The device link takes ownership
    /// of them at the end of the network stage.
    way: RfWay,
    /// Whether the address is checked for another device first; not
    /// where the device is known to be the one there.
    check_address: bool,
}

impl<'s, 'l, D: ToolAccess, N: NetworkConfiguration, C: LoadCallbacks> Addressing<'s, 'l, D, N, C> {
    pub(super) fn of(
        loading: &'s mut Loading<'_, 'l, D, N, C>,
        broadcasts: &'s Broadcasts,
        check_address: bool,
    ) -> Self {
        let way = loading.link.way.clone();

        Self {
            link: &mut *loading.link,
            network: &mut *loading.network,
            callbacks: &mut *loading.callbacks,
            record: &mut *loading.record,
            request: loading.request,
            what: loading.what,
            broadcasts,
            way,
            check_address,
        }
    }

    /// Give the configured device its individual address, and an RF device
    /// or a KNXnet/IP device whose IP configuration the tool manages its
    /// domain address. The link sends the way the search left it from
    /// here on, however the search ended.
    pub(super) async fn program(mut self) -> Result<Addressed, LoadError> {
        let addressed = self.find_and_address().await;

        self.link.way = self.way;

        addressed
    }

    /// The security stage on this stage's device, for a replacement the
    /// search turns up.
    fn security(&mut self) -> Security<'_, 'l, D, C> {
        Security {
            link: &mut *self.link,
            callbacks: &mut *self.callbacks,
            record: &mut *self.record,
            request: self.request,
        }
    }

    /// Give the configured device its individual address, and an RF device or a
    /// KNXnet/IP device whose IP configuration the tool manages its domain
    /// address, the couplers on the way opened as `broadcasts` says.
    ///
    /// `supplied_fdsk` takes the FDSK the caller handed over for the device,
    /// where it had to and the device answered under it; `replaced` the keys
    /// of a device that replaces the one the project loaded.
    ///
    /// The tool's own interface is a device too. On a connection to it as a
    /// device (local mode), it is the device loaded, and it is given its
    /// address and RF domain through its local management without a search.
    /// Through an interface whose programming mode can be read, the search
    /// asks the interface too, and an interface found in programming mode is
    /// addressed locally as well.
    async fn find_and_address(&mut self) -> Result<Addressed, LoadError> {
        let broadcasts = self.broadcasts;
        let check_address = self.check_address;
        let target = self.request.device.individual_address;
        let requirements = broadcasts.requirements;
        let form = requirements.local_form();

        // On a connection to the interface as a device, the interface is the
        // device loaded: nothing is searched for, and nothing goes over a bus.
        let interface = self.network.local_interface();
        if let Some(interface) = interface.filter(|interface| interface.connection == LocalConnection::Local) {
            // A write the interface refuses leaves the address unloaded, and
            // the load goes on with the device where it is: the connection to
            // it does not depend on its address.
            let taken = self.configure_locally(interface).await.is_ok();

            if taken {
                self.record.address_loaded();
            }

            // Where the project knew no serial number, this is the device it
            // has from now on. Another one than known is a replacement, which
            // the security stage has to notice by the difference.
            if let Some(serial) = interface.serial
                && self.record.known_serial().is_none()
            {
                self.record.serial_reported(serial);
            }

            return Ok(Addressed { serial: interface.serial, key: None, local: true, local_refused: !taken });
        }

        // The interface the tool sends through keeps its address: a device
        // given the same one could not be told apart from it. Only an
        // interface that can say whether it is in programming mode may be the
        // device looked for, and then only where it is that self.link.
        let interface_address = interface.map(|interface| interface.address).or(self.link.interface_address());

        let interface_searchable = interface.filter(|interface| interface.programming_mode_readable);
        if interface_address == Some(target) && interface_searchable.is_none() {
            return Err(LoadError::AddressOfInterface { address: target });
        }

        // The address is checked first, while the user may still be on the
        // way to the device, unless the device is known to be the one there.
        // The way to an RF device is told how to send it first.
        if check_address {
            self.way.before_check(self.link).await?;
        }

        let mut occupied = check_address && self.network.is_present(target).await?;

        // The way is told how to send before the search, whether the address
        // was checked or not.
        self.way.before_search(self.link).await?;

        // A stored serial number is used without the button only when the
        // request says it and the address belong together. Otherwise the
        // button selects the self.link.
        let known_serial = self
            .record
            .state()
            .serial_number
            .or(self.request.device.keys.serial_number())
            .filter(|serial| *serial != [0; 6]);
        let valid =
            known_serial.filter(|_| self.what.options.contains(DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID));

        let found = match valid {
            Some(serial) => Found {
                current: self.network.address_of_serial(serial).await?.ok_or(LoadError::DeviceNotFound { serial })?,
                serial: Some(serial),
                domain: None,
                waited: Duration::ZERO,
                local: false,
            },
            // Serial numbers are read in programming mode from a
            // secure-capable device, to synchronise with it by its serial
            // number, and from a device on an RF line. Any other device on a
            // PL110 or RF line reports its domain with its address.
            None => {
                let scan = if super::security::secure_capable(self.request.device)
                    || matches!(self.request.device.topology.domain_address, Some(DomainAddress::Rf(_)))
                {
                    ProgrammingModeScan::Serial
                } else if broadcasts.mask_on_open_medium {
                    ProgrammingModeScan::Domain
                } else {
                    ProgrammingModeScan::Address
                };

                self.await_programming_mode(Search {
                    target,
                    known_serial,
                    scan,
                    form,
                    interface: interface_searchable,
                })
                .await?
            }
        };

        if check_address && found.waited >= RECHECK_ADDRESS_AFTER {
            occupied = self.network.is_present(target).await?;
        }

        if !found.local && interface_address == Some(target) {
            return Err(LoadError::AddressOfInterface { address: target });
        }

        if occupied {
            let at_target = match found.serial {
                Some(serial) => self.network.address_of_serial(serial).await?,
                None => Some(found.current),
            };

            // Another device has the address. It gives it up only where the
            // caller says so and the device can be told to; anything short of
            // that leaves the address occupied.
            if at_target != Some(target)
                && !(self.callbacks.unload_conflicting_device(target).await
                    && self.unload_conflicting_device(target).await)
            {
                return Err(LoadError::AddressOccupied { address: target });
            }
        }

        // The interface found in programming mode takes its domain and address
        // locally; the bus never carries them to it.
        if found.local {
            self.way.found(self.link).await?;

            let interface = interface_searchable.expect("only a searchable interface is found locally");
            self.configure_locally(interface).await?;

            if let Some(serial) = found.serial {
                self.record.serial_reported(serial);
            }

            self.record.address_loaded();

            return Ok(Addressed { serial: found.serial, key: None, local: true, local_refused: false });
        }

        // A secure-capable device found by its serial number is synchronised
        // by its serial number before it gets its address: under the key it
        // was left with, its FDSK, then the project's tool key. The writes by
        // serial number that follow reuse the synchronisation.
        let mut key = None;

        // A secure-capable device's keys are bound to its serial number, so
        // one that reports a number shared with other devices is not loaded.
        if let Some(serial) = found.serial
            && super::security::secure_capable(self.request.device)
            && crate::serials::is_shared(&serial)
        {
            return Err(LoadError::SerialNumberNotUnique { serial });
        }

        // The device is found and may be loaded: the way sends in the frames
        // the device answered in from here on.
        self.way.found(self.link).await?;

        if let Some(serial) = found.serial
            && super::security::secure_capable(self.request.device)
        {
            let project = &self.request.device.keys;
            let wanted = project.application_security().is_some() || project.ip_secure().is_some();

            if let Some(previous) = self.record.state().serial_number
                && previous != serial
                && wanted
            {
                self.security().replace(previous, serial).await?;
            }

            let keys = DeviceKeys::of(self.request.device, self.record.replaced());

            for candidate in super::security::key_candidates(self.record.state(), keys, &self.request.device.keys) {
                match self
                    .network
                    .synchronize_by_serial(serial, found.current, candidate, requirements.system_broadcast, form)
                    .await
                {
                    Ok(()) => {
                        key = Some(candidate);

                        break;
                    }
                    Err(error) if error.kind == AccessErrorKind::NoSecureResponse => {}
                    Err(error) => return Err(error.into()),
                }
            }

            // A device that is to be secured and answers none of the project's
            // keys answers its FDSK alone: it came from the factory, or was
            // reset to that state since it was loaded. Where the project has
            // no FDSK for it, the caller may have the device's certificate.
            if key.is_none()
                && wanted
                && keys.fdsk.is_none()
                && let Some(fdsk) = self.callbacks.device_certificate(serial).await
            {
                match self
                    .network
                    .synchronize_by_serial(serial, found.current, fdsk, requirements.system_broadcast, form)
                    .await
                {
                    Ok(()) => {
                        key = Some(fdsk);
                        self.record.fdsk_supplied(fdsk);
                    }
                    Err(error) if error.kind == AccessErrorKind::NoSecureResponse => {}
                    Err(error) => return Err(error.into()),
                }
            }

            if key.is_none() && wanted {
                return Err(LoadError::KeyDidNotWork);
            }

            // The FDSK a replacement's certificate gave is the caller's to
            // keep where the device answered under it.
            if let Some(key) = key
                && self.record.replaced().is_some_and(|replacement| replacement.fdsk == Some(key))
            {
                self.record.fdsk_supplied(key);
            }

            // A device that synchronised under another key than the one the
            // last load left it with is not what the project records. The
            // caller decides; going on records the key that worked, and the
            // session at the new address then installs the project's.
            //
            // The record is that of one device: a key left in a device with
            // another serial number says nothing about this one. Nothing is
            // asked either when no key worked; a device that is not to be
            // secured is then addressed plainly.
            if let Some(used) = key
                && self.record.state().serial_number.is_none_or(|recorded| recorded == serial)
                && self.record.state().loaded_key.key().is_some_and(|recorded| *recorded != used)
            {
                if !self.callbacks.confirm_unexpected_key().await {
                    return Err(LoadError::UnexpectedKeyDeclined);
                }

                self.record.holds_key(used);
            }

            self.record.serial_reported(serial);
        }

        // A device found by its serial number gets its domain before its
        // address, by serial number too, whatever domain it has: the address
        // write must reach it in the domain it will be loaded in. A device the
        // button selected is not an RF device (those are scanned by serial
        // number), and a KNX/IP domain is only ever written by serial number.
        if let Some(serial) = found.serial
            && let Some(domain) = domain_address(self.request.device, self.what.local_address, &broadcasts.domains)
        {
            if domain.is_secret() && key.is_none() {
                return Err(LoadError::SecretOverPlainConnection);
            }

            self.network.write_domain_by_serial(serial, domain, key, form).await?;

            // A KNXnet/IP device rejoins the network in its new routing domain;
            // the last coupler stops forwarding system broadcasts to the old
            // one, the device is given a second, then asked for its address
            // every half second until it answers, for up to a minute. One that
            // stays silent is still given its address.
            if matches!(domain, SerialDomainAddress::Ip(_)) {
                if let Some(coupler) = broadcasts.path.last_system_broadcast_coupler() {
                    self.network.close_for_system_broadcast(coupler.address).await?;
                }

                self.link.delay(IP_DOMAIN_SETTLE_MS).await;

                let mut waited_ms = 0;

                loop {
                    self.link.delay(IP_DOMAIN_POLL_MS).await;
                    waited_ms += IP_DOMAIN_POLL_MS;

                    if matches!(self.network.address_of_serial(serial).await, Ok(Some(_)))
                        || waited_ms >= IP_DOMAIN_POLL_LIMIT_MS
                    {
                        break;
                    }
                }
            }
        }

        // A device the button selected on a PL110 or RF line gets the line's
        // domain in programming mode before its address, unless it reported
        // that domain already. One that reported none is left as it is: it
        // cannot be told whether it has a domain at all.
        if found.serial.is_none()
            && let Some(domain) = open_medium_domain_address(self.request.device)
            && found.domain.is_some_and(|current| current != domain)
        {
            self.network.write_domain(domain).await?;
        }

        // The address is written without reading it back: the session that
        // follows reaches the device at it or fails.
        if found.current != target {
            match found.serial {
                Some(serial) => self.network.write_address_by_serial(serial, target, key).await?,
                None => self.network.write_address(target).await?,
            }
        }

        self.record.address_loaded();

        Ok(Addressed { serial: found.serial, key, local: false, local_refused: false })
    }

    /// Try to free a conflicting individual address. Read the occupant's serial
    /// number over a plaintext connection and use it to assign the unloaded address.
    /// This requires a usable serial number. Return true only if the address is free
    /// afterward.
    async fn unload_conflicting_device(&mut self, address: IndividualAddress) -> bool {
        // The connection is to whoever answers at the address, which is where
        // the configured device will be.
        let serial = match self.link.connect(false, &Credential::Plain).await {
            Ok(facts) => {
                // A mask without interface objects has no serial number to
                // read; such a device is not asked.
                let mask = crate::profile::mask_id(facts.descriptor, None);
                let has_properties = DeviceProfile::from_master_data(self.request.master_data, &mask, 0, Vec::new())
                    .is_ok_and(|profile| profile.supports_interface_objects());

                if has_properties {
                    self.link.read_property(ObjectSelector::Index(DEVICE_OBJECT), SERIAL_NUMBER, 1, 1, 6).await.ok()
                } else {
                    None
                }
            }
            Err(_) => None,
        };

        if self.link.is_connected() {
            let _ = self.link.disconnect().await;
        }

        let Some(serial) = serial.and_then(|serial| <[u8; 6]>::try_from(serial).ok()) else { return false };

        // A number that names several devices would take the address from
        // every one of them.
        if crate::serials::is_shared(&serial) {
            return false;
        }

        if self.network.write_address_by_serial(serial, NO_ADDRESS, None).await.is_err() {
            return false;
        }

        matches!(self.network.is_present(address).await, Ok(false))
    }

    /// Use local management to set the interface's RF domain and individual address.
    /// Skip writes for values already configured.
    async fn configure_locally(&mut self, interface: LocalInterface) -> Result<(), LoadError> {
        let target = self.request.device.individual_address;

        // The domain first, as on the bus: the address belongs to the domain.
        if let Some(DomainAddress::Rf(domain)) = self.request.device.topology.domain_address
            && self.network.local_rf_domain().await? != Some(domain)
        {
            self.network.write_local_rf_domain(domain).await?;
        }

        if interface.address != target {
            self.network.write_local_address(target).await?;
        }

        Ok(())
    }

    /// Scan for the one device in programming mode until it appears or the
    /// caller stops waiting, reading what `scan` asks for with its address. The
    /// caller may switch to the known serial number while the user is at the
    /// device; the device is then looked up by it. Elapsed time is counted in scans, not read from a clock, so a
    /// network that answers at once cannot spin the wait.
    async fn await_programming_mode(&mut self, search: Search) -> Result<Found, LoadError> {
        let mut switched = false;
        let found = self.scan_for_programming_mode(search, &mut switched).await;

        // An interface the tool put into programming mode is taken out of it
        // again however the wait ended, as a device is once its button has
        // done its work. Its local writes do not need the mode. A found
        // interface that refuses is an error; after a failed wait the first
        // error is the one reported, and the interface leaves programming
        // mode at its next reset at the latest (03/05/01 §4.3.5).
        if switched {
            let cleared = self.network.write_local_programming_mode(false).await;

            if found.is_ok() {
                cleared?;
            }
        }

        found
    }

    /// Run the scans for [`await_programming_mode`]. Set `switched` if the tool puts
    /// its own interface into programming mode.
    async fn scan_for_programming_mode(&mut self, search: Search, switched: &mut bool) -> Result<Found, LoadError> {
        let Search { target, known_serial, scan, form, interface } = search;
        let scan_ms = u32::try_from(PROGRAMMING_MODE_SCAN.as_millis()).expect("one scan is shorter than 49 days");
        let mut waited = Duration::ZERO;

        loop {
            match self.callbacks.awaiting_programming_mode(target, waited).await {
                ProgrammingModeWait::Continue => {}
                ProgrammingModeWait::UseSerialNumber => {
                    let serial = known_serial.ok_or_else(|| {
                        LoadError::Unsupported("addressing a device without a known serial number by it".into())
                    })?;
                    let current =
                        self.network.address_of_serial(serial).await?.ok_or(LoadError::DeviceNotFound { serial })?;

                    return Ok(Found { current, serial: Some(serial), domain: None, waited, local: false });
                }
                // Only an interface whose programming mode the scan reads can
                // be found in it (AN203 §2.5.1.1 makes the local write of
                // PID_PROGMODE mandatory for such an interface).
                ProgrammingModeWait::SwitchInterface => {
                    if interface.is_none() {
                        return Err(LoadError::Unsupported(
                            "putting an interface into programming mode that the tool cannot ask for it".into(),
                        ));
                    }

                    *switched = true;
                    self.network.write_local_programming_mode(true).await?;
                }
                ProgrammingModeWait::Stop => return Err(LoadError::NoDeviceInProgrammingMode),
                ProgrammingModeWait::Cancel => return Err(LoadError::ProgrammingModeWaitCancelled),
            }

            // Each round is sent in the frames the way is told for it.
            self.way.before_round(self.link).await?;

            // A device's domain answer may be lost while its address answer
            // arrives; when no device reported a domain, the scan is repeated
            // once and its answers kept if one did.
            let mut devices = self.network.programming_mode_devices(scan, scan_ms, form).await?;

            if scan == ProgrammingModeScan::Domain
                && !devices.is_empty()
                && devices.iter().all(|device| device.domain.is_none())
            {
                let again = self.network.programming_mode_devices(scan, scan_ms, form).await?;

                if again.iter().any(|device| device.domain.is_some()) {
                    devices = again;
                }
            }

            // The interface answers no scan through itself; it is asked for its
            // programming mode locally, and counts as one more device found.
            // A read that fails counts as not in programming mode.
            let local = match interface {
                Some(interface) if self.network.local_programming_mode().await.unwrap_or(false) => Some(interface),
                _ => None,
            };

            if let Some(interface) = local {
                devices.push(ProgrammingModeDevice {
                    address: interface.address,
                    serial: interface.serial,
                    domain: None,
                });
            }

            match <[ProgrammingModeDevice; 1]>::try_from(devices) {
                Ok([found]) => {
                    self.way.answered();

                    return Ok(Found {
                        current: found.address,
                        serial: found.serial,
                        domain: found.domain,
                        waited,
                        local: local.is_some(),
                    });
                }
                Err(devices) if devices.is_empty() => {
                    waited += PROGRAMMING_MODE_SCAN;
                    self.way.unanswered();
                }
                Err(devices) => {
                    let addresses = devices.into_iter().map(|device| device.address).collect();

                    return Err(LoadError::MultipleDevicesInProgrammingMode { addresses });
                }
            }
        }
    }
}

/// The domains of the device, as far as the provider describes them: its
/// PL110, RF or KNX/IP domain, else the medium its mask names, and the IP
/// side of a KNXnet/IP router as its second domain. A router's own domain
/// stays that of the line it serves, whatever IP configuration it has.
// TODO: the segment's medium from the topology rather than the mask.
pub(super) fn device_domains(
    device: &crate::provider::Device,
    profile: Option<&crate::DeviceProfile>,
) -> DeviceDomains {
    let medium = match device.topology.domain_address {
        Some(DomainAddress::Pl(_)) => Medium::Pl110,
        Some(DomainAddress::Rf(_)) => Medium::Rf,
        Some(DomainAddress::Ip(_)) => Medium::Ip,
        None => match profile.and_then(|profile| profile.medium_type()) {
            Some(PL110) => Medium::Pl110,
            Some(RF) => Medium::Rf,
            Some(IP) => Medium::Ip,
            _ => Medium::Tp1,
        },
    };

    let second = profile.filter(|profile| profile.is_ip_router()).map(|_| Domain::new(Medium::Ip, None));

    DeviceDomains { domain: Domain::new(medium, device.topology.domain_address), second }
}

/// The PL110 or RF domain address of the device's segment.
fn open_medium_domain_address(device: &crate::provider::Device) -> Option<OpenMediumDomainAddress> {
    match device.topology.domain_address {
        Some(DomainAddress::Pl(domain)) => Some(OpenMediumDomainAddress::Pl(domain)),
        Some(DomainAddress::Rf(domain)) => Some(OpenMediumDomainAddress::Rf(domain)),
        _ => None,
    }
}

/// Whether `router`, a KNXnet/IP router, is the tool's own way to the
/// backbone: a line coupler of the line the tool's interface is in, or an
/// area coupler of its area. Its routing multicast address is what the
/// tool's telegrams travel by, so it is not given another one from behind.
// TODO: a router at a device address that is the segment coupler the
// tool's interface registered at; no router mask is a segment coupler's.
fn serves_the_tool(router: IndividualAddress, local: Option<IndividualAddress>) -> bool {
    let Some(local) = local else { return false };

    if router.device() != 0 {
        false
    } else if router.line() != 0 {
        (router.area(), router.line()) == (local.area(), local.line())
    } else {
        router.area() == local.area()
    }
}

/// Select the RF line's domain or the tool-managed KNX/IP routing multicast address
/// for a serial-number domain write. A secured KNX/IP domain includes security
/// version 1 and the backbone key. Preserve the domain of a KNXnet/IP router that
/// carries the tool's own traffic.
fn domain_address(
    device: &crate::provider::Device,
    local_address: Option<IndividualAddress>,
    domains: &DeviceDomains,
) -> Option<SerialDomainAddress> {
    if let Some(DomainAddress::Rf(domain)) = device.topology.domain_address {
        return Some(OpenMediumDomainAddress::Rf(domain).into());
    }

    let first = device.applications.first()?;

    if domains.domain.medium != Medium::Ip && !device.is_ip_router() {
        return None;
    }

    if !device.has_tool_managed_ip_configuration() {
        return None;
    }

    if device.is_ip_router() && serves_the_tool(device.individual_address, local_address) {
        return None;
    }

    // A device the project gives no configuration is on the system setup
    // multicast address, with nothing to secure its routing by.
    let ip = device.topology.ip.as_ref();
    let multicast = ip.map_or(SYSTEM_SETUP_MULTICAST, |ip| ip.routing_multicast_address);
    let backbone = ip
        .and_then(|_| device.keys.ip_secure())
        .and_then(|secrets| secrets.backbone_key())
        .filter(|_| first.options.is_secure_enabled().value)
        .filter(|_| {
            ip.and_then(|ip| ip.security.as_ref()).is_some_and(|intent| intent.routing == IpServiceSecurity::Secure)
        });

    Some(
        match backbone {
            Some(backbone_key) => IpDomainAddress::Secure { multicast, version: 1, backbone_key: *backbone_key },
            None => IpDomainAddress::Plain(multicast),
        }
        .into(),
    )
}
