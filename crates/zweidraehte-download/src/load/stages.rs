//! The load task and its stages.
//!
//! ```text
//! address -> address session -> security -> connect and identify ->
//! authorize -> checks -> build -> execute -> record
//! ```
//!
//! Before the programming connection opens, [`Loading`] owns the link, network
//! services, caller callbacks and programming record. It runs address programming
//! ([`Addressing`](super::network::Addressing)), the address session and security
//! reconciliation ([`Security`](super::security::Security)). Once connected,
//! [`ApplicationStage`] owns the target and its link.
//!
//! Stages update [`LoadParameters::options`] as device observations change the
//! remaining work.

use zweidraehte_proto::address::IndividualAddress;

use super::address_session::AddressSession;
use super::link::{self, DeviceLink};
use super::network::{Addressing, Broadcasts};
use super::record::Record;
use super::security::{self, DeviceKeys, Reconciled, Security, to_be_secured};
use super::target::Access;
use super::task::{self, DeviceTask, TaskRequest};
use super::{AddressLoad, ApduRestriction, LoadCallbacks, LoadError, LoadStage, LoadWarning, differential, partial};
use crate::access::{
    AccessErrorKind, DeviceManagement, InterfaceControl, LocalConnection, NetworkConfiguration, Tool, ToolAccess,
};
use crate::build::{BuildInput, OnlineFacts};
use crate::interp::{Session, Target};
use crate::options::DownloadOptions;
use crate::path::{Domain, Medium};
use crate::profile::DeviceAccess;
use crate::provider::Device;

/// The parts of a device a download loads through its application
/// connection.
const APPLICATION_PARTS: DownloadOptions =
    DownloadOptions::from_bits(DownloadOptions::APPLICATION.bits() | DownloadOptions::MEDIUM_CONFIGURATION.bits());

// ================================================================================
// The task
// ================================================================================

/// Load a device: its address, its application, or whatever part of them
/// the options name.
pub struct Load<'n, N, C> {
    what: LoadParameters,
    network: &'n mut N,
    callbacks: &'n mut C,
}

/// Load-specific inputs in addition to the target device and route.
#[derive(Debug, Clone, Copy)]
pub(super) struct LoadParameters {
    /// Remaining load stages.
    pub(super) options: DownloadOptions,
    /// Whether the load reaches the bus by KNXnet/IP routing rather than
    /// through an interface.
    pub(super) ip_routing: bool,
    /// The individual address of the interface the load reaches the bus
    /// through, where the caller knows it.
    pub(super) local_address: Option<IndividualAddress>,
}

impl<'n, N: NetworkConfiguration, C: LoadCallbacks> Load<'n, N, C> {
    /// Load the parts `options` names. The device is found and addressed
    /// through `network`; `callbacks` hears of the load's stages and makes
    /// the decisions the load cannot make itself.
    pub fn new(options: DownloadOptions, network: &'n mut N, callbacks: &'n mut C) -> Self {
        Self { what: LoadParameters { options, ip_routing: false, local_address: None }, network, callbacks }
    }

    /// Whether the load reaches the bus by KNXnet/IP routing rather than
    /// through an interface: changing the IP Secure configuration of a
    /// device then changes the connection the load itself uses.
    #[must_use]
    pub fn over_routing(mut self, ip_routing: bool) -> Self {
        self.what.ip_routing = ip_routing;
        self
    }

    /// The individual address of the interface the load reaches the bus
    /// through, where the caller knows it. A KNXnet/IP router that serves
    /// the interface's own line or area is told by it.
    #[must_use]
    pub fn from_address(mut self, local_address: Option<IndividualAddress>) -> Self {
        self.what.local_address = local_address;
        self
    }
}

/// The domain of the interface a load reaches the bus through. An
/// interface the request says nothing of is taken to be on twisted pair.
fn interface_domain(request: &TaskRequest<'_>) -> Domain {
    request.local.unwrap_or(Domain::TP1)
}

impl<N, C> task::sealed::Sealed for Load<'_, N, C> {}

impl<N: NetworkConfiguration, C: LoadCallbacks> DeviceTask for Load<'_, N, C> {
    type Output = ();

    fn before_bus(&self, request: &TaskRequest<'_>, record: &mut Record) -> Option<Result<(), LoadError>> {
        // A request without any option does nothing.
        if self.what.options.is_empty() {
            return Some(Ok(()));
        }

        if let Some(unreachable) = request.unreachable() {
            return Some(Err(unreachable));
        }

        not_loadable(request.device, record)
    }

    // Every connection the load opens is bounded by what the couplers on
    // the way to the device pass on. A tool in the device's own RF domain
    // reaches it by radio, past whatever the project puts between them.
    fn prepare<D: ToolAccess>(&self, link: &mut DeviceLink<'_, D>) {
        let request = link.request();
        let local = interface_domain(&request);

        link.use_tool(Tool {
            on_rf: local.medium == Medium::Rf,
            domain: local.address,
            multi: false,
            local_system_broadcast: Broadcasts::of(&request, &local).local_system_broadcast(),
        });
    }

    async fn perform<D: ToolAccess>(self, link: &mut DeviceLink<'_, D>, record: &mut Record) -> Result<(), LoadError> {
        let Self { what, network, callbacks } = self;
        let request = link.request();
        let mut loading = Loading { link, network, callbacks, record, request, what };
        let mut result = loading.run().await;

        // A load that meets the device at its address finds nothing there
        // after a factory reset (the device is back at 15.15.255) or a move.
        // The device is then looked for by its serial number, so that the
        // operator learns where it is; whether its address is loaded after all
        // is theirs to say. Loading it takes the
        // programming button, or the serial number where the operator chooses
        // it at that prompt. A device that was merely disconnected can be
        // tried again as often as the operator likes.
        let absent = |result: &Result<(), LoadError>| matches!(result, Err(LoadError::Access(error)) if error.kind == AccessErrorKind::DeviceNotFound);

        while absent(&result) && !what.options.intersects(DownloadOptions::ADDRESSES) {
            loading.link.close_after(true).await;

            let address = request.device.individual_address;

            let answers_at = match loading.record.known_serial() {
                Some(serial) => loading.network.address_of_serial(serial).await.ok().flatten(),
                None => None,
            };

            let how = loading.callbacks.load_address(address, answers_at).await;
            if how == AddressLoad::Declined {
                result = Err(LoadError::NotAtAddress { address, answers_at });
                break;
            }

            // The load starts over from what it was asked for.
            loading.what = what;
            if how == AddressLoad::Retry {
                result = loading.run().await;
                continue;
            }

            loading.what.options |= DownloadOptions::INDIVIDUAL_ADDRESS;
            if how == AddressLoad::SerialNumber {
                loading.what.options |= DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
            }

            result = loading.run().await;
            break;
        }

        // Whatever the task acted on is reported, also where it failed.
        loading.record.report_quirks();

        result
    }
}

/// How a load of a product marked as not loadable ends, before anything is
/// sent; `None` for every other product.
///
/// Such a product is configured some other way than over the bus (by its
/// own software, or not at all), and says what a load of it shall do:
/// pass silently, or fail with the product's word for it. Either way the
/// device is recorded as loaded in full. Nothing of the project is then
/// pending for it, so a load of everything that changed does not come
/// back to it.
///
/// Whatever the load was asked for is answered so, the address alone
/// included. Only a load is: the other tasks treat the product as any
/// other.
fn not_loadable(device: &Device, record: &mut Record) -> Option<Result<(), LoadError>> {
    use zweidraehte_ets_files::product::NotLoadableBehavior;

    let first = device.applications.first()?;
    let behavior = first.options.not_loadable()?;
    record.nothing_to_load();

    Some(match behavior {
        NotLoadableBehavior::SkipSilently => Ok(()),
        // A behaviour this crate does not know is not a silent one.
        NotLoadableBehavior::DisplayError | NotLoadableBehavior::Unknown(_) => {
            Err(LoadError::NotLoadable { message: first.not_loadable_message.clone() })
        }
    })
}

// ================================================================================
// Until the connection stands
// ================================================================================

/// Load context before a device connection has been established.
pub(super) struct Loading<'s, 'l, D, N, C> {
    pub(super) link: &'s mut DeviceLink<'l, D>,
    pub(super) network: &'s mut N,
    pub(super) callbacks: &'s mut C,
    pub(super) record: &'s mut Record,
    pub(super) request: TaskRequest<'l>,
    pub(super) what: LoadParameters,
}

impl<'l, D: ToolAccess, N: NetworkConfiguration, C: LoadCallbacks> Loading<'_, 'l, D, N, C> {
    /// The load from its first stage to its last.
    async fn run(&mut self) -> Result<(), LoadError> {
        // A network download first gives the device its address, then runs
        // the address session: security initialisation, identity
        // and a restart that ends programming mode. That session settles the
        // device's security, and loads an IP configuration the tool manages, so
        // the application stage neither reconciles the one nor reloads the other.
        // Over KNXnet/IP routing, a download that changes the IP configuration
        // of an IP Secure device runs as a network download of the device at
        // its address: the address session's sequence keeps the routing
        // connection the configuration changes usable. The
        // device is known to answer there, so its address is not checked.
        let forced = self.what.ip_routing
            && self.what.options.contains(DownloadOptions::IP_CONFIGURATION)
            && self.what.options != DownloadOptions::APPLICATION
            && !self.what.options.intersects(DownloadOptions::ADDRESSES)
            && security::ip_secure_capable(self.request.device);

        if forced {
            self.what.options |= DownloadOptions::NETWORK_CONFIGURATION;

            if self.record.known_serial().is_some() {
                self.what.options |= DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
            }
        }

        // The device is found and addressed only where the download loads
        // an address. The medium configuration shares the network bits
        // without being one: it is loaded into the device where it is.
        let addressed =
            if self.what.options.intersects(DownloadOptions::ADDRESSES) { self.address(!forced).await? } else { None };

        // Between the address and the application, the way of a tool behind
        // its own RF Multi coupler is put on fast frames.
        self.link.before_device_work().await;

        if addressed.as_ref().is_some_and(|session| session.ip_configuration_loaded) {
            self.what.options = self.what.options.without(DownloadOptions::IP_CONFIGURATION);
        }

        if !self.what.options.intersects(APPLICATION_PARTS) {
            return Ok(());
        }

        self.record.application_stages_begin();

        // Bring the device's security to the project's first; it decides how
        // every later connection is secured. Switching security off erases the
        // device, so a partial download becomes a full one.
        self.callbacks.progress(LoadStage::Security);

        // A replacement the address stage found has the address session behind
        // it, which loaded what it loads; the rest is the caller's to ask for.
        // One the application stage finds is loaded in full (`Security::reconcile`).
        let reconciled = match &addressed {
            Some(session) => Reconciled { credential: session.credential.clone(), reload_in_full: false },
            None => self.security().reconcile().await?,
        };

        let credential = reconciled.credential;

        if reconciled.reload_in_full {
            self.what.options |= APPLICATION_PARTS;
        }

        // A coupler running as another coupler type than configured is reset;
        // an application download then loads in full.
        let reset = self.link.verify_coupler_type(&credential).await;

        if reset && self.what.options.intersects(DownloadOptions::PARAMETERS | DownloadOptions::GROUP_COMMUNICATION) {
            self.what.options |= APPLICATION_PARTS;
        }

        // A device restarted by the address session is awaited only now, after
        // the coupler check.
        if let Some(session) = &addressed {
            self.link.say_way().await?;
            self.await_restart(session).await?;
        }

        // A device whose network configuration was just loaded and that is
        // known by its serial number is loaded on over a connection to itself
        // where the tool can open one. The tool decides whether it can: it
        // finds the device by its serial number.
        //
        // TODO: look resources up for local access (`local2`) once the load
        // has switched. Every KNXnet/IP mask's `local2` resources are
        // its `remote` ones (Master Data checked 2026-12-07), so the remote
        // lookups stand; a mask whose local resources differ would need the
        // access passed to the profile.
        if addressed.is_some()
            && let Some(serial) = self.record.known_serial()
        {
            self.link.switch_to_direct(serial, &credential).await;
        }

        self.callbacks.progress(LoadStage::Connecting);
        self.connect(credential).await?.load().await
    }

    /// Find the device, give it its address and run the address session
    /// that follows. `None` where no session ran: the device is the tool's
    /// own interface, which took its address locally.
    async fn address(&mut self, check_address: bool) -> Result<Option<AddressSession>, LoadError> {
        self.callbacks.progress(LoadStage::Addressing);

        // A device that the project secures is given its tool key by the
        // address session, in frames longer than a standard one. An
        // interface that cannot send them ends the load before the device
        // is looked for, and before anybody is asked to press its button.
        // Only the interface is asked here; the couplers on the way are
        // asked by the connections that follow.
        //
        // The interface has to send more than a secured key write here,
        // where the connection of an application download needs just that
        // much. Tools draw the line so, and the load follows them.
        let interface = self.link.interface_apdu();
        let keys = &self.request.device.keys;
        if to_be_secured(keys) && keys.tool_key().is_some() && interface <= link::SECURED_FRAME_APDU {
            return Err(LoadError::InsufficientApduLength {
                available: interface,
                required: link::SECURED_FRAME_APDU,
                restricted_by: ApduRestriction::Interface,
            });
        }

        // The couplers on the way stay open while the device is found and
        // addressed and through the address session that follows; they are
        // closed whether that succeeds or not. A close that fails is not the
        // load's failure: the couplers switch off by themselves after ten
        // minutes.
        let broadcasts = Broadcasts::of(&self.request, &interface_domain(&self.request));
        let opened = broadcasts.path.opens_any();

        if opened {
            self.link.say_way().await?;
            self.network.open_path(&broadcasts.path).await?;
        }

        let session = self.address_through(&broadcasts, check_address).await;

        if opened {
            let _ = self.link.say_way().await;
            let _ = self.network.close_path().await;
        }

        let session = session?;

        // An interface addressed locally through a connection to the bus
        // behind it cannot be reached as a device over that bus: its
        // application is loaded only over a connection to it.
        let interface = self.network.local_interface();
        if session.is_none()
            && interface.is_some_and(|interface| interface.connection == LocalConnection::LinkLayer)
            && self.what.options.intersects(APPLICATION_PARTS)
        {
            return Err(LoadError::InterfaceApplicationNeedsLocalConnection);
        }

        Ok(session)
    }

    /// Run address programming and its follow-up session while broadcast forwarding
    /// is active.
    async fn address_through(
        &mut self,
        broadcasts: &Broadcasts,
        check_address: bool,
    ) -> Result<Option<AddressSession>, LoadError> {
        let addressed = Addressing::of(self, broadcasts, check_address).program().await?;

        // The tool's own interface took its address locally. There is
        // no session over the bus to it: what the address session
        // does is left to the application stage, which reconciles the
        // device's security itself where it runs.
        if addressed.local {
            if addressed.local_refused {
                self.record.warn(LoadWarning::LocalNetworkConfigurationRefused);
            }

            return Ok(None);
        }

        // The address session's connection is the one connection the
        // path does not bound.
        self.link.bound = false;

        let keys = DeviceKeys::of(self.request.device, self.record.replaced());
        let session = self.address_session(addressed, keys).await;

        self.link.bound = true;

        session.map(Some)
    }

    /// The security stage on this load's device.
    pub(super) fn security(&mut self) -> Security<'_, 'l, D, C> {
        Security {
            link: &mut *self.link,
            callbacks: &mut *self.callbacks,
            record: &mut *self.record,
            request: self.request,
        }
    }

    /// Connect and identify the exact mask. From here on every stage and the
    /// procedure share one session, so what discovery finds is found once.
    ///
    /// The address goes on record as loaded once the connection stands: the
    /// device answered, said which mask it is and, where it is managed
    /// securely, synchronised. A device that answers at the address and
    /// then cannot say what it is, or does not hold the key, may be any
    /// device; nothing about the configured one is known yet.
    async fn connect(
        &mut self,
        credential: crate::access::Credential,
    ) -> Result<ApplicationStage<'_, 'l, D, N, C>, LoadError> {
        // A secured device takes its keys in frames longer than a standard
        // one; a way that does not carry them ends the load here.
        if credential.is_secure() {
            self.link.require(link::SECURED_FRAME_APDU).await?;
        }

        let session = Session::of(self.request.device, credential)
            .with_quirks(self.record.quirks().clone())
            .with_access_key(self.request.access_key)
            .at(self.request.device.individual_address);

        let target = match self.link.open(session).await {
            Ok(target) => target,
            Err(failure) => {
                // What the connection carried is on record whatever became of
                // it afterwards.
                if let Some(facts) = failure.connected {
                    self.record.connection_carried(facts.max_apdu);
                }

                // The device named its mask; that no profile exists for it is
                // not the device's doing, so its address counts as loaded.
                if matches!(failure.error, LoadError::Profile { .. }) {
                    self.record.address_loaded();
                }

                return Err(failure.error);
            }
        };

        let facts = target.facts().expect("a target just opened holds its connection");
        self.record.connection_carried(facts.max_apdu);
        self.record.address_loaded();

        Ok(ApplicationStage {
            target,
            network: &mut *self.network,
            callbacks: &mut *self.callbacks,
            record: &mut *self.record,
            request: self.request,
            what: self.what,
        })
    }
}

// ================================================================================
// Over the connection
// ================================================================================

/// A load over the connection it loads through: the target holds the link
/// now, and every stage and the procedure share its session.
struct ApplicationStage<'s, 'l, D, N, C> {
    target: Target<'s, DeviceLink<'l, D>>,
    network: &'s mut N,
    callbacks: &'s mut C,
    record: &'s mut Record,
    request: TaskRequest<'l>,
    what: LoadParameters,
}

impl<D: ToolAccess, N: NetworkConfiguration, C: LoadCallbacks> ApplicationStage<'_, '_, D, N, C> {
    /// Validate the device, build its image and procedure, execute the procedure and
    /// record the result.
    async fn load(mut self) -> Result<(), LoadError> {
        let configured = self.request.device;

        // ---- What the device is, and what the load may do to it.
        self.callbacks.progress(LoadStage::Checking);
        let access = self.target.authorize_for_download(self.request.access_key, self.callbacks).await?;
        self.record.access_key_supplied(access.and_then(|access| access.supplied_key()));
        let association_entry_size = self.target.association_entry_size().await?;

        if let Some(size) = association_entry_size {
            self.record.association_entries(size);
        }

        if let Some(serial) = self.target.serial_number().await? {
            self.record.serial_reported(serial);
        }

        if let Some(passes) = self.target.coupler_routing_apdu(&configured.quirks).await {
            self.target.device.report(configured.individual_address, passes);
        }

        let options = self.choose_options().await?;

        let online = OnlineFacts {
            association_entry_size,
            association_entry_size_asked: true,
            local_medium: Some(interface_domain(&self.request).medium),
            ..self.target.pre_download_checks(configured, self.request.master_data).await?
        };

        // A partial download may build on what the last download recorded,
        // where the device still holds it.
        let partial = !options.contains(DownloadOptions::FULL_APPLICATION)
            && options.intersects(DownloadOptions::PARAMETERS | DownloadOptions::GROUP_COMMUNICATION);

        let recorded = match &self.record.state().differential {
            Some(recorded) if partial && self.target.profile.supports_differential() => {
                differential::verify(self.target.device, &recorded.stamp).await.then(|| recorded.image.clone())
            }
            _ => None,
        };

        if let Some(Access { level, key: Some(key) }) = access
            && (options.contains(DownloadOptions::LOCK_DEVICE) || key.supplied)
        {
            self.target.lock(level, key.value, self.record).await;
        }

        // ---- The build.
        //
        // The peers' sequence numbers go into the group communication's
        // tables; a download that builds none asks no peer.
        let peered = match options.contains(DownloadOptions::GROUP_COMMUNICATION) {
            true => read_peer_sequences(self.network, configured).await,
            false => None,
        };

        self.callbacks.progress(LoadStage::Building);

        let built = crate::build(&BuildInput {
            device: peered.as_ref().unwrap_or(configured),
            profile: &self.target.profile,
            options,
            access: DeviceAccess::Remote,
            online: &online,
        })?;
        let stamped = built.image.is_some() && self.target.profile.supports_differential();
        let mut image = built.image.unwrap_or_default();

        // Where the device still holds what the last download recorded, this
        // one leaves that out: the image no longer owns the recorded bytes,
        // and the procedure no longer touches a load state machine that has
        // nothing left to write. `complete` keeps the image as it was built,
        // for the record of what the device holds afterwards.
        let mut complete = None;
        let mut reduced = None;

        if let Some(recorded) = &recorded {
            let built_image = image.clone();
            let shortest = differential::shortest_skipped_run(self.target.max_apdu());

            if image.leave_out_recorded(recorded, shortest) != 0 {
                reduced = built.procedure.as_ref().map(|built| built.without_unchanged_machines(&image));
                complete = Some(built_image);
            }
        }

        // ---- The procedure.
        if let Some(procedure) = reduced.as_ref().or(built.procedure.as_ref()) {
            let callbacks = &mut *self.callbacks;
            self.target
                .execute(procedure, &mut image, &mut |control, of, step| {
                    callbacks.progress(LoadStage::Executing { control, of, step })
                })
                .await?;
        }

        if self.target.session.is_connected() {
            self.target.device.disconnect().await?;
        }

        // ---- The record.
        self.record.application_loaded(options);

        // A download that loads parameters records what the device now holds;
        // one that loads none leaves the record of the last one that did. On
        // a mask without a download stamp there is nothing to record.
        if !stamped {
            self.record.differential(None);
        } else if options.contains(DownloadOptions::PARAMETERS) {
            self.record.differential(differential::record(
                self.target.profile.first_app_object_index(),
                built.procedure.as_ref(),
                complete.as_ref().unwrap_or(&image),
                &image,
                recorded.as_ref(),
            ));
        }

        Ok(())
    }

    /// The options a download runs with after partial eligibility.
    ///
    /// A partial download requires the configured program to be installed. If the
    /// product prefers partial downloads and that program is present, a full request
    /// can be narrowed. Otherwise keep the full download and request confirmation if
    /// the product requires it.
    // TODO: products that forbid partial downloads (`LegacyNoPartialDownload`).
    async fn choose_options(&mut self) -> Result<DownloadOptions, LoadError> {
        let options = self.what.options;
        let full = options.contains(DownloadOptions::FULL_APPLICATION);

        let Some(first) = self.request.device.applications.first() else { return Ok(options) };

        let prefers_partial = full && first.options.prefer_partial_download_if_application_loaded().value;

        // Whatever a download loads of an application without loading all of
        // it, the configuration alone included, builds on the program the
        // device holds.
        if !(prefers_partial || (!full && options.intersects(DownloadOptions::APPLICATION))) {
            return Ok(options);
        }

        match partial::eligibility(&mut self.target, self.request.device).await? {
            Ok(accepted) => {
                self.record.warn_all(accepted);
                Ok(if full { options.without(DownloadOptions::FULL_APPLICATION) } else { options })
            }
            Err(reason) if !full => Err(LoadError::DifferentApplicationLoaded { reason }),
            Err(_) => {
                if first.options.prompt_before_full_download().value && !self.callbacks.confirm_full_download().await {
                    return Err(LoadError::Cancelled);
                }

                Ok(options)
            }
        }
    }
}

/// The configured device with the sequence number of each secure peer
/// that answers in its SIAT; `None` when it has no peers.
///
/// Only a peer whose number the project does not know is asked: one its
/// SIAT row records as 0. A known number is the one the device was given
/// before, and asking again would only move it. The number a peer's
/// synchronisation response carries goes into the row as it is, and an
/// answer of 0 changes nothing.
///
/// A peer that does not answer keeps the sequence number the project
/// recorded, so an absent peer never stops the load.
// TODO: a peer that receives slowly in RF Multi is not asked; the project
// gives no peer's reception.
pub(super) async fn read_peer_sequences<N: NetworkConfiguration>(
    network: &mut N,
    configured: &Device,
) -> Option<Device> {
    let siat = configured.keys.application_security()?.siat();

    if configured.keys.secure_peers().is_empty() {
        return None;
    }

    let unknown = |peer: &crate::provider::SecurePeer| {
        siat.iter().any(|(address, last_valid)| *address == peer.address && *last_valid == 0)
    };
    let mut device = configured.clone();

    for peer in configured.keys.secure_peers().iter().filter(|peer| unknown(peer)) {
        let Ok(key) = peer.tool_key.key16() else { continue };
        let Ok(sequence) = network.read_sequence_number(peer.address, key, peer.serial_number).await else {
            continue;
        };

        if sequence == 0 {
            continue;
        }

        if let Some(security) = device.keys.application_security_mut() {
            security.set_last_valid_sequence(peer.address, sequence);
        }
    }

    Some(device)
}
