//! Prepare the management session after individual-address programming.
//!
//! A device that has just been given its address is still in programming
//! mode, and where it can be secured it is not secured yet. One session
//! over the bus settles both before the application is loaded: it
//! initialises the device's security, reads who the device is, loads what
//! of its medium configuration the tool manages, and restarts it, which
//! ends programming mode. The load then waits for the device to come back.

use zweidraehte_ets_files::schema::LoadControl;

use super::network::Addressed;
use super::security::{self, DeviceKeys};
use super::stages::Loading;
use super::{LoadCallbacks, LoadError, link};
use crate::access::{Credential, DeviceManagement, NetworkConfiguration, ObjectSelector, ToolAccess};
use crate::build::{BuildInput, OnlineFacts};
use crate::interp::Session;
use crate::options::DownloadOptions;
use crate::path::Medium;
use crate::profile::DeviceAccess;

/// Address-session results needed by the application stage.
#[derive(Debug, Clone)]
pub(super) struct AddressSession {
    /// How the rest of the load connects.
    pub(super) credential: Credential,
    /// The restart time a master reset announced; `None` after a plain
    /// restart.
    pub(super) restart_seconds: Option<u16>,
    /// Whether the session loaded the IP configuration the tool manages,
    /// which the application stage then leaves out.
    pub(super) ip_configuration_loaded: bool,
}

/// The RF medium object, its device type and whether the device ignores
/// RF Ready frames.
const RF_MEDIUM: u16 = 19;
const RF_MULTI_TYPE: u16 = 51;
const RF_RECEIVE_FAST_ONLY: u16 = 88;

/// The medium nibble of a KNX/IP mask (5xxx).
const IP_MASK_FAMILY: u16 = 5;

/// The KNXnet/IP parameter object and its MAC address property.
const IP_OBJECT: u16 = 11;
const MAC_ADDRESS: u16 = 64;

/// How long a restarted device is left alone before it is pinged, and how
/// often it is pinged then.
const RESTART_PING_DELAY_MS: u32 = 1200;
const RESTART_PING_INTERVAL_MS: u32 = 1000;

impl<D: ToolAccess, N: NetworkConfiguration, C: LoadCallbacks> Loading<'_, '_, D, N, C> {
    /// The connection that follows the address in a network load: secured by
    /// the key that synchronised, if any, it
    /// initialises a secure-capable device's security, reads the device's
    /// identity and restarts the device, which ends programming mode.
    pub(super) async fn address_session(
        &mut self,
        addressed: Addressed,
        keys: DeviceKeys,
    ) -> Result<AddressSession, LoadError> {
        let request = self.request;
        let now = self.callbacks.now();

        // A full download of an RF Multi program leaves a slow receiver as it is
        // when the configuring session closes: the device restarts, and receives
        // fast for a while after that by itself.
        let keep_awake =
            request.device.rf.multi_program && self.what.options.contains(DownloadOptions::FULL_APPLICATION);
        let capable = security::secure_capable(request.device);
        let opening = addressed.key.map_or(Credential::Plain, |key| Credential::secure(key, addressed.serial));
        self.make_rf_multi(&opening).await?;
        let facts = self.link.connect(false, &opening).await?;

        if opening.is_secure() {
            self.link.synchronize().await?;
        }

        // The device is identified, and asked how it is managed, before its
        // security is set up. Here the question follows the synchronisation:
        // this connection is the one the address was programmed over, already
        // secured, and the device answers it.
        let tool_managed_ip = request.device.has_tool_managed_ip_configuration();

        let profile = match self.link.identify(facts).await {
            Ok(profile) => profile,
            // The profile says where a device keeps what this session loads
            // beyond the address: its security, its IP and PL configuration,
            // its serial number, and whether it confirms a restart. Where a
            // power-line device keeps its repeater configuration is known from
            // the profile alone, so without one there is none to load. A device
            // that is to get none of the others needs no profile here: it has its
            // address, is restarted plainly, and the application stage is the
            // one that cannot go on without knowing the mask.
            Err(LoadError::Profile { .. }) if !capable && !tool_managed_ip => {
                // No serial number is read either, and the session's reading
                // replaces the record: the device now at the address is not
                // known to be the one the record names.
                self.record.serial_on_record(None);
                self.record.medium_configuration_loaded();

                if keep_awake {
                    self.link.keep_awake();
                }

                self.link.restart().await?;
                self.link.disconnect().await?;

                return Ok(AddressSession {
                    credential: Credential::Plain,
                    restart_seconds: None,
                    ip_configuration_loaded: false,
                });
            }
            // TODO: a secure-capable or tool-configured device of a mask
            // without a profile; what of its configuration can be loaded
            // without one is not established.
            Err(error) => return Err(error),
        };

        let management_style = crate::interp::management_style(self.link, &profile, facts.max_apdu).await;

        // The session is authorized with the project's access key like every
        // connection of the load: it writes what a locked device protects,
        // its security set-up or the IP configuration the tool manages. One
        // that sets up security asks whatever the mask says of access
        // levels, since a secure-capable device may guard its security by a
        // key its mask declares no levels for.
        let access_key = request.access_key;

        if capable {
            crate::interp::ask_access_level(self.link, access_key, self.record.quirks()).await?;
        } else {
            crate::interp::authorize_connection(self.link, &profile, access_key, self.record.quirks()).await?;
        }

        let credential = if capable {
            self.security().initialise(addressed.key, keys, addressed.serial.is_some(), now).await?
        } else {
            Credential::Plain
        };

        // The connection stands, synchronised and authorized, so the target
        // adopts it rather than opening one.
        let session = Session::new(credential.clone())
            .with_quirks(self.record.quirks().clone())
            .with_access_key(access_key)
            .managed(management_style);
        let mut target = self.link.adopt(facts, profile, session);
        let serial = target.serial_number().await?.filter(|serial| !crate::serials::is_shared(serial));
        self.record.serial_on_record(serial);

        // The width of the association entries is intentionally not asked
        // here. A tool asks it where it reads or writes the table (a load,
        // a comparison); a device that cannot describe `PID_TABLE` would
        // otherwise fail its addressing. An offline build of a device only
        // given its address assumes the width its mask suggests, or the one
        // the user chose, until a load or a comparison has asked.
        // An IP device, and any other that the tool has an IP configuration
        // for, reports its MAC address (the IP object's PID 64). It is read
        // for the record, like the routing length behind it, and nothing of
        // this load depends on either: a device that cannot say its MAC
        // address, as hardware without an IP side under an IP mask cannot, is
        // asked nothing more about itself and is loaded all the same.
        let reports_mac =
            facts.descriptor >> 12 == IP_MASK_FAMILY || (tool_managed_ip && request.device.topology.ip.is_some());
        let identified = !reports_mac
            || target.read_resource(&crate::ResourceLocation::property(IP_OBJECT, 0, MAC_ADDRESS, 0), 6).await.is_ok();

        if identified && let Some(passes) = target.coupler_routing_apdu(facts.descriptor).await {
            target.device.report(request.device.individual_address, passes);
        }

        if self.what.options.contains(DownloadOptions::PL_REPEATER_CONFIGURATION) {
            target.load_pl_repeater_configuration(&request.device.topology).await?;
        }

        // The IP configuration the tool manages is loaded on this connection,
        // before the restart that applies it: the IP-configuration-only build
        // without its own restart, reset or disconnect, and without the
        // pre-download checks of an application download.
        if tool_managed_ip {
            // Its keys go to a secured device in frames the way has to carry.
            if credential.is_secure() {
                target.device.require(link::SECURED_FRAME_APDU).await?;
            }

            let built = crate::build(&BuildInput {
                device: request.device,
                profile: &target.profile,
                options: DownloadOptions::IP_CONFIGURATION,
                access: DeviceAccess::Remote,
                online: &OnlineFacts {
                    local_medium: Some(request.local.map_or(Medium::Tp1, |local| local.medium)),
                    ..Default::default()
                },
            })?;

            if let Some(mut procedure) = built.procedure {
                procedure.retain(|control| {
                    !matches!(
                        control.as_record(),
                        Some(
                            LoadControl::LdCtrlRestart(_)
                                | LoadControl::LdCtrlMasterReset(_)
                                | LoadControl::LdCtrlDisconnect(_)
                        )
                    )
                });

                let mut image = built.image.unwrap_or_default();
                target.execute(&procedure, &mut image, &mut |_, _, _| {}).await?;
            }
        }

        // With its address, its domain and whatever of its medium configuration
        // this session loads, the device holds its medium configuration: that
        // stays recorded where a later stage of the load fails.
        self.record.medium_configuration_loaded();

        if keep_awake {
            target.device.keep_awake();
        }

        // A secure-capable product, or a mask that confirms its restart, is
        // restarted by a master reset that erases nothing (erase code 1).
        let restart_seconds = if capable || target.profile.supports_confirmed_restart() {
            Some(target.device.master_reset(1, 0).await?)
        } else {
            target.device.restart().await?;
            None
        };

        target.device.disconnect().await?;

        Ok(AddressSession { credential, restart_seconds, ip_configuration_loaded: tool_managed_ip })
    }

    /// Make the device of an RF Multi program an RF Multi device, before the
    /// session that configures it.
    ///
    /// A device comes from the factory, or from a download of another
    /// program, as an RF Ready device. It is told its type and to go on
    /// receiving RF Ready frames, in plain and without a transport
    /// connection, so that everything after may be spoken in RF Multi. A
    /// device that cannot be told (it is secured, it has no RF medium object,
    /// it lacks the second property) stays what it is: the download writes
    /// the type again where it loads the application
    /// (`interp::property::write_prop`).
    ///
    /// A device that answered the search for it in RF Multi frames is an RF
    /// Multi device already and is not told here ([`crate::access::RfWay::answered_in_multi`]);
    /// the download writes the type where it differs.
    // TODO: a device whose mask cannot be read in plain is told under the
    // tool key.
    async fn make_rf_multi(&mut self, known_by: &Credential) -> Result<(), LoadError> {
        let device = &mut *self.link;
        if !self.request.device.rf.multi_program || device.way.answered_in_multi() {
            return Ok(());
        }

        // Whatever comes of it, the load goes on: a step that fails ends the
        // telling, and the session that follows fails where the device cannot
        // be reached at all.
        let told: Option<()> = async {
            let facts = device.connect_in_plain(known_by).await.ok()?;

            // The session that follows is opened at once.
            device.keep_awake();
            let profile = device.identify(facts).await.ok()?;
            let mut target = device.adopt(facts, profile, Session::new(Credential::Plain));
            let object = ObjectSelector::Index(target.locate(RF_MEDIUM, 0).await.ok()?);
            target.device.write_property(object, RF_MULTI_TYPE, 1, 1, &[1], true).await.ok()?;
            target.device.write_property(object, RF_RECEIVE_FAST_ONLY, 1, 1, &[0], true).await.ok()
        }
        .await;

        if device.is_connected() {
            let _ = device.disconnect().await;
        }

        // A device that took all of it hears fast frames from now on, and the
        // way is switched to send them. That a coupler cannot is the load's
        // failure: the device would hear nothing more.
        if told.is_some() {
            device.made_multi().await?;
        }

        Ok(())
    }

    /// Wait for a restarted device at `address`: not pinged for 1.2 s, then
    /// until it answers, for at least 20 s or twice the restart time it
    /// announced, and at least 70 s for a device that restarts into a new IP
    /// configuration.
    pub(super) async fn await_restart(&mut self, session: &AddressSession) -> Result<(), LoadError> {
        let address = self.request.device.individual_address;

        let floor_ms = if session.ip_configuration_loaded { 70_000 } else { 20_000 };

        let limit_ms =
            session.restart_seconds.map_or(floor_ms, |seconds| (2 * (u32::from(seconds) + 1) * 1000).max(floor_ms));

        // Some devices must be left alone for longer before the first ask.
        let quiet_ms = self
            .record
            .quirks()
            .quiet_after_restart()
            .map_or(RESTART_PING_DELAY_MS, |quiet| quiet.max(RESTART_PING_DELAY_MS));

        // TODO: decide whether to also wait, up to the limit, for an IP-enabled
        // device with a known serial number to answer a search on the IP side.
        // A device the tool's search cannot see would cost the whole limit for
        // nothing, and the switch to a direct connection searches anyway.
        let mut waited_ms = quiet_ms;
        self.link.delay(quiet_ms).await;

        while !self.network.is_present(address).await? {
            if waited_ms >= limit_ms {
                return Err(LoadError::DeviceGoneAfterRestart { address });
            }

            self.link.delay(RESTART_PING_INTERVAL_MS).await;
            waited_ms += RESTART_PING_INTERVAL_MS;
        }

        Ok(())
    }
}
