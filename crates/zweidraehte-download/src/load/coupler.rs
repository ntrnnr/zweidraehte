//! Coupler type verification.
//!
//! A secure-capable coupler that the project places as a line coupler or
//! as a segment coupler must run as one. Before the download's own connection, the coupler type is
//! read connectionlessly from the router object; a device running as
//! another type is reset to its factory state, keeping its address, and
//! everything it held is downloaded again.
//!
//! The check is advisory: a device that cannot answer it, or refuses the
//! reset, is downloaded as it is.

use super::link::DeviceLink;
use super::network::device_domains;
use crate::access::{Credential, DeviceManagement, ObjectSelector, ToolAccess};
use crate::interp::{PropertyTypes, Session, Target};
use crate::path::{Domain, Medium};

/// The router object and its coupler type property.
const ROUTER: u16 = 6;
const COUPLER_TYPE: u16 = 59;
/// The coupler types of a line coupler and a segment coupler.
const LINE_COUPLER: u8 = 1;
const SEGMENT_COUPLER: u8 = 2;
/// Factory reset keeping the individual address.
const FACTORY_RESET_KEEP_ADDRESS: u8 = 7;

impl<D: ToolAccess> DeviceLink<'_, D> {
    /// Make a coupler run as the coupler type the project configures; `true`
    /// when the device ran as another type and was reset.
    pub(super) async fn verify_coupler_type(&mut self, credential: &Credential) -> bool {
        let request = self.request();
        let device = self;

        // Only couplers can be reset into another type, and only secure-capable
        // products offer the reset. A coupler at a line's address zero keeps
        // the type it has.
        let configured = request.device;

        let Some(application) = configured.applications.first() else { return false };

        if !application.options.is_secure_enabled().value || configured.individual_address.device() == 0 {
            return false;
        }

        // The router object is found as a download finds it on the product's
        // mask.
        let Ok(profile) = crate::build::device_profile(request.master_data, &application.mask_version, configured)
        else {
            return false;
        };

        // A coupler is told by its mask, as the build tells one, and not by a
        // group filter: only a coupler at a line's address zero has a filter,
        // and that one is never checked.
        if !profile.is_coupler() {
            return false;
        }

        // A coupler that serves no sub-segment is a line coupler where both of
        // its sides are twisted pair. One with another medium on either side
        // (an open-medium line, or the KNX/IP side of a KNXnet/IP router) has
        // no such type to run as and keeps what it holds.
        let expected = if configured.topology.segment_coupler.is_some() {
            SEGMENT_COUPLER
        } else {
            let domains = device_domains(configured, Some(&profile));

            let twisted_pair = |domain: &Domain| domain.medium == Medium::Tp1;

            if !twisted_pair(&domains.domain) || !domains.second.as_ref().is_none_or(twisted_pair) {
                return false;
            }

            LINE_COUPLER
        };

        let Ok(facts) = device.connect(!request.authorizes(), credential).await else {
            let _ = device.disconnect().await;

            return false;
        };

        if credential.is_secure() && device.synchronize().await.is_err() {
            let _ = device.disconnect().await;

            return false;
        }

        if request.authorizes() {
            let quirks = configured.product_quirks();
            if crate::interp::authorize_connection(device, &profile, request.access_key, &quirks).await.is_err() {
                let _ = device.disconnect().await;

                return false;
            }
        }

        let mut session = Session::new(credential.clone());
        session.connected(facts);

        // The object is always located and read by index, even where the mask
        // offers type-addressed services.
        let property_types = std::sync::Arc::new(PropertyTypes::default());
        let mut target = Target::new(device, profile, property_types, session);

        let running = match target.locate_object(ROUTER, 0).await {
            Ok(index) => target.device.read_property(ObjectSelector::Index(index), COUPLER_TYPE, 1, 1, 1).await,
            Err(error) => Err(error),
        };

        let mismatch = matches!(running, Ok(ref running) if running.first() != Some(&expected));

        // Only a reset that happened erased the device. Where the device
        // refuses it, it still holds what it held, so the download goes on
        // as it was asked for, as the module documentation says.
        let reset = if mismatch {
            match device.master_reset(FACTORY_RESET_KEEP_ADDRESS, 0).await {
                Ok(seconds) => {
                    // Wait out the restart it announces, twice over, before
                    // the download connects again.
                    device.delay(u32::from(seconds) * 2 * 1000).await;
                    true
                }
                Err(_) => false,
            }
        } else {
            false
        };

        let _ = device.disconnect().await;
        reset
    }
}
