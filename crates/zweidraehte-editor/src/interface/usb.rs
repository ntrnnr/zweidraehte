//! What the USB interfaces of this machine are. A search only finds the model
//! of each. Its address and serial number, by which a project knows it, take a
//! question to the interface itself.
//!
//! The system lets several programs open one interface, and each gets the
//! answers to the others' requests. So one that is in use is left alone, and
//! asked once it is free again: whoever used it may have changed its address.
//!
//! ```text
//! plugged in ── in use? ──┬─ yes ── leave it, forget what it said
//!                         └─ no ─── ask once ── remember until unplugged
//! ```

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::timeout;
use zweidraehte_client::{
    FoundInterface, InterfaceAccess, UsbIdentification, UsbIdentity, identify_usb, is_usb_in_use,
};

/// The list of interfaces and an operation that starts can want to ask the same
/// interface at the same time. To each, it would be in use by the other.
static ASKING: Mutex<()> = Mutex::const_new(());

/// How long an interface has for all of its answers.
const WAIT: Duration = Duration::from_secs(5);

/// The answers so far, by the paths of the interfaces. `None` is for one that
/// did not give any, and is not asked again.
#[derive(Default)]
pub(crate) struct UsbIdentities {
    known: BTreeMap<String, Option<UsbIdentity>>,
}

impl UsbIdentities {
    /// Add to the USB interfaces among `found` what they say about themselves.
    pub async fn complete(&mut self, found: &mut [FoundInterface], how: UsbIdentification) {
        let _asking = ASKING.lock().await;
        let identify = async |path: &str| timeout(WAIT, identify_usb(path, how)).await.ok()?.ok();

        self.complete_with(found, is_usb_in_use, identify).await;
    }

    async fn complete_with(
        &mut self,
        found: &mut [FoundInterface],
        is_in_use: impl Fn(&str) -> bool,
        identify: impl AsyncFn(&str) -> Option<UsbIdentity>,
    ) {
        let mut present = BTreeMap::new();

        for interface in found {
            let InterfaceAccess::Usb { path, .. } = &interface.access else { continue };
            if is_in_use(path) {
                continue;
            }

            let identity = match self.known.remove(path) {
                Some(known) => known,
                None => identify(path).await,
            };
            present.insert(path.clone(), identity.clone());

            if let Some(identity) = identity {
                interface.individual_address = identity.individual_address;
                interface.serial_number = identity.serial_number;
                interface.medium = identity.medium;
            }
        }

        self.known = present;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use zweidraehte_client::IndividualAddress;

    use super::*;

    fn stick(path: &str) -> FoundInterface {
        FoundInterface::new("Stick", InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: path.into() })
    }

    #[tokio::test]
    async fn an_interface_is_asked_once_and_never_while_it_is_in_use() {
        let asked = RefCell::new(Vec::new());
        let in_use = Cell::new(false);
        let mut identities = UsbIdentities::default();

        let mut search = async |paths: &[&str]| {
            let mut found: Vec<_> = paths.iter().map(|path| stick(path)).collect();
            let identify = async |path: &str| {
                asked.borrow_mut().push(path.to_owned());
                let mut identity = UsbIdentity::default();
                identity.individual_address = Some(IndividualAddress::new(1, 1, 250));
                identity.serial_number = Some([0x00, 0xC5, 0, 0, 0, 9]);

                (path != "mute").then_some(identity)
            };
            identities.complete_with(&mut found, |path| path == "a" && in_use.get(), identify).await;

            found.iter().map(|found| found.serial_number.is_some()).collect::<Vec<_>>()
        };

        assert_eq!(search(&["a", "mute"]).await, [true, false]);
        assert_eq!(search(&["a", "mute"]).await, [true, false]);
        assert_eq!(asked.take(), ["a", "mute"], "each of them once");

        in_use.set(true);
        assert_eq!(search(&["a", "mute"]).await, [false, false]);
        assert_eq!(asked.take(), Vec::<String>::new());

        // Whoever had it open may have given it another address.
        in_use.set(false);
        assert_eq!(search(&["a"]).await, [true]);
        assert_eq!(search(&["a", "mute"]).await, [true, false]);
        assert_eq!(asked.take(), ["a", "mute"], "one of them was unplugged");
    }
}
