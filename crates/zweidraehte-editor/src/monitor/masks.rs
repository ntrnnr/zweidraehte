//! What is known of the masks of devices, for those that no project describes.

use std::fmt;
use std::sync::Arc;

use zweidraehte_download::profile::DeviceProfile;
use zweidraehte_ets_files::MasterData;

use crate::Session;

/// The Master Data that says for each mask where a device has what.
///
/// It comes with the products of a project, so there is none before one was
/// open. It is kept after that.
#[derive(Clone)]
pub struct Masks(Arc<MasterData>);

impl Masks {
    /// The profile of `mask_version`. `None` if the Master Data does not have
    /// it.
    pub fn profile(&self, mask_version: u16) -> Option<DeviceProfile> {
        let mask = format!("MV-{mask_version:04X}");
        let profile = DeviceProfile::from_master_data(&self.0, &mask, 0, Vec::new());

        profile.inspect_err(|error| log::debug!("No profile for a device: {error}")).ok()
    }
}

impl From<Arc<MasterData>> for Masks {
    fn from(master_data: Arc<MasterData>) -> Self {
        Self(master_data)
    }
}

/// Two are the same if they are of one document in memory. It is far too long
/// to be compared.
impl PartialEq for Masks {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Masks {}

impl fmt::Debug for Masks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Masks").field(&self.0.document_version()).finish()
    }
}

impl Session {
    /// The latest Master Data among those that the open products came with.
    pub fn masks(&self) -> Option<Masks> {
        let documents = self.editor().open_devices().map(|(_, product)| &product.view().master_data);
        // Not all of them are numbers.
        let latest = documents.max_by_key(|document| document.document_version().parse::<u64>().ok())?;

        Some(Masks(Arc::clone(latest)))
    }
}
