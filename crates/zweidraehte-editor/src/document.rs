//! From a product file to an editable product.
//!
//! A [`ProductDocument`] is one exactly selected product with its pictures
//! and help files. [`ProductDocument::prepare`] binds the Master Data, the
//! language and the settings a project holds for one device, and the result
//! is installed in an editor as a unit: a failure on the way leaves the
//! editor that is open as it was.
//!
//! Loading reads archives and may resolve Master Data, so a front end that
//! must not block does it on another thread; everything here is `Send`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use zweidraehte_commissioning::{parameter_setting, product_configuration};
use zweidraehte_ets_files::archive::{PackageCatalogSelector, PackageDigest, PackageStore, PackageStoreError};
use zweidraehte_ets_files::master_data::MasterDataLoadRequest;
use zweidraehte_ets_files::product::{ProductData, SelectedProduct};
use zweidraehte_ets_files::runtime::configuration::{ParameterSetting, ProductConfiguration, apply_configuration};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::{BaggageIndex, Translations};
use zweidraehte_ets_files::schema::Knx;
use zweidraehte_ets_files::{Device, MasterData};
use zweidraehte_project::{
    AuthoredProject, DataSecureMode, MembershipRole, ObjectFlagOverrides, ProductReference, ProjectDevice,
    ProjectDeviceRf,
};
use zweidraehte_proto::address::GroupAddress;

use crate::{Error, Result};

/// The catalogue entry a project device was added from.
pub fn package_selector(device: &ProjectDevice) -> PackageCatalogSelector {
    let ProductReference::Package { package, catalog_item } = &device.product;

    PackageCatalogSelector {
        package: PackageDigest::from_bytes(*package.as_bytes()),
        catalog_item_id: catalog_item.clone(),
    }
}

/// What a project says about a device that takes the product to interpret.
///
/// Two devices with equal settings look the same in a product editor, so
/// the comparison decides whether an editor has to follow an edit of the
/// project source.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceSettings {
    pub parameters: Vec<ParameterSetting>,
    /// The values of parameters that the others hide.
    pub hidden_parameters: BTreeMap<String, ParameterValue>,
    /// The group addresses of each linked object, the sending one first.
    pub links: BTreeMap<u16, Vec<GroupAddress>>,
    pub flags: BTreeMap<u16, ObjectFlagOverrides>,
    pub data_secure: DataSecureMode,
    /// The RF switches. The acknowledge slots are the project's and no
    /// product editor changes them; they are here to be shown.
    pub rf: ProjectDeviceRf,
}

impl DeviceSettings {
    pub fn from_project(project: &AuthoredProject, device: &ProjectDevice) -> Self {
        let links = device
            .objects
            .values()
            .filter(|object| !object.memberships.is_empty())
            .map(|object| {
                let mut memberships: Vec<_> = object.memberships.iter().collect();
                memberships.sort_by_key(|membership| membership.role != MembershipRole::Primary);

                let addresses = memberships.iter().map(|membership| project.nets[&membership.net].address).collect();
                (object.com_object, addresses)
            })
            .collect();

        // An object without an override is the same as one not mentioned.
        let flags = device
            .objects
            .values()
            .filter(|object| object.flags != ObjectFlagOverrides::default())
            .map(|object| (object.com_object, object.flags))
            .collect();

        Self {
            parameters: product_configuration(device).parameters,
            hidden_parameters: device
                .inactive_parameters
                .iter()
                .map(parameter_setting)
                .map(|setting| (setting.id, setting.value))
                .collect(),
            links,
            flags,
            data_secure: device.data_secure,
            // Where the slots stand in the source says nothing about them.
            rf: ProjectDeviceRf { ack_slots_span: None, ..device.rf.clone() },
        }
    }

    /// `product` as these settings configure it.
    ///
    /// Only the parameters are checked. A link or a flag of an object the
    /// parameters have switched off, or that the product does not have, is
    /// kept and not refused: such a device can still be opened and
    /// corrected here, while the status calculation and a load report it.
    pub(crate) fn configure(
        &self,
        product: &Arc<SelectedProduct>,
        baggage: Option<BaggageIndex>,
        language: Option<&str>,
    ) -> Result<Device> {
        let mut device = Device::from_product(Arc::clone(product), baggage, language);
        apply_configuration(&mut device, &ProductConfiguration {
            parameters: self.parameters.clone(),
            objects: Vec::new(),
        })?;

        for (&object, addresses) in &self.links {
            for &address in addresses {
                device.assign_group_address(object, address);
            }
        }

        Ok(device)
    }
}

/// Exact selected document and product metadata, plus its materialized resources.
///
/// A document cannot be swapped independently of its checked metadata:
/// ```compile_fail,E0616
/// use zweidraehte_editor::ProductDocument;
/// use zweidraehte_ets_files::product::SelectedProduct;
/// fn replace_selection(document: &mut ProductDocument, selected: SelectedProduct) {
///     document.selected = selected;
/// }
/// ```
#[derive(Debug)]
pub struct ProductDocument {
    selected: SelectedProduct,
    baggage: Option<BaggageIndex>,
}

/// A product ready for both editing and preview compilation.
///
/// Construction binds the catalogue, translations and authored settings once.
/// An editor accepts this bundle as a unit, so startup and navigation cannot
/// install a new runtime device while retaining the old product's metadata.
pub struct PreparedProduct {
    pub(crate) device: Device,
    pub(crate) selected: Arc<SelectedProduct>,
    pub(crate) master_data: Arc<MasterData>,
    pub(crate) translations: Translations,
    pub(crate) language: Option<String>,
    pub(crate) settings: DeviceSettings,
}

impl std::fmt::Debug for PreparedProduct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedProduct")
            .field("product", &self.device.program().id)
            .field("language", &self.language)
            .finish_non_exhaustive()
    }
}

impl ProductDocument {
    pub fn new(selected: SelectedProduct, baggage: Option<BaggageIndex>) -> Self {
        Self { selected, baggage }
    }

    /// The product `device` was added from, out of the project's package
    /// store.
    ///
    /// Product, hardware relation and application programs all follow from
    /// the package digest and the CatalogItem the project names; no
    /// independently authored selector is allowed to drift from the package.
    pub fn from_project(project: &AuthoredProject, device: &ProjectDevice) -> Result<Self> {
        let selector = package_selector(device);
        let packages = PackageStore::new(project.package_store_directory().ok_or(Error::NoPackageStore)?);
        let package = packages.open(selector.package)?;
        let leaf = package
            .leaves()
            .find(|leaf| leaf.selector == selector)
            .cloned()
            .ok_or_else(|| PackageStoreError::UnknownCatalogItem(selector.clone()))?;

        let selected = package.load_product(&selector)?;
        let baggage = package
            .materialize_baggages_from_document(&leaf, selected.document())?
            .map(|root| BaggageIndex::from_directory(&root))
            .transpose()?;

        Ok(Self::new(selected, baggage))
    }

    pub fn document(&self) -> &Knx {
        self.selected.document()
    }

    pub fn product(&self) -> &ProductData {
        self.selected.product()
    }

    pub fn baggage(&self) -> Option<&BaggageIndex> {
        self.baggage.as_ref()
    }

    /// Prepare an editor with the settings a project holds for the device,
    /// or the default ones for a product without a project.
    ///
    /// Package Master Data remains authoritative. Otherwise an explicit file
    /// wins over the product's versioned resolver. Missing translations retain
    /// the default language.
    pub fn prepare(
        self,
        settings: DeviceSettings,
        language: Option<&str>,
        master_data: Option<&Path>,
    ) -> Result<PreparedProduct> {
        let Self { selected, baggage } = self;
        let translations = Translations::from_knx(selected.document());

        let master_data = MasterDataLoadRequest::for_product(selected.product(), master_data).load()?;
        let selected = Arc::new(selected.bind_master_data(Arc::clone(&master_data))?);

        // Keep the original text for later language changes; translated text
        // must never become the starting point for a different translation.
        let language = available(&translations, language);
        let device = settings.configure(&selected, baggage, language.as_deref())?;

        Ok(PreparedProduct { device, selected, master_data, translations, language, settings })
    }
}

/// `language` where the product is translated into it, else its default.
pub(crate) fn available(translations: &Translations, language: Option<&str>) -> Option<String> {
    language.filter(|language| translations.languages().contains(language)).map(str::to_owned)
}

impl PreparedProduct {
    /// The product of `device` with the settings `project` holds for it,
    /// in `language` or else the project's.
    pub fn from_project(
        project: &AuthoredProject,
        device: &ProjectDevice,
        language: Option<&str>,
        master_data: Option<&Path>,
    ) -> Result<Self> {
        ProductDocument::from_project(project, device)?.prepare(
            DeviceSettings::from_project(project, device),
            language.or(project.language.as_deref()),
            master_data,
        )
    }

    pub fn master_data(&self) -> &MasterData {
        &self.master_data
    }

    pub fn current_language(&self) -> Option<&str> {
        self.language.as_deref()
    }

    pub fn default_language(&self) -> &str {
        &self.device.program().default_language
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_project::AuthoredProject;
    use zweidraehte_proto::address::GroupAddress;

    use super::DeviceSettings;

    #[test]
    fn project_links_put_primary_first_without_reencoding_addresses() {
        let project = AuthoredProject::parse(r#"
          ga secondary = 0/0/1
          ga primary = 31/7/255
          net secondary : 1.001 { security plain }
          net primary : 1.001 { security plain }
          area 1 bench { line 1 main { medium tp1
            device relay {
              product package:"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" catalog_item "relay"
              address 1.1.1
              object 0 { also on secondary on primary }
            }
          } }
        "#)
        .expect("project with primary written last");

        let settings = DeviceSettings::from_project(&project, &project.devices["relay"]);

        assert_eq!(settings.links[&0], [GroupAddress([255, 255]), GroupAddress([0, 1])]);
        assert!(settings.flags.is_empty());
    }
}
