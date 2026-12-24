//! Adding a device from the project's product packages.

use std::collections::BTreeMap;

use zweidraehte_commissioning::ProjectProduct;
use zweidraehte_download::profile::is_coupler_mask;
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::archive::{PackageCatalogIndex, PackageCatalogLeaf, PackageCatalogSelector, PackageStore};
use zweidraehte_project::{
    CouplerRoutingPolicy, DataSecureMode, Labels, Medium, ProductReference, ProjectDeviceDraft, ProjectDeviceId,
    ProjectPackageId, SegmentDraft, SegmentRef, SpaceId,
};
use zweidraehte_proto::address::IndividualAddress;

use crate::project::ProjectEditor;
use crate::{Error, Result};

/// Where a new device goes beyond the line its address names.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CatalogPlacement {
    /// The device is the coupler of this new segment.
    NewSegment { area: u8, line: u8, draft: SegmentDraft },
    /// The device goes onto this existing sub-segment.
    Segment(SegmentRef),
}

/// A product of the project's packages that a device can be made of: it is
/// known to load, which its entry in the catalogue does not promise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogProduct {
    leaf: PackageCatalogLeaf,
}

impl CatalogProduct {
    /// Read the product `selector` names from `packages`. That takes as long as
    /// opening a device of it, so a window does it on another thread.
    pub fn read(packages: &PackageStore, selector: &PackageCatalogSelector) -> Result<Self> {
        let leaf = packages.resolve_catalog_item(selector)?;
        if !leaf.instantiable {
            return Err(Error::NotInstantiable {
                item: leaf.selector.catalog_item_id.clone(),
                registration: leaf.effective_registration.status.to_string(),
            });
        }

        ProjectProduct::load(packages, selector)?;

        Ok(Self { leaf })
    }

    pub fn leaf(&self) -> &PackageCatalogLeaf {
        &self.leaf
    }
}

/// A device to add, with the default settings of its product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDevice {
    pub product: CatalogProduct,
    pub id: ProjectDeviceId,
    pub labels: Labels,
    /// The space it is in.
    pub location: Option<SpaceId>,
    pub address: IndividualAddress,
    /// `None` for the main segment of the line.
    pub placement: Option<CatalogPlacement>,
}

/// What a product's hardware calls `medium`.
fn medium_type(medium: Medium) -> &'static str {
    match medium {
        Medium::Tp1 => "MT-0",
        Medium::Pl110 => "MT-1",
        Medium::Rf => "MT-2",
        Medium::Ip => "MT-5",
    }
}

/// The media that the product's hardware declares. For a coupler that is the
/// medium of the line it belongs to, not the one on its other side.
pub fn media(leaf: &PackageCatalogLeaf) -> Vec<Medium> {
    let declares =
        |medium: &Medium| leaf.medium_types.split_whitespace().any(|declared| declared == medium_type(*medium));

    [Medium::Tp1, Medium::Pl110, Medium::Rf, Medium::Ip].into_iter().filter(declares).collect()
}

/// Whether the product is a line, backbone, segment or media coupler, by the
/// mask of its application program.
pub fn is_coupler(leaf: &PackageCatalogLeaf) -> bool {
    let digits = leaf.mask_version.as_deref().and_then(|mask| mask.strip_prefix("MV-"));
    // What follows the four digits tells variants of one mask apart.
    let descriptor = digits.and_then(|digits| u16::from_str_radix(digits.get(..4)?, 16).ok());

    descriptor.is_some_and(is_coupler_mask)
}

/// Whether the product's hardware declares `medium`.
pub(crate) fn check_medium(leaf: &PackageCatalogLeaf, medium: Medium) -> Result<()> {
    if media(leaf).contains(&medium) {
        return Ok(());
    }

    Err(Error::MediumMismatch {
        item: leaf.selector.catalog_item_id.clone(),
        declared: leaf.medium_types.clone(),
        medium,
        required: medium_type(medium),
    })
}

/// Name the catalogue's manufacturers from `master_data` alone.
///
/// Master Data the operator selected is authoritative for the session. An
/// ID it does not know loses its name, so that the catalogue falls back to
/// the ID instead of mixing two generations of the manufacturer list.
pub fn override_manufacturer_names(catalog: &mut PackageCatalogIndex, master_data: &MasterData) {
    for manufacturer in &mut catalog.manufacturers {
        manufacturer.name = master_data.manufacturer_name(&manufacturer.id).map(str::to_owned);
        manufacturer.name_source_schema_version = manufacturer.name.as_ref().and_then(|_| master_data.schema_version());
        manufacturer.name_source_version =
            manufacturer.name.as_ref().and_then(|_| master_data.document_version().parse::<u64>().ok());
    }
}

impl ProjectEditor {
    /// Add a device from the project's packages, as one edit. The device is
    /// not opened. If the result has a problem that stops a download and that
    /// the project did not have before, nothing changes.
    pub fn add_device(&mut self, device: NewDevice) -> Result<()> {
        let NewDevice { product: CatalogProduct { leaf }, id, labels, location, address, placement } = device;
        let project = self.project();

        if project.devices.contains_key(&id) {
            return Err(Error::DeviceExists(id));
        }

        let line = project
            .line_topology(address.area(), address.line())
            .ok_or_else(|| Error::UnknownLine(address.area(), address.line()))?;

        let medium = match &placement {
            Some(CatalogPlacement::NewSegment { draft, .. }) => draft.medium,
            Some(CatalogPlacement::Segment(at)) => {
                project.segment(*at).map(|segment| segment.medium).ok_or(Error::UnknownSegment(*at))?
            }
            None => line.medium,
        };

        check_medium(&leaf, medium)?;

        let mut draft = ProjectDeviceDraft {
            id: id.clone(),
            labels,
            location,
            active: true,
            product: ProductReference::Package {
                package: ProjectPackageId::from_bytes(*leaf.selector.package.as_bytes()),
                catalog_item: leaf.selector.catalog_item_id,
            },
            address,
            medium: line.medium,
            domain: line.domain,
            ip_line: line.ip,
            ip: None,
            // A coupler at device address 0 filters until its settings say
            // otherwise; the project requires a policy there.
            routing: (address.device() == 0).then_some(CouplerRoutingPolicy::Filter),
            serial: None,
            max_apdu: None,
            data_secure: DataSecureMode::Disabled,
            rf: Default::default(),
            parameters: Vec::new(),
            inactive_parameters: Vec::new(),
            inactive_objects: BTreeMap::new(),
            objects: BTreeMap::new(),
            details: Default::default(),
            nets: BTreeMap::new(),
        };

        let source = match &placement {
            Some(CatalogPlacement::NewSegment { area, line, draft: segment }) => {
                draft.medium = segment.medium;
                draft.domain = segment.domain;
                draft.ip_line = None;
                draft.routing = None;

                project.render_segment_add(*area, *line, segment, &draft)?
            }
            Some(CatalogPlacement::Segment(at)) => {
                // Onto the line first, then onto its segment.
                let added = project.reparse(project.render_device_add(&draft)?)?;

                added.render_device_move(&id, address, at.segment)?
            }
            None => project.render_device_add(&draft)?,
        };

        let next = project.reparse(source)?;
        self.check_for_new_problems(&next)?;

        self.commit_topology(format!("Added {id}"), next)
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::MasterData;
    use zweidraehte_ets_files::archive::{PackageCatalogIndex, PackageCatalogManufacturer};

    use super::override_manufacturer_names;

    #[test]
    fn explicit_master_data_replaces_store_names_and_clears_unknown_ids() {
        let mut catalog = PackageCatalogIndex {
            manufacturers: vec![
                PackageCatalogManufacturer {
                    id: "M-0083".into(),
                    name: Some("Stale MDT name".into()),
                    name_source_schema_version: Some(20),
                    name_source_version: Some(1),
                    sections: Vec::new(),
                },
                PackageCatalogManufacturer {
                    id: "M-FFFF".into(),
                    name: Some("Stale unknown name".into()),
                    name_source_schema_version: Some(20),
                    name_source_version: Some(1),
                    sections: Vec::new(),
                },
            ],
        };
        let master: MasterData = r#"<KNX xmlns="http://knx.org/xml/project/23">
  <MasterData Id="MD-1" Version="278">
    <Manufacturers>
      <Manufacturer Id="M-0083" Name="MDT technologies" KnxManufacturerId="131" />
    </Manufacturers>
  </MasterData>
</KNX>"#
            .parse()
            .expect("explicit Master Data parses");

        override_manufacturer_names(&mut catalog, &master);

        assert_eq!(catalog.manufacturers[0].name.as_deref(), Some("MDT technologies"));
        assert_eq!(catalog.manufacturers[0].name_source_schema_version, Some(23));
        assert_eq!(catalog.manufacturers[0].name_source_version, Some(278));
        assert_eq!(catalog.manufacturers[1].name, None);
        assert_eq!(catalog.manufacturers[1].name_source_schema_version, None);
        assert_eq!(catalog.manufacturers[1].name_source_version, None);
    }
}
