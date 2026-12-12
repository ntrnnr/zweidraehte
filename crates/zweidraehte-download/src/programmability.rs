//! Products whose download the builder refuses before any image work.
//!
//! This is the single list of reasons a product cannot be programmed. A
//! product either targets a mask that downloads nothing, depends on software
//! beyond its XML (manufacturer plug-ins,
//! external tools, a mask that is only programmed through a system plug-in),
//! or its authored data is defective and cannot be downloaded as authored. Every reason has a stable identifier, so callers
//! report and classify a refusal without parsing its message.
//!
//! Refusals cover application downloads only. Address assignment, medium
//! configuration and unloads never read the data that a refusal is about.
//!
//! [`Programmability`] settles a product once, when its
//! [`crate::provider::Device`] is made; [`crate::build`] then refuses each
//! download it applies to.

use crate::DownloadOptions;
use crate::profile::ManagementModel;
use zweidraehte_ets_files::product::{ApplicationProgram2Binding, LoadProcedureStyle, ProductData};
use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_ets_files::schema::master_data::MaskVersion;

/// Why a product's download cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Unprogrammable {
    /// The authored mask declares `ManagementModel="None"` (MV-0001 "Dummy",
    /// the cEMI servers MV-0310/MV-1310, the IoT masks MV-6800/MV-6900).
    /// Such masks define no programming configuration; nothing is downloaded.
    NoDownloadTarget,
    /// The application names a download plug-in, UI plug-in or data handler.
    /// Such code can change defaults or download data outside the XML.
    // TODO: a UI-only plug-in may leave the download itself intact; refuse
    // it until a product proves its XML defaults are complete without it.
    ManufacturerPlugin,
    /// The application declares `RequiresExternalSoftware="true"`.
    ExternalSoftware,
    /// Every Master Data variant of the authored mask names a system plug-in
    /// (witness: MV-0300-01000000000000000000), so no plug-in-free download
    /// exists. A mask that keeps one plug-in-free variant stays programmable.
    SystemPlugin,
    /// The product procedure opens with `LdCtrlDisconnect` (witnesses: the
    /// converted MV-0300 USB interfaces M-0001_A-7002-01-E2F3 and
    /// M-00FD_A-C501-10-7FE7-O0001, whose whole procedure is one Disconnect).
    /// The connection controls of such a procedure cannot be normalized,
    /// whatever follows the Disconnect.
    ProcedureStartsWithDisconnect,
    /// A BimM112 (System 7) application has no association table segment,
    /// yet the download writes group communication (witness:
    /// M-0009_A-208A-13-F1AA). The association table would lie at the
    /// nominal address 0, which no image segment covers.
    MissingAssociationTable,
    /// The product names a second application program whose content was
    /// not loaded with it. The load procedure of a two-program product is
    /// another one than a one-program product's, and its second program
    /// fills part of it, so the download cannot be built from the first
    /// program alone.
    SecondApplicationMissing,
    /// The product's hardware has no individual address
    /// (`HasIndividualAddress="false"`: a passive power supply, a choke).
    /// Nothing on the bus answers for it, so no task reaches it, whatever
    /// address a project gives it.
    NoIndividualAddress,
}

impl Unprogrammable {
    /// Stable identifier for reports and classification.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NoDownloadTarget => "no_download_target",
            Self::ManufacturerPlugin => "manufacturer_plugin",
            Self::ExternalSoftware => "external_software",
            Self::SystemPlugin => "system_plugin",
            Self::ProcedureStartsWithDisconnect => "procedure_starts_with_disconnect",
            Self::MissingAssociationTable => "missing_association_table",
            Self::SecondApplicationMissing => "second_application_missing",
            Self::NoIndividualAddress => "no_individual_address",
        }
    }

    /// A dependency needs software this builder cannot run.
    pub const fn is_dependency(self) -> bool {
        matches!(self, Self::ManufacturerPlugin | Self::ExternalSoftware | Self::SystemPlugin)
    }

    /// Complete product data that still cannot be downloaded: the defect is
    /// in the product. Every other refusal has no download by design.
    pub const fn is_product_defect(self) -> bool {
        matches!(self, Self::ProcedureStartsWithDisconnect | Self::MissingAssociationTable)
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::NoDownloadTarget => "the mask has no management model, so nothing is downloaded",
            Self::ManufacturerPlugin => "the application depends on a manufacturer plug-in",
            Self::ExternalSoftware => "the application requires external software",
            Self::SystemPlugin => "every variant of the mask requires a system plug-in",
            Self::ProcedureStartsWithDisconnect => "the product load procedure starts with a disconnect",
            Self::MissingAssociationTable => {
                "the System 7 application has no association table for its group communication"
            }
            Self::SecondApplicationMissing => "the product's second application program was not loaded with it",
            Self::NoIndividualAddress => "the product's hardware has no individual address",
        }
    }
}

impl std::fmt::Display for Unprogrammable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} ({})", self.description(), self.id())
    }
}

/// The reason no product of `mask` can be programmed, from the mask alone.
///
/// Callers that plan many products use this to settle whole masks before
/// loading any application.
pub fn mask_unprogrammable(mask: &MaskVersion) -> Option<Unprogrammable> {
    if mask.management_model == ManagementModel::None.as_str() {
        return Some(Unprogrammable::NoDownloadTarget);
    }

    if !mask.hawk_configs.is_empty() && mask.hawk_configs.iter().all(|variant| variant.ets3_system_plugin.is_some()) {
        return Some(Unprogrammable::SystemPlugin);
    }

    None
}

/// Product and mask restrictions on device access or download construction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Programmability {
    /// Whether the product's hardware has no individual address. Hardware
    /// nobody said anything about (a product bound to no hardware relation)
    /// is taken to have one, as nearly all hardware does.
    unaddressable: bool,
    /// The primary application's refusals.
    first: Refusals,
    /// The secondary application's (a PEI program), which apply only to a
    /// download that includes it.
    second: Refusals,
}

/// The refusals of one application.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Refusals {
    /// Refuses every application download.
    download: Option<Unprogrammable>,
    /// Refuses only downloads that write group communication.
    group_communication: Option<Unprogrammable>,
}

impl Refusals {
    fn of(product: &ProductData, mask: Option<&MaskVersion>) -> Self {
        let download = download_refusal(product, mask);

        // The failure is in building the group tables, so a download that
        // leaves group communication untouched is unaffected.
        // TODO: partial downloads without group communication are inferred
        // from that cause, not observed; confirm once partial downloads are
        // tested.
        let group_communication = (mask.is_some_and(crate::profile::mask_requires_association_segment)
            && product.association_table_segment().is_none())
        .then_some(Unprogrammable::MissingAssociationTable);

        Self { download, group_communication }
    }

    fn refusal(self, writes_group_communication: bool) -> Option<Unprogrammable> {
        self.download.or(self.group_communication.filter(|_| writes_group_communication))
    }
}

impl Programmability {
    /// Settle `product`, whose authored mask is `mask` in Master Data, with
    /// its secondary application when it binds one. The mask-level rules are
    /// skipped when the caller has none. A mask without a download comes
    /// first, then dependencies, then product defects, so a plug-in
    /// product is always classified by its plug-in.
    pub fn of(product: &ProductData, mask: Option<&MaskVersion>) -> Self {
        // A secondary application shares the primary's mask and carries no
        // communication objects, so only its own download refusals matter;
        // its group-communication rule never fires.
        let second = product.secondary_application().map(|second| Refusals::of(second, mask)).unwrap_or_default();
        let mut first = Refusals::of(product, mask);

        // A second program that is named but not there refuses every
        // download, whichever programs it includes: the procedure is chosen
        // by whether the product has one.
        let named = matches!(product.application_program_2(), ApplicationProgram2Binding::Present { .. });

        if named && product.secondary_application().is_none() {
            first.download = first.download.or(Some(Unprogrammable::SecondApplicationMissing));
        }

        Self { unaddressable: product.hardware_has_individual_address() == Some(false), first, second }
    }

    /// Reason the product cannot be reached for any device task, including read-only
    /// tasks.
    ///
    /// Every task checks this before it touches the bus. Sending to the
    /// address a project happens to give such a device would reach
    /// whatever else answers there.
    pub fn unreachable(self) -> Option<Unprogrammable> {
        self.unaddressable.then_some(Unprogrammable::NoIndividualAddress)
    }

    /// The first reason a download with `options` cannot be built.
    pub fn refusal(self, options: DownloadOptions) -> Option<Unprogrammable> {
        // A device nothing reaches has no download of any kind, the
        // address alone included.
        if let Some(reason) = self.unreachable() {
            return Some(reason);
        }

        // Only an application download reads the data that the refusals are
        // about. The IP configuration bit belongs to the medium
        // configuration, which reads none of it.
        if !options.intersects(DownloadOptions::APPLICATION.without(DownloadOptions::IP_CONFIGURATION)) {
            return None;
        }

        let writes_group_communication =
            options.intersects(DownloadOptions::GROUP_COMMUNICATION | DownloadOptions::FULL_APPLICATION);

        self.first.refusal(writes_group_communication).or_else(|| {
            options.contains(DownloadOptions::SECOND_APPLICATION).then(|| self.second.refusal(false)).flatten()
        })
    }
}

/// The first reason the product's download with `options` cannot be built;
/// see [`Programmability::of`].
pub fn unprogrammable(
    product: &ProductData,
    mask: Option<&MaskVersion>,
    options: DownloadOptions,
) -> Option<Unprogrammable> {
    Programmability::of(product, mask).refusal(options)
}

/// The reasons that refuse every application download of `product`.
fn download_refusal(product: &ProductData, mask: Option<&MaskVersion>) -> Option<Unprogrammable> {
    let mask_reason = mask.and_then(mask_unprogrammable);
    if mask_reason == Some(Unprogrammable::NoDownloadTarget) {
        return mask_reason;
    }

    // Plug-in declarations live in `<Static><Extension>` and are read raw:
    // an absent `RequiresExternalSoftware` is no dependency.
    let extension = product.programming_options().extension();
    if extension.is_some_and(|extension| {
        extension.ets_download_plugin.is_some()
            || extension.ets_ui_plugin.is_some()
            || extension.ets_data_handler.is_some()
    }) {
        return Some(Unprogrammable::ManufacturerPlugin);
    }

    if extension.is_some_and(|extension| extension.requires_external_software == Some(true)) {
        return Some(Unprogrammable::ExternalSoftware);
    }

    if mask_reason == Some(Unprogrammable::SystemPlugin) {
        return mask_reason;
    }

    // Only a product procedure reaches the device as authored. Merged and
    // default procedures open with the mask's own controls, so a product
    // fragment's first control is never the procedure's first control.
    // The product procedure is the one without a merge identifier.
    if product.load_procedure_style() == LoadProcedureStyle::Product
        && product
            .load_procedures()
            .iter()
            .find(|procedure| procedure.merge_id.is_none())
            .is_some_and(|procedure| matches!(procedure.controls.first(), Some(LoadControl::LdCtrlDisconnect(_))))
    {
        return Some(Unprogrammable::ProcedureStartsWithDisconnect);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_ets_files::MasterData;
    use zweidraehte_ets_files::product::fixtures::SYSTEM7_MTXML;

    const FULL: DownloadOptions = DownloadOptions::APPLICATION;

    fn master_data() -> MasterData {
        r#"<KNX xmlns="http://knx.org/xml/project/23">
  <MasterData Id="MD-1" Version="1"><MaskVersions>
    <MaskVersion Id="MV-0705" MaskVersion="1797" Name="System 7" ManagementModel="BimM112">
      <HawkConfigurationData />
    </MaskVersion>
    <MaskVersion Id="MV-0300" MaskVersion="768" Name="System 300" ManagementModel="PropertyBased">
      <HawkConfigurationData />
      <HawkConfigurationData Ets3SystemPlugin="{2C37063B-67BC-4CAD-9BCA-3BF516DA7995}" />
    </MaskVersion>
    <MaskVersion Id="MV-0001" MaskVersion="1" Name="Dummy" ManagementModel="None" />
    <MaskVersion Id="MV-1900" MaskVersion="6400" Name="7.1 PL" ManagementModel="BimM112">
      <HawkConfigurationData />
    </MaskVersion>
    <MaskVersion Id="MV-0300-01000000000000000000" MaskVersion="768" Name="System 300" ManagementModel="PropertyBased">
      <HawkConfigurationData Ets3SystemPlugin="{2C37063B-67BC-4CAD-9BCA-3BF516DA7995}" />
    </MaskVersion>
  </MaskVersions></MasterData>
</KNX>"#
            .parse()
            .expect("masks parse")
    }

    fn product(xml: &str) -> ProductData {
        ProductData::from_mtxml_str(xml).expect("fixture parses")
    }

    #[test]
    fn a_second_application_refuses_only_downloads_that_include_it() {
        let plugin = Refusals { download: Some(Unprogrammable::ManufacturerPlugin), group_communication: None };
        let programmability = Programmability { first: Refusals::default(), second: plugin, ..Default::default() };
        assert_eq!(programmability.refusal(FULL), Some(Unprogrammable::ManufacturerPlugin));
        assert_eq!(programmability.refusal(FULL.without(DownloadOptions::SECOND_APPLICATION)), None);
        assert_eq!(programmability.refusal(DownloadOptions::PARAMETERS), None);

        // The primary's refusal wins.
        let external = Refusals { download: Some(Unprogrammable::ExternalSoftware), group_communication: None };
        let programmability = Programmability { first: external, second: plugin, ..Default::default() };
        assert_eq!(programmability.refusal(FULL), Some(Unprogrammable::ExternalSoftware));
    }

    #[test]
    fn a_second_application_named_but_not_loaded_refuses_every_application_download() {
        use zweidraehte_ets_files::product::ApplicationProgramRelationIdentity;

        let master = master_data();
        let mask = master.get_mask_version("MV-0705");

        let first = product(SYSTEM7_MTXML);
        let relation = ApplicationProgramRelationIdentity {
            catalog_product_id: None,
            catalog_item_id: None,
            hardware_id: "M-00FA_H-1".to_owned(),
            hardware2program_id: "M-00FA_H-1_HP-1".to_owned(),
            application_program_id: first.id().to_owned(),
        };

        // A relation that says there is no second program changes nothing.
        let absent = first
            .clone()
            .bind_application_program_2(ApplicationProgram2Binding::Absent { relation: relation.clone() })
            .expect("the relation is the product's");

        assert_eq!(unprogrammable(&absent, mask, FULL), None);

        // One that names a program nobody loaded leaves the product without
        // the half of its procedure that program fills.
        let named = first
            .bind_application_program_2(ApplicationProgram2Binding::Present {
                relation,
                application_program_id: "M-00FA_A-0307-01-0000".to_owned(),
            })
            .expect("the relation is the product's");

        assert_eq!(unprogrammable(&named, mask, FULL), Some(Unprogrammable::SecondApplicationMissing));
        assert_eq!(
            unprogrammable(&named, mask, DownloadOptions::PARAMETERS),
            Some(Unprogrammable::SecondApplicationMissing)
        );
        assert_eq!(unprogrammable(&named, mask, DownloadOptions::individual_address()), None);
    }

    #[test]
    fn a_complete_system7_product_is_programmable() {
        let master = master_data();
        assert_eq!(unprogrammable(&product(SYSTEM7_MTXML), master.get_mask_version("MV-0705"), FULL), None);
    }

    #[test]
    fn plug_in_declarations_refuse_the_download() {
        let master = master_data();
        let mask = master.get_mask_version("MV-0705");

        for (extension, expected) in [
            (r#"<Extension EtsDownloadPlugin="vendor.download" />"#, Unprogrammable::ManufacturerPlugin),
            (r#"<Extension EtsUiPlugin="vendor.ui" />"#, Unprogrammable::ManufacturerPlugin),
            (r#"<Extension EtsDataHandler="vendor.data" />"#, Unprogrammable::ManufacturerPlugin),
            (r#"<Extension RequiresExternalSoftware="true" />"#, Unprogrammable::ExternalSoftware),
        ] {
            let xml = SYSTEM7_MTXML.replacen("<LoadProcedures>", &format!("{extension}<LoadProcedures>"), 1);
            assert_eq!(unprogrammable(&product(&xml), mask, FULL), Some(expected), "{extension}");
        }
    }

    #[test]
    fn only_a_mask_without_a_plug_in_free_variant_is_refused() {
        let master = master_data();
        let product = product(SYSTEM7_MTXML);

        assert_eq!(unprogrammable(&product, master.get_mask_version("MV-0300"), FULL), None);
        assert_eq!(
            unprogrammable(&product, master.get_mask_version("MV-0300-01000000000000000000"), FULL),
            Some(Unprogrammable::SystemPlugin)
        );
    }

    #[test]
    fn a_mask_without_a_management_model_downloads_nothing() {
        let master = master_data();
        let dummy = master.get_mask_version("MV-0001").expect("dummy mask");
        assert_eq!(mask_unprogrammable(dummy), Some(Unprogrammable::NoDownloadTarget));

        // The mask decides before any product declaration is read.
        let plugin = SYSTEM7_MTXML.replacen(
            "<LoadProcedures>",
            r#"<Extension EtsDownloadPlugin="vendor.download" /><LoadProcedures>"#,
            1,
        );

        assert_eq!(unprogrammable(&product(&plugin), Some(dummy), FULL), Some(Unprogrammable::NoDownloadTarget));
        assert_eq!(mask_unprogrammable(master.get_mask_version("MV-0705").expect("System 7")), None);
    }

    #[test]
    fn a_product_procedure_opening_with_a_disconnect_is_refused() {
        let master = master_data();
        let mask = master.get_mask_version("MV-0705");

        let opening = SYSTEM7_MTXML.replacen("<LdCtrlConnect />", "<LdCtrlDisconnect />", 1);
        assert_eq!(unprogrammable(&product(&opening), mask, FULL), Some(Unprogrammable::ProcedureStartsWithDisconnect));

        // A trailing Disconnect is the ordinary shape.
        assert_eq!(unprogrammable(&product(SYSTEM7_MTXML), mask, FULL), None);

        // A merged fragment opens after the mask's own controls.
        let merged =
            opening.replacen(r#"LoadProcedureStyle="ProductProcedure""#, r#"LoadProcedureStyle="MergedProcedure""#, 1);

        assert_eq!(unprogrammable(&product(&merged), mask, FULL), None);
    }

    #[test]
    fn a_system7_download_without_an_association_table_is_refused_only_for_group_communication() {
        let master = master_data();
        let without = SYSTEM7_MTXML.replacen(
            r#"<AssociationTable CodeSegment="M-00FA_A-0306-02-0000_AS-4100" Offset="0" MaxEntries="7" />"#,
            "",
            1,
        );
        let product = product(&without);

        let mask = master.get_mask_version("MV-0705");

        assert_eq!(unprogrammable(&product, mask, FULL), Some(Unprogrammable::MissingAssociationTable));
        assert_eq!(unprogrammable(&product, mask, DownloadOptions::PARAMETERS), None);

        // Other management models place their tables differently.
        assert_eq!(unprogrammable(&product, master.get_mask_version("MV-0300"), FULL), None);

        // The media coupler that is managed like a System 7 device is
        // refused like one.
        assert_eq!(
            unprogrammable(&product, master.get_mask_version("MV-1900"), FULL),
            Some(Unprogrammable::MissingAssociationTable)
        );
    }

    #[test]
    fn hardware_without_an_individual_address_is_reached_by_no_task() {
        let master = master_data();
        let mask = master.get_mask_version("MV-0705");

        let addressed = product(SYSTEM7_MTXML).bind_hardware_individual_address(true);
        assert_eq!(Programmability::of(&addressed, mask).unreachable(), None);

        // Hardware nobody said anything about is taken to have an address.
        assert_eq!(Programmability::of(&product(SYSTEM7_MTXML), mask).unreachable(), None);

        let passive = Programmability::of(&product(SYSTEM7_MTXML).bind_hardware_individual_address(false), mask);
        assert_eq!(passive.unreachable(), Some(Unprogrammable::NoIndividualAddress));

        // No download is built for it either, the address alone included.
        for options in [FULL, DownloadOptions::PARAMETERS, DownloadOptions::INDIVIDUAL_ADDRESS] {
            assert_eq!(passive.refusal(options), Some(Unprogrammable::NoIndividualAddress), "{options}");
        }
    }

    #[test]
    fn loads_without_an_application_download_are_never_refused() {
        let master = master_data();
        let opening = SYSTEM7_MTXML.replacen("<LdCtrlConnect />", "<LdCtrlDisconnect />", 1);
        let product = product(&opening);

        for options in [DownloadOptions::INDIVIDUAL_ADDRESS, DownloadOptions::MEDIUM_CONFIGURATION] {
            assert_eq!(unprogrammable(&product, master.get_mask_version("MV-0705"), options), None, "{options}");
        }
    }
}
