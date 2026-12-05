//! Building a device image and its load procedure.
//!
//! A build runs sixteen tasks in a fixed order over one [`Context`]. Each task
//! tests the download options first and does nothing when they do not ask
//! for it. Tasks only read the provider records and the device profile; the
//! live device is consulted solely through [`OnlineFacts`], which the
//! caller reads beforehand (or leaves empty for an offline build).
//!
//! ```text
//!  1 compatible mask          9 IP configuration
//!  2 basic load procedure    10 IP security
//!  3 code segments           11 RF configuration
//!  4 fixups                  12 router configuration
//!  5 parameters              13 PL configuration
//!  6 group tables            14 line-coupler slave memory
//!  7 application ID          15 finalize procedure
//!  8 PEI type                16 additional resources, final image
//! ```

mod code;
pub(crate) mod expand;
mod finalize;
pub(crate) mod identity;
mod ip;
mod parameters;
pub(crate) mod pl;
mod procedure;
pub(crate) use procedure::{FACTORY_RESET, RESET_INDIVIDUAL_ADDRESS, RESET_TO_DEFAULT};
mod rf;
mod router;
mod slave;
mod tables;
mod transliteration;

pub(crate) use tables::decode;

pub use expand::parameter_test_matches;

use zweidraehte_ets_files::schema::LoadControl;

use crate::image::{Image, Segment};
use crate::location::{AddressSpace, ResourceLocation};
use crate::options::DownloadOptions;
use crate::procedure::{Control, Procedure, ProcedureError};
use crate::profile::{DeviceAccess, DeviceProfile, ManagementStyle, ResourceName};
use crate::provider::{Application, Device};
use crate::{ImageError, ProviderError};

/// Everything a build reads.
#[derive(Debug, Clone, Copy)]
pub struct BuildInput<'a> {
    pub device: &'a Device,
    /// The profile of the device's mask, extended by the application's
    /// built-in profiles.
    pub profile: &'a DeviceProfile,
    /// The requested download, before the builder clears the second
    /// application bit for a device without one.
    pub options: DownloadOptions,
    pub access: DeviceAccess,
    pub online: &'a OnlineFacts,
}

/// Values read from the device before building. All are optional: an
/// offline build leaves them empty, and the tasks that use them then skip
/// their checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OnlineFacts {
    /// The application identifier the device currently reports.
    pub application_id: Option<Vec<u8>>,
    /// `HardwareConfig1` to `HardwareConfig4`, where readable.
    pub hardware_config: [Option<Vec<u8>>; 4],
    /// The width of one association table entry, 2 or 4 bytes, as the
    /// device descriptor says. System B tables need it.
    pub association_entry_size: Option<u8>,
    /// Whether a device was asked for that width. A device that was asked
    /// and did not say has rows of an unknown width, and no table is built
    /// for it; a build nobody asked a device for takes the narrow rows
    /// where the mask's family has had no others.
    pub association_entry_size_asked: bool,
    /// The medium of the interface the tool reaches the bus through. A
    /// device configured across another medium takes its open-medium domain
    /// from the procedure.
    pub local_medium: Option<zweidraehte_project::Medium>,
    /// How the device says it is managed, where its mask leaves that to
    /// the device. An unload procedure is built for it.
    pub management_style: Option<ManagementStyle>,
}

/// A finished build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    /// `None` when the device has no application program.
    pub image: Option<Image>,
    /// `None` when no procedure was selected.
    pub procedure: Option<Procedure>,
    /// The smallest APDU the procedure's transfers need.
    pub required_apdu_length: u16,
}

impl Build {
    /// A SHA-256 over what the build writes and runs: every image segment's
    /// location, data and mask, then every control as its record (JSON),
    /// `AppliesTo`, secure-only flag and patched task identity, or its
    /// internal action. Builds that load a device identically have equal
    /// digests; a project stores the digest of what it loaded to tell later
    /// whether a part changed.
    ///
    /// Every field has an explicit encoding, so the digest of a build does
    /// not move when a type is renamed or its `Debug` output changes. A
    /// change to the encoding itself takes a new format name.
    pub fn digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut hash = Sha256::new();
        let mut field = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        field(b"zweidraehte-build-digest-2");

        // Whether an image and a procedure exist at all, apart from their
        // contents.
        field(&[u8::from(self.image.is_some()), u8::from(self.procedure.is_some())]);

        for segment in self.image.iter().flat_map(Image::segments) {
            let location = segment.location();
            field(location.space().name().as_bytes());
            field(&location.start().to_be_bytes());
            field(&location.object().to_be_bytes());
            field(&location.occurrence().to_be_bytes());
            field(&location.property_id().to_be_bytes());
            field(&location.pointer_resource().to_be_bytes());
            field(segment.data());
            field(segment.mask().unwrap_or_default());
        }

        field(b"procedure");

        for control in self.procedure.iter().flat_map(Procedure::controls) {
            match control.as_record() {
                Some(record) => {
                    field(&serde_json::to_vec(record).expect("load controls serialize"));
                    field(control.applies_to().as_str().as_bytes());
                    field(&[u8::from(control.secure_only())]);

                    // The identity a task segment's payload carries is not
                    // part of its record.
                    if let Some(task) = control.task_identity() {
                        field(&[u8::from(task.application_id.is_some())]);
                        field(task.application_id.as_deref().unwrap_or_default());
                        field(&[task.pei_type]);
                    }
                }
                None => {
                    let (name, arguments) =
                        control.as_internal().expect("a control is a record or internal").digest_fields();
                    field(name.as_bytes());
                    field(&arguments);
                }
            }
        }

        field(&self.required_apdu_length.to_be_bytes());
        hash.finalize().into()
    }
}

/// Why a build failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// The program was written for another mask.
    #[error("the program for {program} does not run on mask {device}")]
    IncompatibleMask { program: String, device: String },
    /// The configuration has more entries than a table holds.
    #[error("too many entries for the {table} table")]
    TableOverflow { table: &'static str },
    /// The device's hardware does not match the program's.
    #[error("hardware configuration {index} does not match the program")]
    IncompatibleHardware { index: u8 },
    /// The product data is inconsistent.
    #[error("product data: {0}")]
    ProductData(String),
    /// The build needs something we do not support.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The product's download cannot be built at all.
    #[error("{0}")]
    Unprogrammable(crate::Unprogrammable),
    #[error(transparent)]
    Procedure(#[from] ProcedureError),
    #[error(transparent)]
    Image(#[from] ImageError),
}

impl From<ProviderError> for BuildError {
    fn from(error: ProviderError) -> Self {
        match error {
            ProviderError::Unsupported(message) => Self::Unsupported(message),
            ProviderError::ProductData(message) => Self::ProductData(message),
        }
    }
}

/// The property-based mask without a device descriptor.
pub(crate) const BARE_SYSTEM_300: &str = "MV-0300";
/// The descriptor-qualified variant a bare property-based mask means.
pub(crate) const STANDARD_SYSTEM_300: &str = "MV-0300-01000001000000000000";

/// The profile a build for `device` on mask `mask_id` uses.
///
/// The first application program selects the built-in profiles. Line
/// couplers 0912 and 091A use legacy configuration 1 unless the program
/// asks for the new programming style.
pub fn device_profile(
    master_data: &zweidraehte_ets_files::MasterData,
    mask_id: &str,
    device: &Device,
) -> Result<DeviceProfile, crate::ProfileError> {
    // A bare property-based mask stands for its standard variant.
    let mask_id = if mask_id == BARE_SYSTEM_300 { STANDARD_SYSTEM_300 } else { mask_id };

    let Some(first) = device.applications.first() else {
        return DeviceProfile::from_master_data(master_data, mask_id, 0, Vec::new());
    };

    let options = &first.options;

    let mut facts = crate::profile::ProgramProfileFacts::new(&first.mask_version);
    facts.ip_enabled = device.is_ip_enabled();
    facts.custom_ip_configuration =
        options.ip_configuration().value == zweidraehte_ets_files::product::IpConfigurationMode::Custom;
    facts.secure_enabled = options.is_secure_enabled().value;
    facts.extended_memory_services = options.supports_extended_memory_services().value;
    facts.extended_property_services = options.supports_extended_property_services().value;
    facts.rf_multi_device = device.rf.multi_program;

    let legacy_coupler = matches!(mask_id, "MV-0912" | "MV-091A");
    let legacy_version = u32::from(legacy_coupler && !options.line_coupler_0912_new_programming_style().value);
    DeviceProfile::from_master_data(
        master_data,
        mask_id,
        legacy_version,
        crate::profile::BuiltinProfile::for_program(&facts),
    )
}

/// The minimum required APDU length of any build.
pub const MINIMUM_APDU_LENGTH: u16 = 15;

/// Build the image and load procedure for `input`.
pub fn build(input: &BuildInput<'_>) -> Result<Build, BuildError> {
    let Some(first) = input.device.applications.first() else {
        return Ok(Build { image: None, procedure: None, required_apdu_length: MINIMUM_APDU_LENGTH });
    };

    if let Some(reason) = input.device.programmability.refusal(input.options) {
        return Err(BuildError::Unprogrammable(reason));
    }

    // The second-application bit only survives when there is one.
    let has_second = input.device.applications.len() > 1;

    let options = if has_second { input.options } else { input.options.without(DownloadOptions::SECOND_APPLICATION) };

    let mut context = Context {
        input: *input,
        options,
        style: input.profile.build_management_style(input.access, first.load_style),
        image: Image::new(),
        procedure: Some(Procedure::new()),
        require_restart: false,
        required_apdu_length: MINIMUM_APDU_LENGTH,
    };

    identity::verify_compatible_mask(&context)?;
    procedure::basic_load_procedure(&mut context)?;
    code::add_code_segments(&mut context)?;
    code::apply_fixups(&mut context)?;
    parameters::apply_parameters(&mut context)?;
    tables::apply_group_communication_tables(&mut context)?;
    identity::patch_application_ids(&mut context)?;
    identity::patch_pei_type(&mut context)?;
    ip::add_ip_config_data(&mut context)?;
    ip::add_ip_security_config_data(&mut context)?;
    rf::add_rf_config_data(&mut context)?;
    router::add_router_config_data(&mut context)?;
    pl::apply_pl_config(&mut context)?;
    slave::copy_lc_slave_memory_data(&mut context)?;
    finalize::finalize_procedure(&mut context)?;
    finalize::verify_additional_resources(&context)?;
    finalize::finalize(&mut context);

    Ok(Build {
        image: Some(context.image),
        procedure: context.procedure,
        required_apdu_length: context.required_apdu_length,
    })
}

/// The procedure that unloads what `input.options` names from the device:
/// the application (`APPLICATION`) and, with `NETWORK_CONFIGURATION`, its
/// network configuration too. No image is built, and none of the load
/// tasks apply.
///
/// `None` means the mask offers no unload procedure.
pub fn build_unload(input: &BuildInput<'_>) -> Result<Option<Procedure>, BuildError> {
    let context = Context {
        input: *input,
        options: input.options,
        // An unload works on the device as it is, not as a download would
        // leave it: where the device says how it is managed, that decides.
        style: input.online.management_style.unwrap_or_else(|| {
            input.profile.build_management_style(
                input.access,
                input
                    .device
                    .applications
                    .first()
                    .map_or(zweidraehte_ets_files::product::LoadProcedureStyle::Default, |first| first.load_style),
            )
        }),
        image: Image::new(),
        procedure: None,
        require_restart: false,
        required_apdu_length: MINIMUM_APDU_LENGTH,
    };
    procedure::unload_procedure(&context)
}

// ================================================================================
// Shared build state
// ================================================================================

pub(crate) struct Context<'a> {
    input: BuildInput<'a>,
    options: DownloadOptions,
    style: ManagementStyle,
    image: Image,
    /// `None` once selection found no procedure.
    procedure: Option<Procedure>,
    /// A task's writes take effect only after a restart.
    require_restart: bool,
    required_apdu_length: u16,
}

impl<'a> Context<'a> {
    fn device(&self) -> &'a Device {
        self.input.device
    }

    fn profile(&self) -> &'a DeviceProfile {
        self.input.profile
    }

    fn applications(&self) -> &'a [Application] {
        &self.input.device.applications
    }

    fn first(&self) -> &'a Application {
        &self.input.device.applications[0]
    }

    fn second(&self) -> Option<&'a Application> {
        self.input.device.applications.get(1)
    }

    fn mask(&self) -> u16 {
        self.input.profile.mask_version()
    }

    fn full(&self) -> bool {
        self.options.contains(DownloadOptions::FULL_APPLICATION)
    }

    fn parameters(&self) -> bool {
        self.options.contains(DownloadOptions::PARAMETERS)
    }

    fn group_communication(&self) -> bool {
        self.options.contains(DownloadOptions::GROUP_COMMUNICATION)
    }

    /// Any application bit, configuration included.
    fn application(&self) -> bool {
        self.options.intersects(DownloadOptions::APPLICATION)
    }

    /// A request for nothing but tool-managed IP configuration, which the IP
    /// tasks build on their own. A device without one has no such
    /// configuration to load: its configuration download runs the
    /// procedure like any other.
    fn ip_configuration_only(&self) -> bool {
        self.options.bits() & DownloadOptions::APPLICATION.bits() == DownloadOptions::IP_CONFIGURATION.bits()
            && self.device().has_tool_managed_ip_configuration()
    }

    fn resource(&self, name: ResourceName) -> Option<crate::profile::ResourceInfo> {
        self.input.profile.resource(name, self.input.access, Some(self.style))
    }

    /// Factory image declared by the first application's hardware, if available.
    fn factory(&self) -> Option<&'a crate::factory::FactoryImage> {
        self.first().factory.as_deref()
    }

    /// Whether `location` is where the device keeps its group object
    /// table: the place the mask gives it, or the address in memory the
    /// program gives it.
    fn is_object_table(&self, location: &ResourceLocation) -> bool {
        let of_mask =
            self.input.profile.remote_resource(ResourceName::GroupObjectTable).and_then(|table| table.location);
        let of_program = self.first().tables.objects.as_ref().map(|table| table.location);
        of_mask == Some(*location)
            || (location.space() == AddressSpace::StandardMemory && of_program == Some(*location))
    }

    /// Create an undefined property segment at `location`. Use factory bytes as its
    /// background when available, otherwise zeros. The segment is at least `size`
    /// bytes and grows to fit any longer factory data.
    fn property_canvas(&self, location: ResourceLocation, size: u32) -> Segment {
        let held = self.factory().and_then(|factory| factory.image.iter().find(|held| *held.location() == location));

        let Some(held) = held else { return Segment::canvas(location, size) };

        let mut data = held.data().to_vec();
        data.resize(data.len().max(size as usize), 0);

        let undefined = vec![0; data.len()];
        Segment::new(location, data, Some(undefined)).expect("data and mask have one size")
    }

    /// Move an indexed property location of an application object into the
    /// application space, as every image location of one is kept.
    fn image_location(&self, location: ResourceLocation) -> ResourceLocation {
        let first_app = u16::from(self.input.profile.first_app_object_index());

        if location.space() == AddressSpace::SystemProperty && first_app != 0 && location.object() >= first_app {
            location.to_app_property(first_app)
        } else {
            location
        }
    }
}

// ================================================================================
// Procedure helpers shared by tasks
// ================================================================================

/// A control for a record the builder creates. Such records are valid, and
/// they keep the schema default scope `auto`.
pub(crate) fn control(record: LoadControl) -> Control {
    Control::record(record).expect("builder records use schema values")
}

/// The interface-object property a control's selector addresses, at byte
/// offset `start`. `None` without a selector.
pub(crate) fn selector_location(
    index: Option<u8>,
    object_type: Option<u16>,
    occurrence: Option<u16>,
    property_id: u16,
    start: u32,
) -> Option<ResourceLocation> {
    match (index, object_type) {
        (Some(index), _) => Some(ResourceLocation::system_property(u16::from(index), property_id, start)),
        (None, Some(object_type)) => {
            Some(ResourceLocation::property(object_type, occurrence.unwrap_or(0), property_id, start))
        }
        (None, None) => None,
    }
}

/// The usual place for configuration writes: before the last `Restart`,
/// else the last `MasterReset` with erase code 1, else the last
/// `Disconnect`, else the end.
pub(crate) fn before_restart(procedure: &Procedure) -> crate::procedure::Cursor {
    procedure
        .find_last(Control::is_restart)
        .or_else(|| {
            procedure.find_last(|control| {
                matches!(control.as_record(), Some(LoadControl::LdCtrlMasterReset(reset)) if reset.erase_code == 1)
            })
        })
        .or_else(|| procedure.find_last(Control::is_disconnect))
        .unwrap_or_else(|| procedure.end())
}

#[cfg(test)]
mod digest_tests {
    use super::*;
    use crate::{AddressSpace, ResourceLocation, Segment};

    fn build(data: &[u8]) -> Build {
        let mut image = Image::new();
        image
            .add(Segment::unmasked(ResourceLocation::memory(AddressSpace::StandardMemory, 0x100), data.to_vec()))
            .expect("one segment cannot overlap");

        Build { image: Some(image), procedure: None, required_apdu_length: MINIMUM_APDU_LENGTH }
    }

    #[test]
    fn equal_builds_share_a_digest_and_any_written_byte_changes_it() {
        assert_eq!(build(&[1, 2]).digest(), build(&[1, 2]).digest());
        assert_ne!(build(&[1, 2]).digest(), build(&[1, 3]).digest());

        // Having no image differs from having an empty one.
        let empty = Build { image: None, procedure: Some(Procedure::new()), required_apdu_length: MINIMUM_APDU_LENGTH };

        assert_ne!(empty.digest(), build(&[]).digest());
    }

    /// The digest is stored in projects: its value for a fixed build is
    /// part of the format. A change here invalidates every stored digest
    /// and needs a new format name.
    #[test]
    fn the_digest_of_a_fixed_build_is_pinned() {
        let mut procedure = Procedure::new();
        let mut end = procedure.end();
        procedure.insert(
            &mut end,
            Control::internal(crate::procedure::InternalAction::FactoryDataOptimization {
                erase_code: 7,
                restored: std::sync::Arc::new(crate::factory::Restored {
                    proof: crate::factory::FactoryProof::None,
                    segments: vec![Segment::unmasked(ResourceLocation::standard_memory(0x4000), vec![1])],
                }),
            }),
        );

        let build = Build { procedure: Some(procedure), ..build(&[1, 2]) };
        let hex: String = build.digest().iter().map(|byte| format!("{byte:02x}")).collect();

        insta::assert_snapshot!(hex, @"0c0fcc66db509b32a3fb2a718da203df7a3791b7289d55cbbf65bc742439a599");
    }
}
