//! Compare the device's installed configuration with the project.
//!
//! Connect using the recorded tool key when present. Comparison is read-only and
//! does not request an access level. Skip resources the device refuses to expose at
//! the current level.
//!
//! The comparison proceeds in two stages.
//!
//! 1. Verify the installed application. Each configured application must be loaded
//!    and report the expected identifier. Stop on a mismatch because its memory
//!    layout may differ from the project's.
//! 2. Build the expected parameter and group-communication data, then read the
//!    ranges that the procedure would write ([`crate::interp`]). Compare group
//!    objects by flags, value width and linked addresses. Compare other bytes only
//!    where the expected image marks them valid.
//!
//! Return differences as findings in a successful result. An error means the task
//! could not determine the result.

mod further;

pub use further::IpSetting;

use further::{HeldSecurity, SecuritySide};

use super::read::{AdjustedParameter, held_parameters};
use super::record::Record;
use super::task::{DeviceTask, TaskRequest};
use super::{LoadError, Target, link};
use crate::DownloadOptions;
use crate::access::{AccessErrorKind, DeviceManagement, ToolAccess};
use crate::build::decode::{DecodedTables, Source, filter_table_in_use};
use crate::build::{BuildInput, OnlineFacts, PlacedTable, group_and_filter_tables, key_octets};
use crate::interp::{OctetDifference, Session, differing_octets};
use crate::profile::{DeviceAccess, ResourceName};
use crate::provider::{Application, Device};
use crate::{Image, ImageRange, ResourceLocation, Segment};
use core::fmt;
use zweidraehte_ets_files::MasterData;
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

/// Device configuration checks and the differences they found.
///
/// Load-state flags use the same categories as a programming record. `None` means
/// the task did not check that part.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Comparison {
    /// Whether the device responded at the configured address. The comparison uses
    /// the same reachability check for individual-address and medium-configuration
    /// status.
    pub individual_address_loaded: Option<bool>,
    pub medium_config_loaded: Option<bool>,
    pub application_program_loaded: Option<bool>,
    pub parameters_loaded: Option<bool>,
    pub communication_part_loaded: Option<bool>,
    /// Everything that differs, in the order it was found.
    pub differences: Vec<Difference>,
    /// Where the memory that belongs to the program itself differs. It is no
    /// difference in the configuration, since a running device changes some of
    /// it. `None` if it was not asked for.
    pub program_memory: Option<Vec<OctetDifference>>,
    /// What was read from the device. `None` where it did not come to that, as
    /// with another application program.
    pub contents: Option<DeviceContents>,
}

/// The memory and the tables of a device, as far as a comparison reads them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct DeviceContents {
    /// An octet is valid exactly where the device gave it. Each one lies at the
    /// location a build has it at. Keys are left out.
    pub image: Image,
    /// The group tables, the filter table and, if it was asked for them, the
    /// security tables, each where the device has it.
    pub tables: Vec<PlacedTable>,
    /// The group addresses that the device has another key for. The keys are not
    /// in the image, which does not show this.
    pub other_keys: Vec<GroupAddress>,
    /// What the device changes by itself. A difference there means nothing.
    pub own_ranges: Vec<ImageRange>,
    /// The parameters whose octets were all read, also those that the
    /// configuration has switched off. Such a one can share its octets with one
    /// that is in use, and then says nothing.
    pub parameters: Vec<AdjustedParameter>,
}

impl Comparison {
    /// Whether the checked portions of the device configuration match the project.
    pub fn is_equal(&self) -> bool {
        self.differences.is_empty()
    }

    /// Record an unanswered configured address. Mark the address as unloaded and
    /// leave the remaining checks unknown.
    fn device_not_found() -> Self {
        Self {
            individual_address_loaded: Some(false),
            medium_config_loaded: Some(false),
            differences: vec![Difference::DeviceNotFound],
            ..Self::default()
        }
    }

    /// Record an application mismatch. Parameters and group communication belonging
    /// to the configured program cannot count as loaded.
    fn other_program(&mut self, difference: Difference) {
        self.application_program_loaded = Some(false);
        self.parameters_loaded = Some(false);
        self.communication_part_loaded = Some(false);
        self.differences.push(difference);
    }
}

/// One way a device differs from its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Difference {
    /// No device answers at the configured address.
    DeviceNotFound,
    /// The device reports no loaded application program. `second` names
    /// the product's second program (the PEI program).
    ApplicationNotLoaded { second: bool },
    /// The device holds another application program than the configured
    /// one: `reported` is the identifier it gave, `configured` the one of
    /// the product (manufacturer, application number, version).
    OtherApplication { second: bool, configured: [u8; 5], reported: Vec<u8> },
    /// A group object has other flags in the device. `object` is the
    /// number the device's links name it by.
    ObjectFlags { object: u16, configured: ObjectFlags, device: ObjectFlags },
    /// A group object has a value of another size in the device, in bits.
    ObjectSize { object: u16, configured: u16, device: u16 },
    /// A group object is linked to other group addresses in the device:
    /// the address it sends on first, then the others in the order of the
    /// device's address table.
    ObjectAddresses { object: u16, configured: Vec<GroupAddress>, device: Vec<GroupAddress> },
    /// A coupler passes other group addresses on than configured: so many
    /// bits of its filter table differ, one bit an address.
    FilterTable { differing_bits: u32 },
    /// Other group addresses are secured in the device, or with other keys.
    /// Each list can be empty: those without a key in the device, those with
    /// another one, and those that only the device has a key for.
    GroupKeys { missing: Vec<GroupAddress>, other: Vec<GroupAddress>, surplus: Vec<GroupAddress> },
    /// The device takes secured telegrams from other devices than configured:
    /// not from the `missing` ones, and also from the `surplus` ones.
    SecurityPeers { missing: Vec<IndividualAddress>, surplus: Vec<IndividualAddress> },
    /// A group object is secured in another way in the device. Bit 0 stands for
    /// authentication, bit 1 for confidentiality.
    ObjectSecurity { object: u16, configured: u8, device: u8 },
    /// The IP side is set in another way. The octets are those of the property,
    /// which [`IpSetting::value_text`] puts into words.
    IpSetting { setting: IpSetting, configured: Vec<u8>, device: Vec<u8> },
    /// The device holds other contents than the configured ones at these
    /// octets, in the order of their places: parameters, or whatever else
    /// of the image a download writes.
    Contents(Vec<OctetDifference>),
}

/// Group-object capability flags, excluding the priority bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectFlags(u8);

impl ObjectFlags {
    const COMMUNICATION: u8 = 0x04;
    /// Read, write, communication, transmit, update, read on init: each
    /// flag's bit in a table row, in the order they are spelled out.
    const SPELLED: [(u8, char); 6] =
        [(0x08, 'R'), (0x10, 'W'), (Self::COMMUNICATION, 'C'), (0x40, 'T'), (0x80, 'U'), (0x20, 'I')];

    fn of(row: u8) -> Self {
        Self(row & 0xFC)
    }

    /// Whether the object takes part in group communication at all.
    pub fn communication(self) -> bool {
        self.0 & Self::COMMUNICATION != 0
    }
}

/// The flags as six places, a letter for a flag that is set: `RWCTUI`.
impl fmt::Display for ObjectFlags {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        Self::SPELLED
            .iter()
            .try_for_each(|(bit, letter)| write!(formatter, "{}", if self.0 & bit != 0 { *letter } else { '-' }))
    }
}

/// How many differing octets a [`Difference::Contents`] spells out.
const SHOWN: usize = 5;

impl fmt::Display for Difference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let which = |second: &bool| if *second { "second application program" } else { "application program" };

        match self {
            Self::DeviceNotFound => formatter.write_str("no device answers at the address"),
            Self::ApplicationNotLoaded { second } => write!(formatter, "the {} is not loaded", which(second)),
            Self::OtherApplication { second, configured, reported } => {
                write!(formatter, "another {} is loaded (project ", which(second))?;
                hex(formatter, configured)?;
                formatter.write_str(", device ")?;
                hex(formatter, reported)?;
                formatter.write_str(")")
            }
            Self::ObjectFlags { object, configured, device } => {
                write!(formatter, "object {object} has other flags (project {configured}, device {device})")
            }
            Self::ObjectSize { object, configured, device } => {
                write!(formatter, "object {object} has another size (project {configured} bit, device {device} bit)")
            }
            Self::ObjectAddresses { object, configured, device } => {
                write!(formatter, "object {object} has other group addresses (project")?;
                configured.iter().try_for_each(|address| write!(formatter, " {address}"))?;
                formatter.write_str(", device")?;
                device.iter().try_for_each(|address| write!(formatter, " {address}"))?;
                formatter.write_str(")")
            }
            Self::FilterTable { differing_bits } => {
                write!(formatter, "the filter table differs in {differing_bits} bit(s)")
            }
            Self::GroupKeys { missing, other, surplus } => {
                formatter.write_str("the group keys differ")?;
                listed(formatter, "missing in the device", missing)?;
                listed(formatter, "another key", other)?;
                listed(formatter, "only in the device", surplus)
            }
            Self::SecurityPeers { missing, surplus } => {
                formatter.write_str("the senders of secured telegrams differ")?;
                listed(formatter, "missing in the device", missing)?;
                listed(formatter, "only in the device", surplus)
            }
            Self::ObjectSecurity { object, configured, device } => {
                let secured = |flags: &u8| match flags {
                    0 => "not secured",
                    1 => "authenticated",
                    2 => "encrypted",
                    _ => "authenticated and encrypted",
                };

                write!(
                    formatter,
                    "object {object} is secured in another way (project {}, device {})",
                    secured(configured),
                    secured(device)
                )
            }
            Self::IpSetting { setting, configured, device } => {
                let value = |octets: &[u8]| match (setting.is_service(), octets) {
                    (true, [0]) => "off".to_owned(),
                    (true, _) => "on".to_owned(),
                    (false, octets) => format!("\"{}\"", setting.value_text(octets)),
                };

                write!(formatter, "the {setting} differs (project {}, device {})", value(configured), value(device))
            }
            Self::Contents(octets) => {
                write!(formatter, "{} octet(s) differ", octets.len())?;

                for octet in octets.iter().take(SHOWN) {
                    if !key_octets(&octet.location, 1).is_empty() {
                        write!(formatter, "; {:?}: a key", octet.location)?;
                        continue;
                    }

                    write!(
                        formatter,
                        "; {:?}: project {:02X}, device {:02X}",
                        octet.location, octet.configured, octet.device
                    )?;
                }

                if octets.len() > SHOWN {
                    formatter.write_str("; ...")?;
                }

                Ok(())
            }
        }
    }
}

/// `items` behind what they are, if there are any.
fn listed(formatter: &mut fmt::Formatter<'_>, what: &str, items: &[impl fmt::Display]) -> fmt::Result {
    if items.is_empty() {
        return Ok(());
    }

    write!(formatter, "; {what}:")?;
    items.iter().try_for_each(|item| write!(formatter, " {item}"))
}

fn hex(formatter: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(formatter, "{byte:02X}"))
}

/// Compare a device with its configuration. The state the task starts
/// from says how to reach the device.
///
/// A device that does not answer at its address is a finding like any
/// other: the installation differs from the project in that device.
///
/// # Errors
///
/// Any other failure of the connection, or of a read the comparison cannot
/// do without. A profile that does not exist for the device's mask.
// TODO: parameters a customer adjusts on the device itself are asked to be
// left out (`EXCLUDE_CUSTOMER_ADJUSTABLE`), which no build honours yet.
#[derive(Debug, Clone, Copy, Default)]
pub struct Compare;

impl super::task::sealed::Sealed for Compare {}

impl DeviceTask for Compare {
    type Output = Comparison;

    fn prepare<D: ToolAccess>(&self, link: &mut link::DeviceLink<'_, D>) {
        let request = link.request();

        link.use_tool(crate::access::Tool::of(request.local, &request.path.couplers));
        link.tell_per_connection_only();
    }

    // The connection is bounded by the path as a load's is. No frame
    // length is demanded beforehand: a comparison sends nothing long, and
    // reads as much at a time as the way to the device carries.
    async fn perform<D: ToolAccess>(
        self,
        link: &mut link::DeviceLink<'_, D>,
        record: &mut Record,
    ) -> Result<Comparison, LoadError> {
        let request = link.request();
        compare(link, request, record, None).await
    }
}

/// As [`Compare`], and compare more of the device:
///
/// - Over a secured connection the security tables, by what they mean. The
///   sequence numbers in them, which every telegram counts on, are no
///   difference.
/// - The IP settings, of a device whose IP side the tool configures.
/// - The memory of the program itself, if asked for. That can be most of the
///   device's memory, and take minutes.
///
/// # Errors
///
/// As for [`Compare`].
#[derive(Debug, Clone, Copy, Default)]
pub struct CompareFurther {
    program_memory: bool,
}

impl CompareFurther {
    pub const fn with_program_memory(mut self, is_wanted: bool) -> Self {
        self.program_memory = is_wanted;

        self
    }
}

impl super::task::sealed::Sealed for CompareFurther {}

impl DeviceTask for CompareFurther {
    type Output = Comparison;

    fn prepare<D: ToolAccess>(&self, link: &mut link::DeviceLink<'_, D>) {
        Compare.prepare(link);
    }

    async fn perform<D: ToolAccess>(
        self,
        link: &mut link::DeviceLink<'_, D>,
        record: &mut Record,
    ) -> Result<Comparison, LoadError> {
        let request = link.request();
        compare(link, request, record, Some(self)).await
    }
}

async fn compare<D: ToolAccess>(
    device: &mut link::DeviceLink<'_, D>,
    request: TaskRequest<'_>,
    record: &mut Record,
    further: Option<CompareFurther>,
) -> Result<Comparison, LoadError> {
    // A device left with a tool key is read securely under it.
    let session = Session::of(request.device, record.state().credential()).at(request.device.individual_address);

    let mut target = match device.open(session).await {
        Ok(target) => target,
        // Nothing answers at the address: a finding, not a failure. Only
        // the connection itself is taken so; a device that stops answering
        // once it stands fails the comparison.
        Err(link::OpenFailure { error: LoadError::Access(error), connected: None })
            if error.kind == AccessErrorKind::DeviceNotFound =>
        {
            return Ok(Comparison::device_not_found());
        }
        Err(failure) => return Err(failure.error),
    };

    // The width of the device's association entries is asked before
    // anything else, as a load asks it: what is built for the device
    // depends on it.
    // The record keeps the width as soon as the device says it, even where
    // the comparison fails later.
    let association_entry_size = target.association_entry_size().await?;
    if let Some(size) = association_entry_size {
        record.association_entries(size);
    }

    // The device answered where the project has it.
    let mut comparison =
        Comparison { individual_address_loaded: Some(true), medium_config_loaded: Some(true), ..Comparison::default() };
    application_check(&mut target, request.device, request.master_data, &mut comparison).await?;

    // Another program's memory is not this configuration's to compare.
    if comparison.is_equal() {
        contents(&mut target, request.device, association_entry_size, further, &mut comparison).await?;
    }

    target.device.disconnect().await?;

    Ok(comparison)
}

// ================================================================================
// Which contents the device holds
// ================================================================================

/// Compare the installed parameter and group communication data against the ranges
/// the corresponding download would write.
async fn contents<D: ToolAccess>(
    target: &mut Target<'_, D>,
    configured: &Device,
    association_entry_size: Option<u8>,
    further: Option<CompareFurther>,
    comparison: &mut Comparison,
) -> Result<(), LoadError> {
    // The project's side is what the project configures: the parameters
    // and the tables, as a partial download builds them. A full download
    // would also bring the mask's memory and the program's own data,
    // which the project does not configure and a running device changes
    // itself; the run state a BCU 1 load leaves at 010Dh is one such
    // octet. Nothing is asked of the device for the build: it is the
    // project's side of the comparison.
    let online = OnlineFacts { association_entry_size, association_entry_size_asked: true, ..Default::default() };
    let built = crate::build(&BuildInput {
        device: configured,
        profile: &target.profile,
        options: DownloadOptions::PARAMETERS
            | DownloadOptions::GROUP_COMMUNICATION
            | DownloadOptions::EXCLUDE_CUSTOMER_ADJUSTABLE,
        access: DeviceAccess::Remote,
        online: &online,
    })?;

    // A device without an application program, or without a procedure
    // that would load one, has no contents to compare.
    let (Some(image), Some(procedure)) = (&built.image, &built.procedure) else {
        return if further.is_some() { ip_side(target, configured, &online, comparison).await } else { Ok(()) };
    };

    let mut read = target.read_back(procedure, image, association_entry_size).await?;
    let security = match further {
        Some(_) => further::read_security(target, procedure).await?,
        None => HeldSecurity::default(),
    };
    for segment in security.image.iter() {
        read.merge(segment.clone());
    }

    // The tables are taken out of both images, each where that image has
    // them: a device may keep a table elsewhere than the build puts it.
    let source = Source {
        image,
        procedure: Some(procedure),
        device: Some(configured),
        profile: &target.profile,
        style: target.session.management_style(),
        association_entry_size,
    };

    let built_tables = source.decode();
    let read_tables = Source { image: &read, procedure: None, ..source }.decode();

    if target.profile.has_group_communication() {
        let found = group_communication(&built_tables, &read_tables);
        comparison.communication_part_loaded = Some(found.is_empty());
        comparison.differences.extend(found);
    }

    // A coupler's group communication is its filter table.
    if target.profile.has_filter_table() {
        let style = target.session.management_style();

        let loaded = match (&built_tables.filter, &read_tables.filter) {
            (Some(built), Some(read)) => {
                let differing_bits = filter_difference(built, read);

                if differing_bits != 0 {
                    comparison.differences.push(Difference::FilterTable { differing_bits });
                }

                Some(differing_bits == 0)
            }
            // No table to compare, and neither side filters by one:
            // the coupler routes as configured.
            _ if !filter_table_in_use(image, &target.profile, style)
                && !filter_table_in_use(&read, &target.profile, style) =>
            {
                Some(true)
            }
            _ => None,
        };

        // A difference found before stays one.
        if comparison.communication_part_loaded != Some(false) {
            comparison.communication_part_loaded = loaded.or(comparison.communication_part_loaded);
        }
    }

    // The rows of the device alone, without what the first reading left of a
    // table that is shorter there.
    let device_security = SecuritySide::new(&Source { image: &security.image, ..source }, &read_tables.addresses)
        .with_empty(&security.kinds);
    let found = further::security_differences(
        &security.kinds,
        &SecuritySide::new(&source, &built_tables.addresses),
        &device_security,
    );
    let other_keys = found.iter().find_map(|difference| match difference {
        Difference::GroupKeys { other, .. } => Some(other.clone()),
        _ => None,
    });
    if !found.is_empty() {
        comparison.communication_part_loaded = Some(false);
        comparison.differences.extend(found);
    }

    // What the tables take in either image was compared above, by what it
    // means. Its octets differ wherever a device orders or places a table
    // in its own way. What a product says its device changes by itself
    // never holds what was loaded, in either of its programs.
    let excluded_by_product =
        configured.applications.iter().flat_map(|application| application.compare_excluded.iter().copied());
    let own_ranges: Vec<_> = target
        .profile
        .self_written_memory(image)
        .into_iter()
        .chain(excluded_by_product)
        .chain(device_security.sequence_numbers())
        .collect();
    let compared_by_meaning = further.iter().flat_map(|_| further::security_ranges());
    let left_out: Vec<_> = built_tables
        .ranges
        .iter()
        .chain(&read_tables.ranges)
        .chain(&own_ranges)
        .copied()
        .chain(compared_by_meaning)
        .collect();

    let first_app_object = u16::from(target.profile.first_app_object_index());
    let differing = differing_octets(image, &read, &left_out, first_app_object);
    comparison.parameters_loaded = Some(differing.is_empty());

    if !differing.is_empty() {
        comparison.differences.push(Difference::Contents(differing));
    }

    let mut held = named_as_built(&read, image, first_app_object);
    let parameters = held_parameters(configured, &held, &own_ranges, |location| views(location, first_app_object));
    let mut tables = held_tables(&Source { image: &held, procedure: None, ..source });
    tables.extend(device_security.tables);

    if further.is_some_and(|further| further.program_memory) {
        let (differing, memory) = further::program_memory(target, configured, &online, image, &left_out).await?;
        comparison.program_memory = Some(differing);
        for segment in memory.into_segments() {
            held.merge(segment);
        }
    }

    comparison.contents = Some(DeviceContents {
        image: held,
        tables,
        other_keys: other_keys.unwrap_or_default(),
        own_ranges,
        parameters,
    });

    if further.is_some() {
        ip_side(target, configured, &online, comparison).await?;
    }

    Ok(())
}

/// Add what the IP side has set in another way.
async fn ip_side<D: ToolAccess>(
    target: &mut Target<'_, D>,
    configured: &Device,
    online: &OnlineFacts,
    comparison: &mut Comparison,
) -> Result<(), LoadError> {
    let Some((differences, properties)) = further::ip_side(target, configured, online).await? else { return Ok(()) };

    if !differences.is_empty() {
        comparison.medium_config_loaded = Some(false);
        comparison.differences.extend(differences);
    }

    let contents = comparison.contents.get_or_insert_default();
    for segment in properties.into_segments() {
        contents.image.merge(segment);
    }

    Ok(())
}

/// The names an image may have a location by. An application object's property
/// goes by the index of its object in the device, or by the index among the
/// application's objects.
fn views(location: ResourceLocation, first_app_object: u16) -> [ResourceLocation; 3] {
    [location, location.to_app_property(first_app_object), location.to_system_property(first_app_object)]
}

/// The tables of an image that was read from a device. A row the device did
/// not give is left out.
fn held_tables(source: &Source<'_>) -> Vec<PlacedTable> {
    let mut tables = group_and_filter_tables(source);
    for table in &mut tables {
        let start = table.range.location;
        table.rows.retain(|row| source.image.mask_at(start.offset(i64::from(row.offset))) != 0);
    }

    tables
}

/// The octets of `read`, each at the location that `built` has it at.
///
/// A caller who lays the two images side by side should not have to know of
/// the other names in [`views`]. Keys, which a device is not supposed to give
/// anyway, do not go any further.
fn named_as_built(read: &Image, built: &Image, first_app_object: u16) -> Image {
    let mut named = Image::new();

    for segment in read.iter() {
        let location = *segment.location();
        let named_there = views(location, first_app_object).into_iter().find(|view| built.covering(*view, 1).is_some());
        let location = named_there.unwrap_or(location);

        let mut data = segment.data().to_vec();
        let mut mask = segment.mask().map_or_else(|| vec![0xFF; data.len()], <[u8]>::to_vec);
        for keys in key_octets(&location, segment.size()) {
            let keys = keys.start as usize..keys.end as usize;
            data[keys.clone()].fill(0);
            mask[keys].fill(0);
        }

        named.merge(Segment::new(location, data, Some(mask)).expect("the mask is as long as the data"));
    }

    named
}

/// Differing bits within the overlapping ranges of two filter tables.
fn filter_difference(built: &[u8], read: &[u8]) -> u32 {
    built.iter().zip(read).map(|(built, read)| (built ^ read).count_ones()).sum()
}

/// Compare the group communication of the `built` tables and of those
/// `read` from the device, object by object.
///
/// Only the objects both sides have are compared: a device that holds
/// more objects than the project uses, or fewer, differs in what the
/// objects of both do, or not at all.
fn group_communication(built: &DecodedTables, read: &DecodedTables) -> Vec<Difference> {
    let mut differences = Vec::new();
    for (number, (configured, device)) in built.objects.iter().zip(&read.objects).enumerate() {
        let object = number as u16;
        let (ours, theirs) = (ObjectFlags::of(configured.flags), ObjectFlags::of(device.flags));

        // An object that communicates on neither side is switched off,
        // and what its row says besides is nobody's concern.
        if ours.communication() || theirs.communication() {
            // A device may leave an object without links switched off
            // where the project has it switched on, and the other way
            // round: without a link the flag changes nothing. So where
            // only that flag differs, the object differs if a side has
            // it switched off and linked.
            let only_communication = ours.0 ^ theirs.0 == ObjectFlags::COMMUNICATION;
            let off_and_linked =
                (!ours.communication() && built.links(object)) || (!theirs.communication() && read.links(object));

            if ours != theirs && !(only_communication && !off_and_linked) {
                differences.push(Difference::ObjectFlags { object, configured: ours, device: theirs });
            }

            if let (Some(configured), Some(device)) = (configured.size, device.size)
                && configured != device
            {
                differences.push(Difference::ObjectSize { object, configured, device });
            }
        }

        let (configured, device) = (built.addresses_of(object), read.addresses_of(object));

        if configured != device {
            let addresses =
                |raw: Vec<u16>| raw.into_iter().map(|address| GroupAddress(address.to_be_bytes())).collect();
            differences.push(Difference::ObjectAddresses {
                object,
                configured: addresses(configured),
                device: addresses(device),
            });
        }
    }

    differences
}

// ================================================================================
// Which program the device holds
// ================================================================================

/// The load state of a loaded application.
const LOADED: u8 = 1;

/// Treat the program as loaded when its mask defines no application-identifier
/// resource to compare.
///
/// A mask that names no place for an application identifier has nothing to
/// tell programs apart by; its program counts as loaded unasked.
async fn application_check<D: ToolAccess>(
    target: &mut Target<'_, D>,
    configured: &Device,
    master_data: &MasterData,
    comparison: &mut Comparison,
) -> Result<(), LoadError> {
    let style = target.session.management_style();
    if target.profile.resource(ResourceName::ApplicationId, DeviceAccess::Remote, style).is_none() {
        comparison.application_program_loaded = Some(true);

        return Ok(());
    }

    // Whether a compatible manufacturer's identifier passes for the
    // product's is the first program's to say, for both programs.
    let compatible_allowed = configured
        .applications
        .first()
        .is_some_and(|first| first.options.device_compare_allow_compatible_manufacturer_id().value);

    for (index, application) in configured.applications.iter().take(2).enumerate() {
        let second = index == 1;

        // An unloaded program identifies nothing, so its identifier is
        // not asked for.
        if !is_loaded(target, second).await? {
            comparison.other_program(Difference::ApplicationNotLoaded { second });

            continue;
        }

        let name = if second { ResourceName::PeiprogId } else { ResourceName::ApplicationId };

        // A mask without a place for the second program's identifier
        // reports none, which is not the configured one.
        let reported = target.named_resource(name, false).await?.unwrap_or_default();

        if !same_program(&reported, application, compatible_allowed, master_data) {
            comparison.other_program(Difference::OtherApplication {
                second,
                configured: application.identity.application_id,
                reported,
            });
        }
    }

    if comparison.application_program_loaded.is_none() {
        comparison.application_program_loaded = Some(true);
    }

    Ok(())
}

/// Whether the device reports its first or `second` application program
/// as loaded.
///
/// A device that does not answer the question counts as not loaded: that
/// is a finding about the device, where a failed read elsewhere leaves the
/// comparison without an answer.
async fn is_loaded<D: ToolAccess>(target: &mut Target<'_, D>, second: bool) -> Result<bool, LoadError> {
    let style = target.session.management_style();

    let status = if second { ResourceName::PeiprogLoadStatus } else { ResourceName::ApplicationLoadStatus };
    if target.profile.resource(status, DeviceAccess::Remote, style).is_some() {
        return match target.named_resource(status, false).await {
            Ok(state) => Ok(state.and_then(|state| state.first().copied()) == Some(LOADED)),
            Err(LoadError::Access(_)) => Ok(false),
            Err(error) => Err(error),
        };
    }

    // A mask without load states has only one program, and tells of it by
    // its run error flags: all of them raised (zero, the flags are
    // inverted) is a device that runs nothing. A device that does not
    // answer that either is taken to run its program.
    if second {
        return Ok(false);
    }

    if let Ok(Some(flags)) = target.named_resource(ResourceName::RunError, false).await
        && flags.first() == Some(&0)
    {
        return Ok(false);
    }

    Ok(true)
}

/// Whether the identifier a device `reported` names `application`.
///
/// Five octets are manufacturer, application number and version; four
/// have a manufacturer of one octet. Any other length names no program.
/// The manufacturer may be a compatible one where the product allows that
/// for a comparison.
pub(super) fn same_program(
    reported: &[u8],
    application: &Application,
    compatible_allowed: bool,
    master_data: &MasterData,
) -> bool {
    let id = application.identity.application_id;

    let (manufacturer, rest) = match *reported {
        [high, low, ref rest @ ..] if reported.len() == 5 => (u16::from_be_bytes([high, low]), rest),
        [manufacturer, ref rest @ ..] if reported.len() == 4 => (u16::from(manufacturer), rest),
        _ => return false,
    };

    let configured = u16::from_be_bytes([id[0], id[1]]);
    let same_manufacturer = manufacturer == configured
        || (compatible_allowed && master_data.manufacturers_compatible(manufacturer, configured));
    same_manufacturer && rest == &id[2..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::decode::{DecodedAssociation, DecodedObject};

    /// Tables of objects given as flags and size, and of links given as
    /// connection, object and whether the object sends on it.
    fn tables(objects: &[(u8, Option<u16>)], addresses: &[u16], links: &[(u16, u16, bool)]) -> DecodedTables {
        DecodedTables {
            objects: objects.iter().map(|(flags, size)| DecodedObject { flags: *flags, size: *size }).collect(),
            addresses: addresses.to_vec(),
            filter: None,
            associations: links
                .iter()
                .map(|(connection, object, sending)| DecodedAssociation {
                    connection: *connection,
                    object: *object,
                    sending: *sending,
                    unused: false,
                })
                .collect(),
            ranges: Vec::new(),
        }
    }

    /// Communication, read, write and transmit, at low priority.
    const ACTIVE: u8 = 0x5F;

    #[test]
    fn an_object_is_compared_by_its_flags_and_its_size_while_it_communicates() {
        let built = tables(&[(ACTIVE, Some(1)), (ACTIVE, Some(8)), (0x03, Some(1))], &[], &[]);

        // The priority is not a flag, and equal tables are equal.
        let same = tables(&[(ACTIVE & 0xFC, Some(1)), (ACTIVE, Some(8)), (0x03, Some(1))], &[], &[]);
        assert_eq!(group_communication(&built, &same), []);

        // Object 0 may not be read in the device, object 1 has two octets.
        let other = tables(&[(ACTIVE & !0x08, Some(1)), (ACTIVE, Some(16)), (0x03, Some(1))], &[], &[]);
        let found = group_communication(&built, &other);
        assert_eq!(found, [
            Difference::ObjectFlags {
                object: 0,
                configured: ObjectFlags::of(ACTIVE),
                device: ObjectFlags::of(ACTIVE & !0x08)
            },
            Difference::ObjectSize { object: 1, configured: 8, device: 16 },
        ]);
        assert_eq!(found[0].to_string(), "object 0 has other flags (project RWCT--, device -WCT--)");
        assert_eq!(found[1].to_string(), "object 1 has another size (project 8 bit, device 16 bit)");

        // Object 2 communicates on neither side: its row may say anything.
        let off = tables(&[(ACTIVE, Some(1)), (ACTIVE, Some(8)), (0x53, Some(16))], &[], &[]);
        assert_eq!(group_communication(&built, &off), []);

        // A size one side does not tell is not compared.
        let untold = tables(&[(ACTIVE, None), (ACTIVE, Some(8)), (0x03, None)], &[], &[]);
        assert_eq!(group_communication(&built, &untold), []);
    }

    #[test]
    fn a_switched_off_object_differs_from_a_switched_on_one_only_where_it_is_linked() {
        let on = |links: &[(u16, u16, bool)]| tables(&[(ACTIVE, Some(1))], &[0x0801], links);
        let off = |links: &[(u16, u16, bool)]| tables(&[(ACTIVE & !0x04, Some(1))], &[0x0801], links);

        // Without a link the flag changes nothing, whichever side has it.
        assert_eq!(group_communication(&on(&[]), &off(&[])), []);
        assert_eq!(group_communication(&off(&[]), &on(&[])), []);

        // Linked on both sides, the device would stay silent on the
        // address where the project has it speak.
        let linked = [(1, 0, true)];
        let found = group_communication(&on(&linked), &off(&linked));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(matches!(found[0], Difference::ObjectFlags { object: 0, .. }));

        // Another flag beside it is a difference in any case.
        let other = tables(&[(ACTIVE & !0x0C, Some(1))], &[0x0801], &[]);
        assert_eq!(group_communication(&on(&[]), &other).len(), 1);
    }

    #[test]
    fn an_object_is_compared_by_the_addresses_it_is_linked_to_not_by_their_places() {
        // The device has one more address at the front of its table, used
        // by an object the project does not have, and its rows in another
        // order.
        let built = tables(&[(ACTIVE, Some(1)); 2], &[0x0801, 0x0802], &[(2, 0, true), (1, 0, false), (1, 1, true)]);
        let read = tables(&[(ACTIVE, Some(1)); 3], &[0x0001, 0x0801, 0x0802], &[
            (2, 1, true),
            (1, 2, true),
            (2, 0, false),
            (3, 0, true),
        ]);

        assert_eq!(group_communication(&built, &read), []);

        // Object 0 sends on the other of its two addresses in the device,
        // and object 1 is linked to none.
        let read = tables(&[(ACTIVE, Some(1)); 2], &[0x0801, 0x0802], &[(1, 0, true), (2, 0, false)]);
        let found = group_communication(&built, &read);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(
            found[0].to_string(),
            "object 0 has other group addresses (project 1/0/2 1/0/1, device 1/0/1 1/0/2)"
        );
        assert_eq!(found[1].to_string(), "object 1 has other group addresses (project 1/0/1, device)");

        // The links of an object that does not communicate are compared
        // all the same.
        let silent = tables(&[(0x03, Some(1)); 2], &[0x0801, 0x0802], &[(2, 0, true), (1, 0, false)]);
        let found = group_communication(&silent, &tables(&[(0x03, Some(1)); 2], &[0x0801], &[]));
        assert!(matches!(found[..], [Difference::ObjectAddresses { object: 0, .. }]), "{found:?}");
    }
}
