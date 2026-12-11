//! Normalized inputs to building: one configured device as plain records.
//!
//! Building does not read product XML. It consumes these records, in which
//! every product reference is already resolved: segments and parameters
//! carry [`ResourceLocation`]s, module procedure fragments are instantiated
//! with their arguments, and group objects carry their links. What produces
//! the records is product knowledge the specification leaves open (bit-offset
//! conventions, union precedence, module relocation, inactive defaults), so
//! it lives here, in one place, and nowhere in the builder.
//!
//! Two steps produce a [`Device`]:
//!
//! 1. [`encode`] turns a checked product evaluation into an
//!    [`EncodedConfiguration`]: stored parameter bytes in write order, the
//!    effective object roster, and the typed values load-procedure choices
//!    test. Adapters that hold an evaluation made elsewhere supply this value
//!    themselves.
//! 2. [`Device::new`] combines product data, the encoded configuration, the
//!    installation's choices and resolved key material into records.
//!
//! Parameter values stay encoded bytes, unplaced: the builder places their
//! bits, applies the product's byte order and frames raw data.

mod application;
mod decode;
mod encode;
mod installation;
mod security;
mod text;

pub use application::{
    Application, Fixup, Fragment, GroupTables, ProgramSegment, TableLocation, relocate_module_controls,
};
pub use decode::{decode_value, decode_value_in};
pub use encode::{encode, encode_in};
pub use installation::{
    EncodedConfiguration, EncodedParameter, GroupFilterConfiguration, InstallationConfiguration, MaterializedModule,
    MaterializedModuleArgument, MembershipRole, NetSecurityPolicy, ObjectMembership, ProcedureParameter,
    ProcedureParameterValue, RfMultiAcknowledgers, RfMultiCoupling, RfMultiTables, SecurityIntent,
    SegmentCouplerConfiguration, ToolManagedIpConfiguration, TopologyConfiguration,
};
pub use security::{
    CouplerSide, GroupObjectProtection, GroupObjectSecurity, ProxiedGroup, ProxyFirewall,
    ResolvedIpSecureConfiguration, ResolvedKeyMaterial, SecurePeer, SecurityConfig, SecurityProxyConfig,
};
pub use text::TextEncoding;

use std::collections::BTreeMap;

use zweidraehte_ets_files::product::{ProductData, PropertyObject};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::com_object::{ComObjectFlags, ComObjectType};

use crate::ResourceLocation;

/// Product or installation data that cannot be normalized.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProviderError {
    /// The product or the configuration is inconsistent.
    #[error("product data: {0}")]
    ProductData(String),
    /// The product is consistent but uses a feature we do not support.
    #[error("unsupported: {0}")]
    Unsupported(String),
}

/// The mask family of KNX/IP devices: the first digit of their mask.
const IP_MASK_FAMILY: u16 = 5;
/// The mask of a KNXnet/IP router.
const IP_ROUTER_MASK: u16 = 0x091A;

/// One configured device: everything building reads.
#[derive(Debug, Clone)]
pub struct Device {
    /// The first application program, then the second when one is assigned.
    pub applications: Vec<Application>,
    pub individual_address: IndividualAddress,
    pub topology: TopologyConfiguration,
    /// Project-authored ceiling on the APDU length, applied after capability
    /// discovery.
    pub max_apdu: Option<u16>,
    /// Every group-object position from zero, with the active objects'
    /// links.
    pub objects: Vec<GroupObject>,
    /// Typed values of the parameters load-procedure choices test, keyed by
    /// `ParameterRef` ID.
    pub selectors: BTreeMap<String, ProcedureParameter>,
    pub keys: ResolvedKeyMaterial,
    /// Download restrictions derived from the product and its mask in the bound
    /// Master Data.
    // TODO: settle a second application's product too; no compared
    // product with a second application is refused.
    pub programmability: crate::Programmability,
    /// RF capabilities declared by the product hardware. An RF Multi program enables
    /// the corresponding image writes. Before connecting to a slow receiver, the
    /// task requests fast reception
    /// ([`crate::access::DeviceManagement::keep_fast_reception`]).
    pub rf: zweidraehte_ets_files::schema::RfCapabilities,
    /// Whether the product's hardware says it is IP-enabled
    /// (`Hardware/@IsIPEnabled`). Such hardware has a KNXnet/IP side under
    /// any mask, as a KNXnet/IP interface on twisted pair has under its
    /// twisted-pair mask.
    // TODO: every hardware the program is loaded on, not only the selected
    // one; a program shared by IP-enabled and other hardware is not.
    pub hardware_ip_enabled: bool,
    /// The rules that say which quirks this device has. Every device gets
    /// the shipped ones; a caller that knows better replaces or empties
    /// them before a task.
    pub quirks: crate::QuirkCatalog,
}

/// One stored parameter value at its location.
///
/// A device's parameters are in write order: a later record for the same
/// storage overwrites an earlier one's bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameter {
    pub id: String,
    /// Where byte zero of the field lies. Property-backed parameters use
    /// [`crate::AddressSpace::SystemProperty`] by index or
    /// [`crate::AddressSpace::Property`] by type; the builder moves
    /// application-object indices into the application space.
    pub location: ResourceLocation,
    /// The field's first bit within byte zero, counted from the most
    /// significant bit.
    pub bit_offset: u8,
    /// Field width in bits; zero when the type declares none.
    pub size_bits: u16,
    /// The encoded value in device-memory order, before byte-order
    /// reversal. `None` is native null (a binary enumeration without a
    /// value): the field's bytes are owned but keep their background bits.
    pub value: Option<Vec<u8>>,
    /// Whether the product's parameter byte order reverses this value: true
    /// for numeric types.
    pub byte_ordered: bool,
    /// `Some` for raw data, with the declared capacity in bytes. Memory
    /// fields then carry a four-byte length prefix; property fields update
    /// the element count instead.
    pub raw_capacity: Option<u32>,
    /// Whether the user can change this parameter on the device. With
    /// [`crate::DownloadOptions::EXCLUDE_CUSTOMER_ADJUSTABLE`], mark its image bytes
    /// unknown so the download preserves the on-device value.
    pub customer_adjustable: bool,
}

/// One group object position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupObject {
    /// The object number the association table references; also the
    /// object's index in [`Device::objects`].
    pub number: u16,
    /// Whether the configuration uses the object. Inactive positions are
    /// declared but unused objects or numbering gaps.
    pub active: bool,
    pub object_type: ComObjectType,
    /// Flags in the object table's coding, including priority.
    pub flags: ComObjectFlags,
    /// The declared `DPT-…`/`DPST-…` references, verbatim.
    pub datapoint_type: Option<String>,
    /// The object's links in authored order, the sending one first.
    pub links: Vec<GroupLink>,
}

/// One group address linked to an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupLink {
    pub address: GroupAddress,
    /// Whether the object sends on this address. Each object has at most
    /// one sending link.
    pub sending: bool,
}

impl Device {
    /// Normalize one configured device.
    ///
    /// `product` must have its module geometry resolved for the
    /// configuration `encoded` was produced from. The second application,
    /// when the product binds one, becomes the second entry of
    /// [`Device::applications`]; its parameters are not configurable yet.
    pub fn new(
        product: &ProductData,
        installation: InstallationConfiguration,
        encoded: &EncodedConfiguration,
        keys: ResolvedKeyMaterial,
    ) -> Result<Self, ProviderError> {
        let InstallationConfiguration { individual_address, mut object_memberships, topology, max_apdu, .. } =
            installation;

        let mut first = Application::from_product(product)?;
        first.parameters = parameters(product, &encoded.parameters)?;

        let mut applications = vec![first];

        if let Some(second) = product.secondary_application() {
            applications.push(Application::from_product(second)?);
        }

        // Primary links come first, in authored order within each role.
        object_memberships.sort_by_key(|membership| membership.role != MembershipRole::Primary);

        // The roster spans every number up to the highest declared or
        // effective one. Declared objects keep their authored flags but are
        // inactive; effective objects replace them; numbering gaps are blank
        // (low priority, one bit, no flags).
        let count = encoded
            .com_objects
            .iter()
            .map(|object| usize::from(object.number) + 1)
            .chain(product.com_objects().iter().map(|object| usize::from(object.number) + 1))
            .max()
            .unwrap_or(0);
        let mut objects: Vec<GroupObject> = (0..count)
            .map(|number| GroupObject {
                number: number as u16,
                active: false,
                object_type: ComObjectType::Uint1,
                flags: ComObjectFlags::from_byte(0x03),
                datapoint_type: None,
                links: Vec::new(),
            })
            .collect();

        for (object, active) in product
            .com_objects()
            .iter()
            .map(|object| (object, false))
            .chain(encoded.com_objects.iter().map(|object| (object, true)))
        {
            objects[usize::from(object.number)] = GroupObject {
                number: object.number,
                active,
                object_type: object.object_type,
                flags: object.flags,
                datapoint_type: object.datapoint_type.clone(),
                links: Vec::new(),
            };
        }

        for membership in &object_memberships {
            let object = objects
                .iter_mut()
                .find(|object| object.active && object.number == membership.com_object)
                .ok_or_else(|| {
                    ProviderError::ProductData(format!(
                        "group address {} links object {}, which is not in the effective roster",
                        membership.group_address, membership.com_object
                    ))
                })?;

            let sending = membership.role == MembershipRole::Primary;
            if sending && object.links.iter().any(|link| link.sending) {
                return Err(ProviderError::ProductData(format!(
                    "object {} has more than one sending group address",
                    membership.com_object
                )));
            }

            object.links.push(GroupLink { address: membership.group_address, sending });
        }

        let mask =
            product.master_data().and_then(|master_data| master_data.get_mask_version(product.mask_version_id()));

        Ok(Self {
            applications,
            individual_address,
            topology,
            max_apdu,
            objects,
            selectors: encoded.procedure_parameters.clone(),
            keys,
            programmability: crate::Programmability::of(product, mask),
            rf: product.hardware_rf().unwrap_or_default(),
            hardware_ip_enabled: product.hardware_ip_enabled().unwrap_or(false),
            quirks: crate::QuirkCatalog::shipped(),
        })
    }

    /// The mask of the first application program, as its number: the four
    /// hexadecimal digits its identifier starts with.
    fn mask_number(&self) -> Option<u16> {
        let digits = self.applications.first()?.mask_version.strip_prefix("MV-")?.get(..4)?;

        u16::from_str_radix(digits, 16).ok()
    }

    /// Whether the device has a KNXnet/IP side: by its mask, one of the
    /// KNX/IP masks (`5xxxh`) or the KNXnet/IP router's, which is a
    /// twisted-pair mask with KNX/IP on its other side; or by its hardware
    /// ([`Self::hardware_ip_enabled`]) under any other mask. Such a device
    /// has the KNXnet/IP parameter object whatever else it is configured
    /// to; where its mask does not place the object, it is found by its
    /// type.
    pub fn is_ip_enabled(&self) -> bool {
        self.hardware_ip_enabled
            || self.mask_number().is_some_and(|mask| mask >> 12 == IP_MASK_FAMILY || mask == IP_ROUTER_MASK)
    }

    /// Whether the device is a KNXnet/IP router, by its mask.
    pub fn is_ip_router(&self) -> bool {
        self.mask_number() == Some(IP_ROUTER_MASK)
    }

    /// Whether the device's IP side is the tool's to configure: it has a
    /// KNXnet/IP side, and its product does not configure it by its own
    /// parameters.
    ///
    /// The project may still give such a device no configuration
    /// (`topology.ip`), which is how hardware that is not IP-enabled under
    /// an IP mask is said. Its product stays the tool's all the same: none
    /// of the IP parameters is written, an IP Secure product is told to
    /// run every service family plain, and the device gets the default
    /// routing multicast address as its domain.
    pub fn has_tool_managed_ip_configuration(&self) -> bool {
        self.is_ip_enabled()
            && self.applications.first().is_some_and(|first| {
                first.options.ip_configuration().value == zweidraehte_ets_files::product::IpConfigurationMode::Tool
            })
    }

    /// Whether numbers in the device's memory have their least significant
    /// octet first: the byte order of its first program's parameters. A
    /// procedure's range comparison of memory reads its number so. A
    /// device without a program, or with an order the build refuses, is
    /// big-endian.
    pub fn memory_little_endian(&self) -> bool {
        self.applications.first().is_some_and(|first| {
            first.options.parameter_byte_order().value
                == zweidraehte_ets_files::product::ParameterByteOrder::LittleEndian
        })
    }

    /// Select quirks using product metadata before connecting to the device.
    pub fn product_quirks(&self) -> crate::QuirkSet {
        self.quirks.select(&self.quirk_subject())
    }

    /// Select quirks for an individual application program during the build.
    pub(crate) fn quirks_of(&self, application: &Application) -> crate::QuirkSet {
        self.quirks.select(&crate::quirks::Subject::of_product(&application.id, &application.mask_version))
    }

    /// Product identifiers used for quirk matching. A device without an application
    /// program supplies no program identity.
    pub(crate) fn quirk_subject(&self) -> crate::quirks::Subject<'_> {
        self.applications
            .first()
            .map_or_else(Default::default, |first| crate::quirks::Subject::of_product(&first.id, &first.mask_version))
    }
}

// ================================================================================
// Parameter locations
// ================================================================================

/// Attach each encoded value to its location, keeping write order.
///
/// A memory parameter's location is its segment's plus its offset; a
/// property parameter's is the property's, at its offset within the
/// property data.
fn parameters(product: &ProductData, encoded: &[EncodedParameter]) -> Result<Vec<Parameter>, ProviderError> {
    encoded
        .iter()
        .map(|parameter| {
            let raw_capacity = product.raw_data_parameter_max_size(&parameter.id);

            // An empty value of a binary enumeration is native null. Raw data
            // and other parameters keep an empty value as a value.
            let value = (!(parameter.value.is_empty() && product.is_binary_restriction_parameter(&parameter.id)))
                .then(|| parameter.value.clone());
            let customer_adjustable = product.is_customer_adjustable_parameter(&parameter.id);

            if let Some(location) = product.parameters().iter().find(|location| location.id == parameter.id) {
                let segment = product.segment(&location.code_segment).ok_or_else(|| {
                    ProviderError::ProductData(format!(
                        "parameter {} refers to missing segment {}",
                        parameter.id, location.code_segment
                    ))
                })?;
                let base = application::segment_location(product, segment)?;
                let start = base.start().checked_add(location.offset).ok_or_else(|| {
                    ProviderError::ProductData(format!("parameter {} lies beyond its segment's space", parameter.id))
                })?;

                return Ok(Parameter {
                    id: parameter.id.clone(),
                    location: base.with_start(start),
                    bit_offset: location.bit_offset,
                    size_bits: location.size_bits,
                    value,
                    byte_ordered: location.byte_ordered,
                    raw_capacity,
                    customer_adjustable,
                });
            }

            let location =
                product.property_parameters().iter().find(|location| location.id == parameter.id).ok_or_else(|| {
                    ProviderError::ProductData(format!("the configuration supplies unknown parameter {}", parameter.id))
                })?;

            let property = match location.object {
                PropertyObject::Index(index) => {
                    ResourceLocation::system_property(u16::from(index), location.property_id, location.offset)
                }
                // An absent occurrence addresses the first object of the
                // type, as occurrence zero does.
                PropertyObject::Type { object_type, occurrence } => ResourceLocation::property(
                    u16::from(object_type),
                    occurrence.unwrap_or(0),
                    location.property_id,
                    location.offset,
                ),
            };

            Ok(Parameter {
                id: parameter.id.clone(),
                location: property,
                bit_offset: location.bit_offset,
                size_bits: location.size_bits,
                value,
                byte_ordered: location.byte_ordered,
                raw_capacity,
                customer_adjustable,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
