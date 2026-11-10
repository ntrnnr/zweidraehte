//! Resource locations: where a byte lives on the device.
//!
//! A location is the tuple `(space, object, occurrence, property, start,
//! pointer)`. Which fields are significant depends on the address space, and
//! ordering and equality look only at those. Two locations that differ in an
//! insignificant field are the same location.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

/// The address space of a [`ResourceLocation`].
///
/// The declaration order is the sort order of locations; do not reorder.
/// Exhaustive by design: the set of spaces is fixed by Master Data's schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressSpace {
    None,
    /// Absolute memory, `start` is the address.
    StandardMemory,
    /// User memory, `start` is the address.
    UserMemory,
    /// Property of an indexed interface object; `object` is the index.
    SystemProperty,
    /// Property of an application interface object; `object` is the index
    /// minus the mask's first application object index.
    AppProperty,
    /// Line-coupler slave memory.
    LcSlaveMemory,
    /// Line-coupler filter-table memory.
    LcFilterMemory,
    /// Analog input; `start` is the channel.
    Adc,
    /// No bus access; `start` is the value.
    Constant,
    /// Indirection through another resource.
    Pointer,
    /// Property of an interface object by type; `object` is the type.
    Property,
    /// Memory relative to the base an indexed load state machine allocated;
    /// `object` is the state machine's object index.
    RelativeMemory,
    /// As [`AddressSpace::RelativeMemory`], selecting the object by type.
    RelativeMemoryByObjectType,
}

impl AddressSpace {
    /// The space's name in Master Data's schema. Stored digests are taken
    /// over these names, so they never change.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::StandardMemory => "StandardMemory",
            Self::UserMemory => "UserMemory",
            Self::SystemProperty => "SystemProperty",
            Self::AppProperty => "AppProperty",
            Self::LcSlaveMemory => "LcSlaveMemory",
            Self::LcFilterMemory => "LcFilterMemory",
            Self::Adc => "Adc",
            Self::Constant => "Constant",
            Self::Pointer => "Pointer",
            Self::Property => "Property",
            Self::RelativeMemory => "RelativeMemory",
            Self::RelativeMemoryByObjectType => "RelativeMemoryByObjectType",
        }
    }

    /// Spaces in which `object` takes part in identity.
    const fn has_object(self) -> bool {
        matches!(
            self,
            Self::SystemProperty
                | Self::AppProperty
                | Self::Property
                | Self::RelativeMemory
                | Self::RelativeMemoryByObjectType
        )
    }

    /// Spaces in which `occurrence` takes part in identity.
    const fn has_occurrence(self) -> bool {
        matches!(self, Self::Property | Self::RelativeMemoryByObjectType)
    }

    /// Spaces in which `property_id` takes part in identity.
    pub const fn is_property(self) -> bool {
        matches!(self, Self::SystemProperty | Self::AppProperty | Self::Property)
    }
}

/// Start offset naming element zero of an array property, its element count.
/// Only the low 24 bits are compared.
pub const PROPERTY_COUNT_START: u32 = 0xFFFF_FFFE;

/// Where a resource or image segment lives on the device.
#[derive(Debug, Clone, Copy)]
pub struct ResourceLocation {
    space: AddressSpace,
    object: u16,
    occurrence: u16,
    property_id: u16,
    start: u32,
    /// Identifier of the resource a [`AddressSpace::Pointer`] location refers
    /// to, assigned by the profile. It takes no part in ordering or equality.
    pointer: u32,
}

impl ResourceLocation {
    pub const NONE: Self = Self::new(AddressSpace::None, 0, 0, 0, 0);

    const fn new(space: AddressSpace, object: u16, occurrence: u16, property_id: u16, start: u32) -> Self {
        Self { space, object, occurrence, property_id, start, pointer: 0 }
    }

    /// Absolute memory of the given kind.
    ///
    /// # Panics
    ///
    /// When `space` is not one of the memory-like spaces addressed by `start`
    /// alone.
    pub const fn memory(space: AddressSpace, start: u32) -> Self {
        assert!(matches!(
            space,
            AddressSpace::StandardMemory
                | AddressSpace::UserMemory
                | AddressSpace::LcSlaveMemory
                | AddressSpace::LcFilterMemory
                | AddressSpace::Adc
                | AddressSpace::Constant
        ));

        Self::new(space, 0, 0, 0, start)
    }

    pub const fn standard_memory(start: u32) -> Self {
        Self::memory(AddressSpace::StandardMemory, start)
    }

    pub const fn system_property(index: u16, property_id: u16, offset: u32) -> Self {
        Self::new(AddressSpace::SystemProperty, index, 0, property_id, offset)
    }

    pub const fn app_property(app_index: u16, property_id: u16, offset: u32) -> Self {
        Self::new(AddressSpace::AppProperty, app_index, 0, property_id, offset)
    }

    pub const fn property(object_type: u16, occurrence: u16, property_id: u16, offset: u32) -> Self {
        Self::new(AddressSpace::Property, object_type, occurrence, property_id, offset)
    }

    pub const fn relative_memory(load_state_machine: u16, offset: u32) -> Self {
        Self::new(AddressSpace::RelativeMemory, load_state_machine, 0, 0, offset)
    }

    pub const fn relative_memory_by_object_type(object_type: u16, occurrence: u16, offset: u32) -> Self {
        Self::new(AddressSpace::RelativeMemoryByObjectType, object_type, occurrence, 0, offset)
    }

    pub const fn pointer(resource: u32) -> Self {
        let mut location = Self::new(AddressSpace::Pointer, 0, 0, 0, 0);
        location.pointer = resource;

        location
    }

    pub const fn space(&self) -> AddressSpace {
        self.space
    }

    pub const fn object(&self) -> u16 {
        self.object
    }

    pub const fn occurrence(&self) -> u16 {
        self.occurrence
    }

    pub const fn property_id(&self) -> u16 {
        self.property_id
    }

    pub const fn start(&self) -> u32 {
        self.start
    }

    pub const fn pointer_resource(&self) -> u32 {
        self.pointer
    }

    /// The same location `delta` bytes further on. Offsets wrap like the
    /// unsigned 32-bit start they modify.
    pub const fn offset(&self, delta: i64) -> Self {
        let mut location = *self;
        location.start = self.start.wrapping_add(delta as u32);

        location
    }

    /// The same location with another start.
    pub const fn with_start(&self, start: u32) -> Self {
        let mut location = *self;
        location.start = start;

        location
    }

    /// Whether `start` names an array property's element count.
    pub const fn is_property_count_start(start: u32) -> bool {
        start & 0x00FF_FFFF == PROPERTY_COUNT_START & 0x00FF_FFFF
    }

    /// The element-count location of this property, or `None` outside the
    /// property spaces.
    pub const fn property_count(&self) -> Option<Self> {
        if self.space.is_property() { Some(self.with_start(PROPERTY_COUNT_START)) } else { None }
    }

    /// Express an indexed application object through
    /// [`AddressSpace::AppProperty`]. Other locations stay unchanged.
    pub const fn to_app_property(&self, first_app_object: u16) -> Self {
        if !matches!(self.space, AddressSpace::SystemProperty) || self.object < first_app_object {
            return *self;
        }

        Self::app_property(self.object - first_app_object, self.property_id, self.start)
    }

    /// Express an application object through
    /// [`AddressSpace::SystemProperty`]. Other locations stay unchanged.
    pub const fn to_system_property(&self, first_app_object: u16) -> Self {
        if !matches!(self.space, AddressSpace::AppProperty) {
            return *self;
        }

        Self::system_property(self.object.wrapping_add(first_app_object), self.property_id, self.start)
    }

    /// Whether both locations name the same address space instance: the same
    /// space, and the same object, occurrence and property where they apply.
    pub fn same_address_space(&self, other: &Self) -> bool {
        self.space == other.space
            && (!self.space.has_object() || self.object == other.object)
            && (!self.space.has_occurrence() || self.occurrence == other.occurrence)
            && (!self.space.is_property() || self.property_id == other.property_id)
    }

    /// The fields that take part in ordering and equality, in comparison
    /// order: space, object, occurrence, property, start.
    fn key(&self) -> (AddressSpace, u16, u16, u16, u32) {
        let space = self.space;
        (
            space,
            if space.has_object() { self.object } else { 0 },
            if space.has_occurrence() { self.occurrence } else { 0 },
            if space.is_property() { self.property_id } else { 0 },
            self.start,
        )
    }
}

impl PartialEq for ResourceLocation {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for ResourceLocation {}

impl Ord for ResourceLocation {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for ResourceLocation {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for ResourceLocation {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

/// A byte range starting at a location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageRange {
    pub location: ResourceLocation,
    pub size: u32,
}

impl ImageRange {
    pub const fn new(location: ResourceLocation, size: u32) -> Self {
        Self { location, size }
    }

    /// Whether the ranges share at least one byte of the same address space.
    ///
    /// The test is one-sided around this range's start: `self` must begin
    /// before `other` ends and `other` must begin strictly before `self`
    /// ends. An empty `self` therefore overlaps only a range that starts
    /// strictly before it; image lookups find equal starts separately.
    ///
    /// Ends are computed in wrapping 32-bit arithmetic. An element-count
    /// range at [`PROPERTY_COUNT_START`] thus ends at 0 and overlaps nothing;
    /// such segments are only ever found by their exact location.
    pub fn overlaps(&self, other: &Self) -> bool {
        let start = self.location.start;
        let other_start = other.location.start;

        self.location.same_address_space(&other.location)
            && start < other_start.wrapping_add(other.size)
            && other_start < start.wrapping_add(self.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insignificant_fields_take_no_part_in_identity() {
        let memory = ResourceLocation::standard_memory(0x100);
        let mut other = memory;
        other.object = 7;
        other.property_id = 13;

        assert_eq!(memory, other);
        assert_eq!(memory.cmp(&other), Ordering::Equal);
        assert_ne!(ResourceLocation::system_property(4, 13, 0), ResourceLocation::system_property(4, 12, 0));
        assert_ne!(ResourceLocation::property(6, 0, 52, 0), ResourceLocation::property(6, 1, 52, 0));
        assert_eq!(ResourceLocation::pointer(1), ResourceLocation::pointer(2));
    }

    #[test]
    fn ordering_is_space_then_object_occurrence_property_start() {
        let mut locations = vec![
            ResourceLocation::relative_memory(1, 0),
            ResourceLocation::property(6, 1, 52, 0),
            ResourceLocation::property(6, 0, 53, 0),
            ResourceLocation::property(6, 0, 52, 4),
            ResourceLocation::app_property(0, 13, 0),
            ResourceLocation::system_property(0, 11, 0),
            ResourceLocation::standard_memory(0x4000),
            ResourceLocation::standard_memory(0x0100),
            ResourceLocation::NONE,
        ];
        locations.sort();

        assert_eq!(locations, [
            ResourceLocation::NONE,
            ResourceLocation::standard_memory(0x0100),
            ResourceLocation::standard_memory(0x4000),
            ResourceLocation::system_property(0, 11, 0),
            ResourceLocation::app_property(0, 13, 0),
            ResourceLocation::property(6, 0, 52, 4),
            ResourceLocation::property(6, 0, 53, 0),
            ResourceLocation::property(6, 1, 52, 0),
            ResourceLocation::relative_memory(1, 0),
        ]);
    }

    #[test]
    fn application_object_views_convert_both_ways() {
        let indexed = ResourceLocation::system_property(6, 13, 2);
        let application = indexed.to_app_property(6);

        assert_eq!(application, ResourceLocation::app_property(0, 13, 2));
        assert_eq!(application.to_system_property(6), indexed);
        assert_eq!(
            ResourceLocation::system_property(5, 13, 0).to_app_property(6).space(),
            AddressSpace::SystemProperty
        );
    }

    #[test]
    fn property_count_sentinel_compares_low_24_bits() {
        assert!(ResourceLocation::is_property_count_start(0xFFFF_FFFE));
        assert!(ResourceLocation::is_property_count_start(0x00FF_FFFE));
        assert!(!ResourceLocation::is_property_count_start(0xFFFF_FFFF));
        assert_eq!(
            ResourceLocation::property(11, 0, 53, 0).property_count().map(|count| count.start()),
            Some(PROPERTY_COUNT_START)
        );
        assert_eq!(ResourceLocation::standard_memory(0).property_count(), None);
    }

    #[test]
    fn overlap_needs_same_space_and_a_shared_byte() {
        let range = |start, size| ImageRange::new(ResourceLocation::standard_memory(start), size);

        assert!(range(0x100, 4).overlaps(&range(0x102, 4)));
        assert!(range(0x102, 4).overlaps(&range(0x100, 4)));
        assert!(!range(0x100, 2).overlaps(&range(0x102, 2)));
        assert!(range(0x101, 0).overlaps(&range(0x100, 4)));
        assert!(!range(0x100, 0).overlaps(&range(0x100, 4)));
        assert!(
            !ImageRange::new(ResourceLocation::system_property(4, 13, 0), 4)
                .overlaps(&ImageRange::new(ResourceLocation::system_property(4, 12, 0), 4))
        );

        let count = ImageRange::new(ResourceLocation::property(11, 0, 53, PROPERTY_COUNT_START), 2);
        assert!(!count.overlaps(&count));
    }
}
