//! What is known of a device.

use std::collections::BTreeMap;

use zweidraehte_download::access::{AccessError, AccessErrorKind, PropertyDescription};
use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::pdt::PropertyDataType;
use zweidraehte_proto::pid;

use crate::MemoryService;

/// All that was read from a device, and what it did not give.
///
/// It never has a key: properties for keys are [withheld](Reading::Withheld).
/// Memory is not looked through for them, as nothing says where a device would
/// have one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Snapshot {
    /// Device descriptor type 0, the mask version.
    pub mask_version: u16,
    /// What the last connection was granted for its key, 0 being the most. Not
    /// read if it had none. A device without access levels does not answer.
    pub access_level: Reading<u8>,
    /// The interface objects by their index, as far as they were found.
    pub objects: Vec<Object>,
    /// Whether [`objects`](Self::objects) are all that there are.
    pub has_all_objects: bool,
    /// Properties that were asked for by their number, with the index of their
    /// object. They are apart from the others, whose place is their index.
    pub(crate) by_number: Vec<(u16, Property)>,
    pub memory: Memory,
    /// Whether longer frames than those of 15 octets get to the device and back.
    /// `None` as long as nobody tried. It is about the way to it, and not about
    /// the device, but costs a long wait to find out.
    pub(crate) passes_long_frames: Option<bool>,
}

/// What became of asking for a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reading<T> {
    /// Nobody asked yet.
    #[default]
    NotRead,
    /// The device gave it. It can be empty.
    Read(T),
    /// The device answered that it does not give it, with the reason.
    Refused(String),
    /// The device did not answer, or not with what was asked for.
    Failed(String),
    /// It is a key or a password, and is not asked for.
    Withheld,
}

/// An interface object.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Object {
    /// Its place in [`Snapshot::objects`], by which the device is asked for it.
    pub index: u16,
    pub object_type: Reading<InterfaceObjectType>,
    /// In the order of the device, as far as they were found.
    pub properties: Vec<Property>,
    /// Whether [`properties`](Self::properties) are all that there are.
    pub has_all_properties: bool,
}

/// A property as the device describes it, and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Property {
    pub description: PropertyDescription,
    /// Whether the device gave the [`description`](Self::description). If not,
    /// it has nothing but the number.
    pub is_described: bool,
    pub value: Reading<Value>,
}

/// The value of a property.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Value {
    /// How many elements the property has now.
    pub elements: u16,
    /// The first elements, one behind the other. A long table is not read to its
    /// end, see [`is_whole`](Self::is_whole).
    pub octets: Vec<u8>,
    /// How many elements are in [`octets`](Self::octets).
    pub read_elements: u16,
}

/// The octets of the memory that were asked for.
///
/// They are kept apart by the service they were asked with, since not every
/// device has the same memory behind all of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Memory(BTreeMap<(MemoryService, u32), Reading<u8>>);

impl Snapshot {
    /// Nothing but the mask is known.
    pub fn new(mask_version: u16) -> Self {
        Self {
            mask_version,
            access_level: Reading::NotRead,
            objects: Vec::new(),
            has_all_objects: false,
            by_number: Vec::new(),
            memory: Memory::default(),
            passes_long_frames: None,
        }
    }

    /// Whether all objects and properties of the device are listed.
    pub fn is_scanned(&self) -> bool {
        self.has_all_objects && self.objects.iter().all(|object| object.has_all_properties)
    }

    pub fn object(&self, index: u16) -> Option<&Object> {
        self.objects.get(usize::from(index))
    }

    pub fn property(&self, object: u16, property_id: u16) -> Option<&Property> {
        self.listed(object, property_id).or_else(|| {
            let mut by_number = self.by_number.iter();
            let (_, property) = by_number.find(|(of, property)| (*of, property.id()) == (object, property_id))?;

            Some(property)
        })
    }

    fn listed(&self, object: u16, property_id: u16) -> Option<&Property> {
        self.object(object)?.properties.iter().find(|property| property.id() == property_id)
    }

    /// The properties that were asked for by their number and that no object
    /// lists, with the index of their object.
    pub fn unlisted(&self) -> impl Iterator<Item = (u16, &Property)> {
        let by_number = self.by_number.iter().map(|(object, property)| (*object, property));

        by_number.filter(|(object, property)| self.listed(*object, property.id()).is_none())
    }

    /// Begin a new scan. What was asked for by its number or address stays.
    pub fn forget_objects(&mut self) {
        self.objects.clear();
        self.has_all_objects = false;
    }

    /// Forget what the properties and the memory hold, but not which properties
    /// there are.
    pub fn forget_contents(&mut self) {
        let listed = self.objects.iter_mut().flat_map(|object| &mut object.properties);

        for property in listed.chain(self.by_number.iter_mut().map(|(_, property)| property)) {
            // That something is a key does not change.
            if property.value != Reading::Withheld {
                property.value = Reading::NotRead;
            }
        }
        self.memory = Memory::default();
    }

    pub(crate) fn property_mut(&mut self, object: u16, property_id: u16) -> Option<&mut Property> {
        if self.listed(object, property_id).is_some() {
            let mut properties = self.objects.get_mut(usize::from(object))?.properties.iter_mut();

            return properties.find(|property| property.id() == property_id);
        }

        let mut by_number = self.by_number.iter_mut();
        let (_, property) = by_number.find(|(of, property)| (*of, property.id()) == (object, property_id))?;

        Some(property)
    }
}

impl<T> Reading<T> {
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Read(value) => Some(value),
            _ => None,
        }
    }

    /// Why there is no value although it was asked for.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Refused(reason) | Self::Failed(reason) => Some(reason),
            _ => None,
        }
    }
}

impl<T> From<&AccessError> for Reading<T> {
    fn from(error: &AccessError) -> Self {
        if is_refusal(error) { Self::Refused(error.message.clone()) } else { Self::Failed(error.message.clone()) }
    }
}

/// Whether the device answered, although not with a value. After anything else
/// the connection can be gone.
pub(crate) fn is_refusal(error: &AccessError) -> bool {
    matches!(
        error.kind,
        AccessErrorKind::ResourceUnavailable
            | AccessErrorKind::ValueVoid
            | AccessErrorKind::WriteProtected
            | AccessErrorKind::ResourceNotFound
            | AccessErrorKind::ControlFailed
            | AccessErrorKind::MemoryRefused
    )
}

impl Object {
    pub(crate) fn new(index: u16, object_type: Reading<InterfaceObjectType>) -> Self {
        Self { index, object_type, properties: Vec::new(), has_all_properties: false }
    }

    /// The name the standard has for `property_id` in this object.
    pub fn property_name(&self, property_id: u16) -> Option<&'static str> {
        pid::name(self.object_type.value().copied(), property_id)
    }
}

impl Property {
    pub(crate) fn new(description: PropertyDescription) -> Self {
        Self { description, is_described: true, value: Reading::NotRead }
    }

    /// One that the device does not describe, but may have all the same.
    pub(crate) fn undescribed(property_id: u16) -> Self {
        // The data type has no width, so one element is taken as it comes.
        let description = PropertyDescription {
            property_id,
            pdt: PropertyDataType::ESCAPE.0,
            max_elements: 1,
            writable: true,
            read_level: 0,
            write_level: 0,
        };

        Self { description, is_described: false, value: Reading::NotRead }
    }

    /// The property ID.
    pub fn id(&self) -> u16 {
        self.description.property_id
    }

    pub fn data_type(&self) -> PropertyDataType {
        PropertyDataType(self.description.pdt)
    }

    /// Whether it is called instead of read (`PDT_FUNCTION`).
    pub fn is_function(&self) -> bool {
        self.data_type() == PropertyDataType::FUNCTION
    }
}

impl Value {
    /// Whether all elements were read.
    pub fn is_whole(&self) -> bool {
        self.read_elements == self.elements
    }
}

impl Memory {
    /// What is known of the octet at `address`.
    pub fn octet(&self, service: MemoryService, address: u32) -> &Reading<u8> {
        self.0.get(&(service, address)).unwrap_or(&Reading::NotRead)
    }

    /// All that was asked for with `service`, by the address.
    pub fn octets(&self, service: MemoryService) -> impl Iterator<Item = (u32, &Reading<u8>)> {
        self.0.range((service, 0)..(service, service.end())).map(|((_, address), octet)| (*address, octet))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn keep(&mut self, service: MemoryService, address: u32, octets: impl IntoIterator<Item = Reading<u8>>) {
        self.0.extend((address..).zip(octets).map(|(address, octet)| ((service, address), octet)));
    }
}
