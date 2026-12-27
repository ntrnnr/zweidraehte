//! Values and descriptions of properties, by object index and by object type.

use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::property::{
    PropertyDescriptionRead, PropertyDescriptionResponse as DescriptionParser, PropertyValueHeader,
};
use zweidraehte_proto::messages::apdu::property_ext::{
    PropertyExtDescription, PropertyExtDescriptionHeader, PropertyExtValueHeader, PropertyReturnCode,
};
use zweidraehte_proto::properties::PropertyDescriptionResponse;

use crate::contents::{Access, PropertyData, PropertyId};
use crate::dissect::{Dissect, Read, Response, Service, Write};
use crate::finding::FindingKind;
use crate::scope::Scope;

// ================================================================================
// Pieces
// ================================================================================

/// A property of an object that is addressed by its index.
pub(super) struct IndexedProperty {
    pub object_index: u16,
    pub property_id: u16,
}

impl IndexedProperty {
    /// Only the first object is the same in every device. Which ones follow it
    /// is up to the device (03/05/01 §4.1).
    pub fn object_type(&self) -> Option<InterfaceObjectType> {
        (self.object_index == 0).then_some(InterfaceObjectType::Device)
    }
}

impl Dissect for IndexedProperty {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("property.object_index", "Object index", 8, self.object_index);
        scope.add(&PropertyId { bits: 8, object: self.object_type(), id: self.property_id });
    }
}

/// A property of an object that is addressed by its type, as the extended
/// services do.
pub(super) struct TypedProperty {
    pub object_type: u16,
    pub object_instance: u16,
    pub property_id: u16,
}

impl TypedProperty {
    pub fn object_type(&self) -> InterfaceObjectType {
        InterfaceObjectType::from(self.object_type)
    }
}

impl Dissect for TypedProperty {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.object_type());
        scope.number("property.object_instance", "Object instance", 12, self.object_instance);
        scope.add(&PropertyId { bits: 12, object: Some(self.object_type()), id: self.property_id });
    }
}

/// Which elements of the array are meant.
struct ElementRange {
    count_bits: usize,
    count: u16,
    start_bits: usize,
    start: u16,
    /// In an answer, no elements mean that the request is refused.
    is_answer: bool,
}

impl Dissect for ElementRange {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("property.count", "Number of elements", self.count_bits, self.count);
        if self.is_answer && self.count == 0 {
            scope.finding_here(FindingKind::Refused);
        }
        scope.number("property.start", "Start index", self.start_bits, self.start);
    }
}

/// Data type and size, which both descriptions have. Only the width of the
/// number of elements differs.
struct Description {
    is_writeable: bool,
    data_type: u8,
    reserved_bits: usize,
    max_elements_bits: usize,
    max_elements: u16,
    read_level: u8,
    write_level: u8,
}

impl Dissect for Description {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.flag("property.writeable", "Write enabled", self.is_writeable, ["No", "Yes"]);
        scope.reserved(1);
        scope.number("property.type", "Property data type", 6, self.data_type);
        if self.reserved_bits > 0 {
            scope.reserved(self.reserved_bits);
        }
        scope.number("property.max_elements", "Maximum number of elements", self.max_elements_bits, self.max_elements);
        scope.number("property.read_level", "Read level", 4, self.read_level);
        scope.number("property.write_level", "Write level", 4, self.write_level);

        // Type 0 exists, but no property without room for an element does.
        if self.data_type == 0 && self.max_elements == 0 {
            scope.finding(FindingKind::Refused);
        }
    }
}

// ================================================================================
// A_PropertyValue_*
// ================================================================================

impl From<&PropertyValueHeader> for IndexedProperty {
    fn from(header: &PropertyValueHeader) -> Self {
        Self { object_index: header.object_idx, property_id: header.prop_id }
    }
}

fn element_range(header: &PropertyValueHeader, is_answer: bool) -> ElementRange {
    ElementRange { count_bits: 4, count: header.count, start_bits: 12, start: header.start_idx, is_answer }
}

fn indexed_data(header: &PropertyValueHeader, access: Access) -> PropertyData {
    PropertyData {
        object: IndexedProperty::from(header).object_type(),
        property_id: header.prop_id,
        start_index: header.start_idx,
        access,
    }
}

impl Dissect for Read<PropertyValueHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&IndexedProperty::from(&self.0));
        scope.add(&element_range(&self.0, false));
    }
}

impl Service<'_> for Read<PropertyValueHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyValueHeader::parse(message).map(Self)
    }
}

impl Dissect for Write<PropertyValueHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&IndexedProperty::from(&self.0));
        scope.add(&element_range(&self.0, false));
        scope.add(&indexed_data(&self.0, Access::Write));
    }
}

impl Service<'_> for Write<PropertyValueHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyValueHeader::parse(message).map(Self)
    }
}

impl Dissect for Response<PropertyValueHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&IndexedProperty::from(&self.0));
        scope.add(&element_range(&self.0, true));
        scope.add(&indexed_data(&self.0, Access::Response));
    }
}

impl Service<'_> for Response<PropertyValueHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyValueHeader::parse(message).map(Self)
    }
}

// ================================================================================
// A_PropertyExtValue_*
// ================================================================================

impl Dissect for PropertyExtValueHeader {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&TypedProperty {
            object_type: self.object_type,
            object_instance: self.object_instance,
            property_id: self.prop_id,
        });
        scope.add(&ElementRange {
            count_bits: 8,
            count: self.count.into(),
            start_bits: 16,
            start: self.start_idx,
            // The return code behind it says what is wrong.
            is_answer: false,
        });
    }
}

fn typed_data(header: &PropertyExtValueHeader, access: Access) -> PropertyData {
    PropertyData {
        object: Some(InterfaceObjectType::from(header.object_type)),
        property_id: header.prop_id,
        start_index: header.start_idx,
        access,
    }
}

/// A return code takes the place of the data in every confirmation of a write,
/// and in a response without elements (03/03/07 §3.4.5.5).
fn return_code_for_data(scope: &mut Scope<'_>) {
    scope.add_parsed(scope.remaining().first().map(|&code| PropertyReturnCode::from(code)));
}

impl Dissect for Read<PropertyExtValueHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
    }
}

impl Service<'_> for Read<PropertyExtValueHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyExtValueHeader::parse(message).map(Self)
    }
}

impl Dissect for Write<PropertyExtValueHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        scope.add(&typed_data(&self.0, Access::Write));
    }
}

impl Service<'_> for Write<PropertyExtValueHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyExtValueHeader::parse(message).map(Self)
    }
}

/// The answer to a write.
pub(super) struct WriteConfirmation(PropertyExtValueHeader);

impl Dissect for WriteConfirmation {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        return_code_for_data(scope);
    }
}

impl Service<'_> for WriteConfirmation {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyExtValueHeader::parse(message).map(Self)
    }
}

impl Dissect for Response<PropertyExtValueHeader> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        if self.0.count == 0 {
            return_code_for_data(scope);
        } else {
            scope.add(&typed_data(&self.0, Access::Response));
        }
    }
}

impl Service<'_> for Response<PropertyExtValueHeader> {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyExtValueHeader::parse(message).map(Self)
    }
}

/// A value that nobody asked for, so it cannot refuse anything.
pub(super) struct Report(PropertyExtValueHeader);

impl Dissect for Report {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
        scope.add(&typed_data(&self.0, Access::Response));
    }
}

impl Service<'_> for Report {
    fn parse(message: &[u8]) -> Option<Self> {
        PropertyExtValueHeader::parse(message).map(Self)
    }
}

// ================================================================================
// A_PropertyDescription_*, A_PropertyExtDescription_*
// ================================================================================

impl Dissect for PropertyDescriptionRead {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&IndexedProperty { object_index: self.object_idx, property_id: self.prop_id });
        scope.number("property.index", "Property index", 8, self.prop_idx);
    }
}

impl Service<'_> for PropertyDescriptionRead {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

impl Dissect for PropertyDescriptionResponse {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&IndexedProperty { object_index: self.object_idx, property_id: self.prop_id });
        scope.number("property.index", "Property index", 8, self.prop_idx);
        scope.add(&Description {
            is_writeable: self.writeable,
            data_type: self.pdt,
            reserved_bits: 4,
            max_elements_bits: 12,
            max_elements: self.max_elements,
            read_level: self.read_level,
            write_level: self.write_level,
        });
    }
}

impl Service<'_> for PropertyDescriptionResponse {
    fn parse(message: &[u8]) -> Option<Self> {
        DescriptionParser::parse(message)
    }
}

/// Which description of a property is meant, with which both services begin.
impl Dissect for PropertyExtDescriptionHeader {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&TypedProperty {
            object_type: self.object_type,
            object_instance: self.object_instance,
            property_id: self.prop_id,
        });
        scope.number("property.description_type", "Description type", 4, self.desc_type);
        scope.number("property.index", "Property index", 12, self.prop_idx);
    }
}

impl Service<'_> for PropertyExtDescriptionHeader {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

impl Dissect for PropertyExtDescription {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&PropertyExtDescriptionHeader {
            object_type: self.object_type,
            object_instance: self.object_instance,
            prop_id: self.prop_id,
            desc_type: self.desc_type,
            prop_idx: self.prop_idx,
        });
        scope.number("property.dpt_main", "Datapoint type, main number", 16, self.dpt_main);
        scope.number("property.dpt_sub", "Datapoint type, sub number", 16, self.dpt_sub);
        scope.add(&Description {
            is_writeable: self.writeable,
            data_type: self.pdt,
            reserved_bits: 0,
            max_elements_bits: 16,
            max_elements: self.max_elements,
            read_level: self.read_level,
            write_level: self.write_level,
        });
    }
}

impl Service<'_> for PropertyExtDescription {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}
