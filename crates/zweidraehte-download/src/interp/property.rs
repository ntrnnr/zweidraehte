//! Property controls: selectors, widths, element ranges and the property
//! write path.

use zweidraehte_ets_files::schema::{
    LdCtrlClearLCFilterTable, LdCtrlInvokeFunctionProp, LdCtrlLoadImageProp, LdCtrlReadFunctionProp, LdCtrlWriteProp,
};

use super::{Descriptor, ExecutionErrorKind, Failure, Outcome, ProcedureRun, Target};
use crate::access::{AccessErrorKind, DeviceManagement, ObjectSelector};
use crate::location::{PROPERTY_COUNT_START, ResourceLocation};
use zweidraehte_proto::pdt::PropertyDataType;

/// The type an object of no known type reports.
const UNKNOWN_OBJECT_TYPE: u16 = 0xFFFF;
/// Exclusive upper bound on the object index used during enumeration.
const OBJECT_INDEX_END: u16 = 255;

/// The RF medium object and its mode property.
const RF_MEDIUM: u16 = 19;
const RF_MODE: u16 = 51;

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    fn is_rf_medium(&self, object: ObjectSelector) -> bool {
        match object {
            ObjectSelector::Type { object_type, .. } => object_type == RF_MEDIUM,
            ObjectSelector::Index(index) => self.target.object_type_at(index) == Some(RF_MEDIUM),
        }
    }
}

/// The device object's IO list (PID_IO_LIST): object types by index.
const IO_LIST: u16 = 71;
/// PID_OBJECT_TYPE.
const OBJECT_TYPE: u16 = 1;

/// A property of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PropertyRef {
    pub(super) object: ObjectSelector,
    pub(super) pid: u16,
}

pub(super) fn selector(
    index: Option<u8>,
    object_type: Option<u16>,
    occurrence: Option<u16>,
) -> Outcome<ObjectSelector> {
    match (index, object_type) {
        (Some(index), _) => Ok(ObjectSelector::Index(u16::from(index))),
        (None, Some(object_type)) => Ok(ObjectSelector::Type { object_type, occurrence: occurrence.unwrap_or(0) }),
        (None, None) => Err(Failure::invalid("a property control without an object")),
    }
}

/// Image location containing the property's bytes.
pub(super) fn image_location(object: ObjectSelector, pid: u16, start: u32) -> ResourceLocation {
    match object {
        ObjectSelector::Index(index) => ResourceLocation::system_property(index, pid, start),
        ObjectSelector::Type { object_type, occurrence } => {
            ResourceLocation::property(object_type, occurrence, pid, start)
        }
    }
}

impl<D: DeviceManagement> Target<'_, D> {
    // ====================================================================
    // Objects
    // ====================================================================

    /// The index of a type-addressed object.
    ///
    /// A profile that discovers objects by the IO list asks it first, every
    /// time. Otherwise, or on a device without one, objects are enumerated
    /// through PID 1 from the first index the profile does not place, and
    /// the find is remembered.
    pub(crate) async fn locate(&mut self, object_type: u16, occurrence: u16) -> Outcome<u16> {
        // A device listing its objects is asked until it answers once; the
        // list then decides alone.
        if self.profile.discovers_objects_by_io_list() && self.session.io_list.is_none() {
            self.session.io_list = self.read_io_list().await?;
        }

        if let Some(list) = &self.session.io_list {
            return list
                .iter()
                .enumerate()
                .filter(|(_, listed)| **listed == object_type)
                .nth(usize::from(occurrence))
                .map(|(index, _)| index as u16)
                .ok_or_else(|| missing_object(object_type, occurrence));
        }

        let profile_objects = self.profile.interface_objects();
        if let Some(object) = profile_objects
            .iter()
            .filter(|object| object.object_type == object_type && object.index.is_some())
            .nth(usize::from(occurrence))
        {
            return Ok(u16::from(object.index.expect("filtered")));
        }

        let mut index =
            profile_objects.iter().filter_map(|object| object.index).max().map_or(0, |last| u16::from(last) + 1);
        let mut seen = 0;

        loop {
            // The search ends behind index 254 at the latest. A device
            // ends it earlier by having no object at an index; one that
            // answers at every index would never end it.
            if index >= OBJECT_INDEX_END {
                return Err(missing_object(object_type, occurrence));
            }

            // Each index's type is read once; later searches walk the
            // scanned indices again without asking the device. An object
            // of unknown type (FFFFh) is asked again every time.
            let reported = match self.session.scanned_types.get(&index) {
                Some(reported) => *reported,
                None => match self.device.read_property(ObjectSelector::Index(index), OBJECT_TYPE, 1, 1, 2).await {
                    Ok(bytes) if bytes.len() >= 2 => u16::from_be_bytes([bytes[0], bytes[1]]),
                    Ok(_) => return Err(Failure::invalid("an object type of fewer than two bytes")),
                    Err(error)
                        if matches!(error.kind, AccessErrorKind::ResourceUnavailable | AccessErrorKind::ValueVoid) =>
                    {
                        return Err(missing_object(object_type, occurrence));
                    }
                    Err(error) => return Err(error.into()),
                },
            };

            if reported != UNKNOWN_OBJECT_TYPE {
                self.session.scanned_types.insert(index, reported);
            }

            if reported == object_type {
                if seen == occurrence {
                    return Ok(index);
                }

                seen += 1;
            }

            index += 1;
        }
    }

    /// The device's IO list, or `None` when it has none to read.
    async fn read_io_list(&mut self) -> Outcome<Option<Vec<u16>>> {
        let Ok(count) = self.device.read_property(ObjectSelector::Index(0), IO_LIST, 0, 1, 2).await else {
            return Ok(None);
        };

        let count = u16::from_be_bytes([count.first().copied().unwrap_or(0), count.get(1).copied().unwrap_or(0)]);

        let list = if count == 0 {
            Vec::new()
        } else {
            let Ok(list) = self.device.read_property(ObjectSelector::Index(0), IO_LIST, 1, count, 2).await else {
                return Ok(None);
            };

            list.chunks_exact(2).map(|entry| u16::from_be_bytes([entry[0], entry[1]])).collect()
        };

        Ok(Some(list))
    }

    /// The indexed form of `object`.
    pub(super) async fn indexed(&mut self, object: ObjectSelector) -> Outcome<u16> {
        match object {
            ObjectSelector::Index(index) => Ok(index),
            ObjectSelector::Type { object_type, occurrence } => self.locate(object_type, occurrence).await,
        }
    }

    // ====================================================================
    // Widths
    // ====================================================================

    /// The property data type of a property, from declarations, then the
    /// profile, then the device's own description.
    pub(super) async fn pdt(&mut self, object: ObjectSelector, pid: u16) -> Outcome<PropertyDataType> {
        if let Some(pdt) = self.known_pdt(object, pid) {
            return Ok(pdt);
        }

        // A type-addressed property is described by type over extended
        // services on a long frame. Otherwise the object is located on
        // every lookup and the description cached by index.
        let target = match object {
            ObjectSelector::Type { object_type, occurrence }
                if self.service_apdu() <= 15 || !self.profile.supports_property_extended_services() =>
            {
                let indexed = ObjectSelector::Index(self.locate(object_type, occurrence).await?);
                if let Some(pdt) = self.known_pdt(indexed, pid) {
                    return Ok(pdt);
                }

                indexed
            }
            object => object,
        };

        let description = self.device.describe_property(target, pid).await?;
        self.session
            .descriptors
            .insert(super::Session::descriptor_key(target, pid), Descriptor { pdt: description.pdt });

        Ok(PropertyDataType(description.pdt))
    }

    /// The property data type known without asking the device: declared,
    /// in the profile, or defined by Master Data.
    ///
    /// A type-addressed property takes Master Data's single type for its
    /// object type before anything declared or described. An indexed one
    /// takes the type its mask gives the placed object first, then what was
    /// declared or described, and Master Data's last.
    pub(super) fn known_pdt(&self, object: ObjectSelector, pid: u16) -> Option<PropertyDataType> {
        if let ObjectSelector::Type { object_type, .. } = object
            && let Some(pdt) = self.property_types.by_type(object_type, pid)
        {
            return Some(PropertyDataType(pdt));
        }

        // The profile's types belong to placed objects; a type-addressed
        // property finds them through its located index. They stand
        // before a declaration: a procedure that declares another type
        // for a property its mask types does not change it.
        if let ObjectSelector::Index(_) = object
            && let Some(pdt) = self.profile_pdt(&image_location(object, pid, 0))
        {
            return Some(pdt);
        }

        if let Some(descriptor) = self.session.descriptors.get(&super::Session::descriptor_key(object, pid)) {
            return Some(PropertyDataType(descriptor.pdt));
        }

        // Master Data's definition for the object's type.
        match object {
            ObjectSelector::Type { object_type, .. } => self.property_types.by_type(object_type, pid),
            ObjectSelector::Index(index) => {
                let object_type = (index == 0).then_some(0).or_else(|| self.object_type_at(index));
                self.property_types.by_index(object_type, pid)
            }
        }
        .map(PropertyDataType)
    }

    /// Known object type at `index`, from the profile, IO list or object scan.
    pub(super) fn object_type_at(&self, index: u16) -> Option<u16> {
        u8::try_from(index)
            .ok()
            .and_then(|index| self.profile.object_type_from_index(index))
            .or_else(|| self.session.io_list.as_ref().and_then(|list| list.get(usize::from(index)).copied()))
            .or_else(|| self.session.scanned_types.get(&index).copied())
    }

    fn profile_pdt(&self, location: &ResourceLocation) -> Option<PropertyDataType> {
        let first_app = u16::from(self.profile.first_app_object_index());
        let objects = self.profile.interface_objects();
        let object = match location.space() {
            crate::AddressSpace::SystemProperty => {
                objects.iter().find(|object| object.index.map(u16::from) == Some(location.object()))
            }
            crate::AddressSpace::AppProperty => objects
                .iter()
                .find(|object| object.index.map(u16::from) == Some(location.object().wrapping_add(first_app))),
            crate::AddressSpace::Property => objects.iter().find(|object| object.object_type == location.object()),
            _ => None,
        }?;
        object.properties.iter().find(|(id, _)| *id == location.property_id()).and_then(|(_, pdt)| *pdt)
    }

    // ====================================================================
    // Access
    // ====================================================================

    /// Whether a type-addressed transfer of elements `width` bytes wide
    /// uses the extended property service. Width 0 stands for the element
    /// count, which fits any frame.
    pub(super) fn extended_property(&self, object: ObjectSelector, width: u16) -> bool {
        matches!(object, ObjectSelector::Type { .. })
            && self.profile.supports_property_extended_services()
            && (width == 0 || self.service_apdu() > width + 9)
    }

    /// The element width a type-addressed transfer is sized with. Every
    /// transfer of elements looks the type up again, which on short frames
    /// locates the object anew; the element count (`start` 0) needs no type.
    async fn service_width(&mut self, object: ObjectSelector, pid: u16, start: u16, width: u16) -> Outcome<u16> {
        if start == 0 {
            return Ok(0);
        }

        let looked_up = self.pdt(object, pid).await?.element_size(false);

        Ok(if width == 0 { looked_up } else { width })
    }

    /// Read property elements using the same service selection as a write.
    pub(super) async fn read_elements(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        width: u16,
    ) -> Outcome<Vec<u8>> {
        let (target, width) = match object {
            ObjectSelector::Index(_) => (object, width),
            ObjectSelector::Type { .. } => {
                let width = self.service_width(object, pid, start, width).await?;

                if self.extended_property(object, width) {
                    (object, width)
                } else {
                    (ObjectSelector::Index(self.indexed(object).await?), width)
                }
            }
        };

        // The element count is two octets wide.
        let width = if start == 0 { 2 } else { width };

        let data = self.device.read_property(target, pid, start, count, width).await?;
        self.learn_relative_base(object, pid, &data).await?;

        Ok(data)
    }

    /// Write `data` as whole elements from `start`, through the extended
    /// service when a type-addressed write fits it, else through the
    /// object's index. An element-count write (`start` 0) of a
    /// type-addressed object stays type-addressed when the device supports
    /// extended property services.
    pub(super) async fn write_elements(
        &mut self,
        PropertyRef { object, pid }: PropertyRef,
        start: u16,
        count: u16,
        data: &[u8],
        width: u16,
        verify: bool,
    ) -> Outcome {
        let target = match object {
            ObjectSelector::Index(_) => object,
            ObjectSelector::Type { .. } => {
                let width = self.service_width(object, pid, start, width).await?;

                if self.extended_property(object, width) {
                    object
                } else {
                    ObjectSelector::Index(self.indexed(object).await?)
                }
            }
        };

        self.device.write_property(target, pid, start, count, data, verify).await?;

        Ok(())
    }

    /// Write a byte range of a property with validity `mask`.
    ///
    /// No mask writes the elements; an all-zero mask writes nothing; a mixed
    /// mask reads the whole selected element range, merges the valid bits
    /// and writes it back.
    pub(super) async fn write_property_bytes(
        &mut self,
        property: PropertyRef,
        offset: u32,
        data: &[u8],
        mask: Option<&[u8]>,
        width: u16,
        verify: bool,
    ) -> Outcome {
        let PropertyRef { object, pid } = property;

        // Nothing to write is nothing sent, as for memory: a control whose
        // element count is left to the image writes no element where the
        // download built nothing for the property.
        if data.is_empty() {
            return Ok(());
        }

        if offset == PROPERTY_COUNT_START {
            return self.write_elements(property, 0, 1, &data[..data.len().min(2)], 2, verify).await;
        }

        if width == 0 {
            return Err(Failure::unsupported(format!("a write to PID {pid} of unknown width")));
        }

        if mask.is_some_and(|mask| mask.iter().all(|byte| *byte == 0)) {
            return Ok(());
        }

        let start = 1 + offset / u32::from(width);
        let count = (data.len() as u32).div_ceil(u32::from(width));
        let start = u16::try_from(start).map_err(|_| Failure::invalid("a property offset beyond 65535 elements"))?;
        let count = u16::try_from(count).map_err(|_| Failure::invalid("more than 65535 property elements"))?;
        let mut bytes = data.to_vec();
        bytes.resize(usize::from(count) * usize::from(width), 0);

        // Data that ends inside an element leaves the element's rest
        // unknown: like a masked byte, it keeps the device's value, which
        // is read first.
        let mut valid = mask.map_or_else(|| vec![0xFF; data.len()], <[u8]>::to_vec);
        valid.resize(bytes.len(), 0);

        if valid.iter().any(|byte| *byte != 0xFF) {
            let mask = valid;

            // TODO: the zero-background fallback for a missing range.
            let current = self.read_elements(object, pid, start, count, width).await?;

            for (index, byte) in bytes.iter_mut().enumerate() {
                let valid = mask.get(index).copied().unwrap_or(0);
                let live = current.get(index).copied().unwrap_or(0);
                *byte = (*byte & valid) | (live & !valid);
            }
        }

        self.write_elements(property, start, count, &bytes, width, verify).await
    }
}

fn missing_object(object_type: u16, occurrence: u16) -> Failure {
    Failure::new(
        ExecutionErrorKind::Access(AccessErrorKind::ResourceNotFound),
        format!("the device has no object of type {object_type}, occurrence {occurrence}"),
    )
}

/// The element range and image location of a property control.
pub(super) struct Range {
    pub(super) location: ResourceLocation,
    pub(super) size: u32,
}

pub(super) fn range(object: ObjectSelector, pid: u16, start: u16, count: u16, width: u16) -> Range {
    if start == 0 {
        return Range { location: image_location(object, pid, PROPERTY_COUNT_START), size: 2 };
    }

    let offset = u32::from(start - 1) * u32::from(width);

    Range { location: image_location(object, pid, offset), size: u32::from(count) * u32::from(width) }
}

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    /// The bytes and validity a property control sends or expects: inline
    /// data long enough, with the image's valid bits laid over it, else the
    /// image segment at `location`, clipped to its end.
    pub(super) fn property_data(
        &self,
        location: &ResourceLocation,
        size: u32,
        inline: Option<Vec<u8>>,
    ) -> Option<super::memory::Selected> {
        let first_app = u16::from(self.target.profile.first_app_object_index());
        let segment = self.image.find_either_view(location, first_app).map(|(index, view)| (index, view.start()));

        match (inline, segment) {
            (Some(inline), segment) if inline.len() >= size as usize => {
                let mut data = inline[..size as usize].to_vec();

                if let Some((index, start)) = segment {
                    let segment = self.image.get(index).expect("found segments exist");
                    let from = (start - segment.location().start()) as usize;

                    for (offset, byte) in data.iter_mut().enumerate() {
                        let Some(value) = segment.data().get(from + offset) else { break };

                        let valid = segment.mask().map_or(0xFF, |mask| mask[from + offset]);
                        *byte = (*value & valid) | (*byte & !valid);
                    }
                }

                Some((data, None))
            }
            (_, Some((index, start))) => {
                let segment = self.image.get(index).expect("found segments exist");
                let from = (start - segment.location().start()) as usize;
                let to = (from + size as usize).min(segment.data().len());

                Some((segment.data()[from..to].to_vec(), segment.mask().map(|mask| mask[from..to].to_vec())))
            }
            _ => None,
        }
    }
}

// ================================================================================
// Controls
// ================================================================================

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    pub(super) async fn write_prop(&mut self, write: &LdCtrlWriteProp) -> Outcome {
        let object = selector(write.obj_idx, write.obj_type, write.occurrence)?;
        let start = write.start_element.unwrap_or(1);
        let count = write.count.unwrap_or(1);

        let width = if start == 0 { 2 } else { self.target.pdt(object, write.prop_id).await?.element_size(true) };

        let Range { location, size } = range(object, write.prop_id, start, count, width);

        let inline = write.inline_data.as_deref().map(super::inline).transpose()?;

        let Some((mut data, mut mask)) = self.property_data(&location, size, inline) else { return Ok(()) };

        // Whatever the write takes from the image, the device may hold from
        // the factory already.
        let first_app = u16::from(self.target.profile.first_app_object_index());

        if let Some((_, in_image)) = self.image.find_either_view(&location, first_app) {
            self.skip_held_property(&in_image, &mut data, &mut mask, usize::from(width));
        }

        let offset = if start == 0 { PROPERTY_COUNT_START } else { location.start() };

        let property = PropertyRef { object, pid: write.prop_id };

        // The RF medium mode (OT 19, PID 51) is read first and only written
        // when it changes. A device that changes between RF Ready and RF
        // Multi changes how it is spoken to, and a transport connection does
        // not live through that. So the connection is closed, the mode is
        // written without one, and the connection is opened again, as it was
        // opened before: secured under the same key. The new connection is
        // not authorized anew.
        if write.prop_id == RF_MODE && start >= 1 && self.is_rf_medium(object) {
            let current = self.target.read_elements(object, write.prop_id, start, count, width).await?;
            if current == data {
                return Ok(());
            }

            self.target.disconnect().await?;
            self.target.reopen(true).await?;
            let written =
                self.target.write_property_bytes(property, offset, &data, mask.as_deref(), width, write.verify).await;
            let closed = self.target.disconnect().await;
            written?;
            closed?;
            self.target.reopen(false).await?;

            return Ok(());
        }

        self.target.write_property_bytes(property, offset, &data, mask.as_deref(), width, write.verify).await
    }

    pub(super) async fn load_image_prop(&mut self, load: &LdCtrlLoadImageProp) -> Outcome {
        let object = selector(load.obj_idx, load.obj_type, load.occurrence)?;
        let start = load.start_element.unwrap_or(1);
        let count = load.count.unwrap_or(1);

        let width = if start == 0 { 2 } else { self.target.pdt(object, load.prop_id).await?.element_size(false) };

        let Range { location, size } = range(object, load.prop_id, start, count, width);

        let index = self.image.find_or_add(&location, size).map_err(|error| Failure::invalid(error.to_string()))?;
        let segment = self.image.get(index).expect("found segments exist");
        let from = (location.start() - segment.location().start()) as usize;
        let to = (from + size as usize).min(segment.data().len());
        let mask: Vec<u8> = segment.mask().map_or_else(|| vec![0; to - from], |mask| mask[from..to].to_vec());

        // Fully valid bytes at either end need no read.
        let Some(first) = mask.iter().position(|byte| *byte != 0xFF) else { return Ok(()) };

        let last = mask.iter().rposition(|byte| *byte != 0xFF).expect("a byte is not valid");
        let width = u32::from(width.max(1));
        let first_element = (location.start() + first as u32) / width;
        let end = (location.start() + last as u32 + 1).div_ceil(width);
        let live = self
            .target
            .read_elements(object, load.prop_id, 1 + first_element as u16, (end - first_element) as u16, width as u16)
            .await?;

        let base = first_element * width;
        let segment = self.image.get_mut(index).expect("found segments exist");

        // A segment without a mask counts as undefined, as the read assumed.
        if segment.mask().is_none() {
            segment
                .set_mask(Some(vec![0; segment.data().len()]))
                .map_err(|error| Failure::invalid(error.to_string()))?;
        }

        let segment_start = segment.location().start();
        let validity = segment.mask().expect("checked").to_vec();

        // image = (image & mask) | (device & !mask); the read bytes are valid.
        for (offset, byte) in live.iter().enumerate() {
            let address = base + offset as u32;

            if address >= segment_start && address < segment_start + segment.size() {
                let valid = validity[(address - segment_start) as usize];
                segment.merge_byte(address, *byte, !valid).map_err(|error| Failure::invalid(error.to_string()))?;
            }
        }

        Ok(())
    }

    /// The input of a function control: inline data, else the image segment at
    /// the function property.
    fn function_input(&self, object: ObjectSelector, pid: u16, inline: Option<&str>) -> Outcome<Vec<u8>> {
        if let Some(inline) = inline {
            return super::inline(inline);
        }

        let first_app = u16::from(self.target.profile.first_app_object_index());
        let location = image_location(object, pid, 0);

        Ok(self
            .image
            .find_either_view(&location, first_app)
            .and_then(|(index, _)| self.image.get(index))
            .map(|segment| segment.data().to_vec())
            .unwrap_or_default())
    }

    async fn call_function(&mut self, object: ObjectSelector, pid: u16, input: &[u8], read: bool) -> Outcome<Vec<u8>> {
        let extended = matches!(object, ObjectSelector::Type { .. })
            && self.target.profile.supports_property_extended_services()
            && self.target.service_apdu() > 15;

        let target = if extended { object } else { ObjectSelector::Index(self.target.indexed(object).await?) };

        let reply = self.target.device.function_property(target, pid, input, read).await?;

        // The first reply byte is the return code; anything but zero failed.
        if reply.first().is_some_and(|code| *code != 0) {
            return Err(Failure::new(
                ExecutionErrorKind::Access(AccessErrorKind::ControlFailed),
                format!("function PID {pid} returned {:02X}", reply[0]),
            ));
        }

        Ok(reply)
    }

    pub(super) async fn invoke_function(&mut self, invoke: &LdCtrlInvokeFunctionProp) -> Outcome {
        let object = selector(invoke.obj_idx, invoke.obj_type, invoke.occurrence)?;
        let input = self.function_input(object, invoke.prop_id, invoke.inline_data.as_deref())?;

        // TODO: store the reply in an image segment when there was no inline
        // input.
        self.call_function(object, invoke.prop_id, &input, false).await.map(|_| ())
    }

    pub(super) async fn read_function(&mut self, read: &LdCtrlReadFunctionProp) -> Outcome {
        let object = selector(read.obj_idx, read.obj_type, read.occurrence)?;
        self.call_function(object, read.prop_id, &[], true).await.map(|_| ())
    }

    /// The coupler's filter table clear, in the variant the control names: by
    /// a function of the router object, or by the coupler's memory.
    pub(super) async fn clear_filter_table(&mut self, clear: &LdCtrlClearLCFilterTable) -> Outcome {
        if clear.use_function_prop == Some(true) {
            self.clear_filter_table_by_function().await
        } else {
            self.clear_filter_table_by_memory().await
        }
    }

    /// The filter table clear of a coupler that has the function: function
    /// 0001h of the router object holding the filter table. A device without
    /// the function is left alone; one that clears its table has it filled
    /// with zeros, which later image writes need not send.
    async fn clear_filter_table_by_function(&mut self) -> Outcome {
        const ROUTER: u16 = 6;
        const FILTER_TABLE_CLEAR: u16 = 56;

        let table = self.target.profile.remote_resource(crate::profile::ResourceName::GroupFilterTable);
        let occurrence = table
            .and_then(|table| table.location)
            .filter(|location| location.space() == crate::AddressSpace::RelativeMemoryByObjectType)
            .map_or(0, |location| location.occurrence());
        let index = self.target.locate(ROUTER, occurrence).await?;

        match self.call_function(ObjectSelector::Index(index), FILTER_TABLE_CLEAR, &[0, 1], false).await {
            Err(failure) if failure.kind == ExecutionErrorKind::Access(AccessErrorKind::VerificationMismatch) => {
                return Ok(());
            }
            other => other?,
        };

        if let Some(table) = table
            && let Some(location) = table.image_or_access_location()
        {
            self.register_fill(&location, table.length, 0);
        }

        Ok(())
    }
}

// ================================================================================
// Filter table clear by memory
// ================================================================================

/// The cell of a coupler's filter memory that asks for a cleared table and
/// reports one: a coupler that restarts with [`CLEAR_REQUESTED`] there
/// clears its filter table and leaves [`CLEARED`].
const FILTER_TABLE_STATE: u32 = 0x0424;
const CLEAR_REQUESTED: u8 = 0xFF;
const CLEARED: u8 = 0x02;
const IDLE: u8 = 0x00;
/// The cells of a coupler's standard memory that hold its mode, its error
/// flags and its configuration. Every coupler that clears its table this
/// way keeps them there, also one whose mask names no resource for them;
/// the masks that do (`LcMode`, `LcError`, `LcConfig` of 0911h) name
/// these addresses.
const COUPLER_MODE: u32 = 0x0119;
const COUPLER_ERROR: u32 = 0x011A;
const COUPLER_CONFIGURATION: u32 = 0x011B;
/// The bit of the coupler's mode that says its filter table is valid.
const FILTER_TABLE_VALID: u8 = 0x01;
/// The shortest wait for a coupler that restarts to clear its table.
const CLEAR_RESTART_MS: u32 = 2000;

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    /// The filter table clear of a coupler without the function: the coupler
    /// clears the table itself as it restarts, when asked to in its memory.
    ///
    /// The coupler's configuration is kept across the clear. A coupler may
    /// come back with another one, and then it is written again, to both of
    /// the coupler's sides, and the coupler restarted once more to take it.
    ///
    /// This way of clearing is one for a coupler at a coupler address. The
    /// builder leaves the control out for other devices, but keeps it for a
    /// segment coupler, which sits at a device address: there the control does
    /// nothing, and the table is not taken as cleared.
    async fn clear_filter_table_by_memory(&mut self) -> Outcome {
        use super::memory::Policy;
        use crate::access::MemorySpace;

        if self.target.session.individual_address.is_some_and(|address| address.0[1] != 0) {
            return Ok(());
        }

        // TODO: an IP router loaded through itself (its own tunnel, a direct
        // connection, routing) needs longer to come back, and connects that
        // are tried again for a minute.
        let restart_seconds = self.target.profile.restart_time().max(CLEAR_RESTART_MS).div_ceil(1000);

        // First, the configuration to keep, the table declared invalid, and
        // the request itself.
        let saved = self.target.read_memory(MemorySpace::Standard, COUPLER_CONFIGURATION, 1).await?[0];

        self.write_memory(
            MemorySpace::Standard,
            COUPLER_MODE,
            &[!FILTER_TABLE_VALID],
            Some(&[FILTER_TABLE_VALID]),
            Policy::Verify,
        )
        .await?;
        self.write_memory(MemorySpace::LcFilter, FILTER_TABLE_STATE, &[CLEAR_REQUESTED], None, Policy::Verify).await?;

        // The coupler clears its table while it restarts.
        self.target.device.restart().await?;
        self.target.restarting(restart_seconds).await?;
        self.target.connect().await?;

        let state = self.target.read_memory(MemorySpace::LcFilter, FILTER_TABLE_STATE, 1).await?[0];
        if state != CLEARED {
            // TODO: a coupler that does not clear its table by itself is first
            // given a configuration program that does, which differs by mask.
            return Err(Failure::unsupported(format!(
                "the coupler did not clear its filter table (state {state:02X}h)"
            )));
        }

        self.write_memory(MemorySpace::LcFilter, FILTER_TABLE_STATE, &[IDLE], None, Policy::Verify).await?;

        // Then, the configuration it had, where the restart changed it.
        let current = self.target.read_memory(MemorySpace::Standard, COUPLER_CONFIGURATION, 1).await?[0];

        if current != saved {
            for (address, value) in [(COUPLER_CONFIGURATION, saved), (COUPLER_ERROR, 0xFF)] {
                self.write_memory(MemorySpace::Standard, address, &[value], None, Policy::Verify).await?;
                self.write_memory(MemorySpace::LcSlave, address, &[value], None, Policy::Verify).await?;
            }

            self.target.device.restart().await?;
            self.target.restarting(restart_seconds).await?;
            self.target.connect().await?;
        }

        Ok(())
    }
}
