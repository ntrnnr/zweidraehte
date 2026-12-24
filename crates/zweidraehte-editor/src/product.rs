//! One open product: its runtime device and the views derived from it.
//!
//! Every change goes through a command of [`ProductEditor`], which marks
//! the derived views stale and counts up a revision. A front end borrows
//! the [`ProductView`] to draw and compares the revision to know whether
//! what it derived itself, such as a form page, is still current.

use std::collections::BTreeMap;
use std::sync::Arc;

use zweidraehte_commissioning::{check_dpt, product_object_flags};
use zweidraehte_ets_files::product::SelectedProduct;
use zweidraehte_ets_files::runtime::Translations;
use zweidraehte_ets_files::runtime::configuration::{
    ConfigurationError, EffectiveComObject, EffectiveValueSource, ObjectSetting, ProductConfiguration,
    effective_com_objects,
};
use zweidraehte_ets_files::runtime::model::{GroupAddressBinding, ParameterValue};
use zweidraehte_ets_files::schema::master_data::MaskVersion;
use zweidraehte_ets_files::schema::{RfReception, RfTransmission};
use zweidraehte_ets_files::{Device, MasterData};
use zweidraehte_project::{DataSecureMode, ObjectFlagOverrides, ObjectPriority, ProjectDeviceRf};
use zweidraehte_proto::address::GroupAddress;
use zweidraehte_proto::com_object::ComObjectType;

use crate::Result;
use crate::document::{DeviceSettings, PreparedProduct, available};

mod memory;
mod plan;
pub(crate) use memory::recorded_image;
mod procedure;

pub use memory::{MemoryAnnotation, MemorySegment, PreviewContext, Recorded};
pub use plan::{DownloadPlan, PlannedPart, ProgramRegion};
pub use procedure::{DetailField, ProcedureRow, ProcedureView};

/// The runtime product and the views derived from it, borrowed together.
///
/// Only the commands of [`ProductEditor`] change it. Editing through this
/// view would bypass invalidation, so even a mutable editor lends only
/// shared access:
/// ```compile_fail,E0596
/// use zweidraehte_editor::ProductEditor;
/// use zweidraehte_ets_files::runtime::model::ParameterValue;
/// fn edit_without_invalidation(editor: &mut ProductEditor) {
///     editor.view().device.set_parameter_value("P-1", ParameterValue::Integer(1));
/// }
/// ```
pub struct ProductView {
    pub device: Device,
    /// Selected Master Data shared by display views and image compilation.
    pub master_data: Arc<MasterData>,
    /// How many parameter references are visible. Kept rather than counted
    /// on demand because counting means hashing every visible reference id
    /// (~100k on large products), far too much to redo every frame.
    pub visible_param_count: usize,
    /// How many communication objects are visible; kept for the same reason.
    pub visible_obj_count: usize,
    /// Current after [`ProductEditor::ensure_com_objects`].
    pub com_object_rows: Vec<ComObjectRow>,
    /// Current after [`ProductEditor::ensure_memory`].
    pub memory_segments: Vec<MemorySegment>,
    /// Why the builder made no image to show, if it failed.
    pub memory_message: Option<String>,
    /// Whether the project has an image on record for the device, which
    /// the memory segments are compared with.
    pub memory_recorded: bool,
    /// The document's translations. The device rebuilds itself from the
    /// product it holds, so that each language starts from the
    /// untranslated document.
    pub translations: Translations,
    /// The display language; `None` is the product's default.
    pub language: Option<String>,
    /// The values of parameters that the others hide. They come back with
    /// their parameters, and nothing is loaded of them.
    pub hidden_parameters: BTreeMap<String, ParameterValue>,
    pub object_flag_overrides: BTreeMap<u16, ObjectFlagOverrides>,
    pub data_secure: DataSecureMode,
    /// The device's RF switches and acknowledge slots as the project holds
    /// them; the editor changes the switches only.
    pub rf: ProjectDeviceRf,
}

impl std::fmt::Debug for ProductView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductView")
            .field("product", &self.device.program().id)
            .field("language", &self.language)
            .finish_non_exhaustive()
    }
}

/// A picture that belongs to a product, as its file holds it.
///
/// Decoding is left to the front end, which knows what it can draw. Some
/// products name a picture against its content, so look at the bytes
/// before the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    pub file_name: String,
    pub bytes: Vec<u8>,
}

/// One switch of a group object.
///
/// Exhaustive by design: these are the flags the standard gives an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectFlag {
    Communication,
    Read,
    Write,
    Transmit,
    Update,
    ReadOnInit,
}

/// What [`ProductEditor::follow`] prepared.
pub(crate) struct Followed {
    /// `None` where the runtime device stays as it is.
    device: Option<Device>,
    settings: DeviceSettings,
    language: Option<String>,
}

/// `hidden` without what `device` shows. The project says that such a value
/// is not in effect, and a load goes by that.
fn without_shown(mut hidden: BTreeMap<String, ParameterValue>, device: &Device) -> BTreeMap<String, ParameterValue> {
    hidden.retain(|id, _| !device.is_configured_parameter(id));

    hidden
}

/// One product being edited.
pub struct ProductEditor {
    view: ProductView,
    /// The identifier of the object that has, or had last, each number. An
    /// object that was shown once is still known by it when it is hidden.
    object_ids: BTreeMap<u16, String>,
    selected: Arc<SelectedProduct>,
    revision: u64,
    com_objects_stale: bool,
    memory_stale: bool,
}

impl ProductEditor {
    pub fn new(product: PreparedProduct) -> Self {
        let PreparedProduct { device, selected, master_data, translations, language, settings } = product;

        let hidden_parameters = without_shown(settings.hidden_parameters, &device);
        let mut editor = Self {
            view: ProductView {
                device,
                hidden_parameters,
                master_data,
                visible_param_count: 0,
                visible_obj_count: 0,
                com_object_rows: Vec::new(),
                memory_segments: Vec::new(),
                memory_message: None,
                memory_recorded: false,
                translations,
                language,
                object_flag_overrides: settings.flags,
                data_secure: settings.data_secure,
                rf: settings.rf,
            },
            object_ids: BTreeMap::new(),
            selected,
            revision: 0,
            com_objects_stale: true,
            memory_stale: true,
        };
        editor.changed();

        editor
    }

    pub fn view(&self) -> &ProductView {
        &self.view
    }

    /// Counts up with every change of the product, its settings or its
    /// language.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The product as a project edit leaves it, without changing it yet: an
    /// edit has to be possible for every open device or for none. `current`
    /// are the settings this editor shows and `next` the edited ones.
    ///
    /// The device is rebuilt only where the edit is about its parameters or
    /// links.
    pub(crate) fn follow(
        &self,
        current: &DeviceSettings,
        next: DeviceSettings,
        language: Option<&str>,
    ) -> Result<Followed> {
        let language = available(&self.view.translations, language);
        let baggage = self.view.device.baggage_index().cloned();

        let device = if (&current.parameters, &current.links) != (&next.parameters, &next.links) {
            Some(next.configure(&self.selected, baggage, language.as_deref())?)
        } else if language != self.view.language {
            Some(self.view.device.with_language(language.as_deref())?)
        } else {
            None
        };

        Ok(Followed { device, settings: next, language })
    }

    /// Show `settings` as they are, whatever was edited.
    pub(crate) fn reset(&mut self, settings: DeviceSettings) -> Result<()> {
        let language = self.view.language.clone();
        let baggage = self.view.device.baggage_index().cloned();
        let device = Some(settings.configure(&self.selected, baggage, language.as_deref())?);
        self.install(Followed { device, settings, language });

        Ok(())
    }

    pub(crate) fn install(&mut self, followed: Followed) {
        if let Some(device) = followed.device {
            self.view.device = device;
        }

        self.view.hidden_parameters = without_shown(followed.settings.hidden_parameters, &self.view.device);
        self.view.language = followed.language;
        self.view.object_flag_overrides = followed.settings.flags;
        self.view.data_secure = followed.settings.data_secure;
        self.view.rf = followed.settings.rf;
        self.changed();
    }

    /// Take the links and flags that the project has now. An edit of the
    /// parameters can bring back an object that has some, and hide another.
    pub(crate) fn take_objects(&mut self, settings: DeviceSettings) {
        let linked = |device: &Device| -> BTreeMap<u16, Vec<GroupAddress>> {
            let addresses = |bindings: &[GroupAddressBinding]| bindings.iter().map(|it| it.group_address).collect();
            device.all_bindings().map(|(number, bindings)| (number, addresses(bindings))).collect()
        };
        let before = linked(&self.view.device);
        if before == settings.links && self.view.object_flag_overrides == settings.flags {
            return;
        }

        for number in before.into_keys() {
            self.view.device.clear_group_addresses(number);
        }
        for (number, addresses) in settings.links {
            for address in addresses {
                self.view.device.assign_group_address(number, address);
            }
        }
        self.view.object_flag_overrides = settings.flags;
        self.changed();
    }

    /// The identifier of the object with `number` that is shown, or was last.
    /// The first one with the number where none was since the device is open.
    pub(crate) fn object_id(&self, number: u16) -> Option<String> {
        let first = || self.view.device.all_object_ids().into_iter().find(|(_, it)| *it == number);

        self.object_ids.get(&number).cloned().or_else(|| Some(first()?.0))
    }

    /// Show the product in `next`, or in its default language where it is
    /// not translated into that. Returns whether the language changed.
    pub fn switch_language(&mut self, next: Option<&str>) -> Result<bool> {
        let next = available(&self.view.translations, next);
        if next == self.view.language {
            return Ok(false);
        }

        // The device rebuilds itself from its own product: every value the
        // user touched crosses over, and so do its group address bindings.
        // The project's object flag overrides and the values of hidden
        // parameters live in the view and stay.
        self.view.device = self.view.device.with_language(next.as_deref())?;
        self.view.language = next;
        self.changed();

        Ok(true)
    }

    /// Switch whether the device retransmits RF frames, where its hardware
    /// can; `false` where it cannot.
    pub fn toggle_rf_retransmitter(&mut self) -> bool {
        if !self.view.can_retransmit_rf() {
            return false;
        }

        self.view.rf.retransmitter = !self.view.rf.retransmitter;
        self.changed();
        true
    }

    /// Switch whether the device is its RF domain's slow resender, where
    /// its hardware can be one; `false` where it cannot.
    pub fn toggle_rf_slow_resender(&mut self) -> bool {
        if !self.view.can_resend_rf_slowly() {
            return false;
        }

        self.view.rf.slow_resender = !self.view.rf.slow_resender;
        self.changed();
        true
    }

    /// Override the flags of an object. Returns whether that changed any.
    pub fn set_object_flags(&mut self, number: u16, flags: ObjectFlagOverrides) -> bool {
        let changed = self.view.object_flag_overrides.get(&number).copied().unwrap_or_default() != flags;

        if flags == ObjectFlagOverrides::default() {
            self.view.object_flag_overrides.remove(&number);
        } else {
            self.view.object_flag_overrides.insert(number, flags);
        }

        if changed {
            self.changed();
        }

        changed
    }

    /// Switch one flag of a visible object. Returns whether that changed it.
    ///
    /// The project only keeps what differs from the product, so a flag that
    /// is back to what the product says is no longer an override.
    pub fn set_object_flag(&mut self, number: u16, flag: ObjectFlag, on: bool) -> bool {
        let Some(product) = self.product_object(number) else { return false };
        let mut flags = self.view.object_flag_overrides.get(&number).copied().unwrap_or_default();

        let (setting, default) = match flag {
            ObjectFlag::Communication => (&mut flags.communication, product.communication),
            ObjectFlag::Read => (&mut flags.read, product.read),
            ObjectFlag::Write => (&mut flags.write, product.write),
            ObjectFlag::Transmit => (&mut flags.transmit, product.transmit),
            ObjectFlag::Update => (&mut flags.update, product.update),
            ObjectFlag::ReadOnInit => (&mut flags.read_on_init, product.read_on_init),
        };
        *setting = (on != default).then_some(on);

        self.set_object_flags(number, flags)
    }

    /// The same for the priority an object sends with.
    pub fn set_object_priority(&mut self, number: u16, priority: ObjectPriority) -> bool {
        let Some(product) = self.product_object(number) else { return false };
        let as_product = product_object_flags(ObjectFlagOverrides { priority: Some(priority), ..Default::default() });

        let mut flags = self.view.object_flag_overrides.get(&number).copied().unwrap_or_default();
        flags.priority = (as_product.priority != Some(product.priority)).then_some(priority);

        self.set_object_flags(number, flags)
    }

    /// A visible object as the product and its parameters have it, without
    /// the overrides of the project.
    fn product_object(&self, number: u16) -> Option<EffectiveComObject> {
        effective_com_objects(&self.view.device, &ProductConfiguration::default())
            .into_iter()
            .find(|object| object.number == number)
    }

    /// Whether the parameters show the object.
    pub(crate) fn has_object(&self, number: u16) -> bool {
        self.view.com_object_rows.iter().any(|object| object.number == number)
    }

    /// Whether a visible object can be linked with a net of data type `dpt`,
    /// spelled as in a project.
    pub fn accepts_dpt(&self, number: u16, dpt: &str) -> bool {
        let object = self.view.com_object_rows.iter().find(|object| object.number == number);

        object.is_some_and(|object| {
            let product = (!object.dpt.is_empty()).then_some(object.dpt.as_str());

            ComObjectType::from_ets_size_string(&object.size)
                .is_some_and(|object_type| check_dpt(dpt, product, object_type).is_ok())
        })
    }

    /// Link an object to `addresses` and to nothing else. It sends to the
    /// first one. Returns whether that changed the links.
    pub fn set_group_addresses(&mut self, number: u16, addresses: &[GroupAddress]) -> bool {
        let linked = |device: &Device| -> Vec<GroupAddress> {
            device.get_group_addresses(number).iter().map(|binding| binding.group_address).collect()
        };
        let before = linked(&self.view.device);

        self.view.device.clear_group_addresses(number);

        for &address in addresses {
            self.view.device.assign_group_address(number, address);
        }

        // An address given twice is linked once, so the result is compared
        // and not the input.
        let changed = linked(&self.view.device) != before;
        if changed {
            self.changed();
        }

        changed
    }

    /// Switch whether the project uses the product's Data Secure; `false`
    /// where the product has none.
    pub fn toggle_data_secure(&mut self) -> bool {
        if !self.view.product_supports_data_secure() {
            return false;
        }

        self.view.data_secure = match self.view.data_secure {
            DataSecureMode::Disabled => DataSecureMode::Enabled,
            DataSecureMode::Enabled => DataSecureMode::Disabled,
        };
        self.changed();
        true
    }

    /// Bring [`ProductView::com_object_rows`] up to date. Returns whether
    /// they were stale.
    pub fn ensure_com_objects(&mut self) -> bool {
        if !self.com_objects_stale {
            return false;
        }

        self.rebuild_com_objects();
        true
    }

    /// Bring [`ProductView::memory_segments`] up to date. `context` is the
    /// project device the product belongs to; without one the image is that
    /// of a product no project holds. Returns whether they were stale; a
    /// build that failed says why in [`ProductView::memory_message`].
    pub fn ensure_memory(&mut self, context: Option<PreviewContext<'_>>) -> bool {
        if !self.memory_stale {
            return false;
        }

        self.rebuild_memory_segments(context);
        true
    }

    /// Durable deployment evidence changed, so the preview may now resolve
    /// facts it previously had to request from the target.
    pub fn invalidate_memory(&mut self) {
        self.memory_stale = true;
    }

    /// The visible references that show the stored parameter `stored`, by
    /// the IDs an edit names them with.
    ///
    /// A value read from a device is the value of a stored parameter, and
    /// a configuration sets values on references. Every reference the
    /// configuration shows of that parameter takes the value, and one it
    /// has switched off takes none: it is not what the device was read
    /// for. A parameter of a module instance is `instance::parameter`,
    /// and so are its references.
    pub fn visible_references_of(&self, stored: &str) -> Vec<String> {
        let device = &self.view.device;

        match stored.split_once("::") {
            Some((instance, parameter)) => device
                .visible_module_parameter_refs()
                .into_iter()
                .filter(|shown| shown.module.instance_id == instance && shown.reference.ref_id == parameter)
                .map(|shown| format!("{instance}::{}", shown.reference.id))
                .collect(),
            None => device
                .visible_param_refs()
                .filter(|reference| reference.ref_id == stored)
                .map(|reference| reference.id.clone())
                .collect(),
        }
    }

    /// Set a parameter value, handling both regular and module parameters.
    /// Returns whether that changed the value.
    ///
    /// The value is taken as it is. Input that may be out of the type's
    /// bounds is checked with [`Device::check_parameter_value`] first.
    pub fn set_parameter(&mut self, param_id: &str, value: ParameterValue) -> bool {
        let is_module = self.view.device.is_module_parameter(param_id);

        let changed = if is_module {
            self.view.device.get_module_parameter_value_by_composite_id(param_id) != Some(&value)
        } else {
            self.view.device.get_parameter_value(param_id) != Some(&value)
        };

        if is_module {
            self.view.device.set_module_parameter_value_by_composite_id(param_id, value);
        } else {
            self.view.device.set_parameter_value(param_id, value);
        }

        if changed {
            self.view.device.settle_hidden_values(&mut self.view.hidden_parameters);
            self.changed();
        }

        changed
    }

    /// Set a visible parameter as a user does: the product may refuse the
    /// value, and may calculate other parameters from it. Returns whether
    /// that changed the value.
    ///
    /// # Errors
    /// A value that is refused leaves the device as it was.
    pub fn enter_parameter(
        &mut self,
        param_id: &str,
        value: ParameterValue,
    ) -> core::result::Result<bool, ConfigurationError> {
        let device = &mut self.view.device;
        let current = device.parameter_description(param_id).and_then(|description| description.value);
        if current.is_some_and(|current| *current == value) {
            return Ok(false);
        }

        device.try_set_parameter_value(param_id, value)?;
        device.settle_hidden_values(&mut self.view.hidden_parameters);
        self.changed();

        Ok(true)
    }

    /// Give the parameters `ids` their defaults back, as a user does one after
    /// the other. Returns how many that changed.
    ///
    /// The last one goes first: what a parameter brings along comes after it,
    /// and could not be reset once it is gone. One that is not in sight, or
    /// that the user may not set, is left as it is.
    ///
    /// # Errors
    /// The first refusal of the product. The other parameters are reset all
    /// the same.
    pub fn reset_parameters(&mut self, ids: &[String]) -> core::result::Result<usize, ConfigurationError> {
        let mut changed = 0;
        let mut refused = None;

        for id in ids.iter().rev() {
            let description = self.view.device.parameter_description(id);
            let default = description.filter(|it| it.modified && it.writable).and_then(|it| it.default);
            let Some(default) = default else { continue };

            match self.enter_parameter(id, default) {
                Ok(is_changed) => changed += usize::from(is_changed),
                Err(ConfigurationError::NotVisible(_)) => {}
                Err(error) => refused = refused.or(Some(error)),
            }
        }

        refused.map_or(Ok(changed), Err)
    }

    /// Keep expensive projections lazy while the counts stay current.
    fn changed(&mut self) {
        self.revision += 1;
        self.view.visible_param_count = self.view.device.visible_param_refs().count();
        self.view.visible_obj_count = effective_com_objects(&self.view.device, &ProductConfiguration::default()).len();
        // Of several with one number, the first one stands for them.
        let shown = self.view.device.visible_object_ids();
        self.object_ids.extend(shown.into_iter().rev().map(|(id, number)| (number, id)));
        self.com_objects_stale = true;
        self.memory_stale = true;
    }

    fn rebuild_com_objects(&mut self) {
        self.com_objects_stale = false;
        self.view.com_object_rows.clear();
        self.view.visible_param_count = self.view.device.visible_param_refs().count();

        // Resolve all three flag layers in the same helper used by the
        // compiler. The provenance string keeps project overrides visible
        // instead of making the effective booleans look like product facts.
        let configuration = ProductConfiguration {
            parameters: Vec::new(),
            objects: self
                .view
                .object_flag_overrides
                .iter()
                .map(|(&com_object, &flags)| ObjectSetting { com_object, flags: product_object_flags(flags) })
                .collect(),
        };
        for object in effective_com_objects(&self.view.device, &configuration) {
            let sources = object.flag_sources;
            let row = ComObjectRow {
                number: object.number,
                name: self.view.device.interpolate_text(&object.text),
                function: self.view.device.interpolate_text(&object.function_text),
                group_address: self.format_group_address(object.number),
                size: object.object_size,
                dpt: object.datapoint_type.unwrap_or_default(),
                priority: format!("{:?}", object.priority),
                flag_c: object.communication,
                flag_r: object.read,
                flag_w: object.write,
                flag_t: object.transmit,
                flag_u: object.update,
                flag_i: object.read_on_init,
                provenance: [
                    sources.communication,
                    sources.read,
                    sources.write,
                    sources.transmit,
                    sources.update,
                    sources.read_on_init,
                    sources.priority,
                ]
                .map(source_letter)
                .into_iter()
                .collect(),
            };
            self.view.com_object_rows.push(row);
        }

        self.view.visible_obj_count = self.view.com_object_rows.len();

        // Sort by object number
        self.view.com_object_rows.sort_by_key(|r| r.number);
    }

    /// Format the group address(es) bound to a communication object for display.
    ///
    /// Returns the primary sending address, or multiple addresses separated by ", ".
    /// If no address is assigned, returns an empty string.
    pub fn format_group_address(&self, object_number: u16) -> String {
        self.view
            .device
            .get_group_addresses(object_number)
            .iter()
            .map(|binding| binding.group_address.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The picture `ref_id` of the product, where it has one and its file
    /// can be read.
    pub fn picture(&self, ref_id: &str) -> Option<Picture> {
        let entry = self.view.device.baggage_index()?.get(ref_id)?;
        let bytes = std::fs::read(entry.file_path()).ok()?;

        Some(Picture { file_name: entry.name.clone(), bytes })
    }
}

impl ProductView {
    pub fn master_data(&self) -> &MasterData {
        &self.master_data
    }

    /// The languages the product is translated into, besides its default.
    pub fn languages(&self) -> Vec<&str> {
        self.translations.languages()
    }

    pub fn product_supports_data_secure(&self) -> bool {
        self.device.program().is_secure_enabled.unwrap_or(false)
    }

    pub fn product_name(&self) -> &str {
        &self.device.program().name
    }

    pub fn data_secure_enabled(&self) -> bool {
        self.data_secure.is_enabled()
    }

    /// Whether the device's hardware can retransmit RF frames.
    pub fn can_retransmit_rf(&self) -> bool {
        self.device.selected_product().and_then(|selected| selected.product().hardware_rf_retransmitter()) == Some(true)
    }

    /// Whether the device's hardware can be an RF domain's slow resender:
    /// it receives fast and sends slowly.
    pub fn can_resend_rf_slowly(&self) -> bool {
        self.device.selected_product().and_then(|selected| selected.product().hardware_rf()).is_some_and(|rf| {
            rf.receives == Some(RfReception::ReadyFast) && rf.sends == Some(RfTransmission::ReadyFastSlow)
        })
    }

    /// The device's RF settings in one line for the status bar, or `None`
    /// for hardware that has none of them.
    pub fn rf_summary(&self) -> Option<String> {
        let mut parts = Vec::new();

        if self.can_retransmit_rf() {
            parts.push(format!("RF retransmit {}", if self.rf.retransmitter { "on" } else { "off" }));
        }

        if self.can_resend_rf_slowly() {
            parts.push(format!("slow resender {}", if self.rf.slow_resender { "on" } else { "off" }));
        }

        if !self.rf.ack_slots.is_empty() {
            let slots: Vec<_> = self.rf.ack_slots.iter().map(|(net, slot)| format!("{net} {slot}")).collect();
            parts.push(format!("ack slots {}", slots.join(", ")));
        }

        (!parts.is_empty()).then(|| parts.join(" | "))
    }

    /// Get the device's mask metadata, if the selected catalogue declares it.
    pub fn get_mask_version(&self) -> Option<&MaskVersion> {
        self.master_data().get_mask_version(self.device.mask_version())
    }

    /// Get a human-readable mask version display string.
    /// Returns something like "System B (MV-07B0)" or just "MV-07B0" if no master data.
    pub fn mask_version_display(&self) -> String {
        let mv_id = self.device.mask_version();
        if let Some(mv) = self.get_mask_version() { format!("{} ({})", mv.name, mv_id) } else { mv_id.to_string() }
    }

    /// Get the management model string (e.g., "SystemB", "BimM112").
    pub fn management_model(&self) -> Option<&str> {
        self.get_mask_version().map(|mv| mv.management_model.as_str())
    }

    /// Get the first application object index from mask version.
    pub fn first_app_object_idx(&self) -> Option<u8> {
        self.get_mask_version().and_then(|mask| mask.first_app_object_idx())
    }

    /// Get max APDU length from master data resources.
    pub fn max_apdu_length(&self) -> Option<u32> {
        self.get_mask_version()
            .and_then(|mv| mv.hawk_config())
            .and_then(|hc| hc.resources.as_ref())
            .and_then(|r| r.resources.iter().find(|res| res.name == "MaxApduLength"))
            .and_then(|r| r.location.as_ref())
            .and_then(|l| l.start_address)
    }
}

/// A row in the communication objects table.
#[derive(Debug, Clone)]
pub struct ComObjectRow {
    /// Object number
    pub number: u16,
    /// Object name/text
    pub name: String,
    /// Function text
    pub function: String,
    /// The linked group addresses, the sending one first.
    pub group_address: String,
    /// Object size (e.g., "1 Bit", "1 Byte")
    pub size: String,
    /// Datapoint type (e.g., "DPST-1-1")
    pub dpt: String,
    /// Priority
    pub priority: String,
    /// Communication flag
    pub flag_c: bool,
    /// Read flag
    pub flag_r: bool,
    /// Write flag
    pub flag_w: bool,
    /// Transmit flag
    pub flag_t: bool,
    /// Update flag
    pub flag_u: bool,
    /// Read-on-init flag.
    pub flag_i: bool,
    /// Compact provenance summary (`P` product, `R` visible ref, `J`
    /// project) in C/R/W/T/U/I/priority order.
    pub provenance: String,
}

fn source_letter(source: EffectiveValueSource) -> char {
    match source {
        EffectiveValueSource::Product => 'P',
        EffectiveValueSource::VisibleReference => 'R',
        EffectiveValueSource::Project => 'J',
    }
}
