//! Shared parameter-form projection for terminal and web frontends.
//!
//! The runtime owns values and visibility. This module describes the evaluated
//! pages and controls without terminal sizes, cursor state, HTML, or Master Data.
//! Borrow a new projection after an edit; never treat an old page as validation.
//!
//! This preserves the current TUI's supported controls. TODO: product button
//! actions need shared runtime support.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Device;
use crate::runtime::configuration::{
    EffectiveFlagSources, ParameterDescription, ProductConfiguration, effective_com_objects,
};
use crate::runtime::device::InstanceIndex;
use crate::runtime::model::{Condition, ExpandedModule, ParameterValue};
use crate::schema::{
    Channel, ChannelIndependentBlock, ChannelIndependentItem, ChannelItem, Choose, ComObjectRefRef, DynamicItem,
    Module, ModuleDefDynamicItem, ParameterBlock, ParameterBlockItem, ParameterRefRef, ParameterSeparator,
    ParameterTypeDef, Repeat, RepeatItem, When, WhenItem,
};

/// One visible navigation entry, including children regardless of UI expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormNode {
    pub id: String,
    pub name: String,
    pub node_type: NodeType,
    pub children: Vec<FormNode>,
}

impl FormNode {
    /// Groups label collections of pages and do not have their own controls.
    pub fn is_group(&self) -> bool {
        matches!(self.node_type, NodeType::DeviceSettings | NodeType::Channel(_))
    }
}

/// A versioned, serializable view of one temporary product configuration.
///
/// The complete tree lets each frontend own its navigation. Page controls are
/// loaded on demand rather than serializing every page after every edit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FormSnapshot {
    pub version: u32,
    pub program_id: String,
    pub tree: Vec<FormNode>,
    pub page_id: Option<String>,
    pub content: Vec<ContentItem>,
    pub objects: Vec<FormObject>,
    /// A failed derivation means this is diagnostic output, not a valid preview.
    pub derivation_error: Option<String>,
}

/// A visible communication object with resolved product/reference flags.
/// Group-address assignment and project overrides belong to the project editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormObject {
    pub number: u16,
    pub name: String,
    pub function: String,
    pub size: String,
    pub datapoint_type: Option<String>,
    pub priority: String,
    pub communication: bool,
    pub read: bool,
    pub write: bool,
    pub transmit: bool,
    pub update: bool,
    pub read_on_init: bool,
    pub flag_sources: EffectiveFlagSources,
}

/// A short-lived projection of an already evaluated device.
///
/// Constructing this does not load Master Data, contact the network, or perform
/// programming validation. Unsupported derivation is available on
/// `Device::derivation_error` and must be reported by the caller.
///
/// ```
/// use zweidraehte_ets_files::Device;
/// use zweidraehte_ets_files::runtime::presentation::{FormPresentation, FormSnapshot};
///
/// fn current_page(device: &Device, page_id: Option<&str>) -> FormSnapshot {
///     FormPresentation::new(device).snapshot(page_id)
/// }
/// ```
pub struct FormPresentation<'a> {
    device: &'a Device,
    instances: InstanceIndex<'a>,
    /// The parameter blocks that there are with the current values, by the
    /// module instance and the ID. They are looked up for the first page.
    blocks: Option<HashMap<(Option<String>, String), PlacedBlock<'a>>>,
}

impl fmt::Debug for FormPresentation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormPresentation").field("program", &self.device.program().id).finish_non_exhaustive()
    }
}

/// Widget type for rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum WidgetType {
    /// Dropdown/enum selector
    Dropdown { options: Vec<(i64, String)>, current_idx: usize },
    /// Numeric spinner/input
    Number {
        /// Decimal strings in JSON preserve values beyond JavaScript's exact
        /// integer range. Rust and terminal consumers retain native integers.
        #[serde(with = "decimal_integer")]
        value: i64,
        #[serde(with = "optional_decimal_integer")]
        min: Option<i64>,
        #[serde(with = "optional_decimal_integer")]
        max: Option<i64>,
    },
    /// Decimal input for a floating-point parameter, within the type's
    /// inclusive bounds. The stored encoding (DPT 9, IEEE 754) may round
    /// the value when it is written to the device.
    Float { value: f64, min: f64, max: f64 },
    /// Text input field. IP-address parameters use it too: their value is
    /// the address as text, checked against the declared version when it is
    /// committed.
    Text { value: String },
    /// Read-only display
    ReadOnly { value: String },
}

/// Type of sidebar tree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum NodeType {
    /// Device-wide settings (ChannelIndependentBlock)
    DeviceSettings,
    /// A channel, identified by its `Id` (channels can be nested in
    /// Dynamic-level chooses, so there is no stable index to hold), which
    /// follows the instance and `::` in a module.
    Channel(String),
    /// A parameter block
    ParameterBlock {
        /// The module instance that it is in, if it is in one.
        module: Option<String>,
        /// Exact block identity; display names are not necessarily unique.
        block_id: String,
    },
}

/// Item in the parameter content area.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ContentItem {
    /// A parameter with its widget
    Parameter {
        /// Parameter ID used to commit edits.
        param_id: String,
        /// Interpolated label shown beside the widget.
        text: String,
        /// Product-authored unit or suffix.
        suffix: Option<String>,
        /// Editor appropriate for the parameter type and access.
        widget: WidgetType,
        /// Whether the current value differs from its effective product default.
        is_non_default: bool,
    },
    /// A separator: a ruler, an information note, or — with no `ui_hint` —
    /// a heading (single-line text), paragraph (multi-line text), or spacer
    /// (empty text)
    Separator { text: Option<String>, ui_hint: Option<String> },
    /// A picture/image reference. ETS shows the picture parameter's
    /// `Text` in the label column, the image in the value column.
    Picture {
        /// Baggage reference ID
        ref_id: String,
        /// Interpolated label text shown left of the image
        text: Option<String>,
        /// The `TypePicture` `HorizontalAlignment` value (XSD default Left)
        alignment: Option<String>,
    },
    /// An ETS `ParameterBlock` with `Layout="Table"`. Cell placement is
    /// authored explicitly as one-based row/column coordinates, so retaining
    /// it is necessary for products where an empty parameter label only makes
    /// sense in combination with the table headers.
    Table(ParameterTable),
}

/// An editable ETS parameter table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParameterTable {
    /// Heading for the row-label column (often `#`).
    pub corner_label: String,
    pub columns: Vec<ParameterTableColumn>,
    pub rows: Vec<ParameterTableRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParameterTableColumn {
    pub text: String,
    /// Relative width parsed from the product's optional percentage.
    pub weight: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParameterTableRow {
    pub text: String,
    pub cells: Vec<Option<ParameterTableCell>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ParameterTableCell {
    Parameter {
        param_id: String,
        suffix: Option<String>,
        widget: WidgetType,
        is_non_default: bool,
    },
    /// Non-interactive authored cell content, normally `-` in a branch where
    /// an editable value does not apply.
    Text(String),
}

impl ParameterTableCell {
    /// Whether a frontend can focus this cell as a parameter control.
    pub fn is_parameter(&self) -> bool {
        matches!(self, ParameterTableCell::Parameter { .. })
    }
}

// ============================================================================
// What is active
// ============================================================================

/// An item of a dynamic section, whatever it is in: channels, blocks and
/// branches have types of their own for the same things.
#[derive(Clone, Copy)]
enum Item<'a> {
    Channel(&'a Channel),
    Settings(&'a ChannelIndependentBlock),
    Block(&'a ParameterBlock),
    Choose(&'a Choose),
    Module(&'a Module),
    Repeat(&'a Repeat),
    Parameter(&'a ParameterRefRef),
    Object(&'a ComObjectRefRef),
    Separator(&'a ParameterSeparator),
    /// Nothing to see: assignments, renames (which the device applies),
    /// buttons, whose handlers run in ETS only, and the rows and columns of a
    /// table, which its block reads itself.
    Nothing,
}

impl<'a> From<&'a DynamicItem> for Item<'a> {
    fn from(item: &'a DynamicItem) -> Self {
        match item {
            DynamicItem::ChannelIndependentBlock(settings) => Self::Settings(settings),
            DynamicItem::Channel(channel) => Self::Channel(channel),
            DynamicItem::Choose(choose) => Self::Choose(choose),
            DynamicItem::Module(module) => Self::Module(module),
            DynamicItem::Repeat(repeat) => Self::Repeat(repeat),
        }
    }
}

impl<'a> From<&'a ModuleDefDynamicItem> for Item<'a> {
    fn from(item: &'a ModuleDefDynamicItem) -> Self {
        match item {
            ModuleDefDynamicItem::ChannelIndependentBlock(settings) => Self::Settings(settings),
            ModuleDefDynamicItem::Channel(channel) => Self::Channel(channel),
            ModuleDefDynamicItem::ParameterBlock(block) => Self::Block(block),
            ModuleDefDynamicItem::Choose(choose) => Self::Choose(choose),
            ModuleDefDynamicItem::Module(module) => Self::Module(module),
            ModuleDefDynamicItem::Repeat(repeat) => Self::Repeat(repeat),
        }
    }
}

impl<'a> From<&'a ChannelIndependentItem> for Item<'a> {
    fn from(item: &'a ChannelIndependentItem) -> Self {
        match item {
            ChannelIndependentItem::ParameterBlock(block) => Self::Block(block),
            ChannelIndependentItem::ComObjectRefRef(object) => Self::Object(object),
            ChannelIndependentItem::Choose(choose) => Self::Choose(choose),
            ChannelIndependentItem::Module(module) => Self::Module(module),
            ChannelIndependentItem::Repeat(repeat) => Self::Repeat(repeat),
            ChannelIndependentItem::ParameterBlockRename(_) => Self::Nothing,
        }
    }
}

impl<'a> From<&'a ChannelItem> for Item<'a> {
    fn from(item: &'a ChannelItem) -> Self {
        match item {
            ChannelItem::ParameterBlock(block) => Self::Block(block),
            ChannelItem::ComObjectRefRef(object) => Self::Object(object),
            ChannelItem::Choose(choose) => Self::Choose(choose),
            ChannelItem::Module(module) => Self::Module(module),
            ChannelItem::Repeat(repeat) => Self::Repeat(repeat),
            ChannelItem::ParameterBlockRename(_) => Self::Nothing,
        }
    }
}

impl<'a> From<&'a ParameterBlockItem> for Item<'a> {
    fn from(item: &'a ParameterBlockItem) -> Self {
        match item {
            ParameterBlockItem::ParameterBlock(block) => Self::Block(block),
            ParameterBlockItem::ParameterRefRef(parameter) => Self::Parameter(parameter),
            ParameterBlockItem::ComObjectRefRef(object) => Self::Object(object),
            ParameterBlockItem::ParameterSeparator(separator) => Self::Separator(separator),
            ParameterBlockItem::Choose(choose) => Self::Choose(choose),
            ParameterBlockItem::Module(module) => Self::Module(module),
            ParameterBlockItem::Repeat(repeat) => Self::Repeat(repeat),
            ParameterBlockItem::Channel(channel) => Self::Channel(channel),
            ParameterBlockItem::Assign(_)
            | ParameterBlockItem::Button(_)
            | ParameterBlockItem::Rows(_)
            | ParameterBlockItem::Columns(_)
            | ParameterBlockItem::ParameterBlockRename(_) => Self::Nothing,
        }
    }
}

impl<'a> From<&'a WhenItem> for Item<'a> {
    fn from(item: &'a WhenItem) -> Self {
        match item {
            WhenItem::ParameterBlock(block) => Self::Block(block),
            WhenItem::ParameterRefRef(parameter) => Self::Parameter(parameter),
            WhenItem::ComObjectRefRef(object) => Self::Object(object),
            WhenItem::ParameterSeparator(separator) => Self::Separator(separator),
            WhenItem::Choose(choose) => Self::Choose(choose),
            WhenItem::Module(module) => Self::Module(module),
            WhenItem::Repeat(repeat) => Self::Repeat(repeat),
            WhenItem::Channel(channel) => Self::Channel(channel),
            WhenItem::Assign(_) | WhenItem::Button(_) | WhenItem::ParameterBlockRename(_) => Self::Nothing,
        }
    }
}

impl<'a> From<&'a RepeatItem> for Item<'a> {
    fn from(item: &'a RepeatItem) -> Self {
        match item {
            RepeatItem::Module(module) => Self::Module(module),
            RepeatItem::Choose(choose) => Self::Choose(choose),
            RepeatItem::Repeat(repeat) => Self::Repeat(repeat),
        }
    }
}

/// The module instance that something is in; `None` for the program itself.
type Scope<'a> = Option<&'a ExpandedModule>;

/// A parameter block that is there with the current values, and where.
#[derive(Clone, Copy)]
struct PlacedBlock<'a> {
    block: &'a ParameterBlock,
    scope: Scope<'a>,
}

impl<'device> FormPresentation<'device> {
    pub fn new(device: &'device Device) -> Self {
        Self { device, instances: device.instance_index(), blocks: None }
    }

    /// The items that are there with the current values. A choice, a repeat
    /// and a module stand for what is in them: none of them is anything to
    /// see, so what a module has is where the module is.
    fn active<I>(&self, items: &'device [I], scope: Scope<'device>) -> Vec<(Item<'device>, Scope<'device>)>
    where
        Item<'device>: From<&'device I>,
    {
        let mut active = Vec::new();
        self.collect_active(items, scope, &mut active);

        active
    }

    fn collect_active<I>(
        &self,
        items: &'device [I],
        scope: Scope<'device>,
        active: &mut Vec<(Item<'device>, Scope<'device>)>,
    ) where
        Item<'device>: From<&'device I>,
    {
        for item in items {
            match Item::from(item) {
                Item::Choose(choose) => {
                    for when in self.chosen(choose, scope) {
                        self.collect_active::<WhenItem>(&when.items, scope, active);
                    }
                }
                Item::Repeat(repeat) => self.collect_active::<RepeatItem>(&repeat.items, scope, active),
                Item::Module(module) => {
                    let outer = scope.map(|scope| scope.instance_id.as_str());
                    let instances = self.instances.get(&(outer, module.id.as_str()));

                    for &instance in instances.into_iter().flatten() {
                        let definition = self.device.get_module_def(&instance.module_def_id);
                        if let Some(dynamic) = definition.and_then(|definition| definition.dynamic.as_ref()) {
                            self.collect_active::<ModuleDefDynamicItem>(&dynamic.items, Some(instance), active);
                        }
                    }
                }
                Item::Nothing => {}
                item => active.push((item, scope)),
            }
        }
    }

    /// The branches of `choose` that its selector has now. There can be
    /// several, and the default one is only for when there is no other. There
    /// are none while the selector itself is in use nowhere.
    fn chosen(&self, choose: &'device Choose, scope: Scope<'device>) -> Vec<&'device When> {
        if !self.device.is_choice_open(scope, &choose.param_ref_id) {
            return Vec::new();
        }

        let selector = self.device.selector_value(scope, &choose.param_ref_id);
        let matching = choose.whens.iter().filter(|when| {
            !when.default.unwrap_or(false)
                && when
                    .test
                    .as_deref()
                    .and_then(Condition::parse)
                    .is_some_and(|condition| selector.is_some_and(|value| condition.matches(value)))
        });
        let matching: Vec<_> = matching.collect();

        if matching.is_empty() {
            return choose.whens.iter().find(|when| when.default.unwrap_or(false)).into_iter().collect();
        }

        matching
    }

    // ========================================================================
    // Pages
    // ========================================================================

    /// Render the requested page, falling back to the first page if an edit
    /// removed it. The returned `page_id` is always the actual selected page.
    pub fn snapshot(&mut self, page_id: Option<&str>) -> FormSnapshot {
        fn find_page<'a>(nodes: &'a [FormNode], id: Option<&str>) -> Option<&'a FormNode> {
            for node in nodes {
                if !node.is_group() && id.is_none_or(|id| id == node.id) {
                    return Some(node);
                }
                if let Some(found) = find_page(&node.children, id) {
                    return Some(found);
                }
            }
            None
        }

        let tree = self.tree();
        let selected = find_page(&tree, page_id).or_else(|| find_page(&tree, None));
        let content = selected.map(|node| self.page(&node.node_type)).unwrap_or_default();
        let page_id = selected.map(|node| node.id.clone());
        let objects = effective_com_objects(self.device, &ProductConfiguration::default())
            .into_iter()
            .map(|object| FormObject {
                number: object.number,
                name: self.device.interpolate_text(&object.text),
                function: self.device.interpolate_text(&object.function_text),
                size: object.object_size,
                datapoint_type: object.datapoint_type,
                priority: object.priority.to_string(),
                communication: object.communication,
                read: object.read,
                write: object.write,
                transmit: object.transmit,
                update: object.update,
                read_on_init: object.read_on_init,
                flag_sources: object.flag_sources,
            })
            .collect();
        FormSnapshot {
            version: 2,
            program_id: self.device.program().id.clone(),
            tree,
            page_id,
            content,
            objects,
            derivation_error: self.device.derivation_error().map(str::to_owned),
        }
    }

    /// All currently visible groups and pages, in authored order.
    pub fn tree(&self) -> Vec<FormNode> {
        let Some(dynamic) = self.device.dynamic_section() else { return Vec::new() };

        self.nodes(self.active(&dynamic.items, None))
    }

    fn nodes(&self, items: Vec<(Item<'device>, Scope<'device>)>) -> Vec<FormNode> {
        let mut nodes = Vec::new();

        for (item, scope) in items {
            match item {
                Item::Settings(settings) => {
                    let children = self.nodes(self.active(&settings.items, scope));
                    // A module has no settings of the device: what it has
                    // outside of a channel belongs to where the module is.
                    if scope.is_some() {
                        nodes.extend(children);
                    } else if !children.is_empty() {
                        nodes.push(FormNode {
                            id: "device".to_owned(),
                            name: "Device Settings".to_owned(),
                            node_type: NodeType::DeviceSettings,
                            children,
                        });
                    }
                }
                Item::Channel(channel) => {
                    let text = channel.text.as_deref().unwrap_or(&channel.name);
                    let id = scoped_id(scope, &channel.id);

                    nodes.push(FormNode {
                        id: format!("channel_{id}"),
                        name: self.device.interpolate_title(text, scope, channel.text_parameter_ref_id.as_deref()),
                        node_type: NodeType::Channel(id),
                        children: self.nodes(self.active(&channel.items, scope)),
                    });
                }
                // `Access="None"` keeps a block out of the forms with all that
                // is in it. Its choices can still be of use to the device.
                Item::Block(block) if block.access.as_deref() != Some("None") => {
                    let items = self.active(&block.items, scope);
                    let is_page = block.inline != Some(true) && self.is_shown(block, &items, scope);
                    let children = self.nodes(items);

                    if !is_page {
                        // An inline block is a part of the page around it. What
                        // has pages of its own in it still has them.
                        nodes.extend(children);
                        continue;
                    }

                    nodes.push(FormNode {
                        id: format!("block_{}", scoped_id(scope, &block.id)),
                        name: self.block_title(block, scope),
                        node_type: NodeType::ParameterBlock {
                            module: scope.map(|scope| scope.instance_id.clone()),
                            block_id: block.id.clone(),
                        },
                        children,
                    });
                }
                _ => {}
            }
        }

        nodes
    }

    /// Whether a block with `items` is worth a page. One that chooses what it
    /// has is one in any case, so that it does not come and go.
    fn is_shown(
        &self,
        block: &ParameterBlock,
        items: &[(Item<'device>, Scope<'device>)],
        scope: Scope<'device>,
    ) -> bool {
        let has_choice = block.items.iter().any(|item| {
            matches!(
                item,
                ParameterBlockItem::Choose(_) | ParameterBlockItem::Module(_) | ParameterBlockItem::Repeat(_)
            )
        });

        has_choice
            || items.iter().any(|(item, inner)| match item {
                Item::Parameter(parameter) => self.is_parameter_shown(&parameter.ref_id, *inner),
                Item::Object(object) => match inner {
                    Some(module) => self.device.is_module_com_object_ref_visible(&module.instance_id, &object.ref_id),
                    None => self.device.is_com_object_ref_visible(&object.ref_id),
                },
                Item::Block(nested) => self.is_shown(nested, &self.active(&nested.items, scope), scope),
                _ => false,
            })
    }

    /// An active `ParameterBlockRename` replaces the title. Older products
    /// have none, and show the text of the parameter in `ParamRefId` instead.
    fn block_title(&self, block: &ParameterBlock, scope: Scope<'_>) -> String {
        let of_parameter = || {
            let id = self.device.scoped_parameter_id(scope, block.param_ref_id.as_deref()?);
            let text = self.device.parameter_description(&id)?.text;

            (!text.is_empty()).then(|| text.to_owned())
        };
        let text = self
            .device
            .active_block_rename(&block.id)
            .map(str::to_owned)
            .or_else(|| block.text.clone())
            .or_else(of_parameter)
            .or_else(|| block.name.clone())
            .unwrap_or_else(|| block.id.clone());

        self.device.interpolate_title(&text, scope, block.text_parameter_ref_id.as_deref())
    }

    /// Controls for a node from the current tree; group headers yield no controls.
    ///
    /// Callers resolving browser-supplied IDs should look them up in `tree()`
    /// first. A previously visible node may disappear following a parameter edit.
    pub fn page(&mut self, target: &NodeType) -> Vec<ContentItem> {
        let NodeType::ParameterBlock { module, block_id } = target else { return Vec::new() };

        // Many callers want all the pages one after the other.
        if self.blocks.is_none() {
            let mut blocks = HashMap::new();
            if let Some(dynamic) = self.device.dynamic_section() {
                self.collect_blocks(self.active(&dynamic.items, None), &mut blocks);
            }
            self.blocks = Some(blocks);
        }
        let key = (module.as_deref(), block_id.as_str());
        let placed =
            self.blocks.as_ref().and_then(|blocks| blocks.get(&(key.0.map(str::to_owned), key.1.to_owned())).copied());

        placed.map(|placed| self.block_content(placed.block, placed.scope)).unwrap_or_default()
    }

    fn collect_blocks(
        &self,
        items: Vec<(Item<'device>, Scope<'device>)>,
        blocks: &mut HashMap<(Option<String>, String), PlacedBlock<'device>>,
    ) {
        for (item, scope) in items {
            let inside = match item {
                Item::Settings(settings) => self.active(&settings.items, scope),
                Item::Channel(channel) => self.active(&channel.items, scope),
                Item::Block(block) => {
                    let key = (scope.map(|scope| scope.instance_id.clone()), block.id.clone());
                    blocks.entry(key).or_insert(PlacedBlock { block, scope });

                    self.active(&block.items, scope)
                }
                _ => continue,
            };
            self.collect_blocks(inside, blocks);
        }
    }

    // ========================================================================
    // What is on a page
    // ========================================================================

    fn block_content(&self, block: &'device ParameterBlock, scope: Scope<'device>) -> Vec<ContentItem> {
        if block.layout.as_deref() == Some("Table") {
            return self.parameter_table(block, scope).map(ContentItem::Table).into_iter().collect();
        }

        let mut content = Vec::new();
        for (item, scope) in self.active(&block.items, scope) {
            match item {
                // Another block is a page of its own, unless it is only there
                // for the layout of this one.
                Item::Block(nested) if nested.inline == Some(true) => {
                    content.extend(self.block_content(nested, scope));
                }
                Item::Parameter(parameter) if self.is_parameter_shown(&parameter.ref_id, scope) => {
                    content.extend(self.parameter_content(parameter, scope));
                }
                Item::Separator(separator) => content.push(ContentItem::Separator {
                    text: separator.text.as_deref().map(|text| self.device.interpolate_title(text, scope, None)),
                    ui_hint: separator.ui_hint.clone(),
                }),
                _ => {}
            }
        }

        content
    }

    fn is_parameter_shown(&self, ref_id: &str, scope: Scope<'_>) -> bool {
        self.device.configuration_parameter_is_visible(&self.device.scoped_parameter_id(scope, ref_id))
    }

    /// The control of a parameter. Its value, access, defaults and type all
    /// come from the description that the device has of it.
    fn parameter_content(&self, placed: &ParameterRefRef, scope: Scope<'_>) -> Option<ContentItem> {
        let param_id = self.device.scoped_parameter_id(scope, &placed.ref_id);
        let description = self.device.parameter_description(&param_id)?;
        if description.hidden {
            return None;
        }

        let text = placed.text.as_deref().unwrap_or(description.text);
        let text = self.device.interpolate_title(text, description.module, None);
        if let Some(ParameterTypeDef::TypePicture(picture)) = description.parameter_type {
            return Some(ContentItem::Picture {
                ref_id: picture.ref_id.clone(),
                text: (!text.is_empty()).then_some(text),
                alignment: picture.horizontal_alignment.clone(),
            });
        }
        if text.is_empty() {
            return None;
        }

        Some(ContentItem::Parameter {
            text,
            widget: Self::parameter_widget(&description),
            suffix: description.suffix.map(str::to_owned),
            is_non_default: description.modified,
            param_id,
        })
    }

    fn parameter_table(&self, block: &'device ParameterBlock, scope: Scope<'device>) -> Option<ParameterTable> {
        let rows = block.items.iter().find_map(|item| match item {
            ParameterBlockItem::Rows(rows) => Some(&rows.rows),
            _ => None,
        })?;
        let columns = block.items.iter().find_map(|item| match item {
            ParameterBlockItem::Columns(columns) => Some(&columns.columns),
            _ => None,
        })?;
        let label = |text: Option<&str>, scope| {
            text.map(|text| self.device.interpolate_title(text, scope, None)).unwrap_or_default()
        };

        let mut table_rows: Vec<_> = rows
            .iter()
            .map(|row| ParameterTableRow { text: label(row.text.as_deref(), scope), cells: vec![None; columns.len()] })
            .collect();
        let mut place = |cell: Option<&str>, content: Option<ParameterTableCell>| {
            if let Some((row, column)) = table_cell_indices(cell, rows.len(), columns.len()) {
                table_rows[row].cells[column] = content;
            }
        };

        let mut pending = self.active(&block.items, scope);
        pending.reverse();
        while let Some((item, scope)) = pending.pop() {
            match item {
                Item::Parameter(parameter) => {
                    place(parameter.cell.as_deref(), self.parameter_table_cell(&parameter.ref_id, scope));
                }
                Item::Separator(separator) => {
                    let is_shown = separator.access.as_deref() != Some("None");
                    let text = is_shown.then(|| ParameterTableCell::Text(label(separator.text.as_deref(), scope)));
                    place(separator.cell.as_deref(), text);
                }
                Item::Block(nested) => pending.extend(self.active(&nested.items, scope).into_iter().rev()),
                _ => {}
            }
        }

        // ETS permits sparse conditional rows and explicitly marks the rows
        // that disappear when none of their cells are active.
        let table_rows = table_rows
            .into_iter()
            .zip(rows)
            .filter_map(|(row, definition)| {
                (!definition.collapse_if_empty || row.cells.iter().any(Option::is_some)).then_some(row)
            })
            .collect();

        Some(ParameterTable {
            corner_label: label(block.text.as_deref(), scope),
            columns: columns
                .iter()
                .map(|column| ParameterTableColumn {
                    text: label(column.text.as_deref(), scope),
                    weight: table_column_weight(column.width.as_deref()),
                })
                .collect(),
            rows: table_rows,
        })
    }

    fn parameter_table_cell(&self, ref_id: &str, scope: Scope<'_>) -> Option<ParameterTableCell> {
        let param_id = self.device.scoped_parameter_id(scope, ref_id);
        let description = self.device.parameter_description(&param_id)?;
        if description.hidden || matches!(description.parameter_type, Some(ParameterTypeDef::TypePicture(_))) {
            return None;
        }

        Some(ParameterTableCell::Parameter {
            suffix: description.suffix.map(str::to_owned),
            widget: Self::parameter_widget(&description),
            is_non_default: description.modified,
            param_id,
        })
    }

    /// Select the shared control from an effective parameter description.
    /// Unsupported editors remain read-only, matching terminal behavior.
    pub fn parameter_widget(description: &ParameterDescription<'_>) -> WidgetType {
        let read_only = !description.writable;
        let value = description.value.as_deref();
        match description.parameter_type {
            Some(ParameterTypeDef::TypeRestriction(tr)) => {
                let current_val = match value {
                    Some(ParameterValue::Integer(v)) => *v,
                    _ => 0,
                };

                if read_only {
                    // Show the current value's enum text as static display.
                    let text = tr
                        .enumerations
                        .iter()
                        .find(|e| e.value as i64 == current_val)
                        .map(|e| e.text.clone())
                        .unwrap_or_else(|| current_val.to_string());
                    return WidgetType::ReadOnly { value: text };
                }

                let options: Vec<(i64, String)> =
                    tr.enumerations.iter().map(|e| (e.value as i64, e.text.clone())).collect();
                let current_idx = options.iter().position(|(v, _)| *v == current_val).unwrap_or(0);

                WidgetType::Dropdown { options, current_idx }
            }
            Some(ParameterTypeDef::TypeNumber(tn)) => {
                let val = match value {
                    Some(ParameterValue::Integer(v)) => *v,
                    _ => 0,
                };
                if read_only {
                    WidgetType::ReadOnly { value: val.to_string() }
                } else {
                    WidgetType::Number { value: val, min: Some(tn.min_inclusive), max: Some(tn.max_inclusive) }
                }
            }
            Some(ParameterTypeDef::TypeTime(time)) => {
                let value = match value {
                    Some(ParameterValue::Integer(value)) => *value,
                    _ => 0,
                };

                if read_only {
                    WidgetType::ReadOnly { value: value.to_string() }
                } else {
                    WidgetType::Number { value, min: Some(time.min_inclusive), max: Some(time.max_inclusive) }
                }
            }
            Some(ParameterTypeDef::TypeFloat(float)) => {
                let value = match value {
                    Some(ParameterValue::Float(value)) => *value,
                    Some(ParameterValue::Integer(value)) => *value as f64,
                    _ => 0.0,
                };

                if read_only {
                    WidgetType::ReadOnly { value: value.to_string() }
                } else {
                    WidgetType::Float { value, min: float.min_inclusive, max: float.max_inclusive }
                }
            }
            Some(
                ParameterTypeDef::TypeText(_)
                | ParameterTypeDef::TypeColor(_)
                | ParameterTypeDef::TypeDate(_)
                | ParameterTypeDef::TypeIpAddress(_),
            ) => {
                let val = match value {
                    Some(ParameterValue::Text(s)) => s.clone(),
                    _ => String::new(),
                };
                if read_only { WidgetType::ReadOnly { value: val } } else { WidgetType::Text { value: val } }
            }
            Some(ParameterTypeDef::TypeRawData(_)) => WidgetType::ReadOnly {
                value: match value {
                    Some(ParameterValue::Bytes(bytes)) => bytes.iter().map(|byte| format!("{byte:02X}")).collect(),
                    _ => "—".to_string(),
                },
            },
            Some(ParameterTypeDef::TypeNone(_)) | None => WidgetType::ReadOnly { value: "—".to_string() },
            // TypePicture should be handled separately - shouldn't reach here
            Some(ParameterTypeDef::TypePicture(_)) => WidgetType::ReadOnly { value: "[picture]".to_string() },
        }
    }
}

/// The name of what has the ID `id` in `scope`: every instance of a module has
/// one of it.
fn scoped_id(scope: Scope<'_>, id: &str) -> String {
    match scope {
        Some(module) => format!("{}::{id}", module.instance_id),
        None => id.to_owned(),
    }
}

fn table_cell_indices(cell: Option<&str>, row_count: usize, column_count: usize) -> Option<(usize, usize)> {
    let (row, column) = cell?.split_once(',')?;
    let row = row.trim().parse::<usize>().ok()?.checked_sub(1)?;
    let column = column.trim().parse::<usize>().ok()?.checked_sub(1)?;
    (row < row_count && column < column_count).then_some((row, column))
}

fn table_column_weight(width: Option<&str>) -> u16 {
    width
        .and_then(|width| width.trim().strip_suffix('%'))
        .and_then(|width| width.parse::<u16>().ok())
        .filter(|weight| *weight > 0)
        .unwrap_or(1)
}

mod decimal_integer {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(Error::custom)
    }
}

mod optional_decimal_integer {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error> {
        value.map(|value| value.to_string()).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
        Option::<String>::deserialize(deserializer)?.map(|value| value.parse().map_err(Error::custom)).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::WidgetType;

    #[test]
    fn numeric_controls_cross_json_without_javascript_integer_rounding() {
        let control = WidgetType::Number { value: i64::MAX, min: Some(i64::MIN), max: None };
        let json = serde_json::to_value(&control).expect("numeric control");
        assert_eq!(json["data"]["value"], i64::MAX.to_string());
        assert_eq!(json["data"]["min"], i64::MIN.to_string());
        assert!(json["data"]["max"].is_null());
        assert_eq!(serde_json::from_value::<WidgetType>(json).expect("exact integer round trip"), control);
    }
}
