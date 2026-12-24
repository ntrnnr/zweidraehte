//! Module definition types for reusable parameter/object templates.

use serde::{Deserialize, Serialize};

use super::com_objects::ComObject;
use super::dynamic::{Choose, ParameterBlock};
use super::param_refs::{ParameterRef, ParameterRefs};
use super::parameters::{ParameterCalculations, ParameterValidations, Parameters};

/// Values consumed by allocator-backed module arguments.
///
/// A repeat obtains one value for each instantiated module argument and then
/// advances the allocator by that argument definition's `Allocates` amount.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Allocators {
    #[serde(rename = "Allocator", default)]
    pub allocators: Vec<Allocator>,
}

/// One bounded allocator declared by an application or module definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Allocator {
    #[serde(rename = "@Id")]
    pub id: String,
    #[serde(rename = "@Name")]
    pub name: String,
    #[serde(rename = "@InternalDescription", skip_serializing_if = "Option::is_none")]
    pub internal_description: Option<String>,
    #[serde(rename = "@Start")]
    pub start: i64,
    #[serde(rename = "@maxInclusive")]
    pub max_inclusive: i64,
    #[serde(rename = "@ErrorMessageRef", skip_serializing_if = "Option::is_none")]
    pub error_message_ref: Option<String>,
}

// ============================================================================
// Module Definitions
// ============================================================================

/// Container for module definitions.
/// Modules are reusable templates that can be instantiated multiple times
/// with different argument values.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleDefs {
    #[serde(rename = "ModuleDef", default)]
    pub module_defs: Vec<ModuleDef>,
}

impl ModuleDefs {
    /// Every definition, including those that others have inside. A definition
    /// comes before the ones inside it.
    pub fn all(&self) -> impl Iterator<Item = &ModuleDef> {
        let mut pending: Vec<&ModuleDef> = self.module_defs.iter().rev().collect();

        std::iter::from_fn(move || {
            let next = pending.pop()?;
            pending.extend(next.sub_module_defs.iter().flat_map(|inner| inner.module_defs.iter().rev()));

            Some(next)
        })
    }
}

/// A module definition - a reusable template for parameters and communication objects.
///
/// Modules allow defining a set of parameters and communication objects once,
/// then instantiating them multiple times with different argument values.
/// This is useful for devices with repeating channel structures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDef {
    #[serde(rename = "@Id")]
    pub id: String,
    #[serde(rename = "@Name")]
    pub name: String,
    #[serde(rename = "@InternalDescription", skip_serializing_if = "Option::is_none")]
    pub internal_description: Option<String>,

    /// Arguments that can be passed when instantiating this module.
    #[serde(rename = "Arguments", skip_serializing_if = "Option::is_none")]
    pub arguments: Option<ModuleDefArguments>,

    /// Static section containing parameters and communication objects.
    #[serde(rename = "Static")]
    pub static_section: ModuleDefStatic,

    /// Definitions that only this module instantiates. Their instances are
    /// made anew for every instance of this module, and can refer to its
    /// arguments and parameters.
    #[serde(rename = "SubModuleDefs", skip_serializing_if = "Option::is_none")]
    pub sub_module_defs: Option<ModuleDefs>,

    /// Optional dynamic section for UI layout within the module.
    #[serde(rename = "Dynamic", skip_serializing_if = "Option::is_none")]
    pub dynamic: Option<ModuleDefDynamic>,
}

impl ModuleDef {
    /// The parameter reference `ref_id`, where this definition has it itself.
    pub fn parameter_ref(&self, ref_id: &str) -> Option<&ParameterRef> {
        self.static_section.parameter_refs.as_ref()?.refs.iter().find(|reference| reference.id == ref_id)
    }

    pub(crate) fn has_parameter_ref(&self, ref_id: &str) -> bool {
        self.parameter_ref(ref_id).is_some()
    }
}

/// Container for module argument definitions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleDefArguments {
    #[serde(rename = "Argument", default)]
    pub arguments: Vec<ModuleDefArgument>,
}

/// A module argument definition.
///
/// Arguments are placeholders that get substituted with actual values when
/// the module is instantiated. They can be used for:
/// - Memory offset calculation (ParamOffsBase)
/// - Communication object numbering (ObjNumberBase)
/// - Display text substitution (ChNo)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDefArgument {
    #[serde(rename = "@Id")]
    pub id: String,
    #[serde(rename = "@Name")]
    pub name: String,
    /// The amount of resources this argument allocates, when declared.
    /// For parameter offsets, this is the number of bytes.
    /// For object numbers, this is the number of objects.
    /// Explicit numeric arguments do not require an allocation width. Absence
    /// is distinct from an explicitly declared zero and cannot drive an allocator.
    #[serde(rename = "@Allocates", skip_serializing_if = "Option::is_none")]
    pub allocates: Option<u64>,
    /// Optional memory alignment (1, 2, 4, or 8 bytes).
    #[serde(rename = "@Alignment", skip_serializing_if = "Option::is_none")]
    pub alignment: Option<u8>,
    /// Argument type: "Numeric" (default) or "Text".
    #[serde(rename = "@Type", skip_serializing_if = "Option::is_none")]
    pub arg_type: Option<String>,
}

#[cfg(test)]
mod argument_tests {
    use super::ModuleDefArgument;

    #[test]
    fn allocation_width_preserves_absence_zero_and_full_schema_range() {
        for width in [None, Some(0), Some(1), Some(u64::MAX)] {
            let attribute = width.map(|value| format!(" Allocates=\"{value}\"")).unwrap_or_default();
            let xml = format!("<Argument Id=\"channel\" Name=\"Channel\"{attribute}/>");
            let argument: ModuleDefArgument = crate::xml::from_str(&xml).expect("valid optional allocation width");
            assert_eq!(argument.allocates, width);
            let serialized = crate::xml::to_string(&argument).expect("argument serializes");
            assert_eq!(serialized.contains("Allocates="), width.is_some());
            let again: ModuleDefArgument = crate::xml::from_str(&serialized).expect("argument round trips");
            assert_eq!(again.allocates, width);
        }
        for value in ["-1", "18446744073709551616", "invalid"] {
            let xml = format!("<Argument Id=\"channel\" Name=\"Channel\" Allocates=\"{value}\"/>");
            assert!(crate::xml::from_str::<ModuleDefArgument>(&xml).is_err());
        }
        assert!(crate::xml::from_str::<ModuleDefArgument>("<Argument Id=\"channel\"/>").is_err());
    }
}

/// Static section within a module definition.
/// Contains the same elements as the main Static section but scoped to the module.
/// Note: For modules, comm objects use `ComObjects` element (not `ComObjectTable`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleDefStatic {
    /// Authored module fragments. Keep argument references in their controls
    /// until a concrete module instance supplies the numeric bases.
    #[serde(rename = "LoadProcedures", skip_serializing_if = "Option::is_none")]
    pub load_procedures: Option<super::load_procedures::LoadProcedures>,
    #[serde(rename = "Parameters", skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Parameters>,
    #[serde(rename = "ParameterRefs", skip_serializing_if = "Option::is_none")]
    pub parameter_refs: Option<ParameterRefs>,
    #[serde(rename = "ParameterCalculations", skip_serializing_if = "Option::is_none")]
    pub parameter_calculations: Option<ParameterCalculations>,
    #[serde(rename = "ParameterValidations", skip_serializing_if = "Option::is_none")]
    pub parameter_validations: Option<ParameterValidations>,
    /// Communication objects for the module. Note: This uses `ComObjects` (not `ComObjectTable`)
    /// as required by the KNX schema for ModuleDefStatic_t.
    #[serde(rename = "ComObjects", skip_serializing_if = "Option::is_none")]
    pub com_objects: Option<ModuleComObjects>,
    #[serde(rename = "ComObjectRefs", skip_serializing_if = "Option::is_none")]
    pub com_object_refs: Option<super::com_objects::ComObjectRefs>,
    #[serde(rename = "Allocators", skip_serializing_if = "Option::is_none")]
    pub allocators: Option<Allocators>,
}

/// Communication objects container for module definitions.
/// This is the module-specific equivalent of ComObjectTable.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleComObjects {
    #[serde(rename = "ComObject", default)]
    pub objects: Vec<ComObject>,
}

#[cfg(test)]
mod load_procedure_tests {
    use super::ModuleDefStatic;
    use crate::schema::LoadControl;
    use quick_xml::{de::from_str, se::to_string};

    #[test]
    fn module_fragments_preserve_argument_references_and_control_order() {
        let xml = r#"<Static><LoadProcedures><LoadProcedure MergeId="4">
            <LdCtrlWriteProp ObjIdx="0" PropId="208" Count="164" Verify="false"
                InlineData="" BaseObjIdx="channel-index" BaseStartElement="value-index" />
            <LdCtrlCompareProp ObjType="9" PropId="7" InlineData="00" BaseOccurrence="channel-occurrence" />
            <LdCtrlInvokeFunctionProp ObjIdx="1" PropId="8" BaseObjIdx="channel-index" />
            <LdCtrlReadFunctionProp ObjType="9" PropId="8" BaseOccurrence="channel-occurrence" />
        </LoadProcedure></LoadProcedures></Static>"#;
        let parsed: ModuleDefStatic = from_str(xml).expect("module argument references are syntax");
        let procedures = parsed.load_procedures.as_ref().expect("module fragments survive parsing");
        assert_eq!(procedures.procedures[0].merge_id, Some(4));
        let controls = &procedures.procedures[0].controls;
        assert_eq!(controls.len(), 4);
        assert!(matches!(&controls[0], LoadControl::LdCtrlWriteProp(value)
            if value.base_obj_idx.as_deref() == Some("channel-index")
                && value.base_start_element.as_deref() == Some("value-index")
                && value.inline_data.as_deref() == Some("")));
        assert!(matches!(&controls[1], LoadControl::LdCtrlCompareProp(value)
            if value.base_occurrence.as_deref() == Some("channel-occurrence")));
        let serialized = to_string(&parsed).expect("module syntax serializes");
        let reparsed: ModuleDefStatic = from_str(&serialized).expect("module syntax reparses");
        assert_eq!(reparsed.load_procedures, parsed.load_procedures);
    }

    #[test]
    fn module_fragments_do_not_discard_unknown_controls() {
        assert!(from_str::<ModuleDefStatic>(
            r#"<Static><LoadProcedures><LoadProcedure MergeId="4"><UnknownControl/></LoadProcedure></LoadProcedures></Static>"#,
        ).is_err());
    }
}

/// Dynamic section within a module definition.
/// Contains UI layout elements specific to the module.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleDefDynamic {
    #[serde(rename = "$value", default)]
    pub items: Vec<ModuleDefDynamicItem>,
}

/// Items that can appear in a module's dynamic section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ModuleDefDynamicItem {
    #[serde(rename = "ChannelIndependentBlock")]
    ChannelIndependentBlock(super::dynamic::ChannelIndependentBlock),
    #[serde(rename = "Channel")]
    Channel(super::dynamic::Channel),
    #[serde(rename = "ParameterBlock")]
    ParameterBlock(ParameterBlock),
    #[serde(rename = "choose")]
    Choose(Choose),
    #[serde(rename = "Module")]
    Module(Module),
    #[serde(rename = "Repeat")]
    Repeat(super::dynamic::Repeat),
}

/// A module instance - instantiates a ModuleDef with specific argument values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Module {
    #[serde(rename = "@Id")]
    pub id: String,
    /// Reference to the ModuleDef being instantiated.
    #[serde(rename = "@RefId")]
    pub ref_id: String,
    #[serde(rename = "@Name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "@InternalDescription", skip_serializing_if = "Option::is_none")]
    pub internal_description: Option<String>,

    /// Argument values for this instance.
    #[serde(rename = "$value", default)]
    pub args: Vec<ModuleArg>,
}

/// An argument value passed to a module instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ModuleArg {
    /// Numeric argument value.
    #[serde(rename = "NumericArg")]
    NumericArg {
        /// Reference to the argument definition in the ModuleDef.
        #[serde(rename = "@RefId")]
        ref_id: String,
        /// A literal value. Repeats commonly use an allocator instead.
        #[serde(rename = "@Value", skip_serializing_if = "Option::is_none")]
        value: Option<i64>,
        /// Allocator supplying the per-instance value.
        #[serde(rename = "@AllocatorRefId", skip_serializing_if = "Option::is_none")]
        allocator_ref_id: Option<String>,
        /// Another numeric argument whose value is added to this argument.
        #[serde(rename = "@BaseValue", skip_serializing_if = "Option::is_none")]
        base_value: Option<String>,
    },
    /// Text argument value.
    #[serde(rename = "TextArg")]
    TextArg {
        /// Reference to the argument definition in the ModuleDef.
        #[serde(rename = "@RefId")]
        ref_id: String,
        /// Unique ID for this text argument instance.
        #[serde(rename = "@Id")]
        id: String,
        /// The text value to pass.
        #[serde(rename = "@Value")]
        value: String,
    },
}
