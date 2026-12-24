//! Device Model for KNX ApplicationProgram Runtime
//!
//! This module provides a runtime model for KNX device configurations,
//! including parameter value management, condition evaluation for choose/when
//! blocks, and visibility computation.

use std::collections::HashMap;
use zweidraehte_proto::address::GroupAddress;

use crate::schema::Module;

/// Represents a KNX choose/when condition test.
///
/// Test formats supported:
/// - `Eq(values)` - equals any of the values (from "1" or "1 2 3")
/// - `NotEq(value)` - not equals (from "!=0")
/// - `GreaterThan(value)` - from ">5"
/// - `LessThan(value)` - from "<10"
/// - `GreaterOrEq(value)` - from ">=5"
/// - `LessOrEq(value)` - from "<=10"
#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    /// Value equals any of the specified values
    Eq(Vec<i64>),
    /// Value does not equal the specified value
    NotEq(i64),
    /// Value is greater than the specified value
    GreaterThan(i64),
    /// Value is less than the specified value
    LessThan(i64),
    /// Value is greater than or equal to the specified value
    GreaterOrEq(i64),
    /// Value is less than or equal to the specified value
    LessOrEq(i64),
}

impl Condition {
    /// Parse a condition from a KNX test string.
    ///
    /// Returns `None` if the string cannot be parsed as a valid condition.
    pub fn parse(test: &str) -> Option<Self> {
        let test = test.trim();

        // Handle comparison operators (check multi-char operators first)
        if let Some(rest) = test.strip_prefix("!=") {
            return rest.trim().parse().ok().map(Condition::NotEq);
        }
        if let Some(rest) = test.strip_prefix(">=") {
            return rest.trim().parse().ok().map(Condition::GreaterOrEq);
        }
        if let Some(rest) = test.strip_prefix("<=") {
            return rest.trim().parse().ok().map(Condition::LessOrEq);
        }
        if let Some(rest) = test.strip_prefix('>') {
            return rest.trim().parse().ok().map(Condition::GreaterThan);
        }
        if let Some(rest) = test.strip_prefix('<') {
            return rest.trim().parse().ok().map(Condition::LessThan);
        }
        if let Some(rest) = test.strip_prefix('=') {
            return rest.trim().parse().ok().map(|v| Condition::Eq(vec![v]));
        }

        // A malformed list must not activate a branch using only the tokens
        // that happened to parse, changing the authored condition.
        let values: Vec<i64> = test.split_whitespace().map(str::parse).collect::<Result<_, _>>().ok()?;

        if values.is_empty() { None } else { Some(Condition::Eq(values)) }
    }

    /// Check if a value matches this condition.
    pub fn matches(&self, value: i64) -> bool {
        match self {
            Condition::Eq(values) => values.contains(&value),
            Condition::NotEq(v) => value != *v,
            Condition::GreaterThan(v) => value > *v,
            Condition::LessThan(v) => value < *v,
            Condition::GreaterOrEq(v) => value >= *v,
            Condition::LessOrEq(v) => value <= *v,
        }
    }
}

/// Represents a parameter value that can be stored in the device model.
#[derive(Debug, Clone, PartialEq)]
pub enum ParameterValue {
    /// Integer value (for TypeNumber and TypeRestriction)
    Integer(i64),
    /// Float value (for TypeFloat)
    Float(f64),
    /// Text value (for TypeText)
    Text(String),
    /// Raw bytes (for TypeNone or unknown types)
    Bytes(Vec<u8>),
}

impl Default for ParameterValue {
    fn default() -> Self {
        ParameterValue::Integer(0)
    }
}

/// A binding between a communication object and a group address.
#[derive(Debug, Clone)]
pub struct GroupAddressBinding {
    /// The group address
    pub group_address: GroupAddress,
    /// Whether this is the sending address (first/primary binding)
    pub is_sending: bool,
}

/// Information about a parameter including its default value.
#[derive(Debug, Clone)]
pub struct ParameterInfo {
    /// Parameter ID
    pub id: String,
    /// Parameter name
    pub name: String,
    /// Display text
    pub text: String,
    /// Parameter type ID
    pub type_id: String,
    /// Default value as string
    pub default_value: String,
    /// The parameter's own `InitialValue`, which outranks every `Value`.
    pub initial_value: Option<String>,
    /// Suffix text (e.g., "s" for seconds)
    pub suffix: Option<String>,
    /// Whether hidden from user (Access = "None")
    pub hidden: bool,
    /// Whether visible but not user-writable (Access = "Read"). A
    /// `ParameterRef` may override this per placement in either direction.
    pub read_only: bool,
}

impl ParameterInfo {
    /// The raw value of an untouched instance, optionally through one reference.
    ///
    /// Any `InitialValue` outranks the `Value` defaults, the reference's
    /// first: an instance is reset to its initial value and
    /// falls back to the reference's or parameter's default only without one.
    /// A parameter without an active instance stores its `Value` instead.
    pub fn untouched_default<'a>(&'a self, reference: Option<&'a crate::schema::ParameterRef>) -> &'a str {
        reference
            .and_then(|reference| reference.initial_value.as_deref())
            .or(self.initial_value.as_deref())
            .or_else(|| reference.and_then(|reference| reference.value.as_deref()))
            .unwrap_or(&self.default_value)
    }
}

/// A module argument value (numeric or text).
#[derive(Debug, Clone)]
pub enum ModuleArgValue {
    /// Numeric argument (used for BaseOffset, BaseNumber, channel numbers)
    Numeric(i64),
    /// Text argument (used for text substitution like {{0}})
    Text(String),
}

/// An expanded module instance with resolved argument values.
#[derive(Debug, Clone)]
pub struct ExpandedModule {
    /// The module instance ID
    pub instance_id: String,
    /// Reference to the ModuleDef being instantiated
    pub module_def_id: String,
    /// Module instance name (may contain templates)
    pub name: Option<String>,
    /// Resolved argument values by argument name
    pub args: HashMap<String, ModuleArgValue>,
    /// Concrete instance used for traversal. For repeated modules its ID is
    /// qualified with the repeat path and index.
    pub module: Module,
    /// The instance that this one is in, by its ID; `None` for one of the
    /// program itself.
    pub outer: Option<String>,
    /// Authored module prototype ID before qualification by the enclosing
    /// instance and by repeats.
    pub prototype_id: String,
    /// Which rounds of the repeats around it, up to the enclosing instance,
    /// made this one: counted from 1, the outermost repeat first.
    pub rounds: Vec<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper to test condition matching.
    fn matches(value: Option<i64>, test: &str) -> bool {
        match (value, Condition::parse(test)) {
            (Some(v), Some(cond)) => cond.matches(v),
            _ => false,
        }
    }

    #[test]
    fn equality_lists_reject_invalid_tokens_in_any_position() {
        for test in
            ["bad 1", "1 bad", "1 bad 2", "1 =2", "1 9223372036854775808", "-9223372036854775809 1", "", " \t\n"]
        {
            assert_eq!(Condition::parse(test), None, "condition {test:?} must be rejected as a whole");
        }
    }

    #[test]
    fn equality_lists_accept_whitespace_and_integer_extrema() {
        assert_eq!(
            Condition::parse(" \t-9223372036854775808\n0  9223372036854775807 \r\n"),
            Some(Condition::Eq(vec![i64::MIN, 0, i64::MAX]))
        );
    }

    #[test]
    fn test_condition_matching() {
        // Test simple equality
        assert!(matches(Some(1), "1"));
        assert!(!matches(Some(2), "1"));

        // Test space-separated values (OR)
        assert!(matches(Some(1), "1 2 3"));
        assert!(matches(Some(2), "1 2 3"));
        assert!(matches(Some(3), "1 2 3"));
        assert!(!matches(Some(4), "1 2 3"));

        // Test comparison operators
        assert!(matches(Some(5), "=5"));
        assert!(!matches(Some(4), "=5"));

        assert!(matches(Some(4), "!=5"));
        assert!(!matches(Some(5), "!=5"));

        assert!(matches(Some(6), ">5"));
        assert!(!matches(Some(5), ">5"));

        assert!(matches(Some(4), "<5"));
        assert!(!matches(Some(5), "<5"));

        assert!(matches(Some(5), ">=5"));
        assert!(matches(Some(6), ">=5"));
        assert!(!matches(Some(4), ">=5"));

        assert!(matches(Some(5), "<=5"));
        assert!(matches(Some(4), "<=5"));
        assert!(!matches(Some(6), "<=5"));

        // Test None value
        assert!(!matches(None, "1"));
    }
}
