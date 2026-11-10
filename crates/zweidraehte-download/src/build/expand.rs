//! Expanding product procedure content: choices and module merges.
//!
//! A product fragment may contain `choose` elements, which test one
//! parameter, and `LdCtrlMerge` elements, which stand for the procedures of
//! the program's module instances with that merge ID. Expansion replaces
//! both until neither remains:
//!
//! - an inactive selector removes the whole `choose`, default branch
//!   included;
//! - otherwise every non-default branch whose test matches contributes, in
//!   order, and the last default branch applies only when none matched;
//! - a merge becomes the instances' fragments in roster order, or nothing.
//!
//! Inserted content is expanded again, so choices may nest.

use std::collections::BTreeMap;

use zweidraehte_ets_files::schema::LoadControl;

use super::BuildError;
use crate::provider::{Application, ProcedureParameter, ProcedureParameterValue};

pub(super) fn expand(
    controls: &[LoadControl],
    application: &Application,
    selectors: &BTreeMap<String, ProcedureParameter>,
) -> Result<Vec<LoadControl>, BuildError> {
    let mut expanded = Vec::with_capacity(controls.len());
    for control in controls {
        match control {
            LoadControl::Choose(choice) => {
                let selector = selectors.get(&choice.param_ref_id).ok_or_else(|| {
                    BuildError::ProductData(format!("no value for choice parameter {}", choice.param_ref_id))
                })?;
                if !selector.active {
                    continue;
                }

                let mut matched = false;

                for branch in choice.when.iter().filter(|branch| branch.is_default != Some(true)) {
                    let test = branch.test.as_deref().unwrap_or_default();
                    let matches = parameter_test_matches(&selector.value, test).map_err(|reason| {
                        BuildError::ProductData(format!("choice on {}: {reason}", choice.param_ref_id))
                    })?;

                    if matches {
                        matched = true;
                        expanded.extend(expand(&branch.controls, application, selectors)?);
                    }
                }

                if !matched
                    && let Some(default) = choice.when.iter().rev().find(|branch| branch.is_default == Some(true))
                {
                    expanded.extend(expand(&default.controls, application, selectors)?);
                }
            }
            LoadControl::LdCtrlMerge(merge) => {
                for fragment in application
                    .fragments
                    .iter()
                    .filter(|fragment| fragment.module_instance.is_some() && fragment.merge_id == Some(merge.merge_id))
                {
                    expanded.extend(expand(&fragment.controls, application, selectors)?);
                }
            }
            other => expanded.push(other.clone()),
        }
    }

    Ok(expanded)
}

// ================================================================================
// Choice tests
// ================================================================================

// A test is either one comparison (`=v`, `!=v`, `<v`, `<=v`, `>v`, `>=v`) or
// a whitespace-separated list of values, any of which matches. Operands
// compare in the selector's own type: integers in decimal or `0x` hex,
// booleans as `true`/`false`/`1`/`0`, text optionally quoted, bytes as hex.

/// Whether `value` passes the choice test `test`.
pub fn parameter_test_matches(value: &ProcedureParameterValue, test: &str) -> Result<bool, String> {
    let test = test.trim();
    if test.is_empty() {
        return Err("choose test is empty".to_owned());
    }

    if let Some((operator, operand)) = comparison(test) {
        if operand.is_empty() {
            return Err(format!("choose test {test:?} has no operand"));
        }

        return compare(value, operator, operand);
    }

    for operand in test.split_ascii_whitespace() {
        if compare(value, Operator::Equal, operand)? {
            return Ok(true);
        }
    }

    Ok(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Equal,
    NotEqual,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
}

fn comparison(test: &str) -> Option<(Operator, &str)> {
    // Two-character operators first, so `>=` is not read as `>`.
    [
        (">=", Operator::GreaterOrEqual),
        ("<=", Operator::LessOrEqual),
        ("!=", Operator::NotEqual),
        ("=", Operator::Equal),
        (">", Operator::Greater),
        ("<", Operator::Less),
    ]
    .into_iter()
    .find_map(|(prefix, operator)| test.strip_prefix(prefix).map(|operand| (operator, operand.trim())))
}

fn compare(value: &ProcedureParameterValue, operator: Operator, operand: &str) -> Result<bool, String> {
    use std::cmp::Ordering;

    let ordering = match value {
        ProcedureParameterValue::Signed(value) => {
            let operand = signed(operand).map_err(|_| format!("choose operand {operand:?} is not a signed integer"))?;
            value.cmp(&operand)
        }
        ProcedureParameterValue::Unsigned(value) => {
            let operand =
                unsigned(operand).map_err(|_| format!("choose operand {operand:?} is not an unsigned integer"))?;
            value.cmp(&operand)
        }
        ProcedureParameterValue::Boolean(value) => {
            let operand = match operand.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => return Err(format!("choose operand {operand:?} is not a boolean")),
            };

            value.cmp(&operand)
        }
        ProcedureParameterValue::Text(value) => value.as_str().cmp(unquoted(operand)),
        ProcedureParameterValue::Bytes(value) => {
            let digits = operand.strip_prefix("0x").or_else(|| operand.strip_prefix("0X")).unwrap_or(operand);
            let operand = hex(digits).ok_or_else(|| format!("choose operand {operand:?} is not hex"))?;
            value.cmp(&operand)
        }
    };

    Ok(match operator {
        Operator::Equal => ordering == Ordering::Equal,
        Operator::NotEqual => ordering != Ordering::Equal,
        Operator::Greater => ordering == Ordering::Greater,
        Operator::GreaterOrEqual => ordering != Ordering::Less,
        Operator::Less => ordering == Ordering::Less,
        Operator::LessOrEqual => ordering != Ordering::Greater,
    })
}

fn signed(value: &str) -> Result<i64, std::num::ParseIntError> {
    let value = value.trim();

    if let Some(digits) = value.strip_prefix("-0x").or_else(|| value.strip_prefix("-0X")) {
        i64::from_str_radix(digits, 16).map(|value| -value)
    } else if let Some(digits) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        i64::from_str_radix(digits, 16)
    } else {
        value.parse()
    }
}

fn unsigned(value: &str) -> Result<u64, std::num::ParseIntError> {
    let value = value.trim();

    match value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        Some(digits) => u64::from_str_radix(digits, 16),
        None => value.parse(),
    }
}

fn unquoted(value: &str) -> &str {
    let bytes = value.as_bytes();

    if value.len() >= 2 && matches!((bytes[0], bytes[value.len() - 1]), (b'\'', b'\'') | (b'"', b'"')) {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

pub(crate) fn hex(digits: &str) -> Option<Vec<u8>> {
    if !digits.len().is_multiple_of(2) {
        return None;
    }

    (0..digits.len()).step_by(2).map(|index| u8::from_str_radix(digits.get(index..index + 2)?, 16).ok()).collect()
}
