//! Choosing the mask's default procedure for a request.
//!
//! Each Master Data procedure declares a subtype, which maps to an option
//! word. Candidates of the requested kind and access path that share at
//! least one bit with the request are ranked, in document order:
//!
//! ```text
//! score = 32  if the subtype equals the request exactly (ends the scan)
//!       = -32 if a second application program exists and the subtype is ap1
//!       = -32 if exactly one side is configuration-only
//!       = popcount(s & q) - popcount(s & !q), minus 16 when the request
//!         needs parameters or group communication and the subtype lacks it
//! ```
//!
//! The best score starts at -32 and only a strictly greater score replaces
//! it, so -32 candidates are never chosen and ties keep the earlier one.

use super::{Control, Procedure, ProcedureError};
use crate::AppliesTo;
use crate::options::DownloadOptions;
use crate::profile::{DeviceAccess, DeviceProfile, ProcedureKind};

/// Bits that make up a configuration-only request.
const CONFIGURATION: u32 = DownloadOptions::MEDIUM_CONFIGURATION.bits();

/// The option word a `ProcedureSubType` stands for. Unknown or absent
/// subtypes stand for everything.
pub fn subtype_options(subtype: Option<&str>) -> DownloadOptions {
    DownloadOptions::from_bits(match subtype {
        Some("grp") => 0x02,
        Some("par") => 0x01,
        Some("par,grp") => 0x03,
        Some("ap1") => 0xBF,
        Some("cfg") => CONFIGURATION,
        _ => 0xFF,
    })
}

fn score(request: u32, subtype: u32, has_second_application: bool) -> i32 {
    if request == subtype {
        return 32;
    }

    if has_second_application && subtype == 0xBF {
        return -32;
    }

    let configuration_only = |word: u32| word & CONFIGURATION != 0 && word & !CONFIGURATION == 0;
    if configuration_only(request) && subtype & !CONFIGURATION != 0 {
        return -32;
    }

    if configuration_only(subtype) && request & !CONFIGURATION != 0 {
        return -32;
    }

    let mut score = (subtype & request).count_ones() as i32 - (subtype & !request).count_ones() as i32;
    let lacks = |bit: u32| request & bit != 0 && subtype & bit == 0;

    if lacks(0x01) || lacks(0x02) {
        score -= 16;
    }

    score
}

/// The mask procedure of `kind` best matching `options`, with every control
/// applying to everything.
///
/// `None` means the mask offers no matching procedure; this is not by itself
/// an unsupported device. A configuration-only load without an exact match
/// yields an empty procedure instead, so tool-managed configuration tasks can
/// build their own.
pub fn select_mask_procedure(
    profile: &DeviceProfile,
    kind: ProcedureKind,
    options: DownloadOptions,
    has_second_application: bool,
    access: DeviceAccess,
) -> Result<Option<Procedure>, ProcedureError> {
    let request = if has_second_application {
        options.bits()
    } else {
        options.without(DownloadOptions::SECOND_APPLICATION).bits()
    };

    let mut best = None;
    let mut best_score = -32;

    for procedure in profile.procedures() {
        let subtype = subtype_options(procedure.subtype.as_deref()).bits();
        if procedure.kind != kind || subtype & request == 0 || !procedure.access.contains(&access) {
            continue;
        }

        let candidate = score(request, subtype, has_second_application);

        if candidate > best_score {
            best = Some(procedure);
            best_score = candidate;
        }

        if subtype == request {
            break;
        }
    }

    let configuration_load = kind == ProcedureKind::Load && request & 0xFF == 0x08;
    if configuration_load && (best.is_none() || best_score < 32) {
        return Ok(Some(Procedure::new()));
    }

    let Some(procedure) = best else { return Ok(None) };

    let controls = procedure
        .controls
        .iter()
        .map(|record| {
            let mut control = Control::record(record.clone())?;
            control.set_applies_to(AppliesTo::All);

            Ok(control)
        })
        .collect::<Result<_, ProcedureError>>()?;

    Ok(Some(Procedure::from_controls(controls)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_scores_highest() {
        assert_eq!(score(0xFF, 0xFF, false), 32);
        assert_eq!(score(0x03, 0x03, false), 32);
    }

    #[test]
    fn partial_requests_prefer_covering_subtypes() {
        // Parameters only: `par` beats `par,grp`, which beats `all`.
        assert_eq!(score(0x01, 0x01, false), 32);
        assert_eq!(score(0x01, 0x03, false), 0);
        assert_eq!(score(0x01, 0xFF, false), -6);

        // A subtype lacking a requested part loses 16.
        assert_eq!(score(0x03, 0x01, false), 1 - 16);
    }

    #[test]
    fn ap1_is_excluded_only_with_a_second_application() {
        assert_eq!(score(0xFF, 0xBF, true), -32);
        assert_eq!(score(0xBF, 0xFF, false), 7 - 1);
    }

    #[test]
    fn configuration_only_never_mixes_with_application_subtypes() {
        assert_eq!(score(0x08, 0xFF, false), -32);
        assert_eq!(score(0xFF, CONFIGURATION, false), -32);
        assert_eq!(score(0x08, CONFIGURATION, false), 1 - 2);
    }

    #[test]
    fn subtypes_map_to_option_words() {
        assert_eq!(subtype_options(Some("all")).bits(), 0xFF);
        assert_eq!(subtype_options(Some("cfg")).bits(), 0x000C_0008);
        assert_eq!(subtype_options(Some("unknown")).bits(), 0xFF);
        assert_eq!(subtype_options(None).bits(), 0xFF);
    }
}
