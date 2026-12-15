//! Product-specific exceptions to the behavior described by a device's mask and
//! product data.
//!
//! Quirk definitions, matching rules and the record of applied quirks serve
//! different purposes.
//!
//! A [`Quirk`] identifies a specific change in engine behavior. The implementation
//! that needs the exception checks for it there. The catalog decides which devices
//! qualify.
//!
//! A [`QuirkCatalog`] is data: rules that name devices and the quirks they
//! have. The engine ships one ([`QuirkCatalog::shipped`]), a caller may
//! extend, replace or empty it, and every configured device carries the
//! catalog that applies to it (`provider::Device::quirks`).
//!
//! A [`QuirkSet`] is what a catalog yields for one device: its quirks, and
//! a log of those a task actually acted on, which the task reports
//! (`LoadWarning::QuirkApplied`). A quirk that never came into play is not
//! reported.
//!
//! Devices are matched on what is known of them ([`Subject`]). Some of
//! that is known from the product, some only once the device has answered,
//! so a task selects again as it learns more ([`QuirkSet::adopt`]).

use std::sync::{Arc, Mutex, OnceLock};

use serde::Deserialize;

// ================================================================================
// Quirks
// ================================================================================

/// One deviation from the engine's ordinary rules.
///
/// A new quirk is a variant here, a branch at the one place that
/// implements it, and a rule in a catalog. Variants carry what the rule
/// needs to say beyond "this device has it".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum Quirk {
    /// When an extended memory service fails, the device is read and
    /// written as one without those services from then on, for as long as
    /// the task runs: by the standard service below 64 KiB and, for a
    /// relative segment, by the user memory service from there on. The
    /// failed access is made again that way. An absolute location ending
    /// beyond 64 KiB keeps its failure.
    // TODO: a relative read beyond 64 KiB after the fallback; it keeps its
    // failure like an absolute one.
    StandardMemoryAfterFailedExtended,
    /// The manufacturer the device reports stands for `manufacturer`.
    ManufacturerStandsFor { manufacturer: u16 },
    /// A load does not read the device's serial number, although its mask
    /// has one.
    NeverReadSerialNumber,
    /// The program's load procedure is used as written on System 7.
    ///
    /// A System 7 device has load state machines 1 to 4: 1 to 3 belong to
    /// the first application program, 4 to the second, and a build drops
    /// the controls a program has for a machine it does not own. These
    /// programs load machine 4 from their first application, so nothing
    /// is dropped.
    KeepControlsOfEveryLoadStateMachine,
    /// The group object table keeps the pointer bits of the program's own
    /// image. A build otherwise sets the top bits of each object's value
    /// pointer as the mask's table format wants them; these programs'
    /// images already carry bits of their own there.
    KeepObjectPointerMasks,
    /// A parameter owns only the bits of its field. A build otherwise
    /// lets a parameter own every octet its field touches, so the unused
    /// bits of those octets are written too; this program keeps other
    /// data in them.
    MarkOnlyUsedBitsValid,
    /// The group address and association tables are laid out at their
    /// fixed places although the program declares dynamic table
    /// management.
    StaticGroupCommunicationTables,
    /// After the restart that follows address programming the device is
    /// left alone for `milliseconds` before it is asked whether it is
    /// back, where another device is asked after 1.2 s.
    QuietAfterRestart { milliseconds: u32 },
    /// The device may hold its access key with the octets in reverse
    /// order: the project's key is also tried so.
    AccessKeyOctetsReversed,
    /// A master reset with erase code 5 or 6 on channel 0 is sent as a
    /// function of the first application object (PID 52, argument 10h or
    /// 04h). The device does not restart for it and stays connected.
    MasterResetAsApplicationFunction,
    /// A memory service carries at most 12 octets of memory, although the
    /// device's mask has long memory services and its connection may
    /// carry long frames. Every device on a mask without long memory
    /// services is served so; these are on one that has them.
    ShortMemoryServices,
    /// A frame to the device is taken as sent although the bus reported
    /// no acknowledgement for it: the device acts on frames it does not
    /// acknowledge.
    UnacknowledgedFramesAccepted,
    /// A coupler that reports a routing APDU length of `reported` octets
    /// passes `passes`.
    RoutingLengthOverstated { reported: u16, passes: u16 },
}

/// What a quirk made the task do, in a sentence fragment that follows
/// "the load …" in a warning.
impl core::fmt::Display for Quirk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StandardMemoryAfterFailedExtended => {
                f.write_str("used the standard memory services after an extended one failed")
            }
            Self::ManufacturerStandsFor { manufacturer } => {
                write!(f, "took the manufacturer the device reports for {manufacturer:04X}")
            }
            Self::NeverReadSerialNumber => f.write_str("did not read the serial number"),
            Self::KeepControlsOfEveryLoadStateMachine => {
                f.write_str("kept the load procedure's controls of every load state machine")
            }
            Self::KeepObjectPointerMasks => f.write_str("kept the group object table's own pointer bits"),
            Self::MarkOnlyUsedBitsValid => f.write_str("wrote only the bits of each parameter's field"),
            Self::StaticGroupCommunicationTables => {
                f.write_str("placed the group address and association tables at their fixed places")
            }
            Self::QuietAfterRestart { milliseconds } => {
                write!(f, "left the device alone for {milliseconds} ms after its restart")
            }
            Self::AccessKeyOctetsReversed => f.write_str("tried the access key with its octets reversed"),
            Self::MasterResetAsApplicationFunction => {
                f.write_str("sent the master reset as a function of the first application object")
            }
            Self::ShortMemoryServices => f.write_str("carried at most 12 octets in each memory service"),
            Self::UnacknowledgedFramesAccepted => f.write_str("took unacknowledged frames as sent"),
            Self::RoutingLengthOverstated { reported, passes } => {
                write!(f, "took a coupler's routing APDU length of {reported} octets as {passes}")
            }
        }
    }
}

// ================================================================================
// Matching
// ================================================================================

/// Device facts available for quirk matching. Missing facts are `None`. A rule
/// requiring a missing fact cannot match.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Subject<'a> {
    /// The manufacturer of the first application program.
    pub manufacturer: Option<u16>,
    /// The first application program's number and version.
    pub application_number: Option<u16>,
    pub application_version: Option<u8>,
    /// The application program's ID as catalogued.
    pub program: Option<&'a str>,
    /// The product's mask version ID, such as `MV-07B0`.
    pub mask: Option<&'a str>,
    /// The manufacturer the device itself reports.
    pub reported_manufacturer: Option<u16>,
}

impl<'a> Subject<'a> {
    /// What the product says of a device, before any connection: its
    /// application program's ID, such as `M-0071_A-0030-01-5CC2`, and its
    /// mask.
    ///
    /// The program is named by its ID, not by the identifier it writes
    /// into the device: a program may announce another manufacturer or
    /// number there than the one it is catalogued under, and a rule is
    /// about the catalogued product. Whatever part of the ID does not
    /// read as hexadecimal stays unknown.
    pub fn of_product(program_id: &'a str, mask: &'a str) -> Self {
        let mut parts = program_id.split('_');
        let manufacturer = parts.next().and_then(|part| part.strip_prefix("M-"));
        let mut application =
            parts.next().and_then(|part| part.strip_prefix("A-")).into_iter().flat_map(|part| part.split('-'));

        Self {
            manufacturer: manufacturer.and_then(|digits| u16::from_str_radix(digits, 16).ok()),
            application_number: application.next().and_then(|digits| u16::from_str_radix(digits, 16).ok()),
            application_version: application.next().and_then(|digits| u8::from_str_radix(digits, 16).ok()),
            program: Some(program_id),
            mask: Some(mask),
            reported_manufacturer: None,
        }
    }

    /// The same device, now known to report `manufacturer`.
    pub fn reporting_manufacturer(self, manufacturer: u16) -> Self {
        Self { reported_manufacturer: Some(manufacturer), ..self }
    }
}

/// The devices a rule is about: every criterion stated must hold.
// A criterion is added here and to `Subject` together; `matches` then
// compares the pair like the others.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Match {
    manufacturer: Option<u16>,
    application_number: Option<u16>,
    application_version: Option<u8>,
    /// Program IDs or their beginnings, such as `M-004E_A-0003-20`: one of
    /// them must begin the program's ID. A list, since a quirk is often
    /// known of a handful of programs with nothing else in common.
    programs: Option<Vec<String>>,
    mask: Option<String>,
    reported_manufacturer: Option<u16>,
}

impl Match {
    fn matches(&self, subject: &Subject<'_>) -> bool {
        /// A criterion not stated holds; one stated holds when the fact is
        /// known and equal.
        fn holds<T: PartialEq>(wanted: Option<T>, known: Option<T>) -> bool {
            wanted.is_none_or(|wanted| known == Some(wanted))
        }
        holds(self.manufacturer, subject.manufacturer)
            && holds(self.application_number, subject.application_number)
            && holds(self.application_version, subject.application_version)
            && self.programs.as_ref().is_none_or(|programs| {
                subject.program.is_some_and(|program| programs.iter().any(|begin| program.starts_with(begin.as_str())))
            })
            && holds(self.mask.as_deref(), subject.mask)
            && holds(self.reported_manufacturer, subject.reported_manufacturer)
    }

    /// Whether the rule may still turn out to be about `subject`: nothing
    /// known of it speaks against a criterion. What is not known yet
    /// leaves the question open.
    fn may_match(&self, subject: &Subject<'_>) -> bool {
        /// A criterion holds unless the fact is known and differs.
        fn open<T: PartialEq>(wanted: Option<T>, known: Option<T>) -> bool {
            wanted.is_none() || known.is_none() || wanted == known
        }
        open(self.manufacturer, subject.manufacturer)
            && open(self.application_number, subject.application_number)
            && open(self.application_version, subject.application_version)
            && self.programs.as_ref().is_none_or(|programs| {
                subject.program.is_none_or(|program| programs.iter().any(|begin| program.starts_with(begin.as_str())))
            })
            && open(self.mask.as_deref(), subject.mask)
            && open(self.reported_manufacturer, subject.reported_manufacturer)
    }
}

// ================================================================================
// Catalog
// ================================================================================

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    /// The name a later table switches the rule off by.
    id: String,
    /// Description of affected devices for reports that mention the quirk.
    reason: String,
    #[serde(rename = "match")]
    devices: Match,
    quirks: Vec<Quirk>,
}

/// The file form of a catalog.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    #[serde(default, rename = "rule")]
    rules: Vec<Rule>,
    /// Rules of an earlier table that no longer apply, by `id`.
    #[serde(default)]
    disable: Vec<String>,
}

/// A catalog that could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("quirk table: {0}")]
pub struct QuirkTableError(String);

/// Rules that say which devices have which quirks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuirkCatalog {
    rules: Vec<Rule>,
}

impl QuirkCatalog {
    /// The catalog the engine ships, which every configured device gets
    /// unless its caller says otherwise.
    pub fn shipped() -> Self {
        static SHIPPED: OnceLock<QuirkCatalog> = OnceLock::new();
        SHIPPED
            .get_or_init(|| {
                let mut catalog = Self::none();
                catalog.extend_from_toml(include_str!("shipped.toml")).expect("the shipped table is tested to parse");

                catalog
            })
            .clone()
    }

    /// A catalog without rules: no device has a quirk.
    pub fn none() -> Self {
        Self::default()
    }

    /// Add the rules of a table in the shipped table's format, after the
    /// ones already here. A rule with the `id` of an earlier one replaces
    /// it, and the table's `disable` list removes earlier rules by `id`,
    /// so a caller's table can correct the shipped one without copying it.
    pub fn extend_from_toml(&mut self, table: &str) -> Result<(), QuirkTableError> {
        let table: Table = toml::from_str(table).map_err(|error| QuirkTableError(error.to_string()))?;
        self.rules.retain(|rule| {
            !table.disable.contains(&rule.id) && !table.rules.iter().any(|replacement| replacement.id == rule.id)
        });
        self.rules.extend(table.rules);

        Ok(())
    }

    /// The quirks of the device `subject` describes.
    pub fn select(&self, subject: &Subject<'_>) -> QuirkSet {
        let mut set = QuirkSet::default();
        for rule in self.rules.iter().filter(|rule| rule.devices.matches(subject)) {
            for quirk in &rule.quirks {
                if !set.quirks.contains(quirk) {
                    set.quirks.push(*quirk);
                }
            }
        }

        set
    }

    /// The quirks the device `subject` describes may turn out to have
    /// once more is known of it: those of every rule that nothing known
    /// so far speaks against.
    ///
    /// A task asks this before it asks a device for a fact that only a
    /// rule needs, so that a device no rule could be about is not asked.
    pub fn candidates(&self, subject: &Subject<'_>) -> QuirkSet {
        let mut set = QuirkSet::default();
        for rule in self.rules.iter().filter(|rule| rule.devices.may_match(subject)) {
            for quirk in &rule.quirks {
                if !set.quirks.contains(quirk) {
                    set.quirks.push(*quirk);
                }
            }
        }

        set
    }

    /// Return the affected-device description from the first catalog rule that names
    /// `quirk`.
    pub fn reason(&self, quirk: Quirk) -> Option<&str> {
        self.rules.iter().find(|rule| rule.quirks.contains(&quirk)).map(|rule| rule.reason.as_str())
    }
}

// ================================================================================
// One device's quirks
// ================================================================================

/// Quirks selected for a device and the shared log of quirks applied during a task.
///
/// Clones share the log of applied quirks: a task hands a clone to each
/// part that may act on one and reads the log when it ends, however it
/// ends.
#[derive(Debug, Clone, Default)]
pub struct QuirkSet {
    quirks: Vec<Quirk>,
    applied: Arc<Mutex<Vec<Quirk>>>,
}

/// Equality compares the selected quirks and ignores the task's usage history.
impl PartialEq for QuirkSet {
    fn eq(&self, other: &Self) -> bool {
        self.quirks == other.quirks
    }
}

impl Eq for QuirkSet {}

impl QuirkSet {
    /// Whether the device has `quirk`.
    pub fn has(&self, quirk: Quirk) -> bool {
        self.quirks.contains(&quirk)
    }

    /// Check for `quirk` and record it as applied when present. Call this at the
    /// point where it changes behavior.
    pub fn applies(&self, quirk: Quirk) -> bool {
        let has = self.has(quirk);

        if has {
            self.note(quirk);
        }

        has
    }

    /// Return the substitute manufacturer ID, if configured, and record use of the
    /// corresponding quirk.
    pub fn manufacturer_standing_in(&self) -> Option<u16> {
        let found = self.quirks.iter().find_map(|quirk| match quirk {
            Quirk::ManufacturerStandsFor { manufacturer } => Some((*quirk, *manufacturer)),
            _ => None,
        });

        found.map(|(quirk, manufacturer)| {
            self.note(quirk);
            manufacturer
        })
    }

    /// How long the device is left alone after the restart that follows
    /// address programming, if longer than usual; asking is acting on it.
    pub fn quiet_after_restart(&self) -> Option<u32> {
        let found = self.quirks.iter().find_map(|quirk| match quirk {
            Quirk::QuietAfterRestart { milliseconds } => Some((*quirk, *milliseconds)),
            _ => None,
        });

        found.map(|(quirk, milliseconds)| {
            self.note(quirk);
            milliseconds
        })
    }

    /// The length a coupler passes where it reports `reported` octets and
    /// is known to overstate that length; asking is acting on it.
    pub fn routing_length_passed(&self, reported: u16) -> Option<u16> {
        let found = self.quirks.iter().find_map(|quirk| match quirk {
            Quirk::RoutingLengthOverstated { reported: stated, passes } if *stated == reported => {
                Some((*quirk, *passes))
            }
            _ => None,
        });

        found.map(|(quirk, passes)| {
            self.note(quirk);
            passes
        })
    }

    /// Take over the quirks of `more`, selected once more was known of the
    /// device. The log stays this set's.
    pub fn adopt(&mut self, more: &QuirkSet) {
        for quirk in &more.quirks {
            if !self.quirks.contains(quirk) {
                self.quirks.push(*quirk);
            }
        }
    }

    /// The quirks acted on so far, each once, in the order they first
    /// came into play.
    pub fn applied(&self) -> Vec<Quirk> {
        self.applied.lock().expect("noting a quirk cannot panic").clone()
    }

    fn note(&self, quirk: Quirk) {
        let mut applied = self.applied.lock().expect("noting a quirk cannot panic");

        if !applied.contains(&quirk) {
            applied.push(quirk);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WITH_QUIRK: &str = "M-0071_A-1234-10-ABCD";

    #[test]
    fn the_shipped_table_parses_and_selects_by_what_is_known() {
        let catalog = QuirkCatalog::shipped();
        let product = Subject::of_product(WITH_QUIRK, "MV-07B0");
        let quirks = catalog.select(&product);
        assert!(quirks.has(Quirk::StandardMemoryAfterFailedExtended));
        assert!(
            !catalog
                .select(&Subject::of_product("M-0072_A-0000-00-0000", "MV-07B0"))
                .has(Quirk::StandardMemoryAfterFailedExtended)
        );

        // What a device reports is not known before it answers, so a rule
        // about it holds only afterwards.
        let other = Subject::of_product("M-0002_A-0001-01-0000", "MV-0012");
        assert_eq!(catalog.select(&other).manufacturer_standing_in(), None);
        assert_eq!(catalog.select(&other.reporting_manufacturer(0xABB2)).manufacturer_standing_in(), Some(0x0002));
        assert_eq!(catalog.select(&other.reporting_manufacturer(0xABB7)).manufacturer_standing_in(), Some(0x0007));
        assert_eq!(catalog.select(&other.reporting_manufacturer(0x0002)).manufacturer_standing_in(), None);

        // An ID that is no program ID leaves the product unknown, and no
        // rule about a product then holds.
        let unknown = Subject::of_product("something else", "MV-07B0");
        assert_eq!((unknown.manufacturer, unknown.application_number, unknown.application_version), (None, None, None));
        assert!(!catalog.select(&unknown).has(Quirk::StandardMemoryAfterFailedExtended));

        // A rule about what a device reports is a candidate until the
        // device has answered, and only for the devices it may be about.
        let coupler = Subject { mask: Some("MV-0912"), ..Subject::default() };
        assert_eq!(catalog.select(&coupler).routing_length_passed(255), None);
        assert_eq!(catalog.candidates(&coupler).routing_length_passed(255), Some(56));
        assert_eq!(catalog.candidates(&coupler).routing_length_passed(100), None);
        assert_eq!(catalog.select(&coupler.reporting_manufacturer(0x0002)).routing_length_passed(255), Some(56));
        assert_eq!(catalog.select(&coupler.reporting_manufacturer(0x0001)).routing_length_passed(255), None);
        assert_eq!(catalog.candidates(&coupler.reporting_manufacturer(0x0001)).routing_length_passed(255), None);

        let router = Subject { mask: Some("MV-091A"), ..Subject::default() };
        assert_eq!(catalog.candidates(&router).routing_length_passed(255), None);

        // The two quirks of how a device is talked to on the bus.
        let has = |id: &str, quirk| catalog.select(&Subject::of_product(id, "MV-07B0")).has(quirk);
        assert!(has("M-0083_A-006A-10-1234", Quirk::ShortMemoryServices));
        assert!(!has("M-0083_A-0068-10-1234", Quirk::ShortMemoryServices), "another program of the manufacturer");
        assert!(has("M-0009_A-2077-11-0000", Quirk::UnacknowledgedFramesAccepted));
        assert!(!has("M-0009_A-2079-11-0000", Quirk::UnacknowledgedFramesAccepted));

        // A rule may list the programs it is about by how their IDs begin.
        let never = |id: &str| catalog.select(&Subject::of_product(id, "MV-07B0")).has(Quirk::NeverReadSerialNumber);
        assert!(never("M-004E_A-0003-20-C263"));
        assert!(!never("M-004E_A-0003-21-C263"), "another version of the program");
        assert!(
            !catalog.select(&Subject::default()).has(Quirk::NeverReadSerialNumber),
            "nothing known, nothing matched"
        );

        let parsed = Subject::of_product("M-0071_A-0030-01-5CC2-O00AB", "MV-07B0");
        assert_eq!(
            (parsed.manufacturer, parsed.application_number, parsed.application_version),
            (Some(0x71), Some(0x30), Some(1))
        );
    }

    #[test]
    fn only_a_quirk_acted_on_is_logged_and_clones_share_the_log() {
        let quirks = QuirkCatalog::shipped().select(&Subject::of_product(WITH_QUIRK, "MV-07B0"));
        let handed_on = quirks.clone();

        assert!(handed_on.has(Quirk::StandardMemoryAfterFailedExtended));
        assert_eq!(quirks.applied(), []);
        assert!(handed_on.applies(Quirk::StandardMemoryAfterFailedExtended));
        assert!(handed_on.applies(Quirk::StandardMemoryAfterFailedExtended));
        assert_eq!(quirks.applied(), [Quirk::StandardMemoryAfterFailedExtended]);
    }

    #[test]
    fn a_later_table_adds_replaces_and_disables_rules() {
        let mut catalog = QuirkCatalog::shipped();
        catalog
            .extend_from_toml(
                r#"
                disable = ["manufacturer-abb7"]

                [[rule]]
                id = "standard-memory-after-failed-extended"
                reason = "Narrowed to one program."
                match = { manufacturer = 0x0071, application_number = 0x1234 }
                quirks = [{ kind = "standard_memory_after_failed_extended" }]

                [[rule]]
                id = "local"
                reason = "A device on the bench."
                match = { mask = "MV-0705", application_version = 0x10 }
                quirks = [{ kind = "manufacturer_stands_for", manufacturer = 0x00FA }]
                "#,
            )
            .expect("the table parses");

        let has = |id: &str| {
            catalog.select(&Subject::of_product(id, "MV-07B0")).has(Quirk::StandardMemoryAfterFailedExtended)
        };

        assert!(has(WITH_QUIRK));
        assert!(!has("M-0071_A-0001-10-0000"), "the replacement narrows the rule");

        let bench = Subject::of_product("M-0001_A-0001-10-0000", "MV-0705");
        assert_eq!(catalog.select(&bench).manufacturer_standing_in(), Some(0x00FA));
        assert_eq!(catalog.select(&bench.reporting_manufacturer(0xABB7)).manufacturer_standing_in(), Some(0x00FA));
        assert_eq!(catalog.reason(Quirk::StandardMemoryAfterFailedExtended), Some("Narrowed to one program."));

        // A table that names something unknown is refused whole.
        let mut catalog = QuirkCatalog::none();
        assert!(
            catalog
                .extend_from_toml("[[rule]]\nid = \"x\"\nreason = \"\"\nmatch = { colour = 1 }\nquirks = []")
                .is_err()
        );
        assert!(
            catalog
                .extend_from_toml("[[rule]]\nid = \"x\"\nreason = \"\"\nmatch = {}\nquirks = [{ kind = \"levitate\" }]")
                .is_err()
        );
        assert_eq!(catalog, QuirkCatalog::none());
    }
}
