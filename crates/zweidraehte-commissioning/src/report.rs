//! Format device task results for display in a frontend.
//!
//! A comparison, a device info and a read return what they found as data
//! ([`Comparison`], [`DeviceInfo`], [`ReadParameter`]). Every frontend has to word it, and
//! should word it alike: the command line prints these lines, the terminal
//! interface shows them in its result view.

use super::ReadParameter;
use zweidraehte_download::profile::ResourceName;
use zweidraehte_download::{Comparison, CouplerKind, DeviceInfo, Difference, InfoSection, InfoValue};
use zweidraehte_ets_files::runtime::model::ParameterValue;

/// Format a comparison report with a line for each part and each difference.
pub fn comparison_lines(found: &Comparison) -> Vec<String> {
    let part = |name: &str, loaded: Option<bool>| {
        let answer = match loaded {
            Some(true) => "as configured",
            Some(false) => "differs",
            None => "not compared",
        };

        format!("{name}: {answer}")
    };
    let mut lines = vec![
        part("application program", found.application_program_loaded),
        part("parameters", found.parameters_loaded),
        part("group communication", found.communication_part_loaded),
    ];
    // Only a device whose IP side was looked at can differ here.
    if found.differences.iter().any(|difference| matches!(difference, Difference::IpSetting { .. })) {
        lines.push(part("IP settings", Some(false)));
    }
    lines.extend(found.differences.iter().map(ToString::to_string));

    if let Some(own) = &found.program_memory {
        lines.push(match own.len() {
            0 => "the program's own memory is as loaded".to_owned(),
            count => format!("the program's own memory: {count} octet(s) differ, which a running device can cause"),
        });
    }

    lines
}

/// Group device information by section and format one value per line.
///
/// A value is given as the octets the device gave. What they mean depends
/// on the device's mask, and wording them takes tables this crate does not
/// hold.
// TODO: word the values a reader looks for first: the manufacturer's
// name, a load state, the bus voltage, a text property.
pub fn info_lines(found: &DeviceInfo) -> Vec<String> {
    let hex = |octets: &[u8]| octets.iter().map(|octet| format!("{octet:02X}")).collect::<String>();
    let mut lines = vec![format!("mask version {:04X}", found.mask_version)];
    let mut section = None;

    for item in &found.items {
        let line = match &item.value {
            // The address is the one the device was reached at.
            InfoValue::Resource { name: ResourceName::IndividualAddress, .. } => {
                format!("IndividualAddress: {}", found.individual_address)
            }
            InfoValue::Resource { name, octets, .. } => format!("{}: {}", name.as_str(), hex(octets)),
            InfoValue::Property { object_type, occurrence, property, octets, .. } => {
                format!("object type {object_type} #{occurrence} property {property}: {}", hex(octets))
            }
            InfoValue::FunctionState { object_type, occurrence, property, input, octets } => format!(
                "object type {object_type} #{occurrence} function {property} asked with {}: {}",
                hex(input),
                hex(octets)
            ),
            InfoValue::SecuredServices(families) => {
                let families = families
                    .iter()
                    .map(|answered| {
                        let family = match answered.family {
                            3 => "device management".to_owned(),
                            4 => "tunnelling".to_owned(),
                            5 => "routing".to_owned(),
                            other => format!("family {other}"),
                        };

                        match answered.version {
                            0 => format!("{family} not secured"),
                            version => format!("{family} secured (version {version})"),
                        }
                    })
                    .collect::<Vec<_>>();
                format!("service families: {}", families.join(", "))
            }
            InfoValue::Coupler(CouplerKind::Backbone) => "coupler: backbone coupler".to_owned(),
            InfoValue::Coupler(CouplerKind::Line) => "coupler: line coupler".to_owned(),
            InfoValue::Coupler(CouplerKind::Declared(kind)) => format!("coupler: type {kind}"),
            // A value this crate was written before.
            _ => continue,
        };

        // A section is named once, above its first item.
        if section != Some(item.section) {
            section = Some(item.section);
            lines.push(
                match item.section {
                    InfoSection::General => "device:",
                    InfoSection::Ip => "IP:",
                    InfoSection::Coupler => "coupler:",
                    InfoSection::Application => "application program:",
                    InfoSection::SecondApplication => "second application program:",
                    InfoSection::Security => "security:",
                    InfoSection::GroupCommunication => "group communication:",
                    InfoSection::RadioFrequency => "radio frequency:",
                    _ => "other:",
                }
                .to_owned(),
            );
        }

        lines.push(format!("  {line}"));
    }

    lines
}

/// Format each parameter's ID and observed value, indicating whether it differs from
/// the project's value.
///
/// A parameter is named by its ID in the product. Its name there belongs
/// to the reference that shows it, of which a product may have several.
pub fn read_lines(read: &[ReadParameter]) -> Vec<String> {
    if read.is_empty() {
        return vec!["no parameter to read from the device".to_owned()];
    }

    read.iter()
        .map(|parameter| {
            let value = match &parameter.value {
                Ok(ParameterValue::Integer(value)) => value.to_string(),
                Ok(ParameterValue::Float(value)) => value.to_string(),
                Ok(ParameterValue::Text(value)) => format!("{value:?}"),
                Ok(ParameterValue::Bytes(octets)) => {
                    octets.iter().map(|octet| format!("{octet:02X}")).collect::<String>()
                }
                Err(reason) => format!("not read ({reason})"),
            };

            let against = if parameter.differs { " (differs from the project)" } else { "" };

            format!("{}: {value}{against}", parameter.id)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_client::IndividualAddress;

    #[test]
    fn a_read_is_told_parameter_by_parameter() {
        assert_eq!(read_lines(&[]), ["no parameter to read from the device"]);

        let read = [
            ReadParameter::new("P-1", Ok(ParameterValue::Integer(-3)), false),
            ReadParameter::new("P-2", Ok(ParameterValue::Float(21.5)), true),
            ReadParameter::new("P-3", Ok(ParameterValue::Text("Küche".to_owned())), true),
            ReadParameter::new("P-4", Err("no date".to_owned()), false),
        ];

        assert_eq!(read_lines(&read), [
            "P-1: -3",
            "P-2: 21.5 (differs from the project)",
            "P-3: \"Küche\" (differs from the project)",
            "P-4: not read (no date)",
        ]);
    }

    #[test]
    fn a_comparison_is_told_part_by_part_and_difference_by_difference() {
        let mut found = Comparison::default();
        found.application_program_loaded = Some(true);
        found.parameters_loaded = Some(false);
        found.differences.push(Difference::FilterTable { differing_bits: 3 });

        assert_eq!(comparison_lines(&found), [
            "application program: as configured",
            "parameters: differs",
            "group communication: not compared",
            "the filter table differs in 3 bit(s)",
        ]);
    }

    #[test]
    fn a_device_info_is_told_section_by_section() {
        use zweidraehte_download::{InfoItem, SecuredServiceFamily};

        let resource = |section, name, octets: &[u8]| {
            InfoItem::new(section, InfoValue::Resource { name, flavour: None, octets: octets.to_vec() })
        };
        let found = DeviceInfo::new(0x091A, IndividualAddress::new(1, 1, 23), vec![
            resource(InfoSection::General, ResourceName::IndividualAddress, &[0x11, 23]),
            resource(InfoSection::General, ResourceName::DeviceManufacturerId, &[0x00, 0xFA]),
            InfoItem::new(
                InfoSection::Ip,
                InfoValue::SecuredServices(vec![SecuredServiceFamily::new(5, 1), SecuredServiceFamily::new(4, 0)]),
            ),
            InfoItem::new(InfoSection::Coupler, InfoValue::Coupler(CouplerKind::Declared(2))),
            resource(InfoSection::Application, ResourceName::ApplicationLoadStatus, &[1]),
        ]);

        assert_eq!(info_lines(&found), [
            "mask version 091A",
            "device:",
            "  IndividualAddress: 1.1.23",
            "  DeviceManufacturerId: 00FA",
            "IP:",
            "  service families: routing secured (version 1), tunnelling not secured",
            "coupler:",
            "  coupler: type 2",
            "application program:",
            "  ApplicationLoadStatus: 01",
        ]);
    }
}
