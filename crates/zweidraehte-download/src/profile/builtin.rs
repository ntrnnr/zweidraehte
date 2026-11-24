//! Profiles derived from the application program rather than Master Data.
//!
//! Master Data describes a mask; some products add capabilities on top of it
//! (Data Secure, IP, RF Multi). These profiles supply interface objects,
//! capabilities, a resource and a feature the mask leaves open. Master Data
//! always takes precedence where it defines a value.

use super::schema::{FeatureName, ResourceName};
use super::{InterfaceObject, ResourceInfo};
use crate::location::ResourceLocation;
use zweidraehte_proto::pdt::PropertyDataType;

/// Application program facts that select built-in profiles.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgramProfileFacts<'a> {
    /// The application program's own mask identifier, e.g. `MV-27B0`.
    pub mask_id: &'a str,
    pub ip_enabled: bool,
    pub custom_ip_configuration: bool,
    pub secure_enabled: bool,
    pub rf_multi_device: bool,
    pub extended_memory_services: bool,
    pub extended_property_services: bool,
}

impl<'a> ProgramProfileFacts<'a> {
    pub fn new(mask_id: &'a str) -> Self {
        Self { mask_id, ..Self::default() }
    }
}

/// A built-in profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltinProfile {
    IpDevice,
    IpSecurity,
    DataSecurity,
    RfMultiEndDevice,
    /// Product options requesting extended services.
    Options {
        extended_memory: bool,
        extended_property: bool,
    },
}

impl BuiltinProfile {
    /// The profiles an application program adds, in lookup order.
    pub fn for_program(facts: &ProgramProfileFacts<'_>) -> Vec<Self> {
        let mut profiles = Vec::new();

        if facts.ip_enabled && !facts.custom_ip_configuration {
            profiles.push(Self::IpDevice);
        }

        if facts.secure_enabled {
            if facts.ip_enabled {
                profiles.push(Self::IpSecurity);
            }

            profiles.push(Self::DataSecurity);
        }

        // RF couplers and retransmitters (29xx, 23xx) are not end devices.
        if facts.rf_multi_device && !facts.mask_id.starts_with("MV-29") && !facts.mask_id.starts_with("MV-23") {
            profiles.push(Self::RfMultiEndDevice);
        }

        if facts.extended_memory_services || facts.extended_property_services {
            profiles.push(Self::Options {
                extended_memory: facts.extended_memory_services,
                extended_property: facts.extended_property_services,
            });
        }

        profiles
    }

    pub(super) fn interface_objects(self) -> Vec<InterfaceObject> {
        let object = |object_type, properties: &[(u16, &str)]| InterfaceObject {
            object_type,
            index: None,
            properties: properties
                .iter()
                .map(|(id, name)| {
                    let data_type = PropertyDataType::from_name(name).expect("built-in profile types are valid");
                    (*id, Some(data_type))
                })
                .collect(),
        };

        match self {
            Self::DataSecurity => vec![object(17, &[
                (5, "PDT_CONTROL"),
                (51, "PDT_FUNCTION"),
                (52, "PDT_GENERIC_18"),
                (53, "PDT_GENERIC_18"),
                (54, "PDT_GENERIC_08"),
                (55, "PDT_FUNCTION"),
                (56, "PDT_GENERIC_16"),
                (57, "PDT_BITSET8"),
                (58, "PDT_BINARY_INFORMATION"),
                (59, "PDT_GENERIC_06"),
                (60, "PDT_GENERIC_19"),
                (61, "PDT_GENERIC_01"),
            ])],
            // PID 92 appears twice; the first declaration wins every lookup.
            Self::IpSecurity => vec![object(11, &[
                (94, "PDT_FUNCTION"),
                (92, "PDT_BITSET16"),
                (91, "PDT_GENERIC_16"),
                (95, "PDT_UNSIGNED_INT"),
                (96, "PDT_SCALING"),
                (92, "PDT_GENERIC_16"),
                (93, "PDT_GENERIC_16"),
                (97, "PDT_GENERIC_02"),
            ])],
            Self::IpDevice => vec![object(11, &[
                (51, "PDT_UNSIGNED_INT"),
                (66, "PDT_GENERIC_04"),
                (67, "PDT_UNSIGNED_CHAR"),
                (76, "PDT_UNSIGNED_CHAR"),
                (55, "PDT_UNSIGNED_CHAR"),
                (60, "PDT_UNSIGNED_LONG"),
                (61, "PDT_UNSIGNED_LONG"),
                (62, "PDT_UNSIGNED_LONG"),
                (64, "PDT_GENERIC_06"),
            ])],
            Self::RfMultiEndDevice => {
                vec![object(19, &[(51, "PDT_UNSIGNED_CHAR"), (76, "PDT_GENERIC_11"), (77, "PDT_GENERIC_03")])]
            }
            Self::Options { .. } => Vec::new(),
        }
    }

    pub(super) const fn supports_interface_objects(self) -> bool {
        !matches!(self, Self::Options { .. })
    }

    pub(super) const fn may_support_long_frames(self) -> bool {
        matches!(self, Self::DataSecurity | Self::IpSecurity | Self::RfMultiEndDevice)
    }

    pub(super) const fn supports_confirmed_restart(self) -> bool {
        matches!(self, Self::DataSecurity | Self::RfMultiEndDevice)
    }

    pub(super) const fn supports_memory_extended_services(self) -> bool {
        match self {
            Self::DataSecurity | Self::RfMultiEndDevice => true,
            Self::Options { extended_memory, .. } => extended_memory,
            Self::IpDevice | Self::IpSecurity => false,
        }
    }

    pub(super) const fn supports_property_extended_services(self) -> bool {
        match self {
            Self::DataSecurity | Self::RfMultiEndDevice => true,
            Self::Options { extended_property, .. } => extended_property,
            Self::IpDevice | Self::IpSecurity => false,
        }
    }

    /// Only the serial number, which secure and RF Multi devices expose
    /// through the device object regardless of mask.
    pub(super) fn resource(self, name: ResourceName) -> Option<ResourceInfo> {
        let has_serial = matches!(self, Self::DataSecurity | Self::IpSecurity | Self::RfMultiEndDevice);
        (has_serial && name == ResourceName::DeviceSerialNumber).then(|| ResourceInfo {
            location: Some(ResourceLocation::system_property(0, 11, 0)),
            image_location: None,
            flavour: None,
            length: 6,
            optional: false,
        })
    }

    pub(super) const fn feature(self, name: FeatureName) -> Option<i32> {
        match (self, name) {
            (Self::DataSecurity | Self::IpSecurity, FeatureName::InterfaceObjectDiscoveryByIoList) => Some(1),
            (Self::RfMultiEndDevice, FeatureName::InterfaceObjectDiscoveryByIoList) => Some(0),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_facts_select_profiles_in_lookup_order() {
        let facts = ProgramProfileFacts {
            ip_enabled: true,
            secure_enabled: true,
            rf_multi_device: true,
            extended_memory_services: true,
            ..ProgramProfileFacts::new("MV-57B0")
        };

        assert_eq!(BuiltinProfile::for_program(&facts), [
            BuiltinProfile::IpDevice,
            BuiltinProfile::IpSecurity,
            BuiltinProfile::DataSecurity,
            BuiltinProfile::RfMultiEndDevice,
            BuiltinProfile::Options { extended_memory: true, extended_property: false },
        ]);
    }

    #[test]
    fn custom_ip_and_rf_couplers_add_nothing() {
        let custom = ProgramProfileFacts {
            ip_enabled: true,
            custom_ip_configuration: true,
            ..ProgramProfileFacts::new("MV-57B0")
        };
        let coupler = ProgramProfileFacts { rf_multi_device: true, ..ProgramProfileFacts::new("MV-2920") };

        assert!(BuiltinProfile::for_program(&custom).is_empty());
        assert!(BuiltinProfile::for_program(&coupler).is_empty());
    }
}
