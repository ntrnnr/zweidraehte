//! Master Data vocabulary of the mask configuration, as closed enumerations.
//!
//! The schema restricts every one of these values. Parsing therefore refuses
//! anything outside it instead of carrying an "unknown" variant into the
//! download logic.

use std::str::FromStr;

/// Defines a closed enumeration whose spelling is the schema's.
macro_rules! schema_enum {
    ($(#[$meta:meta])* $name:ident, $what:literal { $($variant:ident = $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($variant,)*
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)*
                }
            }
        }

        impl FromStr for $name {
            type Err = UnknownSchemaValue;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $($text => Ok(Self::$variant),)*
                    other => Err(UnknownSchemaValue { kind: $what, value: other.to_owned() }),
                }
            }
        }
    };
}

/// A value outside the schema enumeration it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {kind} `{value}`")]
pub struct UnknownSchemaValue {
    pub kind: &'static str,
    pub value: String,
}

schema_enum! {
    /// A named mask resource. Declaration order is the schema's; a pointer
    /// location identifies its target resource by this ordinal.
    ResourceName, "resource name" {
        ManagementStyle = "ManagementStyle",
        DeviceManufacturerId = "DeviceManufacturerId",
        DeviceBusVoltage = "DeviceBusVoltage",
        DevicePeiType = "DevicePeiType",
        GroupAddressTableLoadControl = "GroupAddressTableLoadControl",
        GroupAddressTableLoadStatus = "GroupAddressTableLoadStatus",
        GroupAddressTablePtr = "GroupAddressTablePtr",
        GroupAddressTable = "GroupAddressTable",
        GroupAssociationTableLoadControl = "GroupAssociationTableLoadControl",
        GroupAssociationTableLoadStatus = "GroupAssociationTableLoadStatus",
        GroupAssociationTablePtr = "GroupAssociationTablePtr",
        GroupAssociationTable = "GroupAssociationTable",
        GroupObjectTablePtr = "GroupObjectTablePtr",
        GroupObjectTable = "GroupObjectTable",
        GroupFilterTablePtr = "GroupFilterTablePtr",
        GroupFilterTable = "GroupFilterTable",
        ApplicationId = "ApplicationId",
        ApplicationLoadControl = "ApplicationLoadControl",
        ApplicationLoadStatus = "ApplicationLoadStatus",
        ApplicationRunControl = "ApplicationRunControl",
        ApplicationRunStatus = "ApplicationRunStatus",
        PeiprogId = "PeiprogId",
        PeiprogLoadControl = "PeiprogLoadControl",
        PeiprogLoadStatus = "PeiprogLoadStatus",
        PeiprogRunControl = "PeiprogRunControl",
        PeiprogRunStatus = "PeiprogRunStatus",
        ApplicationPeiType = "ApplicationPeiType",
        ReConfig = "ReConfig",
        IndividualAddress = "IndividualAddress",
        DomainAddress = "DomainAddress",
        FrequencyChannel = "FrequencyChannel",
        Sensitivity = "Sensitivity",
        HardwareConfig1 = "HardwareConfig1",
        HardwareConfig2 = "HardwareConfig2",
        HardwareConfig3 = "HardwareConfig3",
        HardwareConfig4 = "HardwareConfig4",
        DeviceOrderId = "DeviceOrderId",
        DeviceSerialNumber = "DeviceSerialNumber",
        ProgrammingMode = "ProgrammingMode",
        PollingGroupSettings = "PollingGroupSettings",
        ManagementDescriptor01 = "ManagementDescriptor01",
        RunError = "RunError",
        LcConfig = "LcConfig",
        LcGrpConfig = "LcGrpConfig",
        LcError = "LcError",
        LcMode = "LcMode",
        GroupObjectTableLoadControl = "GroupObjectTableLoadControl",
        GroupObjectTableLoadStatus = "GroupObjectTableLoadStatus",
        GroupAcknowledgeTable = "GroupAcknowledgeTable",
        HardwareType = "HardwareType",
        FirmwareVersion = "FirmwareVersion",
        ManufacturerData = "ManufacturerData",
        ApplicationDataPtr = "ApplicationDataPtr",
        PeiprogDataPtr = "PeiprogDataPtr",
        GroupAddressTableStamp = "GroupAddressTableStamp",
        GroupAssociationTableStamp = "GroupAssociationTableStamp",
        GroupObjectTableStamp = "GroupObjectTableStamp",
        GroupFilterTableStamp = "GroupFilterTableStamp",
        ApplicationStamp = "ApplicationStamp",
        PeiprogStamp = "PeiprogStamp",
        MaxApduLength = "MaxApduLength",
        GroupFilterTableLoadControl = "GroupFilterTableLoadControl",
        GroupFilterTableLoadStatus = "GroupFilterTableLoadStatus",
        MainLcConfig = "MainLcConfig",
        SubLcConfig = "SubLcConfig",
        MainLcGrpConfig = "MainLcGrpConfig",
        SubLcGrpConfig = "SubLcGrpConfig",
        CouplServControl = "CouplServControl",
        MaxRoutingApduLength = "MaxRoutingApduLength",
        RfDeviceMode = "RfDeviceMode",
        GroupFilterTableUse = "GroupFilterTableUse",
    }
}

schema_enum! {
    /// A mask feature.
    FeatureName, "feature name" {
        ParameterByteOrder = "ParameterByteOrder",
        FirstAppObjectIdx = "FirstAppObjectIdx",
        MaxIndividualAddress = "MaxIndividualAddress",
        MaxGroupAddress = "MaxGroupAddress",
        PollingGroupSupport = "PollingGroupSupport",
        AuthorizeLevels = "AuthorizeLevels",
        RestartTime = "RestartTime",
        UnloadedIndividualAddress = "UnloadedIndividualAddress",
        AssociationTableFlavour = "AssociationTableFlavour",
        VerifyMode = "VerifyMode",
        MgmtConnTypes = "MgmtConnTypes",
        PropertyMappedLsms = "PropertyMappedLsms",
        AllocExtraByte = "AllocExtraByte",
        MaskdataVersion = "MaskdataVersion",
        DownloadStamp = "DownloadStamp",
        GroupObjectTableFlavour = "GroupObjectTableFlavour",
        InterfaceObjectDiscoveryByIoList = "InterfaceObjectDiscoveryByIoList",
        InterfaceObjectDiscoveryByNetworkParameterRead = "InterfaceObjectDiscoveryByNetworkParameterRead",
        SupportsConfirmedRestart = "SupportsConfirmedRestart",
        SupportsInterfaceObjects = "SupportsInterfaceObjects",
        MaySupportLongFrames = "MaySupportLongFrames",
    }
}

schema_enum! {
    /// The semantic flavour of a resource's value.
    ResourceFlavour, "resource flavour" {
        ByteOrderBigEndian = "ByteOrder_BigEndian",
        ByteOrderLittleEndian = "ByteOrder_LittleEndian",
        ManagementStyleBcu2 = "ManagementStyle_Bcu2",
        PtrStandardMemory = "Ptr_StandardMemory",
        PtrStandardMemory100 = "Ptr_StandardMemory100",
        AddressTableBcu1 = "AddressTable_Bcu1",
        AddressTableBcu1Pl = "AddressTable_Bcu1PL",
        AddressTableSystemB = "AddressTable_SystemB",
        AssociationTableBcu1 = "AssociationTable_Bcu1",
        AssociationTableBcu2 = "AssociationTable_Bcu2",
        AssociationTableM112 = "AssociationTable_M112",
        AssociationTableSystemB = "AssociationTable_SystemB",
        AssociationTableSystemBSmall = "AssociationTable_SystemBSmall",
        AssociationTableSystemBBig = "AssociationTable_SystemBBig",
        GroupObjectTableBcu10 = "GroupObjectTable_Bcu10",
        GroupObjectTableBcu11 = "GroupObjectTable_Bcu11",
        GroupObjectTableBcu1Pl = "GroupObjectTable_Bcu1PL",
        GroupObjectTableBcu2 = "GroupObjectTable_Bcu2",
        GroupObjectTableM112 = "GroupObjectTable_M112",
        GroupObjectTableSystemB = "GroupObjectTable_SystemB",
        GroupObjectTableSystem300 = "GroupObjectTable_System300",
        LoadControlBcu2 = "LoadControl_Bcu2",
        LoadControlM112 = "LoadControl_M112",
        RunControlBcu2 = "RunControl_Bcu2",
        RunControlM112 = "RunControl_M112",
        RunControlBcu1 = "RunControl_Bcu1",
        VoltageAdc = "Voltage_Adc",
        PeiTypeProp = "PeiType_Prop",
        PeiTypeAdc = "PeiType_Adc",
        ReConfigBcu1Pl = "ReConfig_Bcu1PL",
        FrequencyChannelBcu1Pl = "FrequencyChannel_Bcu1PL",
        SensitivityBcu1Pl = "Sensitivity_Bcu1PL",
        RunErrorBcu1 = "Runerror_Bcu1",
        ProgrammingModeBcu1 = "ProgrammingMode_Bcu1",
        ProgrammingModeProp = "ProgrammingMode_Prop",
        Lc10 = "Lc_10",
        Lc11 = "Lc_11",
        HardwareConfigIdentical = "HardwareConfig_Identical",
        HardwareConfigVersion = "HardwareConfig_Version",
        StampSystemB = "Stamp_SystemB",
        Lc12 = "Lc_12",
        PlMc = "PlMc",
        ReConfigRf = "ReConfig_Rf",
    }
}

schema_enum! {
    /// Access right levels, in ascending order.
    AccessRight, "access right" {
        None = "None",
        SystemManufacturer = "SystemManufacturer",
        Manufacturer = "Manufacturer",
        Configuration = "Configuration",
        Runtime = "Runtime",
    }
}

schema_enum! {
    /// How the tool reaches the device.
    DeviceAccess, "resource access" {
        Remote = "remote",
        Local1 = "local1",
        Local2 = "local2",
    }
}

schema_enum! {
    /// Whether the device's application tables are managed by direct memory
    /// writes or through load state machines.
    ManagementStyle, "management style" {
        Simple = "simple",
        LoadStateMachine = "lsm",
    }
}

schema_enum! {
    /// The device family's management model.
    ManagementModel, "management model" {
        None = "None",
        Bcu1 = "Bcu1",
        Bcu2 = "Bcu2",
        BimM112 = "BimM112",
        SystemB = "SystemB",
        PropertyBased = "PropertyBased",
    }
}

schema_enum! {
    MemoryType, "memory type" {
        Ram = "RAM",
        Eeprom = "EEPROM",
        Flash = "FLASH",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_round_trip() {
        for name in ResourceName::ALL {
            assert_eq!(name.as_str().parse::<ResourceName>(), Ok(*name));
        }

        for name in ResourceFlavour::ALL {
            assert_eq!(name.as_str().parse::<ResourceFlavour>(), Ok(*name));
        }

        assert!("groupaddresstable".parse::<ResourceName>().is_err());
    }

    #[test]
    fn ordinals_and_ordering_follow_the_schema() {
        assert_eq!(ResourceName::ManagementStyle as u32, 0);
        assert_eq!(ResourceName::GroupFilterTableUse as u32, 70);
        assert!(AccessRight::Runtime > AccessRight::Configuration);
        assert!(AccessRight::Manufacturer < AccessRight::Configuration);
    }
}
