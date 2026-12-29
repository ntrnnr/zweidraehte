//! One form for each service.
//!
//! A form lists its inputs in the order of the telegram, and hands their values
//! to the writer that `proto` has for the service. The number of octets that
//! some services state is not among them: it follows from the data.

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::encoding::cemi::{CemiFuncPropBuilder, CemiLocalMgmtBuilder, CemiMessageCode};
use zweidraehte_proto::messages::apdu::auth::{AuthorizeRequest, AuthorizeResponse, KeyResponse, KeyWrite};
use zweidraehte_proto::messages::apdu::coupler::{FilterTableReadRequest, FilterTableWriteRequest};
use zweidraehte_proto::messages::apdu::device::{
    APCI_ONLY_MSG_LEN, AdcRead, AdcResponse, DeviceDescriptorRead, DeviceDescriptorResponse, DomainAddressResponse,
    DomainAddressSelectiveRead, DomainAddressSerialNumberResponse, DomainAddressSerialNumberWrite,
    IndividualAddressSerialNumberRead, IndividualAddressSerialNumberResponse, IndividualAddressSerialNumberWrite,
    IndividualAddressWrite, IpDomainAddress, SerialDomainAddress, UserManufacturerInfo,
};
use zweidraehte_proto::messages::apdu::function_property::{FunctionPropertyHeader, FunctionPropertyResponse};
use zweidraehte_proto::messages::apdu::group_value::GroupValueWriteRequest;
use zweidraehte_proto::messages::apdu::link::{LinkRead, LinkResponse, LinkWrite, MAX_LINKS_IN_STANDARD_FRAME};
use zweidraehte_proto::messages::apdu::memory::{
    MemoryBitWrite, MemoryExtendedAccess, MemoryExtendedResponse, MemoryReadRequest, MemoryWriteRequest,
    UserMemoryReadRequest, UserMemoryResponse,
};
use zweidraehte_proto::messages::apdu::network_parameter::NetworkParameterInfoReport;
use zweidraehte_proto::messages::apdu::property::{
    PropertyDescriptionRead, PropertyDescriptionResponse as DescriptionWriter, PropertyValueResponse,
};
use zweidraehte_proto::messages::apdu::property_ext::{
    FunctionPropertyExtRequest, FunctionPropertyExtResponse, PropertyExtDescription, PropertyExtDescriptionRead,
    PropertyExtDescriptionResponse, PropertyExtValueRequest, PropertyExtValueResponse,
};
use zweidraehte_proto::messages::apdu::restart::{RestartParsed, RestartResponse};
use zweidraehte_proto::messages::apdu::system_network_parameter::{
    SystemNetworkParameterRead, SystemNetworkParameterWrite,
};
use zweidraehte_proto::messages::knx::{ApciCode, KnxMessageBuffer, ServiceType, Tpci, offsets};
use zweidraehte_proto::properties::PropertyDescriptionResponse;
use zweidraehte_proto::util::packets::{SerializablePacket, SerializeBuffer as _};

use super::envelope::CommunicationMode::{self, Broadcast, Connected, Group, Individual, SystemBroadcast};
use super::envelope::MAX_TPDU_LEN;
use super::input::{Input, InputValue, Lengths};
use super::{Body, Form, FormGroup};

// ================================================================================
// Values of a form
// ================================================================================

/// Values that have been checked against the inputs of their form.
///
/// The writers ask for them by the key of the input. A key that the form does
/// not have is a mistake in the table below, which the tests go through.
pub(super) struct Filled<'a> {
    inputs: &'a [Input],
    values: &'a [InputValue],
}

impl<'a> Filled<'a> {
    pub fn new(inputs: &'a [Input], values: &'a [InputValue]) -> Self {
        Self { inputs, values }
    }

    fn value(&self, key: &str) -> &'a InputValue {
        let index = self.inputs.iter().position(|input| input.key.as_str() == key);

        &self.values[index.unwrap_or_else(|| panic!("the form has an input for {key}"))]
    }

    fn number<T: TryFrom<u64>>(&self, key: &str) -> T {
        let InputValue::Number(number) = *self.value(key) else { panic!("{key} is a number") };

        T::try_from(number).ok().expect("an input allows no more than its field can have")
    }

    fn flag(&self, key: &str) -> bool {
        self.number::<u8>(key) != 0
    }

    fn individual(&self, key: &str) -> IndividualAddress {
        let InputValue::Individual(address) = *self.value(key) else { panic!("{key} is an individual address") };

        address
    }

    fn group(&self, key: &str) -> GroupAddress {
        let InputValue::Group(address) = *self.value(key) else { panic!("{key} is a group address") };

        address
    }

    fn groups(&self, key: &str) -> &'a [GroupAddress] {
        let InputValue::Groups(addresses) = self.value(key) else { panic!("{key} are group addresses") };

        addresses
    }

    fn octets(&self, key: &str) -> &'a [u8] {
        let InputValue::Octets(octets) = self.value(key) else { panic!("{key} are octets") };

        octets
    }

    fn array<const LEN: usize>(&self, key: &str) -> &'a [u8; LEN] {
        self.octets(key).try_into().expect("an input allows no other length than its field has")
    }
}

// ================================================================================
// Messages
// ================================================================================

/// A telegram in the internal format, `len` octets long, that has only a
/// service. `write` adds what the service carries.
fn apdu(code: ApciCode, len: usize, write: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut telegram = KnxMessageBuffer::new(vec![0; len], ServiceType::L_Data_Req);
    telegram.set_apci_code(code);

    let mut octets = telegram.into_inner();
    write(&mut octets);
    octets
}

/// A service without data.
fn bare(code: ApciCode) -> Vec<u8> {
    apdu(code, APCI_ONLY_MSG_LEN, |_| ())
}

/// A message to the interface.
fn local(message: &impl SerializablePacket) -> Vec<u8> {
    let mut octets = vec![0; message.bytes_len()];
    octets.as_mut_slice().serialize(message);
    octets
}

// ================================================================================
// Inputs that several forms have
// ================================================================================

/// Everything that fits into a frame behind the APCI and `header_len` octets.
const fn rest_behind(header_len: usize) -> Lengths {
    Lengths::Between(0, MAX_TPDU_LEN - 2 - header_len)
}

const OBJECT_INDEX: Input = Input::number("property.object_index", "Object index", 0xFF);
const OBJECT_TYPE: Input = Input::number("property.object_type", "Object type", 0xFFFF);
const OBJECT_INSTANCE: Input = Input::number("property.object_instance", "Object instance", 0xFFF).starting_with(1);
const LOCAL_OBJECT_INSTANCE: Input =
    Input::number("property.object_instance", "Object instance", 0xFF).starting_with(1);
const PROPERTY_ID: Input = Input::number("property.id", "Property ID", 0xFF).starting_with(1);
const LONG_PROPERTY_ID: Input = Input::number("property.id", "Property ID", 0xFFF).starting_with(1);
const COUNT: Input = Input::number("property.count", "Number of elements", 0xF).starting_with(1);
const LONG_COUNT: Input = Input::number("property.count", "Number of elements", 0xFF).starting_with(1);
const START: Input = Input::number("property.start", "Start index", 0xFFF).starting_with(1);
const LONG_START: Input = Input::number("property.start", "Start index", 0xFFFF).starting_with(1);
const PROPERTY_INDEX: Input = Input::number("property.index", "Property index", 0xFF);
const LONG_PROPERTY_INDEX: Input = Input::number("property.index", "Property index", 0xFFF);
const DESCRIPTION_TYPE: Input = Input::number("property.description_type", "Description type", 0xF);
const WRITEABLE: Input = Input::choice("property.writeable", "Write enabled", NO_YES);
const DATA_TYPE: Input = Input::number("property.type", "Property data type", 0x3F);
const MAX_ELEMENTS: Input =
    Input::number("property.max_elements", "Maximum number of elements", 0xFFF).starting_with(1);
const LONG_MAX_ELEMENTS: Input =
    Input::number("property.max_elements", "Maximum number of elements", 0xFFFF).starting_with(1);
const READ_LEVEL: Input = Input::number("property.read_level", "Read level", 0xF);
const WRITE_LEVEL: Input = Input::number("property.write_level", "Write level", 0xF);

const RETURN_CODE: Input = Input::hex("return_code", "Return code", 8);

const fn property_data(header_len: usize) -> Input {
    Input::octets("property.data", "Data", rest_behind(header_len))
}

const fn function_data(header_len: usize) -> Input {
    Input::octets("function.data", "Data", rest_behind(header_len))
}

const fn memory_count(max: u64) -> Input {
    Input::number("memory.count", "Number of octets", max).starting_with(1)
}

/// Memory services state how many octets they have, so `max` is often less than
/// what fits into the frame. No octets are the answer to a request that is
/// refused.
const fn memory_data(min: usize, max: usize) -> Input {
    Input::octets("memory.data", "Data", Lengths::Between(min, max))
}

const ADDRESS: Input = Input::hex("memory.address", "Address", 16);
const LONG_ADDRESS: Input = Input::hex("memory.address", "Address", 24);
const ADDRESS_EXTENSION: Input = Input::hex("memory.address_extension", "Address extension", 4);
const AND_MASK: Input = Input::octets("memory.and", "AND mask", Lengths::Between(1, 5));
const XOR_MASK: Input = Input::octets("memory.xor", "XOR mask", Lengths::Between(1, 5)).as_long_as("memory.and");

const MAX_MEMORY_COUNT: usize = 0x3F;
const MAX_USER_MEMORY_COUNT: usize = 0x0F;
const MAX_EXTENDED_MEMORY_COUNT: usize = MAX_TPDU_LEN - 2 - 4;
const MAX_COUPLER_MEMORY_COUNT: usize = MAX_TPDU_LEN - 2 - 3;

const SERIAL: Input = Input::octets("address.serial", "Serial number", Lengths::exactly(6));
const NEW_ADDRESS: Input = Input::individual("address.new", "New address");

const ACCESS_LEVEL: Input = Input::number("access.level", "Access level", 0xFF);
const ACCESS_KEY: Input = Input::hex("access.key", "Key", 32).starting_with(0xFFFF_FFFF).secret();

const TEST_INFO: Input = Input::octets("parameter.test_info", "Test info", rest_behind(3));
const TEST_RESULT: Input = Input::octets("parameter.test_info", "Test info and result", rest_behind(3));
const PARAMETER_VALUE: Input = Input::octets("parameter.value", "Value", rest_behind(4));
const OPERAND: Input = Input::number("parameter.operand", "Operand", 0xFF).starting_with(1);

const GROUP_OBJECT: Input = Input::number("link.group_object", "Group object", 0xFF).starting_with(1);
const LINK_START: Input = Input::number("link.start_index", "Start index", 0xF).starting_with(1);

const SEQUENCE: Input = Input::number("tpci.sequence", "Sequence number", 0xF);
const SHORT_VALUE: Input = Input::hex("group.value", "Value", 6);
const LONG_VALUE: Input = Input::octets("group.value", "Value", Lengths::Between(1, MAX_TPDU_LEN - 2));

const NO_YES: &[(u64, &str)] = &[(0, "No"), (1, "Yes")];
const ERASE_CODES: &[(u64, &str)] = &[
    (1, "Confirmed restart"),
    (2, "Factory reset"),
    (3, "Reset IA"),
    (4, "Reset application program"),
    (5, "Reset parameters"),
    (6, "Reset links"),
    (7, "Factory reset (keep IA)"),
];
const RESTART_ERRORS: &[(u64, &str)] =
    &[(0, "No error"), (1, "Access denied"), (2, "Unsupported erase code"), (3, "Invalid channel number")];

// ================================================================================
// What several services have in common
// ================================================================================

fn property_value(code: ApciCode, form: &Filled<'_>, data: &[u8]) -> Vec<u8> {
    apdu(code, PropertyValueResponse::msg_len(data.len()), |buf| {
        PropertyValueResponse::write(
            buf,
            form.number("property.object_index"),
            form.number("property.id"),
            form.number("property.count"),
            form.number("property.start"),
            data,
        );
    })
}

fn property_ext_value(code: ApciCode, form: &Filled<'_>, data: &[u8]) -> Vec<u8> {
    apdu(code, PropertyExtValueRequest::msg_len(data.len()), |buf| {
        PropertyExtValueRequest::write(
            buf,
            form.number("property.object_type"),
            form.number("property.object_instance"),
            form.number("property.id"),
            form.number("property.count"),
            form.number("property.start"),
            data,
        );
    })
}

fn function_property(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let data = form.octets("function.data");

    apdu(code, FunctionPropertyHeader::msg_len(data.len()), |buf| {
        FunctionPropertyHeader::write(buf, form.number("property.object_index"), form.number("property.id"), data);
    })
}

fn function_property_ext(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let data = form.octets("function.data");

    apdu(code, FunctionPropertyExtRequest::msg_len(data.len()), |buf| {
        FunctionPropertyExtRequest::write(
            buf,
            form.number("property.object_type"),
            form.number("property.object_instance"),
            form.number("property.id"),
            data,
        );
    })
}

fn group_value(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    apdu(code, GroupValueWriteRequest::SHORT_MSG_LEN, |buf| {
        GroupValueWriteRequest::write_short(buf, form.number("group.value"));
    })
}

fn long_group_value(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let data = form.octets("group.value");

    apdu(code, GroupValueWriteRequest::full_msg_len(data.len()), |buf| GroupValueWriteRequest::write_full(buf, data))
}

/// The write and the response have the same layout.
fn memory(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let data = form.octets("memory.data");

    apdu(code, MemoryWriteRequest::msg_len(data.len()), |buf| {
        MemoryWriteRequest::write(buf, form.number("memory.address"), data);
    })
}

/// The write and the response have the same layout.
fn user_memory(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let data = form.octets("memory.data");
    let count = u8::try_from(data.len()).expect("the input allows 15 octets");

    apdu(code, UserMemoryResponse::msg_len(data.len()), |buf| {
        UserMemoryResponse::write(
            buf,
            form.number("memory.address_extension"),
            count,
            form.number("memory.address"),
            data,
        );
    })
}

fn memory_extended_result(code: ApciCode, form: &Filled<'_>, data: &[u8]) -> Vec<u8> {
    apdu(code, MemoryExtendedResponse::msg_len(data.len()), |buf| {
        let return_code: u8 = form.number("return_code");
        MemoryExtendedResponse::write(buf, return_code.into(), form.number("memory.address"), data);
    })
}

fn memory_bits(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let (and, xor) = (form.octets("memory.and"), form.octets("memory.xor"));

    apdu(code, MemoryBitWrite::expected_msg_len(and.len()), |buf| {
        MemoryBitWrite::write(buf, form.number("memory.address"), and, xor);
    })
}

/// Reads of the filter table and of the router memory.
fn coupler_read(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    apdu(code, FilterTableReadRequest::MSG_LEN, |buf| {
        FilterTableReadRequest::write(buf, form.number("memory.address"), form.number("memory.count"));
    })
}

/// Writes and responses for the filter table and the router memory.
fn coupler_data(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let data = form.octets("memory.data");

    apdu(code, FilterTableWriteRequest::msg_len(data.len()), |buf| {
        FilterTableWriteRequest::write(buf, form.number("memory.address"), data);
    })
}

fn network_parameter(code: ApciCode, form: &Filled<'_>, data: &[u8]) -> Vec<u8> {
    apdu(code, NetworkParameterInfoReport::msg_len(data.len()), |buf| {
        NetworkParameterInfoReport::write(buf, form.number("property.object_type"), form.number("property.id"), data);
    })
}

/// The read and the response.
fn system_network_parameter(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let test_info = form.octets("parameter.test_info");

    apdu(code, SystemNetworkParameterRead::msg_len(test_info.len()), |buf| {
        SystemNetworkParameterRead::write(
            buf,
            form.number("property.object_type"),
            form.number("property.id"),
            form.number("parameter.operand"),
            test_info,
        );
    })
}

fn serial_number_only(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    apdu(code, IndividualAddressSerialNumberRead::MSG_LEN, |buf| {
        IndividualAddressSerialNumberRead::write(buf, form.array("address.serial"));
    })
}

/// The write and the response.
fn domain_address(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let domain = form.octets("address.domain_octets");

    apdu(code, DomainAddressResponse::MSG_LEN_NO_DOA + domain.len(), |buf| {
        DomainAddressResponse::write_domain_address(buf, domain);
    })
}

/// The write without a key, and the response.
fn domain_address_of_serial(code: ApciCode, form: &Filled<'_>) -> Vec<u8> {
    let domain = form.octets("address.domain_octets");

    apdu(code, DomainAddressSerialNumberResponse::MSG_LEN_NO_DOA + domain.len(), |buf| {
        DomainAddressSerialNumberResponse::write_serial(buf, form.array("address.serial"));
        DomainAddressSerialNumberResponse::write_domain_address(buf, domain);
    })
}

/// The standard has no more than the code of these.
fn undescribed(apci: u8, form: &Filled<'_>) -> Vec<u8> {
    let data = form.octets("undissected");

    apdu(ApciCode::from(apci), APCI_ONLY_MSG_LEN + data.len(), |buf| {
        buf[offsets::MSG_APDU..].copy_from_slice(data);
    })
}

fn local_property(message_code: CemiMessageCode, form: &Filled<'_>, data: &[u8]) -> Vec<u8> {
    local(&CemiLocalMgmtBuilder {
        message_code,
        object_type: form.number("property.object_type"),
        object_instance: form.number("property.object_instance"),
        property_id: form.number("property.id"),
        count: form.number("property.count"),
        start_index: form.number("property.start"),
        data,
    })
}

fn local_function(message_code: CemiMessageCode, form: &Filled<'_>) -> Vec<u8> {
    local(&CemiFuncPropBuilder {
        message_code,
        object_type: form.number("property.object_type"),
        object_instance: form.number("property.object_instance"),
        property_id: form.number("property.id"),
        data: form.octets("function.data"),
    })
}

// ================================================================================
// The table
// ================================================================================

/// To a device, with and without a connection.
const DEVICE: &[CommunicationMode] = &[Individual, Connected];
/// Services that a device takes in a connection only.
const CONNECTION: &[CommunicationMode] = &[Connected];
const BROADCAST: &[CommunicationMode] = &[Broadcast];
/// Domain addresses, whose devices are not in the same domain yet.
const DOMAIN: &[CommunicationMode] = &[SystemBroadcast, Broadcast];
const NETWORK: &[CommunicationMode] = &[Broadcast, Individual, Connected];
/// To the interface itself.
const LOCAL: &[CommunicationMode] = &[];

const fn form(
    service: &'static str,
    group: FormGroup,
    modes: &'static [CommunicationMode],
    inputs: &'static [Input],
    write: fn(&Filled<'_>) -> Vec<u8>,
) -> Form {
    Form { service, variant: None, group, modes, inputs, body: Body::Apdu(write) }
}

const fn control(service: &'static str, inputs: &'static [Input], control: fn(&Filled<'_>) -> Tpci) -> Form {
    Form {
        service,
        variant: None,
        group: FormGroup::Transport,
        modes: CONNECTION,
        inputs,
        body: Body::Control(control),
    }
}

const fn message(service: &'static str, inputs: &'static [Input], write: fn(&Filled<'_>) -> Vec<u8>) -> Form {
    Form { service, variant: None, group: FormGroup::Interface, modes: LOCAL, inputs, body: Body::Message(write) }
}

impl Form {
    const fn variant(self, variant: &'static str) -> Self {
        Self { variant: Some(variant), ..self }
    }
}

/// All services that can be sent, in the order of their groups.
///
/// `A_Secure_Service` is not among them: it is made from one of these, with a
/// key. `A_GroupPropValue_*` and `A_FileStream_InfoReport` are left out as well,
/// which `proto` has no parser for.
pub static FORMS: &[Form] = &[
    // ----------------------------------------------------------------------------
    // Group values (03/03/07 §3.1)
    // ----------------------------------------------------------------------------
    form("A_GroupValue_Read", FormGroup::Group, &[Group], &[], |_| bare(ApciCode::GroupValueRead)),
    form("A_GroupValue_Write", FormGroup::Group, &[Group], &[SHORT_VALUE], |form| {
        group_value(ApciCode::GroupValueWrite, form)
    })
    .variant("Up to 6 bits"),
    form("A_GroupValue_Write", FormGroup::Group, &[Group], &[LONG_VALUE], |form| {
        long_group_value(ApciCode::GroupValueWrite, form)
    })
    .variant("Octets"),
    form("A_GroupValue_Response", FormGroup::Group, &[Group], &[SHORT_VALUE], |form| {
        group_value(ApciCode::GroupValueResponse, form)
    })
    .variant("Up to 6 bits"),
    form("A_GroupValue_Response", FormGroup::Group, &[Group], &[LONG_VALUE], |form| {
        long_group_value(ApciCode::GroupValueResponse, form)
    })
    .variant("Octets"),
    // ----------------------------------------------------------------------------
    // Transport layer (03/03/04 §2)
    // ----------------------------------------------------------------------------
    control("T_Connect", &[], |_| Tpci::Connect),
    control("T_Disconnect", &[], |_| Tpci::Disconnect),
    control("T_ACK", &[SEQUENCE], |form| Tpci::Ack(form.number("tpci.sequence"))),
    control("T_NAK", &[SEQUENCE], |form| Tpci::Nack(form.number("tpci.sequence"))),
    // ----------------------------------------------------------------------------
    // Devices (03/03/07 §3.4.1, §3.4.2 and §3.5)
    // ----------------------------------------------------------------------------
    form(
        "A_DeviceDescriptor_Read",
        FormGroup::Device,
        DEVICE,
        &[Input::number("descriptor.type", "Descriptor type", 0x3F)],
        |form| {
            apdu(ApciCode::DeviceDescriptorRead, DeviceDescriptorRead::MIN_MSG_LEN, |buf| {
                DeviceDescriptorRead::write(buf, form.number("descriptor.type"));
            })
        },
    ),
    form(
        "A_DeviceDescriptor_Response",
        FormGroup::Device,
        DEVICE,
        &[Input::hex("descriptor.mask", "Mask version", 16).starting_with(0x07B0)],
        |form| {
            apdu(ApciCode::DeviceDescriptorResponse, DeviceDescriptorResponse::TYPE0_MSG_LEN, |buf| {
                let mask: u16 = form.number("descriptor.mask");
                DeviceDescriptorResponse::write_type0(buf, &mask.to_be_bytes());
            })
        },
    )
    .variant("Type 0"),
    form(
        "A_DeviceDescriptor_Response",
        FormGroup::Device,
        DEVICE,
        &[Input::octets("descriptor.data", "Descriptor", Lengths::exactly(14))],
        |form| {
            apdu(ApciCode::DeviceDescriptorResponse, DeviceDescriptorResponse::TYPE2_MSG_LEN, |buf| {
                DeviceDescriptorResponse::write_type2(buf, form.array("descriptor.data"));
            })
        },
    )
    .variant("Type 2"),
    form("A_DeviceDescriptor_Response", FormGroup::Device, DEVICE, &[], |_| {
        apdu(
            ApciCode::DeviceDescriptorResponse,
            DeviceDescriptorResponse::ERROR_MSG_LEN,
            DeviceDescriptorResponse::write_error,
        )
    })
    .variant("Refusal"),
    form("A_Restart", FormGroup::Device, DEVICE, &[], |_| bare(ApciCode::Restart)).variant("Basic restart"),
    form(
        "A_Restart",
        FormGroup::Device,
        DEVICE,
        &[
            Input::choice("restart.erase_code", "Erase code", ERASE_CODES).starting_with(1),
            Input::number("restart.channel", "Channel", 0xFF),
        ],
        |form| {
            apdu(ApciCode::Restart, RestartParsed::MASTER_MIN_MSG_LEN, |buf| {
                let erase_code: u8 = form.number("restart.erase_code");
                RestartParsed::write_master_reset(buf, erase_code.into(), form.number("restart.channel"));
            })
        },
    )
    .variant("Master reset"),
    form(
        "A_Restart_Response",
        FormGroup::Device,
        DEVICE,
        &[
            Input::choice("restart.error", "Error code", RESTART_ERRORS),
            Input::number("restart.process_time", "Process time in seconds", 0xFFFF),
        ],
        |form| {
            apdu(ApciCode::Restart, RestartResponse::MSG_LEN, |buf| {
                RestartResponse::write(buf, form.number("restart.error"), form.number("restart.process_time"));
            })
        },
    ),
    form("A_Authorize_Request", FormGroup::Device, CONNECTION, &[ACCESS_KEY], |form| {
        apdu(ApciCode::AuthorizeRequest, AuthorizeRequest::MIN_MSG_LEN, |buf| {
            AuthorizeRequest::write(buf, &form.number::<u32>("access.key").to_be_bytes());
        })
    }),
    form("A_Authorize_Response", FormGroup::Device, CONNECTION, &[ACCESS_LEVEL], |form| {
        apdu(ApciCode::AuthorizeResponse, AuthorizeResponse::MSG_LEN, |buf| {
            AuthorizeResponse::write(buf, form.number("access.level"));
        })
    }),
    form("A_Key_Write", FormGroup::Device, CONNECTION, &[ACCESS_LEVEL, ACCESS_KEY], |form| {
        apdu(ApciCode::KeyWrite, KeyWrite::MIN_MSG_LEN, |buf| {
            KeyWrite::write(buf, form.number("access.level"), &form.number::<u32>("access.key").to_be_bytes());
        })
    }),
    form("A_Key_Response", FormGroup::Device, CONNECTION, &[ACCESS_LEVEL], |form| {
        apdu(ApciCode::KeyResponse, KeyResponse::MSG_LEN, |buf| KeyResponse::write(buf, form.number("access.level")))
    }),
    form(
        "A_ADC_Read",
        FormGroup::Device,
        CONNECTION,
        &[
            Input::number("adc.channel", "Channel", 0x3F).starting_with(1),
            Input::number("adc.count", "Number of readings", 0xFF).starting_with(1),
        ],
        |form| {
            apdu(ApciCode::AdcRead, AdcRead::MIN_MSG_LEN, |buf| {
                AdcRead::write(buf, form.number("adc.channel"), form.number("adc.count"));
            })
        },
    ),
    form(
        "A_ADC_Response",
        FormGroup::Device,
        CONNECTION,
        &[
            // The codes above that are those of other services.
            Input::number("adc.channel", "Channel", 0x07).starting_with(1),
            Input::number("adc.count", "Number of readings", 0xFF).starting_with(1),
            Input::number("adc.sum", "Sum", 0xFFFF),
        ],
        |form| {
            apdu(ApciCode::AdcResponse, AdcResponse::MSG_LEN, |buf| {
                AdcResponse::write(buf, form.number("adc.channel"), form.number("adc.count"), form.number("adc.sum"));
            })
        },
    ),
    form("A_UserManufacturerInfo_Read", FormGroup::Device, CONNECTION, &[], |_| {
        bare(ApciCode::UserManufacturerInfoRead)
    }),
    form(
        "A_UserManufacturerInfo_Response",
        FormGroup::Device,
        CONNECTION,
        &[
            Input::hex("manufacturer.id", "Manufacturer", 8),
            Input::octets("manufacturer.data", "Manufacturer specific", Lengths::exactly(2)),
        ],
        |form| {
            apdu(ApciCode::UserManufacturerInfoResponse, UserManufacturerInfo::MSG_LEN, |buf| {
                UserManufacturerInfo {
                    manufacturer: form.number("manufacturer.id"),
                    manufacturer_specific: *form.array("manufacturer.data"),
                }
                .write(buf);
            })
        },
    ),
    form("A_Link_Read", FormGroup::Device, DEVICE, &[GROUP_OBJECT, LINK_START], |form| {
        apdu(ApciCode::LinkRead, LinkRead::MSG_LEN, |buf| {
            LinkRead { group_object: form.number("link.group_object"), start_index: form.number("link.start_index") }
                .write(buf);
        })
    }),
    form(
        "A_Link_Response",
        FormGroup::Device,
        DEVICE,
        &[
            GROUP_OBJECT,
            Input::number("link.sending_index", "Index of the sending address", 0xF).starting_with(1),
            LINK_START,
            Input::groups("link.group_address", "Group address", MAX_LINKS_IN_STANDARD_FRAME),
        ],
        |form| {
            let links = form.groups("link.group_address");
            apdu(ApciCode::LinkResponse, LinkResponse::msg_len(links.len()), |buf| {
                LinkResponse::write(
                    buf,
                    form.number("link.group_object"),
                    form.number("link.sending_index"),
                    form.number("link.start_index"),
                    links,
                );
            })
        },
    ),
    form(
        "A_Link_Write",
        FormGroup::Device,
        DEVICE,
        &[
            GROUP_OBJECT,
            Input::choice("link.action", "Action", &[(0, "Add"), (1, "Delete")]),
            Input::choice("link.sending", "Sending address", NO_YES),
            Input::group("link.group_address", "Group address"),
        ],
        |form| {
            apdu(ApciCode::LinkWrite, LinkWrite::MSG_LEN, |buf| {
                LinkWrite {
                    group_object: form.number("link.group_object"),
                    is_sending: form.flag("link.sending"),
                    is_removed: form.flag("link.action"),
                    group_address: form.group("link.group_address"),
                }
                .write(buf);
            })
        },
    ),
    // ----------------------------------------------------------------------------
    // Memory (03/03/07 §3.4.9 and §3.5)
    // ----------------------------------------------------------------------------
    form("A_Memory_Read", FormGroup::Memory, DEVICE, &[memory_count(MAX_MEMORY_COUNT as u64), ADDRESS], |form| {
        apdu(ApciCode::MemoryRead, MemoryReadRequest::MSG_LEN, |buf| {
            MemoryReadRequest::write(buf, form.number("memory.count"), form.number("memory.address"));
        })
    }),
    form("A_Memory_Response", FormGroup::Memory, DEVICE, &[ADDRESS, memory_data(0, MAX_MEMORY_COUNT)], |form| {
        memory(ApciCode::MemoryReadResponse, form)
    }),
    form("A_Memory_Write", FormGroup::Memory, DEVICE, &[ADDRESS, memory_data(1, MAX_MEMORY_COUNT)], |form| {
        memory(ApciCode::MemoryWrite, form)
    }),
    form("A_MemoryBit_Write", FormGroup::Memory, CONNECTION, &[ADDRESS, AND_MASK, XOR_MASK], |form| {
        memory_bits(ApciCode::MemoryBitWrite, form)
    }),
    form(
        "A_MemoryExtended_Read",
        FormGroup::Memory,
        DEVICE,
        &[memory_count(MAX_EXTENDED_MEMORY_COUNT as u64), LONG_ADDRESS],
        |form| {
            apdu(ApciCode::MemoryExtendedRead, MemoryExtendedAccess::msg_len(0), |buf| {
                MemoryExtendedAccess::write(buf, form.number("memory.count"), form.number("memory.address"), &[]);
            })
        },
    ),
    form(
        "A_MemoryExtended_ReadResponse",
        FormGroup::Memory,
        DEVICE,
        &[RETURN_CODE, LONG_ADDRESS, memory_data(0, MAX_EXTENDED_MEMORY_COUNT)],
        |form| memory_extended_result(ApciCode::MemoryExtendedReadResponse, form, form.octets("memory.data")),
    ),
    form(
        "A_MemoryExtended_Write",
        FormGroup::Memory,
        DEVICE,
        &[LONG_ADDRESS, memory_data(1, MAX_EXTENDED_MEMORY_COUNT)],
        |form| {
            let data = form.octets("memory.data");
            let count = u8::try_from(data.len()).expect("the input allows no more than fits into a frame");
            apdu(ApciCode::MemoryExtendedWrite, MemoryExtendedAccess::msg_len(data.len()), |buf| {
                MemoryExtendedAccess::write(buf, count, form.number("memory.address"), data);
            })
        },
    ),
    form("A_MemoryExtended_WriteResponse", FormGroup::Memory, DEVICE, &[RETURN_CODE, LONG_ADDRESS], |form| {
        memory_extended_result(ApciCode::MemoryExtendedWriteResponse, form, &[])
    })
    .variant("Without CRC"),
    form(
        "A_MemoryExtended_WriteResponse",
        FormGroup::Memory,
        DEVICE,
        &[RETURN_CODE.starting_with(1), LONG_ADDRESS, Input::hex("memory.crc", "CRC", 16)],
        |form| {
            let crc: u16 = form.number("memory.crc");
            memory_extended_result(ApciCode::MemoryExtendedWriteResponse, form, &crc.to_be_bytes())
        },
    )
    .variant("With CRC"),
    form(
        "A_UserMemory_Read",
        FormGroup::Memory,
        CONNECTION,
        &[ADDRESS_EXTENSION, memory_count(MAX_USER_MEMORY_COUNT as u64), ADDRESS],
        |form| {
            let extension: u32 = form.number("memory.address_extension");
            let address = extension << 16 | form.number::<u32>("memory.address");
            apdu(ApciCode::UserMemoryRead, UserMemoryReadRequest::MSG_LEN, |buf| {
                UserMemoryReadRequest::write(buf, address, form.number("memory.count"));
            })
        },
    ),
    form(
        "A_UserMemory_Response",
        FormGroup::Memory,
        CONNECTION,
        &[ADDRESS_EXTENSION, ADDRESS, memory_data(0, MAX_USER_MEMORY_COUNT)],
        |form| user_memory(ApciCode::UserMemoryResponse, form),
    ),
    form(
        "A_UserMemory_Write",
        FormGroup::Memory,
        CONNECTION,
        &[ADDRESS_EXTENSION, ADDRESS, memory_data(1, MAX_USER_MEMORY_COUNT)],
        |form| user_memory(ApciCode::UserMemoryWrite, form),
    ),
    form("A_UserMemoryBit_Write", FormGroup::Memory, CONNECTION, &[ADDRESS, AND_MASK, XOR_MASK], |form| {
        memory_bits(ApciCode::UserMemoryBitWrite, form)
    }),
    // ----------------------------------------------------------------------------
    // Properties (03/03/07 §3.4.3 to §3.4.5)
    // ----------------------------------------------------------------------------
    form("A_PropertyValue_Read", FormGroup::Property, DEVICE, &[OBJECT_INDEX, PROPERTY_ID, COUNT, START], |form| {
        property_value(ApciCode::PropertyValueRead, form, &[])
    }),
    form(
        "A_PropertyValue_Response",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID, COUNT, START, property_data(4)],
        |form| property_value(ApciCode::PropertyValueResponse, form, form.octets("property.data")),
    ),
    form(
        "A_PropertyValue_Write",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID, COUNT, START, property_data(4)],
        |form| property_value(ApciCode::PropertyValueWrite, form, form.octets("property.data")),
    ),
    form(
        "A_PropertyDescription_Read",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID, PROPERTY_INDEX],
        |form| {
            apdu(ApciCode::PropertyDescriptionRead, PropertyDescriptionRead::MIN_MSG_LEN, |buf| {
                PropertyDescriptionRead::write(
                    buf,
                    form.number("property.object_index"),
                    form.number("property.id"),
                    form.number("property.index"),
                );
            })
        },
    ),
    form(
        "A_PropertyDescription_Response",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID, PROPERTY_INDEX, WRITEABLE, DATA_TYPE, MAX_ELEMENTS, READ_LEVEL, WRITE_LEVEL],
        |form| {
            apdu(ApciCode::PropertyDescriptionResponse, DescriptionWriter::MSG_LEN, |buf| {
                DescriptionWriter::write(buf, &PropertyDescriptionResponse {
                    object_idx: form.number("property.object_index"),
                    prop_id: form.number("property.id"),
                    prop_idx: form.number("property.index"),
                    writeable: form.flag("property.writeable"),
                    pdt: form.number("property.type"),
                    max_elements: form.number("property.max_elements"),
                    read_level: form.number("property.read_level"),
                    write_level: form.number("property.write_level"),
                });
            })
        },
    ),
    form(
        "A_PropertyExtValue_Read",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, LONG_COUNT, LONG_START],
        |form| property_ext_value(ApciCode::PropertyExtValueRead, form, &[]),
    ),
    form(
        "A_PropertyExtValue_Response",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, LONG_COUNT, LONG_START, property_data(8)],
        |form| property_ext_value(ApciCode::PropertyExtValueResponse, form, form.octets("property.data")),
    )
    .variant("Value"),
    // It has no elements, and the return code in place of the data.
    form(
        "A_PropertyExtValue_Response",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, LONG_START, RETURN_CODE.starting_with(0xFF)],
        |form| {
            apdu(ApciCode::PropertyExtValueResponse, PropertyExtValueResponse::ERROR_MSG_LEN, |buf| {
                let return_code: u8 = form.number("return_code");
                PropertyExtValueResponse::write_error(
                    buf,
                    form.number("property.object_type"),
                    form.number("property.object_instance"),
                    form.number("property.id"),
                    form.number("property.start"),
                    return_code.into(),
                );
            })
        },
    )
    .variant("Refusal"),
    form(
        "A_PropertyExtValue_WriteCon",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, LONG_COUNT, LONG_START, property_data(8)],
        |form| property_ext_value(ApciCode::PropertyExtValueWriteCon, form, form.octets("property.data")),
    ),
    form(
        "A_PropertyExtValue_WriteConRes",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, LONG_COUNT, LONG_START, RETURN_CODE],
        |form| property_ext_value(ApciCode::PropertyExtValueWriteConRes, form, &[form.number("return_code")]),
    ),
    form(
        "A_PropertyExtValue_WriteUnCon",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, LONG_COUNT, LONG_START, property_data(8)],
        |form| property_ext_value(ApciCode::PropertyExtValueWriteUnCon, form, form.octets("property.data")),
    ),
    form(
        "A_PropertyExtValue_InfoReport",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, LONG_COUNT, LONG_START, property_data(8)],
        |form| property_ext_value(ApciCode::PropertyExtValueInfoReport, form, form.octets("property.data")),
    ),
    form(
        "A_PropertyExtDescription_Read",
        FormGroup::Property,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, DESCRIPTION_TYPE, LONG_PROPERTY_INDEX],
        |form| {
            apdu(ApciCode::PropertyExtDescriptionRead, PropertyExtDescriptionRead::MSG_LEN, |buf| {
                PropertyExtDescriptionRead::write(
                    buf,
                    form.number("property.object_type"),
                    form.number("property.object_instance"),
                    form.number("property.id"),
                    form.number("property.description_type"),
                    form.number("property.index"),
                );
            })
        },
    ),
    form(
        "A_PropertyExtDescription_Response",
        FormGroup::Property,
        DEVICE,
        &[
            OBJECT_TYPE,
            OBJECT_INSTANCE,
            LONG_PROPERTY_ID,
            DESCRIPTION_TYPE,
            LONG_PROPERTY_INDEX,
            Input::number("property.dpt_main", "Datapoint type, main number", 0xFFFF),
            Input::number("property.dpt_sub", "Datapoint type, sub number", 0xFFFF),
            WRITEABLE,
            DATA_TYPE,
            LONG_MAX_ELEMENTS,
            READ_LEVEL,
            WRITE_LEVEL,
        ],
        |form| {
            apdu(ApciCode::PropertyExtDescriptionResponse, PropertyExtDescriptionResponse::MSG_LEN, |buf| {
                PropertyExtDescription {
                    object_type: form.number("property.object_type"),
                    object_instance: form.number("property.object_instance"),
                    prop_id: form.number("property.id"),
                    desc_type: form.number("property.description_type"),
                    prop_idx: form.number("property.index"),
                    dpt_main: form.number("property.dpt_main"),
                    dpt_sub: form.number("property.dpt_sub"),
                    writeable: form.flag("property.writeable"),
                    pdt: form.number("property.type"),
                    max_elements: form.number("property.max_elements"),
                    read_level: form.number("property.read_level"),
                    write_level: form.number("property.write_level"),
                }
                .write(buf);
            })
        },
    ),
    // ----------------------------------------------------------------------------
    // Function properties (03/03/07 §3.4.7 and §3.4.8)
    // ----------------------------------------------------------------------------
    form(
        "A_FunctionPropertyCommand",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID, function_data(2)],
        |form| function_property(ApciCode::FunctionPropertyCommand, form),
    ),
    form(
        "A_FunctionPropertyState_Read",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID, function_data(2)],
        |form| function_property(ApciCode::FunctionPropertyStateRead, form),
    ),
    form(
        "A_FunctionPropertyState_Response",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID, RETURN_CODE, function_data(3)],
        |form| {
            let data = form.octets("function.data");
            apdu(ApciCode::FunctionPropertyStateResponse, FunctionPropertyResponse::msg_len(data.len()), |buf| {
                FunctionPropertyResponse::write(
                    buf,
                    form.number("property.object_index"),
                    form.number("property.id"),
                    form.number("return_code"),
                    data,
                );
            })
        },
    )
    .variant("Result"),
    // Without a return code, the property is no function.
    form(
        "A_FunctionPropertyState_Response",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_INDEX, PROPERTY_ID],
        |form| {
            apdu(ApciCode::FunctionPropertyStateResponse, FunctionPropertyResponse::EMPTY_MSG_LEN, |buf| {
                FunctionPropertyResponse::write_empty(
                    buf,
                    form.number("property.object_index"),
                    form.number("property.id"),
                );
            })
        },
    )
    .variant("Refusal"),
    form(
        "A_FunctionPropertyExtCommand",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, function_data(5)],
        |form| function_property_ext(ApciCode::FunctionPropertyExtCommand, form),
    ),
    form(
        "A_FunctionPropertyExtState_Read",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, function_data(5)],
        |form| function_property_ext(ApciCode::FunctionPropertyExtStateRead, form),
    ),
    form(
        "A_FunctionPropertyExtState_Response",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID, RETURN_CODE, function_data(6)],
        |form| {
            let data = form.octets("function.data");
            apdu(ApciCode::FunctionPropertyExtStateResponse, FunctionPropertyExtResponse::msg_len(data.len()), |buf| {
                FunctionPropertyExtResponse::write(
                    buf,
                    form.number("property.object_type"),
                    form.number("property.object_instance"),
                    form.number("property.id"),
                    form.number("return_code"),
                    data,
                );
            })
        },
    )
    .variant("Result"),
    // Without a return code, the property is no function.
    form(
        "A_FunctionPropertyExtState_Response",
        FormGroup::FunctionProperty,
        DEVICE,
        &[OBJECT_TYPE, OBJECT_INSTANCE, LONG_PROPERTY_ID],
        |form| {
            apdu(ApciCode::FunctionPropertyExtStateResponse, FunctionPropertyExtResponse::EMPTY_MSG_LEN, |buf| {
                FunctionPropertyExtResponse::write_empty(
                    buf,
                    form.number("property.object_type"),
                    form.number("property.object_instance"),
                    form.number("property.id"),
                );
            })
        },
    )
    .variant("Refusal"),
    // ----------------------------------------------------------------------------
    // Network parameters (03/03/07 §3.2.5 to §3.2.8 and §3.3.8 to §3.3.9)
    // ----------------------------------------------------------------------------
    form(
        "A_NetworkParameter_Read",
        FormGroup::NetworkParameter,
        NETWORK,
        &[OBJECT_TYPE, PROPERTY_ID, TEST_INFO],
        |form| network_parameter(ApciCode::NetworkParameterRead, form, form.octets("parameter.test_info")),
    ),
    // Shares its APCI and its layout with the report.
    form(
        "A_NetworkParameter_Response",
        FormGroup::NetworkParameter,
        NETWORK,
        &[OBJECT_TYPE, PROPERTY_ID, TEST_RESULT],
        |form| network_parameter(ApciCode::NetworkParameterInfoReport, form, form.octets("parameter.test_info")),
    ),
    form(
        "A_NetworkParameter_Write",
        FormGroup::NetworkParameter,
        NETWORK,
        &[OBJECT_TYPE, PROPERTY_ID, PARAMETER_VALUE],
        |form| network_parameter(ApciCode::NetworkParameterWrite, form, form.octets("parameter.value")),
    ),
    form(
        "A_SystemNetworkParameter_Read",
        FormGroup::NetworkParameter,
        &[SystemBroadcast],
        &[OBJECT_TYPE, LONG_PROPERTY_ID.starting_with(11), OPERAND, TEST_INFO],
        |form| system_network_parameter(ApciCode::SystemNetworkParameterRead, form),
    ),
    form(
        "A_SystemNetworkParameter_Response",
        FormGroup::NetworkParameter,
        &[SystemBroadcast],
        &[OBJECT_TYPE, LONG_PROPERTY_ID.starting_with(11), OPERAND, TEST_RESULT],
        |form| system_network_parameter(ApciCode::SystemNetworkParameterResponse, form),
    ),
    form(
        "A_SystemNetworkParameter_Write",
        FormGroup::NetworkParameter,
        &[SystemBroadcast],
        &[OBJECT_TYPE, LONG_PROPERTY_ID, PARAMETER_VALUE],
        |form| {
            let value = form.octets("parameter.value");
            apdu(ApciCode::SystemNetworkParameterWrite, SystemNetworkParameterWrite::msg_len(value.len()), |buf| {
                SystemNetworkParameterWrite {
                    object_type: form.number("property.object_type"),
                    pid: form.number("property.id"),
                }
                .write(buf, value);
            })
        },
    ),
    // ----------------------------------------------------------------------------
    // Individual addresses (03/03/07 §3.2.1 to §3.2.4)
    // ----------------------------------------------------------------------------
    form("A_IndividualAddress_Read", FormGroup::IndividualAddress, BROADCAST, &[], |_| {
        bare(ApciCode::IndividualAddressRead)
    }),
    form("A_IndividualAddress_Response", FormGroup::IndividualAddress, BROADCAST, &[], |_| {
        bare(ApciCode::IndividualAddressResponse)
    }),
    form("A_IndividualAddress_Write", FormGroup::IndividualAddress, BROADCAST, &[NEW_ADDRESS], |form| {
        apdu(ApciCode::IndividualAddressWrite, IndividualAddressWrite::MSG_LEN, |buf| {
            IndividualAddressWrite::write(buf, form.individual("address.new"));
        })
    }),
    form("A_IndividualAddressSerialNumber_Read", FormGroup::IndividualAddress, BROADCAST, &[SERIAL], |form| {
        serial_number_only(ApciCode::IndividualAddressSerialNumberRead, form)
    }),
    form(
        "A_IndividualAddressSerialNumber_Response",
        FormGroup::IndividualAddress,
        BROADCAST,
        &[SERIAL, Input::hex("address.domain", "Domain address", 16)],
        |form| {
            apdu(
                ApciCode::IndividualAddressSerialNumberResponse,
                IndividualAddressSerialNumberResponse::MSG_LEN,
                |buf| {
                    let domain: u16 = form.number("address.domain");
                    IndividualAddressSerialNumberResponse::write_serial(buf, form.array("address.serial"));
                    IndividualAddressSerialNumberResponse::write_domain_address(buf, domain.to_be_bytes());
                },
            )
        },
    ),
    form(
        "A_IndividualAddressSerialNumber_Write",
        FormGroup::IndividualAddress,
        BROADCAST,
        &[SERIAL, NEW_ADDRESS],
        |form| {
            apdu(ApciCode::IndividualAddressSerialNumberWrite, IndividualAddressSerialNumberWrite::MSG_LEN, |buf| {
                IndividualAddressSerialNumberWrite::write(
                    buf,
                    form.array("address.serial"),
                    form.individual("address.new"),
                );
            })
        },
    ),
    // ----------------------------------------------------------------------------
    // Domain addresses (03/03/07 §3.3.1 to §3.3.7)
    // ----------------------------------------------------------------------------
    form("A_DomainAddress_Read", FormGroup::DomainAddress, DOMAIN, &[], |_| bare(ApciCode::DomainAddressRead)),
    form(
        "A_DomainAddress_Response",
        FormGroup::DomainAddress,
        DOMAIN,
        &[Input::octets("address.domain_octets", "Domain address", Lengths::OneOf(&[2, 6]))],
        |form| domain_address(ApciCode::DomainAddressResponse, form),
    ),
    form(
        "A_DomainAddress_Write",
        FormGroup::DomainAddress,
        DOMAIN,
        &[Input::octets("address.domain_octets", "Domain address", Lengths::OneOf(&[2, 6]))],
        |form| domain_address(ApciCode::DomainAddressWrite, form),
    ),
    form(
        "A_DomainAddressSelective_Read",
        FormGroup::DomainAddress,
        DOMAIN,
        &[
            Input::hex("address.domain_low", "Domain address, low octet", 8),
            Input::individual("address.start", "Start address"),
            Input::number("address.range", "Range", 0xFF).starting_with(0xFF),
        ],
        |form| {
            selective_read(DomainAddressSelectiveRead::PowerLine {
                domain_address: form.number("address.domain_low"),
                start_address: form.individual("address.start"),
                range: form.number("address.range"),
            })
        },
    )
    .variant("PL110"),
    form(
        "A_DomainAddressSelective_Read",
        FormGroup::DomainAddress,
        DOMAIN,
        &[
            Input::octets("address.domain_first", "First domain address", Lengths::exactly(6)),
            Input::octets("address.domain_last", "Last domain address", Lengths::exactly(6)),
        ],
        |form| {
            selective_read(DomainAddressSelectiveRead::Rf {
                first: *form.array("address.domain_first"),
                last: *form.array("address.domain_last"),
            })
        },
    )
    .variant("RF"),
    form("A_DomainAddressSerialNumber_Read", FormGroup::DomainAddress, DOMAIN, &[SERIAL], |form| {
        serial_number_only(ApciCode::DomainAddressSerialNumberRead, form)
    }),
    form(
        "A_DomainAddressSerialNumber_Response",
        FormGroup::DomainAddress,
        DOMAIN,
        &[SERIAL, Input::octets("address.domain_octets", "Domain address", Lengths::OneOf(&[2, 4, 6]))],
        |form| domain_address_of_serial(ApciCode::DomainAddressSerialNumberResponse, form),
    ),
    form(
        "A_DomainAddressSerialNumber_Write",
        FormGroup::DomainAddress,
        DOMAIN,
        &[SERIAL, Input::octets("address.domain_octets", "Domain address", Lengths::OneOf(&[2, 4, 6]))],
        |form| domain_address_of_serial(ApciCode::DomainAddressSerialNumberWrite, form),
    )
    .variant("Address only"),
    form(
        "A_DomainAddressSerialNumber_Write",
        FormGroup::DomainAddress,
        DOMAIN,
        &[
            SERIAL,
            Input::octets("address.multicast", "Multicast address", Lengths::exactly(4)),
            Input::octets("address.security_version", "Security version", Lengths::exactly(1)),
            Input::octets("address.backbone_key", "Backbone key", Lengths::exactly(16)).secret(),
        ],
        |form| {
            let domain = SerialDomainAddress::Ip(IpDomainAddress::Secure {
                multicast: *form.array("address.multicast"),
                version: form.array::<1>("address.security_version")[0],
                backbone_key: *form.array("address.backbone_key"),
            });
            apdu(ApciCode::DomainAddressSerialNumberWrite, DomainAddressSerialNumberWrite::msg_len(domain), |buf| {
                DomainAddressSerialNumberWrite::write(buf, form.array("address.serial"), domain)
            })
        },
    )
    .variant("KNX IP Secure"),
    // ----------------------------------------------------------------------------
    // Couplers (03/03/07 §3.6)
    // ----------------------------------------------------------------------------
    form("A_FilterTable_Open", FormGroup::Coupler, CONNECTION, &[], |_| bare(ApciCode::FilterTableOpen)),
    form(
        "A_FilterTable_Read",
        FormGroup::Coupler,
        CONNECTION,
        &[memory_count(MAX_COUPLER_MEMORY_COUNT as u64), ADDRESS],
        |form| coupler_read(ApciCode::FilterTableRead, form),
    ),
    form(
        "A_FilterTable_Response",
        FormGroup::Coupler,
        CONNECTION,
        &[ADDRESS, memory_data(0, MAX_COUPLER_MEMORY_COUNT)],
        |form| coupler_data(ApciCode::FilterTableResponse, form),
    ),
    form(
        "A_FilterTable_Write",
        FormGroup::Coupler,
        CONNECTION,
        &[ADDRESS, memory_data(1, MAX_COUPLER_MEMORY_COUNT)],
        |form| coupler_data(ApciCode::FilterTableWrite, form),
    ),
    form(
        "A_RouterMemory_Read",
        FormGroup::Coupler,
        CONNECTION,
        &[memory_count(MAX_COUPLER_MEMORY_COUNT as u64), ADDRESS],
        |form| coupler_read(ApciCode::RouterMemoryRead, form),
    ),
    form(
        "A_RouterMemory_Response",
        FormGroup::Coupler,
        CONNECTION,
        &[ADDRESS, memory_data(0, MAX_COUPLER_MEMORY_COUNT)],
        |form| coupler_data(ApciCode::RouterMemoryResponse, form),
    ),
    form(
        "A_RouterMemory_Write",
        FormGroup::Coupler,
        CONNECTION,
        &[ADDRESS, memory_data(1, MAX_COUPLER_MEMORY_COUNT)],
        |form| coupler_data(ApciCode::RouterMemoryWrite, form),
    ),
    form("A_RouterStatus_Read", FormGroup::Coupler, CONNECTION, &[UNDESCRIBED], |form| undescribed(0xCD, form)),
    form("A_RouterStatus_Response", FormGroup::Coupler, CONNECTION, &[UNDESCRIBED], |form| undescribed(0xCE, form)),
    form("A_RouterStatus_Write", FormGroup::Coupler, CONNECTION, &[UNDESCRIBED], |form| undescribed(0xCF, form)),
    // ----------------------------------------------------------------------------
    // The interface itself (03/06/03 §4.1.7)
    // ----------------------------------------------------------------------------
    message("M_PropRead.req", &[OBJECT_TYPE, LOCAL_OBJECT_INSTANCE, PROPERTY_ID, COUNT, START], |form| {
        local_property(CemiMessageCode::MPropReadReq, form, &[])
    }),
    message(
        "M_PropWrite.req",
        &[OBJECT_TYPE, LOCAL_OBJECT_INSTANCE, PROPERTY_ID, COUNT, START, property_data(5)],
        |form| local_property(CemiMessageCode::MPropWriteReq, form, form.octets("property.data")),
    ),
    message("M_FuncPropCommand.req", &[OBJECT_TYPE, LOCAL_OBJECT_INSTANCE, PROPERTY_ID, function_data(3)], |form| {
        local_function(CemiMessageCode::MFuncPropCommandReq, form)
    }),
    message("M_FuncPropStateRead.req", &[OBJECT_TYPE, LOCAL_OBJECT_INSTANCE, PROPERTY_ID, function_data(3)], |form| {
        local_function(CemiMessageCode::MFuncPropStateReadReq, form)
    }),
    message("M_Reset.req", &[], |_| vec![CemiMessageCode::MResetReq.into()]),
];

const UNDESCRIBED: Input = Input::octets("undissected", "Octets", rest_behind(0));

fn selective_read(devices: DomainAddressSelectiveRead) -> Vec<u8> {
    apdu(ApciCode::DomainAddressSelectiveRead, devices.msg_len(), |buf| devices.write(buf))
}
