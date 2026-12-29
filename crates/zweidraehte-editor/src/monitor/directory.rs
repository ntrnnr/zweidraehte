//! What a project knows about the traffic of its installation.

use std::collections::BTreeMap;
use std::fmt::Write;

use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::{DecodedValue, Undecoded, Value, ValuePart, Values};
use zweidraehte_ets_files::vocabulary::{Content, DatapointTypes, DecodedPart, Format};
use zweidraehte_project::{AuthoredProject, Labels, NetId, NetSecurityPolicy, ProjectDeviceId};

/// The names of a project by their addresses, and how to read the values of
/// its group addresses.
///
/// It is made once for each state of the project, since a list looks up every
/// address it shows with every frame.
#[derive(Debug, Clone, Default)]
pub struct Directory {
    devices: BTreeMap<IndividualAddress, KnownDevice>,
    nets: BTreeMap<GroupAddress, KnownNet>,
}

#[derive(Debug, Clone)]
struct KnownDevice {
    name: String,
    /// `None` for a sender from outside of the project.
    id: Option<ProjectDeviceId>,
}

#[derive(Debug, Clone)]
struct KnownNet {
    id: NetId,
    name: String,
    /// The datapoint type, and how to read it. `None` where the project names
    /// no type, or nobody knows it. It is not guessed from the length of a
    /// value: many types share one.
    ///
    /// TODO: The type of a linked object, where the group address has none.
    data_type: Option<(String, Format)>,
    /// As far as the project itself says. What an automatic one comes to
    /// depends on the products linked with it.
    is_secured: bool,
}

impl Directory {
    /// What `project` knows, with its unsaved edits. Without `types` no value
    /// can be read.
    pub fn new(project: &AuthoredProject, types: Option<&DatapointTypes>) -> Self {
        let mut devices = BTreeMap::new();

        for sender in project.external_senders.values() {
            devices.insert(sender.address, KnownDevice { name: sender.id.clone(), id: None });
        }

        // A device that is left out may have the address of the one that
        // replaces it, which is the one on the bus.
        let (active, inactive): (Vec<_>, Vec<_>) = project.devices.values().partition(|device| device.active);
        for device in inactive.into_iter().chain(active) {
            let name = name_of(&device.labels, device.id.as_str());
            let known = |name| KnownDevice { name, id: Some(device.id.clone()) };

            // Computers send with the address of the tunnel they use. The first
            // additional address is that of tunnel 1.
            let additional = device.ip.iter().flat_map(|ip| &ip.additional_individual_addresses);
            for (address, number) in additional.zip(1..) {
                let own = device.details.address_labels.get(address).and_then(|labels| labels.name.as_deref());
                let of_interface =
                    device.details.interfaces.get(&number).and_then(|interface| interface.labels.name.as_deref());

                let tunnel = match own.or(of_interface) {
                    Some(tunnel) => format!("{name}: {tunnel}"),
                    None => name.to_owned(),
                };
                devices.insert(*address, known(tunnel));
            }

            if let Some(address) = device.address {
                devices.insert(address, known(name.to_owned()));
            }
        }

        let nets = project.nets.values().map(|net| {
            let format = |id: &String| Some((id.clone(), types?.find(id)?.format.clone()?));
            let known = KnownNet {
                id: net.id.clone(),
                name: name_of(&net.labels, net.id.as_str()).to_owned(),
                data_type: net.dpt.as_ref().and_then(format),
                is_secured: matches!(
                    project.effective_net_security(&net.id).unwrap_or(net.security),
                    NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality
                ),
            };

            (net.address, known)
        });

        Self { devices, nets: nets.collect() }
    }

    /// The device with `address`, or the one that has a tunnel with it.
    pub fn device_name(&self, address: IndividualAddress) -> Option<&str> {
        self.devices.get(&address).map(|device| device.name.as_str())
    }

    /// The same device in the project, unless it is no part of that.
    pub fn device_id(&self, address: IndividualAddress) -> Option<&ProjectDeviceId> {
        self.devices.get(&address)?.id.as_ref()
    }

    pub fn group_name(&self, address: GroupAddress) -> Option<&str> {
        self.nets.get(&address).map(|net| net.name.as_str())
    }

    pub fn net_id(&self, address: GroupAddress) -> Option<&NetId> {
        self.nets.get(&address).map(|net| &net.id)
    }

    /// The datapoint type of a group address, and how to read and write it.
    pub fn data_type(&self, address: GroupAddress) -> Option<(&str, &Format)> {
        let (id, format) = self.nets.get(&address)?.data_type.as_ref()?;

        Some((id, format))
    }

    /// Whether the devices take only secured telegrams to the group address.
    pub fn is_secured(&self, address: GroupAddress) -> bool {
        self.nets.get(&address).is_some_and(|net| net.is_secured)
    }
}

/// The name that was given, or else the identifier.
fn name_of<'a>(labels: &'a Labels, id: &'a str) -> &'a str {
    labels.name.as_deref().unwrap_or(id)
}

impl Values for Directory {
    fn decode(&self, group: GroupAddress, value: &Value) -> Result<DecodedValue, Undecoded> {
        let known = self.nets.get(&group).and_then(|net| net.data_type.as_ref());
        let (data_type, format) = known.ok_or(Undecoded::UnknownType)?;

        let parts = match value {
            Value::Short(value) => format.decode_short(*value),
            Value::Octets(octets) => format.decode(octets),
            _ => return Err(Undecoded::UnknownType),
        };
        let parts = parts.map_err(|_| Undecoded::WrongLength)?;

        Ok(DecodedValue {
            data_type: data_type.clone(),
            text: in_one_line(&parts),
            parts: parts.iter().map(value_part).collect(),
        })
    }
}

fn value_part(part: &DecodedPart<'_>) -> ValuePart {
    ValuePart {
        name: part.name.to_owned(),
        text: part.content.to_string(),
        width: part.bits.len(),
        is_reserved: matches!(part.content, Content::Reserved(_)),
    }
}

/// All parts that mean something, such as `Day: Monday, Hour: 10 h`. Even the
/// text of a bit needs the name, as it may be just `set`.
fn in_one_line(parts: &[DecodedPart<'_>]) -> String {
    let mut line = String::new();

    for part in parts.iter().filter(|part| !matches!(part.content, Content::Reserved(_))) {
        if !line.is_empty() {
            line += ", ";
        }
        if parts.len() > 1 && !part.name.is_empty() {
            line += part.name;
            line += ": ";
        }
        write!(line, "{}", part.content).expect("a string takes all text");
    }

    line
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::vocabulary::Vocabulary;

    use super::*;

    const PRODUCT: &str =
        r#"product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "x""#;

    const TYPES: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Version="1"><DatapointTypes>
        <DatapointType Id="DPT-1" Number="1" SizeInBit="1"><DatapointSubtypes>
            <DatapointSubtype Id="DPST-1-1" Number="1"><Format><Bit Cleared="Off" Set="On"/></Format></DatapointSubtype>
            <DatapointSubtype Id="DPST-1-2" Number="2"/>
        </DatapointSubtypes></DatapointType>
        <DatapointType Id="DPT-21" Number="21" SizeInBit="8"><DatapointSubtypes>
            <DatapointSubtype Id="DPST-21-1" Number="1"><Format>
                <Reserved Width="4"/><Bit Name="Fault" Cleared="false" Set="true"/>
                <UnsignedInteger Name="Level" Width="3" Unit="%"/>
            </Format></DatapointSubtype>
        </DatapointSubtypes></DatapointType></DatapointTypes></MasterData></KNX>"#;

    fn directory(has_types: bool) -> Directory {
        let project = AuthoredProject::parse(format!(
            r#"ga light = 1/0/1
ga state = 1/0/2
ga scene = 1/0/3
ga unread = 1/0/4
net light : 1.001 {{ name "Hall light" security plain }}
net state : 21.001 {{ security plain }}
net scene {{ security plain }}
net unread : 1.002 {{ security plain }}
external_sender server {{ address 1.1.250 data_secure disabled on light }}
area 1 bench {{
    line 1 floor {{
        medium tp1
        device button {{ {PRODUCT} address 1.1.10 name "Button" }}
        device old_button {{ {PRODUCT} address 1.1.10 active false }}
        device router {{ {PRODUCT} address 1.1.2 name "Router" ip_assignment dhcp multicast_ttl 16
            friendly_name "Router" additional_address 1.1.3 additional_address 1.1.4
            bus_interface 2 {{ name "Laptop" }} }}
    }}
}}"#
        ))
        .expect("the project parses");
        let vocabulary: Vocabulary = TYPES.parse().expect("the document is valid");

        Directory::new(&project, has_types.then(|| vocabulary.datapoint_types()))
    }

    #[test]
    fn everything_that_sends_has_a_name() {
        let directory = directory(false);

        for (device, name) in [
            (10, Some("Button")),
            (2, Some("Router")),
            (3, Some("Router")),
            (4, Some("Router: Laptop")),
            (250, Some("server")),
            (99, None),
        ] {
            assert_eq!(directory.device_name(IndividualAddress::new(1, 1, device)), name, "1.1.{device}");
        }

        let id = |device| directory.device_id(IndividualAddress::new(1, 1, device)).map(|id| id.as_str());
        assert_eq!(id(10), Some("button"));
        assert_eq!(id(4), Some("router"), "a tunnel belongs to its device");
        assert_eq!(id(250), None, "it is not in the project");
        let light = directory.net_id(GroupAddress::from_three_level(1, 0, 1));
        assert_eq!(light.map(|id| id.as_str()), Some("light"));

        let group = |sub| directory.group_name(GroupAddress::from_three_level(1, 0, sub)).map(str::to_owned);
        assert_eq!(group(1).as_deref(), Some("Hall light"));
        assert_eq!(group(2).as_deref(), Some("state"));
        assert_eq!(group(9), None);
    }

    #[test]
    fn it_is_known_which_group_addresses_are_secured() {
        let project = AuthoredProject::parse(
            "ga light = 1/0/1\nga door = 1/0/2\nnet light { security plain }\nnet door { security authentication_confidentiality }",
        );
        let directory = Directory::new(&project.expect("the project parses"), None);
        let is_secured = |sub| directory.is_secured(GroupAddress::from_three_level(1, 0, sub));

        assert_eq!([1, 2, 9].map(is_secured), [false, true, false]);
    }

    #[test]
    fn a_value_is_read_by_the_type_of_its_group_address() {
        let known = directory(true);
        let decode = |directory: &Directory, sub, value| {
            directory.decode(GroupAddress::from_three_level(1, 0, sub), &value).map(|decoded| decoded.text)
        };

        assert_eq!(decode(&known, 1, Value::Short(1)).as_deref(), Ok("On"));
        // The bit alone would say `true` and nothing else.
        assert_eq!(decode(&known, 2, Value::Octets(vec![0x0D])).as_deref(), Ok("Fault: true, Level: 5 %"));
        assert_eq!(decode(&known, 1, Value::Octets(vec![1])), Err(Undecoded::WrongLength));

        // No type, one without a format, and an address nobody knows.
        for sub in [3, 4, 9] {
            assert_eq!(decode(&known, sub, Value::Short(1)), Err(Undecoded::UnknownType), "1/0/{sub}");
        }
        assert_eq!(decode(&directory(false), 1, Value::Short(1)), Err(Undecoded::UnknownType));
    }
}
