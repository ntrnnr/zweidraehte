//! Getting to the bus where the operator chose no interface: the nearest one
//! that may be used is tried, then the next one, and the operator is asked
//! where none is left.
//!
//! Where an operation has devices on several lines, those that another
//! interface of the project is nearer to go through that one.
//!
//! All of this is before an operation touches its first device, so another
//! interface can take over without leaving anything half done.

use zweidraehte_client::security::Keyring;
use zweidraehte_client::{BusTarget, FoundInterface, InterfaceAccess};
use zweidraehte_commissioning::interface::{
    InterfaceKey, InterfaceKnowledge, Refusal, RefusedInterface, UsableInterface, rank_interfaces,
};
use zweidraehte_project::{AuthoredProject, ProjectDeviceId};

use crate::interface::InterfaceSearch;

/// What the operator is asked where no interface can be used by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct InterfaceRequest {
    /// The devices it is for. They may be those of later operations: where the
    /// queue will need an interface, that is asked before it starts.
    pub devices: Vec<ProjectDeviceId>,
    /// Everything the search found, also what gives no access to a bus.
    pub found: Vec<FoundInterface>,
    /// The ones that were not used, and why. Empty where none was found.
    pub refused: Vec<RefusedInterface>,
    /// What kept the search from running.
    pub notes: Vec<String>,
}

impl InterfaceRequest {
    /// A request for the tests of a front end.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn fixture(refused: Vec<RefusedInterface>) -> Self {
        Self { found: refused.iter().map(|refused| refused.found.clone()).collect(), refused, ..Self::default() }
    }
}

/// The interface the operator chose, and all that is known of interfaces by
/// then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenInterface {
    pub found: FoundInterface,
    pub knowledge: InterfaceKnowledge,
}

/// An interface that an operation uses, and what for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceUse {
    pub interface: UsableInterface,
    pub devices: Vec<ProjectDeviceId>,
    /// Whether the operation has other devices, which it reaches another way.
    pub is_partial: bool,
}

/// One interface that got through, for all devices of the choice.
pub(super) struct Choice {
    pub interface: UsableInterface,
    pub target: BusTarget,
    /// All that is known of interfaces by then.
    knowledge: InterfaceKnowledge,
    /// The operator chose it.
    is_answer: bool,
    /// The ones that did not get through.
    failed: Vec<InterfaceAccess>,
}

/// An interface with those devices that it is the nearest one to.
pub(super) struct Leg {
    pub interface: UsableInterface,
    pub target: BusTarget,
    pub devices: Vec<ProjectDeviceId>,
}

/// What the choice is made for.
pub(super) struct InterfaceChooser<'a> {
    pub project: &'a AuthoredProject,
    pub devices: &'a [ProjectDeviceId],
    pub keyring: Option<&'a Keyring>,
}

impl InterfaceChooser<'_> {
    /// The interface to use, which `connect` got through to. `ask` returns
    /// `None` where the operator gives up. `stage` is told what is going on.
    pub async fn choose(
        &self,
        search: &InterfaceSearch,
        mut knowledge: InterfaceKnowledge,
        connect: impl AsyncFn(&BusTarget) -> Result<(), String>,
        mut ask: impl AsyncFnMut(InterfaceRequest) -> Option<ChosenInterface>,
        stage: impl Fn(&str),
    ) -> Result<Choice, String> {
        let mut candidates = search.found.clone();
        let mut notes = search.errors.clone();
        let mut failed = Vec::new();
        let mut is_answer = false;

        loop {
            let ranking = rank_interfaces(self.project, self.devices, &candidates, &knowledge)
                .map_err(|error| error.to_string())?;
            let mut refused = ranking.refused;

            for interface in ranking.usable {
                stage(&format!("Trying {interface}"));

                let reason = match interface.target(self.project, &knowledge, self.keyring) {
                    Err(reason) => reason,
                    Ok(target) => match connect(&target).await {
                        Ok(()) => return Ok(Choice { interface, target, knowledge, is_answer, failed }),
                        Err(error) => Refusal::Connection(error),
                    },
                };
                failed.push(interface.found.access.clone());

                stage(&format!("{interface}: {reason}"));
                refused.push(RefusedInterface { found: interface.found, reason });
            }

            let request = InterfaceRequest {
                devices: self.devices.to_vec(),
                found: search.found.clone(),
                refused,
                notes: std::mem::take(&mut notes),
            };
            let chosen = ask(request).await.ok_or("no interface was chosen")?;

            // From here on only what the operator chose is tried. Falling back
            // to another one would be a choice they did not make.
            knowledge = chosen.knowledge;
            knowledge.confirmed.extend(InterfaceKey::of(&chosen.found));
            candidates = vec![chosen.found];
            is_answer = true;
        }
    }

    /// Give each device that another interface of the project is nearer to
    /// than that of `choice` to the nearest one that `connect` gets through
    /// to. All others stay together, so that no interface is opened that saves
    /// no coupler.
    ///
    /// Nobody is asked here: whatever does not get through is left out.
    pub async fn split(
        &self,
        choice: Choice,
        found: &[FoundInterface],
        connect: impl AsyncFn(&BusTarget) -> Result<(), String>,
        stage: impl Fn(&str),
    ) -> Result<Vec<Leg>, String> {
        let Choice { interface: common, target, knowledge, is_answer, failed } = choice;

        let mut legs = vec![Leg { interface: common.clone(), target, devices: Vec::new() }];
        let mut tried = failed;

        for device in self.devices {
            // What the operator chose is not second-guessed.
            let near = if is_answer { Vec::new() } else { self.nearer(device, &common, found, &knowledge)? };

            let mut leg = 0;
            for interface in near {
                let access = &interface.found.access;
                if let Some(open) = legs.iter().position(|leg| leg.interface.found.access == *access) {
                    leg = open;
                    break;
                }
                if tried.contains(access) {
                    continue;
                }
                tried.push(access.clone());

                stage(&format!("Trying {interface} for `{device}`"));
                let Ok(target) = interface.target(self.project, &knowledge, self.keyring) else { continue };
                if connect(&target).await.is_ok() {
                    leg = legs.len();
                    legs.push(Leg { interface, target, devices: Vec::new() });
                    break;
                }
            }
            legs[leg].devices.push(device.clone());
        }

        legs.retain(|leg| !leg.devices.is_empty());

        // The couplers are to be those between it and its own devices.
        for leg in &mut legs {
            let found = std::slice::from_ref(&leg.interface.found);
            let ranking =
                rank_interfaces(self.project, &leg.devices, found, &knowledge).map_err(|error| error.to_string())?;
            if let Some(interface) = ranking.usable.into_iter().next() {
                leg.interface = interface;
            }
        }

        Ok(legs)
    }

    /// The interfaces of the project that are nearer to `device` than
    /// `common`, the nearest one first.
    fn nearer(
        &self,
        device: &ProjectDeviceId,
        common: &UsableInterface,
        found: &[FoundInterface],
        knowledge: &InterfaceKnowledge,
    ) -> Result<Vec<UsableInterface>, String> {
        let ranking = rank_interfaces(self.project, std::slice::from_ref(device), found, knowledge)
            .map_err(|error| error.to_string())?;
        let couplers = |interface: &UsableInterface| {
            interface.couplers.filter(|_| interface.device.is_some()).unwrap_or(usize::MAX)
        };

        let at_common = ranking.usable.iter().find(|interface| interface.found.access == common.found.access);
        let limit = at_common.map_or(usize::MAX, couplers);

        Ok(ranking.usable.into_iter().filter(|interface| couplers(interface) < limit).collect())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, SocketAddrV4};

    use zweidraehte_client::{IndividualAddress, InterfaceAccess, SecureCredentials};

    use super::*;

    const PRODUCT: &str =
        r#"product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "x""#;

    fn project() -> AuthoredProject {
        AuthoredProject::parse(format!(
            r#"area 1 bench {{
    line 1 floor {{
        medium tp1
        device near {{ {PRODUCT} address 1.1.1 serial "0083:00000001" }}
        device spare {{ {PRODUCT} address 1.1.2 serial "0083:00000002" }}
        device button {{ {PRODUCT} address 1.1.10 }}
    }}
}}"#
        ))
        .expect("the project parses")
    }

    fn server(last: u8, serial: [u8; 6], is_secured: bool) -> FoundInterface {
        let mut access = InterfaceAccess::Ip {
            control: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 3671),
            tunnelling: true,
            routing: None,
            device_management: None,
            secured: Default::default(),
        };
        if let InterfaceAccess::Ip { secured, .. } = &mut access {
            secured.tunnelling = is_secured;
        }

        let mut found = FoundInterface::new(format!("server {last}"), access);
        found.individual_address = Some(IndividualAddress::new(1, 1, last));
        found.serial_number = Some(serial);

        found
    }

    fn near() -> FoundInterface {
        server(1, [0x00, 0x83, 0, 0, 0, 1], false)
    }

    fn spare() -> FoundInterface {
        server(2, [0x00, 0x83, 0, 0, 0, 2], false)
    }

    fn neighbour(is_secured: bool) -> FoundInterface {
        server(9, [0x00, 0xC5, 0, 0, 0, 9], is_secured)
    }

    /// What happened while an interface was chosen.
    #[derive(Default)]
    struct Course {
        tried: RefCell<Vec<u8>>,
        asked: RefCell<Vec<Vec<Refusal>>>,
    }

    /// Choose among `found`. Only servers in `reachable` can be connected to,
    /// and the operator gives `answers` in their order.
    fn choose(
        found: Vec<FoundInterface>,
        reachable: &[u8],
        answers: Vec<ChosenInterface>,
    ) -> (Result<String, String>, Course) {
        let (project, devices) = (project(), [ProjectDeviceId::new("button").expect("literal is an identifier")]);
        let chooser = InterfaceChooser { project: &project, devices: &devices, keyring: None };
        let course = Course::default();
        let mut answers = answers.into_iter();

        let connect = async |target: &BusTarget| {
            let server = match target {
                BusTarget::Ip(server) => server,
                BusTarget::IpSecureTunnel(tunnel) => &tunnel.server,
                other => panic!("a tunnel, not {other:?}"),
            };
            let last = server.ip().octets()[3];
            course.tried.borrow_mut().push(last);

            if reachable.contains(&last) { Ok(()) } else { Err("no more connections".to_owned()) }
        };
        let ask = async |request: InterfaceRequest| {
            course.asked.borrow_mut().push(request.refused.into_iter().map(|refused| refused.reason).collect());
            answers.next()
        };
        let search = InterfaceSearch { found, errors: Vec::new() };

        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("a runtime for the test");
        let result = runtime.block_on(chooser.choose(&search, InterfaceKnowledge::default(), connect, ask, |_| {}));

        (result.map(|choice| choice.interface.found.name), course)
    }

    #[test]
    fn the_next_interface_is_used_where_the_nearest_one_is_busy() {
        let (result, course) = choose(vec![near(), neighbour(false), spare()], &[2, 9], Vec::new());

        assert_eq!(result.as_deref(), Ok("server 2"));
        assert_eq!(*course.tried.borrow(), [1, 2]);
        assert!(course.asked.borrow().is_empty(), "nobody is asked while the project has another one");
    }

    #[test]
    fn a_neighbour_is_not_connected_to_before_the_operator_says_so() {
        let (result, course) = choose(vec![near(), neighbour(false)], &[9], Vec::new());

        assert_eq!(result, Err("no interface was chosen".to_owned()));
        assert_eq!(*course.tried.borrow(), [1]);
        assert_eq!(*course.asked.borrow(), [[Refusal::Unknown, Refusal::Connection("no more connections".into())]]);

        let chosen = ChosenInterface { found: neighbour(false), knowledge: InterfaceKnowledge::default() };
        let (result, course) = choose(vec![neighbour(false)], &[9], vec![chosen]);
        assert_eq!(result.as_deref(), Ok("server 9"));
        assert_eq!(*course.tried.borrow(), [9]);
    }

    /// Where the interface the operator chose does not do, they are asked
    /// again, and no other one is taken in its place.
    #[test]
    fn a_choice_that_fails_is_asked_about_again() {
        let without = ChosenInterface { found: neighbour(true), knowledge: InterfaceKnowledge::default() };
        let mut with = without.clone();
        with.knowledge.set_credentials(
            InterfaceKey::of(&with.found).expect("it has a serial number"),
            SecureCredentials { user_id: 2, password_hash: [1; 16], device_authentication_code: None },
        );

        let (result, course) = choose(vec![neighbour(true)], &[9], vec![without, with]);
        assert_eq!(result.as_deref(), Ok("server 9"));
        assert_eq!(*course.tried.borrow(), [9], "it is not connected to without credentials");

        let asked = course.asked.borrow();
        assert_eq!(asked[0], [Refusal::Unknown]);
        assert!(matches!(asked[1][..], [Refusal::Credentials(_)]), "{asked:?}");
    }

    #[test]
    fn the_operator_is_asked_where_nothing_was_found() {
        let (result, course) = choose(Vec::new(), &[], Vec::new());

        assert_eq!(result, Err("no interface was chosen".to_owned()));
        assert_eq!(*course.asked.borrow(), [Vec::new()]);
    }

    // ================================================================================
    // Devices on several lines
    // ================================================================================

    /// Two lines with an interface each. The `middle` one is on the main line
    /// between them.
    fn two_lines() -> AuthoredProject {
        AuthoredProject::parse(format!(
            r#"area 1 bench {{
    line 0 main {{
        medium tp1
        device middle {{ {PRODUCT} address 1.0.3 serial "0083:00000003" }}
    }}
    line 1 floor {{
        medium tp1
        device coupler_1 {{ {PRODUCT} address 1.1.0 routing filter }}
        device near_1 {{ {PRODUCT} address 1.1.1 serial "0083:00000001" }}
        device button_1 {{ {PRODUCT} address 1.1.10 }}
        device lamp_1 {{ {PRODUCT} address 1.1.11 }}
    }}
    line 2 attic {{
        medium tp1
        device coupler_2 {{ {PRODUCT} address 1.2.0 routing filter }}
        device near_2 {{ {PRODUCT} address 1.2.2 serial "0083:00000002" }}
        device button_2 {{ {PRODUCT} address 1.2.10 }}
    }}
}}"#
        ))
        .expect("the project parses")
    }

    fn at(last: u8, address: IndividualAddress) -> FoundInterface {
        let mut found = server(last, [0x00, 0x83, 0, 0, 0, last], false);
        found.individual_address = Some(address);

        found
    }

    /// The legs to one lamp, two buttons and what else is on the two lines, as
    /// interface and devices. Only servers in `reachable` can be connected to.
    fn legs(found: Vec<FoundInterface>, reachable: &[u8]) -> Vec<(u8, Vec<String>)> {
        let project = two_lines();
        let devices = ["button_1", "button_2", "lamp_1"].map(|id| ProjectDeviceId::new(id).expect("an identifier"));
        let chooser = InterfaceChooser { project: &project, devices: &devices, keyring: None };
        let connect = async |target: &BusTarget| {
            let BusTarget::Ip(server) = target else { panic!("a tunnel, not {target:?}") };
            if reachable.contains(&server.ip().octets()[3]) { Ok(()) } else { Err("busy".to_owned()) }
        };
        let search = InterfaceSearch { found, errors: Vec::new() };

        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("a runtime for the test");
        let legs = runtime.block_on(async {
            let knowledge = InterfaceKnowledge::default();
            let choice = chooser.choose(&search, knowledge, &connect, async |_| None, |_| {}).await?;
            chooser.split(choice, &search.found, &connect, |_| {}).await
        });

        let last = |leg: &Leg| match leg.target {
            BusTarget::Ip(server) => server.ip().octets()[3],
            _ => unreachable!("only tunnels are connected to"),
        };
        let legs = legs.expect("an interface is found");
        legs.iter().map(|leg| (last(leg), leg.devices.iter().map(ToString::to_string).collect())).collect()
    }

    #[test]
    fn each_line_goes_through_its_own_interface() {
        let (near_1, near_2) = (at(1, IndividualAddress::new(1, 1, 1)), at(2, IndividualAddress::new(1, 2, 2)));
        let middle = at(3, IndividualAddress::new(1, 0, 3));
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>();

        let all = vec![middle.clone(), near_1.clone(), near_2];
        assert_eq!(
            legs(all.clone(), &[1, 2, 3]),
            [(1, names(&["button_1", "lamp_1"])), (2, names(&["button_2"]))],
            "the one between the lines has nobody left"
        );

        // A busy one leaves its devices to the next one that is nearer.
        let shared = [(1, names(&["button_1", "lamp_1"])), (3, names(&["button_2"]))];
        assert_eq!(legs(all.clone(), &[1, 3]), shared);
        assert_eq!(legs(all, &[1]), [(1, names(&["button_1", "button_2", "lamp_1"]))]);
        assert_eq!(legs(vec![near_1, middle], &[3]), [(3, names(&["button_1", "button_2", "lamp_1"]))]);
    }
}
