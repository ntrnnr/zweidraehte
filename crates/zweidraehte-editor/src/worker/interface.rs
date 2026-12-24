//! Getting to the bus where the operator chose no interface: the nearest one
//! that may be used is tried, then the next one, and the operator is asked
//! where none is left.
//!
//! All of this is before an operation touches its first device, so another
//! interface can take over without leaving anything half done.

use zweidraehte_client::security::Keyring;
use zweidraehte_client::{BusTarget, FoundInterface};
use zweidraehte_commissioning::interface::{
    InterfaceKey, InterfaceKnowledge, Refusal, RefusedInterface, UsableInterface, rank_interfaces,
};
use zweidraehte_project::{AuthoredProject, ProjectDeviceId};

use crate::interface::InterfaceSearch;

/// What the operator is asked where no interface can be used by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct InterfaceRequest {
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
        Self { found: refused.iter().map(|refused| refused.found.clone()).collect(), refused, notes: Vec::new() }
    }
}

/// The interface the operator chose, and all that is known of interfaces by
/// then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenInterface {
    pub found: FoundInterface,
    pub knowledge: InterfaceKnowledge,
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
        search: InterfaceSearch,
        mut knowledge: InterfaceKnowledge,
        connect: impl AsyncFn(&BusTarget) -> Result<(), String>,
        mut ask: impl AsyncFnMut(InterfaceRequest) -> Option<ChosenInterface>,
        stage: impl Fn(&str),
    ) -> Result<(UsableInterface, BusTarget), String> {
        let InterfaceSearch { found, errors } = search;
        let mut candidates = found.clone();
        let mut notes = errors;

        loop {
            let ranking = rank_interfaces(self.project, self.devices, &candidates, &knowledge)
                .map_err(|error| error.to_string())?;
            let mut refused = ranking.refused;

            for interface in ranking.usable {
                stage(&format!("Trying {interface}"));

                let reason = match interface.target(self.project, &knowledge, self.keyring) {
                    Err(reason) => reason,
                    Ok(target) => match connect(&target).await {
                        Ok(()) => return Ok((interface, target)),
                        Err(error) => Refusal::Connection(error),
                    },
                };

                stage(&format!("{interface}: {reason}"));
                refused.push(RefusedInterface { found: interface.found, reason });
            }

            let request = InterfaceRequest { found: found.clone(), refused, notes: std::mem::take(&mut notes) };
            let chosen = ask(request).await.ok_or("no interface was chosen")?;

            // From here on only what the operator chose is tried. Falling back
            // to another one would be a choice they did not make.
            knowledge = chosen.knowledge;
            knowledge.confirmed.extend(InterfaceKey::of(&chosen.found));
            candidates = vec![chosen.found];
        }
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
        let result = runtime.block_on(chooser.choose(search, InterfaceKnowledge::default(), connect, ask, |_| {}));

        (result.map(|(interface, _)| interface.found.name), course)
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
}
