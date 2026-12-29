//! An interface that was chosen by hand, and finding it again.
//!
//! ```text
//! operation starts ── ask the endpoint it had ──┬─ it answers ──────> use it
//!                                               └─ search ──┬─ found > use it
//!                                                           └─ gone ─> fail
//! ```
//!
//! An interface may have another IP address than it had the last time, and
//! another interface may have its old one. It is therefore known by its serial
//! number. Where it is not found, no other one takes its place: the operator
//! chose this one, and hears that it is gone.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use thiserror::Error;
use zweidraehte_client::{FoundInterface, InterfaceAccess, ask_server};

use super::InterfaceSearch;

/// The port of KNXnet/IP servers, unless somebody set another one.
pub const DEFAULT_PORT: u16 = 3671;

/// How long a server that is asked alone has for its answer.
const WAIT: Duration = Duration::from_secs(3);

/// How an interface was reached when it was chosen.
///
/// Exhaustive by design: a new kind of access has to be kept and found again,
/// too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinnedAccess {
    Server(SocketAddrV4),
    Usb {
        vendor_id: u16,
        product_id: u16,
        /// Where the system has it. It is not kept, as it changes when the
        /// interface is unplugged.
        path: Option<String>,
    },
}

/// The interface chosen by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedInterface {
    /// Empty where it never said one.
    pub name: String,
    /// `None` where it does not tell its serial number, or did not answer yet.
    pub serial: Option<[u8; 6]>,
    pub access: PinnedAccess,
}

/// Why a [`PinnedInterface`] cannot be used now.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PinnedError {
    #[error("the selected interface {0} was not found; it is not replaced by another one automatically")]
    Gone(String),
    #[error("the selected interface {chosen} was not found; a different interface, {present}, now uses its IP address")]
    Replaced { chosen: String, present: String },
    #[error("several interfaces of type {0} are connected, and the selected one cannot be identified")]
    Ambiguous(String),
}

impl PinnedInterface {
    /// `None` for a kind of access that cannot be kept.
    pub fn of(found: &FoundInterface) -> Option<Self> {
        let access = match &found.access {
            InterfaceAccess::Ip { control, .. } => PinnedAccess::Server(*control),
            InterfaceAccess::Usb { vendor_id, product_id, path } => {
                PinnedAccess::Usb { vendor_id: *vendor_id, product_id: *product_id, path: Some(path.clone()) }
            }
            _ => return None,
        };

        Some(Self { name: found.name.clone(), serial: found.serial_number, access })
    }

    /// A server that did not answer yet.
    pub fn at(server: SocketAddrV4) -> Self {
        Self { name: String::new(), serial: None, access: PinnedAccess::Server(server) }
    }

    /// Whether `found` is this interface.
    pub fn is(&self, found: &FoundInterface) -> bool {
        match self.serial {
            // While a USB interface is in use, it is not asked for its number.
            Some(serial) => {
                found.serial_number.map_or_else(|| self.is_same_usb_port(found), |present| present == serial)
            }
            None => self.has_access_of(found),
        }
    }

    fn is_same_usb_port(&self, found: &FoundInterface) -> bool {
        match (&self.access, &found.access) {
            (PinnedAccess::Usb { path: Some(chosen), .. }, InterfaceAccess::Usb { path, .. }) => chosen == path,
            _ => false,
        }
    }

    fn has_access_of(&self, found: &FoundInterface) -> bool {
        match (&self.access, &found.access) {
            (PinnedAccess::Server(server), InterfaceAccess::Ip { control, .. }) => server == control,
            (PinnedAccess::Usb { path: Some(_), .. }, _) => self.is_same_usb_port(found),
            (PinnedAccess::Usb { path: None, .. }, _) => self.is_of_the_model(found),
            _ => false,
        }
    }

    /// Whether `found` is a USB interface of the same model.
    fn is_of_the_model(&self, found: &FoundInterface) -> bool {
        match (&self.access, &found.access) {
            (
                PinnedAccess::Usb { vendor_id, product_id, .. },
                InterfaceAccess::Usb { vendor_id: vendor, product_id: product, .. },
            ) => (vendor_id, product_id) == (vendor, product),
            _ => false,
        }
    }

    /// The server to ask besides a search, which may not reach it.
    pub fn server(&self) -> Option<SocketAddrV4> {
        match &self.access {
            PinnedAccess::Server(server) => Some(*server),
            PinnedAccess::Usb { .. } => None,
        }
    }

    /// The interface in the operator's words.
    pub fn label(&self) -> String {
        let access = match &self.access {
            PinnedAccess::Server(server) => server.to_string(),
            PinnedAccess::Usb { vendor_id, product_id, .. } => format!("USB {vendor_id:04X}:{product_id:04X}"),
        };

        if self.name.is_empty() { access } else { format!("{} ({access})", self.name) }
    }

    /// The interface as it is there now. `search` is only made where it does
    /// not answer at its last endpoint.
    pub(crate) async fn find(
        &self,
        search: impl AsyncFnOnce() -> InterfaceSearch,
    ) -> Result<FoundInterface, PinnedError> {
        // A server that cannot be sent to does not answer either.
        let asked = match self.server() {
            Some(server) => ask_server(server, WAIT).await.ok().flatten(),
            None => None,
        };
        if let Some(asked) = asked.as_ref().filter(|asked| self.is(asked)) {
            return Ok(asked.clone());
        }

        self.among(asked, search().await.found)
    }

    /// This interface among those `found`. `asked` is what answered at the
    /// endpoint it had, and is another one.
    fn among(&self, asked: Option<FoundInterface>, found: Vec<FoundInterface>) -> Result<FoundInterface, PinnedError> {
        if let Some(found) = self.best_of(&found) {
            return Ok(found.clone());
        }

        // A USB interface that tells no number is only known by its model once
        // it was unplugged. That does as long as there is one of them.
        if self.serial.is_none() {
            let model: Vec<_> = found.iter().filter(|found| self.is_of_the_model(found)).collect();
            match model.as_slice() {
                [] => {}
                [found] => return Ok((*found).clone()),
                _ => return Err(PinnedError::Ambiguous(self.label())),
            }
        }

        let is_in_its_place = |found: &FoundInterface| self.server().is_some() && self.has_access_of(found);
        let present = asked.or_else(|| found.into_iter().find(is_in_its_place));

        Err(match present {
            Some(present) => PinnedError::Replaced { chosen: self.label(), present: present.name },
            None => PinnedError::Gone(self.label()),
        })
    }

    /// One on two networks is there twice, and the way it was chosen by comes
    /// first.
    fn best_of<'a>(&self, found: &'a [FoundInterface]) -> Option<&'a FoundInterface> {
        // Of several that are only of the same model none is this one.
        if matches!(self, Self { serial: None, access: PinnedAccess::Usb { path: None, .. }, .. }) {
            return None;
        }
        let mut same = found.iter().filter(|found| self.is(found));

        same.clone().find(|found| self.has_access_of(found)).or_else(|| same.next())
    }
}

// ================================================================================
// Entering one
// ================================================================================

/// A KNXnet/IP server while its address is typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnteredServer {
    pub address: String,
    pub port: String,
}

/// Why something entered is no server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ServerProblem {
    #[error("a valid device IP address is required, such as 192.168.1.10")]
    Address,
    #[error("the port must be a number from 1 to 65535")]
    Port,
}

impl Default for EnteredServer {
    fn default() -> Self {
        Self { address: String::new(), port: DEFAULT_PORT.to_string() }
    }
}

impl EnteredServer {
    pub fn check_address(&self) -> Result<Ipv4Addr, ServerProblem> {
        let is_one =
            |address: &Ipv4Addr| !address.is_unspecified() && !address.is_multicast() && !address.is_broadcast();

        self.address.trim().parse().ok().filter(is_one).ok_or(ServerProblem::Address)
    }

    pub fn check_port(&self) -> Result<u16, ServerProblem> {
        self.port.trim().parse().ok().filter(|port| *port != 0).ok_or(ServerProblem::Port)
    }

    pub fn check(&self) -> Result<SocketAddrV4, ServerProblem> {
        Ok(SocketAddrV4::new(self.check_address()?, self.check_port()?))
    }
}

/// The question to one server what it is, asked in the background.
pub struct ServerQuery {
    answer: Receiver<Result<Option<FoundInterface>, String>>,
}

impl ServerQuery {
    /// Ask `server`, and call `notify` from the thread when that is through.
    pub fn start(server: SocketAddrV4, notify: impl FnOnce() + Send + 'static) -> Self {
        let (sent, answer) = channel();

        std::thread::spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| format!("starting the async runtime: {error}"))
                .and_then(|runtime| runtime.block_on(ask_server(server, WAIT)).map_err(|error| error.to_string()));

            // Nobody may want to know any more.
            let _ = sent.send(result);
            notify();
        });

        Self { answer }
    }

    /// `None` as long as it is not through. The answer comes once, and is
    /// `Ok(None)` where nobody gave one.
    pub fn poll(&mut self) -> Option<Result<Option<FoundInterface>, String>> {
        match self.answer.try_recv() {
            Ok(answer) => Some(answer),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("the question ended by itself".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERIAL: [u8; 6] = [0x00, 0xC5, 0, 0, 0, 9];

    fn server(name: &str, last: u8, serial: Option<[u8; 6]>) -> FoundInterface {
        let mut found = FoundInterface::new(name, InterfaceAccess::Ip {
            control: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 3671),
            tunnelling: true,
            routing: None,
            device_management: None,
            secured: Default::default(),
        });
        found.serial_number = serial;

        found
    }

    #[test]
    fn an_interface_is_found_again_and_never_replaced() {
        let chosen = server("Chosen", 9, Some(SERIAL));
        let pinned = PinnedInterface::of(&chosen).expect("a server can be kept");
        let stranger = server("Stranger", 9, Some([0x00, 0xFA, 1, 2, 3, 4]));

        // It has another address now, and somebody else has the old one.
        let moved = server("Chosen", 12, Some(SERIAL));
        assert_eq!(pinned.among(None, vec![stranger.clone(), moved.clone()]), Ok(moved.clone()));
        // Of two ways to it, the one it was chosen by is taken.
        assert_eq!(pinned.among(None, vec![moved, chosen.clone()]), Ok(chosen));

        let replaced = pinned.among(None, vec![stranger]);
        assert!(matches!(replaced, Err(PinnedError::Replaced { present, .. }) if present == "Stranger"));
        let gone = pinned.among(None, vec![server("Neighbour", 20, None)]);
        assert!(matches!(gone, Err(PinnedError::Gone(name)) if name == "Chosen (192.0.2.9:3671)"));
    }

    #[test]
    fn a_usb_interface_is_found_again_where_it_can_be_told() {
        let stick = |path: &str, serial| {
            let access = InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: path.into() };
            let mut found = FoundInterface::new("Stick", access);
            found.serial_number = serial;

            found
        };
        let other = stick("b", Some([0x00, 0xC5, 0, 0, 0, 8]));

        // By its number, wherever it is plugged in.
        let known = PinnedInterface::of(&stick("a", Some(SERIAL))).expect("it can be kept");
        let moved = stick("c", Some(SERIAL));
        assert_eq!(known.among(None, vec![other.clone(), moved.clone()]), Ok(moved));
        assert!(matches!(known.among(None, vec![other]), Err(PinnedError::Gone(_))));
        assert!(known.is(&stick("a", None)), "it is in use, and was not asked");

        // By its place, and later by its model if there is only one.
        let mut mute = PinnedInterface::of(&stick("a", None)).expect("it can be kept");
        let (here, there) = (stick("a", None), stick("b", None));
        assert_eq!(mute.among(None, vec![there.clone(), here.clone()]), Ok(here.clone()));
        mute.access = PinnedAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: None };
        assert_eq!(mute.among(None, vec![there.clone()]), Ok(there.clone()));
        assert!(matches!(mute.among(None, vec![there, here]), Err(PinnedError::Ambiguous(_))));
    }

    #[test]
    fn only_the_address_of_one_computer_is_taken() {
        let entered = |address: &str, port: &str| EnteredServer { address: address.into(), port: port.into() };

        assert_eq!(entered(" 192.0.2.9 ", "3671").check(), Ok(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 3671)));
        for address in ["", "192.0.2", "224.0.23.12", "0.0.0.0", "255.255.255.255", "router.example"] {
            assert_eq!(entered(address, "3671").check(), Err(ServerProblem::Address), "{address}");
        }
        for port in ["", "0", "65536", "http"] {
            assert_eq!(entered("192.0.2.9", port).check(), Err(ServerProblem::Port), "{port}");
        }
    }

    /// Whether something else has to give an interface back before.
    #[test]
    fn a_selection_tells_which_interfaces_it_may_open() {
        use crate::interface::InterfaceSelection;

        let (chosen, other) = (server("Chosen", 9, Some(SERIAL)), server("Other", 10, None));
        let usb = InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: "1".into() };
        let usb = FoundInterface::new("Stick", usb);
        let may_use = |selection: InterfaceSelection| [&chosen, &other, &usb].map(|found| selection.may_use(found));

        assert_eq!(may_use(InterfaceSelection::Automatic), [true; 3]);
        let pinned = PinnedInterface::of(&chosen).expect("a server can be kept");
        assert_eq!(may_use(InterfaceSelection::Pinned(pinned)), [true, false, false]);
        let target = other.target().expect("it has tunnels");
        assert_eq!(may_use(InterfaceSelection::Fixed(target)), [false, true, false]);
        let target = usb.target().expect("it is an interface");
        assert_eq!(may_use(InterfaceSelection::Fixed(target)), [false, false, true]);
    }
}
