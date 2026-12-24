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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedAccess {
    Server(SocketAddrV4),
    Usb { vendor_id: u16, product_id: u16 },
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
    #[error("the interface {0} chosen for this project was not found; no other one is used in its place")]
    Gone(String),
    #[error("the interface {chosen} chosen for this project was not found; another one, {present}, has its IP address")]
    Replaced { chosen: String, present: String },
}

impl PinnedInterface {
    /// `None` for a kind of access that cannot be kept.
    pub fn of(found: &FoundInterface) -> Option<Self> {
        let access = match found.access {
            InterfaceAccess::Ip { control, .. } => PinnedAccess::Server(control),
            InterfaceAccess::Usb { vendor_id, product_id } => PinnedAccess::Usb { vendor_id, product_id },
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
            Some(serial) => found.serial_number == Some(serial),
            None => self.has_access_of(found),
        }
    }

    fn has_access_of(&self, found: &FoundInterface) -> bool {
        Self::of(found).is_some_and(|found| found.access == self.access)
    }

    /// The server to ask besides a search, which may not reach it.
    pub fn server(&self) -> Option<SocketAddrV4> {
        match self.access {
            PinnedAccess::Server(server) => Some(server),
            PinnedAccess::Usb { .. } => None,
        }
    }

    /// The interface in the operator's words.
    pub fn label(&self) -> String {
        let access = match self.access {
            PinnedAccess::Server(server) => server.to_string(),
            PinnedAccess::Usb { vendor_id, product_id } => format!("USB {vendor_id:04X}:{product_id:04X}"),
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
    #[error("the address is that of one computer, such as 192.168.1.10")]
    Address,
    #[error("the port is a number from 1 to 65535")]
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
}
