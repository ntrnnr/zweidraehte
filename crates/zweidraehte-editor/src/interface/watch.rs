//! The list of interfaces that are there now, kept up to date by a search that
//! repeats in the background.
//!
//! ```text
//! thread:     search ── send ── pause ── search ── send ── pause ── ...
//!                        │        ^ a front end that shows the list, or asks
//!                        v          for a search, cuts the pause short
//! front end:  poll ── merge into the list
//! ```
//!
//! Servers answer over UDP and miss a search now and then, so one that did not
//! answer is kept for a while before it leaves the list.

use std::net::SocketAddrV4;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

use zweidraehte_client::{FoundInterface, InterfaceAccess, UsbIdentification};

use super::usb::UsbIdentities;
use super::{InterfaceSearch, SearchPlan, plan_here, search};

/// The pause between two searches while nobody looks at the list.
const PAUSE: Duration = Duration::from_secs(10);
/// The pause while somebody does.
const PAUSE_WHEN_SHOWN: Duration = Duration::from_secs(1);
/// How long an interface stays in the list that no search finds any more.
const KEPT: Duration = Duration::from_secs(60);

/// An interface in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedInterface {
    pub interface: FoundInterface,
    /// When it answered last.
    seen: Instant,
    is_missing: bool,
}

impl ListedInterface {
    /// Whether the last search did not find it.
    pub fn is_missing(&self) -> bool {
        self.is_missing
    }
}

/// Whether operations can reach a bus through the interface: it offers
/// tunnels or routing, or is a USB interface. Other KNXnet/IP devices only
/// give access to themselves.
pub fn reaches_a_bus(interface: &FoundInterface) -> bool {
    match interface.access {
        InterfaceAccess::Ip { tunnelling, routing, .. } => tunnelling || routing.is_some(),
        InterfaceAccess::Usb { .. } => true,
        _ => false,
    }
}

/// What the thread is told.
enum Request {
    /// The networks to search, by name; `None` for every one that is up.
    Networks(Option<Vec<String>>),
    /// A server to ask besides the search.
    Server(Option<SocketAddrV4>),
    /// Whether the list is being shown.
    Shown(bool),
    Search,
}

/// The interfaces on the networks of this machine and on its USB ports.
///
/// It does nothing before [`Self::start`]. The thread ends with the value.
#[derive(Default)]
pub struct InterfaceWatch {
    interfaces: Vec<ListedInterface>,
    notes: Vec<String>,
    has_searched: bool,
    networks: Option<Vec<String>>,
    server: Option<SocketAddrV4>,
    is_shown: bool,
    thread: Option<(Sender<Request>, Receiver<InterfaceSearch>)>,
}

impl InterfaceWatch {
    /// Start searching, and call `notify` from the thread whenever a search is
    /// through. Nothing is opened and nothing reaches a bus: the search asks
    /// the servers who is there and lists the USB interfaces.
    pub fn start(&mut self, notify: impl Fn() + Send + 'static) {
        if self.thread.is_some() {
            return;
        }

        let (requests, received) = channel();
        let (sent, results) = channel();
        let (networks, server, is_shown) = (self.networks.clone(), self.server, self.is_shown);
        std::thread::spawn(move || run(networks, server, is_shown, &received, &sent, notify));

        self.thread = Some((requests, results));
    }

    /// Search only the networks with these names, or every one that is up.
    pub fn set_networks(&mut self, networks: Option<&[String]>) {
        if self.networks.as_deref() == networks {
            return;
        }

        self.networks = networks.map(<[String]>::to_vec);
        self.tell(Request::Networks(self.networks.clone()));
    }

    /// Ask `server` as well with every search, which may not reach it.
    pub fn set_server(&mut self, server: Option<SocketAddrV4>) {
        if self.server == server {
            return;
        }

        self.server = server;
        self.tell(Request::Server(server));
    }

    /// Search more often while the list is shown.
    pub fn set_shown(&mut self, is_shown: bool) {
        if self.is_shown == is_shown {
            return;
        }

        self.is_shown = is_shown;
        self.tell(Request::Shown(is_shown));
    }

    /// Search at once instead of after the pause.
    pub fn search_now(&self) {
        self.tell(Request::Search);
    }

    fn tell(&self, request: Request) {
        if let Some((requests, _)) = &self.thread {
            // A thread that is gone is found out about by the next poll.
            let _ = requests.send(request);
        }
    }

    /// Take the searches that are through. Returns whether there was one.
    pub fn poll(&mut self) -> bool {
        let mut has_changed = false;

        while let Some((_, results)) = &self.thread {
            match results.try_recv() {
                Ok(search) => {
                    self.take(search);
                    has_changed = true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.thread = None;
                    self.notes = vec!["The search for interfaces ended by itself".into()];
                    has_changed = true;
                }
            }
        }

        has_changed
    }

    /// Take what a search found, also one that was not made here.
    pub fn take(&mut self, search: InterfaceSearch) {
        merge(&mut self.interfaces, search.found, Instant::now());
        self.notes = search.errors;
        self.has_searched = true;
    }

    /// Every interface found, in the order in which they first answered.
    pub fn interfaces(&self) -> &[ListedInterface] {
        &self.interfaces
    }

    /// What kept a search from running.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Whether an empty list means that there is nothing.
    pub fn has_searched(&self) -> bool {
        self.has_searched
    }
}

/// Bring `listed` up to date with what was found `now`. An interface keeps its
/// place, so that the list does not move under the pointer.
fn merge(listed: &mut Vec<ListedInterface>, found: Vec<FoundInterface>, now: Instant) {
    for known in listed.iter_mut() {
        known.is_missing = true;
    }

    for mut interface in found {
        match listed.iter_mut().find(|known| is_same_interface(&known.interface, &interface)) {
            Some(known) => {
                // A USB interface that is in use is not asked what it is. It is
                // still the one that said so before.
                if matches!(interface.access, InterfaceAccess::Usb { .. }) && interface.serial_number.is_none() {
                    interface.serial_number = known.interface.serial_number;
                    interface.individual_address = interface.individual_address.or(known.interface.individual_address);
                    interface.medium = interface.medium.or(known.interface.medium);
                }
                *known = ListedInterface { interface, seen: now, is_missing: false };
            }
            None => listed.push(ListedInterface { interface, seen: now, is_missing: false }),
        }
    }

    listed.retain(|known| !known.is_missing || now.duration_since(known.seen) < KEPT);
}

/// Whether both are the same way to the same interface. What it offers may
/// have changed in between.
pub fn is_same_interface(one: &FoundInterface, other: &FoundInterface) -> bool {
    match (&one.access, &other.access) {
        (InterfaceAccess::Ip { control: one, .. }, InterfaceAccess::Ip { control: other, .. }) => one == other,
        (one, other) => one == other,
    }
}

fn run(
    mut networks: Option<Vec<String>>,
    mut server: Option<SocketAddrV4>,
    mut is_shown: bool,
    requests: &Receiver<Request>,
    results: &Sender<InterfaceSearch>,
    notify: impl Fn(),
) {
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            let errors = vec![format!("starting the async runtime: {error}")];
            let _ = results.send(InterfaceSearch { found: Vec::new(), errors });
            notify();
            return;
        }
    };

    let mut identities = UsbIdentities::default();

    loop {
        // The networks are listed anew each time: an adapter may have been
        // plugged in since.
        let search = runtime.block_on(async {
            let mut search = search(SearchPlan { server, ..plan_here(networks.as_deref()) }).await;
            // Nobody asked for an interface to be used yet.
            identities.complete(&mut search.found, UsbIdentification::Passive).await;

            search
        });
        if results.send(search).is_err() {
            return;
        }
        notify();

        let searched = Instant::now();
        loop {
            let pause = if is_shown { PAUSE_WHEN_SHOWN } else { PAUSE };

            match requests.recv_timeout(pause.saturating_sub(searched.elapsed())) {
                Ok(Request::Networks(wanted)) => {
                    networks = wanted;
                    break;
                }
                Ok(Request::Server(wanted)) => {
                    server = wanted;
                    break;
                }
                Ok(Request::Shown(shown)) => is_shown = shown,
                Ok(Request::Search) | Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn server(last: u8, tunnelling: bool) -> FoundInterface {
        FoundInterface::new(format!("server {last}"), InterfaceAccess::Ip {
            control: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 3671),
            tunnelling,
            routing: None,
            device_management: Some(2),
            secured: Default::default(),
        })
    }

    fn names(listed: &[ListedInterface]) -> Vec<(&str, bool)> {
        listed.iter().map(|known| (known.interface.name.as_str(), known.is_missing())).collect()
    }

    #[test]
    fn an_interface_stays_for_a_while_after_its_last_answer() {
        let start = Instant::now();
        let mut listed = Vec::new();

        merge(&mut listed, vec![server(1, true), server(2, true)], start);
        merge(&mut listed, vec![server(3, true), server(2, true)], start + PAUSE);
        assert_eq!(names(&listed), [("server 1", true), ("server 2", false), ("server 3", false)]);

        // One that answers again is there again, in its place.
        merge(&mut listed, vec![server(1, true), server(2, true)], start + 2 * PAUSE);
        assert_eq!(names(&listed), [("server 1", false), ("server 2", false), ("server 3", true)]);

        merge(&mut listed, vec![server(2, true)], start + 2 * PAUSE + KEPT);
        assert_eq!(names(&listed), [("server 2", false)]);
    }

    #[test]
    fn a_server_that_changed_what_it_offers_is_still_the_same() {
        let start = Instant::now();
        let mut listed = Vec::new();

        merge(&mut listed, vec![server(1, true)], start);
        assert!(reaches_a_bus(&listed[0].interface));

        merge(&mut listed, vec![server(1, false)], start + PAUSE);
        assert_eq!(listed.len(), 1);
        assert!(!reaches_a_bus(&listed[0].interface));
    }

    #[test]
    fn a_usb_interface_in_use_is_still_the_one_it_was() {
        let stick = |serial| {
            let access = InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: "a".into() };
            let mut found = FoundInterface::new("Stick", access);
            found.serial_number = serial;

            found
        };
        let serial = Some([0x00, 0xC5, 0, 0, 0, 9]);
        let mut listed = Vec::new();

        merge(&mut listed, vec![stick(serial)], Instant::now());
        merge(&mut listed, vec![stick(None)], Instant::now());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].interface.serial_number, serial);
    }
}
