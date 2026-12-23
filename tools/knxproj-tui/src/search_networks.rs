//! Which of this machine's networks the interface search goes out on.
//!
//! A machine on a bench is often on several networks, and a KNXnet/IP
//! server answers a search only on its own. The search therefore goes out
//! on every IPv4 network that is up, unless the project names the networks
//! to search: the operator picks them in a dialog, and the list is kept
//! with the project's editor settings, by interface name.
//!
//! A named network that is not there (a USB network adapter unplugged, a
//! VPN down) stays in the list and is not searched. It is searched again
//! once it is back, and leaves the list only when the operator saves a
//! new one.

use std::net::Ipv4Addr;

use zweidraehte_client::LocalNetwork;

/// One line of the network dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRow {
    pub name: String,
    /// `None` for a network in the saved list that is not present.
    pub address: Option<Ipv4Addr>,
    pub up: bool,
    pub chosen: bool,
}

/// The dialog that chooses the networks to search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDialog {
    pub rows: Vec<NetworkRow>,
    pub selected: usize,
}

impl NetworkDialog {
    /// Every present network, chosen where `saved` names it or, where
    /// nothing is saved, where it is up; then the saved networks that are
    /// not present, still chosen.
    pub fn new(present: &[LocalNetwork], saved: Option<&[String]>) -> Self {
        let mut rows: Vec<NetworkRow> = present
            .iter()
            .map(|network| NetworkRow {
                name: network.name.clone(),
                address: Some(network.address),
                up: network.up,
                chosen: saved.map_or(network.up, |saved| saved.contains(&network.name)),
            })
            .collect();

        for name in saved.unwrap_or_default() {
            if !rows.iter().any(|row| &row.name == name) {
                rows.push(NetworkRow { name: name.clone(), address: None, up: false, chosen: true });
            }
        }

        Self { rows, selected: 0 }
    }

    pub fn move_selection(&mut self, delta: isize) {
        let last = self.rows.len().saturating_sub(1);
        self.selected = self.selected.saturating_add_signed(delta).min(last);
    }

    pub fn toggle(&mut self) {
        if let Some(row) = self.rows.get_mut(self.selected) {
            row.chosen = !row.chosen;
        }
    }

    /// The list to save: the chosen networks by name, absent ones
    /// included, in the dialog's order.
    pub fn chosen(&self) -> Vec<String> {
        self.rows.iter().filter(|row| row.chosen).map(|row| row.name.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(name: &str, address: [u8; 4], up: bool) -> LocalNetwork {
        LocalNetwork::new(name, Ipv4Addr::from(address), up, name == "lo")
    }

    fn present() -> Vec<LocalNetwork> {
        vec![
            network("lo", [127, 0, 0, 1], true),
            network("eth0", [192, 168, 105, 2], true),
            network("eth1", [10, 0, 0, 2], false),
        ]
    }

    #[test]
    fn a_saved_network_that_is_gone_stays_in_the_dialog() {
        let saved = vec!["eth0".to_owned(), "wlan0".to_owned()];
        let dialog = NetworkDialog::new(&present(), Some(&saved));
        let names: Vec<_> = dialog.rows.iter().map(|row| (row.name.as_str(), row.chosen)).collect();

        assert_eq!(names, [("lo", false), ("eth0", true), ("eth1", false), ("wlan0", true)]);
        assert_eq!(dialog.chosen(), saved, "saving unchanged keeps the absent network");
    }

    #[test]
    fn the_dialog_starts_from_every_network_that_is_up_and_toggles() {
        let mut dialog = NetworkDialog::new(&present(), None);

        assert_eq!(dialog.chosen(), ["lo", "eth0"]);

        dialog.toggle();
        dialog.move_selection(2);
        dialog.toggle();
        dialog.move_selection(5);

        assert_eq!(dialog.selected, 2, "the selection stays on the list");
        assert_eq!(dialog.chosen(), ["eth0", "eth1"]);
    }
}
