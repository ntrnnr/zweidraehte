//! The key reference the `?` dialog shows: every key the editor takes,
//! grouped by where it acts.
//!
//! The groups follow the key handler in `main.rs` group by group. A key
//! added there belongs here too; the status bar's legend shows only the
//! few keys of the moment and points here for the rest.

/// One group of keys: where they act, and each key with what it does.
pub struct KeyGroup {
    pub title: &'static str,
    pub keys: &'static [(&'static str, &'static str)],
}

pub const KEY_GROUPS: &[KeyGroup] = &[
    KeyGroup {
        title: "Everywhere (outside an edit field)",
        keys: &[
            ("Tab / Shift+Tab", "next / previous pane"),
            ("Ctrl+arrows", "resize the focused pane"),
            ("e", "save the project"),
            ("Ctrl+R", "reload project.knx after an edit outside the editor (twice to discard unsaved edits)"),
            ("a / +", "add a device from the package catalogue"),
            ("p", "program: the selected device, or every affected one"),
            ("A", "program every affected device"),
            ("u", "unload the open device"),
            ("t", "device tasks: compare, info, read, restart"),
            ("i", "choose the interface (searches the network and USB)"),
            ("d", "Data Secure on / off for the open device"),
            ("R / W", "RF retransmitter / slow resender on / off"),
            ("o", "project overview"),
            ("K", "key editor"),
            ("L", "display language"),
            ("M", "the status messages shown so far, in full"),
            ("?", "this help"),
            ("q", "quit"),
        ],
    },
    KeyGroup {
        title: "Project pane",
        keys: &[
            ("↑ / ↓", "select a row"),
            ("Enter", "open a device; edit an area, line or segment; show a group address"),
            ("N", "new area"),
            ("n", "new line (on an area) or segment (on a line)"),
            ("m", "move the selected device"),
            ("T", "routing and KNX/IP settings of the selected device"),
            ("w", "association table width assumed until the device says (2 / 4 octets)"),
            ("x / Delete", "delete the selected row, after y"),
            ("r", "rename the selected group address"),
        ],
    },
    KeyGroup { title: "Tabs bar", keys: &[("← / →", "switch tab"), ("Enter", "into the tab")] },
    KeyGroup {
        title: "Parameters tab",
        keys: &[
            ("↑ / ↓", "select a page or parameter"),
            ("Enter", "expand a page; edit a parameter"),
            ("h", "highlight parameters that differ from their defaults"),
            ("D", "reset the selected parameter to its default"),
        ],
    },
    KeyGroup {
        title: "Communication objects tab",
        keys: &[
            ("↑ / ↓", "select an object"),
            ("Enter", "edit its group addresses (comma-separated, the first one sends)"),
            ("f", "edit its flags"),
            ("s", "cycle the security of its group address"),
        ],
    },
    KeyGroup {
        title: "Memory and procedure tabs",
        keys: &[
            ("↑ / ↓", "select a segment or step"),
            ("Enter", "view a segment"),
            ("arrows", "move through the bytes of a segment"),
            ("PgUp / PgDn", "page through the steps"),
        ],
    },
    KeyGroup {
        title: "Edit fields and forms",
        keys: &[
            ("type", "enter the value"),
            ("Tab / ↑ / ↓", "next / previous field of a form"),
            ("← / →", "choose among a field's options"),
            ("Enter", "apply"),
            ("Esc", "cancel"),
        ],
    },
    KeyGroup {
        title: "Package catalogue",
        keys: &[
            ("↑ / ↓  Home / End", "select an entry"),
            ("← / →", "collapse / expand"),
            ("Enter", "open the add form; add the device"),
            ("Tab", "next field of the add form"),
            ("Esc", "back; close"),
        ],
    },
    KeyGroup {
        title: "Programming dialog",
        keys: &[
            ("↑ / ↓  1–5", "choose what is programmed"),
            ("← / → / Tab", "the selected device, or the affected ones"),
            ("Enter", "start"),
            ("Esc", "cancel"),
        ],
    },
    KeyGroup {
        title: "While programming",
        keys: &[
            ("s", "find the device by its known serial number instead of its button"),
            ("i", "put the USB interface itself into programming mode"),
            ("y / n", "answer a question; only y goes on"),
            ("Enter / Esc", "give / decline an access key or certificate"),
            ("↑ / ↓  PgUp / PgDn", "scroll the result"),
            ("a", "take over the values a read found different"),
            ("Enter / Esc", "close the result"),
        ],
    },
    KeyGroup {
        title: "Interface chooser (i)",
        keys: &[
            ("↑ / ↓", "select an interface"),
            ("a", "list KNX IP devices without access to a bus as well"),
            ("r", "search now and not after the pause"),
            ("n", "choose the networks to search (Space toggles, Enter saves)"),
            ("Enter", "use it"),
            ("d", "connect to the KNX/IP device itself"),
            ("m", "use KNXnet/IP routing: network, multicast address, own address, key"),
            ("k", "for an operation that asks: use it from now on"),
            ("Esc", "close"),
        ],
    },
    KeyGroup {
        title: "Device tasks (t)",
        keys: &[("↑ / ↓  1–4", "choose a task"), ("Enter", "run it"), ("Esc", "close")],
    },
    KeyGroup {
        title: "Key editor (K) and overview (o)",
        keys: &[
            ("↑ / ↓", "select a key"),
            ("Enter", "enter it (never shown)"),
            ("Esc", "cancel the input; close"),
            ("K / o", "close"),
        ],
    },
];

/// The help as lines of text: each group's title, then its keys with the
/// key column as wide as its widest key.
pub fn help_lines() -> Vec<(bool, String)> {
    let width = KEY_GROUPS.iter().flat_map(|group| group.keys).map(|(key, _)| key.chars().count()).max().unwrap_or(0);
    let mut lines = Vec::new();
    for (index, group) in KEY_GROUPS.iter().enumerate() {
        if index > 0 {
            lines.push((false, String::new()));
        }

        lines.push((true, group.title.to_owned()));

        for (key, action) in group.keys {
            lines.push((false, format!("  {key:<width$}  {action}")));
        }
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_group_has_keys_and_the_columns_line_up() {
        assert!(KEY_GROUPS.iter().all(|group| !group.keys.is_empty()));

        let lines = help_lines();
        let save = lines.iter().find(|(_, line)| line.contains("save the project")).expect("e is listed");

        let quit = lines.iter().find(|(_, line)| line.contains("  quit")).expect("q is listed");

        assert_eq!(save.1.find("save"), quit.1.find("quit"), "the actions start in one column");
    }
}
