//! What a device offers to computers: its tunnels and its USB connection, with
//! what the project calls them, the group addresses that a computer uses
//! there, and the additional individual addresses of a KNX/IP device.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_editor::ip::ProductInterface;
use zweidraehte_editor::{ProjectEditor, Result, Session};
use zweidraehte_ets_files::schema::BusAccessType;
use zweidraehte_project::{AuthoredProject, BusInterface, Labels, Net, ProjectDevice, ProjectDeviceId};
use zweidraehte_proto::address::IndividualAddress;

use crate::columns::Column;
use crate::contents::{Content, Tab, addresses_of, individual_address_cell};
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::properties::{Properties, Section, TextField};
use crate::table::{Cell, Row, Table};

/// What the product has to say about its connections, once it is loaded.
fn offered(session: &Session, device: &ProjectDevice) -> BTreeMap<u8, ProductInterface> {
    let interfaces = session.editor().device(&device.id).map(|product| product.view().bus_interfaces());

    interfaces.into_iter().flatten().map(|interface| (interface.number, interface)).collect()
}

fn kind_label(kind: BusAccessType) -> &'static str {
    match kind {
        BusAccessType::Tunneling => texts().tunnel,
        BusAccessType::USB => texts().usb_connection,
        BusAccessType::Routing => texts().routing_connection,
    }
}

/// What a connection is called without a name of its own.
fn product_name(interface: Option<&ProductInterface>, number: u8) -> String {
    let name = interface.and_then(|interface| interface.name.clone()).filter(|name| !name.is_empty());

    name.unwrap_or_else(|| {
        let kind = interface.map_or(texts().interfaces, |interface| kind_label(interface.kind));
        format!("{kind} {number}")
    })
}

pub fn label(session: &Session, device: &ProjectDeviceId, number: u8) -> Option<String> {
    let device = session.editor().project().devices.get(device)?;
    let own = device.details.interfaces.get(&number).and_then(|interface| interface.labels.name.clone());

    Some(own.unwrap_or_else(|| product_name(offered(session, device).get(&number), number)))
}

fn nets<'a>(project: &'a AuthoredProject, interface: &'a BusInterface) -> Vec<&'a Net> {
    interface.nets.iter().filter_map(|net| project.nets.get(net)).collect()
}

// ================================================================================
// What there is to show
// ================================================================================

/// `None` for a device that offers no connection, as most do not.
pub fn tab(session: &Session, device: &ProjectDevice) -> Option<Tab> {
    let project = session.editor().project();
    let columns = vec![
        Column::of_icons(),
        Column::new("number", texts().number, 70.0),
        Column::new("address", texts().address, 80.0),
        Column::new("kind", texts().kind, 160.0),
        Column::new("name", texts().name, 220.0),
        Column::new("group_addresses", texts().group_addresses, 200.0),
        Column::new("description", texts().description, 160.0),
        Column::new("comment", texts().comment, 160.0).on_demand(),
    ];
    let of_labels = |labels: &Labels| {
        let text = |text: &Option<String>| Cell::text(text.as_deref().unwrap_or_default());
        (text(&labels.description), text(&labels.comment))
    };

    let offered = offered(session, device);
    let nothing = BusInterface::default();
    let numbers: BTreeSet<u8> = offered.keys().chain(device.details.interfaces.keys()).copied().collect();
    let mut rows = Vec::new();

    for number in numbers {
        let product = offered.get(&number);
        let own = device.details.interfaces.get(&number).unwrap_or(&nothing);
        let (description, comment) = of_labels(&own.labels);

        rows.push(Row {
            key: Item::Interface(device.id.clone(), number).into(),
            cells: vec![
                Cell::icon(Some(icons::INTERFACE)),
                Cell::numbered(number, number.to_string()),
                Cell::text(""),
                Cell::text(product.map(|product| kind_label(product.kind)).unwrap_or_default()),
                Cell::text(own.labels.name.clone().unwrap_or_else(|| product_name(product, number))),
                Cell::text(addresses_of(&nets(project, own))),
                description,
                comment,
            ],
        });
    }

    for address in addresses(device) {
        let labels = device.details.address_labels.get(&address).cloned().unwrap_or_default();
        let (description, comment) = of_labels(&labels);

        rows.push(Row {
            key: Item::AdditionalAddress(device.id.clone(), address).into(),
            cells: vec![
                Cell::icon(Some(icons::INTERFACE)),
                Cell::text(""),
                individual_address_cell(address),
                Cell::text(texts().additional_address),
                Cell::text(labels.name.unwrap_or_default()),
                Cell::text(""),
                description,
                comment,
            ],
        });
    }

    (!rows.is_empty()).then(|| Tab {
        title: texts().interfaces,
        icon: icons::INTERFACE,
        content: Content::Table(Box::new(Table::new("interfaces", columns, rows))),
    })
}

fn addresses(device: &ProjectDevice) -> Vec<IndividualAddress> {
    device.ip.as_ref().map(|ip| ip.additional_individual_addresses.clone()).unwrap_or_default()
}

pub fn properties(session: &Session, id: &ProjectDeviceId, number: u8) -> Option<Properties> {
    let project = session.editor().project();
    let device = project.devices.get(id)?;
    let offered = offered(session, device);
    let product = offered.get(&number);
    let own = device.details.interfaces.get(&number).cloned().unwrap_or_default();

    let properties = Properties::default()
        .name(&own.labels, &product_name(product, number))
        .shown(Section::Settings, texts().kind, product.map(|it| kind_label(it.kind)).unwrap_or_default())
        .text(
            texts().group_addresses,
            TextField::GroupAddresses,
            addresses_of(&nets(project, &own)),
            texts().addresses_hint,
        )
        .description_and_comment(&own.labels);

    Some(properties)
}

/// `None` where the device does not have the address any more.
pub fn address_properties(
    project: &AuthoredProject,
    id: &ProjectDeviceId,
    address: IndividualAddress,
) -> Option<Properties> {
    let device = project.devices.get(id)?;
    if !addresses(device).contains(&address) {
        return None;
    }
    let labels = device.details.address_labels.get(&address).cloned().unwrap_or_default();

    Some(
        Properties::default()
            .name(&labels, "")
            .shown(Section::Settings, texts().address, address.to_string())
            .description_and_comment(&labels),
    )
}

// ================================================================================
// Editing
// ================================================================================

pub fn edit(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    number: u8,
    edit: impl FnOnce(&mut BusInterface),
) -> Result<()> {
    let device = editor.project().devices.get(id);
    let mut interface = device.and_then(|it| it.details.interfaces.get(&number)).cloned().unwrap_or_default();
    edit(&mut interface);

    editor.set_bus_interface(id, (texts().changed_named)(id.as_str()), number, interface)
}

pub fn edit_address_labels(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    address: IndividualAddress,
    edit: impl FnOnce(&mut Labels),
) -> Result<()> {
    let device = editor.project().devices.get(id);
    let mut labels = device.and_then(|it| it.details.address_labels.get(&address)).cloned().unwrap_or_default();
    edit(&mut labels);

    editor.set_address_labels(id, (texts().changed_named)(id.as_str()), address, labels)
}
