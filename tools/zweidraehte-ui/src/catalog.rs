//! The catalogue: the products of the project's packages, by manufacturer and
//! by the sections that each manufacturer sorts its products into.
//!
//! A product can be there more than once, in several versions of its package.
//! Their applications have different versions, and a device keeps to the
//! package that it was made of.

use zweidraehte_editor::catalog::{is_coupler, media};
use zweidraehte_editor::{CatalogLoad, PackageImport, Session, UnreadablePackage};
use zweidraehte_ets_files::archive::{
    PackageCatalogIndex, PackageCatalogLeaf, PackageCatalogManufacturer, PackageCatalogSection, PackageCatalogSelector,
    PackageInstantiation, PackageInstantiationBlock, PackageRegistrationStatus,
};

use crate::columns::Column;
use crate::contents::{Content, Tab, medium_label};
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::operations::label_of_devices;
use crate::picker::Line;
use crate::properties::{Properties, Section};
use crate::table::{Cell, Row, Table};
use crate::tree::Node;

fn index(session: &Session) -> Option<&PackageCatalogIndex> {
    if let CatalogLoad::Read(index) = session.catalog() { Some(index) } else { None }
}

/// The entry of the catalogue that `selector` names.
pub fn leaf<'a>(session: &'a Session, selector: &PackageCatalogSelector) -> Option<&'a PackageCatalogLeaf> {
    index(session)?.leaf(selector)
}

fn manufacturer_name(manufacturer: &PackageCatalogManufacturer) -> &str {
    manufacturer.name.as_deref().unwrap_or(&manufacturer.id)
}

/// The media that a product is made for, as they are listed.
pub fn media_label(leaf: &PackageCatalogLeaf) -> String {
    media(leaf).into_iter().map(medium_label).collect::<Vec<_>>().join(", ")
}

/// Why no device can be made of the product.
pub fn obstacle(leaf: &PackageCatalogLeaf) -> Option<&'static str> {
    if leaf.instantiable {
        return None;
    }

    Some(match leaf.instantiation {
        PackageInstantiation::Blocked(PackageInstantiationBlock::RegistrationStatus(_)) => texts().registration_ended,
        PackageInstantiation::CatalogOnly(_) | PackageInstantiation::Programmable => texts().no_application,
    })
}

fn registration_label(status: PackageRegistrationStatus) -> &'static str {
    match status {
        PackageRegistrationStatus::Certified => texts().certified,
        PackageRegistrationStatus::Registered => texts().registered,
        PackageRegistrationStatus::Unsigned | PackageRegistrationStatus::Unregistered => texts().not_registered,
        PackageRegistrationStatus::FutureUseNotRecommended | PackageRegistrationStatus::FutureUseNotAllowed => {
            texts().ended
        }
    }
}

// ================================================================================
// The tree and the table
// ================================================================================

/// The manufacturers with their sections.
pub fn nodes(session: &Session) -> Vec<Node<Item>> {
    let manufacturers = index(session).map(|index| index.manufacturers.as_slice()).unwrap_or_default();
    let mut nodes: Vec<_> = manufacturers
        .iter()
        .map(|manufacturer| {
            Node::new(Item::Manufacturer(manufacturer.id.clone()), icons::MANUFACTURER, manufacturer_name(manufacturer))
                .with_children(section_nodes(&manufacturer.sections.iter().collect::<Vec<_>>()))
        })
        .collect();
    nodes.sort_by_key(|node| node.label.to_lowercase());

    nodes
}

/// A section that two packages describe differently, as when it was given
/// another name, is one section here: its ID says so.
fn section_nodes(sections: &[&PackageCatalogSection]) -> Vec<Node<Item>> {
    let mut merged: Vec<Vec<&PackageCatalogSection>> = Vec::new();
    for &section in sections {
        match merged.iter_mut().find(|same| same[0].id == section.id) {
            Some(same) => same.push(section),
            None => merged.push(vec![section]),
        }
    }

    merged
        .into_iter()
        .map(|same| {
            let name = if same[0].name.is_empty() { &same[0].number } else { &same[0].name };
            let below: Vec<_> = same.iter().flat_map(|section| &section.subsections).collect();

            Node::new(Item::CatalogSection(same[0].id.clone()), icons::CATALOG_SECTION, name)
                .with_children(section_nodes(&below))
        })
        .collect()
}

/// The products in `sections`, or only those in the one called `wanted`.
fn collect<'a>(sections: &'a [PackageCatalogSection], wanted: Option<&str>, found: &mut Vec<&'a PackageCatalogLeaf>) {
    for section in sections {
        let is_wanted = wanted.is_none_or(|wanted| section.id == wanted);
        if is_wanted {
            found.extend(&section.items);
        }

        collect(&section.subsections, wanted.filter(|_| !is_wanted), found);
    }
}

/// The products in `item`, each with the name of its manufacturer.
fn products<'a>(session: &'a Session, item: &Item) -> Vec<(&'a str, &'a PackageCatalogLeaf)> {
    let manufacturers = index(session).map(|index| index.manufacturers.as_slice()).unwrap_or_default();
    let of_manufacturer = |manufacturer: &'a PackageCatalogManufacturer| {
        let mut found = Vec::new();
        match item {
            Item::Manufacturer(id) if *id != manufacturer.id => {}
            Item::CatalogSection(id) => collect(&manufacturer.sections, Some(id), &mut found),
            _ => collect(&manufacturer.sections, None, &mut found),
        }

        found.into_iter().map(move |leaf| (manufacturer_name(manufacturer), leaf))
    };

    manufacturers.iter().flat_map(of_manufacturer).collect()
}

pub fn product_tab(session: &Session, item: &Item) -> Tab {
    let columns = vec![
        Column::of_icons(),
        Column::headed_by("security", texts().data_secure, icons::SECURITY),
        Column::new("name", texts().name, 320.0),
        Column::new("order_number", texts().order_number, 140.0),
        Column::new("application", texts().application, 280.0),
        Column::new("medium", texts().medium, 70.0),
        Column::new("manufacturer", texts().manufacturer, 160.0),
        Column::new("mask_version", texts().mask_version, 110.0).on_demand(),
        Column::new("registration", texts().registration, 110.0).on_demand(),
        Column::new("catalog_item", texts().catalog_item, 260.0).on_demand(),
        Column::new("package", texts().package, 160.0).on_demand(),
    ];

    let rows = products(session, item)
        .into_iter()
        .map(|(manufacturer, leaf)| {
            let icon = match leaf.instantiable {
                false => icons::UNUSABLE_PRODUCT,
                true if is_coupler(leaf) => icons::COUPLER,
                true => icons::PRODUCT,
            };
            let application = session.catalog_label(&leaf.selector).map(|label| label.application.as_str());

            Row {
                key: Item::Product(leaf.selector.clone()).into(),
                cells: vec![
                    Cell::icon(Some(icon)),
                    Cell::icon((leaf.supports_data_secure == Some(true)).then_some(icons::SECURED)),
                    Cell::text(&leaf.name),
                    Cell::text(&leaf.order_number),
                    Cell::text(application.unwrap_or_default()),
                    Cell::text(media_label(leaf)),
                    Cell::text(manufacturer),
                    Cell::text(leaf.mask_version.as_deref().unwrap_or_default()),
                    Cell::text(registration_label(leaf.effective_registration.status)),
                    Cell::text(&leaf.selector.catalog_item_id),
                    Cell::text(leaf.selector.package.to_string()),
                ],
            }
        })
        .collect();

    let note = match session.catalog() {
        CatalogLoad::Reading => texts().reading_catalog.to_owned(),
        CatalogLoad::Failed(reason) => (texts().catalog_not_read)(reason),
        _ => texts().catalog_is_empty.to_owned(),
    };
    let table = Table::new("products", columns, rows).sorted_by(2).with_empty_note(note);

    Tab { title: texts().products, icon: icons::PRODUCT, content: Content::Table(Box::new(table)) }
}

pub fn properties(session: &Session, selector: &PackageCatalogSelector) -> Option<Properties> {
    use Section::Information;

    let manufacturers = &index(session)?.manufacturers;
    let leaf = leaf(session, selector)?;
    let manufacturer = manufacturers.iter().find(|manufacturer| manufacturer.id == leaf.manufacturer_id);
    let application = session.catalog_label(selector).map(|label| label.application.as_str());
    let supports = |is_supported: bool| if is_supported { texts().yes } else { texts().no };

    let mut properties = Properties::default();
    if let Some(obstacle) = obstacle(leaf) {
        properties = properties.shown(Information, texts().cannot_be_added, obstacle);
    }

    Some(
        properties
            .shown(Information, texts().product, &leaf.name)
            .shown(Information, texts().manufacturer, manufacturer.map(manufacturer_name).unwrap_or_default())
            .shown(Information, texts().order_number, &leaf.order_number)
            .shown(Information, texts().application, application.unwrap_or_default())
            .shown(Information, texts().medium, media_label(leaf))
            .shown(Information, texts().data_secure, leaf.supports_data_secure.map(supports).unwrap_or_default())
            .shown(Information, texts().mask_version, leaf.mask_version.as_deref().unwrap_or_default())
            .shown(Information, texts().registration, registration_label(leaf.effective_registration.status))
            .shown(Information, texts().catalog_item, &selector.catalog_item_id)
            .shown(Information, texts().package, selector.package.to_string()),
    )
}

// ================================================================================
// Choosing a product
// ================================================================================

/// The products that `is_offered` takes and that have every word of `search`
/// in them, under the names of their manufacturers.
pub fn lines(
    session: &Session,
    search: &str,
    is_offered: impl Fn(&PackageCatalogLeaf) -> bool,
) -> Vec<Line<PackageCatalogSelector>> {
    let search = search.to_lowercase();
    let words: Vec<&str> = search.split_whitespace().collect();

    let matches = |manufacturer: &str, leaf: &PackageCatalogLeaf, application: &str| {
        let all = format!("{manufacturer} {} {} {application}", leaf.name, leaf.order_number).to_lowercase();
        words.iter().all(|word| all.contains(word))
    };
    let mut found: Vec<_> = products(session, &Item::Project)
        .into_iter()
        .filter(|(_, leaf)| leaf.instantiable && is_offered(leaf))
        .map(|(manufacturer, leaf)| {
            let application = session.catalog_label(&leaf.selector).map(|label| label.application.as_str());
            (manufacturer, leaf, application.unwrap_or_default())
        })
        .filter(|(manufacturer, leaf, application)| matches(manufacturer, leaf, application))
        .collect();
    found.sort_by_key(|(manufacturer, leaf, application)| {
        (manufacturer.to_lowercase(), leaf.name.to_lowercase(), leaf.order_number.clone(), application.to_owned())
    });

    // Variants of a product can have the same name, and its versions the same
    // order number as well. Their applications tell those apart.
    let choice = |leaf: &PackageCatalogLeaf, application: &str| Line::Choice {
        key: leaf.selector.clone(),
        text: leaf.name.clone(),
        detail: format!("{}  {application}", leaf.order_number).trim().to_owned(),
    };

    let groups = found.chunk_by(|(one, ..), (other, ..)| one == other);
    groups
        .flat_map(|group| {
            let heading = Line::Heading(group[0].0.to_owned());
            std::iter::once(heading).chain(group.iter().map(|(_, leaf, application)| choice(leaf, application)))
        })
        .collect()
}

// ================================================================================
// Importing
// ================================================================================

/// Which packages cannot be used, why, and which devices are without their
/// product for it.
pub fn unreadable_report(session: &Session, packages: &[UnreadablePackage]) -> String {
    let mut lines = vec![texts().packages_not_read.to_owned()];

    for UnreadablePackage { name, reason, devices } in packages {
        // Enough of the digest to find the directory. Most reasons have all of
        // its path.
        let short: String = name.chars().take(19).collect();
        lines.push(format!("{short}…: {reason}"));

        if !devices.is_empty() {
            lines.push((texts().package_used_by)(&label_of_devices(session, devices)));
        }
    }

    lines.join("\n")
}

/// What came of importing files, and whether something went wrong.
pub fn import_report(imports: &[PackageImport]) -> (String, bool) {
    let mut lines = Vec::new();

    for PackageImport { file, result } in imports {
        let file = file.file_name().unwrap_or(file.as_os_str()).to_string_lossy();

        match result {
            Ok(products) => {
                let report = if products.was_there { texts().imported_before } else { texts().imported_products };
                lines.push(report(products.count, &file));

                if !products.notices.is_empty() {
                    lines.push(texts().signatures_do_not_match.to_owned());
                    lines.extend(products.notices.iter().cloned());
                }
            }
            Err(reason) => lines.push((texts().not_imported)(&file, reason)),
        }
    }

    (lines.join("\n"), imports.iter().any(|import| import.result.is_err()))
}
