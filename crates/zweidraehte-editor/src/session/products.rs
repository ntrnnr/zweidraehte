//! Reading the product packages beside the thread that draws.
//!
//! A package is an archive of up to some hundred megabytes, and a product in
//! it a document of which every reference is resolved. Neither may hold up a
//! window. There are two things to read: what the packages say of all the
//! devices, for a list of them, and the whole product of one device, to
//! edit it. The packages also bring the names of the datapoint types.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use zweidraehte_ets_files::archive::{
    PackageCatalogIndex, PackageCatalogSelector, PackageDigest, PackageStore, PackageStoreError, StoredPackage,
};
use zweidraehte_ets_files::vocabulary::{DatapointTypes, FunctionType, Vocabulary};
use zweidraehte_project::{ProductReference, ProjectDevice, ProjectDeviceId, ProjectPackageId};

use super::Session;
use crate::document::package_selector;
use crate::{Error, PreparedProduct, Result, error_message};

/// What a package says of a product without reading its whole application
/// program.
/// Exhaustive by design: it is the label of a product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductLabel {
    /// The manufacturer's name, or its ID where the package has no name.
    pub manufacturer: String,
    pub name: String,
    pub order_number: String,
    /// The name and version of the application program; empty for a product
    /// without one.
    pub application: String,
    /// As in `MV-07B0`, likewise.
    pub mask_version: String,
}

/// A package of the project whose products cannot be used.
/// Exhaustive by design: it is a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadablePackage {
    /// The directory in the package store.
    pub name: String,
    /// An English error text.
    pub reason: String,
    /// The devices that have a product of it.
    pub devices: Vec<ProjectDeviceId>,
}

/// How far a device is on its way to being open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceLoad<'a> {
    /// Nobody asked for it.
    Closed,
    Loading,
    Open,
    /// Why its product could not be loaded.
    Failed(&'a str),
}

/// The labels of one package by CatalogItem.
type Labels = BTreeMap<String, ProductLabel>;

/// One answer of a thread that reads packages.
enum Answer {
    Labels(ProjectPackageId, core::result::Result<Labels, String>),
    Vocabulary(Vocabulary),
}

struct Load {
    product: ProductReference,
    result: Receiver<core::result::Result<PreparedProduct, String>>,
}

#[derive(Default)]
pub(super) struct Products {
    /// The packages read so far, a failed one with its reason.
    packages: BTreeMap<ProjectPackageId, core::result::Result<Labels, String>>,
    reading: BTreeSet<ProjectPackageId>,
    answers: Vec<Receiver<Answer>>,
    /// The newest one read so far.
    vocabulary: Option<Vocabulary>,
    vocabulary_revision: u64,
    /// Whether the documents named in the settings were read.
    has_read_documents: bool,
    loads: BTreeMap<ProjectDeviceId, Load>,
    failed: BTreeMap<ProjectDeviceId, String>,
}

fn labels(package: &StoredPackage) -> core::result::Result<Labels, PackageStoreError> {
    let applications = package.application_labels()?;
    let names: BTreeMap<&str, &str> = package
        .catalog()
        .iter()
        .filter_map(|manufacturer| Some((manufacturer.id.as_str(), manufacturer.name.as_deref()?)))
        .collect();

    let labels = package
        .leaves()
        .map(|leaf| {
            let id = leaf.manufacturer_id.as_str();
            let application = leaf.application_program_id().and_then(|id| applications.get(id));
            let label = ProductLabel {
                manufacturer: names.get(id).copied().unwrap_or(id).to_owned(),
                name: leaf.name.clone(),
                order_number: leaf.order_number.clone(),
                application: application.map(ToString::to_string).unwrap_or_default(),
                mask_version: leaf.mask_version.clone().unwrap_or_default(),
            };

            (leaf.selector.catalog_item_id.clone(), label)
        })
        .collect();

    Ok(labels)
}

impl Session {
    /// Read the packages of the project's devices, and those of the catalogue
    /// once that is there, on another thread. Those that were read are left
    /// out. It is cheap where none is left, so it can follow every edit.
    pub fn load_product_labels(&mut self) {
        let project = self.editor.project();
        let of_devices = project.devices.values().map(|device| {
            let ProductReference::Package { package, .. } = &device.product;
            *package
        });
        let leaves = self.catalog.index().into_iter().flat_map(PackageCatalogIndex::leaves);
        let of_catalog = leaves.map(|leaf| ProjectPackageId::from_bytes(*leaf.selector.package.as_bytes()));

        let wanted: BTreeSet<_> = of_devices
            .chain(of_catalog)
            .filter(|package| !self.products.packages.contains_key(package) && !self.products.reading.contains(package))
            .collect();

        if wanted.is_empty() {
            return;
        }

        let Some(directory) = project.package_store_directory() else {
            let reason = error_message(&Error::NoPackageStore);
            self.products.packages.extend(wanted.into_iter().map(|package| (package, Err(reason.clone()))));

            return;
        };

        let store = PackageStore::new(directory);
        let (sender, receiver) = channel();
        self.products.reading.extend(wanted.iter().copied());
        self.products.answers.push(receiver);

        // One package that cannot be read takes no other with it.
        thread::spawn(move || {
            for package in wanted {
                let opened = store.open(PackageDigest::from_bytes(*package.as_bytes()));
                let labels = opened
                    .as_ref()
                    .map_err(|error| error_message(error))
                    .and_then(|package| labels(package).map_err(|error| error_message(&error)));

                // Without a receiver the project is closed.
                if sender.send(Answer::Labels(package, labels)).is_err() {
                    return;
                }

                // Master Data without names is no fault of the package.
                let document = opened.ok().and_then(|package| package.master_data_xml().ok().flatten());
                if let Some(vocabulary) = document.and_then(|xml| xml.parse().ok()) {
                    let _ = sender.send(Answer::Vocabulary(vocabulary));
                }
            }
        });
    }

    /// Read the documents that the settings name for their names, once
    /// and on another thread. One that cannot be read is left out: there may
    /// be others, and a project can be edited without any.
    pub fn load_vocabulary(&mut self) {
        let documents = self.settings.vocabulary.clone();
        if documents.is_empty() || std::mem::replace(&mut self.products.has_read_documents, true) {
            return;
        }

        let (sender, receiver) = channel();
        self.products.answers.push(receiver);

        thread::spawn(move || {
            let read = |path| fs::read_to_string(path).ok()?.parse().ok();

            for vocabulary in documents.into_iter().filter_map(read) {
                let _ = sender.send(Answer::Vocabulary(vocabulary));
            }
        });
    }

    /// The datapoint types there are, by the newest Master Data at hand;
    /// `None` while none was read.
    pub fn datapoint_types(&self) -> Option<&DatapointTypes> {
        self.products.vocabulary.as_ref().map(Vocabulary::datapoint_types)
    }

    /// Counts up whenever a newer document replaces what
    /// [`datapoint_types`](Self::datapoint_types) returns, so that a front end
    /// knows when to derive its views again.
    pub fn vocabulary_revision(&self) -> u64 {
        self.products.vocabulary_revision
    }

    /// The types of functions that the building can have, by the same
    /// document. There are none while no document was read.
    pub fn function_types(&self) -> &[FunctionType] {
        self.products.vocabulary.as_ref().map_or(&[], Vocabulary::function_types)
    }

    /// What the packages say of the product of `device`; `None` while its
    /// package is not read, or could not be.
    pub fn product_label(&self, device: &ProjectDevice) -> Option<&ProductLabel> {
        self.catalog_label(&package_selector(device))
    }

    /// The same for an entry of the catalogue.
    pub fn catalog_label(&self, selector: &PackageCatalogSelector) -> Option<&ProductLabel> {
        let package = ProjectPackageId::from_bytes(*selector.package.as_bytes());

        self.products.packages.get(&package)?.as_ref().ok()?.get(&selector.catalog_item_id)
    }

    /// The packages that could not be read, and those that devices need and
    /// that are missing. Not everything is known while
    /// [`Self::is_loading_products`].
    pub fn unreadable_packages(&self) -> Vec<UnreadablePackage> {
        let name = |id: &ProjectPackageId| PackageDigest::from_bytes(*id.as_bytes()).directory_name();
        let mut found: BTreeMap<_, _> = self
            .products
            .packages
            .iter()
            .filter_map(|(id, result)| Some((name(id), result.as_ref().err()?.clone())))
            .collect();
        for package in self.catalog.index().into_iter().flat_map(|index| &index.unreadable) {
            found.entry(package.name.clone()).or_insert_with(|| error_message(&*package.error));
        }

        let devices = &self.editor.project().devices;
        let uses = |device: &ProjectDevice, package: &str| {
            let ProductReference::Package { package: id, .. } = &device.product;
            name(id) == package
        };

        found
            .into_iter()
            .map(|(name, reason)| {
                let users = devices.values().filter(|device| uses(device, &name)).map(|device| device.id.clone());
                UnreadablePackage { devices: users.collect(), name, reason }
            })
            .collect()
    }

    /// Open `id` once its product is loaded, which happens on another
    /// thread. A device that is open or on its way stays as it is, and one
    /// that failed is tried again.
    pub fn load_device(&mut self, id: &ProjectDeviceId) -> Result<()> {
        if matches!(self.device_load(id), DeviceLoad::Open | DeviceLoad::Loading) {
            return Ok(());
        }

        let project = self.editor.project().clone();
        let device = project.devices.get(id).cloned().ok_or_else(|| Error::UnknownDevice(id.clone()))?;
        let master_data = self.settings.master_data.clone();
        let product = device.product.clone();
        let (sender, result) = channel();

        thread::spawn(move || {
            let prepared = PreparedProduct::from_project(&project, &device, None, master_data.as_deref());

            // Without a receiver nobody waits for the device any more.
            let _ = sender.send(prepared.map_err(|error| error_message(&error)));
        });

        self.products.failed.remove(id);
        self.products.loads.insert(id.clone(), Load { product, result });

        Ok(())
    }

    pub fn device_load(&self, id: &ProjectDeviceId) -> DeviceLoad<'_> {
        if self.editor.device(id).is_some() {
            DeviceLoad::Open
        } else if self.products.loads.contains_key(id) {
            DeviceLoad::Loading
        } else if let Some(reason) = self.products.failed.get(id) {
            DeviceLoad::Failed(reason)
        } else {
            DeviceLoad::Closed
        }
    }

    /// Whether a thread still reads, so that [`Self::poll_products`] will
    /// have something to take.
    pub fn is_loading_products(&self) -> bool {
        !self.products.answers.is_empty() || !self.products.loads.is_empty() || self.catalog.is_loading()
    }

    /// Take what the threads have read. Returns whether there was anything.
    pub fn poll_products(&mut self) -> bool {
        let catalog = self.poll_catalog();
        let answers = self.poll_answers();
        let devices = self.poll_devices();

        catalog || answers || devices
    }

    fn poll_answers(&mut self) -> bool {
        let Products { packages, reading, answers, vocabulary, vocabulary_revision, .. } = &mut self.products;
        let mut has_news = false;

        answers.retain(|answer| {
            loop {
                match answer.try_recv() {
                    Ok(Answer::Labels(package, result)) => {
                        reading.remove(&package);
                        packages.insert(package, result);
                        has_news = true;
                    }
                    Ok(Answer::Vocabulary(found)) => {
                        if vocabulary.as_ref().is_none_or(|known| found.is_newer_than(known)) {
                            *vocabulary = Some(found);
                            *vocabulary_revision += 1;
                            has_news = true;
                        }
                    }
                    Err(TryRecvError::Empty) => return true,
                    Err(TryRecvError::Disconnected) => return false,
                }
            }
        });

        // A thread that died has left packages out. They count as failed, or
        // the next edit would start it all over.
        if answers.is_empty() {
            for package in std::mem::take(reading) {
                packages.insert(package, Err(STOPPED.into()));
                has_news = true;
            }
        }

        has_news
    }

    fn poll_devices(&mut self) -> bool {
        let mut done = Vec::new();

        self.products.loads.retain(|id, load| {
            let result = match load.result.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => Err(STOPPED.into()),
            };
            done.push((id.clone(), load.product.clone(), result));

            false
        });

        let has_news = !done.is_empty();
        for (id, product, result) in done {
            // The device may be gone by now, or be another one of the name.
            let project = self.editor.project();
            if project.devices.get(&id).is_none_or(|device| device.product != product) {
                continue;
            }

            // The language may have changed since, too.
            let language = project.language.clone().or_else(|| self.settings.language.clone());
            let opened = result.and_then(|prepared| {
                self.editor.open_device_in(&id, prepared, language.as_deref()).map_err(|error| error_message(&error))
            });

            if let Err(reason) = opened {
                self.products.failed.insert(id, reason);
            }
        }

        has_news
    }

    /// Put a prepared product in the place of the thread that loads it.
    #[cfg(test)]
    pub(crate) fn await_fixture_product(
        &mut self,
        id: &ProjectDeviceId,
        result: Receiver<core::result::Result<PreparedProduct, String>>,
    ) {
        let product = self.editor.project().devices[id].product.clone();
        self.products.loads.insert(id.clone(), Load { product, result });
    }
}

pub(super) const STOPPED: &str = "the thread reading the product stopped without a result";

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::mpsc::channel;
    use std::thread;
    use std::time::Duration;

    use zweidraehte_ets_files::runtime::model::ParameterValue;

    use super::{DeviceLoad, Session};
    use crate::document::DeviceSettings;
    use crate::fixture::{bench, id, level, product, set_level};
    use crate::{PreparedProduct, SessionSettings};

    fn session() -> (tempfile::TempDir, Session) {
        let (directory, editor) = bench();

        (directory, Session::new(editor, SessionSettings::default()))
    }

    fn prepared(session: &Session, name: &str) -> PreparedProduct {
        let project = session.editor().project();

        product(DeviceSettings::from_project(project, &project.devices[&id(name)]))
    }

    fn wait(session: &mut Session) {
        while session.is_loading_products() {
            session.poll_products();
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn packages_that_cannot_be_read_are_named_and_not_read_again() {
        let (_directory, mut session) = session();

        session.load_product_labels();
        assert!(session.is_loading_products());
        wait(&mut session);

        assert_eq!(session.unreadable_packages().len(), 2);
        assert_eq!(session.product_label(&session.editor().project().devices["relay"]), None);

        session.load_product_labels();
        assert!(!session.is_loading_products());
    }

    #[test]
    fn the_newest_of_the_documents_names_the_datapoint_types() {
        let (directory, mut session) = session();
        assert_eq!(session.datapoint_types(), None);

        let documents = [(20, 9, "old"), (23, 1, "new"), (20, 8, "older")].map(|(schema, version, name)| {
            let path = directory.path().join(name);
            let xml = format!(
                "<KNX xmlns=\"http://knx.org/xml/project/{schema}\"><MasterData Version=\"{version}\"><DatapointTypes>\
                 <DatapointType Id=\"DPT-1\" Number=\"1\"><DatapointSubtypes>\
                 <DatapointSubtype Id=\"DPST-1-1\" Number=\"1\" Text=\"{name}\"/></DatapointSubtypes></DatapointType>\
                 </DatapointTypes></MasterData></KNX>"
            );
            fs::write(&path, xml).expect("the directory can be written to");

            path
        });
        session.settings_mut().vocabulary = documents.into_iter().chain([directory.path().join("none")]).collect();

        session.load_vocabulary();
        wait(&mut session);
        let types = session.datapoint_types().expect("there are three documents");
        assert_eq!(types.find("1.001").expect("the type is defined").text.in_language("en-US"), "new");

        session.load_vocabulary();
        assert!(!session.is_loading_products(), "once is enough");
    }

    #[test]
    fn a_product_that_does_not_load_says_why() {
        let (_directory, mut session) = session();
        session.editor_mut().close_device(&id("relay"));
        assert_eq!(session.device_load(&id("relay")), DeviceLoad::Closed);

        session.load_device(&id("relay")).expect("the project has the device");
        assert_eq!(session.device_load(&id("relay")), DeviceLoad::Loading);
        wait(&mut session);

        assert!(matches!(session.device_load(&id("relay")), DeviceLoad::Failed(_)));
    }

    #[test]
    fn a_product_catches_up_with_an_edit_made_while_it_loaded() {
        let (_directory, mut session) = session();
        let before = prepared(&session, "relay");
        set_level(session.editor_mut(), "relay", 7).expect("the edit is taken");
        session.editor_mut().close_device(&id("relay"));

        let (sender, result) = channel();
        session.await_fixture_product(&id("relay"), result);
        assert!(!session.poll_products(), "the thread is not done");

        sender.send(Ok(before)).expect("the session listens");
        assert!(session.poll_products());

        assert_eq!(session.device_load(&id("relay")), DeviceLoad::Open);
        assert_eq!(level(session.editor(), "relay"), Some(ParameterValue::Integer(7)));
    }

    #[test]
    fn a_product_for_a_device_that_is_gone_is_dropped() {
        let (_directory, mut session) = session();
        let relay = id("relay");
        let late = prepared(&session, "relay");

        let (sender, result) = channel();
        session.await_fixture_product(&relay, result);
        session
            .editor_mut()
            .edit_project("Removed relay", |project| project.render_device_remove(&relay))
            .expect("the device can go");
        sender.send(Ok(late)).expect("the session listens");
        session.poll_products();

        assert_eq!(session.device_load(&relay), DeviceLoad::Closed);
        assert!(!session.is_loading_products());
    }
}
