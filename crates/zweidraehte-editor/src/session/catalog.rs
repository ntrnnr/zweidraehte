//! The products that devices can be added from: those of the project's
//! packages.
//!
//! Everything that reads or checks a package does so on another thread, as in
//! [`products`](super::products). An imported package belongs to the project
//! directory at once. It is not part of the project's source, so undo leaves
//! it there, and a project that does not use it is none the worse for it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use zweidraehte_ets_files::archive::{PackageCatalogIndex, PackageCatalogSelector, PackageStore};

use super::Session;
use super::products::STOPPED;
use crate::catalog::CatalogProduct;
use crate::{Error, error_message};

/// What is known of the packages of a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CatalogLoad<'a> {
    Reading,
    Read(&'a PackageCatalogIndex),
    /// Why the packages could not be read.
    Failed(&'a str),
}

/// What came of importing one file.
/// Exhaustive by design: it is a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageImport {
    pub file: PathBuf,
    pub result: core::result::Result<ImportedProducts, String>,
}

/// Exhaustive by design, likewise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedProducts {
    pub count: usize,
    /// The very same package was imported before.
    pub was_there: bool,
    /// What is wrong with the signatures of the package. They do not keep it
    /// from being used.
    pub notices: Vec<String>,
}

type Outcome<T> = core::result::Result<T, String>;

enum Answer {
    Imported(PackageImport),
    /// Always the last one.
    Index(Outcome<PackageCatalogIndex>),
}

#[derive(Default)]
pub(super) struct Catalog {
    /// `None` until it was read for the first time. It stays while it is read
    /// again.
    index: Option<Outcome<PackageCatalogIndex>>,
    answers: Option<Receiver<Answer>>,
    /// Files to import once the thread that is reading is done.
    waiting: Vec<PathBuf>,
    imports: Vec<PackageImport>,
    /// The products that were asked for, a failed one with its reason.
    products: BTreeMap<PackageCatalogSelector, Outcome<CatalogProduct>>,
    loads: BTreeMap<PackageCatalogSelector, Receiver<Outcome<CatalogProduct>>>,
}

impl Catalog {
    pub(super) fn is_loading(&self) -> bool {
        self.answers.is_some() || !self.loads.is_empty()
    }

    pub(super) fn index(&self) -> Option<&PackageCatalogIndex> {
        self.index.as_ref()?.as_ref().ok()
    }
}

fn import(store: &PackageStore, file: PathBuf) -> PackageImport {
    let result = store.import(&file).map_err(|error| error_message(&error)).map(|imported| ImportedProducts {
        count: imported.catalog_item_count(),
        was_there: imported.already_present,
        notices: imported.notices.iter().map(ToString::to_string).collect(),
    });

    PackageImport { file, result }
}

impl Session {
    fn package_store(&self) -> Outcome<PackageStore> {
        let directory = self.editor.project().package_store_directory();

        directory.map(PackageStore::new).ok_or_else(|| error_message(&Error::NoPackageStore))
    }

    /// Read what products the packages of the project have.
    pub fn load_catalog(&mut self) {
        self.import_packages(Vec::new());
    }

    /// Copy the packages in `files` into the project directory, and read the
    /// catalogue again. [`Self::take_imports`] has what came of it.
    pub fn import_packages(&mut self, files: Vec<PathBuf>) {
        self.catalog.waiting.extend(files);
        if self.catalog.answers.is_some() {
            return;
        }

        let files = std::mem::take(&mut self.catalog.waiting);
        let store = match self.package_store() {
            Ok(store) => store,
            Err(reason) => {
                let failed = files.into_iter().map(|file| PackageImport { file, result: Err(reason.clone()) });
                self.catalog.imports.extend(failed);
                self.catalog.index = Some(Err(reason));

                return;
            }
        };

        let (sender, receiver) = channel();
        self.catalog.answers = Some(receiver);

        // Without a receiver the project is closed. The files are still
        // imported, as they were asked for.
        thread::spawn(move || {
            for file in files {
                let _ = sender.send(Answer::Imported(import(&store, file)));
            }

            let _ = sender.send(Answer::Index(store.catalog_index().map_err(|error| error_message(&error))));
        });
    }

    pub fn catalog(&self) -> CatalogLoad<'_> {
        match &self.catalog.index {
            None => CatalogLoad::Reading,
            Some(Ok(index)) => CatalogLoad::Read(index),
            Some(Err(reason)) => CatalogLoad::Failed(reason),
        }
    }

    /// What came of the files imported since this was last asked.
    pub fn take_imports(&mut self) -> Vec<PackageImport> {
        std::mem::take(&mut self.catalog.imports)
    }

    /// Have a product ready to add devices of. One that failed is tried again.
    pub fn load_catalog_product(&mut self, selector: &PackageCatalogSelector) {
        if self.catalog.loads.contains_key(selector) || matches!(self.catalog.products.get(selector), Some(Ok(_))) {
            return;
        }

        let store = match self.package_store() {
            Ok(store) => store,
            Err(reason) => {
                self.catalog.products.insert(selector.clone(), Err(reason));
                return;
            }
        };

        let (sender, receiver) = channel();
        let wanted = selector.clone();
        thread::spawn(move || {
            let read = CatalogProduct::read(&store, &wanted).map_err(|error| error_message(&error));

            // Without a receiver nobody waits for the product any more.
            let _ = sender.send(read);
        });

        self.catalog.products.remove(selector);
        self.catalog.loads.insert(selector.clone(), receiver);
    }

    /// The product, once it is loaded, or why it does not load. `None` while
    /// that is not known.
    pub fn catalog_product(&self, selector: &PackageCatalogSelector) -> Option<Result<&CatalogProduct, &str>> {
        self.catalog.products.get(selector).map(|product| product.as_ref().map_err(String::as_str))
    }

    /// Returns whether there was anything.
    pub(super) fn poll_catalog(&mut self) -> bool {
        let index = self.poll_index();
        let products = self.poll_catalog_products();

        index || products
    }

    fn poll_index(&mut self) -> bool {
        let Some(answers) = &self.catalog.answers else { return false };
        let mut has_news = false;

        let index = loop {
            match answers.try_recv() {
                Ok(Answer::Imported(import)) => {
                    self.catalog.imports.push(import);
                    has_news = true;
                }
                Ok(Answer::Index(index)) => break index,
                Err(TryRecvError::Empty) => return has_news,
                Err(TryRecvError::Disconnected) => break Err(STOPPED.to_owned()),
            }
        };

        self.catalog.index = Some(index);
        self.catalog.answers = None;
        if !self.catalog.waiting.is_empty() {
            self.import_packages(Vec::new());
        }

        // What the applications are called is in the packages themselves.
        self.load_product_labels();

        true
    }

    fn poll_catalog_products(&mut self) -> bool {
        let Catalog { products, loads, .. } = &mut self.catalog;
        let before = loads.len();

        loads.retain(|selector, load| {
            let product = match load.try_recv() {
                Ok(product) => product,
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => Err(STOPPED.to_owned()),
            };
            products.insert(selector.clone(), product);

            false
        });

        loads.len() != before
    }
}
