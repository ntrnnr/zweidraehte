//! A project being edited: its draft, the open devices and the saved file.
//!
//! The draft is always the source text of the whole project. An edit of an
//! open device is rendered into it at once, and an edit of the project
//! reaches the open devices it concerns. What is shown, what is compared
//! for the programming status and what a save writes are therefore the same
//! text, and undo is no more than going back to an older one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zweidraehte_client::cli::SecurityArgs;
use zweidraehte_commissioning::{
    ProgrammingSnapshot, ProjectStatusCache, allocate_rf_ack_slots_in_source, generate_missing_keys,
    needs_generated_keys,
};
use zweidraehte_project::{
    AuthoredProject, BusInterface, CouplerRoutingPolicy, DeviceProgrammingStatus, DiagnosticLevel, IpServiceSecurity,
    Labels, NetId, NetSecurityPolicy, ObjectTexts, ProjectDeviceDraft, ProjectDeviceId, ProjectObjectConfiguration,
    ProjectStore, RenderError,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::document::{DeviceSettings, PreparedProduct};
use crate::ets_rest::EtsRemains;
use crate::ip::first_security;
use crate::product::{DownloadPlan, PreviewContext, ProductEditor};
use crate::status::StatusCalculation;
use crate::{Error, Result};

mod history;
mod render;
mod status;
#[cfg(test)]
mod tests;

use history::History;
use render::no_settings;
pub(crate) use render::{NO_SPAN, assignment, draft_device};
pub use status::{StatusInputs, StatusPoll};

/// The serial numbers an operation stored in the project, or cleared.
pub type SerialUpdates = BTreeMap<ProjectDeviceId, Option<[u8; 6]>>;

/// A project with its open devices, unsaved edits and programming status.
///
/// An open device is lent for reading only. A change made past
/// [`ProjectEditor::edit_device`] would not reach the draft:
/// ```compile_fail,E0596
/// use zweidraehte_editor::ProjectEditor;
/// use zweidraehte_project::ProjectDeviceId;
/// fn edit_without_draft(editor: &mut ProjectEditor, device: &ProjectDeviceId) {
///     editor.device(device).expect("the device is open").toggle_data_secure();
/// }
/// ```
pub struct ProjectEditor {
    path: PathBuf,
    /// The source on disk that the draft started from. A save refuses to
    /// overwrite any other.
    saved: String,
    draft: AuthoredProject,
    revision: u64,
    devices: BTreeMap<ProjectDeviceId, ProductEditor>,
    /// Devices a save has taken out of the project, but whose keys and
    /// records it could not delete. The next save tries again.
    forget: BTreeSet<ProjectDeviceId>,
    history: History,
    /// What the last save did beyond saving, or could not do.
    notice: Option<String>,
    status: Option<StatusCalculation>,
    cache: ProjectStatusCache,
    snapshot: Option<ProgrammingSnapshot>,
    /// The snapshot of an earlier draft, until the one of this draft is there.
    outdated: Option<ProgrammingSnapshot>,
    /// When each device was last loaded, in seconds since the Unix epoch.
    loaded_at: BTreeMap<ProjectDeviceId, i64>,
    imported: BTreeSet<ProjectDeviceId>,
    plans: BTreeMap<ProjectDeviceId, Arc<DownloadPlan>>,
    secured: BTreeSet<ProjectDeviceId>,
}

/// How [`ProjectEditor::replace_draft`] carries an edit to the open devices.
#[derive(Default)]
struct Follow<'a> {
    /// The device the edit was made on, which shows it already.
    edited: Option<&'a ProjectDeviceId>,
    /// Show every open device in the draft's language, also one that was
    /// opened in another.
    switch_language: bool,
}

impl ProjectEditor {
    /// Edit `project`, which was just read from `path`.
    pub fn new(path: impl Into<PathBuf>, project: AuthoredProject) -> Self {
        Self {
            path: path.into(),
            saved: project.source().to_owned(),
            draft: project,
            revision: 0,
            devices: BTreeMap::new(),
            forget: BTreeSet::new(),
            history: History::default(),
            notice: None,
            status: None,
            cache: ProjectStatusCache::default(),
            snapshot: None,
            outdated: None,
            loaded_at: BTreeMap::new(),
            imported: BTreeSet::new(),
            plans: BTreeMap::new(),
            secured: BTreeSet::new(),
        }
    }

    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let project = ProjectStore::open(&path)?.authored().clone();

        Ok(Self::new(path, project))
    }

    /// Go on with `fresh`, the same project as it is on disk now. The
    /// draft, its history and the open devices are those of `fresh`, which
    /// can be prepared while this one is still in use.
    pub fn replace(&mut self, mut fresh: Self) {
        // Products do not change with the project, so what the last
        // calculations loaded of them stays good.
        fresh.cache = std::mem::take(&mut self.cache);
        fresh.revision = self.revision + 1;
        *self = fresh;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The project with its unsaved edits.
    pub fn project(&self) -> &AuthoredProject {
        &self.draft
    }

    /// Counts up whenever [`Self::project`] changes, so that a front end
    /// knows when to derive its views again.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The source on disk the draft started from.
    pub fn saved_source(&self) -> &str {
        &self.saved
    }

    pub fn has_unsaved_edits(&self) -> bool {
        self.draft.source() != self.saved
    }

    /// Whether the project on disk is no longer the one the draft started
    /// from: it was edited outside this editor. A file that cannot be read
    /// says nothing here; the next save or status calculation reports it.
    pub fn saved_source_changed(&self) -> bool {
        std::fs::read_to_string(&self.path).is_ok_and(|source| source != self.saved)
    }

    // ================================================================================
    // Open devices
    // ================================================================================

    /// Open `id` as `product`, which [`PreparedProduct::from_project`]
    /// made. The two are separate because loading a product takes long
    /// enough to do it on another thread; an edit made in the meantime is
    /// caught up with here.
    pub fn open_device(&mut self, id: &ProjectDeviceId, product: PreparedProduct) -> Result<()> {
        let language = product.language.clone();

        self.open_device_in(id, product, language.as_deref())
    }

    /// Open `id` as [`Self::open_device`] does, but in `language`.
    pub(crate) fn open_device_in(
        &mut self,
        id: &ProjectDeviceId,
        product: PreparedProduct,
        language: Option<&str>,
    ) -> Result<()> {
        let device = self.draft.devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
        let settings = DeviceSettings::from_project(&self.draft, device);
        let prepared = product.settings.clone();
        let mut editor = ProductEditor::new(product);
        editor.install(editor.follow(&prepared, settings, language)?);

        self.devices.insert(id.clone(), editor);

        Ok(())
    }

    /// Close a device. Its edits are in the draft and stay there.
    pub fn close_device(&mut self, id: &ProjectDeviceId) {
        self.devices.remove(id);
    }

    pub fn device(&self, id: &ProjectDeviceId) -> Option<&ProductEditor> {
        self.devices.get(id)
    }

    pub fn open_devices(&self) -> impl Iterator<Item = (&ProjectDeviceId, &ProductEditor)> {
        self.devices.iter()
    }

    /// Bring the object table of an open device up to date. Returns
    /// whether it was stale.
    pub fn ensure_com_objects(&mut self, id: &ProjectDeviceId) -> bool {
        self.devices.get_mut(id).is_some_and(ProductEditor::ensure_com_objects)
    }

    /// Bring the memory preview of an open device up to date. Returns
    /// whether it was stale.
    pub fn ensure_memory(&mut self, id: &ProjectDeviceId) -> bool {
        let Some(editor) = self.devices.get_mut(id) else { return false };
        let context = self.draft.devices.get(id).map(|device| PreviewContext { project_path: &self.path, device });

        editor.ensure_memory(context)
    }

    /// What the project has on record of its devices changed, which every
    /// memory preview is compared with.
    pub fn invalidate_memory(&mut self) {
        self.devices.values_mut().for_each(ProductEditor::invalidate_memory);
    }

    // ================================================================================
    // Edits
    // ================================================================================

    /// Edit an open device. `edit` does it with the commands of
    /// [`ProductEditor`]; `label` says what was done, as in "Renamed lights",
    /// and is what undo is offered as.
    ///
    /// The draft follows at once. If the project cannot take the edit, the
    /// device is put back to what the draft holds.
    pub fn edit_device<T>(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        edit: impl FnOnce(&mut ProductEditor) -> T,
    ) -> Result<T> {
        self.edit_device_and(id, label, edit, Ok)
    }

    /// Link an object of an open device with `addresses` and no others, and
    /// make the nets of `to_open` plain in the same step. A net has to be
    /// plain where another one of the object is; see
    /// [`SecurityEffect::to_open`](zweidraehte_project::SecurityEffect).
    pub fn link_object(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        object: u16,
        addresses: &[GroupAddress],
        to_open: &BTreeSet<GroupAddress>,
    ) -> Result<()> {
        let edit = |product: &mut ProductEditor| product.set_group_addresses(object, addresses);

        // Only now is there a net for an address that had none.
        let open = |linked: AuthoredProject| {
            let nets = linked.nets.values().filter(|net| to_open.contains(&net.address));
            let nets = nets.map(|net| net.id.clone()).collect();

            Ok(linked.reparse(linked.render_nets_security_update(&nets, NetSecurityPolicy::Plain)?)?)
        };

        self.edit_device_and(id, label, edit, open).map(drop)
    }

    /// [`Self::edit_device`], with `finish` for what else in the project
    /// belongs to the edit.
    fn edit_device_and<T>(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        edit: impl FnOnce(&mut ProductEditor) -> T,
        finish: impl FnOnce(AuthoredProject) -> Result<AuthoredProject>,
    ) -> Result<T> {
        let editor = self.devices.get_mut(id).ok_or_else(|| Error::DeviceNotOpen(id.clone()))?;
        let before = editor.revision();
        let result = edit(editor);

        if editor.revision() == before {
            return Ok(result);
        }

        let staged = self
            .render_device(id)
            .and_then(|source| Ok(self.draft.reparse(source)?))
            .and_then(finish)
            .and_then(|next| self.commit(label, next, Follow { edited: Some(id), ..Follow::default() }));

        match staged {
            Ok(()) => {
                let settings = DeviceSettings::from_project(&self.draft, &self.draft.devices[id]);
                if let Some(editor) = self.devices.get_mut(id) {
                    editor.take_objects(settings);
                }

                Ok(result)
            }
            Err(error) => {
                let device = &self.draft.devices[id];
                let settings = DeviceSettings::from_project(&self.draft, device);

                if let Some(editor) = self.devices.get_mut(id) {
                    editor.reset(settings)?;
                }

                Err(error)
            }
        }
    }

    /// Edit the project by one of [`AuthoredProject`]'s `render_*`
    /// functions, which return the edited source. `label` is that of
    /// [`Self::edit_device`].
    pub fn edit_project(
        &mut self,
        label: impl Into<String>,
        edit: impl FnOnce(&AuthoredProject) -> core::result::Result<String, RenderError>,
    ) -> Result<()> {
        let next = self.draft.reparse(edit(&self.draft)?)?;

        self.commit(label, next, Follow::default())
    }

    /// [`Self::edit_project`] for edits that build on each other, as one step.
    pub fn edit_project_in_turn<E>(
        &mut self,
        label: impl Into<String>,
        edits: impl IntoIterator<Item = E>,
    ) -> Result<()>
    where
        E: FnOnce(&AuthoredProject) -> core::result::Result<String, RenderError>,
    {
        let mut next = self.draft.clone();
        for edit in edits {
            next = next.reparse(edit(&next)?)?;
        }

        self.commit(label, next, Follow::default())
    }

    pub fn rename_net(&mut self, net: &NetId, name: &str) -> Result<()> {
        self.edit_project(format!("Renamed {net}"), |project| project.render_net_name_update(net, name))
    }

    pub fn set_net_security(&mut self, net: &NetId, security: NetSecurityPolicy) -> Result<()> {
        let mut draft =
            self.draft.nets.get(net).map(render::draft_net).ok_or_else(|| RenderError::UnknownNet(net.clone()))?;
        draft.security = security;

        self.edit_project(format!("Changed the security of {net}"), |project| project.render_net_update(&draft))
    }

    /// Switch the Data Secure of an open device, where its product has it.
    ///
    /// The keys of KNX IP Secure are only written to a device that uses Data
    /// Secure, so its secured services go with it. A device on a line with
    /// secured routing can have no settings of IP Secure without Data Secure,
    /// and gets them here.
    pub fn set_data_secure(&mut self, id: &ProjectDeviceId, label: impl Into<String>, on: bool) -> Result<()> {
        let medium = self.draft.devices.get(id).and_then(|device| device.medium);
        let side = self.device(id).and_then(|editor| editor.view().ip_side(medium));
        let has_ip_secure = side.is_some_and(|side| side.is_secure);

        let edit = |product: &mut ProductEditor| {
            if product.view().data_secure_enabled() != on {
                product.toggle_data_secure();
            }
        };

        let follow = |edited: AuthoredProject| {
            let device = &edited.devices[id];
            let Some(mut ip) = device.ip.clone() else { return Ok(edited) };

            match &mut ip.security {
                Some(security) if !on => {
                    security.device_management = IpServiceSecurity::Plain;
                    security.tunnelling = IpServiceSecurity::Plain;
                    security.tunnelling_users.clear();
                    ip.password_users.clear();
                }
                security @ None if on && has_ip_secure => *security = Some(first_security(&edited, device)),
                _ => return Ok(edited),
            }
            let draft = ProjectDeviceDraft { ip: Some(ip), ..draft_device(&edited, device) };

            Ok(edited.reparse(edited.render_device_update(&draft)?)?)
        };

        self.edit_device_and(id, label, edit, follow).map(drop)
    }

    /// Choose what a coupler passes on.
    pub fn set_routing(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        routing: CouplerRoutingPolicy,
    ) -> Result<()> {
        self.edit_device_draft(id, label, |draft| draft.routing = Some(routing))
    }

    /// Give the object `number` other texts than its product does. Nothing of
    /// this reaches the device, which can be left closed.
    pub fn set_object_texts(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        number: u16,
        texts: ObjectTexts,
    ) -> Result<()> {
        self.edit_device_draft(id, label, |draft| {
            let object = draft.objects.entry(number).or_insert_with(|| no_settings(number));
            object.texts = texts;
            if *object == (ProjectObjectConfiguration { span: object.span, ..no_settings(number) }) {
                draft.objects.remove(&number);
            }
        })
    }

    /// Say what the connection `number` of a device to computers is for. A
    /// default one says nothing, and is taken out of the project.
    pub fn set_bus_interface(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        number: u8,
        interface: BusInterface,
    ) -> Result<()> {
        self.edit_device_draft(id, label, |draft| {
            if interface == BusInterface::default() {
                draft.details.interfaces.remove(&number);
            } else {
                draft.details.interfaces.insert(number, interface);
            }
        })
    }

    /// Say what an additional address of a KNX/IP device is for.
    pub fn set_address_labels(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        address: IndividualAddress,
        labels: Labels,
    ) -> Result<()> {
        self.edit_device_draft(id, label, |draft| {
            if labels == Labels::default() {
                draft.details.address_labels.remove(&address);
            } else {
                draft.details.address_labels.insert(address, labels);
            }
        })
    }

    /// Edit what the project has of a device, which does not have to be open.
    /// It is refused as an edit of the topology is.
    pub(crate) fn edit_device_draft(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        edit: impl FnOnce(&mut ProjectDeviceDraft),
    ) -> Result<()> {
        let device = self.draft.devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
        let mut draft = draft_device(&self.draft, device);
        edit(&mut draft);

        let next = self.draft.reparse(self.draft.render_device_update(&draft)?)?;
        self.check_for_new_problems(&next)?;

        self.commit(label, next, Follow::default())
    }

    /// Refuse `next` for what is wrong with it, but not for what is wrong with
    /// the draft already: that has nothing to do with the edit, and may be what
    /// the user is about to mend.
    pub(crate) fn check_for_new_problems(&self, next: &AuthoredProject) -> Result<()> {
        let Err(problems) = next.validate_download() else { return Ok(()) };
        let known = self.draft.validate_download().err();
        let known: Vec<_> = known.iter().flat_map(|known| known.diagnostics()).map(|known| &known.message).collect();

        // It comes with the warnings, and those stop nothing.
        let errors = problems.diagnostics().iter().filter(|problem| problem.level == DiagnosticLevel::Error);
        let new: Vec<_> = errors.filter(|problem| !known.contains(&&problem.message)).cloned().collect();

        if new.is_empty() { Ok(()) } else { Err(Error::Validation(new)) }
    }

    /// Show the project's products in `language`, or in the default
    /// language of each, and store that as the project's preference.
    pub fn set_language(&mut self, language: Option<&str>) -> Result<()> {
        let next = self.draft.reparse(self.draft.render_language_update(language)?)?;

        self.commit("Changed the language", next, Follow { switch_language: true, ..Follow::default() })
    }

    /// Show the open devices in `language`, where they are translated into
    /// it, without making it the project's. For a project that names no
    /// language and a front end that has one.
    pub fn show_products_in(&mut self, language: Option<&str>) -> Result<()> {
        for editor in self.devices.values_mut() {
            editor.switch_language(language)?;
        }

        Ok(())
    }

    /// Refuse a link between a group address and an object of another data
    /// type, which a load would refuse later.
    ///
    /// Only what is new counts: a link, or the type of the address. A parameter
    /// can give an object another type, and is not refused for the links that
    /// have to follow. What a device that is not open would accept is not known
    /// without its product, so the load has the last word there.
    fn check_data_types(&mut self, next: &AuthoredProject) -> Result<()> {
        for (id, editor) in &mut self.devices {
            let Some(device) = next.devices.get(id) else { continue };
            let before = self.draft.devices.get(id);
            let was_there = |number: u16, net: &NetId| {
                let object = before.and_then(|device| device.objects.get(&number));
                let shown = object.into_iter().flat_map(|object| &object.memberships);
                // One that the edit shows again brings its links along.
                let hidden = before.into_iter().flat_map(|device| device.inactive_objects.values());
                let is_linked = shown.chain(hidden.flat_map(|object| &object.memberships)).any(|link| link.net == *net);

                is_linked && self.draft.nets.get(net).map(|net| &net.dpt) == next.nets.get(net).map(|net| &net.dpt)
            };

            for (&number, object) in &device.objects {
                let new = object.memberships.iter().filter(|link| !was_there(number, &link.net));

                for data_type in new.filter_map(|link| next.nets.get(&link.net)?.dpt.as_deref()) {
                    editor.ensure_com_objects();

                    if editor.has_object(number) && !editor.accepts_dpt(number, data_type) {
                        return Err(Error::DataTypeMismatch {
                            device: id.clone(),
                            object: number,
                            data_type: data_type.to_owned(),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    /// Make `next` the draft as one step of the history.
    fn commit(&mut self, label: impl Into<String>, next: AuthoredProject, follow: Follow<'_>) -> Result<()> {
        self.check_data_types(&next)?;

        let step = self.step(label.into());
        let changed = next.source() != self.draft.source();

        self.replace_draft(next, follow)?;

        if changed {
            self.history.record(step);
        }

        Ok(())
    }

    /// Make `next` the draft after an edit of the topology.
    pub(crate) fn commit_topology(&mut self, label: String, next: AuthoredProject) -> Result<()> {
        self.commit(label, next, Follow::default())
    }

    /// Make `next` the draft and bring the open devices along, or change
    /// nothing.
    fn replace_draft(&mut self, next: AuthoredProject, follow: Follow<'_>) -> Result<()> {
        let language_changed = follow.switch_language || next.language != self.draft.language;
        let mut followed = Vec::new();
        let mut closed = Vec::new();

        for (id, editor) in &self.devices {
            // A device that is gone, or another product under the same
            // name, is not the one that was opened.
            let (Some(old), Some(new)) = (self.draft.devices.get(id), next.devices.get(id)) else {
                closed.push(id.clone());

                continue;
            };
            if old.product != new.product {
                closed.push(id.clone());

                continue;
            }

            if follow.edited == Some(id) {
                continue;
            }

            let current = DeviceSettings::from_project(&self.draft, old);
            let settings = DeviceSettings::from_project(&next, new);
            let language = if language_changed { next.language.as_deref() } else { editor.view().language.as_deref() };

            if current != settings || language_changed {
                followed.push((id.clone(), editor.follow(&current, settings, language)?));
            }
        }

        // Nothing fails from here on.
        for id in closed {
            self.devices.remove(&id);
        }

        for (id, followed) in followed {
            if let Some(editor) = self.devices.get_mut(&id) {
                editor.install(followed);
            }
        }

        if next.source() != self.draft.source() {
            self.invalidate_status();
        }

        self.draft = next;
        self.revision += 1;

        // A device's preview also shows its address and its nets.
        self.invalidate_memory();

        Ok(())
    }

    // ================================================================================
    // Saving
    // ================================================================================

    /// What the last save did beyond saving, once.
    pub fn take_notice(&mut self) -> Option<String> {
        self.notice.take()
    }

    /// Whether the project on disk needs keys and has no key store: that was
    /// not copied along or is lost, or the project was written by hand. The
    /// keyring of `security` counts as having keys.
    ///
    /// [`Self::save`] makes up new keys then. Devices that were programmed
    /// before hold the old ones, so the user should agree to it. A key that
    /// only the draft needs is a new one in any case, and does not count.
    pub fn has_lost_keys(&self, security: Option<&SecurityArgs>) -> Result<bool> {
        if ProjectStore::open_keys(&self.path)?.is_some() {
            return Ok(false);
        }
        let keyring = security.map(SecurityArgs::load_keyring).transpose()?.flatten();

        Ok(needs_generated_keys(&self.draft.reparse(self.saved.clone())?, keyring.as_ref()))
    }

    /// Write the draft to disk, with keys for whatever needs one and has
    /// none. The keyring of `security` counts as having them.
    ///
    /// Nothing is written if the project on disk is not the one the draft
    /// started from, or is being written by someone else.
    pub fn save(&mut self, security: Option<&SecurityArgs>) -> Result<()> {
        self.notice = None;

        let mut next = self.draft.clone();

        // A changed link or flag may change who receives a net in RF
        // Multi: the acknowledge slots follow. A slot that cannot be given
        // does not keep the project unsaved; it is said, and the project
        // check keeps saying it.
        match allocate_rf_ack_slots_in_source(&next) {
            Ok(None) => {}
            Ok(Some(allocated)) => {
                next = self.draft.reparse(allocated)?;
                self.notice = Some("acknowledge slots allocated".into());
            }
            Err(error) => self.notice = Some(format!("acknowledge slots not allocated: {error}")),
        }

        next.validate_download()?;

        // The two sources say which devices go, whichever edits, undone or
        // made again, led from one to the other.
        let removed: Vec<_> = self
            .draft
            .reparse(self.saved.clone())?
            .devices
            .into_keys()
            .filter(|device| !next.devices.contains_key(device))
            .collect();

        let keyring = security.map(SecurityArgs::load_keyring).transpose()?.flatten();

        // Keep exclusion across credentials and source. Check the saved
        // base before initializing or generating any keys.
        let mut writer = ProjectStore::open(&self.path)?.into_writer()?;
        writer.check_authored(&self.saved)?;

        if writer.keys().is_none() && writer.state().is_none() {
            writer.initialize()?;
        }

        writer.update_authored_with_keys(&self.saved, next.source().to_owned(), |keys| {
            generate_missing_keys(keys, &next, keyring.as_ref())
        })?;

        next.source().clone_into(&mut self.saved);
        self.replace_draft(next, Follow::default())?;
        self.invalidate_status();

        // With the source saved, the keys and records of the devices it no
        // longer has go. A device deleted and added again under its name
        // keeps what is recorded for the name.
        self.forget.extend(removed);
        let forget: Vec<_> =
            self.forget.iter().filter(|device| !self.draft.devices.contains_key(*device)).cloned().collect();
        writer.forget_devices(&forget).map_err(Error::Forget)?;
        self.forget.clear();

        // The project is saved and its keys are in order. What an export to ETS
        // takes from beside it is worth a word, and no error.
        if let Err(error) = EtsRemains::forget_deleted(&self.path, &self.draft) {
            self.notice = Some(format!("the data for ETS still has what was deleted: {error}"));
        }

        Ok(())
    }

    /// Take over serial numbers an operation has already stored on disk,
    /// into the saved base and the draft alike, so that neither the next
    /// save nor an undo puts the old ones back.
    pub fn apply_persisted_serial_updates(&mut self, updates: &SerialUpdates) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }

        let saved = history::with_serials(&self.draft.reparse(self.saved.clone())?, updates)?;
        let draft = history::with_serials(&self.draft, updates)?;

        self.replace_draft(draft, Follow::default())?;
        saved.source().clone_into(&mut self.saved);
        self.history.learn(updates.clone());

        Ok(())
    }

    /// Let the offline builds of `id` assume the other width of its
    /// association table rows, and return it in octets. `None` for a device
    /// whose rows have one width only, or that has said which it uses.
    ///
    /// The choice is not part of the project's source, so it is stored at
    /// once and there is nothing to save or undo.
    pub fn toggle_assumed_entry_width(&mut self, id: &ProjectDeviceId) -> Result<Option<u8>> {
        let Some(current) = self.assumed_entry_width(id) else { return Ok(None) };
        let size = if current == 4 { 2 } else { 4 };

        ProjectStore::open(&self.path)?.into_writer()?.choose_association_entry_size(id, size)?;
        self.invalidate_memory();
        self.invalidate_status();

        Ok(Some(size))
    }

    // ================================================================================
    // Programming status
    // ================================================================================

    pub fn programming_status(&self, id: &ProjectDeviceId) -> Option<DeviceProgrammingStatus> {
        self.snapshot.as_ref()?.view().statuses.get(id).copied()
    }

    /// Whether the status of the draft as it is now has been calculated.
    pub fn has_programming_status(&self) -> bool {
        self.snapshot.is_some()
    }

    /// The status to show while that of the draft is calculated: the one of
    /// the draft, or else the last one, which edits may have outdated since.
    /// Decide nothing by it; [`Self::programming_status`] is for that. After
    /// a calculation that failed there is none.
    pub fn last_programming_status(&self, id: &ProjectDeviceId) -> Option<DeviceProgrammingStatus> {
        self.last_snapshot()?.view().statuses.get(id).copied()
    }

    /// Why the device could not be built, as of
    /// [`Self::last_programming_status`].
    pub fn last_unbuildable_reason(&self, id: &ProjectDeviceId) -> Option<&str> {
        self.last_snapshot()?.view().unbuildable.get(id).map(String::as_str)
    }

    fn last_snapshot(&self) -> Option<&ProgrammingSnapshot> {
        self.snapshot.as_ref().or(self.outdated.as_ref())
    }

    /// When a load of the device last went through, in seconds since the Unix
    /// epoch. `None` also while the records have not been read, and for loads
    /// of older versions, which did not record it.
    pub fn loaded_at(&self, id: &ProjectDeviceId) -> Option<i64> {
        self.loaded_at.get(id).copied()
    }

    /// Whether what is known of the device's loads is what the project said that
    /// it was imported from. Nothing was loaded here since, and nobody asked the
    /// device.
    pub fn is_imported_status(&self, id: &ProjectDeviceId) -> bool {
        self.imported.contains(id)
    }

    /// Why the device's offline build failed, usually a fact only the
    /// device reports.
    pub fn unbuildable_reason(&self, id: &ProjectDeviceId) -> Option<&str> {
        self.snapshot.as_ref()?.view().unbuildable.get(id).map(String::as_str)
    }

    /// The association row width the device's offline builds assumed, where
    /// its rows may be two or four octets wide and it has not said which.
    pub fn assumed_entry_width(&self, id: &ProjectDeviceId) -> Option<u8> {
        self.snapshot.as_ref()?.view().assumed_association_entry_sizes.get(id).copied()
    }

    /// Whether the device's last programming established Data Secure.
    pub fn is_secured(&self, id: &ProjectDeviceId) -> bool {
        self.secured.contains(id)
    }

    /// What a download of the device would do, where the last calculation
    /// was asked for it. An edit makes it out of date, and it is gone then.
    pub fn download_plan(&self, id: &ProjectDeviceId) -> Option<&Arc<DownloadPlan>> {
        self.plans.get(id)
    }
}
