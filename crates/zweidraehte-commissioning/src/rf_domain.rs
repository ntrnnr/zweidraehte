//! Build RF Multi tables from the devices sharing an RF domain address.
//!
//! Each RF Multi receiver acknowledges group telegrams in its assigned slot (AN186).
//! Senders need the slots to expect. Slow resenders need the RF Ready sources to
//! repeat and the slots of their slow receivers. Media couplers need the
//! acknowledgement rules for traffic crossing between media.
//!
//! These tables depend on peer hardware capabilities, project-assigned
//! [acknowledgement slots](zweidraehte_project::ProjectDeviceRf::ack_slots), and the
//! send and receive flags of active group objects. Evaluate the parameters of every
//! device in the domain to resolve those flags. The download engine checks whether
//! the resulting tables fit the target.

use crate::ErrorDetail;
use crate::error::{Error, Result};
use crate::product::{PlacedDevice, ProjectProduct};
use std::collections::{BTreeMap, BTreeSet};
use zweidraehte_download::provider::{RfMultiAcknowledgers, RfMultiCoupling, RfMultiTables};
use zweidraehte_ets_files::runtime::configuration::EffectiveComObject;
use zweidraehte_ets_files::schema::{CouplerCapability, RfCapabilities, RfReception, RfTransmission};
use zweidraehte_project::{AuthoredProject, MembershipRole, NetId, ProjectDevice, ProjectDeviceId};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

// ================================================================================
// The devices of the project's RF domains
// ================================================================================

/// Peer information used to derive RF Multi tables for an RF domain.
#[derive(Debug, Clone)]
struct RfMember {
    address: IndividualAddress,
    /// The domain address of its segment.
    domain: [u8; 6],
    rf: RfCapabilities,
    /// Acknowledgement slot for each address this device receives in RF Multi mode.
    slots: BTreeMap<GroupAddress, u8>,
    /// Group addresses linked to active communication objects.
    linked: BTreeSet<GroupAddress>,
    /// Sending addresses of active objects that can transmit.
    sending: BTreeSet<GroupAddress>,
    /// Group addresses of active objects that can receive.
    receiving: BTreeSet<GroupAddress>,
    slow_resender: bool,
    /// The device is the coupler of its own segment.
    couples_its_segment: bool,
    /// The slot space it shares with others ([`SlotClass`]).
    slot_class: SlotClass,
    /// The nets it has to hold a slot for: those an active object of an RF
    /// Multi device receives on ([`receives_in_a_slot`]).
    owes_slots: BTreeSet<NetId>,
    /// The slots it holds, by net.
    held_slots: BTreeMap<NetId, u8>,
}

/// The devices of every RF domain of a project that have a product at hand,
/// in the order the project declares them.
#[derive(Debug, Clone, Default)]
pub(crate) struct RfDomains {
    members: Vec<(ProjectDeviceId, RfMember)>,
}

impl RfDomains {
    /// Read every active device on an RF segment among `products`.
    ///
    /// Omit devices whose product data is unavailable. The caller loads the products
    /// needed for the selected domains ([`super::product_scope`]).
    ///
    /// The second answer has the devices whose product could not be evaluated. The
    /// tables of their domain would be wrong without them.
    pub(crate) fn of(
        project: &AuthoredProject,
        products: &BTreeMap<ProjectDeviceId, ProjectProduct>,
    ) -> (Self, BTreeMap<ProjectDeviceId, Error>) {
        let mut devices: Vec<_> = project.devices.values().filter(|device| device.is_on_bus()).collect();

        // The order the project declares its devices in: areas, lines and
        // segments as written. Where two senders share an address, the
        // later one decides what a media coupler does with it.
        devices.sort_by_key(|device| device.span.start);

        let mut members = Vec::new();
        let mut unread = BTreeMap::new();
        for device in devices {
            let Some(domain) = project.rf_domain_of(device) else { continue };
            let Some(product) = products.get(&device.id) else { continue };

            let rf = product.product().hardware_rf().unwrap_or_default();
            let member = product
                .active_objects(project, device)
                .and_then(|objects| PlacedDevice::new(project, device).rf_member(domain, rf, &objects));
            match member {
                Ok(member) => members.push((device.id.clone(), member)),
                Err(error) => _ = unread.insert(device.id.clone(), error),
            }
        }

        (Self { members }, unread)
    }

    fn get(&self, id: &ProjectDeviceId) -> Option<&RfMember> {
        self.members.iter().find(|(candidate, _)| candidate == id).map(|(_, member)| member)
    }

    /// The members of the RF domain `domain`, in declaration order.
    fn domain(&self, domain: [u8; 6]) -> impl Iterator<Item = (&ProjectDeviceId, &RfMember)> {
        self.members.iter().filter(move |(_, member)| member.domain == domain).map(|(id, member)| (id, member))
    }
}

impl RfDomains {
    /// Report missing, unused, or conflicting acknowledgement slots for `id`. Each
    /// finding names the affected net. A conflict requires another receiver in the
    /// same slot class on that net.
    ///
    /// None of it stops a load: the device is loaded with the slots the
    /// project holds. `knx-loader allocate-rf-slots` mends the first two;
    /// a shared slot is mended by hand.
    pub(crate) fn slot_findings(&self, id: &ProjectDeviceId) -> Vec<String> {
        let Some(this) = self.get(id) else { return Vec::new() };

        let mut findings = Vec::new();
        for net in this.owes_slots.iter().filter(|net| !this.held_slots.contains_key(*net)) {
            findings.push(format!(
                "device `{id}` holds no acknowledge slot for net `{net}`, which it receives in RF Multi; \
                 `knx-loader allocate-rf-slots` gives it one"
            ));
        }

        for net in this.held_slots.keys().filter(|net| !this.owes_slots.contains(*net)) {
            findings.push(format!(
                "device `{id}` holds an acknowledge slot for net `{net}`, which it does not receive in RF Multi; \
                 `knx-loader allocate-rf-slots` drops it"
            ));
        }

        for (net, slot) in &this.held_slots {
            for (other, _) in self.domain(this.domain).filter(|(other, member)| {
                *other != id && member.slot_class == this.slot_class && member.held_slots.get(net) == Some(slot)
            }) {
                findings.push(format!(
                    "device `{id}` shares acknowledge slot {slot} of net `{net}` with `{other}`, \
                     which receives it the same way"
                ));
            }
        }

        findings
    }
}

/// Whether an active object may send on its address: it transmits, answers
/// a read, reads at start, or its product says it may read.
///
/// Where the product does not say whether the object may read, a device
/// that names no way it sends on RF counts as one that may.
fn may_send(object: &EffectiveComObject, rf: RfCapabilities) -> bool {
    object.communication
        && (object.transmit || object.read || object.read_on_init || object.may_read.unwrap_or(rf.sends.is_none()))
}

/// Whether an active object may receive on its addresses: it takes writes,
/// answers reads, or takes answers.
fn may_receive(object: &EffectiveComObject) -> bool {
    object.communication && (object.write || object.read || object.update)
}

/// Whether a device is an RF Ready device: it neither receives nor sends
/// in RF Multi.
fn ready_only(rf: RfCapabilities) -> bool {
    matches!(rf.receives, None | Some(RfReception::Ready)) && matches!(rf.sends, None | Some(RfTransmission::Ready))
}

/// Whether a device works in RF Multi: it names a capability, and it does
/// not send RF Ready frames only.
fn multi(rf: RfCapabilities) -> bool {
    (rf.receives.is_some() || rf.sends.is_some()) && rf.sends != Some(RfTransmission::Ready)
}

// ================================================================================
// The tables of one device
// ================================================================================

impl RfDomains {
    /// The RF Multi tables of `device`, whose product is `product`.
    ///
    /// Each table has its own condition, and a device that meets none (it
    /// is on no RF segment, or its hardware names no RF capability) is told
    /// nothing.
    pub(crate) fn tables(
        &self,
        project: &AuthoredProject,
        device: &ProjectDevice,
        product: &ProjectProduct,
    ) -> Result<RfMultiTables> {
        let mut tables = RfMultiTables::default();
        let rf = product.product().hardware_rf().unwrap_or_default();

        // What it receives: its own slots, where it receives in RF at all.
        if rf.receives.is_some() {
            for (net, slot) in &device.rf.ack_slots {
                let net = project.nets.get(net).ok_or_else(|| Error::UnknownNet(net.clone()))?;
                tables.receive.insert(net.address, *slot);
            }
        }

        let Some(domain) = project.rf_domain_of(device) else { return Ok(tables) };

        // An inactive device is no member of its domain; loaded on its own,
        // it is told only its own slots.
        let Some(this) = self.get(&device.id) else { return Ok(tables) };

        if rf.sends.is_some() {
            tables.transmit = self.transmit(project, device, domain, this)?;
        }

        if let Some((ready_devices, slowly_repeated)) = self.slow_resender(domain, this) {
            tables.ready_devices = ready_devices;
            tables.slowly_repeated = slowly_repeated;
        }

        let couples_rf = product.product().coupler_capabilities().iter().any(|capability| {
            matches!(
                capability,
                CouplerCapability::RfReady | CouplerCapability::RfMultiFast | CouplerCapability::RfMultiSlow
            )
        });

        if couples_rf {
            let filter = coupled_addresses(project, &device.id)?;
            tables.to_rf = self.passed_to_rf(domain, &filter);
            tables.from_rf = self.taken_from_rf(project, domain, &filter);
        }

        Ok(tables)
    }

    /// Acknowledgement slots the sender should expect for each outgoing group
    /// address.
    ///
    /// Every other device of the domain that holds a slot for one of the
    /// device's sending addresses answers in it, fast or slowly as it
    /// receives. An RF Ready device answers nothing, but an address it is
    /// linked to is sent as an RF Ready frame too. The media coupler above
    /// the device's segment answers in slot 0 for an address it passes, or
    /// takes it as RF Ready frames where it receives only those.
    ///
    /// An address that only RF Ready devices receive has no row.
    fn transmit(
        &self,
        project: &AuthoredProject,
        device: &ProjectDevice,
        domain: [u8; 6],
        this: &RfMember,
    ) -> Result<BTreeMap<GroupAddress, RfMultiAcknowledgers>> {
        let mut rows: BTreeMap<GroupAddress, RfMultiAcknowledgers> = BTreeMap::new();
        let mut ready = BTreeSet::new();

        for (_, other) in self.domain(domain).filter(|(id, _)| **id != device.id) {
            if ready_only(other.rf) {
                ready.extend(other.linked.iter().copied());

                continue;
            }

            for (address, slot) in other.slots.iter().filter(|(address, _)| this.sending.contains(address)) {
                let row = rows.entry(*address).or_default();
                let bit = 1u64 << slot;

                if other.rf.receives == Some(RfReception::Slow) {
                    row.slow |= bit;
                } else {
                    row.fast |= bit;
                }
            }
        }

        if let Some(coupler) =
            device.place.and_then(|at| project.media_coupler_above(at)).filter(|coupler| *coupler != device.id)
        {
            let receives_ready_only =
                self.get(&coupler).is_some_and(|coupler| coupler.rf.receives == Some(RfReception::Ready));
            let passed = coupled_addresses(project, &coupler)?;

            for address in this.sending.intersection(&passed) {
                if receives_ready_only {
                    ready.insert(*address);
                } else {
                    rows.entry(*address).or_default().fast |= 1;
                }
            }
        }

        for (address, row) in &mut rows {
            row.ready = ready.contains(address);
        }

        Ok(rows)
    }

    /// Build the slow-resender table from RF Ready senders and the slow receivers'
    /// acknowledgement slots for each address they use.
    ///
    /// Only hardware that receives fast and sends slowly resends, and only
    /// where the project makes it the resender, or it is a coupler and the
    /// project makes no device of its domain the resender. Nothing is
    /// repeated where no RF Ready sender and slow receiver share an
    /// address.
    fn slow_resender(
        &self,
        domain: [u8; 6],
        this: &RfMember,
    ) -> Option<(BTreeSet<IndividualAddress>, BTreeMap<GroupAddress, u64>)> {
        let hardware =
            this.rf.receives == Some(RfReception::ReadyFast) && this.rf.sends == Some(RfTransmission::ReadyFastSlow);

        let chosen = this.slow_resender
            || (this.couples_its_segment && !self.domain(domain).any(|(_, member)| member.slow_resender));
        if !hardware || !chosen {
            return None;
        }

        // A device without a way it sends counts as no RF Ready sender here.
        let senders: Vec<&RfMember> = self
            .domain(domain)
            .map(|(_, member)| member)
            .filter(|member| member.rf.sends == Some(RfTransmission::Ready) && !member.sending.is_empty())
            .collect();
        let receivers: Vec<&RfMember> = self
            .domain(domain)
            .map(|(_, member)| member)
            .filter(|member| {
                member.rf.sends != Some(RfTransmission::Ready)
                    && member.rf.receives == Some(RfReception::Slow)
                    && !member.receiving.is_empty()
            })
            .collect();

        let sent: BTreeSet<_> = senders.iter().flat_map(|sender| sender.sending.iter().copied()).collect();
        let received: BTreeSet<_> = receivers.iter().flat_map(|receiver| receiver.receiving.iter().copied()).collect();
        let common: BTreeSet<_> = sent.intersection(&received).copied().collect();

        if common.is_empty() {
            return None;
        }

        let ready_devices =
            senders.iter().filter(|sender| !sender.sending.is_disjoint(&common)).map(|sender| sender.address).collect();
        let slowly_repeated = common
            .iter()
            .map(|address| {
                let slots = receivers
                    .iter()
                    .filter_map(|receiver| receiver.slots.get(address))
                    .fold(0u64, |slots, slot| slots | 1 << slot);
                (*address, slots)
            })
            .collect();

        Some((ready_devices, slowly_repeated))
    }

    /// Determine which receivers acknowledge group traffic forwarded onto RF. Record
    /// RF Multi slots and the presence of RF Ready receivers for each forwarded
    /// address.
    ///
    /// A receiver that has no slot for an address still gives it a row,
    /// with nobody in it.
    fn passed_to_rf(
        &self,
        domain: [u8; 6],
        passed: &BTreeSet<GroupAddress>,
    ) -> BTreeMap<GroupAddress, RfMultiAcknowledgers> {
        let mut rows: BTreeMap<GroupAddress, RfMultiAcknowledgers> = BTreeMap::new();

        for (_, receiver) in self.domain(domain) {
            let Some(receives) = receiver.rf.receives else { continue };

            // TODO: the addresses of a device's bus interfaces (its
            // tunnelling interfaces), which the project does not link yet.
            for address in receiver.receiving.intersection(passed) {
                let row = rows.entry(*address).or_default();
                let slot = receiver.slots.get(address);

                match (receives, slot) {
                    (RfReception::Ready, _) => row.ready = true,
                    (RfReception::ReadyFast, Some(slot)) => row.fast |= 1 << slot,
                    (RfReception::Slow, Some(slot)) => row.slow |= 1 << slot,
                    (_, None) => {}
                }
            }
        }

        rows
    }

    /// Determine whether the media coupler should acknowledge a forwarded RF group
    /// address using fast or slow reception.
    ///
    /// It acknowledges fast where an RF Multi receiver of the domain could
    /// have answered the sender fast, and a device beyond the domain
    /// receives instead; slowly where a slow RF Multi receiver could have.
    /// An RF Ready sender expects no acknowledgement. Where several senders
    /// share an address, the last one in the project's order decides.
    fn taken_from_rf(
        &self,
        project: &AuthoredProject,
        domain: [u8; 6],
        passed: &BTreeSet<GroupAddress>,
    ) -> BTreeMap<GroupAddress, RfMultiCoupling> {
        // Whether an RF Multi receiver of the domain receives `address`,
        // one that receives as `receives` where that is given.
        let multi_receiver = |address: &GroupAddress, receives: Option<RfReception>| {
            self.domain(domain).any(|(_, member)| {
                multi(member.rf)
                    && member.receiving.contains(address)
                    && receives.is_none_or(|receives| member.rf.receives == Some(receives))
            })
        };

        // TODO: only objects with the communication flag, as within the
        // domain; the products of devices beyond it are not loaded here, so
        // any device linked to the address counts.
        let beyond = |address: &GroupAddress| {
            let in_domain = |device: &ProjectDevice| project.rf_domain_of(device) == Some(domain);
            let linked = |device: &ProjectDevice| {
                device
                    .objects
                    .values()
                    .flat_map(|object| object.memberships.iter())
                    .any(|membership| project.nets.get(&membership.net).is_some_and(|net| net.address == *address))
            };

            project.devices.values().any(|device| device.is_on_bus() && !in_domain(device) && linked(device))
                || project.external_senders.values().any(|sender| {
                    sender.nets.iter().any(|net| project.nets.get(net).is_some_and(|net| net.address == *address))
                })
        };

        let mut rows = BTreeMap::new();
        for (_, sender) in self.domain(domain) {
            let Some(sends) = sender.rf.sends else { continue };

            for address in sender.sending.intersection(passed) {
                let coupling = match sends {
                    RfTransmission::Ready => RfMultiCoupling::default(),
                    RfTransmission::ReadyFast => RfMultiCoupling {
                        acknowledges_fast: multi_receiver(address, None) || beyond(address),
                        acknowledges_slow: false,
                    },
                    RfTransmission::ReadyFastSlow => RfMultiCoupling {
                        acknowledges_fast: multi_receiver(address, Some(RfReception::ReadyFast)) || beyond(address),
                        acknowledges_slow: multi_receiver(address, Some(RfReception::Slow)),
                    },
                };

                if coupling != RfMultiCoupling::default() {
                    rows.insert(*address, coupling);
                }
            }
        }

        rows
    }
}

impl PlacedDevice<'_> {
    fn rf_member(&self, domain: [u8; 6], rf: RfCapabilities, objects: &[EffectiveComObject]) -> Result<RfMember> {
        let Self { project, device } = *self;

        let address_of =
            |net: &NetId| project.nets.get(net).map(|net| net.address).ok_or_else(|| Error::UnknownNet(net.clone()));

        let mut slots = BTreeMap::new();
        for (net, slot) in &device.rf.ack_slots {
            slots.insert(address_of(net)?, *slot);
        }

        let (mut linked, mut sending, mut receiving) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());

        let mut owes_slots = BTreeSet::new();
        for object in objects {
            // An object the product has active but the project never linked
            // sends and receives on no address.
            let Some(authored) = device.objects.get(&object.number) else { continue };

            let sends = may_send(object, rf);
            let receives = may_receive(object);

            if multi(rf) && receives_in_a_slot(object, rf) {
                owes_slots.extend(authored.memberships.iter().map(|membership| membership.net.clone()));
            }

            for membership in &authored.memberships {
                let address = address_of(&membership.net)?;
                linked.insert(address);

                // An object sends on its sending address only, the primary one.
                if sends && membership.role == MembershipRole::Primary {
                    sending.insert(address);
                }

                if receives {
                    receiving.insert(address);
                }
            }
        }

        let couples_its_segment =
            project.segment_around(device).is_some_and(|segment| segment.router.as_ref() == Some(&device.id));

        Ok(RfMember {
            address: device.address.ok_or_else(|| Error::NoAddress(device.id.clone()))?,
            domain,
            rf,
            slots,
            linked,
            sending,
            receiving,
            slow_resender: device.rf.slow_resender,
            couples_its_segment,
            slot_class: SlotClass::of(rf),
            owes_slots,
            held_slots: device.rf.ack_slots.clone(),
        })
    }
}

/// Collect group addresses forwarded by `coupler`. Return an empty set for a device
/// that does not couple segments.
fn coupled_addresses(project: &AuthoredProject, coupler: &ProjectDeviceId) -> Result<BTreeSet<GroupAddress>> {
    let addresses = project.coupled_addresses(coupler).map_err(|error| {
        Error::InvalidProject(ErrorDetail::new(format!("could not derive what coupler `{coupler}` passes: {error}")))
    })?;

    Ok(addresses.unwrap_or_default())
}

// ================================================================================
// Allocating acknowledge slots
// ================================================================================

/// The slot space a receiver shares with others: receivers of one net in
/// one RF domain number their slots apart by how they receive. A device
/// that sends in RF Multi and receives not at all answers fast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SlotClass {
    Slow,
    Fast,
    Ready,
}

impl SlotClass {
    fn of(rf: RfCapabilities) -> Self {
        match rf.receives {
            Some(RfReception::Slow) => Self::Slow,
            Some(RfReception::ReadyFast) | None => Self::Fast,
            Some(RfReception::Ready) => Self::Ready,
        }
    }
}

/// One device of an RF domain as the allocator sees it.
struct Holder<'a> {
    id: &'a ProjectDeviceId,
    class: SlotClass,
    /// The nets it has to hold a slot for.
    receives: BTreeSet<NetId>,
    slots: BTreeMap<NetId, u8>,
}

/// Allocate acknowledgement slots per net and RF domain. Return the complete slot
/// maps for devices whose assignments change.
///
/// A receiver of a net is an active device whose hardware works in RF
/// Multi and which has an object on the net that may receive: it takes
/// writes, answers reads, takes answers, reads at start, or its product
/// says it may read. A device that receives nothing in RF counts only for
/// reading at start or its product's word.
///
/// Preserve existing assignments where possible because other devices may already
/// have the corresponding tables installed.
///
/// 1. Remove slots for nets the device no longer receives.
/// 2. For fast and slow receivers, fill gaps by moving the highest occupied slot
///    into the gap until numbering is contiguous. RF Ready receivers retain their
///    numbers.
/// 3. In project declaration order, assign each new receiver the lowest unused slot
///    from 1 to 63 for its class and net. Reject a 64th receiver.
///
/// A device that loses or changes a slot, and every device that sends on
/// its net, has to be loaded again.
pub fn allocate_rf_ack_slots(
    project: &AuthoredProject,
    products: &BTreeMap<ProjectDeviceId, ProjectProduct>,
) -> Result<BTreeMap<ProjectDeviceId, BTreeMap<NetId, u8>>> {
    // Every device of a domain counts, so every one needs its product.
    for device in project.devices.values().filter(|device| device.is_on_bus()) {
        if project.rf_domain_of(device).is_some() && !products.contains_key(&device.id) {
            return Err(Error::MissingProduct(device.id.clone()));
        }
    }

    let (members, unread) = RfDomains::of(project, products);
    if let Some(error) = unread.into_values().next() {
        return Err(error);
    }

    let mut domains: BTreeMap<[u8; 6], Vec<Holder<'_>>> = BTreeMap::new();

    for (id, member) in &members.members {
        domains.entry(member.domain).or_default().push(Holder {
            id,
            class: member.slot_class,
            receives: member.owes_slots.clone(),
            slots: member.held_slots.clone(),
        });
    }

    let mut changed = BTreeMap::new();
    for holders in domains.values_mut() {
        // 1. Stale slots go, and the classes of their nets are noted.
        let mut holes = BTreeSet::new();
        for holder in holders.iter_mut() {
            let class = holder.class;
            let receives = &holder.receives;
            holder.slots.retain(|net, _| {
                let kept = receives.contains(net);

                if !kept {
                    holes.insert((net.clone(), class));
                }

                kept
            });
        }

        // 2. The slow and fast receivers of those nets close their holes.
        for (net, class) in holes.into_iter().filter(|(_, class)| *class != SlotClass::Ready) {
            let count =
                holders.iter().filter(|holder| holder.class == class && holder.slots.contains_key(&net)).count();
            let count = u8::try_from(count).expect("a net has at most 63 slots per class");

            while let Some(hole) = (1..=count).find(|slot| {
                !holders.iter().any(|holder| holder.class == class && holder.slots.get(&net) == Some(slot))
            }) {
                let highest = holders
                    .iter_mut()
                    .filter(|holder| holder.class == class)
                    .filter_map(|holder| holder.slots.get_mut(&net))
                    .max_by_key(|slot| **slot)
                    .expect("a hole below the count leaves a holder above it");
                *highest = hole;
            }
        }

        // 3. Receivers without a slot get the lowest free one.
        for index in 0..holders.len() {
            let missing: Vec<NetId> = holders[index]
                .receives
                .iter()
                .filter(|net| !holders[index].slots.contains_key(*net))
                .cloned()
                .collect();

            for net in missing {
                let class = holders[index].class;
                let taken: BTreeSet<u8> = holders
                    .iter()
                    .filter(|holder| holder.class == class)
                    .filter_map(|holder| holder.slots.get(&net).copied())
                    .collect();
                let slot = (1..=63).find(|slot| !taken.contains(slot)).ok_or_else(|| {
                    Error::InvalidProject(ErrorDetail::new(format!(
                        "net `{net}` has 63 RF Multi receivers of one kind in the RF domain of `{}` already",
                        holders[index].id
                    )))
                })?;
                holders[index].slots.insert(net, slot);
            }
        }

        for holder in holders.iter() {
            if project.devices[holder.id].rf.ack_slots != holder.slots {
                changed.insert(holder.id.clone(), holder.slots.clone());
            }
        }
    }

    Ok(changed)
}

/// `project`'s source with the acknowledge slots allocated
/// ([`allocate_rf_ack_slots`]), or `None` where no slot changes.
///
/// For an editor that saves a device: it loads the products of the RF
/// domains' devices from the project's package store itself.
pub fn allocate_rf_ack_slots_in_source(project: &AuthoredProject) -> Result<Option<String>> {
    let ids: Vec<_> = project
        .devices
        .values()
        .filter(|device| device.is_on_bus() && project.rf_domain_of(device).is_some())
        .map(|device| device.id.clone())
        .collect();

    if ids.is_empty() {
        return Ok(None);
    }

    let products = super::product::ProductCache::default().load(project, &ids, |_, _, _| {})?;

    let changed = allocate_rf_ack_slots(project, &products)?;
    if changed.is_empty() {
        return Ok(None);
    }

    let source = project
        .render_rf_ack_slots_update(&changed)
        .map_err(|error| Error::InvalidProject(ErrorDetail::new(error.to_string())))?;

    Ok(Some(source))
}

/// Whether an object of an RF Multi device has to hold an acknowledge slot
/// for its nets.
fn receives_in_a_slot(object: &EffectiveComObject, rf: RfCapabilities) -> bool {
    let may_read = object.may_read == Some(true);
    let receives_nothing = rf.receives.is_none() && rf.sends.is_some();
    object.communication
        && if receives_nothing {
            object.read_on_init || may_read
        } else {
            object.read_on_init || object.read || object.write || object.update || may_read
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_ets_files::product::ApplicationProgramRelation;
    use zweidraehte_ets_files::product::SelectedProduct;
    use zweidraehte_ets_files::product::fixtures::SYSTEM7_MTXML;
    use zweidraehte_ets_files::schema::{HardwareApplicationProgram2, HardwareApplicationProgramPairing};

    /// The System 7 switch as hardware with the RF capabilities `rf` and
    /// the coupler capabilities `coupler`. Its one object receives, or with
    /// `sends` only transmits.
    fn product(rf: RfCapabilities, coupler: &[CouplerCapability], sends: bool) -> ProjectProduct {
        let mut xml = SYSTEM7_MTXML.replace("http://knx.org/xml/project/20", "http://knx.org/xml/project/23");

        if sends {
            xml = xml
                .replace(r#"WriteFlag="Enabled""#, r#"WriteFlag="Disabled""#)
                .replace(r#"UpdateFlag="Enabled""#, r#"UpdateFlag="Disabled""#)
                .replace(r#"TransmitFlag="Disabled""#, r#"TransmitFlag="Enabled""#);
        }

        let document = zweidraehte_ets_files::runtime::parser::parse_application_program(&xml).expect("product parses");

        let relation = ApplicationProgramRelation {
            catalog_item_id: None,
            product_id: None,
            hardware: HardwareApplicationProgramPairing {
                hardware_id: "M-00FA_H-1".into(),
                hardware2program_id: "M-00FA_H-1_HP-1".into(),
                application_program_id: "M-00FA_A-0306-02-0000".into(),
                application_program_2: HardwareApplicationProgram2::Absent,
                has_individual_address: true,
                is_power_line_repeater: false,
                is_rf_retransmitter: false,
                is_ip_enabled: false,
                rf,
                coupler_capabilities: coupler.to_vec(),
                factory_image: None,
            },
        };
        ProjectProduct::new(SelectedProduct::from_document(document, Some(relation), None).expect("product selection"))
    }

    fn rf(receives: Option<RfReception>, sends: Option<RfTransmission>) -> RfCapabilities {
        let multi_program = receives.is_some_and(|receives| receives != RfReception::Ready)
            || sends.is_some_and(|sends| sends != RfTransmission::Ready);

        RfCapabilities { receives, sends, multi_program, coupler: false }
    }

    /// An RF line 1.1 behind its media coupler 1.1.0, with a sender that
    /// receives fast and sends slowly too, a fast and a slow receiver, an
    /// RF Ready sender, and a twisted-pair device on line 1.2 beyond the
    /// coupler. All of them are linked to `light`.
    fn domain() -> (AuthoredProject, BTreeMap<ProjectDeviceId, ProjectProduct>) {
        let device = |id: &str, address: &str, extra: &str| {
            format!(
                "device {id} {{ product package:\"sha256:{zero}\" catalog_item \"switch\" address {address} {extra} object 1 {{ on light }} }}\n",
                zero = "0".repeat(64)
            )
        };
        let source = [
            "ga light = 1/0/1\nnet light : 1.001 { security plain }\n".to_owned(),
            "area 1 house {\n".into(),
            "line 1 garden { medium rf domain \"00:FA:12:34:56:78\"\n".into(),
            "device coupler { product package:\"sha256:".to_owned()
                + &"0".repeat(64)
                + "\" catalog_item \"switch\" address 1.1.0 routing filter }\n",
            device("sender", "1.1.1", ""),
            device("fast", "1.1.2", "rf_ack_slots { light 1 }"),
            device("slow", "1.1.3", "rf_ack_slots { light 2 }"),
            device("ready", "1.1.4", ""),
            "}\n".into(),
            format!("line 2 house {{ medium tp1 {} }}\n", device("wall", "1.2.1", "")),
            "}\n".into(),
        ]
        .concat();
        let project = AuthoredProject::parse(source).expect("the domain parses");

        let multi = rf(Some(RfReception::ReadyFast), Some(RfTransmission::ReadyFastSlow));
        let products = [
            ("coupler", product(multi, &[CouplerCapability::RfMultiFast, CouplerCapability::RfMultiSlow], false)),
            ("sender", product(multi, &[], true)),
            ("fast", product(rf(Some(RfReception::ReadyFast), None), &[], false)),
            ("slow", product(rf(Some(RfReception::Slow), None), &[], false)),
            ("ready", product(rf(Some(RfReception::Ready), Some(RfTransmission::Ready)), &[], true)),
            ("wall", product(RfCapabilities::default(), &[], false)),
        ]
        .into_iter()
        .map(|(id, product)| (ProjectDeviceId::new(id).expect("literal is an identifier"), product))
        .collect();
        (project, products)
    }

    fn every_device(project: &AuthoredProject, products: &BTreeMap<ProjectDeviceId, ProjectProduct>) -> RfDomains {
        let (domains, unread) = RfDomains::of(project, products);
        assert!(unread.is_empty(), "{unread:?}");

        domains
    }

    fn tables(id: &str) -> RfMultiTables {
        let (project, products) = domain();
        let id = ProjectDeviceId::new(id).expect("literal is an identifier");
        let domains = every_device(&project, &products);
        domains.tables(&project, &project.devices[&id], &products[&id]).expect("the tables build")
    }

    const LIGHT: GroupAddress = GroupAddress::from_three_level(1, 0, 1);

    #[test]
    fn a_sender_waits_for_every_slot_of_its_address_and_the_couplers() {
        let tables = tables("sender");
        let light = LIGHT;

        // The fast receiver in slot 1, the coupler in slot 0; the slow
        // receiver in slot 2; and an RF Ready device is linked to it.
        assert_eq!(
            tables.transmit,
            BTreeMap::from([(light, RfMultiAcknowledgers { ready: true, fast: 0b11, slow: 0b100 })])
        );

        // It holds no slot and resends nothing.
        assert!(tables.receive.is_empty());
        assert!(tables.ready_devices.is_empty());
    }

    #[test]
    fn a_receiver_acknowledges_in_its_own_slot() {
        assert_eq!(tables("slow").receive, BTreeMap::from([(LIGHT, 2)]));

        // It sends nothing in RF.
        assert!(tables("slow").transmit.is_empty());
    }

    #[test]
    fn the_coupler_resends_for_slow_receivers_and_acknowledges_what_it_passes() {
        let tables = tables("coupler");
        let light = LIGHT;

        // No device is the slow resender, so the coupler is: it repeats
        // the RF Ready sender's telegrams for the slow receiver's slot.
        assert_eq!(tables.ready_devices, BTreeSet::from([IndividualAddress::new(1, 1, 4)]));
        assert_eq!(tables.slowly_repeated, BTreeMap::from([(light, 0b100)]));

        // What it passes on to RF, the two RF Multi receivers acknowledge.
        assert_eq!(
            tables.to_rf,
            BTreeMap::from([(light, RfMultiAcknowledgers { ready: false, fast: 0b10, slow: 0b100 })])
        );

        // What it takes from the RF Multi sender, it acknowledges both
        // ways; the RF Ready sender expects nothing.
        assert_eq!(
            tables.from_rf,
            BTreeMap::from([(light, RfMultiCoupling { acknowledges_fast: true, acknowledges_slow: true })])
        );
    }

    #[test]
    fn a_device_off_rf_is_told_nothing() {
        assert_eq!(tables("wall"), RfMultiTables::default());
    }

    #[test]
    fn a_selected_device_brings_its_domain_into_the_product_scope() {
        use crate::{BatchSelection, ProjectTask};
        use zweidraehte_download::DownloadOptions;

        let (project, _) = domain();
        let id = |id: &str| ProjectDeviceId::new(id).expect("literal is an identifier");
        let scope = |task| crate::product_scope(&project, &[id("fast")], BatchSelection::Selected, task);

        // Its image is read off the whole domain, but not off the line
        // beyond the coupler.
        assert_eq!(
            scope(ProjectTask::Load(DownloadOptions::APPLICATION)),
            ["coupler", "fast", "ready", "sender", "slow"].map(id).into()
        );

        // Without the application it needs nobody else.
        assert_eq!(scope(ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS)), [id("fast")].into());
    }

    #[test]
    fn slots_go_with_their_nets_close_their_holes_and_new_receivers_take_the_lowest_free() {
        let device = |id: &str, address: &str, net: &str, slots: &str| {
            format!(
                "device {id} {{ product package:\"sha256:{zero}\" catalog_item \"switch\" address {address} {slots} object 1 {{ on {net} }} }}\n",
                zero = "0".repeat(64)
            )
        };
        let source = [
            "ga light = 1/0/1\nnet light : 1.001 { security plain }\n".to_owned(),
            "ga dim = 1/0/2\nnet dim : 1.001 { security plain }\n".into(),
            "area 1 house { line 1 garden { medium rf domain \"00:FA:12:34:56:78\"\n".into(),
            // `light`'s fast receivers hold 3 and 1: left as they are, as
            // nothing of `light` went.
            device("a", "1.1.1", "light", "rf_ack_slots { light 3 }"),
            // `b` no longer receives `dim`: its slot 1 goes, and `c`,
            // the highest holder, takes the hole.
            device("b", "1.1.2", "light", "rf_ack_slots { light 1 dim 1 }"),
            device("c", "1.1.3", "dim", "rf_ack_slots { dim 2 }"),
            // A new fast receiver gets the lowest free number of its class,
            device("d", "1.1.4", "light", ""),
            // and a slow one the lowest of its own.
            device("e", "1.1.5", "light", ""),
            // An RF Ready device holds no slot.
            device("f", "1.1.6", "light", ""),
            "} }\n".into(),
        ]
        .concat();
        let project = AuthoredProject::parse(source).expect("the domain parses");

        let fast = rf(Some(RfReception::ReadyFast), None);
        let products = [
            ("a", fast),
            ("b", fast),
            ("c", fast),
            ("d", fast),
            ("e", rf(Some(RfReception::Slow), None)),
            ("f", rf(Some(RfReception::Ready), Some(RfTransmission::Ready))),
        ]
        .into_iter()
        .map(|(id, rf)| (ProjectDeviceId::new(id).expect("literal is an identifier"), product(rf, &[], false)))
        .collect();

        let changed = allocate_rf_ack_slots(&project, &products).expect("the slots allocate");
        let slots = |entries: &[(&str, u8)]| {
            entries
                .iter()
                .map(|(net, slot)| (NetId::new(*net).expect("literal is an identifier"), *slot))
                .collect::<BTreeMap<_, _>>()
        };
        let id = |id: &str| ProjectDeviceId::new(id).expect("literal is an identifier");

        assert_eq!(
            changed,
            BTreeMap::from([
                (id("b"), slots(&[("light", 1)])),
                (id("c"), slots(&[("dim", 1)])),
                (id("d"), slots(&[("light", 2)])),
                (id("e"), slots(&[("light", 1)])),
            ])
        );
    }

    #[test]
    fn a_plan_names_missing_stale_and_shared_slots() {
        let device = |id: &str, address: &str, slots: &str| {
            format!(
                "device {id} {{ product package:\"sha256:{zero}\" catalog_item \"switch\" address {address} {slots} object 1 {{ on light }} }}\n",
                zero = "0".repeat(64)
            )
        };
        let source = [
            "ga light = 1/0/1\nnet light : 1.001 { security plain }\n".to_owned(),
            "ga dim = 1/0/2\nnet dim : 1.001 { security plain }\n".into(),
            "area 1 house { line 1 garden { medium rf domain \"00:FA:12:34:56:78\"\n".into(),
            device("x", "1.1.1", "rf_ack_slots { light 1 }"),
            device("y", "1.1.2", "rf_ack_slots { light 1 }"),
            device("z", "1.1.3", "rf_ack_slots { dim 1 }"),
            "} }\n".into(),
        ]
        .concat();
        let project = AuthoredProject::parse(source).expect("the domain parses");

        let fast = product(rf(Some(RfReception::ReadyFast), None), &[], false);
        let products = ["x", "y", "z"]
            .map(|id| (ProjectDeviceId::new(id).expect("literal is an identifier"), fast.clone()))
            .into_iter()
            .collect();
        let domains = every_device(&project, &products);
        let findings = |id: &str| domains.slot_findings(&ProjectDeviceId::new(id).expect("literal is an identifier"));

        assert_eq!(findings("x"), [
            "device `x` shares acknowledge slot 1 of net `light` with `y`, which receives it the same way"
        ]);

        let z = findings("z");
        assert_eq!(z.len(), 2, "{z:?}");
        assert!(
            z[0].contains("no acknowledge slot for net `light`")
                && z[1].contains("slot for net `dim`, which it does not")
        );
    }
}
