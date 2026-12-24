//! Edits of nets as such, apart from the devices on them.
//!
//! A net is two declarations, `ga` for its address and `net` for the rest,
//! which are added and removed together. Objects, senders and keys refer to
//! a net by its identifier, so a net keeps them when its address changes.

use std::collections::{BTreeMap, BTreeSet};

use super::AuthoredProject;
use super::attributes::{AttributeEdit, Written, insert_after};
use super::parser::spell_dpt;
use super::render::{DraftNet, RenderError, appended, policy_name, render_ack_slots, render_nets};
use super::render_topology::{apply, insert_before_declaration, removals};
use crate::model::AttributeKeyword;
use crate::{
    GroupRange, InactiveObject, MembershipRole, NetId, NetSecurityPolicy, ObjectFlagOverrides, ObjectTexts,
    ProjectDeviceId, SourceSpan,
};

impl AuthoredProject {
    /// Add nets with nothing on them.
    pub fn render_nets_add(&self, drafts: &[DraftNet]) -> Result<String, RenderError> {
        let (mut ids, mut addresses) = (BTreeSet::new(), BTreeSet::new());

        for draft in drafts {
            if self.nets.contains_key(&draft.id) || !ids.insert(&draft.id) {
                return Err(RenderError::Duplicate(format!("net `{}`", draft.id)));
            }

            self.check_net_draft(draft)?;
            if !addresses.insert(draft.address) {
                return Err(RenderError::GroupAddressInUse(draft.address));
            }
        }

        Ok(apply(&self.source, added_nets(self, drafts)))
    }

    /// Change everything but the identifier of the net `draft` names.
    ///
    /// The devices on a net are loaded with its address, so their
    /// programming is out of date once it changes.
    pub fn render_net_update(&self, draft: &DraftNet) -> Result<String, RenderError> {
        let net = self.nets.get(&draft.id).ok_or_else(|| RenderError::UnknownNet(draft.id.clone()))?;
        self.check_net_draft(draft)?;

        let written = |labels, central, unfiltered| {
            Written::default()
                .net_labels(labels)
                .switch(AttributeKeyword::Central, central)
                .switch(AttributeKeyword::Unfiltered, unfiltered)
        };
        let mut replacements = AttributeEdit::new(
            net.span,
            &net.attributes,
            written(&net.labels, net.central, net.unfiltered),
            written(&draft.labels, draft.central, draft.unfiltered),
        )
        .replacements(&self.source, &self.child_prefix(net.span));

        if net.address != draft.address {
            replacements.push((net.address_span, draft.address.to_string()));
        }

        if net.security != draft.security {
            replacements.push((net.security_span, policy_name(draft.security).to_owned()));
        }

        if net.dpt != draft.dpt {
            let after_id = SourceSpan { start: net.id_span.end, end: net.id_span.end };

            replacements.push(match (net.dpt_span, &draft.dpt) {
                (Some(span), Some(dpt)) => (span, dpt.clone()),
                (None, Some(dpt)) => (after_id, format!(" : {dpt}")),
                // The colon goes with the DPT.
                (Some(span), None) => (SourceSpan { end: span.end, ..after_id }, String::new()),
                (None, None) => unreachable!("the DPT is to change"),
            });
        }

        Ok(apply(&self.source, replacements))
    }

    /// Give `nets` another security policy, and leave the rest of them alone.
    pub fn render_nets_security_update(
        &self,
        nets: &BTreeSet<NetId>,
        security: NetSecurityPolicy,
    ) -> Result<String, RenderError> {
        let replacements = nets
            .iter()
            .map(|id| {
                let net = self.nets.get(id).ok_or_else(|| RenderError::UnknownNet(id.clone()))?;

                Ok((net.security_span, policy_name(security).to_owned()))
            })
            .collect::<Result<_, RenderError>>()?;

        Ok(apply(&self.source, replacements))
    }

    /// Delete `nets` together with the links of every object to them.
    ///
    /// An object that loses the net it sends to sends to the next one it is
    /// linked with, and one that is left with nothing to say is deleted as
    /// well. A net an external sender uses stays: what an unmanaged device
    /// sends is not the project's to decide. The keys of the nets are the
    /// store's business, not the source's.
    pub fn render_net_remove(&self, nets: &BTreeSet<NetId>) -> Result<String, RenderError> {
        Ok(apply(&self.source, self.net_removal(nets, [])?))
    }

    /// Delete a main or middle group: its name, those of the groups in it,
    /// and the nets in it as [`Self::render_net_remove`] does.
    pub fn render_group_range_remove(&self, range: GroupRange) -> Result<String, RenderError> {
        let within = |main: u8, middle: Option<u8>| {
            main == range.main() && (range.middle().is_none() || middle == range.middle())
        };

        let names = self
            .group_ranges
            .iter()
            .filter(|(named, _)| within(named.main(), named.middle()))
            .map(|(_, name)| name.span);
        let nets = self
            .nets
            .values()
            .filter(|net| within(net.address.main_group(), Some(net.address.middle_group())))
            .map(|net| net.id.clone())
            .collect();

        Ok(apply(&self.source, self.net_removal(&nets, names)?))
    }

    /// Take the links to `nets` away from one object. It then sends to the
    /// next net it is linked with, and is deleted once it has nothing to say,
    /// as with [`Self::render_net_remove`].
    ///
    /// The acknowledge slots of the device are allocated anew when the
    /// project is saved.
    pub fn render_object_unlink(
        &self,
        device: &ProjectDeviceId,
        object: u16,
        nets: &BTreeSet<NetId>,
    ) -> Result<String, RenderError> {
        let device = self.devices.get(device).ok_or_else(|| RenderError::UnknownDevice(device.clone()))?;
        let (mut declarations, mut replacements) = (Vec::new(), Vec::new());

        if let Some(object) = device.objects.get(&object) {
            unlink(&object.clone().into(), nets, &mut declarations, &mut replacements);
        }
        replacements.extend(removals(&self.source, declarations));

        Ok(apply(&self.source, replacements))
    }

    /// The edits that delete `nets` and their links, and the declarations at
    /// `others` with them.
    fn net_removal(
        &self,
        nets: &BTreeSet<NetId>,
        others: impl IntoIterator<Item = SourceSpan>,
    ) -> Result<Vec<(SourceSpan, String)>, RenderError> {
        let mut declarations: Vec<SourceSpan> = others.into_iter().collect();
        let mut replacements = Vec::new();

        for id in nets {
            let net = self.nets.get(id).ok_or_else(|| RenderError::UnknownNet(id.clone()))?;
            if self.external_senders.values().any(|sender| sender.nets.contains(id)) {
                return Err(RenderError::NetInUse(id.clone()));
            }

            declarations.extend([net.address_decl_span, net.span]);
        }

        for device in self.devices.values() {
            for object in device.objects.values() {
                unlink(&object.clone().into(), nets, &mut declarations, &mut replacements);
            }
            for object in device.inactive_objects.values() {
                unlink(object, nets, &mut declarations, &mut replacements);
            }
        }
        for function in self.functions.values() {
            let points = function.points.iter().zip(&function.point_spans);
            declarations.extend(points.filter(|(point, _)| nets.contains(&point.net)).map(|(_, span)| *span));
        }

        for device in self.devices.values() {
            let used = device.interface_net_spans.iter().filter(|(net, _)| nets.contains(net));
            declarations.extend(used.map(|(_, span)| *span));

            let slots = &device.rf.ack_slots;
            let Some(span) = device.rf.ack_slots_span.filter(|_| slots.keys().any(|net| nets.contains(net))) else {
                continue;
            };

            let kept: BTreeMap<_, _> =
                slots.iter().filter(|(net, _)| !nets.contains(*net)).map(|(net, slot)| (net.clone(), *slot)).collect();
            if kept.is_empty() {
                declarations.push(span);
            } else {
                replacements.push((span, render_ack_slots(&kept)));
            }
        }

        replacements.extend(removals(&self.source, declarations));

        Ok(replacements)
    }

    fn check_net_draft(&self, draft: &DraftNet) -> Result<(), RenderError> {
        if self.nets.values().any(|net| net.address == draft.address && net.id != draft.id) {
            return Err(RenderError::GroupAddressInUse(draft.address));
        }

        match &draft.dpt {
            Some(dpt) if !is_dpt(dpt) => Err(RenderError::InvalidDpt(dpt.clone())),
            _ => Ok(()),
        }
    }
}

/// Collect what goes and what changes when `object` leaves `nets`.
fn unlink(
    object: &InactiveObject,
    nets: &BTreeSet<NetId>,
    declarations: &mut Vec<SourceSpan>,
    replacements: &mut Vec<(SourceSpan, String)>,
) {
    let (gone, kept): (Vec<_>, Vec<_>) =
        object.memberships.iter().partition(|membership| nets.contains(&membership.net));

    if gone.is_empty() {
        return;
    }

    let says_more = object.flags != ObjectFlagOverrides::default() || object.texts != ObjectTexts::default();
    if kept.is_empty() && !says_more {
        declarations.push(object.span);
        return;
    }

    declarations.extend(gone.iter().map(|membership| membership.span));

    let lost_sending = gone.iter().any(|membership| membership.role == MembershipRole::Primary);
    if let Some(next) = kept.first().filter(|_| lost_sending) {
        replacements.push((next.span, format!("on {}", next.net)));
    }
}

/// Whether the project language can say `dpt`, in the spelling the parser
/// gives back.
fn is_dpt(dpt: &str) -> bool {
    let numbers = match dpt.split_once('.') {
        Some((main, sub)) => main.parse().ok().zip(sub.parse().ok().map(Some)),
        None => dpt.parse().ok().map(|main| (main, None)),
    };

    numbers.is_some_and(|(main, sub)| spell_dpt(main, sub) == dpt)
}

/// A net's `net` declaration on one line.
pub(super) fn net_declaration(net: &DraftNet) -> String {
    let dpt = net.dpt.as_ref().map_or_else(String::new, |dpt| format!(" : {dpt}"));
    let written = Written::default()
        .net_labels(&net.labels)
        .switch(AttributeKeyword::Central, net.central)
        .switch(AttributeKeyword::Unfiltered, net.unfiltered);
    let attributes: String = written.declarations().iter().map(|declaration| format!("{declaration} ")).collect();

    format!("net {}{dpt} {{ {attributes}security {} }}", net.id, policy_name(net.security))
}

/// The insertions which add those of `nets` the project does not have:
/// behind the addresses and the nets it has, or as a block ahead of its
/// building and topology where it has none.
pub(super) fn added_nets<'a>(
    project: &AuthoredProject,
    nets: impl IntoIterator<Item = &'a DraftNet>,
) -> Vec<(SourceSpan, String)> {
    let new: Vec<_> = nets.into_iter().filter(|net| !project.nets.contains_key(&net.id)).collect();
    if new.is_empty() {
        return Vec::new();
    }

    let last = |spans: &mut dyn Iterator<Item = SourceSpan>| spans.max_by_key(|span| span.end);
    let last_address = last(&mut project.nets.values().map(|net| net.address_decl_span));
    let last_net = last(&mut project.nets.values().map(|net| net.span));

    if let (Some(last_address), Some(last_net)) = (last_address, last_net) {
        let addresses: Vec<_> = new.iter().map(|net| format!("ga {} = {}", net.id, net.address)).collect();
        let declarations: Vec<_> = new.iter().map(|net| net_declaration(net)).collect();

        return vec![
            insert_after(&project.source, last_address, &addresses),
            insert_after(&project.source, last_net, &declarations),
        ];
    }

    let mut block = String::new();
    render_nets(&mut block, new);

    let containers = project.spaces.values().map(|space| space.span).chain(project.areas.iter().map(|area| area.span));
    let (at, text) = match containers.min_by_key(|span| span.start) {
        Some(first) => insert_before_declaration(&project.source, first, &block),
        None => appended(&project.source, &block),
    };

    vec![(SourceSpan { start: at, end: at }, text)]
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use zweidraehte_proto::address::GroupAddress;

    use super::*;
    use crate::{Labels, NetSecurityPolicy};

    const LIGHTS: &str = "\
ga hall = 1/0/1
ga porch = 1/0/2 # north side

net hall : 1.001 {
    security automatic
}
net porch { security plain } # no DPT known

area 1 house {
    line 1 main {
        medium tp1
        device switch {
            product package:\"sha256:1111111111111111111111111111111111111111111111111111111111111111\"
            catalog_item \"M-00FA_H-1_P-1_CI-1\"
            address 1.1.10
            object 1 { on hall }
        }
    }
}
";

    fn parsed(source: impl Into<String>) -> AuthoredProject {
        let source = source.into();
        AuthoredProject::parse(source.clone()).unwrap_or_else(|error| panic!("{error}\n{source}"))
    }

    fn net(id: &str, address: GroupAddress, dpt: Option<&str>) -> DraftNet {
        DraftNet {
            id: id.parse().expect("test identifier"),
            labels: Labels::default(),
            address,
            dpt: dpt.map(str::to_owned),
            central: false,
            unfiltered: false,
            security: NetSecurityPolicy::Automatic,
        }
    }

    fn address(sub: u8) -> GroupAddress {
        GroupAddress::from_three_level(1, 0, sub)
    }

    #[test]
    fn a_net_without_a_dpt_parses() {
        let project = parsed(LIGHTS);
        assert_eq!(project.nets["porch"].dpt, None);
        assert_eq!(project.nets["hall"].dpt.as_deref(), Some("1.001"));
    }

    #[test]
    fn a_net_is_added_behind_the_others() {
        let mut draft = net("attic", address(3), None);
        draft.labels.name = Some("Dachboden".into());

        let source = parsed(LIGHTS).render_nets_add(from_ref(&draft)).expect("net is added");
        assert!(source.contains("ga porch = 1/0/2 # north side\nga attic = 1/0/3\n\nnet hall"), "{source}");
        assert!(
            source.contains("# no DPT known\nnet attic { name \"Dachboden\" security automatic }\n\narea 1"),
            "{source}"
        );
        assert_eq!(parsed(source).nets["attic"].labels, draft.labels);
    }

    #[test]
    fn several_nets_are_added_in_their_order() {
        let drafts = [net("attic", address(4), None), net("cellar", address(3), None)];
        let source = parsed(LIGHTS).render_nets_add(&drafts).expect("nets are added");
        assert!(source.contains("ga attic = 1/0/4\nga cellar = 1/0/3\n\nnet hall"), "{source}");
        assert_eq!(parsed(source).nets.len(), 4);

        let twice = [net("attic", address(3), None), net("attic", address(4), None)];
        assert!(matches!(parsed(LIGHTS).render_nets_add(&twice), Err(RenderError::Duplicate(_))));
        let same = [net("attic", address(3), None), net("cellar", address(3), None)];
        assert!(matches!(parsed(LIGHTS).render_nets_add(&same), Err(RenderError::GroupAddressInUse(_))));
    }

    #[test]
    fn a_first_net_goes_ahead_of_the_building() {
        let draft = net("attic", address(3), Some("1.001"));
        let expected = "ga attic = 1/0/3\n\nnet attic : 1.001 { security automatic }\n\n";

        for source in ["space room hall {}\n\narea 1 a {}\n", "area 1 a {}\n", ""] {
            assert_eq!(
                parsed(source).render_nets_add(from_ref(&draft)).expect("net is added"),
                format!("{expected}{source}")
            );
        }
    }

    /// Declarations may stand in any order, on one line, and the last line
    /// may lack its line break.
    #[test]
    fn a_net_is_added_whatever_the_layout() {
        let draft = net("attic", address(3), Some("1.001"));

        for source in [
            "area 1 a {}\nga hall = 1/0/1\nnet hall { security plain }",
            "ga hall = 1/0/1 net hall { security plain } area 1 a {\n}\n",
            "net hall { security plain } ga hall = 1/0/1",
        ] {
            let project = parsed(parsed(source).render_nets_add(from_ref(&draft)).expect("net is added"));
            assert_eq!(project.nets.len(), 2);
            assert_eq!(project.nets["attic"].address, address(3));
        }
    }

    #[test]
    fn a_net_changes_in_place() {
        let project = parsed(LIGHTS);

        let mut draft = net("hall", address(9), None);
        draft.security = NetSecurityPolicy::Plain;
        draft.labels.description = Some("Ceiling".into());
        let source = project.render_net_update(&draft).expect("net changes");
        assert_eq!(
            source,
            LIGHTS.replace("1/0/1", "1/0/9").replace(
                "net hall : 1.001 {\n    security automatic",
                "net hall {\n    description \"Ceiling\"\n    security plain"
            )
        );

        let porch = DraftNet { security: NetSecurityPolicy::Plain, ..net("porch", address(2), Some("5.001")) };
        let source = project.render_net_update(&porch).expect("net changes");
        assert_eq!(source, LIGHTS.replace("net porch {", "net porch : 5.001 {"));
    }

    fn ids<const COUNT: usize>(names: [&str; COUNT]) -> BTreeSet<NetId> {
        names.into_iter().map(|name| name.parse().expect("test identifier")).collect()
    }

    /// Three nets, and a device with every way to be linked with them.
    const LINKED: &str = "\
group_range 1 \"Lights\"
group_range 1/0 \"Switching\"
group_range 2 \"Blinds\"

ga hall = 1/0/1
ga porch = 1/0/2
ga blind = 2/0/1

net hall { security automatic }
# the lamp outside
net porch { security automatic }
net blind { security automatic }

area 1 house {
    line 1 main {
        medium tp1
        device switch {
            product package:\"sha256:1111111111111111111111111111111111111111111111111111111111111111\"
            catalog_item \"M-00FA_H-1_P-1_CI-1\"
            address 1.1.10
            rf_ack_slots { hall 1 porch 2 }

            object 1 {
                on hall
                also on porch
                also on blind
            }

            object 2 {
                on hall
            }

            object 3 { on hall flags { read true } }
        }
    }
}
";

    #[test]
    fn a_net_goes_with_its_links() {
        let project = parsed(LINKED);
        let source = project.render_net_remove(&ids(["hall"])).expect("the net is there");

        let expected = LINKED
            .replace("ga hall = 1/0/1\n", "")
            .replace("net hall { security automatic }\n", "")
            .replace("hall 1 porch 2", "porch 2")
            .replace("                on hall\n                also on porch\n", "                on porch\n")
            .replace("\n            object 2 {\n                on hall\n            }\n", "")
            .replace("{ on hall flags", "{ flags");
        assert_eq!(source, expected);

        let project = parsed(source);
        let objects = &project.devices["switch"].objects;
        assert_eq!(objects.keys().copied().collect::<Vec<_>>(), [1, 3]);
        assert_eq!(objects[&1].memberships[0].role, MembershipRole::Primary);
        assert_eq!(objects[&1].memberships[1].role, MembershipRole::Additional);
        assert_eq!(objects[&3].flags.read, Some(true));
    }

    #[test]
    fn a_hidden_object_loses_its_link_with_the_net() {
        let hidden = |links: &str| {
            let object = format!("            inactive object \"O-9_R-1\" {{ name \"Later\"{links} }}\n");
            LINKED.replace("            object 3 {", &format!("{object}            object 3 {{"))
        };
        let project = parsed(hidden(" on hall"));
        assert_eq!(project.devices["switch"].all_memberships().count(), 6);

        let project = parsed(project.render_net_remove(&ids(["hall"])).expect("the net is there"));
        let object = &project.devices["switch"].inactive_objects["O-9_R-1"];
        assert_eq!((object.memberships.len(), object.texts.name.as_deref()), (0, Some("Later")));
        assert!(!project.source().contains("hall"), "nothing names the net any more");
    }

    #[test]
    fn one_object_is_unlinked_and_the_net_stays() {
        let project = parsed(LINKED);
        let switch = "switch".parse().expect("test identifier");
        let unlink = |object, nets| project.render_object_unlink(&switch, object, &nets).expect("the device is there");

        let source = unlink(1, ids(["hall"]));
        assert_eq!(
            source,
            LINKED.replace("                on hall\n                also on porch\n", "                on porch\n")
        );

        let after = parsed(unlink(2, ids(["hall"])));
        assert_eq!(after.devices["switch"].objects.keys().copied().collect::<Vec<_>>(), [1, 3]);
        assert_eq!(after.nets.len(), 3);

        assert_eq!(unlink(2, ids(["porch"])), LINKED, "it was not linked with that");
        assert_eq!(unlink(9, ids(["hall"])), LINKED);
    }

    #[test]
    fn a_group_goes_with_everything_in_it() {
        let project = parsed(LINKED);
        let lights = GroupRange::new(1, None).expect("a valid range");
        let after = parsed(project.render_group_range_remove(lights).expect("nothing stands in the way"));

        assert!(after.source().starts_with("group_range 2 \"Blinds\"\n\nga blind = 2/0/1\n\nnet blind {"));
        assert!(!after.source().contains("lamp outside"));
        assert_eq!(after.nets.keys().cloned().collect::<BTreeSet<_>>(), ids(["blind"]));
        assert!(after.devices["switch"].rf.ack_slots.is_empty());
        assert_eq!(after.devices["switch"].objects[&1].memberships.len(), 1);

        // A middle group leaves the others of its main group alone.
        let other = GroupRange::new(1, Some(1)).expect("a valid range");
        assert_eq!(project.render_group_range_remove(other).expect("there is nothing in it"), LINKED);
    }

    #[test]
    fn a_net_of_an_external_sender_stays() {
        let sender = parsed(format!("{LIGHTS}external_sender app {{ address 1.1.250 on porch }}\n"));

        assert!(matches!(sender.render_net_remove(&ids(["porch"])), Err(RenderError::NetInUse(_))));
        assert!(matches!(sender.render_net_remove(&ids(["attic"])), Err(RenderError::UnknownNet(_))));
    }

    #[test]
    fn taken_identifiers_addresses_and_malformed_dpts_are_refused() {
        let project = parsed(LIGHTS);

        assert!(matches!(
            project.render_nets_add(from_ref(&net("hall", address(3), None))),
            Err(RenderError::Duplicate(_))
        ));
        assert!(matches!(
            project.render_nets_add(from_ref(&net("attic", address(1), None))),
            Err(RenderError::GroupAddressInUse(_))
        ));
        assert!(matches!(
            project.render_net_update(&net("hall", address(2), None)),
            Err(RenderError::GroupAddressInUse(_))
        ));

        for dpt in ["1", "13", "65535"] {
            let added = project.render_nets_add(from_ref(&net("attic", address(3), Some(dpt)))).expect("it is valid");
            let again = parsed(added);
            assert_eq!(again.nets[&net("attic", address(3), None).id].dpt.as_deref(), Some(dpt));
        }

        for dpt in
            ["", "01", "1.", "+1", "65536", "1.1", "1.0001", "01.001", "+1.001", "65536.001", "1.65536", "1.001 {"]
        {
            assert!(
                matches!(
                    project.render_nets_add(from_ref(&net("attic", address(3), Some(dpt)))),
                    Err(RenderError::InvalidDpt(_))
                ),
                "{dpt}"
            );
        }
    }

    /// Subtypes for metering start at 1200, and manufacturers number their own
    /// types from 60000 on.
    #[test]
    fn a_dpt_has_two_numbers_of_16_bits() {
        let project = parsed(LIGHTS);

        for dpt in ["12.1200", "60000.001", "1.60000", "65535.65535"] {
            let source =
                project.render_nets_add(from_ref(&net("attic", address(3), Some(dpt)))).expect("the net can be added");
            assert_eq!(parsed(source).nets["attic"].dpt.as_deref(), Some(dpt));
        }
    }

    #[test]
    fn two_nets_on_one_address_are_an_error() {
        let project = parsed(LIGHTS.replace("1/0/2", "1/0/1"));
        let error = project.validate_download().expect_err("one address is one group");
        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("both use 1/0/1")));
    }

    #[test]
    fn a_net_is_central_and_unfiltered() {
        let mut draft = net("attic", address(3), None);
        (draft.central, draft.unfiltered) = (true, true);
        draft.labels.name = Some("All off".into());

        let project = parsed(LIGHTS);
        let project = parsed(project.render_nets_add(&[draft.clone()]).expect("net is added"));
        assert!(
            project.source().contains("net attic { name \"All off\" central true unfiltered true security automatic }"),
            "{}",
            project.source()
        );

        // Each goes and comes back where it was.
        let mut changed = draft.clone();
        changed.central = false;
        let only_unfiltered = parsed(project.render_net_update(&changed).expect("net is changed"));
        assert!(!only_unfiltered.nets["attic"].central && only_unfiltered.nets["attic"].unfiltered);
        assert_eq!(only_unfiltered.render_net_update(&draft).expect("net is changed"), project.source());

        (changed.unfiltered, changed.labels.name) = (false, None);
        let neither = parsed(project.render_net_update(&changed).expect("net is changed"));
        assert!(neither.source().contains("net attic { security automatic }"), "{}", neither.source());
        let both = Labels { name: None, ..draft.labels.clone() };
        let again = neither.render_net_update(&DraftNet { labels: both, ..draft }).expect("net is changed");
        assert!(again.contains("net attic { central true unfiltered true security automatic }"), "{again}");
    }
}
