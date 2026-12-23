//! Edits of nets as such, apart from the devices on them.
//!
//! A net is two declarations, `ga` for its address and `net` for the rest,
//! which are added and removed together. Objects, senders and keys refer to
//! a net by its identifier, so a net keeps them when its address changes.

use super::AuthoredProject;
use super::attributes::{AttributeEdit, insert_after, label_declarations};
use super::render::{DraftNet, RenderError, appended, policy_name, render_nets};
use super::render_topology::{apply, insert_before_declaration, remove_topology_declaration};
use crate::{NetId, SourceSpan};

impl AuthoredProject {
    /// Add a net with nothing on it.
    pub fn render_net_add(&self, draft: &DraftNet) -> Result<String, RenderError> {
        if self.nets.contains_key(&draft.id) {
            return Err(RenderError::Duplicate(format!("net `{}`", draft.id)));
        }

        self.check_net_draft(draft)?;

        Ok(apply(&self.source, added_nets(self, [draft])))
    }

    /// Change the address, DPT, security policy and labels of the net
    /// `draft` names.
    ///
    /// The devices on a net are loaded with its address, so their
    /// programming is out of date once it changes.
    pub fn render_net_update(&self, draft: &DraftNet) -> Result<String, RenderError> {
        let net = self.nets.get(&draft.id).ok_or_else(|| RenderError::UnknownNet(draft.id.clone()))?;
        self.check_net_draft(draft)?;

        let mut replacements = AttributeEdit::new(net.span, &net.attributes)
            .labels(&net.labels, &draft.labels)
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

    /// Delete a net nothing is on. Its keys are the store's business, not
    /// the source's.
    pub fn render_net_remove(&self, id: &NetId) -> Result<String, RenderError> {
        let net = self.nets.get(id).ok_or_else(|| RenderError::UnknownNet(id.clone()))?;

        let has_object = self.devices.values().any(|device| {
            device.rf.ack_slots.contains_key(id)
                || device
                    .objects
                    .values()
                    .flat_map(|object| &object.memberships)
                    .any(|membership| membership.net == *id)
        });
        let has_sender = self.external_senders.values().any(|sender| sender.nets.contains(id));
        if has_object || has_sender {
            return Err(RenderError::NetInUse(id.clone()));
        }

        // The later declaration first, so the other's span stays valid.
        let mut declarations = [net.address_decl_span, net.span];
        declarations.sort_by_key(|span| std::cmp::Reverse(span.start));

        let mut source = self.source.clone();
        for declaration in declarations {
            remove_topology_declaration(&mut source, declaration);
        }

        Ok(source)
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

/// Whether the project language can say `dpt`, in the spelling the parser
/// gives back.
fn is_dpt(dpt: &str) -> bool {
    dpt.split_once('.').is_some_and(|(main, sub)| {
        let number =
            |digits: &str| digits.bytes().all(|byte| byte.is_ascii_digit()).then(|| digits.parse::<u16>().ok());
        let (main_number, sub_number) = (number(main).flatten(), number(sub).flatten());

        main_number.is_some_and(|number| number <= 999 && number.to_string() == main)
            && sub_number.is_some()
            && sub.len() == 3
    })
}

/// A net's `net` declaration on one line.
pub(super) fn net_declaration(net: &DraftNet) -> String {
    let dpt = net.dpt.as_ref().map_or_else(String::new, |dpt| format!(" : {dpt}"));
    let labels: String =
        label_declarations(&net.labels).into_iter().map(|declaration| format!("{declaration} ")).collect();

    format!("net {}{dpt} {{ {labels}security {} }}", net.id, policy_name(net.security))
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

        let source = parsed(LIGHTS).render_net_add(&draft).expect("net is added");
        assert!(source.contains("ga porch = 1/0/2 # north side\nga attic = 1/0/3\n\nnet hall"), "{source}");
        assert!(
            source.contains("# no DPT known\nnet attic { name \"Dachboden\" security automatic }\n\narea 1"),
            "{source}"
        );
        assert_eq!(parsed(source).nets["attic"].labels, draft.labels);
    }

    #[test]
    fn a_first_net_goes_ahead_of_the_building() {
        let draft = net("attic", address(3), Some("1.001"));
        let expected = "ga attic = 1/0/3\n\nnet attic : 1.001 { security automatic }\n\n";

        for source in ["space room hall {}\n\narea 1 a {}\n", "area 1 a {}\n", ""] {
            assert_eq!(parsed(source).render_net_add(&draft).expect("net is added"), format!("{expected}{source}"));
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
            let project = parsed(parsed(source).render_net_add(&draft).expect("net is added"));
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

    #[test]
    fn only_a_net_with_nothing_on_it_is_removed() {
        let project = parsed(LIGHTS);
        let porch = NetId::new("porch").expect("test identifier");
        let hall = NetId::new("hall").expect("test identifier");

        let source = project.render_net_remove(&porch).expect("nothing is on the porch");
        assert!(!source.contains("porch"), "{source}");
        assert_eq!(parsed(source).nets.len(), 1);

        assert!(matches!(project.render_net_remove(&hall), Err(RenderError::NetInUse(_))));

        let sender = parsed(format!("{LIGHTS}external_sender app {{ address 1.1.250 on porch }}\n"));
        assert!(matches!(sender.render_net_remove(&porch), Err(RenderError::NetInUse(_))));
    }

    #[test]
    fn taken_identifiers_addresses_and_malformed_dpts_are_refused() {
        let project = parsed(LIGHTS);

        assert!(matches!(project.render_net_add(&net("hall", address(3), None)), Err(RenderError::Duplicate(_))));
        assert!(matches!(
            project.render_net_add(&net("attic", address(1), None)),
            Err(RenderError::GroupAddressInUse(_))
        ));
        assert!(matches!(
            project.render_net_update(&net("hall", address(2), None)),
            Err(RenderError::GroupAddressInUse(_))
        ));

        for dpt in ["1", "1.1", "1.0001", "01.001", "+1.001", "1000.001", "1.001 {"] {
            assert!(
                matches!(project.render_net_add(&net("attic", address(3), Some(dpt))), Err(RenderError::InvalidDpt(_))),
                "{dpt}"
            );
        }
    }

    #[test]
    fn two_nets_on_one_address_are_an_error() {
        let project = parsed(LIGHTS.replace("1/0/2", "1/0/1"));
        let error = project.validate_download().expect_err("one address is one group");
        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("both use 1/0/1")));
    }
}
