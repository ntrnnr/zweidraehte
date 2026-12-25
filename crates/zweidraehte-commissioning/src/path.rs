//! Resolve the couplers between the tool and a project device. The topology
//! determines their order. Each coupler's project data supplies its media, features,
//! and credentials.

use zweidraehte_download::path::{CommunicationPath, CouplerFeatures, Interface, RouterFacts, ToolPosition};
use zweidraehte_download::profile::names_ip_router;
use zweidraehte_project::{Medium, ProjectDeviceId};

use super::{BatchSelection, ProjectPlanner, ProjectTask, Result};

/// Resolve the path from `interface` to `target` in tool-to-device order. Use the
/// project session to resolve each coupler and `reported` for APDU limits learned by
/// previous tasks.
impl ProjectPlanner<'_> {
    pub(super) fn communication_path(
        &self,
        interface: Interface,
        target: &ProjectDeviceId,
        reported: &std::collections::BTreeMap<String, u16>,
    ) -> Result<CommunicationPath> {
        let planner = self;
        let tool = ToolPosition::new(self.project, interface);

        if tool.segment().is_none() {
            log::warn!(
                "the project places no segment of medium {:?} and domain {:?} at the interface's address {}; \
             no coupler on the way is opened",
                interface.medium,
                interface.domain,
                interface.address
            );
        }

        tool.path_to(target, |router| {
            let told = reported.get(router.as_str()).copied();
            // Opening a coupler takes its product and its credentials. A task
            // that loads its application would ask for its group
            // communication and the products of its secure peers as well.
            let plan = planner.plan(std::slice::from_ref(router), BatchSelection::Selected, ProjectTask::Info)?;
            let router = plan.device(router).expect("the router was planned");
            let product = router.device().product();
            let options = product.programming_options();

            Ok(RouterFacts {
                // A KNXnet/IP router's primary side is the IP network.
                primary: names_ip_router(product.mask_version_id()).then_some(Medium::Ip),
                features: CouplerFeatures {
                    ip_system_broadcast: options.supports_ip_system_broadcast().value,
                    extended_property_services: options.supports_extended_property_services().value,
                    // An RF Multi coupler is one whose hardware sends other
                    // than RF Ready frames.
                    rf_multi: product.hardware_rf().is_some_and(|rf| {
                        rf.sends.is_some_and(|sends| sends != zweidraehte_ets_files::schema::RfTransmission::Ready)
                    }),
                    secure_sbc: options.is_secure_enabled().value,
                },
                // The one it holds, which is not yet the project's where that
                // was changed since it was loaded.
                tool_key: router
                    .device()
                    .key_material()
                    .held_tool_key(router.record().map(|record| record.loaded_key).unwrap_or_default())
                    .copied(),
                access_key: router.access_key(),
                // What the coupler itself reported comes before what its
                // product declares: a device may pass on less than its product
                // allows, and a product that declares nothing is the rule.
                routing_apdu: told
                    .or_else(|| options.max_routing_apdu_length().and_then(|declared| u16::try_from(declared).ok())),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::secure_fixture;
    use std::collections::BTreeMap;
    use zweidraehte_project::AuthoredProject;
    use zweidraehte_proto::address::IndividualAddress;

    /// A coupler with secured group objects of its own is still opened with
    /// its product alone: the products of the devices it shares its secured
    /// nets with are not at hand in an operation on a device behind it.
    #[test]
    fn a_coupler_on_the_way_needs_no_products_of_its_secure_peers() {
        let fixture = secure_fixture();
        let source = fixture.project.source().replace("address 1.1.10", "address 1.1.0 routing filter");
        let source = source.replace("    line 1 main {", "    line 0 top { medium tp1 }\n    line 1 main {");
        let project = AuthoredProject::parse(source).expect("project with a main line parses");

        let coupler = ProjectDeviceId::new("receiver").expect("literal is an identifier");
        let target = ProjectDeviceId::new("sender").expect("literal is an identifier");
        let mut products = fixture.products;
        let interface = Interface {
            address: IndividualAddress::new(1, 0, 200),
            medium: Some(Medium::Tp1),
            domain: None,
            routing: false,
            below: None,
        };
        let path = |products: &BTreeMap<ProjectDeviceId, crate::ProjectProduct>| {
            ProjectPlanner::new(&project, products)
                .with_keyring(&fixture.keyring)
                .with_master_data(&fixture.catalogs)
                .communication_path(interface, &target, &BTreeMap::new())
        };

        products.remove(&target);
        let found = path(&products).expect("the coupler's product is enough");
        assert_eq!(found.couplers.len(), 1);
        assert_eq!(found.couplers[0].address, IndividualAddress::new(1, 1, 0));

        // Without the coupler's own product the operation names it.
        products.remove(&coupler);
        assert!(matches!(path(&products), Err(crate::Error::MissingProduct(id)) if id == coupler));
    }
}
