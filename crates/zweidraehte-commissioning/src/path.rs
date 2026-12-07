//! Resolve the couplers between the tool and a project device. The topology
//! determines their order. Each coupler's project data supplies its media, features,
//! and credentials.

use zweidraehte_download::path::{CommunicationPath, CouplerFeatures, Interface, RouterFacts, ToolPosition};
use zweidraehte_project::{Medium, ProjectDeviceId};

use super::{BatchSelection, ProjectPlanner, ProjectTask, Result};

/// The mask of a KNXnet/IP router, whose primary side is the IP network.
pub(super) const IP_ROUTER_MASK: &str = "MV-091A";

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
            let plan = planner.plan(std::slice::from_ref(router), BatchSelection::Selected, ProjectTask::Update)?;
            let router = plan.device(router).expect("the router was planned");
            let product = router.device().product();
            let options = product.programming_options();

            Ok(RouterFacts {
                primary: (product.mask_version_id() == IP_ROUTER_MASK).then_some(Medium::Ip),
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
                tool_key: router.device().key_material().tool_key().copied(),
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
