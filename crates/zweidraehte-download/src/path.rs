//! Broadcast routing for device discovery and address programming.
//!
//! Finding and addressing a device happens by broadcast, before any
//! connection to it exists. Whether such a broadcast reaches the device
//! depends on where the device sits relative to the tool's interface:
//!
//! - A broadcast stays in its domain on an open medium (PL110, RF, KNX/IP);
//!   only a system broadcast reaches devices of every domain. A device that
//!   is not yet in its project domain therefore needs system broadcasts.
//! - The tool can send a system broadcast itself only when its interface is
//!   on that open medium. Otherwise it sends an ordinary broadcast, and a
//!   coupler on the way, opened for it, forwards it as a system broadcast.
//!
//! Select forwarding actions from the coupler path, target domains and interface
//! domain. The [`NetworkConfiguration`](crate::access::NetworkConfiguration)
//! implementation sends the commands to open and close that path.

#[cfg(feature = "topology")]
use zweidraehte_project::{AuthoredProject, ProjectDeviceId, RouterRole, SegmentRef};
pub use zweidraehte_project::{DomainAddress, Medium};
use zweidraehte_proto::address::IndividualAddress;

/// The form a broadcast takes on the tool's own medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastForm {
    /// Restricted to the sender's domain on an open medium.
    Ordinary,
    /// Reaching every domain.
    System,
}

impl BroadcastForm {
    pub fn system_if(system: bool) -> Self {
        if system { Self::System } else { Self::Ordinary }
    }
}

/// A domain: the medium of a segment and its domain address, if it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    pub medium: Medium,
    pub address: Option<DomainAddress>,
}

impl Domain {
    pub fn new(medium: Medium, address: Option<DomainAddress>) -> Self {
        Self { medium, address }
    }

    /// A TP1 segment, which has no domain address.
    pub const TP1: Self = Self { medium: Medium::Tp1, address: None };
}

/// The domains the device being configured belongs to: its segment's, and a
/// second one for a KNX/IP router, whose primary side is the IP network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceDomains {
    pub domain: Domain,
    pub second: Option<Domain>,
}

// ================================================================================
// The couplers on the way
// ================================================================================

/// Coupler capabilities declared by the product.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CouplerFeatures {
    /// Whether the KNXnet/IP router supports system-broadcast conversion through
    /// `PID_IP_SBC_CONTROL`.
    pub ip_system_broadcast: bool,
    /// Its router objects are addressed by object type and instance
    /// (`A_FunctionPropertyExtCommand`) rather than by object index.
    pub extended_property_services: bool,
    /// An RF media coupler with RF Multi.
    pub rf_multi: bool,
    /// It forwards secured system broadcasts: its product is Data Secure.
    pub secure_sbc: bool,
}

/// One coupler between the tool and the device being configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathCoupler {
    pub address: IndividualAddress,
    /// The medium of its upper side: the parent segment's, or the IP
    /// network for a KNXnet/IP router.
    pub primary: Medium,
    /// The medium of the segment it connects to its parent.
    pub secondary: Medium,
    /// A frame from the tool to the device passes it from its primary to
    /// its secondary side.
    pub downwards: bool,
    pub features: CouplerFeatures,
    pub segment_coupler: bool,
    /// The keys the tool reaches the coupler itself under.
    pub tool_key: Option<[u8; 16]>,
    pub access_key: Option<u32>,
    /// Known routing APDU limit, from an earlier task or the product declaration.
    /// Query an unknown limit only when a connection through the coupler could use
    /// extended frames.
    pub routing_apdu: Option<u16>,
}

/// The couplers between the tool and the device, tool side first; empty
/// when the device is on the tool's segment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommunicationPath {
    pub couplers: Vec<PathCoupler>,
}

impl CommunicationPath {
    /// The device is on the tool's own segment.
    pub fn direct() -> Self {
        Self::default()
    }

    /// Select broadcast forwarding for each coupler during network configuration.
    /// `system_broadcast` indicates that the target requires system broadcasts (see
    /// [`load_system_broadcast`]).
    ///
    /// Enable forwarding on every RF coupler along the path. If conversion is
    /// required, the final coupler can perform it when travelling down onto RF, or
    /// up from a line onto KNXnet/IP through a router that supports conversion.
    // TODO: a security proxy blocking broadcasts is opened for them too
    // (security broadcast control), and its unicast whitelist.
    pub fn for_broadcast(&self, system_broadcast: bool) -> OpenedPath {
        let last = self.couplers.len().saturating_sub(1);
        let couplers = self
            .couplers
            .iter()
            .enumerate()
            .map(|(index, coupler)| {
                let is_last = index == last;

                let action = if coupler.secondary == Medium::Rf {
                    if is_last && coupler.downwards && system_broadcast {
                        Some(CouplerAction::SystemBroadcast)
                    } else {
                        Some(CouplerAction::Broadcast)
                    }
                } else if is_last
                    && coupler.primary == Medium::Ip
                    && !coupler.downwards
                    && coupler.features.ip_system_broadcast
                    && system_broadcast
                {
                    Some(CouplerAction::SystemBroadcast)
                } else {
                    None
                };

                OpenedCoupler { coupler: coupler.clone(), action }
            })
            .collect();

        OpenedPath { couplers }
    }
}

/// Broadcast forwarding mode requested during network configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CouplerAction {
    /// Forward broadcasts, which an RF coupler otherwise keeps to its side.
    Broadcast,
    /// Forward broadcasts as system broadcasts.
    SystemBroadcast,
}

/// Coupler and its selected forwarding action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedCoupler {
    pub coupler: PathCoupler,
    pub action: Option<CouplerAction>,
}

/// The couplers between the tool and the device, tool side first, with what
/// each is opened for. Empty when the device is on the tool's segment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenedPath {
    pub couplers: Vec<OpenedCoupler>,
}

impl OpenedPath {
    /// The device is on the tool's own segment.
    pub fn direct() -> Self {
        Self::default()
    }

    /// Whether any coupler is opened for anything.
    pub fn opens_any(&self) -> bool {
        self.couplers.iter().any(|opened| opened.action.is_some())
    }

    /// The last coupler, when it is opened for system broadcasts: the one
    /// closed for them again once a KNX/IP domain is written.
    pub fn last_system_broadcast_coupler(&self) -> Option<&PathCoupler> {
        self.couplers
            .last()
            .filter(|opened| opened.action == Some(CouplerAction::SystemBroadcast))
            .map(|opened| &opened.coupler)
    }

    fn opened_for_system_broadcast(&self, side: impl Fn(&PathCoupler) -> bool) -> bool {
        self.couplers
            .iter()
            .any(|opened| side(&opened.coupler) && opened.action == Some(CouplerAction::SystemBroadcast))
    }
}

// ================================================================================
// Broadcast requirements
// ================================================================================

/// Whether network configuration opens the path for system broadcasts: the
/// device has a PL110 or RF domain, or a KNX/IP domain (its own, or the IP
/// side of a KNXnet/IP router) and its product handles system broadcasts on
/// KNX/IP. Unloading never does.
pub fn load_system_broadcast(device: &DeviceDomains, product_ip_system_broadcast: bool) -> bool {
    match device.domain.medium {
        Medium::Pl110 | Medium::Rf => true,
        Medium::Ip => product_ip_system_broadcast,
        Medium::Tp1 => device.second.is_some_and(|second| second.medium == Medium::Ip) && product_ip_system_broadcast,
    }
}

/// Whether the device needs system broadcasts, and whether the tool sends
/// them as such itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastRequirements {
    /// The device is reached only by system broadcasts: it is on an open
    /// medium whose domain it may not have yet.
    pub system_broadcast: bool,
    /// The tool sends those system broadcasts as such on its own medium,
    /// rather than leaving the conversion to a coupler.
    pub local_system_broadcast: bool,
}

impl BroadcastRequirements {
    /// The form of a broadcast that follows the local requirement: the
    /// serial-number read in programming mode, the domain reads and the
    /// domain write by serial number.
    pub fn local_form(&self) -> BroadcastForm {
        BroadcastForm::system_if(self.local_system_broadcast)
    }
}

/// Decide the broadcast requirements of configuring a device in `device`'s
/// domains through an interface in `local`, over `path`.
///
/// `product_ip_system_broadcast` is the product's claim that it handles
/// system broadcasts on KNX/IP; a KNX/IP device without it is reached by
/// ordinary broadcasts.
pub fn broadcast_requirements(
    device: &DeviceDomains,
    local: &Domain,
    product_ip_system_broadcast: bool,
    path: &OpenedPath,
) -> BroadcastRequirements {
    let rf_couplers = path.opened_for_system_broadcast(|coupler| coupler.secondary == Medium::Rf);
    let ip_couplers = path.opened_for_system_broadcast(|coupler| coupler.primary == Medium::Ip);

    // The medium the device is reached on. A device with a second domain
    // (a KNX/IP router) is reached on its IP side when an IP router on the
    // way is opened for it, and an RF device is reached through its TP1
    // domain unless the tool is on its very RF domain.
    let mut medium = device.domain.medium;

    if let Some(second) = device.second {
        if local.medium == second.medium {
            medium = second.medium;
        } else if second.medium == Medium::Ip && medium == Medium::Tp1 {
            if ip_couplers {
                medium = Medium::Ip;
            }
        } else if second.medium == Medium::Tp1
            && medium == Medium::Rf
            && !(local.medium == Medium::Rf && local.address == device.domain.address)
        {
            medium = Medium::Tp1;
        }
    }

    let system_broadcast = match medium {
        Medium::Pl110 | Medium::Rf => true,
        Medium::Ip => product_ip_system_broadcast,
        Medium::Tp1 => false,
    };

    // The tool converts itself only on the device's own open medium. On RF
    // a coupler opened for system broadcasts converts instead.
    let local_system_broadcast = system_broadcast
        && local.medium != Medium::Tp1
        && local.medium == medium
        && match local.medium {
            Medium::Ip => product_ip_system_broadcast,
            Medium::Rf => !rf_couplers,
            Medium::Pl110 => true,
            Medium::Tp1 => false,
        };

    BroadcastRequirements { system_broadcast, local_system_broadcast }
}

// ================================================================================
// The path from the project topology
// ================================================================================
//
// Nothing about the way is discovered on the bus: the segment the interface
// is on, the device's segment and every coupler between them are the
// project's. Each coupler's media, features and keys come from its own
// project device, which the caller describes.

/// Location of the tool's bus interface.
#[cfg(feature = "topology")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    /// The individual address the tool sends from.
    pub address: IndividualAddress,
    /// Bus medium reported by the interface, if available.
    pub medium: Option<Medium>,
    /// Its domain address on an open medium; `None` on TP1, and where the
    /// interface does not report it.
    pub domain: Option<DomainAddress>,
    /// Whether the tool reaches the installation by KNXnet/IP routing.
    pub routing: bool,
    /// Segment coupler that detected the tool on its secondary side, if a scan
    /// identified one.
    pub below: Option<IndividualAddress>,
}

/// Project configuration of one coupler on the route.
#[cfg(feature = "topology")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouterFacts {
    /// Upper-side medium when it differs from the parent segment, such as KNX/IP on
    /// an IP router.
    pub primary: Option<Medium>,
    pub features: CouplerFeatures,
    pub tool_key: Option<[u8; 16]>,
    pub access_key: Option<u32>,
    /// See [`PathCoupler::routing_apdu`].
    pub routing_apdu: Option<u16>,
}

/// The tool's place in a project: where its interface is, among the
/// segments the project declares.
///
/// Nothing about the way is discovered here. Which segment the tool is on
/// and which couplers lie between it and a device are the project's to
/// say; what only the bus can say (the segment coupler the tool is below)
/// the caller asked for and put into the [`Interface`].
#[cfg(feature = "topology")]
#[derive(Debug, Clone, Copy)]
pub struct ToolPosition<'a> {
    project: &'a AuthoredProject,
    interface: Interface,
}

#[cfg(feature = "topology")]
impl<'a> ToolPosition<'a> {
    pub fn new(project: &'a AuthoredProject, interface: Interface) -> Self {
        Self { project, interface }
    }

    /// The segment the interface is on: the backbone's main segment for a tool
    /// on KNXnet/IP routing, the sub-segment of the segment coupler the tool
    /// was found below, otherwise the segment at the interface's address
    /// whose medium and domain address are the interface's.
    // TODO: read the domain of interfaces that report one.
    pub fn segment(&self) -> Option<SegmentRef> {
        let Self { project, interface } = *self;

        if interface.routing {
            return project.segment(SegmentRef::BACKBONE).map(|segment| segment.at);
        }

        let candidates = project.segments_at(interface.address).candidates;

        // A coupler that hears the tool on its secondary side settles it,
        // whatever the media say: two segments of a line may share a medium.
        // A coupler the project does not place leaves the question to them.
        if let Some(coupler) = interface.below {
            let served = candidates.iter().copied().find(|at| {
                project
                    .segment(*at)
                    .and_then(|segment| segment.router)
                    .and_then(|router| project.devices.get(&router))
                    .is_some_and(|router| router.address == Some(coupler))
            });
            if served.is_some() {
                return served;
            }
        }

        candidates.into_iter().find(|at| {
            project.segment(*at).is_some_and(|segment| {
                interface.medium.is_none_or(|medium| segment.medium == medium) && segment.domain == interface.domain
            })
        })
    }

    /// Select the segment from which the tool reaches `target`. Normally this is the
    /// target's own segment. When approaching a segment's router from outside that
    /// segment, use its parent.
    fn target_segment(&self, target: &ProjectDeviceId, local: SegmentRef) -> Option<SegmentRef> {
        let project = self.project;
        let at = project.segment_of_device(target)?;

        let routes_its_segment = project.segment(at).and_then(|segment| segment.router).as_ref() == Some(target);
        if routes_its_segment && !project.is_within(local, at) {
            return project.parent_segment(at).or(Some(at));
        }

        Some(at)
    }

    /// The couplers between the tool and the project device `target`, tool
    /// side first, with `router` describing each coupler's project device. A
    /// tool whose segment the project does not name is taken to be on the
    /// target's segment: the direct path, which opens nothing.
    pub fn path_to<E>(
        &self,
        target: &ProjectDeviceId,
        mut router: impl FnMut(&ProjectDeviceId) -> Result<RouterFacts, E>,
    ) -> Result<CommunicationPath, E> {
        let project = self.project;

        let Some(local) = self.segment() else {
            return Ok(CommunicationPath::direct());
        };
        let Some(to) = self.target_segment(target, local) else {
            return Ok(CommunicationPath::direct());
        };

        let mut couplers = Vec::new();
        for hop in project.route(local, to) {
            // A segment coupler without an address cannot be spoken to, and is
            // left out like one that the project does not have.
            let Some(address) = project.devices[&hop.router].address else { continue };
            let segment = project.segment(hop.segment).expect("a route passes only declared segments");

            // The coupler's upper side is its parent segment's medium unless
            // its own device says otherwise. A parent the project leaves out
            // ends the route above the coupler; it counts as TP1, the medium of
            // a main line.
            let parent = project.parent_segment(hop.segment).and_then(|parent| project.segment(parent));
            let facts = router(&hop.router)?;
            couplers.push(PathCoupler {
                address,
                primary: facts.primary.or(parent.map(|parent| parent.medium)).unwrap_or(Medium::Tp1),
                secondary: segment.medium,
                downwards: hop.downwards,
                features: facts.features,
                segment_coupler: hop.role == RouterRole::Segment,
                tool_key: facts.tool_key,
                access_key: facts.access_key,
                routing_apdu: facts.routing_apdu,
            });
        }

        Ok(CommunicationPath { couplers })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RF_DOMAIN: Option<DomainAddress> = Some(DomainAddress::Rf([0x00, 0xFA, 0x12, 0x34, 0x56, 0x78]));
    const OTHER_RF_DOMAIN: Option<DomainAddress> = Some(DomainAddress::Rf([0x00, 0xFA, 0x12, 0x34, 0x56, 0x79]));

    fn on(medium: Medium, address: Option<DomainAddress>) -> DeviceDomains {
        DeviceDomains { domain: Domain::new(medium, address), second: None }
    }

    fn coupler(primary: Medium, secondary: Medium, downwards: bool) -> PathCoupler {
        PathCoupler {
            address: IndividualAddress([0x11, 0x00]),
            primary,
            secondary,
            downwards,
            features: CouplerFeatures::default(),
            segment_coupler: false,
            tool_key: None,
            access_key: None,
            routing_apdu: None,
        }
    }

    fn actions(path: &CommunicationPath, system_broadcast: bool) -> Vec<Option<CouplerAction>> {
        path.for_broadcast(system_broadcast).couplers.into_iter().map(|opened| opened.action).collect()
    }

    #[test]
    fn every_rf_coupler_is_opened_for_broadcasts_and_the_last_one_downwards_for_system_broadcasts() {
        use CouplerAction::{Broadcast, SystemBroadcast};

        let path = CommunicationPath {
            couplers: vec![coupler(Medium::Rf, Medium::Tp1, false), coupler(Medium::Tp1, Medium::Rf, true)],
        };

        // A coupler whose secondary side is TP1 is left alone.
        assert_eq!(actions(&path, true), [None, Some(SystemBroadcast)]);
        assert_eq!(actions(&path, false), [None, Some(Broadcast)]);

        let rf_then_tp1 = CommunicationPath {
            couplers: vec![coupler(Medium::Tp1, Medium::Rf, false), coupler(Medium::Tp1, Medium::Rf, true)],
        };

        assert_eq!(actions(&rf_then_tp1, true), [Some(Broadcast), Some(SystemBroadcast)]);

        // Passed upwards, the last RF coupler only forwards broadcasts.
        let upwards = CommunicationPath { couplers: vec![coupler(Medium::Tp1, Medium::Rf, false)] };
        assert_eq!(actions(&upwards, true), [Some(Broadcast)]);
    }

    #[test]
    fn the_last_ip_router_passed_upwards_is_opened_for_system_broadcasts_when_it_supports_them() {
        let mut ip_router = coupler(Medium::Ip, Medium::Tp1, false);
        assert_eq!(actions(&CommunicationPath { couplers: vec![ip_router.clone()] }, true), [None]);

        ip_router.features.ip_system_broadcast = true;

        let path = CommunicationPath { couplers: vec![ip_router.clone()] };
        assert_eq!(actions(&path, true), [Some(CouplerAction::SystemBroadcast)]);
        assert_eq!(actions(&path, false), [None]);
        assert_eq!(path.for_broadcast(true).last_system_broadcast_coupler(), Some(&ip_router));

        // Passed downwards, from the IP network to its line, it is not.
        ip_router.downwards = true;

        assert_eq!(actions(&CommunicationPath { couplers: vec![ip_router] }, true), [None]);
    }

    #[test]
    fn the_load_opens_for_system_broadcasts_for_open_media_and_capable_knx_ip_products() {
        assert!(load_system_broadcast(&on(Medium::Rf, RF_DOMAIN), false));
        assert!(load_system_broadcast(&on(Medium::Pl110, None), false));
        assert!(!load_system_broadcast(&on(Medium::Tp1, None), true));
        assert!(!load_system_broadcast(&on(Medium::Ip, None), false));
        assert!(load_system_broadcast(&on(Medium::Ip, None), true));

        let router = DeviceDomains { domain: Domain::TP1, second: Some(Domain::new(Medium::Ip, None)) };

        assert!(load_system_broadcast(&router, true));
        assert!(!load_system_broadcast(&router, false));
    }

    fn requirements(device: DeviceDomains, local: Domain, ip_sbc: bool, path: &OpenedPath) -> (bool, bool) {
        let found = broadcast_requirements(&device, &local, ip_sbc, path);
        (found.system_broadcast, found.local_system_broadcast)
    }

    #[test]
    fn a_tp1_device_needs_no_system_broadcast() {
        assert_eq!(requirements(on(Medium::Tp1, None), Domain::TP1, true, &OpenedPath::direct()), (false, false));
    }

    #[test]
    fn an_rf_device_needs_system_broadcasts_which_only_an_rf_interface_sends_itself() {
        let device = on(Medium::Rf, RF_DOMAIN);
        assert_eq!(requirements(device, Domain::TP1, false, &OpenedPath::direct()), (true, false));
        assert_eq!(
            requirements(device, Domain::new(Medium::Rf, RF_DOMAIN), false, &OpenedPath::direct()),
            (true, true)
        );

        // A media coupler opened for system broadcasts converts instead.
        let path = CommunicationPath { couplers: vec![coupler(Medium::Tp1, Medium::Rf, true)] }.for_broadcast(true);
        assert_eq!(requirements(device, Domain::new(Medium::Rf, OTHER_RF_DOMAIN), false, &path), (true, false));
    }

    #[test]
    fn a_pl110_device_is_sent_system_broadcasts_by_a_pl110_interface() {
        let device = on(Medium::Pl110, Some(DomainAddress::Pl(0x34)));

        assert_eq!(requirements(device, Domain::TP1, false, &OpenedPath::direct()), (true, false));
        assert_eq!(requirements(device, Domain::new(Medium::Pl110, None), false, &OpenedPath::direct()), (true, true));
    }

    #[test]
    fn a_knx_ip_device_follows_its_products_system_broadcast_support() {
        let device = on(Medium::Ip, None);

        assert_eq!(requirements(device, Domain::new(Medium::Ip, None), false, &OpenedPath::direct()), (false, false));
        assert_eq!(requirements(device, Domain::new(Medium::Ip, None), true, &OpenedPath::direct()), (true, true));
        assert_eq!(requirements(device, Domain::TP1, true, &OpenedPath::direct()), (true, false));
    }

    #[test]
    fn a_knx_ip_router_is_reached_on_its_ip_side_through_an_opened_ip_router() {
        let router = DeviceDomains { domain: Domain::TP1, second: Some(Domain::new(Medium::Ip, None)) };

        // Directly from TP1 it is a TP1 device.
        assert_eq!(requirements(router, Domain::TP1, true, &OpenedPath::direct()), (false, false));

        // From the IP network it is a KNX/IP device.
        assert_eq!(requirements(router, Domain::new(Medium::Ip, None), true, &OpenedPath::direct()), (true, true));

        // From TP1 through an IP router opened for system broadcasts too.
        let mut ip_router = coupler(Medium::Ip, Medium::Tp1, false);
        ip_router.features.ip_system_broadcast = true;

        let path = CommunicationPath { couplers: vec![ip_router] }.for_broadcast(true);
        assert_eq!(requirements(router, Domain::TP1, true, &path), (true, false));
    }

    #[test]
    fn an_rf_device_with_a_tp1_domain_is_a_tp1_device_unless_the_tool_is_on_its_rf_domain() {
        let device = DeviceDomains { domain: Domain::new(Medium::Rf, RF_DOMAIN), second: Some(Domain::TP1) };

        assert_eq!(
            requirements(device, Domain::new(Medium::Rf, OTHER_RF_DOMAIN), false, &OpenedPath::direct()),
            (false, false)
        );
        assert_eq!(
            requirements(device, Domain::new(Medium::Rf, RF_DOMAIN), false, &OpenedPath::direct()),
            (true, true)
        );
    }
}

#[cfg(all(test, feature = "topology"))]
mod topology_tests {
    use super::*;

    fn device(keyword: &str, id: &str, address: &str) -> String {
        let routing = if address.ends_with(".0") { " routing route_all" } else { "" };

        format!(
            "{keyword} {id} {{ product package:\"sha256:{zero}\" catalog_item \"M-00FA_H-1_P-1_CI-1\" address {address}{routing} }}\n",
            zero = "0".repeat(64)
        )
    }

    /// Backbone 0.0 on IP; area 1 with its main line and line 1, which has
    /// an RF sub-segment behind a media coupler.
    fn topology() -> AuthoredProject {
        let source = [
            "area 0 backbone { line 0 ip { medium ip domain \"224.0.23.12\" } }\n".to_owned(),
            "area 1 house {\n".into(),
            format!("line 0 main {{ medium tp1 {} }}\n", device("device", "router", "1.0.0")),
            format!(
                "line 1 ground {{ medium tp1 {} {} segment 1 garden {{ medium rf domain \"00:FA:12:34:56:78\" {} {} }} }}\n",
                device("device", "line_coupler", "1.1.0"),
                device("device", "switch", "1.1.10"),
                device("coupler", "media_coupler", "1.1.200"),
                device("device", "light", "1.1.201"),
            ),
            "}\n".into(),
        ]
        .concat();
        AuthoredProject::parse(source).expect("topology parses")
    }

    fn id(name: &str) -> ProjectDeviceId {
        name.parse().expect("test identifier")
    }

    const GARDEN: SegmentRef = SegmentRef { area: 1, line: 1, segment: 1 };
    const GARDEN_DOMAIN: [u8; 6] = [0x00, 0xFA, 0x12, 0x34, 0x56, 0x78];

    #[test]
    fn a_routing_tool_is_on_the_backbone_and_an_interface_on_its_segment_of_its_medium() {
        let project = topology();
        let routing = Interface {
            address: IndividualAddress::new(15, 15, 250),
            medium: Some(Medium::Ip),
            domain: None,
            routing: true,
            below: None,
        };

        assert_eq!(ToolPosition::new(&project, routing).segment(), Some(SegmentRef::BACKBONE));

        // An address no device has may be in any segment of its line; the
        // interface's medium picks one.
        let tp1 = Interface {
            address: IndividualAddress::new(1, 1, 250),
            medium: Some(Medium::Tp1),
            domain: None,
            routing: false,
            below: None,
        };

        assert_eq!(ToolPosition::new(&project, tp1).segment(), Some(SegmentRef::main(1, 1)));

        // On an open medium the domain must be the segment's too.
        let rf = Interface { medium: Some(Medium::Rf), domain: Some(DomainAddress::Rf(GARDEN_DOMAIN)), ..tp1 };
        assert_eq!(ToolPosition::new(&project, rf).segment(), Some(GARDEN));
        assert_eq!(ToolPosition::new(&project, Interface { domain: None, ..rf }).segment(), None);

        let pl = Interface { medium: Some(Medium::Pl110), ..tp1 };
        assert_eq!(ToolPosition::new(&project, pl).segment(), None);
    }

    #[test]
    fn a_tool_a_segment_coupler_hears_below_itself_is_on_that_couplers_segment() {
        let project = topology();

        // The line has two segments and nobody has the tool's address: the
        // project leaves open where the tool is. A device's own address
        // does not, and neither does a line of one segment.
        assert!(project.segment_is_open(IndividualAddress::new(1, 1, 250)));
        assert!(!project.segment_is_open(IndividualAddress::new(1, 1, 10)));
        assert!(!project.segment_is_open(IndividualAddress::new(1, 0, 250)));

        // A tool that reports no medium would be taken to be on the main
        // segment, the first of the line. The coupler that hears it on
        // its secondary side says otherwise.
        let unknown = Interface {
            address: IndividualAddress::new(1, 1, 250),
            medium: None,
            domain: None,
            routing: false,
            below: None,
        };

        assert_eq!(ToolPosition::new(&project, unknown).segment(), Some(SegmentRef::main(1, 1)));

        let below = Interface { below: Some(IndividualAddress::new(1, 1, 200)), ..unknown };
        assert_eq!(ToolPosition::new(&project, below).segment(), Some(GARDEN));

        // The way out of the garden passes that coupler, upwards.
        let path = ToolPosition::new(&project, below)
            .path_to(&id("switch"), |_| Ok::<_, ()>(RouterFacts::default()))
            .expect("the path is planned");

        assert_eq!(path.couplers.len(), 1);
        assert_eq!(path.couplers[0].address, IndividualAddress::new(1, 1, 200));
        assert!(!path.couplers[0].downwards);
        assert!(path.couplers[0].segment_coupler);

        // A coupler the project does not place settles nothing.
        let stranger = Interface { below: Some(IndividualAddress::new(1, 1, 77)), ..unknown };
        assert_eq!(ToolPosition::new(&project, stranger).segment(), Some(SegmentRef::main(1, 1)));
    }

    #[test]
    fn a_router_seen_from_outside_its_segment_is_reached_in_the_parent_segment() {
        let project = topology();

        // Where the way ends depends on the tool's segment alone, which
        // each question names; the interface itself does not matter.
        let tool = ToolPosition::new(&project, Interface {
            address: IndividualAddress::new(1, 1, 250),
            medium: None,
            domain: None,
            routing: false,
            below: None,
        });
        let target_segment = |target: &ProjectDeviceId, local| tool.target_segment(target, local);

        assert_eq!(target_segment(&id("light"), SegmentRef::main(1, 1)), Some(GARDEN));

        // The media coupler routes the garden: from the line it is on the
        // line, from inside the garden in the garden.
        assert_eq!(target_segment(&id("media_coupler"), SegmentRef::main(1, 1)), Some(SegmentRef::main(1, 1)));
        assert_eq!(target_segment(&id("media_coupler"), GARDEN), Some(GARDEN));

        // The line coupler, from the backbone, on the area's main line.
        assert_eq!(target_segment(&id("line_coupler"), SegmentRef::BACKBONE), Some(SegmentRef::main(1, 0)));
    }

    #[test]
    fn a_coupler_whose_parent_the_project_leaves_out_counts_as_on_tp1() {
        // Line 1.1 without its area's main line: the route from it to the
        // backbone ends at its line coupler, whose upper side is unknown.
        let source = [
            format!(
                "area 0 backbone {{ line 0 ip {{ medium ip domain \"224.0.23.12\" {} }} }}\n",
                device("device", "ip_device", "0.0.10")
            ),
            format!(
                "area 1 house {{ line 1 ground {{ medium tp1 {} }} }}\n",
                device("device", "line_coupler", "1.1.0")
            ),
        ]
        .concat();
        let project = AuthoredProject::parse(source).expect("topology parses");

        let interface = Interface {
            address: IndividualAddress::new(1, 1, 250),
            medium: Some(Medium::Tp1),
            domain: None,
            routing: false,
            below: None,
        };
        let facts = |_: &ProjectDeviceId| Ok::<_, ()>(RouterFacts::default());
        let path = ToolPosition::new(&project, interface).path_to(&id("ip_device"), facts).expect("the path is found");
        assert_eq!(path.couplers.len(), 1);

        let coupler = &path.couplers[0];
        assert_eq!(coupler.address, IndividualAddress::new(1, 1, 0));
        assert_eq!((coupler.primary, coupler.secondary, coupler.downwards), (Medium::Tp1, Medium::Tp1, false));
    }
}
