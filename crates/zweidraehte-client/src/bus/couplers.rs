//! Broadcast forwarding through RF media couplers and KNXnet/IP routers.
//!
//! On RF, `PID_RF_SBC_CONTROL` selects whether to forward broadcasts unchanged or
//! convert them to system broadcasts (03/05/01 §4.5.15). On KNXnet/IP,
//! `PID_IP_SBC_CONTROL` converts line broadcasts to system broadcasts on the IP
//! network (§4.5.16). Both settings expire ten minutes after the last command.
//!
//! [`OpenCouplers`] applies the settings selected for the path, refreshes them
//! between network services, and disables forwarding when the path closes.

use std::time::Duration;

use tokio::time::Instant;

use zweidraehte_download::path::Medium;
use zweidraehte_download::path::{CouplerAction, OpenedPath, PathCoupler};
use zweidraehte_proto::address::IndividualAddress;

use crate::bus::driver::LinkCredential;
use crate::bus::{
    DeviceConnection, FunctionPropertyResult, KnxBus, NetworkManagement, PropertyAddress, Result, SegmentRegistration,
};
use crate::security::{DeviceSecurityMode, SecurityEntry};
use crate::{BusError, InterfaceObjectType, pid};

/// Minimum interval between refresh commands. Coupler forwarding expires after ten
/// minutes.
const RETRIGGER: Duration = Duration::from_secs(30);

/// Maximum number of interface objects to inspect when locating a router object by
/// index.
const MAX_OBJECTS: u8 = 32;

// ================================================================================
// What a coupler is told
// ================================================================================

/// Router object and function property that control broadcast forwarding. RF media
/// couplers use their second router object (RF side). KNXnet/IP routers use their
/// first (IP side).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouterObject {
    /// One-based instance among the device's router objects.
    instance: u16,
    property_id: u16,
}

impl RouterObject {
    fn of(coupler: &PathCoupler) -> Self {
        if coupler.secondary == Medium::Rf {
            Self { instance: 2, property_id: pid::router::RF_SBC_CONTROL }
        } else {
            Self { instance: 1, property_id: pid::router::IP_SBC_CONTROL }
        }
    }
}

/// Encode the function-property payload for the requested forwarding mode.
///
/// RF mode 0 disables forwarding, mode 1 forwards broadcasts, and mode 2 converts
/// them to system broadcasts. The IP command takes two reserved zero bytes followed
/// by a conversion flag.
fn control(coupler: &PathCoupler, action: Option<CouplerAction>) -> Vec<u8> {
    if coupler.secondary == Medium::Rf {
        let mode = match action {
            None => 0,
            Some(CouplerAction::Broadcast) => 1,
            Some(CouplerAction::SystemBroadcast) => 2,
        };

        vec![mode]
    } else {
        vec![0, 0, u8::from(action.is_some())]
    }
}

// ================================================================================
// Sending it
// ================================================================================

/// Forwarding mode, control property and last command time for one coupler on the
/// open path.
struct Open {
    coupler: PathCoupler,
    action: CouplerAction,
    /// Cached address of the control property, populated on first use.
    property: Option<PropertyAddress>,
    told: Instant,
}

/// Tracks broadcast forwarding while a network service uses the bus.
///
/// [`bus`](Self::bus) refreshes forwarding on any couplers due for renewal before it
/// returns the bus handle.
pub(super) struct OpenCouplers<'a> {
    bus: &'a KnxBus,
    open: Vec<Open>,
    /// Optional registration with the segment coupler upstream of the tool.
    registration: Option<&'a SegmentRegistration>,
}

impl<'a> OpenCouplers<'a> {
    pub(super) fn new(bus: &'a KnxBus) -> Self {
        Self { bus, open: Vec::new(), registration: None }
    }

    /// Refresh this segment registration along with the open couplers.
    pub(super) fn below(&mut self, registration: Option<&'a SegmentRegistration>) {
        self.registration = registration;
    }

    /// Refresh the segment registration and any coupler whose last command was at
    /// least [`RETRIGGER`] ago. Then return the bus for the next network service.
    ///
    /// Refresh runs between services to avoid competing with the load. Log a failed
    /// coupler refresh and let the service proceed.
    pub(super) async fn bus(&mut self) -> &'a KnxBus {
        // A network service opens and ends the connectionless session
        // within itself, so between two of them it is free.
        if let Some(registration) = self.registration {
            registration.keep(self.bus, true).await;
        }

        for open in &mut self.open {
            if open.told.elapsed() < RETRIGGER {
                continue;
            }

            let action = open.action;

            if let Err(error) = tell(self.bus, open, Some(action)).await {
                log::warn!("could not keep coupler {} open: {error}", open.coupler.address);
            }
        }

        self.bus
    }

    /// Enable broadcast forwarding on each coupler that has an action in `path`.
    ///
    /// If a command fails, try to disable forwarding on every previously opened
    /// coupler in reverse order. Log any cleanup error and return the original
    /// error. Without cleanup, those couplers could continue forwarding broadcasts
    /// for ten minutes.
    pub(super) async fn open(&mut self, path: &OpenedPath) -> Result<()> {
        for opened in &path.couplers {
            let Some(action) = opened.action else { continue };

            let mut open = Open { coupler: opened.coupler.clone(), action, property: None, told: Instant::now() };
            if let Err(error) = tell(self.bus, &mut open, Some(action)).await {
                if let Err(closing) = self.close().await {
                    log::warn!("could not close the couplers of a path that did not open: {closing}");
                }

                return Err(error);
            }

            self.open.push(open);
        }

        Ok(())
    }

    /// Disable forwarding at `address` if this path enabled it for system
    /// broadcasts.
    pub(super) async fn close_for_system_broadcast(&mut self, address: IndividualAddress) -> Result<()> {
        let Some(index) = self
            .open
            .iter()
            .position(|open| open.coupler.address == address && open.action == CouplerAction::SystemBroadcast)
        else {
            return Ok(());
        };

        let mut open = self.open.remove(index);
        tell(self.bus, &mut open, None).await
    }

    /// Disable forwarding on all tracked couplers in reverse order. Attempt every
    /// coupler and return the first error.
    pub(super) async fn close(&mut self) -> Result<()> {
        let mut result = Ok(());

        while let Some(mut open) = self.open.pop() {
            if let Err(error) = tell(self.bus, &mut open, None).await
                && result.is_ok()
            {
                result = Err(error);
            }
        }

        result
    }
}

/// Send the forwarding command using the coupler's credentials.
///
/// An access key requires a transport connection for authorization. Other couplers
/// use connectionless management. Either session can use a tool key. A nonzero
/// function-property return code is logged separately from a failure to exchange the
/// command.
// TODO: restrict the routed APDU length to the coupler's while talking to
// it.
async fn tell(bus: &KnxBus, open: &mut Open, action: Option<CouplerAction>) -> Result<()> {
    let address = open.coupler.address;

    // The path's tool key secures this one conversation. A coupler the path
    // knows no key for is reached as the keyring has it.
    let under = match open.coupler.tool_key {
        Some(key) => LinkCredential::Entry(Box::new(
            SecurityEntry::with_credentials(DeviceSecurityMode::Secure, Some(key), None, None)
                .expect("an entry with a tool key is a valid secure entry"),
        )),
        None => LinkCredential::Keyring,
    };

    let mut session = match open.coupler.access_key {
        Some(key) => {
            let mut connection = bus.connect_device_under(address, under, false).await?;
            if let Err(error) = connection.authorize(&key.to_be_bytes()).await {
                let _ = connection.close().await;

                return Err(error);
            }

            Session::Connected(connection)
        }
        None => {
            let management = bus.network_management();
            management.open_session_under(address, under).await?;
            Session::Connectionless(management, address)
        }
    };

    let result = command(&mut session, open, action).await;

    session.close().await;
    result?;
    open.told = Instant::now();

    Ok(())
}

/// Resolve and cache the control property's address on first use, then send the
/// forwarding command.
async fn command(session: &mut Session<'_>, open: &mut Open, action: Option<CouplerAction>) -> Result<()> {
    let object = RouterObject::of(&open.coupler);

    let property = match open.property {
        Some(property) => property,
        None if open.coupler.features.extended_property_services => PropertyAddress::Extended {
            object_type: InterfaceObjectType::Router,
            object_instance: object.instance,
            property_id: object.property_id,
        },
        None => locate(session, object).await?,
    };

    open.property = Some(property);

    let result = session.command(property, &control(&open.coupler, action)).await?;

    if result.return_code != 0 {
        log::warn!("coupler {} answered its control command with {:#04x}", open.coupler.address, result.return_code);
    }

    Ok(())
}

/// Find the requested router-object instance by reading interface object types in
/// index order. Devices without extended property services require the index. Stop
/// at the first unanswered read.
async fn locate(session: &mut Session<'_>, object: RouterObject) -> Result<PropertyAddress> {
    let property_id =
        u8::try_from(object.property_id).expect("the coupler control properties have one-octet identifiers");
    let mut seen = 0;

    for object_index in 0..MAX_OBJECTS {
        let Ok(object_type) = session.object_type(object_index).await else { break };

        if object_type == u16::from(InterfaceObjectType::Router) {
            seen += 1;

            if seen == object.instance {
                return Ok(PropertyAddress::Indexed { object_index, property_id });
            }
        }
    }

    Err(BusError::Parse("the coupler has no router object for its control property"))
}

/// Management session used for coupler commands.
enum Session<'a> {
    Connected(DeviceConnection),
    Connectionless(NetworkManagement<'a>, IndividualAddress),
}

impl Session<'_> {
    async fn object_type(&mut self, object_index: u8) -> Result<u16> {
        let at = PropertyAddress::Indexed {
            object_index,
            property_id: u8::try_from(pid::OBJECT_TYPE).expect("PID_OBJECT_TYPE fits one octet"),
        };

        let value = match self {
            Self::Connected(connection) => connection.property_read(at, 1, 1).await?,
            Self::Connectionless(management, address) => management.property_read(*address, at, 1, 1).await?,
        };

        <[u8; 2]>::try_from(value.as_slice())
            .map(u16::from_be_bytes)
            .map_err(|_| BusError::Parse("an object type has two octets"))
    }

    async fn command(&mut self, property: PropertyAddress, data: &[u8]) -> Result<FunctionPropertyResult> {
        match self {
            Self::Connected(connection) => connection.function_property_command(property, data).await,
            Self::Connectionless(management, address) => {
                management.function_property_command(*address, property, data).await
            }
        }
    }

    /// End the session without replacing the result of the control command.
    async fn close(self) {
        match self {
            Self::Connected(connection) => {
                let _ = connection.close().await;
            }
            Self::Connectionless(management, _) => {
                let _ = management.close_session().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_download::path::CouplerFeatures;

    fn coupler(primary: Medium, secondary: Medium) -> PathCoupler {
        PathCoupler {
            address: IndividualAddress::new(1, 1, 0),
            primary,
            secondary,
            downwards: true,
            features: CouplerFeatures::default(),
            segment_coupler: false,
            tool_key: None,
            access_key: None,
        }
    }

    #[test]
    fn an_rf_coupler_takes_a_mode_on_its_second_router_object() {
        let rf = coupler(Medium::Tp1, Medium::Rf);

        assert_eq!(RouterObject::of(&rf), RouterObject { instance: 2, property_id: pid::router::RF_SBC_CONTROL });
        assert_eq!(control(&rf, None), [0]);
        assert_eq!(control(&rf, Some(CouplerAction::Broadcast)), [1]);
        assert_eq!(control(&rf, Some(CouplerAction::SystemBroadcast)), [2]);
    }

    #[test]
    fn a_knx_ip_router_takes_a_switch_on_its_first_router_object() {
        let router = coupler(Medium::Ip, Medium::Tp1);

        assert_eq!(RouterObject::of(&router), RouterObject { instance: 1, property_id: pid::router::IP_SBC_CONTROL });
        assert_eq!(control(&router, None), [0, 0, 0]);
        assert_eq!(control(&router, Some(CouplerAction::SystemBroadcast)), [0, 0, 1]);
    }
}

/// Exercise coupler forwarding and cleanup against a scripted bus.
#[cfg(all(test, feature = "project"))]
mod bus_tests {
    use tokio::sync::mpsc;
    use zweidraehte_download::path::{CouplerFeatures, OpenedCoupler};
    use zweidraehte_proto::messages::apdu::function_property::{FunctionPropertyHeader, FunctionPropertyResponse};
    use zweidraehte_proto::messages::apdu::property::{PropertyValueHeader, PropertyValueResponse};
    use zweidraehte_proto::messages::apdu::property_ext::{FunctionPropertyExtHeader, FunctionPropertyExtResponse};
    use zweidraehte_proto::messages::knx::{ApciCode, KnxMessageBuffer, Tpci};

    use super::*;
    use crate::ConnectorInfo;
    use crate::bus::driver::{BusCommand, ConnectionId, TlOpenResult};
    use crate::bus::frames;

    const TOOL: IndividualAddress = IndividualAddress::new(1, 1, 250);
    const COUPLER: IndividualAddress = IndividualAddress::new(1, 1, 0);

    fn path(coupler: PathCoupler, action: CouplerAction) -> OpenedPath {
        OpenedPath { couplers: vec![OpenedCoupler { coupler, action: Some(action) }] }
    }

    fn coupler(primary: Medium, secondary: Medium, features: CouplerFeatures) -> PathCoupler {
        PathCoupler {
            address: COUPLER,
            primary,
            secondary,
            downwards: true,
            features,
            segment_coupler: false,
            tool_key: None,
            access_key: None,
        }
    }

    /// Simulate a coupler with the supplied object types. Acknowledge control
    /// commands with return code 0 and record requests in arrival order.
    async fn peer(mut rx: mpsc::Receiver<BusCommand>, object_types: Vec<u16>) -> Vec<String> {
        let mut seen = Vec::new();

        while let Some(command) = rx.recv().await {
            match command {
                BusCommand::ConnectionlessOpen { dest, tx, .. } => {
                    seen.push(format!("session {dest}"));

                    let opened = TlOpenResult {
                        connection: ConnectionId::TEST,
                        secure_management: false,
                        remote_next_sequence: None,
                    };

                    assert!(tx.send(Ok(opened)).is_ok());
                }
                BusCommand::ConnectionlessClose { tx } => {
                    seen.push("end".into());
                    tx.send(()).expect("close reply");
                }
                BusCommand::Unconnected { frame, tx, .. } => {
                    let request = KnxMessageBuffer::from_buffer(frame);

                    let reply = match request.get_apci_code() {
                        ApciCode::PropertyValueRead => {
                            let header = PropertyValueHeader::parse(request.buf()).expect("property read");
                            seen.push(format!("object type of {}", header.object_idx));

                            match object_types.get(usize::from(header.object_idx)) {
                                Some(object_type) => {
                                    let value = object_type.to_be_bytes();
                                    Ok(frames::build_individual_frame(
                                        COUPLER,
                                        TOOL,
                                        Tpci::DataIndividual,
                                        ApciCode::PropertyValueResponse,
                                        PropertyValueHeader::MIN_MSG_LEN + value.len(),
                                        |buf| {
                                            let index = u8::try_from(header.object_idx).expect("a classic index");
                                            PropertyValueResponse::write(buf, index, 1, 1, 1, &value)
                                        },
                                    ))
                                }
                                None => Err(crate::BusError::Timeout),
                            }
                        }
                        ApciCode::FunctionPropertyCommand => {
                            let header = FunctionPropertyHeader::parse(request.buf()).expect("function property");
                            let data = header.data(request.buf()).to_vec();
                            seen.push(format!("command {}/{} {data:?}", header.object_idx, header.prop_id));

                            Ok(frames::build_individual_frame(
                                COUPLER,
                                TOOL,
                                Tpci::DataIndividual,
                                ApciCode::FunctionPropertyStateResponse,
                                FunctionPropertyResponse::msg_len(0),
                                |buf| FunctionPropertyResponse::write(buf, header.object_idx, header.prop_id, 0, &[]),
                            ))
                        }
                        ApciCode::FunctionPropertyExtCommand => {
                            let header = FunctionPropertyExtHeader::parse(request.buf()).expect("extended command");
                            let data = request.buf()[FunctionPropertyExtHeader::MIN_MSG_LEN..].to_vec();
                            seen.push(format!(
                                "command {}#{}/{} {data:?}",
                                header.object_type, header.object_instance, header.prop_id
                            ));

                            Ok(frames::build_individual_frame(
                                COUPLER,
                                TOOL,
                                Tpci::DataIndividual,
                                ApciCode::FunctionPropertyExtStateResponse,
                                FunctionPropertyExtResponse::msg_len(0),
                                |buf| {
                                    FunctionPropertyExtResponse::write(
                                        buf,
                                        header.object_type,
                                        header.object_instance,
                                        header.prop_id,
                                        0,
                                        &[],
                                    )
                                },
                            ))
                        }
                        other => panic!("unexpected request {other:?}"),
                    };

                    assert!(tx.send(reply).is_ok());
                }
                _ => panic!("unexpected bus command"),
            }
        }

        seen
    }

    #[tokio::test]
    async fn an_rf_coupler_is_told_by_index_on_its_second_router_object_and_switched_off_again() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let peer = tokio::spawn(peer(rx, vec![0, 6, 9, 6]));

        let mut couplers = OpenCouplers::new(&bus);
        let opened = path(coupler(Medium::Tp1, Medium::Rf, CouplerFeatures::default()), CouplerAction::SystemBroadcast);
        couplers.open(&opened).await.expect("the coupler opens");

        couplers.close().await.expect("the coupler closes");
        drop(bus);

        assert_eq!(peer.await.expect("peer runs"), [
            "session 1.1.0",
            "object type of 0",
            "object type of 1",
            "object type of 2",
            "object type of 3",
            "command 3/112 [2]",
            "end",
            // The router object is not looked for again.
            "session 1.1.0",
            "command 3/112 [0]",
            "end",
        ]);
    }

    #[tokio::test]
    async fn a_path_that_does_not_open_leaves_no_coupler_open() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));

        // No interface object answers, so a coupler that has to be searched
        // for its router object cannot be told.
        let peer = tokio::spawn(peer(rx, Vec::new()));

        let mut couplers = OpenCouplers::new(&bus);
        let told_by_type = CouplerFeatures { extended_property_services: true, ..Default::default() };
        let mut searched = coupler(Medium::Tp1, Medium::Rf, CouplerFeatures::default());
        searched.address = IndividualAddress::new(1, 2, 0);

        let opened = OpenedPath {
            couplers: vec![
                OpenedCoupler {
                    coupler: coupler(Medium::Ip, Medium::Tp1, told_by_type),
                    action: Some(CouplerAction::SystemBroadcast),
                },
                OpenedCoupler { coupler: searched, action: Some(CouplerAction::SystemBroadcast) },
            ],
        };
        couplers.open(&opened).await.expect_err("the second coupler cannot be told");

        // Nothing is left for the caller to close.
        couplers.close().await.expect("nothing to close");
        drop(bus);

        assert_eq!(peer.await.expect("peer runs"), [
            "session 1.1.0",
            "command 6#1/120 [0, 0, 1]",
            "end",
            "session 1.2.0",
            "object type of 0",
            "end",
            "session 1.1.0",
            "command 6#1/120 [0, 0, 0]",
            "end",
        ]);
    }

    #[tokio::test]
    async fn a_knx_ip_router_with_extended_services_is_told_by_object_type() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let peer = tokio::spawn(peer(rx, Vec::new()));

        let mut couplers = OpenCouplers::new(&bus);
        let features = CouplerFeatures { extended_property_services: true, ..Default::default() };
        let opened = path(coupler(Medium::Ip, Medium::Tp1, features), CouplerAction::SystemBroadcast);
        couplers.open(&opened).await.expect("the router opens");

        couplers.close_for_system_broadcast(COUPLER).await.expect("the router stops converting");

        // Nothing is left open to close.
        couplers.close().await.expect("nothing to close");
        drop(bus);

        assert_eq!(peer.await.expect("peer runs"), [
            "session 1.1.0",
            "command 6#1/120 [0, 0, 1]",
            "end",
            "session 1.1.0",
            "command 6#1/120 [0, 0, 0]",
            "end",
        ]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_coupler_is_told_again_once_its_command_is_thirty_seconds_old() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let peer = tokio::spawn(peer(rx, Vec::new()));

        let mut couplers = OpenCouplers::new(&bus);
        let features = CouplerFeatures { extended_property_services: true, ..Default::default() };
        let opened = path(coupler(Medium::Tp1, Medium::Rf, features), CouplerAction::Broadcast);
        couplers.open(&opened).await.expect("the coupler opens");
        tokio::time::advance(Duration::from_secs(29)).await;
        couplers.bus().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        couplers.bus().await;
        drop(couplers);
        drop(bus);

        let told = peer.await.expect("peer runs");

        assert_eq!(told.iter().filter(|line| line.starts_with("command")).count(), 2, "{told:?}");
    }
}
