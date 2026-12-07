//! Tool registration on the downstream side of a segment coupler.
//!
//! A segment coupler divides a line into a main segment and a sub-segment
//! and passes an individually addressed frame down only to the device
//! addresses of its filter table (AN195). A tool plugged into the
//! sub-segment for a while is in no such table: frames to it from beyond
//! the coupler are dropped, and so is every answer of a device it manages
//! there.
//!
//! The coupler therefore keeps one temporary address besides its table.
//! The tool sets it to its own device address by a command to the function
//! property `PID_TEMP_DA_FILTER_CONTROL` of the coupler's secondary router
//! object (AN195 §2.4.2.2). The coupler revokes the address 60 seconds
//! after the last such command, so the tool repeats the command while it
//! works and clears the address when it is done.
//!
//! [`SegmentRegistration`] tracks the registration. Call
//! [`keep`](SegmentRegistration::keep) between management services to renew it when
//! due and avoid competing for the bus.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::pid;

use crate::bus::driver::LinkCredential;
use crate::bus::{BusError, BusResult as Result, FunctionPropertyResult, KnxBus, PropertyAddress, ScannedCoupler};
use crate::security::{DeviceSecurityMode, SecurityEntry};

/// Refresh halfway through the coupler's 60-second lease to allow time for a retry.
const RENEW: Duration = Duration::from_secs(30);

/// The command's reserved octet and its service: set the temporary
/// address to the device address that follows, or clear it.
const SET: [u8; 2] = [0x00, 0x00];
const CLEAR: [u8; 2] = [0x00, 0x01];

/// The tool's temporary address in the segment coupler above it.
pub struct SegmentRegistration {
    coupler: IndividualAddress,
    /// The control property, in the coupler's secondary router object.
    property: PropertyAddress,
    /// Tool address for which the coupler forwards individual telegrams.
    device_address: u8,
    state: Mutex<State>,
}

/// Mutable registration state. Release the lock before issuing bus requests.
struct State {
    /// Optional tool key for managing the coupler.
    tool_key: Option<[u8; 16]>,
    /// Time of the last successful registration command.
    told: Instant,
}

impl std::fmt::Debug for SegmentRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentRegistration")
            .field("coupler", &self.coupler)
            .field("device_address", &self.device_address)
            .finish_non_exhaustive()
    }
}

impl SegmentRegistration {
    /// Register the tool's address with `coupler` so it forwards frames destined for
    /// the tool. Use `tool_key` for secure management when supplied.
    ///
    /// # Errors
    ///
    /// A tool at device address 0, which a coupler takes no temporary
    /// address for; a coupler that does not answer or refuses the command.
    pub async fn register(bus: &KnxBus, coupler: &ScannedCoupler, tool_key: Option<[u8; 16]>) -> Result<Self> {
        let device_address = bus.assigned_address().device();
        if device_address == 0 {
            return Err(BusError::Unsupported("a tool at device address 0 cannot register at a segment coupler"));
        }

        let property_id = u8::try_from(pid::router::TEMP_DA_FILTER_CONTROL)
            .expect("the temporary address control has a one-octet identifier");
        let registration = Self {
            coupler: coupler.address,
            // The scan's answer names the object, so it is not searched
            // for.
            property: PropertyAddress::Indexed { object_index: coupler.secondary_object, property_id },
            device_address,
            state: Mutex::new(State { tool_key, told: Instant::now() }),
        };
        registration.set(bus).await?;

        Ok(registration)
    }

    /// Address of the coupler holding the registration.
    pub fn coupler(&self) -> IndividualAddress {
        self.coupler
    }

    /// Renew the registration if due.
    ///
    /// Secure renewal requires the bus's connectionless session. If the caller is
    /// using that session, defer renewal. Log a failed renewal and retry on the next
    /// call so the current network service can proceed.
    // TODO: a secured coupler is not renewed while the caller manages a
    // device over the connectionless session; the bus has one such
    // session only.
    pub async fn keep(&self, bus: &KnxBus, session_free: bool) {
        let (due, secured) = {
            let state = self.state();
            (state.told.elapsed() >= RENEW, state.tool_key.is_some())
        };
        if !due || (secured && !session_free) {
            return;
        }

        if let Err(error) = self.set(bus).await {
            log::warn!("could not renew the registration at segment coupler {}: {error}", self.coupler);
        }
    }

    /// Register again with the new tool key after programming the coupler.
    pub async fn rekey(&self, bus: &KnxBus, tool_key: Option<[u8; 16]>) -> Result<()> {
        self.state().tool_key = tool_key;
        self.set(bus).await
    }

    /// Clear the tool's temporary forwarding address when management is complete.
    pub async fn clear(self, bus: &KnxBus) -> Result<()> {
        self.command(bus, &CLEAR).await.map(|_| ())
    }

    async fn set(&self, bus: &KnxBus) -> Result<()> {
        let result = self.command(bus, &[SET[0], SET[1], self.device_address]).await?;

        // A coupler that refuses has not set the address, and nothing
        // from beyond it reaches the tool.
        if result.return_code != 0 {
            log::warn!("segment coupler {} refused the tool's address with {:#04x}", self.coupler, result.return_code);

            return Err(BusError::UnexpectedResponse);
        }

        self.state().told = Instant::now();

        Ok(())
    }

    /// Send a connectionless control command. A secure coupler requires a session
    /// using its tool key. A plaintext coupler can receive the command without
    /// taking over an existing session.
    async fn command(&self, bus: &KnxBus, data: &[u8]) -> Result<FunctionPropertyResult> {
        let management = bus.network_management();
        let tool_key = self.state().tool_key;

        let Some(key) = tool_key else {
            return management.function_property_command(self.coupler, self.property, data).await;
        };

        let under = LinkCredential::Entry(Box::new(
            SecurityEntry::with_credentials(DeviceSecurityMode::Secure, Some(key), None, None)
                .expect("an entry with a tool key is a valid secure entry"),
        ));
        management.open_session_under(self.coupler, under).await?;
        let result = management.function_property_command(self.coupler, self.property, data).await;
        let _ = management.close_session().await;
        result
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // The state is plain data; a holder that panicked left it whole.
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The scan and the registration over a scripted bus.
#[cfg(all(test, feature = "download"))]
mod tests {
    use tokio::sync::mpsc;
    use zweidraehte_proto::messages::apdu::function_property::{FunctionPropertyHeader, FunctionPropertyResponse};
    use zweidraehte_proto::messages::apdu::network_parameter::NetworkParameterInfoReport;
    use zweidraehte_proto::messages::knx::{ApciCode, DestinationAddress, KnxMessageBuffer, Tpci};

    use super::*;
    use crate::ConnectorInfo;
    use crate::bus::driver::{BusCommand, ConnectionId, TlOpenResult};
    use crate::bus::frames;

    const TOOL: IndividualAddress = IndividualAddress::new(1, 1, 250);
    const COUPLER: IndividualAddress = IndividualAddress::new(1, 1, 30);
    const KEY: [u8; 16] = [0x5A; 16];

    /// A coupler's answer to the scan: the request's object type, PID and
    /// test info, then the result.
    fn answer(from: IndividualAddress, object_type: u16, result: &[u8]) -> Vec<u8> {
        let payload = [&[0x01, 0x01, 0x00][..], result].concat();
        frames::build_local_broadcast_frame(
            from,
            ApciCode::NetworkParameterInfoReport,
            NetworkParameterInfoReport::msg_len(payload.len()),
            |buf| NetworkParameterInfoReport::write(buf, object_type, 1, &payload),
        )
    }

    /// Simulate the supplied scan responses and command return code. Record the
    /// tool's requests in order.
    async fn peer(mut rx: mpsc::Receiver<BusCommand>, answers: Vec<Vec<u8>>, return_code: u8) -> Vec<String> {
        let mut seen = Vec::new();

        while let Some(command) = rx.recv().await {
            match command {
                BusCommand::Scan { frame, tx, .. } => {
                    let request = KnxMessageBuffer::from_buffer(frame);

                    assert_eq!(request.get_apci_code(), ApciCode::NetworkParameterRead);
                    assert_eq!(request.get_dest_addr(), DestinationAddress::Broadcast);

                    let asked = NetworkParameterInfoReport::parse(request.buf()).expect("a scan request");
                    seen.push(format!(
                        "scan hops {} type {} pid {} {:?}",
                        request.get_hop_count(),
                        asked.object_type,
                        asked.property_id,
                        asked.payload(request.buf())
                    ));

                    assert!(tx.send(Ok(answers.clone())).is_ok());
                }
                BusCommand::ConnectionlessOpen { dest, tx, .. } => {
                    seen.push(format!("session {dest}"));

                    let opened = TlOpenResult {
                        connection: ConnectionId::TEST,
                        secure_management: true,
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
                    assert_eq!(request.get_apci_code(), ApciCode::FunctionPropertyCommand);

                    let header = FunctionPropertyHeader::parse(request.buf()).expect("function property");
                    let data = header.data(request.buf()).to_vec();
                    seen.push(format!(
                        "command to {} {}/{} {data:?}",
                        match request.get_dest_addr() {
                            DestinationAddress::Individual(address) => address.to_string(),
                            other => format!("{other:?}"),
                        },
                        header.object_idx,
                        header.prop_id
                    ));

                    let reply = frames::build_individual_frame(
                        COUPLER,
                        TOOL,
                        Tpci::DataIndividual,
                        ApciCode::FunctionPropertyStateResponse,
                        FunctionPropertyResponse::msg_len(0),
                        |buf| FunctionPropertyResponse::write(buf, header.object_idx, header.prop_id, return_code, &[]),
                    );

                    assert!(tx.send(Ok(reply)).is_ok());
                }
                _ => panic!("unexpected bus command"),
            }
        }

        seen
    }

    fn scanned() -> ScannedCoupler {
        ScannedCoupler {
            address: COUPLER,
            primary_object: 6,
            secondary_object: 7,
            coupler_type: 2,
            heard_on_secondary: true,
        }
    }

    #[tokio::test]
    async fn the_tool_is_below_the_segment_coupler_that_hears_it_on_its_secondary_side() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let answers = vec![
            // The line coupler hears the tool below itself too, and is no
            // segment coupler whatever type it reports.
            answer(IndividualAddress::new(1, 1, 0), 6, &[1, 2, 2, 2]),
            // A bridge filters no device addresses.
            answer(IndividualAddress::new(1, 1, 5), 6, &[3, 4, 0, 2]),
            // A segment coupler that hears the tool on its primary side
            // has its sub-segment elsewhere.
            answer(IndividualAddress::new(1, 1, 20), 6, &[6, 7, 2, 1]),
            // The one above the tool, twice: a repeated frame.
            answer(COUPLER, 6, &[6, 7, 2, 2]),
            answer(COUPLER, 6, &[6, 7, 2, 2]),
            // Another device's report of something else, and an answer
            // too short to be one.
            answer(IndividualAddress::new(1, 1, 40), 17, &[0, 0, 2, 2]),
            answer(IndividualAddress::new(1, 1, 41), 6, &[6, 7, 2]),
        ];
        let peer = tokio::spawn(peer(rx, answers, 0));

        let network = bus.network_management();
        let couplers = network.scan_couplers().await.expect("the scan runs");

        assert_eq!(couplers.iter().map(|coupler| coupler.address.to_string()).collect::<Vec<_>>(), [
            "1.1.0", "1.1.5", "1.1.20", "1.1.30"
        ]);
        assert_eq!(network.outbound_segment_coupler().await.expect("the scan runs"), Some(scanned()));

        drop(bus);

        // The request stays on the tool's segment, and asks for answers
        // that do too.
        assert_eq!(peer.await.expect("peer runs")[0], "scan hops 0 type 6 pid 1 [1, 1, 0]");
    }

    #[tokio::test]
    async fn a_tool_on_the_main_segment_is_below_no_segment_coupler() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let answers = vec![
            answer(IndividualAddress::new(1, 1, 0), 6, &[1, 2, 0, 2]),
            answer(COUPLER, 6, &[6, 7, 2, 1]),
            // A segment coupler of another line cannot be above the tool.
            answer(IndividualAddress::new(1, 2, 30), 6, &[6, 7, 2, 2]),
        ];
        let peer = tokio::spawn(peer(rx, answers, 0));

        assert_eq!(bus.network_management().outbound_segment_coupler().await.expect("the scan runs"), None);

        drop(bus);
        peer.await.expect("peer runs");
    }

    #[tokio::test(start_paused = true)]
    async fn the_tool_sets_its_address_renews_it_when_due_and_clears_it() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let peer = tokio::spawn(peer(rx, Vec::new(), 0));

        let registration = SegmentRegistration::register(&bus, &scanned(), None).await.expect("the coupler takes it");

        assert_eq!(registration.coupler(), COUPLER);

        tokio::time::advance(Duration::from_secs(29)).await;
        registration.keep(&bus, true).await;
        tokio::time::advance(Duration::from_secs(2)).await;

        // A plain coupler needs no session, so a taken one is no obstacle.
        registration.keep(&bus, false).await;
        registration.keep(&bus, false).await;
        registration.clear(&bus).await.expect("the coupler clears it");
        drop(bus);

        assert_eq!(peer.await.expect("peer runs"), [
            // The secondary router object the scan named, the temporary
            // address control, and the tool's device address.
            "command to 1.1.30 7/69 [0, 0, 250]",
            "command to 1.1.30 7/69 [0, 0, 250]",
            "command to 1.1.30 7/69 [0, 1]",
        ]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_secured_coupler_is_told_over_a_session_and_only_while_that_is_free() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let peer = tokio::spawn(peer(rx, Vec::new(), 0));

        let registration =
            SegmentRegistration::register(&bus, &scanned(), Some(KEY)).await.expect("the coupler takes it");
        tokio::time::advance(Duration::from_secs(31)).await;

        // The caller manages a device over the session: it is left alone.
        registration.keep(&bus, false).await;
        registration.keep(&bus, true).await;

        // The coupler was loaded and is plain now.
        registration.rekey(&bus, None).await.expect("the coupler takes it again");
        drop(bus);

        let set = "command to 1.1.30 7/69 [0, 0, 250]";

        assert_eq!(peer.await.expect("peer runs"), ["session 1.1.30", set, "end", "session 1.1.30", set, "end", set]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_devices_services_keep_the_registration_alive() {
        use zweidraehte_download::access::DeviceManagement;

        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let peer = tokio::spawn(peer(rx, Vec::new(), 0));
        let registration = SegmentRegistration::register(&bus, &scanned(), None).await.expect("the coupler takes it");

        let mut device =
            crate::bus::BusDeviceManagement::new(&bus, IndividualAddress::new(1, 1, 7)).below(Some(&registration));

        // A wait that outlasts the renewal period, and the service after
        // it: the registration is renewed before that one goes out.
        device.delay(31_000).await;
        device.delay(0).await;
        device.delay(0).await;
        drop(device);
        drop(bus);

        assert_eq!(peer.await.expect("peer runs").len(), 2);
    }

    #[tokio::test]
    async fn a_coupler_that_refuses_and_a_tool_without_a_device_address_are_no_registration() {
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(TOOL, 64));
        let refusing = tokio::spawn(peer(rx, Vec::new(), 0xF8));

        assert!(SegmentRegistration::register(&bus, &scanned(), None).await.is_err());

        drop(bus);

        assert_eq!(refusing.await.expect("peer runs").len(), 1);

        // A coupler takes no temporary address of zero, so it is not asked.
        let (bus, rx) = KnxBus::scripted(ConnectorInfo::new(IndividualAddress::new(1, 1, 0), 64));

        let unasked = tokio::spawn(peer(rx, Vec::new(), 0));

        assert!(SegmentRegistration::register(&bus, &scanned(), None).await.is_err());

        drop(bus);

        assert!(unasked.await.expect("peer runs").is_empty());
    }
}
