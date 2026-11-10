//! Individual address serial number service AL extension.
//!
//! Handles `A_IndividualAddressSerialNumber_Read` and
//! `A_IndividualAddressSerialNumber_Write` — serial-number-based address
//! assignment via broadcast.
//!
//! # Usage
//!
//! ```rust,ignore
//! type AlExtensions = IndividualAddressSerialNumberService;
//! ```

use crate::buffers::Buffer;
use crate::context::layer::ResponseTarget;
use crate::{
    HasSecurityMode, StackState,
    definition::StackDefinition,
    service::{AlCtx, ApciHandler},
};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::{
    apdu::device::{
        IndividualAddressSerialNumberRead, IndividualAddressSerialNumberResponse, IndividualAddressSerialNumberWrite,
    },
    knx::{ApciCode, KnxMessageBuffer, ServiceType},
};

use crate::logging::{debug, error, trace, warn};

/// AL service extension for serial-number-based individual address services.
///
/// Handles:
/// - `A_IndividualAddressSerialNumber_Read` — respond if serial matches
/// - `A_IndividualAddressSerialNumber_Write` — set address if serial matches
/// - `A_IndividualAddressSerialNumber_Response` — ignored (we send these)
#[derive(Default)]
pub struct IndividualAddressSerialNumberService;

impl<D: StackDefinition> ApciHandler<D> for IndividualAddressSerialNumberService {
    fn try_handle_apci(&self, apci: ApciCode, msg: &KnxMessageBuffer<Buffer<'static>>, ctx: &AlCtx<'_, D>) -> bool {
        match apci {
            ApciCode::IndividualAddressSerialNumberRead => {
                handle_read::<D>(msg, ctx);
                true
            }
            ApciCode::IndividualAddressSerialNumberWrite => {
                handle_write::<D>(msg, ctx);
                true
            }
            ApciCode::IndividualAddressSerialNumberResponse => {
                debug!("AL ignoring IndividualAddressSerialNumberResponse (response APCI)");
                true
            }
            _ => false,
        }
    }
}

// Both services are broadcast services (03/03/07 §3.2.4, §3.2.5), but a
// secured request arrives on an open medium in system broadcast mode: the
// tool sends it with the S-AL's System Broadcast flag set, which a TP1/RF
// Media Coupler forwards as system broadcast and which an RF or PL110 device
// must accept exactly then (03/03/07 §5.2.1.3, Table 9; the link layer
// already drops secured system broadcasts without the flag). Either mode is
// therefore accepted, and a response goes out in the request's mode.

fn handle_read<D: StackDefinition>(ind: &KnxMessageBuffer<Buffer<'static>>, ctx: &AlCtx<'_, D>) {
    if !matches!(ind.service_type(), ServiceType::T_Broadcast_Ind | ServiceType::T_SystemBroadcast_Ind) {
        warn!("AL IndividualAddressSerialNumberRead with unexpected service type: {:?}", ind.service_type());

        return;
    }

    let Some(received_serial) = IndividualAddressSerialNumberRead::serial_number(ind.buf()) else {
        error!("IndividualAddressSerialNumberRead message too short: {}", ind.len());

        return;
    };

    if received_serial != ctx.base.state.serial_number() {
        trace!("AL IndividualAddressSerialNumberRead ignored (serial mismatch)");

        return;
    }

    debug!("AL IndividualAddressSerialNumberRead: serial matches, sending response");

    let serial: &[u8; 6] = ctx.base.state.serial_number();
    ctx.respond_to(
        ind,
        ResponseTarget::Broadcast(None),
        ApciCode::IndividualAddressSerialNumberResponse,
        IndividualAddressSerialNumberResponse::MSG_LEN,
        |buf| IndividualAddressSerialNumberResponse::write_serial(buf, serial),
    );
}

fn handle_write<D: StackDefinition>(ind: &KnxMessageBuffer<Buffer<'static>>, ctx: &AlCtx<'_, D>) {
    if !matches!(ind.service_type(), ServiceType::T_Broadcast_Ind | ServiceType::T_SystemBroadcast_Ind) {
        warn!("AL IndividualAddressSerialNumberWrite with unexpected service type: {:?}", ind.service_type());

        return;
    }

    let buf = ind.buf();

    let Some(received_serial) = IndividualAddressSerialNumberWrite::serial_number(buf) else {
        error!("IndividualAddressSerialNumberWrite message too short: {}", ind.len());

        return;
    };

    if received_serial != ctx.base.state.serial_number() {
        trace!("AL IndividualAddressSerialNumberWrite ignored (serial mismatch)");

        return;
    }

    // Access policy 3FF/00C.
    use zweidraehte_proto::access::AccessPolicy;

    let security_on = ctx.base.state.security_mode_enabled();
    if !AccessPolicy::OPEN_OFF_TOOL_ON.can_write(&ctx.base.access, security_on) {
        debug!("AL IndividualAddressSerialNumberWrite denied by access policy");

        return;
    }

    let new_addr_bytes = IndividualAddressSerialNumberWrite::address_bytes(buf)
        .expect("length already validated by serial_number check");
    let new_addr = IndividualAddress::from_bytes(new_addr_bytes);

    debug!("AL IndividualAddressSerialNumberWrite: setting address to {}", new_addr);
    ctx.base.state.set_individual_address(new_addr);
}
