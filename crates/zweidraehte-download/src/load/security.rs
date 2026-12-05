//! Security reconciliation: bring a secure-capable device's Data Secure
//! mode and tool key to what the project wants, before the download.
//!
//! Product support, the security the project wants and the security of the
//! connection are three separate things. A secure-capable device may run
//! with its mode off; then it is managed plainly and the build's secure-only
//! controls are skipped. Reconciliation finds a key the device answers to,
//! reads its mode and switches mode and key as needed:
//!
//! ```text
//! connectionless identification (serial, replacement) -> already off? done
//!   -> key trials: last loaded key, FDSK, project tool key
//!   -> read mode -> off->on: enable, write tool key
//!                   on->off: factory reset (erase 7), reconnect under the
//!                            FDSK, IP Secure reset, mode off, FDSK as tool
//!                            key
//! ```
//!
//! A device that answers, but not under the key the last load left it
//! with, is not what the project records: it was reset, or loaded from
//! elsewhere. The caller decides whether the load goes on; if it does, the
//! project's tool key is written whatever the device holds, and the device
//! is downloaded in full.
//!
//! A device that answers with another serial number than the one loaded
//! before replaces that device ([`replace`]). The project's FDSK is the
//! predecessor's, so the replacement's comes from its certificate, asked
//! for before any key is tried, and the replacement gets the tool key the
//! caller gives it.
//!
//! Secrets are written only over the secured connection they are meant for;
//! the interpreter keeps its own guard for secure-only controls.

use zweidraehte_util::secret::SecretBytes;

use super::{LoadCallbacks, LoadError, LoadRequest, Replacement, read_serial};
use crate::access::{AccessErrorKind, Credential, DeviceManagement, ObjectSelector};
use crate::state::{DeviceProgrammingState, LoadedKey};

/// The security interface object and its mode function property.
const SECURITY_OBJECT: ObjectSelector = ObjectSelector::Type { object_type: 17, occurrence: 0 };
const SECURITY_MODE: u16 = 51;
/// `PID_SEQUENCE_NUMBER_SENDING`: the next sequence number the device
/// sends with, six octets.
const SEQUENCE_NUMBER_SENDING: u16 = 59;
/// A device answers synchronisation requests at most this often.
const SYNC_SPACING_MS: u32 = 1200;
/// Factory reset keeping the individual address.
const FACTORY_RESET_KEEP_ADDRESS: u8 = 7;
/// The KNXnet/IP parameter object and its IP Secure properties: the
/// service-family security function, the device authentication code, the
/// password hashes and the tunnelling users.
const IP_OBJECT: ObjectSelector = ObjectSelector::Type { object_type: 11, occurrence: 0 };
const SECURED_SERVICE_FAMILIES: u16 = 94;
const DEVICE_AUTHENTICATION_CODE: u16 = 92;
const PASSWORD_HASHES: u16 = 93;
const TUNNELLING_USERS: u16 = 97;
/// The service families IP Secure can secure: device management (3),
/// tunnelling (4) and routing (5).
const IP_SECURE_FAMILIES: [u8; 3] = [3, 4, 5];
/// The hash of the empty password, every password hash's factory value:
/// `PBKDF2(HMAC-SHA256, "", "user-password.1.secure.ip.knx.org", 65536, 128)`.
const EMPTY_PASSWORD_HASH: [u8; 16] =
    [0xE9, 0xC3, 0x04, 0xB9, 0x14, 0xA3, 0x51, 0x75, 0xFD, 0x7D, 0x1C, 0x67, 0x3A, 0xB5, 0x2F, 0xE1];

/// How the rest of the load connects, and whether erased data must be
/// downloaded in full again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reconciled {
    pub credential: Credential,
    pub reload_in_full: bool,
}

const PLAIN: Reconciled = Reconciled { credential: Credential::Plain, reload_in_full: false };

/// The FDSK and tool key of the device the load is talking to.
///
/// The project's, until the device turns out to replace the one the
/// project loaded: then the FDSK the replacement's certificate gives and
/// the tool key the caller gives it ([`replace`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeviceKeys {
    pub fdsk: Option<[u8; 16]>,
    pub tool_key: Option<[u8; 16]>,
}

impl DeviceKeys {
    /// The keys in effect: those of a replacement, else the project's.
    pub(super) fn of(request: LoadRequest<'_>, replaced: Option<DeviceKeys>) -> Self {
        let keys = &request.device.keys;
        replaced.unwrap_or(Self { fdsk: keys.fdsk().copied(), tool_key: keys.tool_key().copied() })
    }
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceKeys")
            .field("fdsk", &self.fdsk.map(|_| "…"))
            .field("tool_key", &self.tool_key.map(|_| "…"))
            .finish()
    }
}

/// The device answering with serial number `current` replaces the device
/// `previous` the project loaded, where it is to be secured: the caller
/// decides whether it may be loaded in its place.
///
/// Going on forgets what the project recorded of the predecessor: the key
/// it was left with and everything it had loaded, which the replacement
/// holds none of. The replacement's FDSK is asked for at once, before any
/// key is tried: the project's FDSK is the predecessor's, and a key tried
/// on the wrong device teaches nothing. Without one the load stops.
/// Returns the replacement's keys: its FDSK, and the tool key the caller
/// gives it, else the project's.
pub(super) async fn replace<C: LoadCallbacks>(
    state: &mut DeviceProgrammingState,
    previous: [u8; 6],
    current: [u8; 6],
    project_tool_key: Option<[u8; 16]>,
    callbacks: &mut C,
) -> Result<DeviceKeys, LoadError> {
    let Replacement::Accepted { tool_key } = callbacks.confirm_replacement(previous, current).await else {
        return Err(LoadError::ReplacementDeclined { previous, current });
    };

    state.loaded_key = LoadedKey::Unknown;
    state.individual_address_loaded = false;
    state.medium_config_loaded = false;
    state.application_program_loaded = false;
    state.parameters_loaded = false;
    state.communication_part_loaded = false;
    state.serial_number = Some(current);

    let fdsk =
        callbacks.device_certificate(current).await.ok_or(LoadError::DeviceCertificateMissing { serial: current })?;

    Ok(DeviceKeys { fdsk: Some(fdsk), tool_key: tool_key.or(project_tool_key) })
}

/// Requested security configuration for the device.
#[derive(Clone, Copy)]
struct Wanted {
    /// Whether the device is to run in secure mode. KNX IP Secure runs
    /// over Data Secure management, so it needs the mode as much as
    /// application security does.
    secure: bool,
    /// The tool key the project holds for the device.
    tool_key: Option<[u8; 16]>,
}

/// Reconcile the device's security with the project's, leaving the
/// connection closed, and say how the download connects.
///
/// Four phases, each of which may end the reconciliation: identify the
/// device, settle one that runs plainly as wanted, find the key another one
/// answers to, and switch its mode and key where they differ.
///
/// `supplied_fdsk` takes the FDSK the caller handed over for the device,
/// where it had to and the device answered under it. `replaced` takes the
/// keys of a device that replaces the one the project loaded.
// TODO: network downloads' own initialization order, IP Secure, and access
// keys on secured connections.
pub(super) async fn reconcile<D: DeviceManagement, C: LoadCallbacks>(
    device: &mut D,
    request: LoadRequest<'_>,
    state: &mut DeviceProgrammingState,
    supplied_fdsk: &mut Option<SecretBytes>,
    replaced: &mut Option<DeviceKeys>,
    callbacks: &mut C,
) -> Result<Reconciled, LoadError> {
    if !secure_capable(request.device) {
        return Ok(PLAIN);
    }

    let project = &request.device.keys;
    let secure = project.application_security().is_some() || project.ip_secure().is_some();

    let identified = identify(device, request, state, secure, replaced, callbacks).await?;

    let keys = DeviceKeys::of(request, *replaced);

    let wanted = Wanted { secure, tool_key: keys.tool_key };
    if let Some(settled) = settle(device, request, state, &identified, wanted).await? {
        return Ok(settled);
    }

    let key = match find_key(device, request, state, keys).await? {
        Some(key) => key,
        // A device that should run plainly, without an FDSK to reset it
        // with, may simply answer plainly.
        None if !wanted.secure && keys.fdsk.is_none() => {
            reach(device, request, false, &Credential::Plain).await?;
            device.disconnect().await?;
            state.loaded_key = LoadedKey::None;

            return Ok(PLAIN);
        }
        // A device that is to be secured and answers none of the project's
        // keys answers its FDSK alone: it was reset to its factory state
        // since it was loaded, or never loaded. Where the project has no
        // FDSK for it, the caller may have the device's certificate. The
        // connection that proves the key is the one that switches mode and
        // key, as for any other key found.
        None if wanted.secure && keys.fdsk.is_none() => {
            let serial = state.serial_number.filter(|serial| *serial != [0; 6]).ok_or(LoadError::KeyDidNotWork)?;
            let fdsk = callbacks.device_certificate(serial).await.ok_or(LoadError::KeyDidNotWork)?;

            match reach_for_security(device, request, &Credential::secure(fdsk, Some(serial))).await {
                Ok(()) => {}
                Err(error) if error.kind == AccessErrorKind::NoSecureResponse => {
                    let _ = device.disconnect().await;

                    return Err(LoadError::KeyDidNotWork);
                }
                Err(error) => return Err(error.into()),
            }

            *supplied_fdsk = Some(fdsk.into());

            fdsk
        }
        None => return Err(LoadError::KeyDidNotWork),
    };

    let mut reconciled = switch(device, request, state, key, wanted, keys.fdsk, callbacks).await?;

    // A replacement holds nothing of what its predecessor was loaded
    // with. The FDSK its certificate gave is the caller's to keep where
    // the device answered under it.
    if let Some(replacement) = replaced {
        reconciled.reload_in_full = true;

        if replacement.fdsk == Some(key) {
            *supplied_fdsk = Some(key.into());
        }
    }

    // Later connections synchronise again; give the device its spacing.
    device.delay(SYNC_SPACING_MS).await;

    Ok(reconciled)
}

/// Phase 1: identify the device connectionlessly, and say under which
/// credential it was asked.
///
/// Under the key it was left with, where the project knows one, since a
/// device in secure mode answers only under its key; otherwise plainly. A
/// device that does not answer its recorded key is not asked again
/// plainly: it stays unidentified, and the key trials find what it answers
/// to. A device answering with another serial number than the one
/// programmed before is a replacement; its predecessor's key is forgotten.
/// The caller is asked about a replacement only where the device is to
/// run in secure mode (`secure`): that is where a wrong device would be
/// given the project's keys ([`replace`], which fills `replaced`). One that
/// is to run plainly is taken as it is.
async fn identify<D: DeviceManagement, C: LoadCallbacks>(
    device: &mut D,
    request: LoadRequest<'_>,
    state: &mut DeviceProgrammingState,
    secure: bool,
    replaced: &mut Option<DeviceKeys>,
    callbacks: &mut C,
) -> Result<Credential, LoadError> {
    let recorded = state.loaded_key.key().copied();

    let credential = match recorded {
        Some(key) => Credential::secure(key, state.serial_number),
        None => Credential::Plain,
    };

    // Only a device that is not there ends the load here. Whatever else
    // keeps it from being identified (a key it does not answer, a
    // coupler on the way that cannot be told how to reach it) leaves it
    // unidentified, and what follows fails where it cannot go on.
    let serial = match reach(device, request, true, &credential).await {
        Ok(()) => read_serial(device).await.ok().flatten(),
        Err(error) if error.kind == AccessErrorKind::DeviceNotFound => return Err(error.into()),
        Err(_) => None,
    };

    if device.is_connected() {
        device.disconnect().await?;
    }

    let serial = serial.filter(|serial| *serial != [0; 6]);

    if let (Some(previous), Some(current)) = (state.serial_number, serial)
        && previous != current
    {
        if secure {
            let project_tool_key = request.device.keys.tool_key().copied();
            *replaced = Some(replace(state, previous, current, project_tool_key, callbacks).await?);
        } else {
            state.loaded_key = LoadedKey::Unknown;
        }
    }

    if serial.is_some() {
        state.serial_number = serial;
    }

    Ok(credential)
}

/// Phase 2: settle a device that is to run plainly and does. `None` when
/// the device needs a key found.
///
/// Only a device that is to run plainly is asked its mode here, under the
/// credential that identified it: with the mode off nothing is left to do,
/// and no key has to be found for it. A mode that cannot be read settles
/// nothing, whatever the reason; the key trials follow.
///
/// A device that is to be secured is not asked here. The key trials reach
/// it under the key it was left with first, and the connection that finds
/// the key reads the mode once ([`switch`]), where a read that fails ends
/// the load. Asking here too would read the mode twice, on two connections
/// under the same key.
async fn settle<D: DeviceManagement>(
    device: &mut D,
    request: LoadRequest<'_>,
    state: &mut DeviceProgrammingState,
    identified: &Credential,
    wanted: Wanted,
) -> Result<Option<Reconciled>, LoadError> {
    if wanted.secure {
        return Ok(None);
    }

    // A device that did not answer its recorded key at its identification
    // does not answer it here either; the key trials follow.
    // A mode that cannot be asked settles nothing either, whatever kept
    // the question from being asked.
    if reach_for_security(device, request, identified).await.is_err() {
        if device.is_connected() {
            device.disconnect().await?;
        }

        return Ok(None);
    }

    let off = matches!(security_mode(device).await, Ok(false));

    device.disconnect().await?;

    if !off {
        return Ok(None);
    }

    state.loaded_key = LoadedKey::None;

    Ok(Some(PLAIN))
}

/// Phase 3: find the key the device answers to, leaving the connection
/// under it open. The candidates are the key the device was left with, its
/// FDSK, then its tool key (`keys`).
///
/// Each key is tried as the security function is reached
/// ([`reach_for_security`]); the connection that found the key also
/// switches the mode.
async fn find_key<D: DeviceManagement>(
    device: &mut D,
    request: LoadRequest<'_>,
    state: &DeviceProgrammingState,
    keys: DeviceKeys,
) -> Result<Option<[u8; 16]>, LoadError> {
    for key in key_candidates(state, keys) {
        let credential = Credential::secure(key, state.serial_number);

        match reach_for_security(device, request, &credential).await {
            Ok(()) => return Ok(Some(key)),
            Err(error) if error.kind == AccessErrorKind::NoSecureResponse => {
                let _ = device.disconnect().await;
                device.delay(SYNC_SPACING_MS).await;
            }
            Err(error) => return Err(error.into()),
        }
    }

    Ok(None)
}

/// Phase 4: read the mode on the connection secured under `key` and
/// switch mode and tool key to what is wanted, closing the connection.
///
/// A `key` other than the one the last load left is put to the caller
/// first, once the mode is read and before anything is written.
async fn switch<D: DeviceManagement, C: LoadCallbacks>(
    device: &mut D,
    request: LoadRequest<'_>,
    state: &mut DeviceProgrammingState,
    key: [u8; 16],
    wanted: Wanted,
    fdsk: Option<[u8; 16]>,
    callbacks: &mut C,
) -> Result<Reconciled, LoadError> {
    let serial = state.serial_number;
    let on = security_mode(device).await?;

    // The key that replaces an unexpected one: the project's tool key,
    // written in every branch below, also where the device holds it
    // already or is to run plainly.
    let mut replacement = None;

    if state.loaded_key.key().is_some_and(|recorded| *recorded != key) {
        let accepted = callbacks.confirm_unexpected_key().await;

        let Some(tool_key) = wanted.tool_key.filter(|_| accepted) else {
            let _ = device.disconnect().await;

            return Err(if accepted {
                LoadError::Security("the project holds no tool key to replace the unexpected one".into())
            } else {
                LoadError::UnexpectedKeyDeclined
            });
        };

        replacement = Some(tool_key);
    }

    let mut reconciled = PLAIN;

    // What the device held under the unexpected key is not what the
    // project records either.
    reconciled.reload_in_full = replacement.is_some();

    if wanted.secure {
        if !on {
            set_security_mode(device, true).await?;
        }

        let mut current = key;

        if let Some(desired) = replacement.or(wanted.tool_key.filter(|desired| *desired != key)) {
            device.write_tool_key(desired).await?;
            current = desired;
        }

        // The sending sequence number is left alone: it is set only in the
        // address load (`initialise`), never in a load of a device already
        // at its address.
        device.disconnect().await?;
        state.loaded_key = LoadedKey::Key(SecretBytes::from(current));
        reconciled.credential = Credential::secure(current, serial);
    } else if on {
        // Switching off erases the device: reset it to its FDSK, which
        // then is the only key it answers to, switch the mode off and keep
        // the FDSK as tool key. Everything erased is downloaded again.
        let fdsk = fdsk.ok_or(LoadError::KeyDidNotWork)?;
        let seconds = device.master_reset(FACTORY_RESET_KEEP_ADDRESS, 0).await?;

        device.disconnect().await?;
        device.delay(u32::from(seconds).max(3) * 1000).await;
        reach(device, request, false, &Credential::secure(fdsk, serial)).await?;

        if ip_secure_capable(request.device) {
            disable_ip_security(device, Some(fdsk)).await;
        }

        set_security_mode(device, false).await?;
        device.write_tool_key(replacement.unwrap_or(fdsk)).await?;

        device.disconnect().await?;
        state.loaded_key = LoadedKey::None;
        reconciled.reload_in_full = true;
    } else {
        if let Some(tool_key) = replacement {
            device.write_tool_key(tool_key).await?;
        }

        device.disconnect().await?;
        state.loaded_key = LoadedKey::None;
    }

    Ok(reconciled)
}

/// Initialise the device's security on the connection that follows its
/// address: unconditionally, not only where the device differs from the
/// project.
///
/// `key` is the key the device synchronised under before it got its
/// address; the connection is secured with it. Returns how the rest of the
/// load connects.
///
/// - Without a key that worked, a device whose mode is off is plain and
///   any recorded key is forgotten.
/// - A project without a tool key switches the mode off: the FDSK becomes
///   the tool key again and a factory reset (erase code 7) erases what the
///   secured device held.
/// - Otherwise the mode goes on, the project's tool key is written and the
///   sending sequence number is raised to the default for `now`.
// TODO: first try the FDSK on a connection of its own when no key
// synchronised by system broadcast.
pub(super) async fn initialise<D: DeviceManagement>(
    device: &mut D,
    request: LoadRequest<'_>,
    state: &mut DeviceProgrammingState,
    key: Option<[u8; 16]>,
    keys: DeviceKeys,
    found_by_serial: bool,
    now: std::time::SystemTime,
) -> Result<Credential, LoadError> {
    let project = &request.device.keys;
    let serial = state.serial_number;

    // A device found by its serial number that the project does not secure
    // has its mode read first: the mode decides whether its FDSK is worth
    // trying, and a failed read is ignored.
    let wanted = project.application_security().is_some() || project.ip_secure().is_some();

    if found_by_serial && !wanted {
        let _ = security_mode(device).await;
    }

    if key.is_none() {
        // Access denied to the mode means the device is secured under a key
        // the project does not have; that is ignored here.
        match security_mode(device).await {
            Ok(false) => state.loaded_key = LoadedKey::None,
            Ok(true) => {}
            Err(LoadError::Access(error)) if error.kind == AccessErrorKind::WriteProtected => {}
            Err(error) => return Err(error),
        }

        return Ok(Credential::Plain);
    }

    let Some(wanted) = keys.tool_key else {
        if security_mode(device).await? {
            if ip_secure_capable(request.device) {
                disable_ip_security(device, keys.fdsk).await;
            }

            set_security_mode(device, false).await?;

            if let Some(fdsk) = keys.fdsk {
                device.write_tool_key(fdsk).await?;
            }

            let seconds = device.master_reset(FACTORY_RESET_KEEP_ADDRESS, 0).await?;
            device.delay((u32::from(seconds) * 1000 / 2).max(5000)).await;
        }

        // The device is left without an active tool key; what follows
        // reaches it plainly.
        state.loaded_key = LoadedKey::None;

        return Ok(Credential::Plain);
    };

    set_security_mode(device, true).await?;
    device.write_tool_key(wanted).await?;
    state.loaded_key = LoadedKey::Key(SecretBytes::from(wanted));

    // Commissioning security restarts the device's sending sequence number
    // where a factory reset left it, below what its receivers may have seen
    // before. Raise it to the time-based default unless the device is known
    // to have sent beyond that already.
    let next = default_sending_sequence(now)?;

    if next > state.last_valid_sequence.unwrap_or(0) + 1 {
        device.write_property(SECURITY_OBJECT, SEQUENCE_NUMBER_SENDING, 1, 1, &next.to_be_bytes()[2..], true).await?;
        state.last_valid_sequence = Some(next - 1);
    }

    Ok(Credential::secure(wanted, serial))
}

/// The default sending sequence number at `now`: the milliseconds since
/// 2018-01-05 UTC. A clock outside 2^37 to 0xA0_0000_0000 milliseconds
/// (mid 2022 to 2039) is refused rather than trusted.
fn default_sending_sequence(now: std::time::SystemTime) -> Result<u64, LoadError> {
    /// 2018-01-05T00:00:00Z as seconds since the Unix epoch.
    const EPOCH_SECONDS: u64 = 1_515_110_400;

    let milliseconds = now
        .duration_since(std::time::UNIX_EPOCH + std::time::Duration::from_secs(EPOCH_SECONDS))
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
    if !(1 << 37..=0xA0_0000_0000).contains(&milliseconds) {
        return Err(LoadError::Security(format!(
            "the clock gives sending sequence number {milliseconds}, outside the plausible range"
        )));
    }

    Ok(milliseconds)
}

/// Whether the device can run IP Secure: a secure-capable product whose IP
/// configuration the tool manages.
pub(super) fn ip_secure_capable(device: &crate::provider::Device) -> bool {
    secure_capable(device) && super::tool_managed_ip_configuration(device)
}

/// Return a device's IP Secure to its factory state before its security
/// mode goes off: every service family plain, the FDSK as device
/// authentication code, no tunnelling users, and one password hash, that of
/// the empty password. Each step is attempted on its own and a failure only
/// skips it, since a device need not have every family or table.
async fn disable_ip_security<D: DeviceManagement>(device: &mut D, fdsk: Option<[u8; 16]>) {
    for family in IP_SECURE_FAMILIES {
        let _ = device.function_property(IP_OBJECT, SECURED_SERVICE_FAMILIES, &[0, 0, family, 0], false).await;
    }

    // TODO: tell the caller when the FDSK is missing.
    if let Some(fdsk) = fdsk {
        let _ = device.write_property(IP_OBJECT, DEVICE_AUTHENTICATION_CODE, 1, 1, &fdsk, true).await;
    }

    let _ = device.write_property(IP_OBJECT, TUNNELLING_USERS, 0, 1, &[0, 0], true).await;

    if device.write_property(IP_OBJECT, PASSWORD_HASHES, 0, 1, &[0, 1], true).await.is_ok() {
        let _ = device.write_property(IP_OBJECT, PASSWORD_HASHES, 1, 1, &EMPTY_PASSWORD_HASH, true).await;
    }
}

/// Open a connection to the device and secure it under `credential`.
///
/// Every connection first asks the device how it is managed, where its
/// mask leaves that to the device; nothing here uses the answer. The
/// question goes out before the connection is secured. A device that does
/// not hold the credential's key leaves the synchronisation unanswered:
/// [`AccessErrorKind::NoSecureResponse`], with the connection still open.
pub(super) async fn reach<D: DeviceManagement>(
    device: &mut D,
    request: LoadRequest<'_>,
    connectionless: bool,
    credential: &Credential,
) -> Result<(), crate::access::AccessError> {
    let facts = device.connect(connectionless, credential).await?;
    let profile = super::ask_management_style(device, request.master_data, request.device, facts).await;

    if credential.is_secure() {
        device.synchronize().await?;
    }

    // A connection-oriented connection is authorized like every other.
    if let (false, Some(profile)) = (connectionless, &profile) {
        let quirks = request.device.product_quirks();
        crate::interp::authorize_connection(device, profile, request.access_key, &quirks).await?;
    }

    Ok(())
}

/// Reach the device for its security function: the mode question and
/// what switches mode and key.
///
/// Without an access key the function is asked connectionlessly; with
/// one, connection-oriented ([`LoadRequest::authorizes`]). A secured
/// device is found connectionlessly
/// first, since only that tells a key it does not hold from a device
/// that is absent; the connection is then opened anew after the sync
/// spacing.
async fn reach_for_security<D: DeviceManagement>(
    device: &mut D,
    request: LoadRequest<'_>,
    credential: &Credential,
) -> Result<(), crate::access::AccessError> {
    let authorizes = request.authorizes();

    if credential.is_secure() || !authorizes {
        reach(device, request, true, credential).await?;
    }

    if authorizes {
        if credential.is_secure() {
            device.disconnect().await?;
            device.delay(SYNC_SPACING_MS).await;
        }

        reach(device, request, false, credential).await?;
    }

    Ok(())
}

/// Distinct credential candidates in trial order: last installed key, FDSK, then
/// project tool key.
pub(super) fn key_candidates(state: &DeviceProgrammingState, keys: DeviceKeys) -> Vec<[u8; 16]> {
    let mut candidates = Vec::new();
    for key in [state.loaded_key.key(), keys.fdsk.as_ref(), keys.tool_key.as_ref()].into_iter().flatten() {
        if !candidates.contains(key) {
            candidates.push(*key);
        }
    }

    candidates
}

/// Whether the device's product supports Data Secure at all.
pub(super) fn secure_capable(device: &crate::provider::Device) -> bool {
    device.applications.first().is_some_and(|first| first.options.is_secure_enabled().value)
}

/// Whether the device's security mode is on: the mode function's state,
/// return code 0 and a two-octet body whose second octet is the mode.
async fn security_mode<D: DeviceManagement>(device: &mut D) -> Result<bool, LoadError> {
    let reply = device.function_property(SECURITY_OBJECT, SECURITY_MODE, &[0, 0], true).await?;

    match reply[..] {
        [0, _, mode] => Ok(mode != 0),
        _ => Err(LoadError::Security(format!("the security mode state is {reply:02X?}"))),
    }
}

async fn set_security_mode<D: DeviceManagement>(device: &mut D, on: bool) -> Result<(), LoadError> {
    let reply = device.function_property(SECURITY_OBJECT, SECURITY_MODE, &[0, 0, u8::from(on)], false).await?;
    if reply.first() != Some(&0) {
        return Err(LoadError::Security(format!("switching the security mode answered {reply:02X?}")));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn the_default_sending_sequence_counts_milliseconds_since_2018_01_05() {
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(1_515_110_400 + seconds);

        assert_eq!(default_sending_sequence(at(140_000_000)).expect("2022"), 140_000_000_000);

        // Before mid 2022 or after 2039 the clock is not trusted.
        assert!(default_sending_sequence(at(1)).is_err());
        assert!(default_sending_sequence(at(700_000_000)).is_err());
    }
}
