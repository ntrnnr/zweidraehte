//! Management access depends on identity and credentials, not desired images.

use super::inputs::{CatalogAcquisition, ProductAcquisition, ProductInputs, ProjectResourceCache};
use super::keys::KeyResolver;
use super::revision::FileRevision;
use super::{
    ProjectCommissioningSession, ProjectFinalizationFailure, ProjectOperation, ProjectSetupRequirement,
    SerialAddressingSupport,
};
use crate::ErrorDetail;
use crate::error::{Error, Result};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;
use zweidraehte_client::security::Keyring;
use zweidraehte_client::{AddressTarget, PropertyAddress};
use zweidraehte_client::{BusError, DeviceConnection, IndividualAddress, InterfaceObjectType, KnxBus};
use zweidraehte_client::{ManagementCredential, ManagementKeys};
use zweidraehte_download::provider::ResolvedKeyMaterial;
use zweidraehte_project::{
    AuthoredProject, KeyMaterialSource, LoadedKeyRecord, ProjectDevice, ProjectDeviceId, ProjectStore, SenderIdentity,
    format_serial,
};
use zweidraehte_proto::pid;

/// A management target resolved without evaluating parameters, object links,
/// group keys or desired IP security. Credential conflicts remain errors.
#[derive(Debug, Clone)]
pub struct ProjectManagementTarget {
    id: ProjectDeviceId,
    address: IndividualAddress,
    serial_addressing: SerialAddressingSupport,
    keys: ResolvedKeyMaterial,
    loaded_key: LoadedKeyRecord,
}

impl ProjectManagementTarget {
    pub fn resolve(
        device: &ProjectDevice,
        keys: &dyn KeyMaterialSource,
        keyring: Option<&Keyring>,
        serial_addressing: SerialAddressingSupport,
    ) -> Result<Self> {
        let address = device.address.ok_or_else(|| Error::NoAddress(device.id.clone()))?;
        let (keys, _) =
            KeyResolver::new(keys).with_keyring(keyring).management_keys(device.serial, address, &device.id)?;

        Ok(Self { id: device.id.clone(), address, serial_addressing, keys, loaded_key: LoadedKeyRecord::Unknown })
    }

    /// Say which key the last load left the device with. It answers to that one
    /// until it is loaded again, whatever the project has for it by now.
    pub fn with_loaded_key(mut self, loaded_key: LoadedKeyRecord) -> Self {
        self.loaded_key = loaded_key;
        self
    }

    pub fn id(&self) -> &ProjectDeviceId {
        &self.id
    }
    pub fn address(&self) -> IndividualAddress {
        self.address
    }
    pub fn serial_number(&self) -> Option<[u8; 6]> {
        self.keys.serial_number()
    }
    pub fn keys(&self) -> ManagementKeys<'_> {
        // The client builds the credentials up from what is known; each
        // part of the resolved keys may be missing.
        let keys = self.keys.serial_number().map_or_else(ManagementKeys::plaintext, ManagementKeys::for_serial);

        let keys = match self.keys.held_tool_key(self.loaded_key) {
            Some(tool_key) => keys.with_tool_key(tool_key),
            None => keys,
        };

        match self.keys.fdsk() {
            Some(fdsk) => keys.with_fdsk(fdsk),
            None => keys,
        }
    }
    pub fn has_credentials(&self) -> bool {
        self.keys.tool_key().is_some() || self.keys.fdsk().is_some()
    }

    /// Locate a supported serial, preserving the known address when no device
    /// answers. Duplicate answers are ambiguous and never select a device.
    pub async fn locate(&self, bus: &KnxBus) -> Result<IndividualAddress> {
        let Some(serial) = self.serial_addressing.serial_target(self.serial_number()) else {
            return Ok(self.address);
        };
        let found = bus
            .network_management()
            .read_individual_addresses(AddressTarget::Serial(serial), Duration::from_secs(2))
            .await?;
        match found.as_slice() {
            [address] => Ok(*address),
            [] => Ok(self.address),
            _ => Err(BusError::DuplicateSerialNumber(found.len()).into()),
        }
    }
}

/// Recovery completes only after all managed secure receivers are observed,
/// unless the caller supplies an explicit client sequence floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProjectSynchronization {
    Synchronize,
    Recover { client_floor: Option<u64> },
}

#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ProjectSynchronizationReport {
    pub devices: Vec<ProjectDeviceSynchronization>,
}

/// Observations survive failures later in the device or project operation.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProjectDeviceSynchronization {
    pub device: ProjectDeviceId,
    pub complete: bool,
    pub address: Option<IndividualAddress>,
    pub access: Option<ManagementCredential>,
    pub outgoing_next: Option<u64>,
    pub siat_rows: u16,
    pub unavailable: Option<Error>,
}

#[derive(Debug)]
#[non_exhaustive]
pub struct ProjectMemoryReadout {
    pub address: u16,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
#[non_exhaustive]
pub struct ProjectMemoryReadReport {
    pub device: ProjectDeviceId,
    pub address: Option<IndividualAddress>,
    pub access: Option<ManagementCredential>,
    pub target_max_apdu: Option<u16>,
    pub segments: Vec<ProjectMemoryReadout>,
}

/// Credentials and product catalogue for a project management operation.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct ManagementSources<'a> {
    /// An imported ETS keyring, consulted after the project's own keys.
    pub keyring: Option<&'a Keyring>,
    /// Installation Master Data for products that do not bind their own.
    pub master_data: Option<&'a Path>,
}

/// How [`ProjectOperation::read_device_memory`] reaches the device.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct MemoryReadOptions<'a> {
    pub sources: ManagementSources<'a>,
    /// Permit unauthenticated management for a device without secure credentials.
    pub allow_plaintext: bool,
}

/// The primary error, partial observations and all cleanup errors remain
/// inspectable independently. No application programming report is fabricated.
#[derive(Debug, thiserror::Error)]
#[error("project management failed: {}", management_failure_message(.source, .finalization))]
#[non_exhaustive]
pub struct ProjectManagementFailure<T: std::fmt::Debug> {
    pub report: T,
    #[source]
    pub source: Option<Error>,
    pub finalization: Vec<ProjectFinalizationFailure>,
}

pub type ProjectManagementResult<T> = std::result::Result<T, ProjectManagementFailure<T>>;

impl ProjectOperation {
    /// Synchronize every active managed secure receiver. The session must be
    /// opened with `begin_recovery` for `Recover`. Static products supply only
    /// addressing evidence; desired application edits are not evaluated.
    pub async fn synchronize(
        self,
        mode: ProjectSynchronization,
        sources: ManagementSources<'_>,
    ) -> ProjectManagementResult<ProjectSynchronizationReport> {
        let mut report = ProjectSynchronizationReport::default();
        let result = async {
            let (project, _, targets) = management_inputs(self.session(), None, sources)?;
            self.synchronize_targets(&project, &targets, mode, &mut report).await
        }
        .await;
        self.finish_management(report, result, matches!(mode, ProjectSynchronization::Recover { .. })).await
    }

    async fn synchronize_targets(
        &self,
        project: &AuthoredProject,
        targets: &[ProjectManagementTarget],
        mode: ProjectSynchronization,
        report: &mut ProjectSynchronizationReport,
    ) -> Result<()> {
        if let ProjectSynchronization::Recover { client_floor: Some(floor) } = mode {
            self.session().advance_client_sequence(floor)?;
        }

        for target in targets {
            report.devices.push(ProjectDeviceSynchronization {
                device: target.id.clone(),
                complete: false,
                address: None,
                access: None,
                outgoing_next: None,
                siat_rows: 0,
                unavailable: None,
            });
            let observed = report.devices.last_mut().expect("device report just inserted");
            let connection = async {
                if !target.has_credentials() {
                    return Err(ProjectSetupRequirement::ManagementCredential { device: target.id.clone() }.into());
                }

                let address = target.locate(self.bus()).await?;
                observed.address = Some(address);

                let (connection, access) =
                    self.bus().connect_management_synchronized(address, target.keys(), false).await?;

                observed.access = Some(access);

                Ok::<_, Error>(connection)
            }
            .await;

            let mut connection = match connection {
                Ok(connection) => connection,
                Err(
                    error @ (Error::ProjectSetup(_) | Error::Bus(BusError::DuplicateSerialNumber(_) | BusError::Io(_))),
                ) => return Err(error),
                Err(error) => {
                    observed.unavailable = Some(error);

                    continue;
                }
            };

            let result = if matches!(mode, ProjectSynchronization::Recover { .. }) {
                recover_device_state(
                    self.session(),
                    project,
                    target,
                    &mut connection,
                    self.bus().assigned_address(),
                    observed,
                )
                .await
            } else {
                Ok(())
            };

            // Closing the device connection is separate from closing the bus.
            // Preserve both errors if observation/persistence and close fail.
            finish_connection(result, connection.close().await)?;
            observed.complete = true;
        }

        let unavailable = report
            .devices
            .iter()
            .filter(|device| device.unavailable.is_some())
            .map(|device| device.device.clone())
            .collect::<Vec<_>>();
        if !unavailable.is_empty() && mode == (ProjectSynchronization::Recover { client_floor: None }) {
            return Err(Error::RecoveryIncomplete { unavailable });
        }

        Ok(())
    }

    /// Inspect a product's memory segments without compiling its desired
    /// configuration: absolute ones at their address, relative ones wherever
    /// their load machine allocated them. The caller owns blob naming and file
    /// output.
    pub async fn read_device_memory(
        self,
        device: &ProjectDeviceId,
        options: MemoryReadOptions<'_>,
    ) -> ProjectManagementResult<ProjectMemoryReadReport> {
        let MemoryReadOptions { sources, allow_plaintext } = options;
        let mut report = ProjectMemoryReadReport {
            device: device.clone(),
            address: None,
            access: None,
            target_max_apdu: None,
            segments: Vec::new(),
        };
        let result = async {
            let (_, resources, targets) = management_inputs(self.session(), Some(device), sources)?;
            let target = targets.first().expect("selected target resolved");
            let segments = resources.products[device].product().segments();
            let relative = relative_segments(segments);

            let ranges = segments
                .iter()
                .filter_map(|segment| segment.address.map(|address| (address, segment.size)))
                .map(|(address, size)| {
                    let start = u16::try_from(address).map_err(|_| {
                        Error::ProductData(ErrorDetail::new("diagnostic segment address exceeds classic memory"))
                    })?;

                    if u64::from(address) + u64::from(size) > 0x1_0000 {
                        return Err(Error::ProductData(ErrorDetail::new("diagnostic segment exceeds classic memory")));
                    }

                    Ok((start, size as usize))
                })
                .collect::<Result<Vec<_>>>()?;
            if ranges.is_empty() && relative.is_empty() {
                return Err(Error::ProductData(ErrorDetail::new("product has no memory segments to read")));
            }

            let address = target.locate(self.bus()).await?;
            report.address = Some(address);

            let (mut connection, access) =
                self.bus().connect_management(address, target.keys(), allow_plaintext).await?;

            report.access = Some(access);

            let result = async {
                // A connection lost under the probe ends the read there,
                // with what is reported so far and the connection closed.
                let target_max = connection.read_max_apdu(self.bus().max_apdu()).await?;
                report.target_max_apdu = Some(target_max);

                for (address, length) in ranges {
                    let bytes =
                        connection.read_memory_range(address, length, self.bus().max_apdu(), target_max).await?;
                    report.segments.push(ProjectMemoryReadout { address, bytes });
                }

                // System B numbers each load machine's interface object by
                // its machine index, as the load procedures address them.
                // TODO: resolve the object from the mask's load-machine
                // resources for profiles that number them differently.
                for (machine, length) in relative {
                    let reference = PropertyAddress::indexed(machine, pid::TABLE_REFERENCE)?;
                    let pointer = connection.property_read(reference, 1, 1).await?;
                    let address = relative_segment_start(&pointer, length)?;
                    let bytes =
                        connection.read_memory_range(address, length, self.bus().max_apdu(), target_max).await?;
                    report.segments.push(ProjectMemoryReadout { address, bytes });
                }

                Ok(())
            }
            .await;

            finish_connection(result, connection.close().await)
        }
        .await;

        self.finish_management(report, result, false).await
    }

    async fn finish_management<T: std::fmt::Debug>(
        self,
        report: T,
        result: Result<()>,
        recovery: bool,
    ) -> ProjectManagementResult<T> {
        let finalization = self.close(recovery && result.is_ok()).await;
        if result.is_ok() && finalization.is_empty() {
            return Ok(report);
        }

        Err(ProjectManagementFailure { report, source: result.err(), finalization })
    }
}

/// Keep static resource selection shared with programming/status, but stop at
/// product metadata. Evaluating the desired application here would make broken
/// edits prevent the management operation needed to diagnose them.
fn management_inputs(
    session: &ProjectCommissioningSession,
    selected: Option<&ProjectDeviceId>,
    sources: ManagementSources<'_>,
) -> Result<(AuthoredProject, ProductInputs, Vec<ProjectManagementTarget>)> {
    let ManagementSources { keyring, master_data } = sources;
    session.inspect(|store| {
        let project = store.authored();

        let scope: BTreeSet<_> = match selected {
            Some(id) => [id.clone()].into(),
            None => {
                project.devices.values().filter(|device| device.is_on_bus()).map(|device| device.id.clone()).collect()
            }
        };

        let watched = ProjectStore::input_files(store.project_path());
        let (inputs, _) = FileRevision::consistent(
            watched,
            || Error::OperationInputsChanged,
            |files| {
                let keys = store.keys().ok_or(zweidraehte_project::ProjectStoreError::NotInitialized)?;
                let mut targets = scope
                    .iter()
                    .map(|id| {
                        let device = project.devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
                        let record = store.state().and_then(|state| state.programming(id.as_str()));
                        let loaded_key = record.map(|record| record.loaded_key).unwrap_or_default();

                        ProjectManagementTarget::resolve(device, keys, keyring, SerialAddressingSupport::Unknown)
                            .map(|target| target.with_loaded_key(loaded_key))
                    })
                    .collect::<Result<Vec<_>>>()?;

                // Synchronization concerns secure receivers. An unrelated plain
                // device's product must not block recovery of those receivers.
                if selected.is_none() {
                    targets.retain(|target| {
                        target.has_credentials() || project.devices[target.id()].data_secure.is_enabled()
                    });
                }

                let scope = targets.iter().map(|target| target.id.clone()).collect();
                let resources = ProjectResourceCache::default().load(
                    project,
                    ProductAcquisition::Complete(&scope),
                    master_data,
                    CatalogAcquisition::SuppliedOnly,
                    files,
                    |_, _, _| {},
                )?;

                for target in &mut targets {
                    let product = resources.products[&target.id].product();

                    // Missing programming metadata is not a reason to withhold
                    // management access. Unknown support uses the known address.
                    target.serial_addressing = match resources.master_data.for_product(product) {
                        Ok(catalog) => SerialAddressingSupport::for_product(product, &catalog),
                        Err(Error::MissingCatalog { .. }) => SerialAddressingSupport::Unknown,
                        Err(error) => return Err(error),
                    };
                }

                Ok((project.clone(), resources, targets))
            },
        )?;

        Ok(inputs)
    })?
}

async fn recover_device_state(
    session: &ProjectCommissioningSession,
    project: &AuthoredProject,
    target: &ProjectManagementTarget,
    connection: &mut DeviceConnection,
    client_address: IndividualAddress,
    observed: &mut ProjectDeviceSynchronization,
) -> Result<()> {
    let serial =
        target.serial_number().ok_or_else(|| ProjectSetupRequirement::DeviceSerial { device: target.id.clone() })?;
    let serial = format_serial(&serial);

    let security = |property_id| PropertyAddress::extended(InterfaceObjectType::Security, 1, property_id);
    let bytes = connection.property_read(security(pid::security::SEQUENCE_NUMBER_SENDING)?, 1, 1).await?;

    let next = decode_u48(&bytes)?;
    observed.outgoing_next = Some(next);
    session.observe_device_outgoing(serial.clone(), next)?;

    let table = security(pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE)?;
    let count = connection.property_read(table, 0, 1).await?;
    let count = u16::from_be_bytes(count.try_into().map_err(|_| BusError::Parse("SIAT count is not two octets"))?);

    for index in 1..=count {
        let row = connection.property_read(table, index, 1).await?;
        if row.len() != 8 {
            return Err(BusError::Parse("SIAT row is not eight octets").into());
        }

        let address = IndividualAddress::from_bytes(&row[..2]);

        let last_valid = decode_u48(&row[2..])?;

        if address == client_address {
            session.advance_client_sequence(last_valid + 1)?;
        }

        let sender = project
            .devices
            .values()
            .find(|device| device.address == Some(address))
            .and_then(|device| device.serial)
            .map(|serial| SenderIdentity::ManagedSerial(format_serial(&serial)))
            .unwrap_or_else(|| SenderIdentity::UnmanagedAddress(address.to_string()));
        session.observe_device_siat(serial.clone(), sender, last_valid)?;
        observed.siat_rows += 1;
    }

    Ok(())
}

/// A Data Secure sequence number as the security object holds it: six
/// octets, most significant first.
fn decode_u48(bytes: &[u8]) -> Result<u64> {
    let bytes: [u8; 6] = bytes.try_into().map_err(|_| BusError::Parse("expected a six-octet sequence number"))?;
    let mut wide = [0; 8];
    wide[2..].copy_from_slice(&bytes);

    Ok(u64::from_be_bytes(wide))
}

fn finish_connection(result: Result<()>, close: zweidraehte_client::BusResult<()>) -> Result<()> {
    match (result, close.map_err(Error::from)) {
        (Err(source), Err(cleanup)) => {
            Err(Error::ManagementCleanup { source: Box::new(source), cleanup: Box::new(cleanup) })
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        _ => Ok(()),
    }
}

fn management_failure_message(source: &Option<Error>, finalization: &[ProjectFinalizationFailure]) -> String {
    source
        .iter()
        .map(ToString::to_string)
        .chain(finalization.iter().map(ToString::to_string))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The relative (System B) segments to read, as `(load machine, length)`.
///
/// Such a segment lives wherever its load machine allocated it; the device
/// reports that base in the machine's table reference once connected, and
/// the product supplies the length. A segment naming no machine has no base
/// to read and is left out.
fn relative_segments(segments: &[zweidraehte_ets_files::product::Segment]) -> Vec<(u8, usize)> {
    segments
        .iter()
        .filter(|segment| segment.address.is_none())
        .filter_map(|segment| segment.load_state_machine.map(|machine| (machine, segment.size as usize)))
        .collect()
}

/// Decode a load machine's table reference (PID 7) into the classic memory
/// address of its `length`-byte segment.
fn relative_segment_start(pointer: &[u8], length: usize) -> Result<u16> {
    let base = <[u8; 4]>::try_from(pointer)
        .map(u32::from_be_bytes)
        .map_err(|_| Error::Bus(BusError::Parse("table reference is not four octets")))?;
    u16::try_from(base)
        .ok()
        .filter(|start| usize::from(*start) + length <= 0x1_0000)
        .ok_or(Error::Bus(BusError::Parse("relative segment exceeds classic memory")))
}

#[cfg(test)]
mod tests;
