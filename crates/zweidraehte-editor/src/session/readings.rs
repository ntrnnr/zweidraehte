//! What devices were found to hold when they were compared with the project.
//!
//! A reading is worth keeping until something is written to its device. The
//! project can go on changing meanwhile: a view compares the reading with the
//! project as it is then.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use zweidraehte_commissioning::{ProjectBatchReport, ProjectTask};
use zweidraehte_download::DeviceContents;
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{ProductReference, ProjectDeviceId};
use zweidraehte_proto::address::IndividualAddress;

use super::Session;
use crate::operation::OperationId;

/// The contents of a device at one moment.
#[derive(Debug)]
pub struct DeviceReading {
    pub contents: DeviceContents,
    /// In seconds since the Unix epoch.
    pub read_at: i64,
    /// The product the device had in the project. The contents mean nothing for
    /// another one.
    product: ProductReference,
}

/// A parameter that the device holds another value of than the project.
#[derive(Debug, Clone, PartialEq)]
pub struct DifferingParameter {
    /// The reference that shows the parameter.
    pub reference: String,
    pub project: Option<ParameterValue>,
    /// The reason where the octets are no value of the parameter.
    pub device: Result<ParameterValue, String>,
}

/// The parameters an operation found to differ.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DifferingParameters {
    pub shown: Vec<DifferingParameter>,
    /// How many there are that the configuration does not show.
    pub unshown: usize,
}

impl Session {
    /// What the last comparison read from the device `id`. `None` if there was
    /// none, if the device was written to since, or if it is another product
    /// now.
    pub fn reading(&self, id: &ProjectDeviceId) -> Option<&Arc<DeviceReading>> {
        let product = &self.editor.project().devices.get(id)?.product;

        self.readings.get(id).filter(|reading| reading.product == *product)
    }

    /// Forget what the devices at `address` were found to hold. This is for one
    /// that was written to by other means than an operation of this session.
    pub fn forget_readings(&mut self, address: IndividualAddress) {
        let devices = &self.editor.project().devices;

        self.readings.retain(|id, _| devices.get(id).is_none_or(|device| device.address != Some(address)));
    }

    /// Keep what `report` has of contents, and forget those that it changed.
    pub(super) fn keep_readings(&mut self, report: &mut ProjectBatchReport) {
        for device in &mut report.devices {
            match device.task {
                ProjectTask::Info | ProjectTask::Read | ProjectTask::Reset | ProjectTask::ProgrammingMode(_) => {}
                ProjectTask::Compare | ProjectTask::CompareAll => {
                    let contents = device.comparison.as_mut().and_then(|comparison| comparison.contents.take());
                    let product = self.editor.project().devices.get(&device.id).map(|device| device.product.clone());

                    match contents.zip(product) {
                        Some((contents, product)) => {
                            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok();
                            let read_at = now.map_or(0, |now| now.as_secs() as i64);
                            let reading = DeviceReading { contents, read_at, product };
                            self.readings.insert(device.id.clone(), Arc::new(reading));
                        }
                        // It is not there, or has another program.
                        None => _ = self.readings.remove(&device.id),
                    }
                }
                // The others write. One that is added later and does not only
                // costs a reading.
                _ => _ = self.readings.remove(&device.id),
            }
        }
    }

    /// The parameters that the read task or the comparison `id` found to
    /// differ, with the value the project has for each one now. `None` where it
    /// found none, and as long as the product of the device is not open.
    pub fn differing_parameters(&self, id: OperationId) -> Option<DifferingParameters> {
        let operation = self.operation(id)?;
        let read = operation.read_parameters()?;
        let product = self.editor.device(operation.request().device()?)?;
        let mut differing = DifferingParameters::default();

        for parameter in read.iter().filter(|parameter| parameter.differs) {
            let references = product.visible_references_of(&parameter.id);
            if references.is_empty() {
                differing.unshown += 1;
            }

            differing.shown.extend(references.into_iter().map(|reference| {
                let description = product.view().device.parameter_description(&reference);
                let project = description.and_then(|description| description.value.map(|value| value.into_owned()));

                DifferingParameter { reference, project, device: parameter.value.clone() }
            }));
        }

        Some(differing)
    }
}
