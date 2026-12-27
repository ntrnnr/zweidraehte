//! Project-based KNX commissioning frontend.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zweidraehte_commissioning::{
    BatchSelection, Error as ClientError, ManagementSources, MemoryReadOptions, ProgrammingObserver, ProgrammingPolicy,
    ProjectCommissioningSession, ProjectInputRequest, ProjectOperation, ProjectOperationInputs, ProjectProduct,
    ProjectProgramming, ProjectSetupRequirement, ProjectStatusCache, ProjectStatusInputs, ProjectStatusRequest,
    ProjectSynchronization, ProjectTask,
};
use zweidraehte_project::{KeyringExport, SegmentRef, build_project_keyring};

use anyhow::{Context, Result, bail};
use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use dialoguer::{Select, theme::ColorfulTheme};

use zweidraehte_client::cli::{OptionalTargetArgs, SecurityArgs};
use zweidraehte_client::{BusTarget, IndividualAddress, KnxBus};
use zweidraehte_commissioning::report::{comparison_lines, info_lines, read_lines};
use zweidraehte_download::{
    AddressSpace, DownloadOptions, LoadError, LoadStage, PROGRAMMING_MODE_WAIT, ProgrammingModeWait,
};
use zweidraehte_editor::ets_export::export_ets_project;
use zweidraehte_editor::ets_import::import_ets_project;
use zweidraehte_ets_files::archive::{
    PackageCatalogLeaf, PackageCatalogOnlyReason, PackageInstantiation, PackageInstantiationBlock, PackageStore,
    StoredPackage,
};
#[cfg(test)]
use zweidraehte_ets_files::keyring::Keyring;
use zweidraehte_ets_files::product::IpConfigurationMode;
use zweidraehte_ets_files::signing::ConverterKey;
use zweidraehte_project::{
    CouplerRoutingPolicy, DataSecureMode, DecodedFdsk, DomainAddress, IpDeviceConfiguration, IpLineConfiguration,
    IpServiceSecurity, IpTunnellingUserBinding, KeyId, KeyKind, KeyMaterialSource, KeyOrigin, KeyScope, Medium,
    ProductReference, ProjectDeviceDraft, ProjectDeviceId, ProjectPackageId, ProjectStore, format_serial, parse_fdsk,
    parse_serial,
};

#[derive(Parser)]
#[command(about = "Check, program, read, and unload devices from a KNX project")]
struct Args {
    #[arg(long, default_value = "project.knx")]
    project: PathBuf,
    #[arg(long)]
    master_data: Option<PathBuf>,
    #[command(flatten)]
    target: OptionalTargetArgs,
    #[command(flatten)]
    security: SecurityArgs,
    /// Access key (8 hex digits) to try when a device refuses the stored
    /// one; a key that works is stored as the device's access key
    #[arg(long, global = true, value_name = "HEX", value_parser = parse_access_key_arg)]
    access_key: Option<u32>,
    /// Device certificate or FDSK to open a Data Secure device with that
    /// answers none of the project's keys, as one fresh from the factory
    /// or reset to that state does, where the project holds no FDSK for
    /// it; one that works is stored as the device's FDSK
    // `add` already has `--fdsk`, also spelled `--device-certificate`, for
    // a certificate known beforehand; this one answers a load's question.
    #[arg(long = "certificate", global = true, value_name = "CERTIFICATE", value_parser = parse_device_certificate_arg)]
    device_certificate: Option<zweidraehte_project::DecodedFdsk>,
    /// Go on with a Data Secure device that does not answer under the key
    /// its last load left it with but under another one, as after a factory
    /// reset; its load then writes the project's tool key and is complete
    #[arg(long, global = true)]
    accept_unexpected_key: bool,
    /// Go on with a Data Secure device that continues at a lower sequence
    /// number than it already sent, as after a factory reset. Telegrams
    /// recorded from it before could then be accepted again while the
    /// command runs
    #[arg(long, global = true)]
    accept_lower_sequence_number: bool,
    /// Program a device that answers with another serial number than the
    /// one the project last loaded, as the replacement of that device
    #[arg(long, global = true)]
    accept_replacement: bool,
    /// Load a device completely where a partial load was to be made but
    /// the device does not hold the configured program, and its product
    /// asks before such a load
    #[arg(long, global = true)]
    accept_full_download: bool,
    /// Take the address of a device from another device that answers at
    /// it: that device is given the address of a device without one, by
    /// its serial number, and keeps everything else it holds
    #[arg(long, global = true)]
    unload_conflicting_device: bool,
    /// Where a load waits for a programming button, put the USB interface
    /// itself into programming mode instead, for an interface that has no
    /// button. The interface is then the device addressed; it leaves
    /// programming mode again when the wait ends
    #[arg(long, global = true)]
    interface_programming_mode: bool,
    #[command(subcommand)]
    command: Command,
}

fn parse_device_certificate_arg(value: &str) -> std::result::Result<zweidraehte_project::DecodedFdsk, String> {
    parse_fdsk(value).map_err(|error| error.to_string())
}

fn parse_access_key_arg(value: &str) -> std::result::Result<u32, String> {
    zweidraehte_project::parse_access_key(value).map_err(|error| error.to_string())
}

// The command is parsed once per run, so its size does not matter, and
// boxing the large variants would only obscure the clap definitions.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// List the interfaces found: the KNXnet/IP servers that answer a
    /// search on any of this machine's IPv4 networks that is up (or on the
    /// one `--from` names) and the KNX USB interfaces plugged in. Needs no
    /// project and opens none of them
    Interfaces {
        /// Seconds to wait for the answers of KNXnet/IP servers
        #[arg(long, value_name = "SECONDS", default_value_t = 3)]
        wait: u64,
        /// Local IPv4 address to search from, on a machine with several
        /// networks
        #[arg(long, value_name = "ADDRESS")]
        from: Option<std::net::Ipv4Addr>,
    },
    /// Give the USB interface selected by --usb, or the KNX/IP device
    /// selected by --device-management, another individual address of its
    /// own. The address is written to it locally; nothing is sent to a bus,
    /// and no project is read or changed
    InterfaceAddress {
        /// The address the interface is to have
        #[arg(value_parser = zweidraehte_client::cli::parse_ia)]
        address: zweidraehte_client::IndividualAddress,
    },
    /// Create an empty project and its matching key/sequence state
    Init,
    /// Make the project from a `.knxproj` of ETS, with its products, its keys
    /// and its passwords. What the project cannot hold is listed
    ImportEts {
        /// The project file of ETS
        file: PathBuf,
        /// File with the password of a protected project on its first line
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        /// The number of the installation, in a file with several
        #[arg(long, value_name = "NUMBER")]
        installation: Option<u8>,
    },
    /// Write the project as a `.knxproj` for ETS, with its products, its keys
    /// and its passwords. What ETS has no place for is listed
    ExportEts {
        /// The project file to write. One that is there is replaced
        file: PathBuf,
        /// The key that ETS expects the signatures of the file from, as a .NET
        /// `RSAKeyValue` XML file
        #[arg(long, value_name = "FILE")]
        converter_key: PathBuf,
        /// File with the password on its first line that ETS is to ask for
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Index and retain a project-local `.knxprod` without adding a device
    ImportProduct {
        /// Complete ETS product package
        product: PathBuf,
    },
    /// Import a `.knxprod` and add one exact catalogue item as a device
    #[command(alias = "import-device")]
    Add {
        /// Logical project device identifier
        device: String,
        /// Complete ETS product package
        product: PathBuf,
        /// Desired individual address
        #[arg(long, value_parser = zweidraehte_client::cli::parse_ia)]
        address: zweidraehte_client::IndividualAddress,
        /// Device serial number, with or without the manufacturer separator
        #[arg(long, value_parser = parse_project_serial)]
        serial: Option<[u8; 6]>,
        /// 32-digit FDSK or CRC-checked KNX device certificate
        #[arg(long, visible_alias = "device-certificate", value_name = "FDSK")]
        fdsk: Option<String>,
        #[arg(long)]
        max_apdu: Option<u16>,
        /// Enable the product's Data Secure application capability
        #[arg(long)]
        data_secure: bool,
        #[command(flatten)]
        topology: AddTopologyArgs,
        /// Select `CatalogItem/@Id` without the interactive dialog
        #[arg(long, value_name = "ID")]
        catalog_item: Option<String>,
    },
    Check,
    /// Give every RF Multi receiver an acknowledge slot for each net it
    /// receives, and drop the slots of nets it no longer receives, as a
    /// KNX tool keeps them. Writes the changed `rf_ack_slots` blocks to the
    /// project; a changed device and the senders of its nets need loading
    /// again
    AllocateRfSlots {
        /// Print the slots that would change and write nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Generate the group keys of the secure nets, the IP Secure
    /// passwords of the devices that secure device management or
    /// tunnelling, and the backbone key of secure routing, where the
    /// project holds none yet, as a save in the editor does. What
    /// --keyring holds is left to import-keyring
    GenerateKeys,
    /// Copy matching device and group credentials from an ETS keyring into
    /// this project's authoritative key store
    ImportKeyring,
    /// Export active project credentials and device sequence observations as an ETS keyring
    ExportKeyring {
        /// New `.knxkeys` file; existing files are never replaced
        #[arg(short, long, value_name = "FILE")]
        out: PathBuf,
        /// Keyring project label; defaults to the project directory name
        #[arg(long)]
        name: Option<String>,
    },
    Status,
    /// Assign the IA and establish secure management, without loading an application
    Address {
        device: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        dry_run: bool,
        /// Use the physical programming-button procedure instead of serial addressing
        #[arg(long)]
        program_ia: bool,
        /// Seconds to wait for a device's programming button
        #[arg(long, value_name = "SECONDS", default_value_t = PROGRAMMING_MODE_WAIT.as_secs())]
        programming_mode_timeout: u64,
    },
    /// Download application and Security IO configuration without changing the IA
    Load {
        /// Device to load. Omit with `--affected` to load every changed device.
        device: Option<String>,
        /// Load every active device affected since its last successful
        /// deployment. Omit the device identifier.
        #[arg(long, conflicts_with = "device")]
        affected: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, value_name = "DIR")]
        dump_blobs: Option<PathBuf>,
    },
    /// Commission the IA/security state when necessary, then load the application
    Program {
        /// Device to program. Omit with `--affected` to program every changed device.
        device: Option<String>,
        /// Program every active device affected since its last successful
        /// deployment. Omit the device identifier.
        #[arg(long, conflicts_with = "device")]
        affected: bool,
        #[arg(long)]
        dry_run: bool,
        /// Load the complete application rather than only what the
        /// programming status says is stale
        #[arg(long)]
        full: bool,
        /// Use the physical programming-button procedure instead of serial addressing
        #[arg(long)]
        program_ia: bool,
        /// Seconds to wait for a device's programming button
        #[arg(long, value_name = "SECONDS", default_value_t = PROGRAMMING_MODE_WAIT.as_secs())]
        programming_mode_timeout: u64,
        #[arg(long, value_name = "DIR")]
        dump_blobs: Option<PathBuf>,
    },
    Read {
        device: String,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Unload the selected device's application or complete configuration
    Unload {
        /// Device to unload
        device: String,
        /// Explicitly unload the application, IA, and security configuration
        #[arg(long, conflicts_with = "application", required_unless_present = "application")]
        all: bool,
        /// Unload only the application while retaining IA and security configuration
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        application: bool,
    },
    /// Restart the selected device; nothing it holds is erased
    Reset {
        /// Device to restart
        device: String,
    },
    /// Switch the selected device's programming mode on or off, as its
    /// programming button would, in the way its mask's Master Data names
    ProgMode {
        /// Device whose programming mode to switch
        device: String,
        /// Whether programming mode is to be on or off
        #[arg(value_enum)]
        mode: Switch,
    },
    /// Read the selected device back and compare it with the project;
    /// nothing is written. Exits with 1 when the device differs, a device
    /// that does not answer included, and with 2 when it could not be
    /// compared
    Compare {
        /// Device to compare
        device: String,
        /// Also compare the memory of the program itself, which can take
        /// minutes. What differs there does not count as a difference, since a
        /// running device changes some of it
        #[arg(long)]
        all: bool,
    },
    /// Ask the selected device what it holds and print it; nothing is
    /// written
    Info {
        /// Device to ask
        device: String,
    },
    /// Read from the selected device the parameters its user can change
    /// on the device itself and print them; nothing is written, to the
    /// device or to the project
    ReadParameters {
        /// Device to read
        device: String,
    },
    Sync,
    RecoverState {
        #[arg(long)]
        client_floor: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProjectMedium {
    Tp1,
    Pl110,
    Rf,
    Ip,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProjectRouting {
    Filter,
    RouteAll,
    BlockAll,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProjectIpAssignment {
    Dhcp,
    Fixed,
}

/// The two positions of a switch, as `prog-mode` takes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Switch {
    On,
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProjectIpSecurity {
    Plain,
    Secure,
}

/// `add` may create the enclosing line as well as the device, so every
/// topology value needed by that new line is accepted here. Nothing is
/// inferred from a mask or product family.
#[derive(Debug, Clone, ClapArgs)]
struct AddTopologyArgs {
    #[arg(long, value_enum, default_value_t = ProjectMedium::Tp1)]
    medium: ProjectMedium,
    /// RF domain (`00:FA:12:34:56:78`) or KNX/IP routing multicast address
    #[arg(long)]
    domain: Option<String>,
    /// Address-zero coupler routing policy
    #[arg(long, value_enum)]
    routing: Option<ProjectRouting>,
    /// KNX/IP project and installation IDs as `PROJECT.INSTALLATION`
    #[arg(long, value_name = "PROJECT.INSTALLATION")]
    project_installation_id: Option<String>,
    #[arg(long)]
    multicast_latency_tolerance: Option<u16>,
    #[arg(long)]
    sync_latency_fraction: Option<u8>,
    #[arg(long, value_enum)]
    ip_assignment: Option<ProjectIpAssignment>,
    #[arg(long)]
    ip_address: Option<Ipv4Addr>,
    #[arg(long)]
    subnet_mask: Option<Ipv4Addr>,
    #[arg(long)]
    default_gateway: Option<Ipv4Addr>,
    #[arg(long)]
    multicast_ttl: Option<u8>,
    #[arg(long)]
    friendly_name: Option<String>,
    #[arg(long, value_parser = zweidraehte_client::cli::parse_ia)]
    additional_address: Vec<zweidraehte_client::IndividualAddress>,
    /// Routing security of the KNX/IP line, like the line values above:
    /// every router on a line secures routing or none does
    #[arg(long, value_enum)]
    ip_routing: Option<ProjectIpSecurity>,
    #[arg(long, value_enum)]
    ip_device_management: Option<ProjectIpSecurity>,
    #[arg(long, value_enum)]
    ip_tunnelling: Option<ProjectIpSecurity>,
    #[arg(long, value_parser = zweidraehte_project::parse_ip_user)]
    ip_password_user: Vec<NonZeroU8>,
    /// IP Secure tunnelling mapping as `USER:ADDRESS_INDEX`
    #[arg(long, value_parser = zweidraehte_project::parse_tunnelling_user)]
    ip_tunnelling_user: Vec<IpTunnellingUserBinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProgrammingOperation {
    Address,
    Load,
    Program,
}

impl ProgrammingOperation {
    /// The project task each command runs. `load` never assigns an address
    /// and so always loads the whole application: a status-driven update
    /// would also load a stale address. `program` updates what is stale
    /// unless `--full` asks for everything; the planner leaves a current
    /// address out either way.
    fn task(self, force_full: bool) -> ProjectTask {
        let application = DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION;

        match self {
            Self::Address => ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
            Self::Load => ProjectTask::Load(application),
            Self::Program if force_full => ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS | application),
            Self::Program => ProjectTask::Update,
        }
    }
}

impl From<ProjectMedium> for Medium {
    fn from(value: ProjectMedium) -> Self {
        match value {
            ProjectMedium::Tp1 => Self::Tp1,
            ProjectMedium::Pl110 => Self::Pl110,
            ProjectMedium::Rf => Self::Rf,
            ProjectMedium::Ip => Self::Ip,
        }
    }
}

struct DraftTopology {
    medium: Medium,
    domain: Option<DomainAddress>,
    ip_line: Option<IpLineConfiguration>,
    ip: Option<IpDeviceConfiguration>,
    routing: Option<CouplerRoutingPolicy>,
}

impl AddTopologyArgs {
    /// The flags as the values a project holds, read by the same rules the
    /// project file's values are (`zweidraehte_project::parse_domain` and
    /// its neighbours), so a value `add` takes is one the file takes.
    fn to_draft(&self, address: zweidraehte_client::IndividualAddress) -> Result<DraftTopology> {
        let medium: Medium = self.medium.into();
        let device_ip = zweidraehte_project::IpDeviceInput {
            assignment: self.ip_assignment.map(|assignment| match assignment {
                ProjectIpAssignment::Dhcp => zweidraehte_project::IpAssignmentKind::Dhcp,
                ProjectIpAssignment::Fixed => zweidraehte_project::IpAssignmentKind::Fixed,
            }),
            ip_address: self.ip_address.map(|address| address.octets()),
            subnet_mask: self.subnet_mask.map(|mask| mask.octets()),
            default_gateway: self.default_gateway.map(|gateway| gateway.octets()),
            multicast_ttl: self.multicast_ttl,
            friendly_name: self.friendly_name.clone(),
            additional_addresses: self.additional_address.clone(),
            device_management: self.ip_device_management.map(Into::into),
            tunnelling: self.ip_tunnelling.map(Into::into),
            password_users: self.ip_password_user.clone(),
            tunnelling_users: self.ip_tunnelling_user.clone(),
        };
        let any_ip_argument = self.project_installation_id.is_some()
            || self.multicast_latency_tolerance.is_some()
            || self.sync_latency_fraction.is_some()
            || self.ip_routing.is_some()
            || !device_ip.is_empty();

        if medium != Medium::Ip && any_ip_argument {
            bail!("KNX/IP topology options require `--medium ip`");
        }

        let domain = zweidraehte_project::parse_domain(medium, self.domain.as_deref())
            .context("while attempting to read `--domain`")?;
        let routing = self.routing.map(|policy| match policy {
            ProjectRouting::Filter => CouplerRoutingPolicy::Filter,
            ProjectRouting::RouteAll => CouplerRoutingPolicy::RouteAll,
            ProjectRouting::BlockAll => CouplerRoutingPolicy::BlockAll,
        });
        zweidraehte_project::check_routing(address, routing).context("while attempting to read `--routing`")?;

        let (ip_line, ip) = if medium == Medium::Ip {
            let project_installation_id = self
                .project_installation_id
                .as_deref()
                .context("KNX/IP requires `--project-installation-id PROJECT.INSTALLATION`")?;
            let ip_line = zweidraehte_project::ip_line(
                project_installation_id,
                self.multicast_latency_tolerance,
                self.sync_latency_fraction,
                self.ip_routing.map(Into::into),
            )
            .context("while attempting to read the KNX/IP line values")?;
            let ip = device_ip.build(Some(&ip_line)).context("while attempting to read the KNX/IP device values")?;
            (Some(ip_line), ip)
        } else {
            (None, None)
        };

        Ok(DraftTopology { medium, domain, ip_line, ip, routing })
    }
}

fn validate_ip_configuration_ownership(topology: &DraftTopology, mode: &IpConfigurationMode) -> Result<()> {
    match mode {
        IpConfigurationMode::Tool if topology.ip.is_none() => {
            bail!("this product declares IPConfig=Tool; provide its complete KNX/IP device configuration");
        }
        IpConfigurationMode::Custom if topology.ip.is_some() => {
            bail!("this product declares IPConfig=Custom; its product parameters own the KNX/IP device configuration");
        }
        IpConfigurationMode::Unknown(value) => bail!("product declares unknown IPConfig token `{value}`"),
        IpConfigurationMode::Tool | IpConfigurationMode::Custom => Ok(()),
    }
}

impl From<ProjectIpSecurity> for IpServiceSecurity {
    fn from(value: ProjectIpSecurity) -> Self {
        match value {
            ProjectIpSecurity::Plain => Self::Plain,
            ProjectIpSecurity::Secure => Self::Secure,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    let args = Args::parse();

    match &args.command {
        Command::Interfaces { wait, from } => return run_interfaces(Duration::from_secs(*wait), *from).await,
        Command::InterfaceAddress { address } => {
            return run_interface_address(&args.target, &args.security, *address).await;
        }
        Command::Init => return run_init(&args.project),
        Command::ImportEts { file, password_file, installation } => {
            return run_import_ets(
                &args.project,
                file,
                password_file.as_deref(),
                *installation,
                args.master_data.as_deref(),
            );
        }
        Command::ExportEts { file, converter_key, password_file } => {
            return run_export_ets(
                &args.project,
                file,
                converter_key,
                password_file.as_deref(),
                args.master_data.as_deref(),
            );
        }
        Command::ImportProduct { product } => return run_import_product(&args.project, product),
        Command::Add { device, product, address, serial, fdsk, max_apdu, data_secure, topology, catalog_item } => {
            return run_add(
                &args.project,
                device,
                product,
                *address,
                *serial,
                fdsk.as_deref(),
                *max_apdu,
                *data_secure,
                topology,
                catalog_item.as_deref(),
            );
        }
        _ => {}
    }

    let store = ProjectStore::open(&args.project)
        .with_context(|| format!("while attempting to open {}", args.project.display()))?;

    match args.command {
        Command::Interfaces { .. }
        | Command::InterfaceAddress { .. }
        | Command::Init
        | Command::ImportEts { .. }
        | Command::ExportEts { .. }
        | Command::ImportProduct { .. }
        | Command::Add { .. } => {
            unreachable!("commands that need no open project return before one is opened")
        }
        Command::Status => print_status(&store, args.master_data.as_deref(), &args.security),
        Command::GenerateKeys => {
            let generated = run_generate_keys(store, &args.security)?;
            println!("generated {generated} keys and passwords");

            Ok(())
        }
        Command::ImportKeyring => run_import_keyring(store, &args.security),
        Command::ExportKeyring { out, name } => run_export_keyring(&store, &args.security, &out, name.as_deref()),
        Command::Check => run_check(&store, args.master_data.as_deref(), &args.security),
        Command::AllocateRfSlots { dry_run } => run_allocate_rf_slots(store, dry_run),
        Command::Address { device, all, dry_run, program_ia, programming_mode_timeout } => {
            run_programming(store, args.master_data.as_deref(), &args.target, &args.security, ProgrammingRun {
                operation: ProgrammingOperation::Address,
                device,
                affected: false,
                all,
                dry_run,
                force_full: false,
                program_ia,
                programming_mode_wait: Duration::from_secs(programming_mode_timeout),
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: args.accept_unexpected_key,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: args.accept_replacement,
                accept_full_download: args.accept_full_download,
                unload_conflicting_device: args.unload_conflicting_device,
                interface_programming_mode: args.interface_programming_mode,
                dump_blobs: None,
            })
            .await
        }
        Command::Load { device, affected, dry_run, dump_blobs } => {
            run_programming(store, args.master_data.as_deref(), &args.target, &args.security, ProgrammingRun {
                operation: ProgrammingOperation::Load,
                device,
                affected,
                all: false,
                dry_run,
                force_full: false,
                program_ia: false,
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: args.accept_unexpected_key,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: args.accept_replacement,
                accept_full_download: args.accept_full_download,
                unload_conflicting_device: args.unload_conflicting_device,
                interface_programming_mode: args.interface_programming_mode,
                dump_blobs: dump_blobs.as_deref(),
            })
            .await
        }
        Command::Program { device, affected, dry_run, full, program_ia, programming_mode_timeout, dump_blobs } => {
            run_programming(store, args.master_data.as_deref(), &args.target, &args.security, ProgrammingRun {
                operation: ProgrammingOperation::Program,
                device,
                affected,
                all: false,
                dry_run,
                force_full: full,
                program_ia,
                programming_mode_wait: Duration::from_secs(programming_mode_timeout),
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: args.accept_unexpected_key,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: args.accept_replacement,
                accept_full_download: args.accept_full_download,
                unload_conflicting_device: args.unload_conflicting_device,
                interface_programming_mode: args.interface_programming_mode,
                dump_blobs: dump_blobs.as_deref(),
            })
            .await
        }
        Command::Read { device, out } => {
            run_read(store, args.master_data.as_deref(), &args.target, &args.security, &device, &out).await
        }
        Command::Unload { device, all, application } => {
            let options = cli_unload_options(application, all)?;
            let observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: args.accept_unexpected_key,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: args.accept_replacement,
                accept_full_download: args.accept_full_download,
                unload_conflicting_device: args.unload_conflicting_device,
                interface_programming_mode: args.interface_programming_mode,
                reading: false,
            };

            run_unload(store, args.master_data.as_deref(), &args.target, &args.security, &device, options, observer)
                .await
        }
        Command::Reset { device } => {
            // A restart asks none of the questions a load does; the
            // observer only reports where it has got to.
            let observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: false,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: false,
                accept_full_download: false,
                unload_conflicting_device: false,
                interface_programming_mode: false,
                reading: false,
            };
            run_reset(store, args.master_data.as_deref(), &args.target, &args.security, &device, observer).await
        }
        Command::ProgMode { device, mode } => {
            // Switching the mode asks only for an access key where the
            // device wants one the project does not hold.
            let observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: false,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: false,
                accept_full_download: false,
                unload_conflicting_device: false,
                interface_programming_mode: false,
                reading: false,
            };
            let on = mode == Switch::On;

            run_programming_mode(
                store,
                args.master_data.as_deref(),
                &args.target,
                &args.security,
                &device,
                on,
                observer,
            )
            .await
        }
        Command::Compare { device, all } => {
            // A comparison asks none of a load's questions either.
            let observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: false,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: false,
                accept_full_download: false,
                unload_conflicting_device: false,
                interface_programming_mode: false,
                reading: true,
            };

            // A script gets the three answers apart as `cmp` gives them: 0
            // for a device that holds what the project configures, 1 for
            // one that differs, 2 where the comparison could not be made.
            let compared =
                run_compare(store, args.master_data.as_deref(), &args.target, &args.security, &device, all, observer)
                    .await;

            match compared {
                Ok(true) => Ok(()),
                Ok(false) => std::process::exit(1),
                Err(error) => {
                    eprintln!("Error: {error:?}");
                    std::process::exit(2)
                }
            }
        }
        Command::Info { device } => {
            // Neither does asking a device what it holds.
            let observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: false,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: false,
                accept_full_download: false,
                unload_conflicting_device: false,
                interface_programming_mode: false,
                reading: true,
            };
            run_info(store, args.master_data.as_deref(), &args.target, &args.security, &device, observer).await
        }
        Command::ReadParameters { device } => {
            // Nor does reading what its user set on it.
            let observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: args.access_key,
                device_certificate: args.device_certificate.clone(),
                accept_unexpected_key: false,
                accept_lower_sequence_number: args.accept_lower_sequence_number,
                accept_replacement: false,
                accept_full_download: false,
                unload_conflicting_device: false,
                interface_programming_mode: false,
                reading: true,
            };

            run_read_parameters(store, args.master_data.as_deref(), &args.target, &args.security, &device, observer)
                .await
        }
        Command::Sync => run_sync(store, args.master_data.as_deref(), &args.target, &args.security, false, None).await,
        Command::RecoverState { client_floor } => {
            run_sync(store, args.master_data.as_deref(), &args.target, &args.security, true, client_floor).await
        }
    }
}

fn run_init(project_path: &Path) -> Result<()> {
    if !project_path.exists() {
        let parent = project_path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
        fs::create_dir_all(parent)
            .with_context(|| format!("while attempting to create project directory {}", parent.display()))?;
        ProjectStore::write_authored(project_path, None, "# KNX project generated by `knx-loader init`\n")
            .with_context(|| format!("while attempting to create {}", project_path.display()))?;
    }

    let store = ProjectStore::open(project_path)
        .with_context(|| format!("while attempting to open {}", project_path.display()))?;
    match (store.keys().is_some(), store.state().is_some()) {
        (false, false) => {
            store.initialize().context("while attempting to initialize project keys and state")?;
        }
        (true, true) => {
            println!("project is already initialized: {}", project_path.display());
            return Ok(());
        }
        _ => bail!("project keys/state are only partially initialized; use recover-state rather than init"),
    }
    println!("initialized project: {}", project_path.display());
    Ok(())
}

fn run_import_ets(
    project: &Path,
    file: &Path,
    password_file: Option<&Path>,
    installation: Option<u8>,
    master_data: Option<&Path>,
) -> Result<()> {
    let password = password_file.map(first_line).transpose()?;

    let report = import_ets_project(file, password.as_deref(), installation, project, master_data)
        .with_context(|| format!("while attempting to import {}", file.display()))?;

    println!(
        "imported {:?}: {} devices, {} group addresses, {} links, {} spaces",
        report.name, report.devices, report.nets, report.links, report.spaces
    );
    for note in &report.notes {
        println!("  {note}");
    }

    Ok(())
}

fn run_export_ets(
    project: &Path,
    file: &Path,
    converter_key: &Path,
    password_file: Option<&Path>,
    master_data: Option<&Path>,
) -> Result<()> {
    let key = ConverterKey::from_file(converter_key)
        .with_context(|| format!("while attempting to read the key in {}", converter_key.display()))?;
    let password = password_file.map(first_line).transpose()?;

    let report = export_ets_project(project, file, password.as_deref(), &key, master_data)
        .with_context(|| format!("while attempting to export {}", project.display()))?;

    println!(
        "exported {} devices, {} group addresses, {} links, {} spaces to {}",
        report.devices,
        report.nets,
        report.links,
        report.spaces,
        file.display()
    );
    for note in &report.notes {
        println!("  {note}");
    }

    Ok(())
}

/// The first line of the file at `path`, which has a password on it.
fn first_line(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("while attempting to read {}", path.display()))?;

    Ok(text.lines().next().unwrap_or_default().to_owned())
}

fn run_import_product(project_path: &Path, product_path: &Path) -> Result<()> {
    // Import is also the first step of migrating a project from the removed
    // loose-MTXML syntax.  Deriving the immutable store from the authored file
    // path keeps that operation available even while the old project text no
    // longer parses; no project values are needed to index and retain a
    // package.
    let metadata = fs::metadata(project_path).with_context(|| {
        format!("while attempting to locate {}; run `knx-loader --project ... init` first", project_path.display())
    })?;
    if !metadata.is_file() {
        bail!("{} is not a project file", project_path.display());
    }
    let canonical_product = product_path
        .canonicalize()
        .with_context(|| format!("while attempting to locate product {}", product_path.display()))?;
    require_knxprod_path(&canonical_product)?;
    let package_store = PackageStore::new(package_store_directory_for_project(project_path));
    let imported = package_store
        .import(&canonical_product)
        .with_context(|| format!("while attempting to index and import {}", canonical_product.display()))?;

    print_package_summary(&imported.package, imported.already_present);
    for notice in &imported.notices {
        eprintln!("notice: {notice}");
    }
    Ok(())
}

fn package_store_directory_for_project(project_path: &Path) -> PathBuf {
    project_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .join(".zweidraehte/packages")
}

fn project_package_store(store: &ProjectStore) -> Result<PackageStore> {
    let root = store
        .authored()
        .package_store_directory()
        .context("project source has no filesystem path for its package store")?;
    Ok(PackageStore::new(root))
}

fn require_knxprod_path(path: &Path) -> Result<()> {
    if !path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("knxprod")) {
        bail!("{} is not a .knxprod package; project devices require the complete product archive", path.display());
    }
    Ok(())
}

fn print_package_summary(package: &StoredPackage, already_present: bool) {
    println!(
        "{} package {} ({} catalogue item{})",
        if already_present { "existing" } else { "imported" },
        package.digest(),
        package.leaves().count(),
        if package.leaves().count() == 1 { "" } else { "s" },
    );
    let mut leaves = package.leaves().collect::<Vec<_>>();
    leaves.sort_by(|left, right| left.selector.catalog_item_id.cmp(&right.selector.catalog_item_id));
    if leaves.is_empty() {
        println!("  no CatalogItem leaves; the package is retained but cannot instantiate a project device");
    }
    for leaf in leaves {
        println!("  {}", catalog_leaf_label(leaf));
    }
}

fn select_catalog_leaf(package: &StoredPackage, catalog_item: Option<&str>) -> Result<PackageCatalogLeaf> {
    let leaves = package.leaves().cloned().collect::<Vec<_>>();
    if let Some(catalog_item) = catalog_item {
        let leaf = leaves
            .into_iter()
            .find(|leaf| leaf.selector.catalog_item_id == catalog_item)
            .with_context(|| format!("package {} has no CatalogItem {catalog_item:?}", package.digest()))?;
        ensure_instantiable(&leaf)?;
        return Ok(leaf);
    }

    let instantiable = leaves.into_iter().filter(|leaf| leaf.instantiable).collect::<Vec<_>>();
    match instantiable.as_slice() {
        [] => bail!(
            "package {} has no instantiable CatalogItem; use `import-product` to retain a catalogue-less package",
            package.digest()
        ),
        [leaf] => Ok(leaf.clone()),
        _ => {
            let labels = instantiable.iter().map(catalog_leaf_label).collect::<Vec<_>>();
            let selected = Select::with_theme(&ColorfulTheme::default())
                .with_prompt("Select the KNX catalogue item to add")
                .items(&labels)
                .default(0)
                .interact_opt()
                .context("while attempting to show the catalogue selection dialog")?
                .context("catalogue selection cancelled; pass --catalog-item to select non-interactively")?;
            Ok(instantiable[selected].clone())
        }
    }
}

fn ensure_instantiable(leaf: &PackageCatalogLeaf) -> Result<()> {
    if leaf.instantiable {
        return Ok(());
    }
    bail!(
        "CatalogItem {:?} is not instantiable ({}): registration {}",
        leaf.selector.catalog_item_id,
        instantiation_label(leaf.instantiation),
        registration_label(leaf),
    )
}

fn catalog_leaf_label(leaf: &PackageCatalogLeaf) -> String {
    format!(
        "{} [{}] — {:?} — {} — registration: {}{}",
        leaf.name,
        leaf.order_number,
        leaf.selector.catalog_item_id,
        leaf.application_program_id().unwrap_or("no application program"),
        registration_label(leaf),
        if leaf.instantiable { "" } else { " — not instantiable" },
    )
}

fn instantiation_label(instantiation: PackageInstantiation) -> &'static str {
    match instantiation {
        PackageInstantiation::Programmable => "programmable",
        PackageInstantiation::CatalogOnly(PackageCatalogOnlyReason::NoApplicationProgram) => {
            "hardware declares no application program"
        }
        PackageInstantiation::Blocked(PackageInstantiationBlock::RegistrationStatus(_)) => {
            "registration status is blocked"
        }
    }
}

fn registration_label(leaf: &PackageCatalogLeaf) -> String {
    let registration = &leaf.effective_registration;
    let mut label = registration.status.to_string();
    if let Some(number) = &registration.registration_number {
        label.push_str(&format!(" · no. {number}"));
    }
    if let Some(date) = &registration.registration_date {
        label.push_str(&format!(" · {date}"));
    }
    label
}

fn validate_catalog_medium(leaf: &PackageCatalogLeaf, medium: Medium) -> Result<()> {
    let required = match medium {
        Medium::Tp1 => "MT-0",
        Medium::Pl110 => "MT-1",
        Medium::Rf => "MT-2",
        Medium::Ip => "MT-5",
    };
    if leaf.medium_types.split_whitespace().any(|candidate| candidate == required) {
        return Ok(());
    }

    bail!(
        "CatalogItem {:?} declares H2P MediumTypes={:?}, which is incompatible with the authored {:?} line ({required})",
        leaf.selector.catalog_item_id,
        leaf.medium_types,
        medium,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_add(
    project_path: &Path,
    device: &str,
    product_path: &Path,
    address: zweidraehte_client::IndividualAddress,
    serial: Option<[u8; 6]>,
    fdsk: Option<&str>,
    max_apdu: Option<u16>,
    data_secure: bool,
    topology: &AddTopologyArgs,
    catalog_item: Option<&str>,
) -> Result<()> {
    let store = ProjectStore::open(project_path).with_context(|| {
        format!("while attempting to open {}; run `knx-loader --project ... init` first", project_path.display())
    })?;
    let canonical_product = product_path
        .canonicalize()
        .with_context(|| format!("while attempting to locate product {}", product_path.display()))?;
    require_knxprod_path(&canonical_product)?;

    let package_store = project_package_store(&store)?;
    let imported = package_store
        .import(&canonical_product)
        .with_context(|| format!("while attempting to index and import {}", canonical_product.display()))?;

    for notice in &imported.notices {
        eprintln!("notice: {notice}");
    }

    let leaf = select_catalog_leaf(&imported.package, catalog_item)?;
    let selected_product = ProjectProduct::load(&package_store, &leaf.selector)
        .context("while attempting to load the selected package catalogue item")?;

    if data_secure && !selected_product.program().is_secure_enabled.unwrap_or(false) {
        bail!("application `{}` does not declare Data Secure support", selected_product.program().id);
    }

    // A KNX device certificate is the Base32 spelling of
    // `serial || FDSK || CRC`. Reconcile the embedded serial before changing
    // either project.knx or keys.toml, and reject key conflicts up front.
    let decoded_fdsk =
        fdsk.map(parse_fdsk).transpose().context("while attempting to parse the FDSK or device certificate")?;
    let serial = reconcile_certificate_serial(serial, decoded_fdsk.as_ref())?;

    if let Some(decoded) = &decoded_fdsk {
        let keys = store.keys().context("project keys are not initialized; run `knx-loader --project ... init`")?;
        let id = KeyId { scope: KeyScope::Device(device.to_string()), kind: KeyKind::Fdsk };

        if let Some(existing) = keys.read(&id, None).context("while attempting to check the existing device FDSK")? {
            if existing.value.key16().context("while attempting to decode the existing device FDSK")? != *decoded.key()
            {
                bail!("a different FDSK is already stored for device `{device}`");
            }

            if let (Some(project_serial), Some(stored_serial)) = (serial, existing.embedded_serial)
                && project_serial != stored_serial
            {
                bail!(
                    "stored FDSK serial {} disagrees with device serial {}",
                    format_serial(&stored_serial),
                    format_serial(&project_serial)
                );
            }
        }
    }

    let topology = topology.to_draft(address)?;
    validate_catalog_medium(&leaf, topology.medium)?;

    if topology.medium == Medium::Ip {
        validate_ip_configuration_ownership(
            &topology,
            &selected_product.product().programming_options().ip_configuration().value,
        )?;
    }

    let draft = ProjectDeviceDraft {
        id: ProjectDeviceId::new(device).context("while attempting to name the new device")?,
        labels: Default::default(),
        location: None,
        active: true,
        product: ProductReference::Package {
            package: ProjectPackageId::from_bytes(*leaf.selector.package.as_bytes()),
            catalog_item: leaf.selector.catalog_item_id.clone(),
        },
        place: Some(SegmentRef::main(address.area(), address.line())),
        address: Some(address),
        medium: Some(topology.medium),
        domain: topology.domain,
        ip_line: topology.ip_line,
        ip: topology.ip,
        routing: topology.routing,
        serial,
        max_apdu,
        data_secure: if data_secure { DataSecureMode::Enabled } else { DataSecureMode::Disabled },
        rf: Default::default(),
        parameters: Vec::new(),
        inactive_parameters: Vec::new(),
        inactive_objects: BTreeMap::new(),
        objects: BTreeMap::new(),
        details: Default::default(),
        nets: BTreeMap::new(),
    };

    let source =
        store.authored().render_device_add(&draft).context("while attempting to add the device declaration")?;
    let checked = zweidraehte_project::AuthoredProject::parse(source.clone())
        .context("while attempting to parse the updated project")?;
    checked.validate_download().map_err(|error| {
        anyhow::anyhow!(
            "{}",
            error.diagnostics().iter().map(|diagnostic| diagnostic.message.as_str()).collect::<Vec<_>>().join("; ")
        )
    })?;

    // Acquire after interactive selection, then keep credentials and source
    // under one writer. A stale project must fail before the FDSK is stored.
    let expected = store.authored().source().to_string();
    let mut writer = store.into_writer().context("while attempting to acquire the project writer")?;

    // A device whose IP device management or tunnelling is secured gets
    // its IP Secure passwords with it.
    let ip_passwords: Vec<_> = checked
        .ip_secure_password_users()
        .into_iter()
        .filter(|(id, _)| id.as_str() == device)
        .map(|(id, users)| (id.to_string(), users))
        .collect();
    let mut generated = 0;

    if fdsk.is_some() || !ip_passwords.is_empty() {
        generated = writer
            .update_authored_with_keys(&expected, source, |keys| {
                if let (Some(encoded), Some(decoded)) = (fdsk, decoded_fdsk) {
                    let origin = if decoded.serial.is_some() { KeyOrigin::DeviceLabel } else { KeyOrigin::Manual };
                    keys.put_device_fdsk(device, encoded, origin)?;
                }

                keys.materialize_ip_secure_passwords(ip_passwords)
            })
            .context("while attempting to persist the device keys and updated project")?;
    } else {
        writer.update_authored(source).context("while attempting to persist the updated project")?;
    }

    println!(
        "added {device} at {address} from package {}, catalogue item {:?}, application {}{}{}",
        leaf.selector.package,
        leaf.selector.catalog_item_id,
        selected_product.program().id,
        serial.as_ref().map_or_else(String::new, |serial| format!(", serial {}", format_serial(serial))),
        fdsk.map_or("", |_| ", FDSK stored")
    );

    if generated > 0 {
        println!("generated {generated} IP Secure passwords into keys.toml");
    }

    Ok(())
}

fn reconcile_certificate_serial(configured: Option<[u8; 6]>, fdsk: Option<&DecodedFdsk>) -> Result<Option<[u8; 6]>> {
    let embedded = fdsk.and_then(|fdsk| fdsk.serial);
    if let (Some(configured), Some(embedded)) = (configured, embedded)
        && configured != embedded
    {
        bail!(
            "device certificate serial {} disagrees with --serial {}",
            format_serial(&embedded),
            format_serial(&configured)
        );
    }
    Ok(configured.or(embedded))
}

fn parse_project_serial(value: &str) -> Result<[u8; 6], String> {
    parse_serial(value).map_err(|error| error.to_string())
}

fn print_status(store: &ProjectStore, master_data: Option<&Path>, security: &SecurityArgs) -> Result<()> {
    let inputs = load_status_inputs(store, master_data, security).context("acquire programming status inputs")?;
    let snapshot = inputs.snapshot().context("compile programming status")?;
    let store = inputs.store();
    let products = inputs.products();
    let view = snapshot.view();
    for id in store.authored().devices.keys() {
        let desired = &store.authored().devices[id];
        if !desired.active {
            println!("{id}: inactive, Data Secure not evaluated");
            continue;
        }

        // The status below says why there is no product.
        let supports_data_secure = products.get(id).map(|product| product.product().supports_data_secure());
        let programming = view.statuses[id];
        let status = if programming.is_complete() {
            "current".to_string()
        } else {
            format!("affected ({})", changed_programming_components(programming).join(", "))
        };
        let inconsistent = store
            .state()
            .is_some_and(|state| state.inconsistent_devices.iter().any(|candidate| candidate == id.as_str()));
        let data_secure = match (supports_data_secure, desired.data_secure.is_enabled()) {
            (None, _) => "not evaluated",
            (Some(false), false) => "unsupported",
            (Some(false), true) => "invalid: enabled but unsupported",
            (Some(true), false) => "supported, disabled",
            (Some(true), true) => "supported, enabled",
        };
        println!("{id}: {status}, Data Secure {data_secure}{}", if inconsistent { ", inconsistent batch" } else { "" });
        if let Some(reason) = view.unbuildable.get(id) {
            println!("  cannot be built offline: {reason}");
        }
    }
    match (store.keys(), store.state()) {
        (None, None) => println!("project state: not initialized"),
        (Some(_), Some(state)) if state.recovery_required => {
            println!("project state: recovery required; secure group sending is blocked")
        }
        (Some(_), Some(_)) if !store.secure_state_ready() => {
            println!("project state: identity mismatch; run recover-state")
        }
        (Some(_), Some(state)) => println!("project state: ready, next client sequence {}", state.client_next),
        _ => println!("project state: partially initialized; run recover-state"),
    }
    Ok(())
}

fn load_status_inputs(
    store: &ProjectStore,
    master_data: Option<&Path>,
    security: &SecurityArgs,
) -> Result<ProjectStatusInputs> {
    let mut request = ProjectStatusRequest::new(store.project_path());
    request.master_data = master_data;
    request.keyring_path = security.keyring_path();
    ProjectStatusCache::default()
        .load(request, || security.load_keyring().map_err(Into::into), |_, _, _| {})
        .context("load coherent project inputs")
}

fn changed_programming_components(status: zweidraehte_project::DeviceProgrammingStatus) -> Vec<&'static str> {
    [
        (!status.individual_address, "Adr"),
        (!status.application_program, "Prg"),
        (!status.parameters, "Par"),
        (!status.group_communication, "Grp"),
        (!status.medium_configuration, "Cfg"),
    ]
    .into_iter()
    .filter_map(|(changed, label)| changed.then_some(label))
    .collect()
}

fn run_check(store: &ProjectStore, master_data: Option<&Path>, security: &SecurityArgs) -> Result<()> {
    let inputs = load_status_inputs(store, master_data, security).context("acquire project validation inputs")?;
    let task = ProjectTask::Load(DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION);

    let plan = inputs.planner().plan(&[], BatchSelection::All, task).context("validate and lower the project")?;
    if plan.devices().is_empty() {
        println!("0 devices validated and compiled");

        return Ok(());
    }

    for device in plan.devices() {
        if let Some(build) = device.download_build() {
            build.context("build project device")?;
        }

        for warning in device.warnings() {
            eprintln!("warning: {warning}");
        }
    }

    inputs.verify_unchanged().context("verify project validation inputs")?;
    println!("{} devices validated and compiled", plan.devices().len());

    Ok(())
}

// ============================================================================
// RF Multi acknowledge slots
// ============================================================================

fn run_allocate_rf_slots(store: ProjectStore, dry_run: bool) -> Result<()> {
    let products =
        ProjectProduct::load_active(&store).context("while attempting to load the products of the active devices")?;

    let changed = zweidraehte_commissioning::allocate_rf_ack_slots(store.authored(), &products)
        .context("while attempting to allocate the acknowledge slots")?;
    if changed.is_empty() {
        println!("every RF Multi receiver holds its acknowledge slots");

        return Ok(());
    }

    for (device, slots) in &changed {
        let slots = slots.iter().map(|(net, slot)| format!(" {net} {slot}")).collect::<String>();
        println!("{device}: rf_ack_slots {{{slots} }}");
    }

    if dry_run {
        return Ok(());
    }

    let source = store
        .authored()
        .render_rf_ack_slots_update(&changed)
        .context("while attempting to write the acknowledge slots into the project")?;
    let checked = zweidraehte_project::AuthoredProject::parse(source.clone())
        .context("while attempting to parse the updated project")?;
    checked.validate_download().map_err(|error| {
        anyhow::anyhow!(
            "{}",
            error.diagnostics().iter().map(|diagnostic| diagnostic.message.as_str()).collect::<Vec<_>>().join("; ")
        )
    })?;

    let mut writer = store.into_writer().context("while attempting to acquire the project writer")?;
    writer.update_authored(source).context("while attempting to persist the updated project")?;
    println!("{} devices changed; load them, and the devices that send on their nets, again", changed.len());

    Ok(())
}

// ============================================================================
// Explicit ETS keyring import
// ============================================================================

/// Generate the keys a hand-written project needs before `check` or
/// `program` can resolve its security. The editor generates them on each
/// save; a project written in a text editor otherwise has no way to get
/// them. Return how many were generated.
fn run_generate_keys(store: ProjectStore, security: &SecurityArgs) -> Result<usize> {
    store.authored().validate_download().map_err(|error| {
        anyhow::anyhow!(
            "{}",
            error.diagnostics().iter().map(|diagnostic| diagnostic.message.as_str()).collect::<Vec<_>>().join("; ")
        )
    })?;
    let keyring = security.load_keyring().context("while attempting to load the ETS keyring")?;

    // Keep the source under the writer while the keys are written, so that
    // the keys match the project they were generated for.
    let expected = store.authored().source().to_string();
    let project = store.authored().clone();
    let mut writer = store.into_writer().context("while attempting to acquire the project writer")?;
    writer.check_authored(&expected).context("while attempting to confirm the project is unchanged")?;
    let mut keys = writer.keys_mut().context("initialize the project before generating its keys")?;
    zweidraehte_commissioning::generate_missing_keys(&mut keys, &project, keyring.as_ref())
        .context("while attempting to generate the project's keys")
}

fn run_import_keyring(store: ProjectStore, security: &SecurityArgs) -> Result<()> {
    let keyring = security
        .load_keyring()
        .context("while attempting to load the ETS keyring")?
        .context("give --keyring and its password to import-keyring")?;
    let session =
        ProjectCommissioningSession::begin(store).context("while attempting to acquire the project writer")?;
    let plan = session.plan_keyring_import(&keyring).context("while attempting to reconcile the ETS keyring")?;
    let summary = plan.apply().context("while attempting to apply the ETS keyring import")?;
    println!(
        "imported or reconciled {} devices and {} group keys; ignored {} unrelated devices and {} unrelated group keys",
        summary.matched_devices, summary.matched_groups, summary.ignored_devices, summary.ignored_groups
    );

    // A device secured under a tool key and without its certificate loads,
    // but cannot be opened again after a reset, nor switched to plain.
    for device in &summary.uncertified_devices {
        eprintln!(
            "warning: `{device}` has a tool key and no certificate; enter its FDSK before it is reset or its security switched off"
        );
    }

    Ok(())
}

/// The project's keys as the keyring a secure tunnel takes its
/// credentials from ([`require_target`]), where it needs one and no
/// `--keyring` is given. It is taken before the project store goes to the
/// operation.
fn project_tunnel_keyring(
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    store: &ProjectStore,
) -> Result<Option<zweidraehte_client::security::Keyring>> {
    if !target.wants_keyring() || security.keyring_path().is_some() {
        return Ok(None);
    }

    zweidraehte_project::project_keyring(store)
        .context("while attempting to take the secure tunnel's keys from the project")
        .map(Some)
}

fn run_export_keyring(
    store: &ProjectStore,
    security: &SecurityArgs,
    output: &Path,
    project_name: Option<&str>,
) -> Result<()> {
    let keys = store.keys().context("project keys are not initialized; run `knx-loader --project ... init`")?;
    let state = store.state().context("project state is not initialized; run `knx-loader --project ... init`")?;
    let password = security
        .keyring_password()
        .context("give --keyring-password or KNX_KEYRING_PASSWORD to protect the exported keyring")?;
    let default_name = store
        .project_path()
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("zweidraehte project");
    let export = KeyringExport::new(
        project_name.unwrap_or(default_name),
        concat!("zweidraehte knx-loader ", env!("CARGO_PKG_VERSION")),
        time::OffsetDateTime::now_utc(),
    );
    let keyring = build_project_keyring(store.authored(), state, keys, export)
        .context("while attempting to collect project keyring material")?;
    let device_count = keyring.devices.len();
    let group_count = keyring.group_key_count();
    let xml = keyring.to_xml(&password).context("while attempting to encrypt and sign the ETS keyring")?;
    write_new_secret_file(output, xml.as_bytes())
        .with_context(|| format!("while attempting to create keyring {}", output.display()))?;

    println!(
        "exported {device_count} device entries and {group_count} active group keys to {}; client sequence {} remains project-local",
        output.display(),
        state.client_next
    );
    Ok(())
}

fn write_new_secret_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;

    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);

        let _ = fs::remove_file(path);

        return Err(error);
    }

    File::open(parent)?.sync_all()
}

/// One `address`, `load` or `program` invocation, as parsed from the command line.
struct ProgrammingRun<'a> {
    operation: ProgrammingOperation,
    device: Option<String>,
    affected: bool,
    all: bool,
    dry_run: bool,
    force_full: bool,
    program_ia: bool,
    /// How long to wait for a programming button.
    programming_mode_wait: Duration,
    access_key: Option<u32>,
    device_certificate: Option<zweidraehte_project::DecodedFdsk>,
    accept_unexpected_key: bool,
    accept_lower_sequence_number: bool,
    accept_replacement: bool,
    accept_full_download: bool,
    unload_conflicting_device: bool,
    interface_programming_mode: bool,
    dump_blobs: Option<&'a Path>,
}

async fn run_programming(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    run: ProgrammingRun<'_>,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let ProgrammingRun {
        operation,
        device,
        affected,
        all,
        dry_run,
        force_full,
        program_ia,
        programming_mode_wait,
        access_key,
        device_certificate,
        accept_unexpected_key,
        accept_lower_sequence_number,
        accept_replacement,
        accept_full_download,
        unload_conflicting_device,
        interface_programming_mode,
        dump_blobs,
    } = run;
    let (selected, selection) = programming_selection(device, affected, all, operation)
        .context("while attempting to select the programming scope")?;

    let mut request = ProjectInputRequest::new(&selected, selection, operation.task(force_full));
    request.sources.master_data = master_data;
    request.sources.keyring_path = security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || security.load_keyring().map_err(Into::into))
        .context("while attempting to acquire project programming inputs")?;
    let mut programming = inputs.into_programming().context("while attempting to plan the commissioning batch")?;
    ensure_single_programming_button_target(&programming, program_ia)
        .context("while attempting to validate programming-button selection")?;

    if programming.plan().devices().is_empty() {
        println!("no affected devices");

        return Ok(());
    }

    let mut policy = ProgrammingPolicy::default();
    policy.generate_missing_tool_keys = true;
    programming.set_policy(policy);
    configure_programming_button_target(&mut programming, program_ia)
        .context("while attempting to configure programming-button discovery")?;

    let requirements = programming.requirements();

    if operation == ProgrammingOperation::Load
        && let Some(ProjectSetupRequirement::GenerateToolKey { device }) = requirements
            .iter()
            .find(|requirement| matches!(requirement, ProjectSetupRequirement::GenerateToolKey { .. }))
    {
        bail!("device `{device}` has no Tool Key; run `knx-loader ... address {device}` or `program {device}` first");
    }

    for planned in programming.plan().devices() {
        for warning in planned.warnings() {
            eprintln!("warning: {warning}");
        }
    }

    if dry_run {
        for planned in programming.plan().devices() {
            println!("{}: would load {} at {}", planned.id(), planned.options(), planned.device().individual_address());

            if let Some(build) = planned.download_build() {
                let build = build.context("while attempting to build the device's planned download offline")?;
                print_build(&build);
                dump_blob_files(dump_blobs, planned.id().as_str(), &build.build)
                    .context("while attempting to export built memory blobs")?;
            }

            if planned.needs_tool_key_generation() {
                println!("{}: would generate and persist a tool key before bus access", planned.id());
            }
        }

        programming.inputs().verify_unchanged().context("while attempting to verify dry-run inputs")?;
        println!("dry run: {} planned devices", programming.plan().devices().len());

        return Ok(());
    }

    match programming.inputs().state_requirement() {
        Some(ProjectSetupRequirement::InitializeProject) => {
            programming.initialize().context("while attempting to initialize project keys and state")?;
        }
        Some(requirement) => {
            return Err(ClientError::from(requirement)).context("while attempting to prepare project state");
        }
        None => {}
    }

    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;

    let execution = programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut ProgressPrinter {
            programming_mode_wait,
            access_key,
            device_certificate,
            accept_unexpected_key,
            accept_lower_sequence_number,
            accept_replacement,
            accept_full_download,
            unload_conflicting_device,
            interface_programming_mode,
            reading: false,
        })
        .await;

    let reports = execution.map_err(|error| {
        if operation == ProgrammingOperation::Load && selected.len() == 1 && is_device_access_error(&error) {
            let device = &selected[0];
            anyhow::Error::new(error).context(format!(
                "load `{device}`; `load` never assigns an IA, so use `program {device} --program-ia` when its IA was unloaded"
            ))
        } else { anyhow::Error::new(error) }
    }).context("execute the project programming queue")?;

    for completed in &reports.devices {
        println!("{}: {} {}", completed.id, operation_completed(operation), completed.options);

        for warning in &completed.warnings {
            eprintln!("warning: {}: {warning}", completed.id);
        }
    }

    println!("{} {} devices", operation_completed(operation), reports.devices.len());

    Ok(())
}

/// Prints every device's progress. A device that does not hold the
/// configured program takes a full download in place of a partial one, as
/// `load` and `program` always did. The access key, a replacement device,
/// an unexpected key and a lower sequence number are answered from the command line; every other decision
/// declines and so stops the device's load with an error that names it.
struct ProgressPrinter {
    programming_mode_wait: Duration,
    /// The `--access-key` offered to a device that refuses the stored one.
    access_key: Option<u32>,
    /// The `--certificate` offered for a device that answers none
    /// of the project's keys.
    device_certificate: Option<zweidraehte_project::DecodedFdsk>,
    /// `--accept-unexpected-key`: a device answering under another key than
    /// the one last loaded is loaded all the same.
    accept_unexpected_key: bool,
    /// `--accept-lower-sequence-number`: a device that continues below a
    /// sequence number it already sent is listened to all the same.
    accept_lower_sequence_number: bool,
    /// `--accept-replacement`: a device answering with another serial
    /// number than the one last loaded is programmed in its place.
    accept_replacement: bool,
    accept_full_download: bool,
    /// `--unload-conflicting-device`: a device answering at the address
    /// another one is to get is moved out of the way.
    unload_conflicting_device: bool,
    /// `--interface-programming-mode`: the wait for a programming button
    /// puts the tool's own interface into programming mode.
    interface_programming_mode: bool,
    /// The task reads the device instead of loading it, which is what
    /// its start line says then.
    reading: bool,
}

impl ProgrammingObserver for ProgressPrinter {
    fn started(&mut self, device: &ProjectDeviceId, options: DownloadOptions) {
        // A device asked what it holds is read without a part being
        // named, and a restart names no part to load.
        if options.is_empty() && self.reading {
            println!("{device}: asking what it holds");
        } else if options.is_empty() {
            println!("{device}: restarting");
        } else if self.reading {
            println!("{device}: comparing {options}");
        } else {
            println!("{device}: loading {options}");
        }
    }

    fn progress(&mut self, device: &ProjectDeviceId, stage: LoadStage) {
        match stage {
            LoadStage::Executing { control, of, step } => println!("    {device}: step {}/{of}: {step}", control + 1),
            stage => println!("  {device}: {}", load_stage_name(stage)),
        }
    }

    fn awaiting_restart(&mut self, device: &ProjectDeviceId) {
        println!("  {device}: waiting for its restart");
    }

    async fn awaiting_programming_mode(
        &mut self,
        device: &ProjectDeviceId,
        address: IndividualAddress,
        waited: Duration,
    ) -> ProgrammingModeWait {
        // The interface is switched once; the wait then goes on as for a
        // button, until the scan finds it or the time is up.
        if waited.is_zero() && self.interface_programming_mode {
            println!("{device}: putting the interface into programming mode to give it {address}");

            return ProgrammingModeWait::SwitchInterface;
        }

        if waited.is_zero() {
            println!(
                "{device}: press the programming button to give it {address} (waiting {} s)",
                self.programming_mode_wait.as_secs()
            );
        }

        ProgrammingModeWait::until(waited, self.programming_mode_wait)
    }

    async fn access_key(&mut self, device: &ProjectDeviceId, level: u8) -> Option<u32> {
        if self.access_key.is_none() {
            eprintln!("{device}: grants only access level {level}; give its key with --access-key");
        }

        self.access_key
    }

    async fn device_certificate(&mut self, device: &ProjectDeviceId, serial: [u8; 6]) -> Option<[u8; 16]> {
        let asked = format_serial(&serial);

        let Some(certificate) = &self.device_certificate else {
            eprintln!(
                "{device}: {asked} answers none of the project's keys and the project has no FDSK for it; \
                 give its certificate with --certificate"
            );

            return None;
        };

        // A certificate names its device; a bare FDSK is taken on trust
        // and proves itself by opening the device or not.
        if let Some(named) = certificate.serial.filter(|named| *named != serial) {
            eprintln!(
                "{device}: the certificate given is of {}, but {asked} is the device to open",
                format_serial(&named)
            );

            return None;
        }

        Some(*certificate.key())
    }

    async fn confirm_full_download(&mut self, device: &ProjectDeviceId) -> bool {
        // Decided beforehand like the other answers: a complete load
        // replaces whatever program the device holds.
        if self.accept_full_download {
            eprintln!("warning: {device} does not hold the configured program; loading it completely");
        } else {
            eprintln!(
                "{device}: does not hold the configured program, and its product asks before loading it \
                 completely; load it completely with --accept-full-download"
            );
        }

        self.accept_full_download
    }

    async fn confirm_replacement(&mut self, device: &ProjectDeviceId, previous: [u8; 6], current: [u8; 6]) -> bool {
        let (previous, current) = (format_serial(&previous), format_serial(&current));

        if self.accept_replacement {
            eprintln!("warning: {device} was {previous}; programming {current} as its replacement");
        } else {
            eprintln!(
                "{device}: was {previous}, but {current} answers in its place; \
                 program it as the replacement with --accept-replacement"
            );
        }

        self.accept_replacement
    }

    async fn unload_conflicting_device(&mut self, device: &ProjectDeviceId, address: IndividualAddress) -> bool {
        // Decided beforehand like the other answers: the occupant loses
        // its address, which nobody at an unattended batch could take back.
        if self.unload_conflicting_device {
            eprintln!("warning: another device answers at {address}; unloading its address to free it for {device}");
        } else {
            eprintln!(
                "{device}: another device answers at {address}; \
                 take the address from it with --unload-conflicting-device"
            );
        }

        self.unload_conflicting_device
    }

    async fn load_address(
        &mut self,
        device: &ProjectDeviceId,
        address: IndividualAddress,
        answers_at: Option<IndividualAddress>,
    ) -> zweidraehte_download::AddressLoad {
        // An unattended batch cannot wait for a button; the operator loads
        // the address with the command that does.
        let found = answers_at.map_or_else(String::new, |at| format!(" (its serial number answers at {at})"));
        eprintln!(
            "{device}: nothing answers at {address}{found}; load its address with \
             `knx-loader address {device}` (by its serial number) or \
             `knx-loader program --program-ia {device}` (by its programming button)"
        );

        zweidraehte_download::AddressLoad::Declined
    }

    async fn confirm_unexpected_key(&mut self, device: &ProjectDeviceId) -> bool {
        // Nobody is asked at the terminal: a batch may run unattended, and
        // going on overwrites the key the device holds. The operator decides
        // beforehand, as with `--access-key`.
        if self.accept_unexpected_key {
            eprintln!(
                "warning: {device} answers under another key than the one last loaded; \
                 writing the project's tool key and loading it completely"
            );
        } else {
            eprintln!(
                "{device}: answers under another key than the one last loaded, as after a factory reset; \
                 load it all the same with --accept-unexpected-key"
            );
        }

        self.accept_unexpected_key
    }

    async fn confirm_lower_sequence_number(&mut self, device: &ProjectDeviceId, serial: [u8; 6]) -> bool {
        // Decided beforehand too: a batch may run unattended, and going on
        // gives up part of the protection against replayed telegrams.
        let serial = format_serial(&serial);

        if self.accept_lower_sequence_number {
            eprintln!("warning: {device} ({serial}) continues at a lower sequence number than before; accepting it");
        } else {
            eprintln!(
                "{device} ({serial}): continues at a lower sequence number than it already sent, as after a factory \
                 reset; if that is expected, accept it with --accept-lower-sequence-number"
            );
        }

        self.accept_lower_sequence_number
    }
}

fn programming_selection(
    device: Option<String>,
    affected: bool,
    all: bool,
    operation: ProgrammingOperation,
) -> Result<(Vec<ProjectDeviceId>, BatchSelection)> {
    if let Some(device) = device {
        if all {
            bail!("a device identifier cannot be combined with --all");
        }

        if affected {
            bail!("--affected is project-wide; omit the device identifier");
        }

        let device = ProjectDeviceId::new(device).context("while attempting to parse the device identifier")?;

        return Ok((vec![device], BatchSelection::Selected));
    }

    if all {
        return Ok((
            Vec::new(),
            if operation == ProgrammingOperation::Address { BatchSelection::All } else { BatchSelection::AllStale },
        ));
    }

    if !affected {
        bail!("give a device identifier or use --affected");
    }

    Ok((Vec::new(), BatchSelection::AllStale))
}

fn ensure_single_programming_button_target(programming: &ProjectProgramming, program_ia: bool) -> Result<()> {
    if !program_ia {
        return Ok(());
    }

    let plan = programming.plan();
    let address_targets = plan.devices().iter().filter(|device| plan.impact().selected.contains(device.id())).count();
    if address_targets != 1 {
        bail!("physical programming mode requires exactly one selected device");
    }

    Ok(())
}

fn configure_programming_button_target(programming: &mut ProjectProgramming, program_ia: bool) -> Result<()> {
    if !program_ia {
        return Ok(());
    }

    let plan = programming.plan();
    let planned = plan
        .devices()
        .iter()
        .find(|device| plan.impact().selected.contains(device.id()))
        .context("programming-button target is not part of the plan")?;
    let id = planned.id().clone();
    programming.use_programming_button(&id, true).context("select the programming-button target")?;

    Ok(())
}

/// Whether the batch failed reaching the device, as a `load` of a device
/// whose address was unloaded does.
fn is_device_access_error(error: &ClientError) -> bool {
    let error = match error {
        ClientError::ProjectBatch(failure) => match failure.source.as_deref() {
            Some(source) => source,
            None => return false,
        },
        error => error,
    };

    matches!(error, ClientError::Load(LoadError::Access(_)))
}

fn cli_unload_options(application: bool, all: bool) -> Result<DownloadOptions> {
    match (application, all) {
        (true, false) => Ok(DownloadOptions::APPLICATION),
        (false, true) => Ok(DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION),
        _ => bail!("select exactly one unload scope: --application or --all"),
    }
}

fn operation_completed(operation: ProgrammingOperation) -> &'static str {
    match operation {
        ProgrammingOperation::Address => "commissioned",
        ProgrammingOperation::Load => "loaded",
        ProgrammingOperation::Program => "programmed",
    }
}

async fn run_read(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    device_id: &str,
    out: &Path,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let keyring = security.load_keyring().context("while attempting to load the ETS keyring")?;
    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    let session = ProjectCommissioningSession::begin(store).context("while attempting to open the project session")?;
    let operation = ProjectOperation::connect(session, keyring.as_ref(), |security| {
        KnxBus::builder().with_security(security).connect(&target)
    })
    .await
    .context("while attempting to open the project operation")?;

    let mut options = MemoryReadOptions::default();
    options.sources.keyring = keyring.as_ref();
    options.sources.master_data = master_data;
    options.allow_plaintext = true;

    let device = ProjectDeviceId::new(device_id).context("while attempting to parse the device identifier")?;
    let result = operation.read_device_memory(&device, options).await;

    let report = match &result {
        Ok(report) => report,
        Err(failure) => &failure.report,
    };

    if let Some(access) = report.access {
        println!("access: {access:?}");
    }

    // Preserve completed blobs even if a later segment failed. File errors
    // happen after bus finalization and must not replace the read failure.
    let export = (|| -> Result<()> {
        if !report.segments.is_empty() {
            std::fs::create_dir_all(out).with_context(|| format!("while attempting to create {}", out.display()))?;
        }

        for segment in &report.segments {
            let path = out.join(format!("region_{:04X}.bin", segment.address));
            std::fs::write(&path, &segment.bytes)
                .with_context(|| format!("while attempting to write {}", path.display()))?;
        }

        Ok(())
    })();

    match (result, export) {
        (Err(read), Err(export)) => Err(anyhow::Error::new(read).context(export)),
        (Err(read), _) => Err(anyhow::Error::new(read)),
        (_, Err(export)) => Err(export),
        _ => Ok(()),
    }
    .context("while attempting to inspect device memory")
}

async fn run_unload(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    device_id: &str,
    options: DownloadOptions,
    mut observer: ProgressPrinter,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let selected = [ProjectDeviceId::new(device_id).context("while attempting to parse the device identifier")?];
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, ProjectTask::Unload(options));
    request.sources.master_data = master_data;
    request.sources.keyring_path = security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || security.load_keyring().map_err(Into::into))
        .context("while attempting to acquire project unload inputs")?;
    let programming = inputs.into_programming().context("while attempting to plan the unload")?;
    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut observer)
        .await
        .context("while attempting to unload the device")?;

    let scope =
        if options.intersects(DownloadOptions::NETWORK_CONFIGURATION) { "all configuration" } else { "application" };

    println!("unloaded {scope} from `{device_id}`");

    Ok(())
}

/// Restart one device of the project. It is reached as an unload reaches
/// it, under the key its last load left it with, and its record stays as
/// it is.
async fn run_reset(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    device_id: &str,
    mut observer: ProgressPrinter,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let selected = [ProjectDeviceId::new(device_id).context("while attempting to parse the device identifier")?];
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, ProjectTask::Reset);
    request.sources.master_data = master_data;
    request.sources.keyring_path = security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || security.load_keyring().map_err(Into::into))
        .context("while attempting to acquire project reset inputs")?;
    let programming = inputs.into_programming().context("while attempting to plan the reset")?;
    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut observer)
        .await
        .context("while attempting to restart the device")?;

    println!("restarted `{device_id}`");

    Ok(())
}

/// Switch the programming mode of the project device `device_id` on or off.
async fn run_programming_mode(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    device_id: &str,
    on: bool,
    mut observer: ProgressPrinter,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let selected = [ProjectDeviceId::new(device_id).context("while attempting to parse the device identifier")?];
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, ProjectTask::ProgrammingMode(on));
    request.sources.master_data = master_data;
    request.sources.keyring_path = security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || security.load_keyring().map_err(Into::into))
        .context("while attempting to acquire the project inputs of the switch")?;
    let programming = inputs.into_programming().context("while attempting to plan the switch")?;
    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut observer)
        .await
        .context("while attempting to switch the programming mode")?;

    println!("programming mode of `{device_id}` is {}", if on { "on" } else { "off" });

    Ok(())
}

/// Print the interfaces a search finds, a line each: how it is reached, its
/// individual address and medium where it says them, and its name.
async fn run_interfaces(wait: Duration, from: Option<std::net::Ipv4Addr>) -> Result<()> {
    use zweidraehte_client::connector::{
        FoundInterface, InterfaceAccess, IpSearch, local_networks, search_ip_on, search_usb,
    };

    let search = IpSearch::new().waiting(wait);

    // Every network that is up, unless one is named.
    let networks: Vec<_> = match from {
        Some(from) => vec![from],
        None => local_networks()
            .context("while attempting to list this machine's networks")?
            .into_iter()
            .filter(|network| network.up)
            .map(|network| network.address)
            .collect(),
    };

    // The two searches do not wait for each other.
    let (ip, usb) = tokio::join!(search_ip_on(search, &networks), search_usb());
    let mut found = ip.context("while attempting to search for KNXnet/IP servers")?;
    found.extend(usb.context("while attempting to list the KNX USB interfaces")?);

    if found.is_empty() {
        println!("no interface found");
    }

    let model = |interface: &FoundInterface| match interface.access {
        InterfaceAccess::Usb { vendor_id, product_id, .. } => Some((vendor_id, product_id)),
        _ => None,
    };
    let models: Vec<_> = found.iter().filter_map(model).collect();

    for interface in found {
        let access = match interface.access {
            InterfaceAccess::Ip { control, tunnelling, routing, device_management, secured } => {
                // A secured service takes credentials: a plain connection
                // to it goes unanswered, so it is named as such.
                let secure = |is_secured: bool| if is_secured { "secure " } else { "" };
                let mut services = Vec::new();

                if tunnelling {
                    services.push(format!("{}tunnelling", secure(secured.tunnelling)));
                }

                if let Some(group) = routing {
                    services.push(format!("{}routing on {group}", secure(secured.routing)));
                }

                if services.is_empty() {
                    services.push("no bus access".to_owned());
                }

                if device_management.is_some_and(|version| version >= 2) {
                    services.push(format!("{}device management", secure(secured.device_management)));
                }

                format!("--server={control} ({})", services.join(", "))
            }
            // Two of one model take the path to tell them apart.
            InterfaceAccess::Usb { vendor_id, product_id, path } => {
                if models.iter().filter(|model| **model == (vendor_id, product_id)).count() > 1 {
                    format!("--usb={path}")
                } else {
                    format!("--usb={vendor_id:04X}:{product_id:04X}")
                }
            }
            _ => "unknown".to_owned(),
        };

        let address = interface.individual_address.map_or_else(|| "-".to_owned(), |address| address.to_string());
        let medium = interface.medium.map_or_else(|| "-".to_owned(), |medium| format!("{medium:?}"));
        println!("{access}  {address}  {medium}  {}", interface.name);
    }

    Ok(())
}

/// Give the selected USB interface or KNX/IP device `address` as its own.
///
/// Only an interface reached locally is addressed this way: a USB one, or
/// a KNX/IP device over a device management connection to it. Through a
/// tunnel a KNX/IP interface is a device like any other on the bus, and
/// gets its address by a load.
// TODO: tell the project that one of its devices is this interface, so
// that the device's address counts as loaded.
async fn run_interface_address(
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    address: zweidraehte_client::IndividualAddress,
) -> Result<()> {
    let target = require_target(target, security, None).context("while attempting to select the interface")?;

    if !matches!(target, BusTarget::Usb(_) | BusTarget::IpDeviceManagement(_)) {
        anyhow::bail!(
            "an address is written locally to a USB interface or, over --device-management, to a KNX/IP device; a tunnel reaches the bus behind the interface"
        );
    }

    let bus = zweidraehte_client::KnxBus::connect(&target).await.context("while attempting to open the interface")?;
    let previous = bus.interface_address().context("while attempting to find the interface's local management")?;

    // The interface is closed whatever became of the write.
    let written = bus.set_interface_address(address).await;
    let closed = bus.disconnect().await;
    written.context("while attempting to write the interface's address")?;
    closed.context("while attempting to close the interface")?;
    println!("interface readdressed from {previous} to {address}");

    Ok(())
}

/// Compare one device with the project and print what was found. Returns
/// whether the device holds what the project configures; an error is a
/// comparison that could not be made, which says nothing about the device.
async fn run_compare(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    device_id: &str,
    all: bool,
    mut observer: ProgressPrinter,
) -> Result<bool> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let selected = [ProjectDeviceId::new(device_id).context("while attempting to parse the device identifier")?];
    let task = if all { ProjectTask::CompareAll } else { ProjectTask::Compare };
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, task);
    request.sources.master_data = master_data;
    request.sources.keyring_path = security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || security.load_keyring().map_err(Into::into))
        .context("while attempting to acquire project comparison inputs")?;
    let programming = inputs.into_programming().context("while attempting to plan the comparison")?;

    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    let report = programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut observer)
        .await
        .context("while attempting to compare the device")?;

    let found = report
        .devices
        .iter()
        .find_map(|device| device.comparison.as_ref())
        .context("while attempting to read the comparison of a device that was not compared")?;

    for line in comparison_lines(found) {
        println!("{device_id}: {line}");
    }

    if found.is_equal() {
        println!("`{device_id}` holds what the project configures");
    } else {
        println!("`{device_id}` differs from the project");
    }

    Ok(found.is_equal())
}

/// Ask one device what it holds and print what it said.
async fn run_info(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    device_id: &str,
    mut observer: ProgressPrinter,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let selected = [ProjectDeviceId::new(device_id).context("while attempting to parse the device identifier")?];
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, ProjectTask::Info);
    request.sources.master_data = master_data;
    request.sources.keyring_path = security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || security.load_keyring().map_err(Into::into))
        .context("while attempting to acquire project inputs for the device info")?;
    let programming = inputs.into_programming().context("while attempting to plan the device info")?;

    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    let report = programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut observer)
        .await
        .context("while attempting to ask the device what it holds")?;

    let found = report
        .devices
        .iter()
        .find_map(|device| device.info.as_ref())
        .context("while attempting to read the info of a device that was not asked")?;

    for line in info_lines(found) {
        println!("{device_id}: {line}");
    }

    Ok(())
}

/// Read from one device the parameters its user can change on the device
/// itself and print what it holds for each.
async fn run_read_parameters(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    device_id: &str,
    mut observer: ProgressPrinter,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let selected = [ProjectDeviceId::new(device_id).context("while attempting to parse the device identifier")?];
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, ProjectTask::Read);
    request.sources.master_data = master_data;
    request.sources.keyring_path = security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || security.load_keyring().map_err(Into::into))
        .context("while attempting to acquire project inputs for the read")?;
    let programming = inputs.into_programming().context("while attempting to plan the read")?;

    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    let report = programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut observer)
        .await
        .context("while attempting to read the device")?;

    let read = report
        .devices
        .iter()
        .find_map(|device| device.adjusted.as_deref())
        .context("while attempting to read the parameters of a device that was not read")?;

    for line in read_lines(read) {
        println!("{device_id}: {line}");
    }

    Ok(())
}

async fn run_sync(
    store: ProjectStore,
    master_data: Option<&Path>,
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    recover: bool,
    client_floor: Option<u64>,
) -> Result<()> {
    let project_keys = project_tunnel_keyring(target, security, &store)
        .context("while attempting to select the secure tunnel's credentials")?;
    let keyring = security.load_keyring().context("while attempting to load the ETS keyring")?;
    let target =
        require_target(target, security, project_keys).context("while attempting to select the bus interface")?;
    let session = if recover {
        ProjectCommissioningSession::begin_recovery(store)
    } else {
        ProjectCommissioningSession::begin(store)
    }
    .context("while attempting to open the project session")?;
    let operation = ProjectOperation::connect(session, keyring.as_ref(), |security| {
        KnxBus::builder().with_security(security).connect(&target)
    })
    .await
    .context("while attempting to open the project operation")?;

    let mode =
        if recover { ProjectSynchronization::Recover { client_floor } } else { ProjectSynchronization::Synchronize };

    let mut sources = ManagementSources::default();
    sources.keyring = keyring.as_ref();
    sources.master_data = master_data;

    let result = operation.synchronize(mode, sources).await;

    let report = match &result {
        Ok(report) => report,
        Err(failure) => &failure.report,
    };

    for device in &report.devices {
        if let Some(error) = &device.unavailable {
            eprintln!("{}: unavailable ({error})", device.device);
        } else if device.complete {
            println!("{}: synchronised", device.device);
        } else {
            eprintln!("{}: synchronization interrupted", device.device);
        }
    }

    result.map(|_| ()).context("while attempting to synchronize project state")
}

fn print_build(build: &zweidraehte_commissioning::DownloadBuild) {
    let steps = build.build.procedure.as_ref().map_or(0, |procedure| procedure.len());
    let segments = build.build.image.as_ref().map_or(&[][..], |image| image.segments());
    let transfer_bytes: u64 = segments.iter().map(|segment| u64::from(segment.size())).sum();
    println!("  mask {}, {steps} controls, {transfer_bytes} image bytes", build.mask_id);

    for segment in segments {
        println!("  {:?} at {:#08X}: {} bytes", segment.location().space(), segment.location().start(), segment.size());
    }
}

fn dump_blob_files(directory: Option<&Path>, device: &str, build: &zweidraehte_download::Build) -> Result<()> {
    let Some(directory) = directory else { return Ok(()) };

    let directory = directory.join(device);
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("while attempting to create {}", directory.display()))?;

    for (index, segment) in build.image.iter().flat_map(|image| image.segments()).enumerate() {
        let space = match segment.location().space() {
            AddressSpace::None => "none",
            AddressSpace::StandardMemory => "standard_memory",
            AddressSpace::UserMemory => "user_memory",
            AddressSpace::SystemProperty => "system_property",
            AddressSpace::AppProperty => "app_property",
            AddressSpace::LcSlaveMemory => "line_coupler_slave",
            AddressSpace::LcFilterMemory => "line_coupler_filter",
            AddressSpace::Adc => "adc",
            AddressSpace::Constant => "constant",
            AddressSpace::Pointer => "pointer",
            AddressSpace::Property => "property",
            AddressSpace::RelativeMemory => "relative_memory",
            AddressSpace::RelativeMemoryByObjectType => "relative_memory_by_object_type",
        };

        let path = directory.join(format!("{index:03}_{space}_{:08X}.bin", segment.location().start()));
        std::fs::write(&path, segment.data())
            .with_context(|| format!("while attempting to write {}", path.display()))?;
    }

    Ok(())
}

fn load_stage_name(stage: LoadStage) -> &'static str {
    match stage {
        LoadStage::Addressing => "assigning the individual address",
        LoadStage::Security => "reconciling Data Secure",
        LoadStage::Connecting => "connecting and identifying the mask",
        LoadStage::Checking => "authorizing and checking the device",
        LoadStage::Building => "building the download",
        LoadStage::Executing { .. } => "executing the procedure",
        LoadStage::ResettingAddress => "resetting the individual address",
        _ => "programming",
    }
}

/// The bus target. A secure tunnel takes its credentials from the ETS
/// keyring `--keyring` names, or else from the keys of `project`: the IP
/// Secure passwords it holds for its interfaces, as `export-keyring` would
/// write them. Other targets leave the keyring to the operation, which may
/// not need it.
fn require_target(
    target: &OptionalTargetArgs,
    security: &SecurityArgs,
    project: Option<zweidraehte_client::security::Keyring>,
) -> Result<BusTarget> {
    let keyring = match (target.wants_keyring(), security.keyring_path(), project) {
        (false, ..) => None,
        (true, None, Some(project)) => Some(project),
        (true, ..) => {
            security.load_keyring().context("while attempting to load the ETS keyring for the secure tunnel")?
        }
    };

    target
        .to_target(keyring.as_ref())
        .context("while attempting to resolve the bus target")?
        .context("give --server, --routing, --secure-tunnel or --usb before the subcommand")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_import_location_does_not_require_parsing_project_source() {
        assert_eq!(
            package_store_directory_for_project(Path::new("bench/project.knx")),
            PathBuf::from("bench/.zweidraehte/packages")
        );
        assert_eq!(
            package_store_directory_for_project(Path::new("project.knx")),
            PathBuf::from("./.zweidraehte/packages")
        );
    }

    #[test]
    fn cli_authors_only_package_and_catalog_item_selectors() {
        let parsed = Args::try_parse_from([
            "knx-loader",
            "add",
            "button",
            "products.knxprod",
            "--address",
            "1.1.1",
            "--catalog-item",
            "M-00FA_H-1_P-1_CI-1",
        ])
        .expect("package catalogue selector parses");
        let Command::Add { product, catalog_item, .. } = parsed.command else {
            panic!("add command expected");
        };
        assert_eq!(product, PathBuf::from("products.knxprod"));
        assert_eq!(catalog_item.as_deref(), Some("M-00FA_H-1_P-1_CI-1"));

        assert!(
            Args::try_parse_from([
                "knx-loader",
                "add",
                "button",
                "products.knxprod",
                "--address",
                "1.1.1",
                "--catalog-product",
                "M-00FA_H-1_P-1",
            ])
            .is_err()
        );
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "import-product", "products.knxprod"])
                .expect("standalone package import parses")
                .command,
            Command::ImportProduct { .. }
        ));
    }

    #[test]
    fn slot_allocation_is_a_command_of_its_own_with_a_dry_run() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "allocate-rf-slots", "--dry-run"])
                .expect("slot allocation parses")
                .command,
            Command::AllocateRfSlots { dry_run: true }
        ));
    }

    #[test]
    fn cli_exposes_separate_address_load_and_combined_operations() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "address", "button", "--program-ia"])
                .expect("address command parses")
                .command,
            Command::Address { program_ia: true, .. }
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "load", "button"]).expect("application command parses").command,
            Command::Load { .. }
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "program", "button", "--program-ia"])
                .expect("combined command parses")
                .command,
            Command::Program { program_ia: true, .. }
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "address", "button"]).expect("address command parses").command,
            Command::Address { programming_mode_timeout: 120, .. }
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "program", "button", "--programming-mode-timeout", "300"])
                .expect("a programming-mode timeout parses")
                .command,
            Command::Program { programming_mode_timeout: 300, .. }
        ));

        let args = Args::try_parse_from(["knx-loader", "program", "button", "--access-key", "0000BEEF"])
            .expect("an access key after the command parses");

        assert_eq!(args.access_key, Some(0xBEEF));
        assert!(Args::try_parse_from(["knx-loader", "--access-key", "BEEF", "program", "button"]).is_err());
        assert!(!args.accept_unexpected_key);

        let args = Args::try_parse_from(["knx-loader", "load", "button", "--accept-unexpected-key"])
            .expect("accepting an unexpected key after the command parses");

        assert!(args.accept_unexpected_key);
        assert!(!args.accept_replacement);
        assert!(
            Args::try_parse_from(["knx-loader", "program", "button", "--accept-replacement"])
                .expect("accepting a replacement after the command parses")
                .accept_replacement
        );
        assert!(Args::try_parse_from(["knx-loader", "load", "button", "--program-ia"]).is_err());

        // `load` always loads the whole application.
        assert!(Args::try_parse_from(["knx-loader", "load", "button", "--full"]).is_err());
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "program", "button", "--full"])
                .expect("full combined command parses")
                .command,
            Command::Program { full: true, .. }
        ));

        let application = DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION;

        assert_eq!(ProgrammingOperation::Address.task(false), ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS));
        assert_eq!(ProgrammingOperation::Load.task(false), ProjectTask::Load(application));
        assert_eq!(ProgrammingOperation::Program.task(false), ProjectTask::Update);
        assert_eq!(
            ProgrammingOperation::Program.task(true),
            ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS | application)
        );
    }

    #[test]
    fn add_authors_rf_and_ip_topology_without_family_defaults() {
        let rf = Args::try_parse_from([
            "knx-loader",
            "add",
            "rf-coupler",
            "product.knxprod",
            "--address",
            "1.1.0",
            "--medium",
            "rf",
            "--domain",
            "00:FA:12:34:56:78",
            "--routing",
            "filter",
        ])
        .expect("RF topology parses");

        let Command::Add { address, topology, .. } = rf.command else {
            panic!("add command expected");
        };

        let topology = topology.to_draft(address).expect("RF topology lowers");
        assert_eq!(topology.domain, Some(DomainAddress::Rf([0x00, 0xFA, 0x12, 0x34, 0x56, 0x78])));
        assert_eq!(topology.routing, Some(CouplerRoutingPolicy::Filter));

        let ip = Args::try_parse_from([
            "knx-loader",
            "add",
            "ip-router",
            "product.knxprod",
            "--address",
            "1.1.1",
            "--medium",
            "ip",
            "--domain",
            "224.0.23.12",
            "--project-installation-id",
            "42.3",
            "--multicast-latency-tolerance",
            "2000",
            "--sync-latency-fraction",
            "2",
            "--ip-assignment",
            "fixed",
            "--ip-address",
            "192.0.2.10",
            "--subnet-mask",
            "255.255.255.0",
            "--default-gateway",
            "192.0.2.1",
            "--multicast-ttl",
            "16",
            "--friendly-name",
            "Main IP router",
            "--additional-address",
            "1.1.2",
            "--ip-routing",
            "secure",
            "--ip-device-management",
            "secure",
            "--ip-tunnelling",
            "secure",
            "--ip-password-user",
            "1",
            "--ip-tunnelling-user",
            "2:1",
        ])
        .expect("KNX/IP topology parses");

        let Command::Add { address, topology, .. } = ip.command else {
            panic!("add command expected");
        };

        let topology = topology.to_draft(address).expect("KNX/IP topology lowers");
        assert_eq!(topology.domain, Some(DomainAddress::Ip([224, 0, 23, 12])));
        let ip_line = topology.ip_line.expect("IP line values exist");
        assert_eq!(ip_line.project_installation_id.encode(), 0x02A3);
        assert_eq!(ip_line.routing, Some(zweidraehte_project::IpServiceSecurity::Secure), "routing is the line's");
        assert!(validate_ip_configuration_ownership(&topology, &IpConfigurationMode::Tool).is_ok());
        assert!(validate_ip_configuration_ownership(&topology, &IpConfigurationMode::Custom).is_err());

        let ip = topology.ip.expect("IP device values exist");
        assert!(matches!(ip.assignment, zweidraehte_project::IpAssignment::Fixed { address: [192, 0, 2, 10], .. }));
        assert_eq!(ip.security.expect("IP Secure policy exists").tunnelling_users[0].address_index, 1);
    }

    #[test]
    fn cli_exposes_project_wide_affected_programming() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "program", "--affected"])
                .expect("project-wide affected command parses")
                .command,
            Command::Program { device: None, affected: true, .. }
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "load", "--affected"])
                .expect("project-wide affected load parses")
                .command,
            Command::Load { device: None, affected: true, .. }
        ));
        assert!(Args::try_parse_from(["knx-loader", "program", "--all"]).is_err());
        assert!(Args::try_parse_from(["knx-loader", "load", "--all"]).is_err());
        let removed_single_device_alias = ["--force", "-single"].concat();
        assert!(
            Args::try_parse_from(["knx-loader", "program", "button", removed_single_device_alias.as_str()]).is_err()
        );
        assert!(Args::try_parse_from(["knx-loader", "load", "button", removed_single_device_alias.as_str()]).is_err());
        assert!(Args::try_parse_from(["knx-loader", "program", "button", "--affected"]).is_err());

        let (selected, selection) = programming_selection(None, true, false, ProgrammingOperation::Program)
            .expect("affected selection resolves");
        assert!(selected.is_empty());
        assert_eq!(selection, BatchSelection::AllStale);

        let selected_with_affected =
            programming_selection(Some("button".into()), true, false, ProgrammingOperation::Program);

        assert!(selected_with_affected.is_err());
    }

    #[test]
    fn cli_exposes_application_and_complete_unload() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "unload", "button", "--application"])
                .expect("application unload parses")
                .command,
            Command::Unload { device, application: true, all: false } if device == "button"
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "unload", "button", "--all"])
                .expect("complete unload parses")
                .command,
            Command::Unload { device, application: false, all: true } if device == "button"
        ));
        assert!(Args::try_parse_from(["knx-loader", "unload", "button", "--all", "--application"]).is_err());
        assert!(Args::try_parse_from(["knx-loader", "unload", "button"]).is_err());

        assert_eq!(cli_unload_options(true, false).expect("scope is explicit"), DownloadOptions::APPLICATION);
        assert_eq!(
            cli_unload_options(false, true).expect("scope is explicit"),
            DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION
        );
    }

    #[test]
    fn cli_exposes_a_restart() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "reset", "button"]).expect("restart parses").command,
            Command::Reset { device } if device == "button"
        ));
        assert!(Args::try_parse_from(["knx-loader", "reset"]).is_err());
    }

    #[test]
    fn cli_exposes_the_programming_mode_switch() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "prog-mode", "button", "on"]).expect("switch parses").command,
            Command::ProgMode { device, mode: Switch::On } if device == "button"
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "prog-mode", "button", "off"]).expect("switch parses").command,
            Command::ProgMode { mode: Switch::Off, .. }
        ));
        assert!(Args::try_parse_from(["knx-loader", "prog-mode", "button"]).is_err());
        assert!(Args::try_parse_from(["knx-loader", "prog-mode", "button", "toggle"]).is_err());
    }

    #[test]
    fn cli_exposes_the_search_for_interfaces() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "interfaces"]).expect("search parses").command,
            Command::Interfaces { wait: 3, from: None }
        ));
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "interfaces", "--wait", "1", "--from", "192.168.1.5"])
                .expect("search parses")
                .command,
            Command::Interfaces { wait: 1, from: Some(from) } if from == std::net::Ipv4Addr::new(192, 168, 1, 5)
        ));
    }

    #[test]
    fn cli_exposes_the_address_of_the_interface() {
        let parsed = Args::try_parse_from(["knx-loader", "--usb", "interface-address", "1.1.250"]).expect("parses");

        assert!(matches!(
            parsed.command,
            Command::InterfaceAddress { address } if address == zweidraehte_client::IndividualAddress::new(1, 1, 250)
        ));
        assert!(Args::try_parse_from(["knx-loader", "interface-address"]).is_err());
        assert!(Args::try_parse_from(["knx-loader", "interface-address", "nowhere"]).is_err());
    }

    #[test]
    fn cli_exposes_a_comparison() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "compare", "button"]).expect("comparison parses").command,
            Command::Compare { device, all: false } if device == "button"
        ));
        assert!(Args::try_parse_from(["knx-loader", "compare"]).is_err());
    }

    #[test]
    fn cli_exposes_a_device_info() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "info", "button"]).expect("device info parses").command,
            Command::Info { device } if device == "button"
        ));
        assert!(Args::try_parse_from(["knx-loader", "info"]).is_err());
    }

    #[test]
    fn cli_exposes_a_read_of_adjusted_parameters() {
        assert!(matches!(
            Args::try_parse_from(["knx-loader", "read-parameters", "button"]).expect("read parses").command,
            Command::ReadParameters { device } if device == "button"
        ));
        assert!(Args::try_parse_from(["knx-loader", "read-parameters"]).is_err());
    }

    #[test]
    fn cli_exposes_the_answer_to_an_occupied_address() {
        // The occupant of an address keeps it unless the operator said
        // otherwise, on whichever side of the command the flag stands.
        let program = |arguments: &[&str]| Args::try_parse_from(arguments).expect("programming command parses");

        assert!(!program(&["knx-loader", "program", "button"]).unload_conflicting_device);
        assert!(program(&["knx-loader", "program", "button", "--unload-conflicting-device"]).unload_conflicting_device);
        assert!(program(&["knx-loader", "--unload-conflicting-device", "address", "button"]).unload_conflicting_device);
    }

    #[tokio::test]
    async fn a_complete_load_in_place_of_a_partial_one_needs_the_operators_flag() {
        let device = ProjectDeviceId::new("button").expect("literal is an identifier");

        for decided in [false, true] {
            let mut observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: None,
                device_certificate: None,
                accept_unexpected_key: false,
                accept_lower_sequence_number: false,
                accept_replacement: false,
                accept_full_download: decided,
                unload_conflicting_device: false,
                interface_programming_mode: false,
                reading: false,
            };

            assert_eq!(observer.confirm_full_download(&device).await, decided);
        }

        assert!(
            Args::try_parse_from(["knx-loader", "program", "button", "--accept-full-download"])
                .expect("accepting a complete load after the command parses")
                .accept_full_download
        );
    }

    #[tokio::test]
    async fn a_lower_sequence_number_is_accepted_only_by_the_operators_flag() {
        let device = ProjectDeviceId::new("button").expect("literal is an identifier");

        for arguments in [&["knx-loader", "info", "button"][..], &["knx-loader", "program", "button"]] {
            let args = Args::try_parse_from(arguments).expect("the command parses");
            assert!(!args.accept_lower_sequence_number);

            let flagged = arguments.iter().chain(&["--accept-lower-sequence-number"]);
            let args = Args::try_parse_from(flagged).expect("the flag parses after the command");
            assert!(args.accept_lower_sequence_number);
        }

        for decided in [false, true] {
            let mut observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: None,
                device_certificate: None,
                accept_unexpected_key: false,
                accept_lower_sequence_number: decided,
                accept_replacement: false,
                accept_full_download: false,
                unload_conflicting_device: false,
                interface_programming_mode: false,
                reading: false,
            };

            assert_eq!(observer.confirm_lower_sequence_number(&device, [0, 0xFA, 1, 2, 3, 4]).await, decided);
        }
    }

    #[tokio::test]
    async fn an_occupied_address_is_freed_only_by_the_operators_flag() {
        let device = ProjectDeviceId::new("button").expect("literal is an identifier");
        let address = IndividualAddress::new(1, 1, 5);

        for decided in [false, true] {
            let mut observer = ProgressPrinter {
                programming_mode_wait: PROGRAMMING_MODE_WAIT,
                access_key: None,
                device_certificate: None,
                accept_unexpected_key: false,
                accept_lower_sequence_number: false,
                accept_replacement: false,
                accept_full_download: false,
                unload_conflicting_device: decided,
                interface_programming_mode: false,
                reading: false,
            };

            assert_eq!(observer.unload_conflicting_device(&device, address).await, decided);
        }
    }

    #[tokio::test]
    async fn the_interface_is_switched_into_programming_mode_once_where_asked() {
        let device = ProjectDeviceId::new("usb").expect("literal is an identifier");
        let address = IndividualAddress::new(1, 1, 250);
        let mut observer = ProgressPrinter {
            programming_mode_wait: PROGRAMMING_MODE_WAIT,
            access_key: None,
            device_certificate: None,
            accept_unexpected_key: false,
            accept_lower_sequence_number: false,
            accept_replacement: false,
            accept_full_download: false,
            unload_conflicting_device: false,
            interface_programming_mode: true,
            reading: false,
        };

        assert_eq!(
            observer.awaiting_programming_mode(&device, address, Duration::ZERO).await,
            ProgrammingModeWait::SwitchInterface
        );
        assert_eq!(
            observer.awaiting_programming_mode(&device, address, Duration::from_secs(1)).await,
            ProgrammingModeWait::Continue
        );
        assert!(
            Args::try_parse_from(["knx-loader", "--usb", "address", "usb", "--interface-programming-mode"]).is_ok()
        );
    }

    #[tokio::test]
    async fn a_certificate_is_offered_only_for_the_device_it_names() {
        let device = ProjectDeviceId::new("button").expect("literal is an identifier");

        // The certificate of the device with serial number 00FA 01020304.
        let certificate = parse_fdsk("AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX").expect("certificate parses");
        let named = certificate.serial.expect("a certificate names its device");
        let key = *certificate.key();
        let observer = |device_certificate| ProgressPrinter {
            programming_mode_wait: PROGRAMMING_MODE_WAIT,
            access_key: None,
            device_certificate,
            accept_unexpected_key: false,
            accept_lower_sequence_number: false,
            accept_replacement: false,
            accept_full_download: false,
            unload_conflicting_device: false,
            interface_programming_mode: false,
            reading: false,
        };

        assert_eq!(observer(Some(certificate.clone())).device_certificate(&device, named).await, Some(key));

        let mut other = named;
        other[5] ^= 1;

        assert_eq!(observer(Some(certificate)).device_certificate(&device, other).await, None);
        assert_eq!(observer(None).device_certificate(&device, named).await, None);

        // A bare FDSK names no device and is offered to the one asked about.
        let bare = parse_fdsk("000102030405060708090A0B0C0D0E0F").expect("an FDSK parses");
        assert!(observer(Some(bare)).device_certificate(&device, other).await.is_some());
    }

    #[test]
    fn status_names_group_section_changes() {
        let status = zweidraehte_project::DeviceProgrammingStatus {
            group_communication: false,
            ..zweidraehte_project::DeviceProgrammingStatus::ALL
        };
        assert_eq!(changed_programming_components(status), ["Grp"]);
    }

    #[test]
    fn device_certificate_supplies_and_reconciles_the_serial() {
        let decoded = parse_fdsk("AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX").expect("certificate parses");
        assert_eq!(
            reconcile_certificate_serial(None, Some(&decoded)).expect("embedded serial is accepted"),
            Some([0x00, 0xFA, 0xDE, 0xAD, 0xBE, 0xEF])
        );
        let error = reconcile_certificate_serial(Some([0; 6]), Some(&decoded))
            .expect_err("a conflicting explicit serial is rejected");
        assert!(error.to_string().contains("disagrees with --serial"));
    }

    #[test]
    fn keyring_export_encrypts_a_new_file_without_replacing_existing_secrets() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let project_path = directory.path().join("project.knx");
        fs::write(&project_path, "").expect("project writes");
        let mut store = ProjectStore::open(&project_path).expect("project opens");
        store = store.initialize().expect("project initializes");
        let output = directory.path().join("roundtrip.knxkeys");
        let args = Args::try_parse_from([
            "knx-loader",
            "--keyring-password",
            "secret",
            "export-keyring",
            "--out",
            output.to_str().expect("temporary path is UTF-8"),
        ])
        .expect("export command parses");
        let Command::ExportKeyring { out, name } = args.command else {
            panic!("export command expected");
        };
        run_export_keyring(&store, &args.security, &out, name.as_deref()).expect("project keyring exports");
        let exported = Keyring::load(&output, "secret").expect("project keyring imports again");
        assert_eq!(exported.group_key_count(), 0);
        let error = run_export_keyring(&store, &args.security, &out, name.as_deref())
            .expect_err("an existing secret file is not replaced");
        assert!(error.to_string().contains("create keyring"));
    }

    /// Without `--keyring`, a secure tunnel takes its credentials from the
    /// IP Secure passwords the project holds for the interface.
    #[test]
    fn a_secure_tunnel_takes_the_projects_passwords_without_a_keyring() {
        const PROJECT: &str = r#"
area 1 bench {
    line 1 main {
        medium tp1
        device interface {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "interface"
            address 1.1.20
            ip_assignment dhcp
            multicast_ttl 16
            friendly_name "Bench interface"
            additional_address 1.1.21
            additional_address 1.1.22
            ip_device_management secure
            ip_tunnelling secure
            ip_password_user 1
            ip_password_user 2
            ip_tunnelling_user 2 1
        }
    }
}
"#;
        let directory = tempfile::tempdir().expect("temporary directory");
        let project_path = directory.path().join("project.knx");
        fs::write(&project_path, PROJECT).expect("project writes");
        let store =
            ProjectStore::open(&project_path).expect("project opens").initialize().expect("project initializes");
        let users: Vec<_> = store
            .authored()
            .ip_secure_password_users()
            .into_iter()
            .map(|(id, users)| (id.to_string(), users))
            .collect();
        let mut writer = store.into_writer().expect("writer acquired");
        writer
            .update_authored_with_keys(PROJECT, PROJECT.to_string(), |keys| keys.materialize_ip_secure_passwords(users))
            .expect("passwords generate");
        let store = writer.into_store();

        let tunnel = |address: &str| {
            let args = Args::try_parse_from(["knx-loader", "--secure-tunnel", address, "info", "interface"])
                .expect("info command parses");
            let keys = project_tunnel_keyring(&args.target, &args.security, &store).expect("project keys are read");
            assert!(keys.is_some(), "a secure tunnel needs keys");

            require_target(&args.target, &args.security, keys)
        };

        assert!(matches!(tunnel("1.1.21@192.0.2.5").expect("bound address"), BusTarget::IpSecureTunnel(_)));

        // A tunnelling address no user is bound to has no credentials.
        let unbound = tunnel("1.1.22@192.0.2.5").expect_err("unbound address");
        assert!(format!("{unbound:#}").contains("no tunnelling interface 1.1.22"), "{unbound:#}");
    }

    /// A project written by hand gets the keys its editor would have
    /// generated on a save, once.
    #[test]
    fn a_hand_written_project_gets_its_keys_from_generate_keys() {
        const PROJECT: &str = r#"
ga lights = 1/0/1
net lights : 1.001 { security authentication }
area 1 bench {
    line 1 main {
        medium tp1
        device interface {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "interface"
            address 1.1.20
            data_secure enabled
            ip_assignment dhcp
            multicast_ttl 16
            friendly_name "Bench interface"
            additional_address 1.1.21
            ip_device_management secure
            ip_tunnelling secure
            ip_password_user 1
            ip_password_user 2
            ip_tunnelling_user 2 1
        }
    }
}
"#;
        let directory = tempfile::tempdir().expect("temporary directory");
        let project_path = directory.path().join("project.knx");
        fs::write(&project_path, PROJECT).expect("project writes");
        ProjectStore::open(&project_path).expect("project opens").initialize().expect("project initializes");
        let args = Args::try_parse_from(["knx-loader", "generate-keys"]).expect("command parses");
        let generate = || {
            let store = ProjectStore::open(&project_path).expect("project opens");
            run_generate_keys(store, &args.security).expect("keys generate")
        };

        // The net's group key, the interface's Device Authentication Code
        // and the passwords of its two users; nothing on a second run.
        assert_eq!(generate(), 4);
        assert_eq!(generate(), 0);

        let store = ProjectStore::open(&project_path).expect("project opens");
        let args = Args::try_parse_from(["knx-loader", "--secure-tunnel", "1.1.21@192.0.2.5", "info", "interface"])
            .expect("info command parses");
        let keys = project_tunnel_keyring(&args.target, &args.security, &store).expect("project keys are read");

        assert!(matches!(
            require_target(&args.target, &args.security, keys).expect("the tunnel has its password"),
            BusTarget::IpSecureTunnel(_)
        ));
    }
}
