#![no_std]
#![no_main]

use core::net::{Ipv4Addr, SocketAddrV4};

use defmt::*;
use embassy_executor::Spawner;
use embassy_net::{DhcpConfig, Ipv4Cidr, StackResources as NetStackResources, StaticConfigV4};
use embassy_net_wiznet::chip::W5500;
use embassy_rp::{
    gpio::{Input, Level, Output, Pull},
    peripherals::SPI0,
    spi::{Async, Config as SpiConfig, Spi},
};
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, channel::Channel};
use embassy_time::{Delay, Duration, Timer};
use embedded_hal_bus::spi::ExclusiveDevice;
use static_cell::StaticCell;
use {defmt_rtt as _, panic_probe as _};

use devices::light_switch::{
    self, LightSwitchDevice, LightSwitchParams,
    comm_objs::LightSwitchComObjects,
    full::{self as app, ButtonId, easter_egg::EasterEggAugment},
};

use zweidraehte_device::{
    bcus::system_b::*,
    layers::linklayers::knxip::{KnxNetIpBuilder, KnxNetIpDefinition, features::KnxIpDeviceUdp},
    prelude::*,
};

use embedded_common::DebouncedButton;
use rp_common::{
    EmbassyIpTransport, EmbassyNetworkInfo, EmbassyUdpContext, FlashIdentityData, QspiFlash, RpFlashIo, UdpPool,
};

type ButtonMessage = (ButtonId, app::ButtonEvent, LightSwitchParams);

static BUTTON_EVENTS: Channel<CriticalSectionRawMutex, ButtonMessage, 4> = Channel::new();

// ================================================================================
// Device Definition
// ================================================================================

/// Device descriptor from the light switch device definition (KNX/IP variant).
const DEVICE_DESCRIPTOR: DeviceDescriptor = light_switch::DEVICE_DESCRIPTOR_IP;

#[derive(Debug, Clone, Copy)]
pub struct PicoEthLightSwitchDefinition;

pub type PicoEthLightSwitch = Ip<PicoEthLightSwitchDefinition>;

// ================================================================================
// Capacity knobs
// ================================================================================
//
// All sizes the KNX/IP and embassy-net stacks need, named once so the
// numbers don't drift apart. UDP-only routing device — no TCP.

/// UDP buffer pool size — must match `<PicoEthLightSwitch as
/// KnxNetIpDefinition>::MAX_UDP_SOCKETS`. Three sockets cover
/// discovery + control + routing on this UDP-only routing device.
const UDP_POOL_SIZE: usize = 3;

/// Device state combining System B tables with IP link-layer state.
type PicoEthState = <PicoEthLightSwitch as StackDefinition>::State;

// ----------------------------------------------------------------------------
// Storage layout — where this device keeps its stores
// ----------------------------------------------------------------------------

zweidraehte_device::storage_layout! {
    /// The config log: 16 KiB (two 8 KiB banks) on the board's flash, at the base
    /// the RP boards keep their stores at.
    ConfigArea: QspiFlash = Area::new(rp_common::STORAGE_BASE, 16 * 1024);
}

rp_common::storage_platform!(STORAGE_LAYOUT);

use zweidraehte_device::storage::{Area, ConfigStorage, open_config_log};

use zweidraehte_device::storage::{Loaded, NoSaveGuard};

use zweidraehte_device::lifecycle::lifecycle_event_logger;

// ----------------------------------------------------------------------------
// Standard stack inputs
// ----------------------------------------------------------------------------

pub struct PicoEthHooks;

impl DeviceHooks for PicoEthHooks {
    type Augments<'a, D: StackDefinition> = EasterEggAugment;

    fn create_augments<'a, D: StackDefinition>(
        _state: &'a D::State,
        _platform: &'a D::Platform,
        _layer_ctx: &'a zweidraehte_device::context::layer::LayerContext<D>,
    ) -> Self::Augments<'a, D> {
        EasterEggAugment
    }
}

// IP-specific link-layer bill of materials. Routing-only UDP device
// with three UDP sockets (discovery + control + routing).
impl KnxNetIpDefinition for PicoEthLightSwitchDefinition {
    type Transport = EmbassyIpTransport<{ <Self as KnxNetIpDefinition>::MAX_UDP_SOCKETS }>;
    type Features = KnxIpDeviceUdp;
    const MAX_UDP_SOCKETS: usize = 3;
}

impl DeviceDefinition for PicoEthLightSwitchDefinition {
    const DEVICE: &'static DeviceDescriptor = &DEVICE_DESCRIPTOR;

    type Platform = EmbassyNetworkInfo;
    type Params = LightSwitchParams;
    type ComObjects = LightSwitchComObjects;
    type LinkLayer = KnxNetIpBuilder<PicoEthLightSwitch>;
    type Identity = FlashIdentityData;
    type Storage = ConfigStorage<rp_common::ConfigLog>;
    type Hooks = PicoEthHooks;
}

// ================================================================================
// GPIO Assignments
// ================================================================================

// Programming mode.
// PIN_16 = programming mode LED (active high)
// PIN_17 = programming mode button (active low, internal pull-up)

// Physical push buttons for the light switch, active low with internal pull-ups.
// PIN_18 = button 1 / "up"   ("top" in 1-function rocker mode)
// PIN_19 = button 2 / "down" ("bottom" in 1-function rocker mode)

// On-board LED.
// PIN_25 = heartbeat LED

// ================================================================================
// Embassy tasks
// ================================================================================

#[embassy_executor::task]
async fn knx_task(runner: Runner<'static, PicoEthLightSwitch>) -> ! {
    runner.run().await
}

/// The W5500 driver's runner: the chip on SPI0 with its interrupt input and
/// reset output.
type W5500Runner = embassy_net_wiznet::Runner<
    'static,
    W5500,
    ExclusiveDevice<Spi<'static, SPI0, Async>, Output<'static>, Delay>,
    Input<'static>,
    Output<'static>,
>;

#[embassy_executor::task]
async fn w5500_task(runner: W5500Runner) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn net_task(mut runner: embassy_net::Runner<'static, embassy_net_wiznet::Device<'static>>) -> ! {
    runner.run().await
}

// ================================================================================
// Application Logic
// ================================================================================

/// Programming mode button handler.
///
/// Toggles programming mode on each debounced press. The LED is
/// updated from the heartbeat loop so it also tracks remote changes
/// from ETS without interfering with edge detection here.
#[embassy_executor::task]
async fn prog_task(knx: Stack<'static, PicoEthLightSwitch>, prog_btn_pin: Input<'static>) -> ! {
    let mut btn = DebouncedButton::new(prog_btn_pin);
    let debounce = Duration::from_millis(50);

    loop {
        // Block until a real press — long press detection is not
        // needed here, any press toggles programming mode.
        btn.wait_for_event(debounce, None).await;

        let current = knx.state().is_programming_mode();
        knx.state().set_programming_mode(!current);
        info!("Programming mode: {}", !current);
    }
}

zweidraehte_device::storage_task! {
    device: PicoEthLightSwitch,
    system: embedded_common::CortexMSystem,
    guard: NoSaveGuard,
}

/// Lifecycle event logger.
///
/// Logs application start/stop transitions so we can observe ETS
/// programming completing (or unloading) via defmt.
#[embassy_executor::task]
async fn lifecycle_task(knx: Stack<'static, PicoEthLightSwitch>) -> ! {
    lifecycle_event_logger(knx).await
}

/// Continuously classify one GPIO without cancellation by the other button.
#[embassy_executor::task(pool_size = 2)]
async fn button_task(knx: Stack<'static, PicoEthLightSwitch>, button_id: ButtonId, pin: Input<'static>) -> ! {
    let mut button = DebouncedButton::new(pin);

    loop {
        // An unconfigured device has no parameters to run on, even while
        // its application is operational: a write may have left them invalid.
        let params = knx.state().app().borrow().params().copied();
        let Some(params) = params.filter(|_| knx.status().application.is_operational()) else {
            Timer::after(Duration::from_millis(200)).await;
            continue;
        };

        let debounce = params.debounce_time.as_duration();
        let long_press = params.long_press_time.as_duration();
        let event = button.wait_for_event(debounce, Some(long_press)).await;

        if knx.status().application.is_operational() {
            BUTTON_EVENTS.send((button_id, event, params)).await;
        }
    }
}

/// Apply classified button events using the parameters captured at the press.
#[embassy_executor::task]
async fn app_task(knx: Stack<'static, PicoEthLightSwitch>) -> ! {
    // Per-button dimming direction state. Alternates between brighter
    // and darker on each long press so the user can reverse direction.
    let mut btn1_state = app::ButtonState::new();
    let mut btn2_state = app::ButtonState::new();

    loop {
        let (button_id, event, params) = BUTTON_EVENTS.receive().await;

        if !knx.status().application.is_operational() {
            continue;
        }

        match button_id {
            ButtonId::Btn1 => {
                app::handle_button_event(&knx, &params, event, ButtonId::Btn1, &mut btn1_state).await;
            }
            ButtonId::Btn2 => {
                app::handle_button_event(&knx, &params, event, ButtonId::Btn2, &mut btn2_state).await;
            }
        }
    }
}

// ================================================================================
// Identity load
// ================================================================================

#[cfg(feature = "provision-on-boot")]
mod dev_provisioning {
    include!(concat!(env!("OUT_DIR"), "/dev_provisioning.rs"));
}

rp_common::rp_identity_loader!(plain, fdsk: None, mac: Some(dev_provisioning::DEV_MAC));

// ================================================================================
// Entry point
// ================================================================================

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let p = embassy_rp::init(Default::default());
    info!("Pico Ethernet (W5500) initializing");

    // ========================================================================
    // Device identity (from flash — must happen before W5500 init for MAC)
    // ========================================================================

    // The config log borrows the `FLASH` peripheral through a
    // shared `&'static RefCell` (so secure devices can share it with their
    // sequence-number store). This device has no second flash consumer, but
    // must satisfy the same API, so lift the handle into a `StaticCell` too.
    let flash = rp_common::rp_flash_cell!(p.FLASH);
    let identity_data = load_identity(flash);

    let mac_addr = identity_data.mac_address();
    let seed = identity_data.derive_seed();
    info!("Serial: {=[u8]:02x}", identity_data.serial_number);
    info!("MAC:    {=[u8]:02x}", mac_addr);

    // ========================================================================
    // W5500 SPI init
    // ========================================================================

    // SPI0 connected to the W5500 module.
    // Pin assignments: MISO=GP4, MOSI=GP3, SCK=GP2, CS=GP5, RST=GP10, INT=GP11
    let mut spi_cfg = SpiConfig::default();
    spi_cfg.frequency = 50_000_000;
    let spi = Spi::new(p.SPI0, p.PIN_2, p.PIN_3, p.PIN_4, p.DMA_CH0, p.DMA_CH1, spi_cfg);
    let cs = Output::new(p.PIN_5, Level::High);
    let w5500_int = Input::new(p.PIN_11, Pull::Up);
    let w5500_reset = Output::new(p.PIN_10, Level::High);

    let spi_dev = ExclusiveDevice::new(spi, cs, Delay).expect("SPI ExclusiveDevice init infallible for Output CS");

    static W5500_STATE: StaticCell<embassy_net_wiznet::State<8, 8>> = StaticCell::new();
    let (net_device, w5500_runner) = embassy_net_wiznet::new(
        mac_addr,
        W5500_STATE.init(embassy_net_wiznet::State::new()),
        spi_dev,
        w5500_int,
        w5500_reset,
    )
    .await
    .expect("W5500 init");

    info!("W5500 initialized successfully");

    spawner.spawn(w5500_task(w5500_runner)).expect("w5500_task spawnable once");

    // ========================================================================
    // Early prog button read (before network init)
    // ========================================================================

    // Sample the programming button early: if held during boot, we force
    // DHCP regardless of the persisted IP assignment method. The pin is
    // read synchronously here, then later handed off to prog_task for
    // runtime toggling.
    let prog_btn_pin = Input::new(p.PIN_17, Pull::Up);
    let prog_button_held = prog_btn_pin.is_low();
    if prog_button_held {
        info!("Prog button held at boot — forcing DHCP");
    }

    // ========================================================================
    // Persistent storage — peek at IP config before creating the stack
    // ========================================================================

    // The stores struct lives in a static so the storage task can reach it;
    // each store sits behind its own RefCell, borrowed per call on the
    // single-threaded executor.
    static STORAGE: StaticCell<ConfigStorage<rp_common::ConfigLog>> = StaticCell::new();
    let storage = &*STORAGE.init(ConfigStorage::new(open_config_log::<ConfigArea>(RpFlashIo::new(flash))));

    // The stored IP assignment decides whether embassy-net starts with DHCP
    // or a static address, and the KNX stack is built with that network, so
    // it is needed before the stack (and its state) exists. Read it from the
    // config log into a throwaway factory state; `None` on a blank log.
    let stored_ip = rp_common::peek_config(
        open_config_log::<ConfigArea>(RpFlashIo::new(flash)),
        || PicoEthState::new(identity_data.clone(), LightSwitchComObjects::new(), ()),
        |state, loaded| {
            let ip = state.extension_state().ip_state();
            (loaded == Loaded::Restored).then(|| rp_common::StoredIp {
                assignment_method: ip.ip_assignment_method(),
                address: ip.configured_ip_address(),
                subnet_mask: ip.configured_subnet_mask(),
                default_gateway: ip.configured_default_gateway(),
            })
        },
    );
    let ip_config = stored_ip.as_ref();

    // ========================================================================
    // IP assignment procedure (KNX spec Core 8.5, Figure 42)
    // ========================================================================

    // Determine the initial embassy-net config. The prog button forces
    // DHCP as a recovery mechanism (ignoring persisted config).
    use rp_common::{IP_ASSIGN_DHCP, IP_ASSIGN_MANUAL};

    let (net_config, initial_ip_method) = if prog_button_held {
        info!("Prog button override: using DHCP");
        (embassy_net::Config::dhcpv4(DhcpConfig::default()), IP_ASSIGN_DHCP)
    } else if let Some(ip) = ip_config {
        if ip.assignment_method & IP_ASSIGN_MANUAL != 0 {
            // Manual/static requested — validate the persisted address.
            let addr = ip.address;
            let mask = ip.subnet_mask;
            if addr.is_unspecified() || mask.is_unspecified() {
                warn!("Static IP config invalid — falling back to DHCP");
                (embassy_net::Config::dhcpv4(DhcpConfig::default()), IP_ASSIGN_DHCP)
            } else {
                let prefix = rp_common::mask_to_prefix(mask);
                let gw = ip.default_gateway;
                let gateway = if gw.is_unspecified() { None } else { Some(gw) };
                info!("Using stored static IP: {}/{}", addr, prefix);
                (
                    embassy_net::Config::ipv4_static(StaticConfigV4 {
                        address: Ipv4Cidr::new(addr, prefix),
                        gateway,
                        dns_servers: Default::default(),
                    }),
                    IP_ASSIGN_MANUAL,
                )
            }
        } else if ip.assignment_method & IP_ASSIGN_DHCP != 0 {
            info!("IP assignment: DHCP");
            (embassy_net::Config::dhcpv4(DhcpConfig::default()), IP_ASSIGN_DHCP)
        } else {
            warn!("Unsupported IP assignment method 0x{:02x}, using DHCP", ip.assignment_method);
            (embassy_net::Config::dhcpv4(DhcpConfig::default()), IP_ASSIGN_DHCP)
        }
    } else {
        info!("No stored config, using DHCP");
        (embassy_net::Config::dhcpv4(DhcpConfig::default()), IP_ASSIGN_DHCP)
    };

    // ========================================================================
    // Embassy-net stack init
    // ========================================================================

    static NET_RESOURCES: StaticCell<NetStackResources<{ PicoEthLightSwitch::EMBASSY_NET_SOCKETS }>> =
        StaticCell::new();
    let (stack, net_runner) =
        embassy_net::new(net_device, net_config, NET_RESOURCES.init(NetStackResources::new()), seed);

    spawner.spawn(net_task(net_runner)).expect("net_task spawnable once");

    // ========================================================================
    // Platform + device state construction
    // ========================================================================

    let platform = EmbassyNetworkInfo::new(stack, mac_addr, initial_ip_method);

    // The state starts factory-fresh; the config log is applied once the
    // stack exists.
    let state_init = SystemBStateInit::new(identity_data);

    // Wait for an IP address. For static this is immediate; for DHCP
    // this waits for a lease.
    if initial_ip_method == IP_ASSIGN_DHCP {
        info!("Waiting for DHCP...");
    }
    loop {
        if stack.config_v4().is_some() {
            break;
        }
        Timer::after(Duration::from_millis(100)).await;
    }
    let ip = stack.config_v4().expect("IP config available after wait loop");
    info!("IP ready: {}", ip.address);

    // ========================================================================
    // KNX stack
    // ========================================================================

    // Read the current IP (DHCP or static, depending on what was applied above).
    let local_ip =
        stack.config_v4().map(|c| Ipv4Addr::from(c.address.address().octets())).unwrap_or(Ipv4Addr::UNSPECIFIED);

    let control_endpoint = SocketAddrV4::new(local_ip, 3671);

    // Static UDP buffer pool — sized via the `KnxNetIpDefinition`
    // impl on `PicoEthLightSwitch`.
    static UDP_POOL: UdpPool<UDP_POOL_SIZE> = UdpPool::new();

    let socket_ctx = EmbassyUdpContext { stack, udp_pool: &UDP_POOL };

    // Features (routing + remote-config) and every numeric sizing knob
    // come from `PicoEthLightSwitch`'s `KnxNetIpDefinition` impl. No
    // more `enable_*()` chain, no manually matched const generics.
    let link_layer_builder = KnxNetIpBuilder::<PicoEthLightSwitch>::new("eth0", local_ip, control_endpoint, socket_ctx);

    // Allocate stack resources in a static (embassy tasks need 'static).
    static KNX_RESOURCES: StaticCell<StackResources<PicoEthLightSwitch>> = StaticCell::new();

    let (knx_stack, knx_runner) = zweidraehte_device::new(
        KNX_RESOURCES.init(StackResources::new()),
        link_layer_builder,
        state_init,
        platform,
        PicoEthLightSwitch::memory_map(),
        storage,
    )
    .expect("the config store is usable");

    spawner.spawn(knx_task(knx_runner)).expect("knx_task spawnable once");

    info!("KNX/IP stack started");
    info!("  Manufacturer: {:04x}", LightSwitchDevice::MANUFACTURER_ID);
    info!(
        "  Application:  {:04x} v{:02x}",
        LightSwitchDevice::APPLICATION_ID_IP,
        LightSwitchDevice::APPLICATION_VERSION
    );
    info!("  Local IP:     {}", local_ip);
    info!("  Mask version: 57B0 (System B KNX/IP)");

    // ========================================================================
    // Application GPIO + tasks
    // ========================================================================

    // Push buttons — active low with internal pull-ups.
    // (prog_btn_pin was created earlier for the boot-time prog button check.)
    let btn1_pin = Input::new(p.PIN_18, Pull::Up);
    let btn2_pin = Input::new(p.PIN_19, Pull::Up);

    spawner.spawn(button_task(knx_stack, ButtonId::Btn1, btn1_pin)).expect("button task pool has two slots");
    spawner.spawn(button_task(knx_stack, ButtonId::Btn2, btn2_pin)).expect("button task pool has two slots");
    spawner.spawn(app_task(knx_stack)).expect("app_task spawnable once");
    spawner.spawn(prog_task(knx_stack, prog_btn_pin)).expect("prog_task spawnable once");
    spawner.spawn(storage_task(knx_stack)).expect("storage_task spawnable once");
    spawner.spawn(lifecycle_task(knx_stack)).expect("lifecycle_task spawnable once");

    // ========================================================================
    // Main loop: heartbeat LED + programming mode LED (saves live in the
    // storage task)
    // ========================================================================

    // The programming LED is driven here (not in prog_task) so it also
    // tracks remote programming mode changes from ETS without
    // interfering with the button's edge detection.
    let mut prog_led = Output::new(p.PIN_16, Level::Low);
    let mut led = Output::new(p.PIN_25, Level::Low);
    loop {
        led.toggle();

        if knx_stack.state().is_programming_mode() {
            prog_led.set_high();
        } else {
            prog_led.set_low();
        }

        Timer::after(Duration::from_millis(500)).await;
    }
}
