# Secure micro System 7 polling light switch

Mask 0705h plus the Data Secure profile module on
`zweidraehte-microdevice`. The target has no executor or async HAL. It shares
the secure System 7 application (`0307`) and MTXML with the full-stack target,
including the absolute 4000h/4100h/4200h/4300h segment layout.

The default release build uses about 64 KiB of flash and 1.1 KiB of static RAM
on the STM32G0B0RE (pinned toolchain, including the vector table and
initialized data in flash).

Low-write configuration is stored in the penultimate internal-flash page.
Sequence counters and the SIAT use the external FM25L16B:

| Signal | Pin |
|---|---|
| SPI2 SCK / MISO / MOSI | PB13 / PB14 / PB15 |
| FRAM ~CS / ~WP | PB12 / PB9 |
| ADC entropy input (physically unconnected) | PA0 |

Run the provisioning tool from the repository root to write the last flash page.

    cargo run -p knx-provision -- \
        --target stm32g0b0re \
        --serial 00FA0000000F \
        --fdsk $(openssl rand -hex 16)

For bench bring-up, `--features provision-on-boot` writes the documented
development identity when the page is blank. Do not ship that feature.

Build from this directory so `.cargo/config.toml` selects Cortex-M0+:

    cargo build --release

Generate the shared product from the repository root:

    cargo run --bin gen_light_switch_mtxml

The application is `M-00FA_A-0307-02-0000.mtxml`; the catalogue order number
is `LS-0002-TP-S7-SEC`.
