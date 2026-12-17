//! Minimal, hardware-agnostic BLE GATT OTA-only final firmware (`ble-ota-final`).
//!
//! Installed by Stage 1 onto a standard ESP-IDF bootloader and partition table.
//!
//! ## Design Invariants
//! - **Zero peripheral / GPIO interaction:** No relays, LEDs, buttons, sensors, or Wi-Fi are
//!   configured or driven. Safe across all Shelly models sharing the target MCU (ESP32-C6 /
//!   ESP32-C3).
//! - **Exclusively BLE GATT OTA:** Exposes only the open-access `esp32-ble-ota` GATT service
//!   (`OtaService`) with Legacy + BLE 5.0 Extended Advertising (`ESP32-BLE-OTA`) and active
//!   partition SHA-256 firmware identity.
//! - **Real Rollback Protection:** Arms `TIMG0` MWDT early (20 s), confirms `PendingVerify ->
//!   Valid` only after BLE radio initialization and advertising succeed, and feeds a 30 s runtime
//!   watchdog.

#![no_std]
#![no_main]

#[cfg(not(any(feature = "esp32c6", feature = "esp32c3")))]
compile_error!("Enable exactly one target chip feature: `--features esp32c6` or `--features esp32c3`.");

#[cfg(all(feature = "esp32c6", feature = "esp32c3"))]
compile_error!("Enable only ONE target chip feature at a time.");

use bt_hci::controller::ExternalController;
use embassy_executor::Spawner;
use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Instant, Timer};
use esp_alloc as _;
use esp_backtrace as _;
use esp_bootloader_esp_idf::esp_app_desc;
use esp_hal::clock::CpuClock;
use esp_hal::time::Duration as HalDuration;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_radio::ble::controller::BleConnector;
use esp_storage::FlashStorage;
use log::{info, warn};
use static_cell::StaticCell;
use trouble_host::prelude::*;

use esp32_ble_ota::esp_flash::{
    EspBleTransport, EspOtaFlashBackend, SharedFlash, mark_running_firmware_valid,
    new_shared_flash, running_ota_state, software_reset,
};
use esp32_ble_ota::{
    BOOTSTRAP_DEVICE_NAME, BOOTSTRAP_FIRMWARE_NAME, ExtendedAdvertisementPair, FirmwareIdentity,
    GattDispatchOutcome, OtaEngine, OtaEngineConfig, OtaGattHandler, OtaService, OtaStateChannel,
};

esp_app_desc!();

/// Maximum concurrent BLE connections supported by the minimal OTA-only firmware.
const CONNECTIONS_MAX: usize = 1;
/// Maximum L2CAP channels (ATT).
const L2CAP_CHANNELS_MAX: usize = 2;
/// Two BLE 5 Extended Advertising sets: Set 0 legacy connectable (`ADV_IND` + `SCAN_RSP`),
/// Set 1 extended scannable (`AUX_SCAN_RSP`).
const ADV_SETS_MAX: usize = 2;

static FLASH: StaticCell<SharedFlash<'static>> = StaticCell::new();
static RESOURCES: StaticCell<
    HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX, ADV_SETS_MAX>,
> = StaticCell::new();
static OTA_STATE: OtaStateChannel<4> = OtaStateChannel::new();

/// Minimal GATT server containing only the standard GAP service and [`OtaService`].
#[gatt_server]
struct FinalOtaGattServer {
    ota: OtaService,
}

#[esp_rtos::main]
async fn main(_spawner: Spawner) {
    esp_println::logger::init_logger(log::LevelFilter::Info);

    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Arm hardware watchdog early (20 s boot budget) so any crash or deadlock during startup
    // resets the chip before firmware confirmation, letting the rollback bootloader revert.
    let mut timg0 = TimerGroup::new(peripherals.TIMG0);
    timg0
        .wdt
        .set_timeout(MwdtStage::Stage0, HalDuration::from_secs(20));
    timg0.wdt.enable();
    timg0.wdt.feed();

    // 72 KiB internal RAM heap for esp-radio BLE controller + trouble-host.
    esp_alloc::heap_allocator!(size: 72 * 1024);

    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    info!("ble-ota-final starting ({})", BOOTSTRAP_DEVICE_NAME);

    // Zero GPIOs are configured: this firmware is strictly hardware-agnostic across all Shelly
    // models sharing this SoC.

    let shared_flash: &'static SharedFlash<'static> =
        FLASH.init(new_shared_flash(FlashStorage::new(peripherals.FLASH)));

    if let Ok(ota_state) = running_ota_state(shared_flash).await {
        info!("Boot OTA state: {:?}", ota_state);
    }

    let backend = EspOtaFlashBackend::new(shared_flash)
        .await
        .expect("valid standard ESP-IDF partition table with ota_0, ota_1, and otadata");
    timg0.wdt.feed();

    let (img_len, active_sha256) = backend
        .compute_active_firmware_sha256()
        .await
        .unwrap_or((0, [0u8; 32]));
    timg0.wdt.feed();

    let fw_identity = FirmwareIdentity::new(BOOTSTRAP_FIRMWARE_NAME, active_sha256)
        .expect("valid firmware name");
    info!(
        "Active firmware: {} ({} bytes, sha256={:?})",
        fw_identity.firmware_name(),
        img_len,
        core::str::from_utf8(&fw_identity.short_sha256_hex()).unwrap_or("????????")
    );

    let mut ota_handler = OtaGattHandler::with_identity(
        OtaEngine::new(backend, OtaEngineConfig::default()),
        fw_identity.clone(),
    );

    // Initialize BLE controller in BLE-only mode.
    // On ESP32-C6 (NimBLE LL), `esp_radio::ble::Config::default()` defaults to 1 advertising
    // instance and 31-byte ext adv data; configure both for dual-set BLE 5.0 Extended Advertising.
    #[cfg(feature = "esp32c6")]
    let ble_config = esp_radio::ble::Config::default()
        .with_multi_adv_instances(ADV_SETS_MAX as u16)
        .with_ext_adv_max_size(251);
    #[cfg(not(feature = "esp32c6"))]
    let ble_config = esp_radio::ble::Config::default();

    let transport = EspBleTransport::new(
        BleConnector::new(peripherals.BT, ble_config)
            .expect("BLE radio initialization failed"),
    );
    let controller = ExternalController::<_, 20>::new(transport);
    let resources = RESOURCES.init(HostResources::new());

    let stack = trouble_host::new(controller, resources).build();
    let mut runner = stack.runner();
    let mut peripheral = stack.peripheral();

    let server = FinalOtaGattServer::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: BOOTSTRAP_DEVICE_NAME,
        appearance: &appearance::UNKNOWN,
    }))
    .expect("GATT server initialization failed");

    let ext_adv = ExtendedAdvertisementPair::build_bootstrap(&fw_identity)
        .expect("extended advertising payload fits 251 bytes");

    let mut wdt = timg0.wdt;
    wdt.feed();

    let ble_host_fut = async {
        loop {
            if let Err(err) = runner.run().await {
                warn!("BLE runner error: {:?}", err);
            }
        }
    };

    let ota_loop_fut = async {
        Timer::after(Duration::from_millis(100)).await;
        wdt.feed();

        let mut firmware_confirmed = false;

        loop {
            wdt.feed();

            let adv_params = AdvertisementParameters::default();
            let sets = ext_adv.as_advertisement_sets(adv_params);
            let mut handles = AdvertisementSet::handles(&sets);
            let advertiser = match peripheral.advertise_ext(&sets, &mut handles).await {
                Ok(a) => a,
                Err(err) => {
                    warn!("Extended advertise error: {:?}", err);
                    Timer::after(Duration::from_millis(250)).await;
                    continue;
                }
            };

            if !firmware_confirmed {
                match mark_running_firmware_valid(shared_flash).await {
                    Ok(true) => info!("Confirmed newly OTA-flashed firmware as Valid"),
                    Ok(false) => {}
                    Err(err) => warn!("Could not mark running firmware valid: {:?}", err),
                }
                wdt.set_timeout(MwdtStage::Stage0, HalDuration::from_secs(30));
                wdt.feed();
                firmware_confirmed = true;
            }

            info!("Advertising as {} (open access)", BOOTSTRAP_DEVICE_NAME);

            let conn = match select(advertiser.accept(), Timer::after(Duration::from_secs(10))).await
            {
                Either::First(Ok(conn)) => {
                    let _ = stack
                        .command(bt_hci::cmd::le::LeSetExtAdvEnable::new(false, &[]))
                        .await;
                    conn
                }
                Either::First(Err(err)) => {
                    warn!("Accept error: {:?}", err);
                    continue;
                }
                Either::Second(()) => continue,
            };

            let gatt_conn = match conn.with_attribute_server(&server) {
                Ok(c) => c,
                Err(err) => {
                    warn!("GATT server attach error: {:?}", err);
                    continue;
                }
            };

            ota_handler.on_connect(&gatt_conn, &stack).await;
            info!("Peer connected (DLE requested)");

            let mut should_reboot = false;
            let mut next_tick = Instant::now() + Duration::from_secs(1);
            loop {
                match select(gatt_conn.next(), Timer::at(next_tick)).await {
                    Either::First(GattConnectionEvent::Disconnected { reason }) => {
                        info!("Disconnected: {:?}", reason);
                        ota_handler.on_disconnect(&OTA_STATE);
                        break;
                    }
                    Either::First(GattConnectionEvent::Gatt { event }) => {
                        wdt.feed();
                        if let GattDispatchOutcome::Handled {
                            should_reboot: reboot,
                        } = ota_handler
                            .handle_gatt_event(&server.ota, &gatt_conn, event, &OTA_STATE)
                            .await
                        {
                            if reboot {
                                should_reboot = true;
                                break;
                            }
                        }
                    }
                    Either::First(_) => {}
                    Either::Second(()) => {
                        wdt.feed();
                        ota_handler
                            .poll_timeout(&server.ota, &gatt_conn, &OTA_STATE)
                            .await;
                        next_tick = Instant::now() + Duration::from_secs(1);
                    }
                }
            }

            if should_reboot {
                info!("OTA commit verified; flushing BLE link and rebooting into new slot");
                Timer::after(Duration::from_millis(250)).await;
                gatt_conn.raw().disconnect();
                Timer::after(Duration::from_millis(100)).await;
                software_reset();
            }
        }
    };

    embassy_futures::join::join(ble_host_fut, ota_loop_fut).await;
}
