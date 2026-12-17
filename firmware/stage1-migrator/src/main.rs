//! Self-extracting Stage 1 migration firmware (`stage1-migrator`).
//!
//! Uploaded once through Shelly's native OTA interface. On first boot, verifies all three embedded
//! payloads (standard rollback bootloader, standard partition table, minimal BLE GATT OTA final
//! firmware), dynamically detects its own mapped flash region via hardware MMU registers to avoid
//! self-overwrite, performs all non-destructive writes first, swaps the bootloader inside a brief
//! interrupt-disabled SRAM routine, and triggers a clean software reset.

#![no_std]
#![no_main]

#[cfg(not(any(feature = "esp32c6", feature = "esp32c3")))]
compile_error!("Enable exactly one target chip feature: `esp32c6` or `esp32c3`.");

#[cfg(all(feature = "esp32c6", feature = "esp32c3"))]
compile_error!("Enable only ONE target chip feature at a time.");

#[cfg(not(any(feature = "flash-8mb", feature = "flash-4mb")))]
compile_error!("Enable exactly one flash size feature: `flash-8mb` or `flash-4mb`.");

#[cfg(all(feature = "flash-8mb", feature = "flash-4mb"))]
compile_error!("Enable only ONE flash size feature at a time.");

mod flash_hw;
mod mmu_detect;

mod payloads {
    include!(concat!(env!("OUT_DIR"), "/embedded_payloads.rs"));
}

use esp_backtrace as _;
use esp_bootloader_esp_idf::esp_app_desc;
use esp_hal::clock::CpuClock;
use esp_hal::delay::Delay;
use esp_println::println;
use esp_storage::FlashStorage;
use migration_core::{
    bundle::parse_embedded_bundle,
    chip_id,
    executor::{HardwareContext, execute_migration},
};

use crate::flash_hw::EspStage1Flash;
use crate::mmu_detect::detect_running_flash_region;

esp_app_desc!();

#[cfg(feature = "esp32c6")]
const TARGET_CHIP_ID: u16 = chip_id::ESP32C6;
#[cfg(feature = "esp32c3")]
const TARGET_CHIP_ID: u16 = chip_id::ESP32C3;

#[esp_hal::main]
fn main() -> ! {
    // `esp_hal::init` disables RTC WDT, SWD, TIMG0 WDT, and TIMG1 WDT immediately so Shelly's
    // 9 s bootloader WDT can never interrupt flash programming.
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    let delay = Delay::new();

    println!();
    println!("============================================================");
    println!("  shelly-esp32-takeover — Stage 1 Self-Extracting Migrator  ");
    println!("============================================================");

    let flash_encrypted = esp_storage::flash_encryption();
    let mut hw_flash = EspStage1Flash::new(FlashStorage::new(peripherals.FLASH));
    let detected_flash_size = hw_flash.capacity();

    let Some(running_region) = detect_running_flash_region() else {
        println!(
            "[stage1] ABORT: failed to detect running MMU flash region; zero writes performed."
        );
        delay.delay_millis(2000);
        esp_hal::system::software_reset();
    };

    let Ok(bundle) = parse_embedded_bundle(payloads::PAYLOAD_BUNDLE) else {
        println!("[stage1] ABORT: embedded SHLYTKV1 payload bundle malformed; zero writes performed.");
        delay.delay_millis(2000);
        esp_hal::system::software_reset();
    };

    if bundle.chip_id != TARGET_CHIP_ID {
        println!(
            "[stage1] ABORT: bundle chip_id=0x{:04x} != compiled chip_id=0x{:04x}",
            bundle.chip_id, TARGET_CHIP_ID
        );
        delay.delay_millis(2000);
        esp_hal::system::software_reset();
    }

    println!(
        "[stage1] HW: chip_id=0x{:04x} flash={} KiB encrypted={} running=0x{:06x}..0x{:06x}",
        TARGET_CHIP_ID,
        detected_flash_size / 1024,
        flash_encrypted,
        running_region.offset,
        running_region.end().unwrap_or(0),
    );

    let hw = HardwareContext {
        detected_flash_size,
        flash_encrypted,
        running_region,
    };

    match execute_migration(&mut hw_flash, &bundle, &hw) {
        Ok(report) => {
            println!(
                "[stage1] SUCCESS: target_slot={:?} @ 0x{:06x}, bootloader @ 0x{:06x}",
                report.plan.target_slot,
                report.plan.target_slot_region.offset,
                report.plan.bootloader_region.offset,
            );
            delay.delay_millis(100);
            esp_hal::system::software_reset();
        }
        Err(err) => {
            // Safe abort: Shelly's uncommitted 3-attempt boot counter will automatically revert
            // back to stock Shelly firmware if migration aborted before the critical swap.
            println!("[stage1] MIGRATION ABORTED: {:?}", err);
            delay.delay_millis(2000);
            esp_hal::system::software_reset();
        }
    }
}
