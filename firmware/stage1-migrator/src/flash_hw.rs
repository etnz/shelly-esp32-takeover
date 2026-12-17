//! Hardware SPI Flash backend for Stage 1 migration, including the SRAM-resident,
//! interrupt-disabled critical bootloader swap routine.

use esp_hal::ram;
use esp_println::println;
use esp_rom_sys::rom::spiflash::{
    ESP_ROM_SPIFLASH_RESULT_OK, esp_rom_spiflash_erase_sector, esp_rom_spiflash_read,
    esp_rom_spiflash_unlock, esp_rom_spiflash_write,
};
use esp_storage::{FlashStorage, FlashStorageError};
use migration_core::{
    AlignedSector, FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32,
    executor::{MigrationError, MigrationFlash, MigrationStage, hash_flash_range},
};

/// Hardware [`MigrationFlash`] backed by `esp_storage::FlashStorage` for normal phases and a
/// dedicated `#[ram]` interrupt-disabled ROM SPI flash routine for the critical bootloader swap.
pub struct EspStage1Flash<'d> {
    flash: FlashStorage<'d>,
}

impl<'d> EspStage1Flash<'d> {
    pub fn new(flash: FlashStorage<'d>) -> Self {
        Self { flash }
    }

    pub fn capacity(&self) -> u32 {
        self.flash.capacity() as u32
    }
}

impl MigrationFlash for EspStage1Flash<'_> {
    type Error = FlashStorageError;

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), Self::Error> {
        self.flash.read_nor(offset, buf)
    }

    fn erase_sector(&mut self, sector_offset: u32) -> Result<(), Self::Error> {
        self.flash
            .erase(sector_offset, sector_offset + FLASH_SECTOR_SIZE_U32)
    }

    fn write_sector(&mut self, sector_offset: u32, data: &AlignedSector) -> Result<(), Self::Error> {
        self.flash.write_nor(sector_offset, &data.bytes)
    }

    fn on_stage(&mut self, stage: MigrationStage) {
        match stage {
            MigrationStage::VerifyingPayloads => {
                println!("[stage1] 1/5 Verifying embedded payloads and current bootloader...");
            }
            MigrationStage::Planning => {
                println!("[stage1] 2/5 Planning collision-free flash layout...");
            }
            MigrationStage::WritingFinalApp {
                slot_offset,
                deferred_sectors,
            } => {
                println!(
                    "[stage1] 3/5 Writing final BLE OTA firmware to 0x{:06x} (deferred prefix sectors: {})...",
                    slot_offset, deferred_sectors
                );
            }
            MigrationStage::WritingMetadata => {
                println!("[stage1] 4/5 Writing standard partition table (0x8000), clearing NVS, programming otadata...");
            }
            MigrationStage::CriticalBootloaderSwap => {
                println!("[stage1] 5/5 Entering critical interrupt-disabled bootloader swap...");
            }
            MigrationStage::Complete => {
                println!("[stage1] Migration verified OK! Triggering software reset.");
            }
        }
    }

    fn execute_critical_swap(
        &mut self,
        deferred_app_sectors: &[(u32, AlignedSector)],
        final_app_offset: u32,
        final_app_len: usize,
        expected_final_app_sha256: &[u8; 32],
        bootloader_offset: u32,
        bootloader_sram: &[u8],
    ) -> Result<(), MigrationError<Self::Error>> {
        // Phase C.1: If leading target_slot sectors overlapped Shelly's active partition table /
        // otadata (when migrating from Shelly's app_1), write and verify them now and re-verify
        // the complete final_app SHA-256 BEFORE erasing the bootloader!
        if !deferred_app_sectors.is_empty() {
            let mut verify = AlignedSector::zeroed();
            for (offset, sector) in deferred_app_sectors {
                let rc = critical_section::with(|_| ram_write_verify_sector(*offset, sector, 3));
                if rc != 0 {
                    return Err(MigrationError::ReadbackMismatch { offset: *offset });
                }
            }

            let actual_sha = hash_flash_range(self, final_app_offset, final_app_len, &mut verify)
                .map_err(MigrationError::Flash)?;
            if &actual_sha != expected_final_app_sha256 {
                return Err(MigrationError::FinalAppVerifyFailed);
            }
        }

        // Phase C.2: Entire bootloader erase + write + readback verification executed from SRAM
        // with all interrupts disabled. No UART prints, no flash instruction fetches during the
        // bootloader swap loop, and up to 3 automatic retries per sector on transient error.
        let swap_rc =
            critical_section::with(|_| ram_swap_bootloader(bootloader_offset, bootloader_sram));
        if swap_rc != 0 {
            return Err(MigrationError::CriticalSwapFailed);
        }

        Ok(())
    }
}

/// Write and byte-verify a single 4 KiB sector entirely from SRAM + ROM calls.
/// Returns `0` on success, non-zero on failure.
#[ram]
fn ram_write_verify_sector(offset: u32, sector: &AlignedSector, attempts: usize) -> i32 {
    if unsafe { esp_rom_spiflash_unlock() } != ESP_ROM_SPIFLASH_RESULT_OK {
        return -1;
    }

    let mut verify = AlignedSector::zeroed();
    let sector_num = offset / FLASH_SECTOR_SIZE_U32;

    let mut attempt = 0usize;
    while attempt < attempts {
        attempt += 1;
        if unsafe { esp_rom_spiflash_erase_sector(sector_num) } != ESP_ROM_SPIFLASH_RESULT_OK {
            continue;
        }
        if unsafe {
            esp_rom_spiflash_write(
                offset,
                sector.bytes.as_ptr() as *const u32,
                FLASH_SECTOR_SIZE_U32,
            )
        } != ESP_ROM_SPIFLASH_RESULT_OK
        {
            continue;
        }
        if unsafe {
            esp_rom_spiflash_read(
                offset,
                verify.bytes.as_mut_ptr() as *mut u32,
                FLASH_SECTOR_SIZE_U32,
            )
        } != ESP_ROM_SPIFLASH_RESULT_OK
        {
            continue;
        }

        let mut ok = true;
        let mut i = 0usize;
        while i < FLASH_SECTOR_SIZE {
            if verify.bytes[i] != sector.bytes[i] {
                ok = false;
                break;
            }
            i += 1;
        }
        if ok {
            return 0;
        }
    }

    -2
}

/// Erase, write from SRAM (`bootloader_sram`), and byte-verify every sector of the new 2nd-stage
/// bootloader entirely from internal SRAM + ROM SPI flash routines with interrupts disabled.
///
/// Returns `0` on complete verified success, non-zero on failure.
#[ram]
fn ram_swap_bootloader(bootloader_offset: u32, bootloader_sram: &[u8]) -> i32 {
    if unsafe { esp_rom_spiflash_unlock() } != ESP_ROM_SPIFLASH_RESULT_OK {
        return -1;
    }

    let mut sector_buf = AlignedSector::erased();
    let mut verify_buf = AlignedSector::zeroed();

    let total_len = bootloader_sram.len();
    let mut rel = 0usize;

    while rel < total_len {
        let remaining = total_len - rel;
        let chunk = if remaining < FLASH_SECTOR_SIZE {
            remaining
        } else {
            FLASH_SECTOR_SIZE
        };

        // Prepare 0xFF-padded 4 KiB sector buffer in SRAM.
        let mut i = 0usize;
        while i < chunk {
            sector_buf.bytes[i] = bootloader_sram[rel + i];
            i += 1;
        }
        while i < FLASH_SECTOR_SIZE {
            sector_buf.bytes[i] = 0xFF;
            i += 1;
        }

        let dst = bootloader_offset + rel as u32;
        let sector_num = dst / FLASH_SECTOR_SIZE_U32;

        let mut sector_ok = false;
        let mut attempt = 0usize;
        while attempt < 3 {
            attempt += 1;
            if unsafe { esp_rom_spiflash_erase_sector(sector_num) } != ESP_ROM_SPIFLASH_RESULT_OK {
                continue;
            }
            if unsafe {
                esp_rom_spiflash_write(
                    dst,
                    sector_buf.bytes.as_ptr() as *const u32,
                    FLASH_SECTOR_SIZE_U32,
                )
            } != ESP_ROM_SPIFLASH_RESULT_OK
            {
                continue;
            }
            if unsafe {
                esp_rom_spiflash_read(
                    dst,
                    verify_buf.bytes.as_mut_ptr() as *mut u32,
                    FLASH_SECTOR_SIZE_U32,
                )
            } != ESP_ROM_SPIFLASH_RESULT_OK
            {
                continue;
            }

            let mut matched = true;
            let mut k = 0usize;
            while k < FLASH_SECTOR_SIZE {
                if verify_buf.bytes[k] != sector_buf.bytes[k] {
                    matched = false;
                    break;
                }
                k += 1;
            }
            if matched {
                sector_ok = true;
                break;
            }
        }

        if !sector_ok {
            return -2;
        }

        rel += FLASH_SECTOR_SIZE;
    }

    0
}
