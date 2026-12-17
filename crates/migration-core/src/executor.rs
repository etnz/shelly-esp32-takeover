//! Safe, strictly ordered single-pass migration executor.
//!
//! Enforces the safety ordering specified in `functional_specification.md`:
//! 1. **Integrity Check** (read-only): verify SHA-256 + ESP-IDF structure of all embedded payloads
//!    and check compatibility against the currently installed bootloader on flash.
//! 2. **Collision Avoidance** (read-only): detect active Shelly boot metadata (if any) and compute
//!    a disjoint [`MigrationPlan`].
//! 3. **Phase A — Non-Destructive Final Firmware Write**: write and byte-verify all non-deferred
//!    sectors of the final BLE OTA firmware into the chosen target slot.
//! 4. **Phase B — New Partition Table, Clean NVS, New `otadata`**: write and verify the standard
//!    partition table at `0x8000`, erase NVS, and write & verify `otadata` pointing to the target
//!    slot.
//! 5. **Phase C — Critical Bootloader Swap**: with interrupts disabled and payloads staged in SRAM,
//!    write & verify any deferred target-slot prefix sectors (when migrating from `app_1`), verify
//!    the complete target-slot SHA-256, and write & verify the new standard bootloader.

use sha2::{Digest, Sha256};

use crate::{
    AlignedSector, FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32, FlashRange, MAX_DEFERRED_SECTORS,
    STANDARD_PARTITION_TABLE_OFFSET,
    image::{
        ESP_IMAGE_HEADER_LEN, EspImageHeader, ImageError, check_bootloader_compatible,
        validate_esp_image,
    },
    otadata::{OTADATA_ENTRY_LEN, OtaSelectEntry},
    partition::{
        PartitionTableError, detect_existing_boot_metadata_range,
        validate_standard_partition_table,
    },
    planner::{MigrationPlan, PlanError, PlanInputs, plan_migration},
};

/// Candidate flash offsets where Shelly Gen2/Gen3/Gen4 keeps its stock partition table.
const SHELLY_PT_CANDIDATE_OFFSETS: [u32; 2] = [0x0001_0000, 0x0000_F000];

/// Embedded self-extracting payload bundle carried inside Stage 1.
#[derive(Debug, Clone, Copy)]
pub struct MigrationBundle<'a> {
    /// Expected `esp_chip_id_t` of the running SoC.
    pub chip_id: u16,
    /// Target bootloader flash offset (`0x0000` for C3/C6, `0x1000` for ESP32).
    pub bootloader_offset: u32,
    /// Target flash size expected by the standard partition table (e.g. `8 * 1024 * 1024`).
    pub target_flash_size: u32,
    /// Embedded standard rollback-enabled 2nd-stage bootloader binary.
    pub bootloader: &'a [u8],
    /// Expected SHA-256 of `bootloader`.
    pub bootloader_sha256: [u8; 32],
    /// Embedded standard 4096-byte ESP-IDF partition table binary.
    pub partition_table: &'a [u8],
    /// Expected SHA-256 of `partition_table`.
    pub partition_table_sha256: [u8; 32],
    /// Embedded final minimal BLE GATT OTA application binary.
    pub final_app: &'a [u8],
    /// Expected SHA-256 of `final_app`.
    pub final_app_sha256: [u8; 32],
}

/// Runtime hardware context supplied by Stage 1 on the target MCU (or test harness).
#[derive(Debug, Clone, Copy)]
pub struct HardwareContext {
    /// Physical SPI Flash capacity detected at runtime.
    pub detected_flash_size: u32,
    /// Whether hardware flash encryption is enabled in eFuses.
    pub flash_encrypted: bool,
    /// Exact physical flash region currently mapped for Stage 1 execution.
    pub running_region: FlashRange,
}

/// Errors that abort migration cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationError<E> {
    /// Underlying SPI Flash I/O error.
    Flash(E),
    /// Bootloader payload validation or compatibility failure.
    InvalidBootloader(ImageError),
    /// Currently installed bootloader header on flash could not be parsed.
    InvalidCurrentBootloader(ImageError),
    /// Embedded partition table SHA-256 mismatch.
    PartitionTableSha256Mismatch,
    /// Embedded partition table failed structural or MD5 validation.
    InvalidPartitionTable(PartitionTableError),
    /// Embedded final application binary failed validation.
    InvalidFinalApp(ImageError),
    /// Collision avoidance or hardware capacity check failed.
    Plan(PlanError),
    /// Readback verification after writing a sector failed.
    ReadbackMismatch {
        /// Flash byte offset where verification failed.
        offset: u32,
    },
    /// Full-image SHA-256 verification of the written target slot failed.
    FinalAppVerifyFailed,
    /// Bootloader swap failed during the critical window.
    CriticalSwapFailed,
}

/// Progress milestones emitted for optional UART diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationStage {
    /// Verifying embedded payloads and current bootloader header (read-only).
    VerifyingPayloads,
    /// Planning collision-free flash layout (read-only).
    Planning,
    /// Writing non-destructive final BLE OTA firmware sectors.
    WritingFinalApp {
        /// Target slot offset.
        slot_offset: u32,
        /// Number of leading sectors deferred to the critical window.
        deferred_sectors: usize,
    },
    /// Writing standard partition table, erasing NVS, and programming `otadata`.
    WritingMetadata,
    /// Entering interrupt-disabled critical swap window (deferred sectors + bootloader).
    CriticalBootloaderSwap,
    /// Migration completed and verified; ready for immediate software reset.
    Complete,
}

/// Successful migration summary returned immediately before triggering software reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    /// Executed plan.
    pub plan: MigrationPlan,
    /// Verified SHA-256 of the final app stored in Flash.
    pub verified_final_app_sha256: [u8; 32],
    /// Verified SHA-256 of the installed bootloader stored in Flash.
    pub verified_bootloader_sha256: [u8; 32],
}

/// Low-level flash and critical-section operations implemented by the ESP32 Stage 1 runtime and by
/// host test simulators.
pub trait MigrationFlash {
    /// Underlying flash error type.
    type Error;

    /// Read bytes from `offset` into a word-aligned SRAM buffer `buf`.
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), Self::Error>;

    /// Erase a single 4 KiB sector starting at `sector_offset` (must be 4 KiB aligned).
    fn erase_sector(&mut self, sector_offset: u32) -> Result<(), Self::Error>;

    /// Write a full 4 KiB sector from an SRAM-resident [`AlignedSector`] buffer to `sector_offset`.
    fn write_sector(&mut self, sector_offset: u32, data: &AlignedSector) -> Result<(), Self::Error>;

    /// Called periodically between sector operations so the platform can feed hardware watchdogs.
    fn feed_watchdog(&mut self) {}

    /// Optional progress callback (must NEVER block or fail).
    fn on_stage(&mut self, _stage: MigrationStage) {}

    /// Execute the brief critical swap window with interrupts disabled and all payloads staged in
    /// SRAM:
    ///
    /// 1. For each `(flash_offset, sector_data)` in `deferred_app_sectors`, erase, write, and
    ///    byte-verify that 4 KiB sector (retrying up to 3 times on verification failure).
    /// 2. If `deferred_app_sectors` is non-empty, verify the full SHA-256 of `final_app_len` bytes
    ///    at `final_app_offset` equals `expected_final_app_sha256` BEFORE touching the bootloader!
    /// 3. Erase, write from `bootloader_sram`, and byte-verify every sector of the new bootloader
    ///    at `bootloader_offset` (retrying any failing sector up to 3 times while interrupts remain
    ///    disabled).
    ///
    /// Default implementation uses the trait's `erase_sector` / `write_sector` / `read` methods
    /// (ideal for host simulation tests). Hardware Stage 1 overrides this with a `#[ram]`
    /// interrupt-disabled implementation calling ROM SPI flash routines directly.
    fn execute_critical_swap(
        &mut self,
        deferred_app_sectors: &[(u32, AlignedSector)],
        final_app_offset: u32,
        final_app_len: usize,
        expected_final_app_sha256: &[u8; 32],
        bootloader_offset: u32,
        bootloader_sram: &[u8],
    ) -> Result<(), MigrationError<Self::Error>> {
        let mut verify = AlignedSector::zeroed();

        // 1. Write & verify any deferred leading sectors of target_slot.
        for (offset, sector) in deferred_app_sectors {
            write_and_verify_sector_retry(self, *offset, sector, &mut verify, 3)?;
        }

        // 2. If any sectors were deferred, verify the entire final_app in flash BEFORE swapping
        //    the bootloader!
        if !deferred_app_sectors.is_empty() {
            let actual_sha = hash_flash_range(self, final_app_offset, final_app_len, &mut verify)
                .map_err(MigrationError::Flash)?;
            if &actual_sha != expected_final_app_sha256 {
                return Err(MigrationError::FinalAppVerifyFailed);
            }
        }

        // 3. Erase, write, and byte-verify every sector of the new bootloader.
        let mut sector_buf = AlignedSector::erased();
        let mut rel = 0usize;
        while rel < bootloader_sram.len() {
            let chunk = (bootloader_sram.len() - rel).min(FLASH_SECTOR_SIZE);
            sector_buf.bytes.fill(0xFF);
            sector_buf.bytes[..chunk].copy_from_slice(&bootloader_sram[rel..rel + chunk]);
            let dst = bootloader_offset + rel as u32;
            write_and_verify_sector_retry(self, dst, &sector_buf, &mut verify, 3)?;
            rel += FLASH_SECTOR_SIZE;
        }

        Ok(())
    }
}

/// Write one 4 KiB sector and read it back to verify every byte, retrying up to `attempts` times.
pub fn write_and_verify_sector_retry<F: MigrationFlash + ?Sized>(
    flash: &mut F,
    offset: u32,
    sector: &AlignedSector,
    verify: &mut AlignedSector,
    attempts: usize,
) -> Result<(), MigrationError<F::Error>> {
    for _ in 0..attempts.max(1) {
        flash.erase_sector(offset).map_err(MigrationError::Flash)?;
        flash
            .write_sector(offset, sector)
            .map_err(MigrationError::Flash)?;
        flash
            .read(offset, &mut verify.bytes)
            .map_err(MigrationError::Flash)?;
        if verify.bytes == sector.bytes {
            return Ok(());
        }
    }
    Err(MigrationError::ReadbackMismatch { offset })
}

/// Compute `SHA-256` of `len` bytes stored in SPI Flash starting at `offset`.
pub fn hash_flash_range<F: MigrationFlash + ?Sized>(
    flash: &mut F,
    offset: u32,
    len: usize,
    scratch: &mut AlignedSector,
) -> Result<[u8; 32], F::Error> {
    let mut hasher = Sha256::new();
    let mut rel = 0usize;
    while rel < len {
        let to_hash = (len - rel).min(FLASH_SECTOR_SIZE);
        // Always read a 4-byte aligned length (full 4 KiB sector for interior chunks).
        let to_read = if to_hash == FLASH_SECTOR_SIZE {
            FLASH_SECTOR_SIZE
        } else {
            (to_hash + 3) & !3
        };
        flash.read(offset + rel as u32, &mut scratch.bytes[..to_read])?;
        hasher.update(&scratch.bytes[..to_hash]);
        rel += to_hash;
    }
    Ok(hasher.finalize().into())
}

/// Execute the full single-pass migration according to the safety ordering specification.
pub fn execute_migration<F: MigrationFlash>(
    flash: &mut F,
    bundle: &MigrationBundle<'_>,
    hw: &HardwareContext,
) -> Result<MigrationReport, MigrationError<F::Error>> {
    // =========================================================================
    // STEP 1: INTEGRITY CHECK (READ-ONLY — ZERO WRITES PERFORMED)
    // =========================================================================
    flash.on_stage(MigrationStage::VerifyingPayloads);
    flash.feed_watchdog();

    // 1a. Validate embedded bootloader binary.
    let validated_boot = validate_esp_image(
        bundle.bootloader,
        Some(bundle.chip_id),
        Some(&bundle.bootloader_sha256),
        false,
    )
    .map_err(MigrationError::InvalidBootloader)?;

    // 1b. Read currently installed bootloader header from Flash and verify SPI compatibility.
    let mut cur_boot_hdr_buf = [0u8; ESP_IMAGE_HEADER_LEN];
    flash
        .read(bundle.bootloader_offset, &mut cur_boot_hdr_buf)
        .map_err(MigrationError::Flash)?;
    let cur_boot_hdr = EspImageHeader::parse(&cur_boot_hdr_buf)
        .map_err(MigrationError::InvalidCurrentBootloader)?;
    check_bootloader_compatible(
        &cur_boot_hdr,
        &validated_boot.header,
        bundle.bootloader_offset,
        bundle.bootloader.len() as u32,
        STANDARD_PARTITION_TABLE_OFFSET,
        hw.detected_flash_size,
    )
    .map_err(MigrationError::InvalidBootloader)?;

    // 1c. Validate embedded standard partition table (SHA-256 + MD5 + layout rules).
    let pt_sha: [u8; 32] = Sha256::digest(bundle.partition_table).into();
    if pt_sha != bundle.partition_table_sha256 {
        return Err(MigrationError::PartitionTableSha256Mismatch);
    }
    let target_layout =
        validate_standard_partition_table(bundle.partition_table, bundle.target_flash_size)
            .map_err(MigrationError::InvalidPartitionTable)?;

    // 1d. Validate embedded final BLE GATT OTA application binary.
    let validated_app = validate_esp_image(
        bundle.final_app,
        Some(bundle.chip_id),
        Some(&bundle.final_app_sha256),
        true,
    )
    .map_err(MigrationError::InvalidFinalApp)?;

    flash.feed_watchdog();

    // =========================================================================
    // STEP 2: COLLISION AVOIDANCE & SAFETY PLANNING (READ-ONLY)
    // =========================================================================
    flash.on_stage(MigrationStage::Planning);

    let mut sector_buf = AlignedSector::zeroed();
    let mut verify_buf = AlignedSector::zeroed();

    // Detect existing Shelly partition table + otadata (e.g., 0x10000..0x13000 on Mini1G4).
    let mut existing_boot_metadata: Option<FlashRange> = None;
    for &candidate_pt in &SHELLY_PT_CANDIDATE_OFFSETS {
        if candidate_pt + FLASH_SECTOR_SIZE_U32 <= hw.detected_flash_size {
            if flash.read(candidate_pt, &mut sector_buf.bytes).is_ok() {
                if let Some(meta_range) =
                    detect_existing_boot_metadata_range(candidate_pt, &sector_buf.bytes)
                {
                    existing_boot_metadata = Some(meta_range);
                    break;
                }
            }
        }
    }

    let plan = plan_migration(&PlanInputs {
        detected_flash_size: hw.detected_flash_size,
        flash_encrypted: hw.flash_encrypted,
        running_region: hw.running_region,
        existing_boot_metadata,
        bootloader_offset: bundle.bootloader_offset,
        bootloader_len: bundle.bootloader.len() as u32,
        target_layout,
        final_app_len: bundle.final_app.len() as u32,
    })
    .map_err(MigrationError::Plan)?;

    // =========================================================================
    // STEP 3 (PHASE A): NON-DESTRUCTIVE FINAL BLE OTA FIRMWARE WRITE
    // =========================================================================
    flash.on_stage(MigrationStage::WritingFinalApp {
        slot_offset: plan.target_slot_region.offset,
        deferred_sectors: plan.deferred_app_prefix_sectors,
    });

    let total_app_sectors = (plan.final_app_aligned_len / FLASH_SECTOR_SIZE_U32) as usize;
    for sector_idx in plan.deferred_app_prefix_sectors..total_app_sectors {
        flash.feed_watchdog();
        let rel = sector_idx * FLASH_SECTOR_SIZE;
        let dst = plan.target_slot_region.offset + rel as u32;
        fill_sector_from_slice(&mut sector_buf, bundle.final_app, rel);
        write_and_verify_sector_retry(flash, dst, &sector_buf, &mut verify_buf, 2)?;
    }

    // When no leading sectors were deferred, verify full SHA-256 of final_app in Flash right now.
    if plan.deferred_app_prefix_sectors == 0 {
        flash.feed_watchdog();
        let actual_app_sha = hash_flash_range(
            flash,
            plan.target_slot_region.offset,
            bundle.final_app.len(),
            &mut verify_buf,
        )
        .map_err(MigrationError::Flash)?;
        if actual_app_sha != validated_app.sha256 {
            return Err(MigrationError::FinalAppVerifyFailed);
        }
    }

    // =========================================================================
    // STEP 4 (PHASE B): STANDARD PARTITION TABLE, CLEAN NVS, & NEW OTADATA
    // =========================================================================
    flash.on_stage(MigrationStage::WritingMetadata);
    flash.feed_watchdog();

    // 4a. Write and verify standard partition table at 0x8000.
    sector_buf.bytes.copy_from_slice(bundle.partition_table);
    write_and_verify_sector_retry(
        flash,
        plan.partition_table_region.offset,
        &sector_buf,
        &mut verify_buf,
        2,
    )?;

    // 4b. Erase standard NVS partition so stale bytes are never misinterpreted as NVS.
    let mut nvs_off = plan.nvs_region.offset;
    let nvs_end = plan.nvs_region.end().unwrap_or(plan.nvs_region.offset);
    while nvs_off < nvs_end {
        flash.feed_watchdog();
        flash.erase_sector(nvs_off).map_err(MigrationError::Flash)?;
        nvs_off += FLASH_SECTOR_SIZE_U32;
    }

    // 4c. Erase both sectors of standard `otadata`, write initial Valid entry for `target_slot`
    //     into sector 0, and verify byte-for-byte + decode check.
    let ota_sec0 = plan.otadata_region.offset;
    let ota_sec1 = plan.otadata_region.offset + FLASH_SECTOR_SIZE_U32;
    flash.feed_watchdog();
    flash.erase_sector(ota_sec1).map_err(MigrationError::Flash)?;

    let entry = OtaSelectEntry::initial_valid_for(plan.target_slot);
    let encoded_entry = entry.encode();
    sector_buf.bytes.fill(0xFF);
    sector_buf.bytes[..OTADATA_ENTRY_LEN].copy_from_slice(&encoded_entry);
    write_and_verify_sector_retry(flash, ota_sec0, &sector_buf, &mut verify_buf, 2)?;

    let mut raw_check = [0u8; OTADATA_ENTRY_LEN];
    raw_check.copy_from_slice(&verify_buf.bytes[..OTADATA_ENTRY_LEN]);
    let decoded = OtaSelectEntry::decode(&raw_check).ok_or(MigrationError::ReadbackMismatch {
        offset: ota_sec0,
    })?;
    if decoded != entry || decoded.selected_slot() != plan.target_slot {
        return Err(MigrationError::ReadbackMismatch { offset: ota_sec0 });
    }

    // =========================================================================
    // STEP 5 (PHASE C): STAGE INTO SRAM & EXECUTE CRITICAL BOOTLOADER SWAP
    // =========================================================================
    flash.on_stage(MigrationStage::CriticalBootloaderSwap);
    flash.feed_watchdog();

    // Stage any deferred leading target_slot sectors into SRAM before entering the critical swap.
    let mut deferred_storage: [(u32, AlignedSector); MAX_DEFERRED_SECTORS] =
        core::array::from_fn(|_| (0u32, AlignedSector::erased()));
    for idx in 0..plan.deferred_app_prefix_sectors {
        let rel = idx * FLASH_SECTOR_SIZE;
        let dst = plan.target_slot_region.offset + rel as u32;
        deferred_storage[idx].0 = dst;
        fill_sector_from_slice(&mut deferred_storage[idx].1, bundle.final_app, rel);
    }
    let deferred_slice = &deferred_storage[..plan.deferred_app_prefix_sectors];

    // Stage the entire bootloader into SRAM and re-verify its SHA-256 in SRAM.
    const MAX_BOOTLOADER_SRAM: usize = 32 * 1024;
    if bundle.bootloader.len() > MAX_BOOTLOADER_SRAM {
        return Err(MigrationError::InvalidBootloader(
            ImageError::BootloaderTooLarge {
                end_offset: bundle.bootloader_offset + bundle.bootloader.len() as u32,
                limit: STANDARD_PARTITION_TABLE_OFFSET,
            },
        ));
    }
    #[repr(C, align(4))]
    struct BootSramBuf([u8; MAX_BOOTLOADER_SRAM]);
    let mut boot_sram = BootSramBuf([0xFFu8; MAX_BOOTLOADER_SRAM]);
    let bl_len = bundle.bootloader.len();
    boot_sram.0[..bl_len].copy_from_slice(bundle.bootloader);
    let sram_bl_sha: [u8; 32] = Sha256::digest(&boot_sram.0[..bl_len]).into();
    if sram_bl_sha != validated_boot.sha256 {
        return Err(MigrationError::InvalidBootloader(
            ImageError::ExpectedSha256Mismatch,
        ));
    }

    // Execute the interrupt-disabled critical swap window.
    flash.execute_critical_swap(
        deferred_slice,
        plan.target_slot_region.offset,
        bundle.final_app.len(),
        &validated_app.sha256,
        bundle.bootloader_offset,
        &boot_sram.0[..bl_len],
    )?;

    flash.on_stage(MigrationStage::Complete);

    Ok(MigrationReport {
        plan,
        verified_final_app_sha256: validated_app.sha256,
        verified_bootloader_sha256: validated_boot.sha256,
    })
}

fn fill_sector_from_slice(dst: &mut AlignedSector, src: &[u8], offset: usize) {
    dst.bytes.fill(0xFF);
    if offset < src.len() {
        let len = (src.len() - offset).min(FLASH_SECTOR_SIZE);
        dst.bytes[..len].copy_from_slice(&src[offset..offset + len]);
    }
}
