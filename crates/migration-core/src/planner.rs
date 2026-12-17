//! Collision-avoidance planner and critical-window minimizer for Stage 1 migration.

use crate::{
    FLASH_SECTOR_SIZE_U32, FlashRange, MAX_DEFERRED_SECTORS, PARTITION_TABLE_SIZE,
    STANDARD_PARTITION_TABLE_OFFSET, align_up_sector, otadata::OtaSlot, partition::StandardLayout,
};

/// Errors produced when computing a safe [`MigrationPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// Hardware flash encryption is enabled in eFuses; raw migration would brick the device.
    FlashEncryptionEnabled,
    /// Physical flash chip is smaller than the target partition table requires.
    InsufficientFlashCapacity {
        /// Detected SPI Flash size in bytes.
        detected: u32,
        /// Required capacity in bytes.
        required: u32,
    },
    /// Running Stage 1 MMU range could not be determined or is empty.
    UnknownRunningRegion,
    /// Final application binary does not fit inside the target OTA slot.
    FinalAppTooLarge {
        /// Final app size in bytes.
        app_len: u32,
        /// Capacity of the selected OTA slot in bytes.
        slot_size: u32,
    },
    /// Writing bootloader, partition table, NVS, otadata, or final app would overwrite Stage 1's
    /// own currently executing flash region.
    SelfOverlap,
    /// Too many target-slot sectors overlap existing Shelly boot metadata to stage safely in SRAM.
    TooManyDeferredSectors(usize),
}

/// Inputs required to plan a collision-free migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanInputs {
    /// Physical SPI Flash capacity detected at runtime via RDID.
    pub detected_flash_size: u32,
    /// Whether hardware SPI Flash encryption is active in eFuses.
    pub flash_encrypted: bool,
    /// Exact physical flash region currently mapped by hardware MMU for Stage 1 execution.
    pub running_region: FlashRange,
    /// Optional flash region covering the currently active Shelly partition table + Shelly otadata
    /// (e.g., `0x010000..0x013000` on Mini1G4). If overlapping leading sectors of the chosen target
    /// slot, those sectors are deferred into the final critical window so power loss during the
    /// main firmware copy leaves Shelly's boot path completely intact.
    pub existing_boot_metadata: Option<FlashRange>,
    /// Target bootloader flash offset (`0x0000` on C3/C6, `0x1000` on ESP32).
    pub bootloader_offset: u32,
    /// Target bootloader exact byte length.
    pub bootloader_len: u32,
    /// Validated target standard partition layout.
    pub target_layout: StandardLayout,
    /// Exact byte length of the validated final BLE OTA firmware image.
    pub final_app_len: u32,
}

/// Fully verified, collision-free migration plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationPlan {
    /// Chosen target OTA slot (`ota_0` or `ota_1`) in the new standard partition table.
    pub target_slot: OtaSlot,
    /// Flash region of the chosen target OTA slot.
    pub target_slot_region: FlashRange,
    /// Sector-aligned byte length to erase & write for `final_app`.
    pub final_app_aligned_len: u32,
    /// Number of leading 4 KiB sectors of `target_slot` that overlap `existing_boot_metadata` and
    /// must therefore be deferred into the brief critical window immediately before the bootloader
    /// swap. (`0` when targeting `ota_1`; typically `3` when targeting `ota_0` on Mini1G4.)
    pub deferred_app_prefix_sectors: usize,
    /// Target bootloader flash region (sector-aligned end).
    pub bootloader_region: FlashRange,
    /// Target standard partition table region (`0x8000`, 4 KiB).
    pub partition_table_region: FlashRange,
    /// Target NVS region to clear before booting final firmware.
    pub nvs_region: FlashRange,
    /// Target `otadata` region (8 KiB).
    pub otadata_region: FlashRange,
}

/// Compute a collision-free [`MigrationPlan`] before any flash erase or write occurs.
pub fn plan_migration(inputs: &PlanInputs) -> Result<MigrationPlan, PlanError> {
    if inputs.flash_encrypted {
        return Err(PlanError::FlashEncryptionEnabled);
    }

    if inputs.detected_flash_size < inputs.target_layout.total_span {
        return Err(PlanError::InsufficientFlashCapacity {
            detected: inputs.detected_flash_size,
            required: inputs.target_layout.total_span,
        });
    }

    if inputs.running_region.is_empty() {
        return Err(PlanError::UnknownRunningRegion);
    }

    let bootloader_aligned_len =
        align_up_sector(inputs.bootloader_len).ok_or(PlanError::SelfOverlap)?;
    let bootloader_region = FlashRange::new(inputs.bootloader_offset, bootloader_aligned_len);
    let partition_table_region =
        FlashRange::new(STANDARD_PARTITION_TABLE_OFFSET, PARTITION_TABLE_SIZE);
    let nvs_region = inputs.target_layout.nvs;
    let otadata_region = inputs.target_layout.otadata;

    // None of the fixed system writes may ever touch Stage 1's executing flash region.
    if bootloader_region.overlaps(&inputs.running_region)
        || partition_table_region.overlaps(&inputs.running_region)
        || nvs_region.overlaps(&inputs.running_region)
        || otadata_region.overlaps(&inputs.running_region)
    {
        return Err(PlanError::SelfOverlap);
    }

    let final_app_aligned_len = align_up_sector(inputs.final_app_len).ok_or(
        PlanError::FinalAppTooLarge {
            app_len: inputs.final_app_len,
            slot_size: 0,
        },
    )?;

    let slot0 = inputs.target_layout.ota_0;
    let slot1 = inputs.target_layout.ota_1;

    let slot0_fits = final_app_aligned_len <= slot0.size;
    let slot1_fits = final_app_aligned_len <= slot1.size;
    if !slot0_fits && !slot1_fits {
        return Err(PlanError::FinalAppTooLarge {
            app_len: inputs.final_app_len,
            slot_size: slot0.size.max(slot1.size),
        });
    }

    // Tier 1: Prefer a slot whose ENTIRE partition region is disjoint from Stage 1.
    let slot0_full_disjoint = slot0_fits && !slot0.overlaps(&inputs.running_region);
    let slot1_full_disjoint = slot1_fits && !slot1.overlaps(&inputs.running_region);

    let (target_slot, target_slot_region) = match (slot0_full_disjoint, slot1_full_disjoint) {
        (true, false) => (OtaSlot::Slot0, slot0),
        (false, true) => (OtaSlot::Slot1, slot1),
        (true, true) => {
            // Both full partitions are disjoint from Stage 1 (e.g., Stage 1 in a high/factory
            // region). Prefer whichever avoids overlapping existing Shelly boot metadata so the
            // critical window stays strictly bootloader-only.
            let slot0_touches_meta = inputs
                .existing_boot_metadata
                .is_some_and(|m| slot0.overlaps(&m));
            let slot1_touches_meta = inputs
                .existing_boot_metadata
                .is_some_and(|m| slot1.overlaps(&m));
            if slot0_touches_meta && !slot1_touches_meta {
                (OtaSlot::Slot1, slot1)
            } else {
                (OtaSlot::Slot0, slot0)
            }
        }
        (false, false) => {
            // Tier 2 fallback (exotic flash layouts): check whether the actual written byte range
            // `[slot.offset, slot.offset + final_app_aligned_len)` is strictly disjoint from
            // Stage 1's mapped flash pages.
            let write0 = FlashRange::new(slot0.offset, final_app_aligned_len);
            let write1 = FlashRange::new(slot1.offset, final_app_aligned_len);
            let w0_ok = slot0_fits && !write0.overlaps(&inputs.running_region);
            let w1_ok = slot1_fits && !write1.overlaps(&inputs.running_region);
            match (w0_ok, w1_ok) {
                (true, false) => (OtaSlot::Slot0, slot0),
                (false, true) => (OtaSlot::Slot1, slot1),
                (true, true) => {
                    let s0_meta = inputs
                        .existing_boot_metadata
                        .is_some_and(|m| write0.overlaps(&m));
                    let s1_meta = inputs
                        .existing_boot_metadata
                        .is_some_and(|m| write1.overlaps(&m));
                    if s0_meta && !s1_meta {
                        (OtaSlot::Slot1, slot1)
                    } else {
                        (OtaSlot::Slot0, slot0)
                    }
                }
                (false, false) => return Err(PlanError::SelfOverlap),
            }
        }
    };

    // Determine if leading sectors of `target_slot_region` overlap existing Shelly boot metadata
    // (such as Shelly's partition table at 0x010000 and otadata at 0x011000..0x013000).
    let app_write_range = FlashRange::new(target_slot_region.offset, final_app_aligned_len);
    let deferred_app_prefix_sectors = if let Some(meta) = inputs.existing_boot_metadata {
        if app_write_range.overlaps(&meta) {
            let meta_end = meta.end().ok_or(PlanError::SelfOverlap)?;
            if meta_end <= target_slot_region.offset {
                0
            } else {
                let overlap_bytes = meta_end.saturating_sub(target_slot_region.offset);
                let overlap_aligned =
                    align_up_sector(overlap_bytes).ok_or(PlanError::SelfOverlap)?;
                let capped = overlap_aligned.min(final_app_aligned_len);
                let sectors = (capped / FLASH_SECTOR_SIZE_U32) as usize;
                if sectors > MAX_DEFERRED_SECTORS {
                    return Err(PlanError::TooManyDeferredSectors(sectors));
                }
                sectors
            }
        } else {
            0
        }
    } else {
        0
    };

    Ok(MigrationPlan {
        target_slot,
        target_slot_region,
        final_app_aligned_len,
        deferred_app_prefix_sectors,
        bootloader_region,
        partition_table_region,
        nvs_region,
        otadata_region,
    })
}
