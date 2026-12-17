//! Self-describing embedded payload bundle format (`SHLYTKV1`).
//!
//! Packed contiguously into Stage 1's `.rodata` by `firmware/stage1-migrator/build.rs` so that:
//! - Stage 1 verifies and reads all three payloads (`bootloader`, `partition_table`, `final_app`)
//!   with zero dynamic allocation.
//! - `shelly-takeover package` and `shelly-takeover inspect` can locate and cryptographically
//!   verify all three embedded payloads directly inside any compiled `stage1-<target>.bin` binary.

use sha2::{Digest, Sha256};

use crate::{
    STANDARD_PARTITION_TABLE_OFFSET,
    executor::MigrationBundle,
    image::{
        ESP_IMAGE_HEADER_LEN, ESP_SEGMENT_HEADER_LEN, EspImageHeader, ImageError, ValidatedImage,
        check_bootloader_compatible, parse_image_length, validate_esp_image,
    },
    partition::{PartitionTableError, StandardLayout, validate_standard_partition_table},
};

/// 8-byte magic prefix identifying a `shelly-esp32-takeover` v1 embedded payload bundle.
pub const BUNDLE_MAGIC: [u8; 8] = *b"SHLYTKV1";

/// Fixed 128-byte little-endian bundle header length.
pub const BUNDLE_HEADER_LEN: usize = 128;

/// Errors returned while parsing or validating an embedded payload bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleError {
    /// No `SHLYTKV1` payload bundle was found inside the Stage 1 image.
    NotFound,
    /// Header magic is invalid or slice is truncated.
    MalformedHeader,
    /// Embedded bootloader failed validation or compatibility checks.
    InvalidBootloader(ImageError),
    /// Embedded partition table SHA-256 mismatch.
    PartitionTableSha256Mismatch,
    /// Embedded partition table failed structural or MD5 checks.
    InvalidPartitionTable(PartitionTableError),
    /// Embedded final BLE OTA application failed validation.
    InvalidFinalApp(ImageError),
    /// Final BLE OTA application exceeds the target OTA slot capacity.
    FinalAppExceedsSlot {
        /// Final app size in bytes.
        app_len: u32,
        /// Minimum OTA slot capacity in bytes.
        slot_size: u32,
    },
}

/// Verified summary of all three payloads inside a [`MigrationBundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedBundleSummary {
    /// Validated bootloader image details.
    pub bootloader: ValidatedImage,
    /// Validated standard dual-OTA partition layout.
    pub layout: StandardLayout,
    /// SHA-256 of the 4096-byte standard partition table.
    pub partition_table_sha256: [u8; 32],
    /// Validated final BLE OTA application image details.
    pub final_app: ValidatedImage,
}

/// Encode the 128-byte `SHLYTKV1` bundle header for the three payloads.
#[allow(clippy::too_many_arguments)]
pub fn encode_bundle_header(
    chip_id: u16,
    target_flash_size: u32,
    bootloader_offset: u32,
    bootloader_len: u32,
    bootloader_sha256: &[u8; 32],
    partition_table_len: u32,
    partition_table_sha256: &[u8; 32],
    final_app_len: u32,
    final_app_sha256: &[u8; 32],
) -> [u8; BUNDLE_HEADER_LEN] {
    let mut hdr = [0u8; BUNDLE_HEADER_LEN];
    hdr[0..8].copy_from_slice(&BUNDLE_MAGIC);
    hdr[8..10].copy_from_slice(&chip_id.to_le_bytes());
    // hdr[10..12] reserved = 0
    hdr[12..16].copy_from_slice(&target_flash_size.to_le_bytes());
    hdr[16..20].copy_from_slice(&bootloader_offset.to_le_bytes());
    hdr[20..24].copy_from_slice(&bootloader_len.to_le_bytes());
    hdr[24..28].copy_from_slice(&partition_table_len.to_le_bytes());
    hdr[28..32].copy_from_slice(&final_app_len.to_le_bytes());
    hdr[32..64].copy_from_slice(bootloader_sha256);
    hdr[64..96].copy_from_slice(partition_table_sha256);
    hdr[96..128].copy_from_slice(final_app_sha256);
    hdr
}

/// Parse a [`MigrationBundle`] from a slice starting at a `SHLYTKV1` header.
pub fn parse_embedded_bundle(raw: &[u8]) -> Result<MigrationBundle<'_>, BundleError> {
    if raw.len() < BUNDLE_HEADER_LEN || raw[0..8] != BUNDLE_MAGIC {
        return Err(BundleError::MalformedHeader);
    }

    let chip_id = u16::from_le_bytes([raw[8], raw[9]]);
    let target_flash_size = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let bootloader_offset = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let bl_len = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
    let pt_len = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]) as usize;
    let app_len = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]) as usize;

    let mut bl_sha = [0u8; 32];
    let mut pt_sha = [0u8; 32];
    let mut app_sha = [0u8; 32];
    bl_sha.copy_from_slice(&raw[32..64]);
    pt_sha.copy_from_slice(&raw[64..96]);
    app_sha.copy_from_slice(&raw[96..128]);

    let bl_start = BUNDLE_HEADER_LEN;
    let bl_end = bl_start.checked_add(bl_len).ok_or(BundleError::MalformedHeader)?;
    let pt_end = bl_end.checked_add(pt_len).ok_or(BundleError::MalformedHeader)?;
    let app_end = pt_end.checked_add(app_len).ok_or(BundleError::MalformedHeader)?;
    if app_end > raw.len() {
        return Err(BundleError::MalformedHeader);
    }

    Ok(MigrationBundle {
        chip_id,
        bootloader_offset,
        target_flash_size,
        bootloader: &raw[bl_start..bl_end],
        bootloader_sha256: bl_sha,
        partition_table: &raw[bl_end..pt_end],
        partition_table_sha256: pt_sha,
        final_app: &raw[pt_end..app_end],
        final_app_sha256: app_sha,
    })
}

/// Locate the `SHLYTKV1` embedded payload bundle inside a compiled ESP-IDF Stage 1 `.bin` image
/// by scanning its ELF segment payloads.
pub fn find_embedded_bundle_in_image(stage1_bin: &[u8]) -> Result<MigrationBundle<'_>, BundleError> {
    let (hdr, _, _) = parse_image_length(stage1_bin).map_err(|_| BundleError::NotFound)?;
    let mut pos = ESP_IMAGE_HEADER_LEN;

    for _ in 0..hdr.segment_count {
        let seg_len = u32::from_le_bytes([
            stage1_bin[pos + 4],
            stage1_bin[pos + 5],
            stage1_bin[pos + 6],
            stage1_bin[pos + 7],
        ]) as usize;
        pos += ESP_SEGMENT_HEADER_LEN;
        let seg_data = &stage1_bin[pos..pos + seg_len];

        if seg_data.len() >= BUNDLE_HEADER_LEN {
            let limit = seg_data.len() - BUNDLE_HEADER_LEN;
            let mut off = 0usize;
            while off <= limit {
                if seg_data[off..off + 8] == BUNDLE_MAGIC {
                    if let Ok(bundle) = parse_embedded_bundle(&seg_data[off..]) {
                        return Ok(bundle);
                    }
                }
                off += 1;
            }
        }

        pos += seg_len;
    }

    Err(BundleError::NotFound)
}

/// Perform full offline cryptographic & structural verification of all three payloads inside
/// `bundle`, optionally cross-checking bootloader SPI compatibility against an official reference
/// device bootloader header.
pub fn validate_bundle_offline(
    bundle: &MigrationBundle<'_>,
    reference_boot: Option<&EspImageHeader>,
) -> Result<ValidatedBundleSummary, BundleError> {
    let bootloader = validate_esp_image(
        bundle.bootloader,
        Some(bundle.chip_id),
        Some(&bundle.bootloader_sha256),
        false,
    )
    .map_err(BundleError::InvalidBootloader)?;

    let ref_hdr = reference_boot.unwrap_or(&bootloader.header);
    check_bootloader_compatible(
        ref_hdr,
        &bootloader.header,
        bundle.bootloader_offset,
        bundle.bootloader.len() as u32,
        STANDARD_PARTITION_TABLE_OFFSET,
        bundle.target_flash_size,
    )
    .map_err(BundleError::InvalidBootloader)?;

    let pt_sha: [u8; 32] = Sha256::digest(bundle.partition_table).into();
    if pt_sha != bundle.partition_table_sha256 {
        return Err(BundleError::PartitionTableSha256Mismatch);
    }
    let layout =
        validate_standard_partition_table(bundle.partition_table, bundle.target_flash_size)
            .map_err(BundleError::InvalidPartitionTable)?;

    let final_app = validate_esp_image(
        bundle.final_app,
        Some(bundle.chip_id),
        Some(&bundle.final_app_sha256),
        true,
    )
    .map_err(BundleError::InvalidFinalApp)?;

    let min_slot = layout.ota_0.size.min(layout.ota_1.size);
    if bundle.final_app.len() as u32 > min_slot {
        return Err(BundleError::FinalAppExceedsSlot {
            app_len: bundle.final_app.len() as u32,
            slot_size: min_slot,
        });
    }

    Ok(ValidatedBundleSummary {
        bootloader,
        layout,
        partition_table_sha256: pt_sha,
        final_app,
    })
}
