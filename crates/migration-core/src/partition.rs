//! ESP-IDF binary partition table parsing, MD5 verification, validation, and encoding.

use md5::{Digest as Md5Digest, Md5};

use crate::{
    FLASH_SECTOR_SIZE, FlashRange, OTADATA_SIZE, PARTITION_TABLE_SIZE,
    STANDARD_PARTITION_TABLE_OFFSET,
};

/// Magic bytes (`0x50AA` LE) starting every valid 32-byte partition table entry.
pub const ENTRY_MAGIC: u16 = 0x50AA;

/// Magic bytes (`0xEBEB` LE) starting the 32-byte MD5 checksum entry.
pub const MD5_MAGIC: u16 = 0xEBEB;

/// Exact byte length of one binary partition table entry.
pub const RAW_ENTRY_LEN: usize = 32;

/// Maximum number of partition entries in a 3 KiB (`0xC00`) partition table (95 entries + MD5).
pub const MAX_ENTRIES: usize = 95;

/// Standard ESP-IDF partition types & subtypes.
pub mod types {
    /// Application partition (`type = 0x00`).
    pub const TYPE_APP: u8 = 0x00;
    /// Data partition (`type = 0x01`).
    pub const TYPE_DATA: u8 = 0x01;

    /// App subtype: `factory` (`0x00`).
    pub const SUBTYPE_APP_FACTORY: u8 = 0x00;
    /// App subtype: `ota_0` (`0x10`).
    pub const SUBTYPE_APP_OTA0: u8 = 0x10;
    /// App subtype: `ota_1` (`0x11`).
    pub const SUBTYPE_APP_OTA1: u8 = 0x11;

    /// Data subtype: `ota` (`otadata`, `0x00`).
    pub const SUBTYPE_DATA_OTA: u8 = 0x00;
    /// Data subtype: `phy` (`0x01`).
    pub const SUBTYPE_DATA_PHY: u8 = 0x01;
    /// Data subtype: `nvs` (`0x02`).
    pub const SUBTYPE_DATA_NVS: u8 = 0x02;
    /// Data subtype: `spiffs` (`0x82`).
    pub const SUBTYPE_DATA_SPIFFS: u8 = 0x82;
}

/// Errors returned when parsing or validating an ESP-IDF binary partition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionTableError {
    /// Binary table slice is not 4096 bytes (or at least 64 bytes).
    InvalidSize,
    /// Table contains zero partition entries.
    Empty,
    /// MD5 checksum entry (`0xEBEB`) is missing.
    MissingMd5,
    /// MD5 digest does not match the preceding entries.
    Md5Mismatch,
    /// Required partition (`ota_0`, `ota_1`, `otadata`, or `nvs`) is missing.
    MissingRequiredPartition,
    /// Duplicate critical partition (`ota_0`, `ota_1`, or `otadata`).
    DuplicateCriticalPartition,
    /// `otadata` is not exactly 8 KiB (`0x2000`) or `nvs` is smaller than 8 KiB.
    InvalidSystemPartitionSize,
    /// A partition is not 4 KiB sector aligned or an OTA app slot is not 64 KiB MMU aligned.
    InvalidAlignment,
    /// Two partitions overlap, or a partition overlaps the bootloader / partition table region.
    OverlappingPartitions,
    /// A partition extends past the target flash capacity.
    OutOfBounds,
    /// Too many entries to encode into a standard partition table.
    TooManyEntries,
}

/// A single decoded 32-byte ESP-IDF partition entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionEntry {
    /// Raw partition type byte (`0x00 = app`, `0x01 = data`, ...).
    pub raw_type: u8,
    /// Raw partition subtype byte.
    pub raw_subtype: u8,
    /// Flash range `[offset, offset + size)`.
    pub range: FlashRange,
    /// Raw 16-byte NUL-padded ASCII label.
    pub label: [u8; 16],
    /// Raw 32-bit flags field.
    pub flags: u32,
}

impl PartitionEntry {
    /// Decode one 32-byte binary entry, returning `None` if magic != `0x50AA`.
    pub fn decode(raw: &[u8; RAW_ENTRY_LEN]) -> Option<Self> {
        let magic = u16::from_le_bytes([raw[0], raw[1]]);
        if magic != ENTRY_MAGIC {
            return None;
        }
        let raw_type = raw[2];
        let raw_subtype = raw[3];
        let offset = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let size = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let mut label = [0u8; 16];
        label.copy_from_slice(&raw[12..28]);
        let flags = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        Some(Self {
            raw_type,
            raw_subtype,
            range: FlashRange::new(offset, size),
            label,
            flags,
        })
    }

    /// Encode this entry into its canonical 32-byte ESP-IDF binary representation.
    pub fn encode(&self) -> [u8; RAW_ENTRY_LEN] {
        let mut out = [0u8; RAW_ENTRY_LEN];
        out[0..2].copy_from_slice(&ENTRY_MAGIC.to_le_bytes());
        out[2] = self.raw_type;
        out[3] = self.raw_subtype;
        out[4..8].copy_from_slice(&self.range.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.range.size.to_le_bytes());
        out[12..28].copy_from_slice(&self.label);
        out[28..32].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// Return the NUL-trimmed label bytes.
    pub fn label_bytes(&self) -> &[u8] {
        let len = self
            .label
            .iter()
            .position(|&b| b == 0 || b == 0xFF)
            .unwrap_or(self.label.len());
        &self.label[..len]
    }
}

/// Validated standard dual-OTA partition layout required for our target firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandardLayout {
    /// `app, ota_0` partition region (64 KiB MMU aligned).
    pub ota_0: FlashRange,
    /// `app, ota_1` partition region (64 KiB MMU aligned).
    pub ota_1: FlashRange,
    /// `data, ota` (`otadata`) partition region (exact 8 KiB).
    pub otadata: FlashRange,
    /// `data, nvs` partition region (`>= 8 KiB`).
    pub nvs: FlashRange,
    /// Highest exclusive end offset across all entries in the partition table.
    pub total_span: u32,
    /// Total number of entries in the table.
    pub entry_count: usize,
}

/// Parse and MD5-verify any ESP-IDF binary partition table sector (4096 bytes), invoking `visitor`
/// on each valid entry.
///
/// Returns the number of parsed entries on success.
pub fn parse_and_verify_md5<F>(
    sector: &[u8],
    mut visitor: F,
) -> Result<usize, PartitionTableError>
where
    F: FnMut(PartitionEntry),
{
    if sector.len() != FLASH_SECTOR_SIZE {
        return Err(PartitionTableError::InvalidSize);
    }

    let mut md5 = Md5::new();
    let mut count: usize = 0;
    let mut found_md5 = false;

    for idx in 0..(0xC00 / RAW_ENTRY_LEN) {
        let start = idx * RAW_ENTRY_LEN;
        let raw: &[u8; RAW_ENTRY_LEN] = sector[start..start + RAW_ENTRY_LEN]
            .try_into()
            .map_err(|_| PartitionTableError::InvalidSize)?;
        let magic = u16::from_le_bytes([raw[0], raw[1]]);
        if magic == ENTRY_MAGIC {
            let entry = PartitionEntry::decode(raw).ok_or(PartitionTableError::InvalidSize)?;
            md5.update(raw);
            visitor(entry);
            count += 1;
        } else if magic == MD5_MAGIC {
            let expected = &raw[16..32];
            let computed = md5.finalize();
            if computed.as_slice() != expected {
                return Err(PartitionTableError::Md5Mismatch);
            }
            found_md5 = true;
            break;
        } else {
            break;
        }
    }

    if count == 0 {
        return Err(PartitionTableError::Empty);
    }
    if !found_md5 {
        return Err(PartitionTableError::MissingMd5);
    }
    Ok(count)
}

/// Validate that `sector` is a valid, MD5-verified, non-overlapping standard dual-OTA ESP-IDF
/// partition table fitting within `target_flash_size` bytes.
pub fn validate_standard_partition_table(
    sector: &[u8],
    target_flash_size: u32,
) -> Result<StandardLayout, PartitionTableError> {
    let mut entries = [None; MAX_ENTRIES];
    let mut idx = 0usize;

    let count = parse_and_verify_md5(sector, |entry| {
        if idx < MAX_ENTRIES {
            entries[idx] = Some(entry);
            idx += 1;
        }
    })?;

    if count > MAX_ENTRIES {
        return Err(PartitionTableError::TooManyEntries);
    }

    let mut ota_0: Option<FlashRange> = None;
    let mut ota_1: Option<FlashRange> = None;
    let mut otadata: Option<FlashRange> = None;
    let mut nvs: Option<FlashRange> = None;
    let mut total_span: u32 = 0;

    let reserved_boot_pt = FlashRange::new(
        0,
        STANDARD_PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE,
    );

    for i in 0..count {
        let e = entries[i].ok_or(PartitionTableError::InvalidSize)?;
        if e.range.is_empty() || !e.range.is_sector_aligned() {
            return Err(PartitionTableError::InvalidAlignment);
        }
        if !e.range.fits_in(target_flash_size) {
            return Err(PartitionTableError::OutOfBounds);
        }
        if e.range.overlaps(&reserved_boot_pt) {
            return Err(PartitionTableError::OverlappingPartitions);
        }
        if let Some(end) = e.range.end() {
            if end > total_span {
                total_span = end;
            }
        }

        // Pairwise non-overlap check across all partitions.
        for j in (i + 1)..count {
            let other = entries[j].ok_or(PartitionTableError::InvalidSize)?;
            if e.range.overlaps(&other.range) {
                return Err(PartitionTableError::OverlappingPartitions);
            }
        }

        match (e.raw_type, e.raw_subtype) {
            (types::TYPE_APP, types::SUBTYPE_APP_OTA0) => {
                if !e.range.is_mmu_aligned() {
                    return Err(PartitionTableError::InvalidAlignment);
                }
                if ota_0.replace(e.range).is_some() {
                    return Err(PartitionTableError::DuplicateCriticalPartition);
                }
            }
            (types::TYPE_APP, types::SUBTYPE_APP_OTA1) => {
                if !e.range.is_mmu_aligned() {
                    return Err(PartitionTableError::InvalidAlignment);
                }
                if ota_1.replace(e.range).is_some() {
                    return Err(PartitionTableError::DuplicateCriticalPartition);
                }
            }
            (types::TYPE_DATA, types::SUBTYPE_DATA_OTA) => {
                if e.range.size != OTADATA_SIZE {
                    return Err(PartitionTableError::InvalidSystemPartitionSize);
                }
                if otadata.replace(e.range).is_some() {
                    return Err(PartitionTableError::DuplicateCriticalPartition);
                }
            }
            (types::TYPE_DATA, types::SUBTYPE_DATA_NVS) => {
                if e.range.size < 0x2000 {
                    return Err(PartitionTableError::InvalidSystemPartitionSize);
                }
                if nvs.is_none() {
                    nvs = Some(e.range);
                }
            }
            _ => {}
        }
    }

    Ok(StandardLayout {
        ota_0: ota_0.ok_or(PartitionTableError::MissingRequiredPartition)?,
        ota_1: ota_1.ok_or(PartitionTableError::MissingRequiredPartition)?,
        otadata: otadata.ok_or(PartitionTableError::MissingRequiredPartition)?,
        nvs: nvs.ok_or(PartitionTableError::MissingRequiredPartition)?,
        total_span,
        entry_count: count,
    })
}

/// Inspect a candidate existing partition table sector (for example, Shelly's table at `0x10000`
/// or `0x0F000`) and compute the contiguous flash range covering that partition table sector and
/// its `otadata` partition.
///
/// Returns `None` if `sector` is not a valid MD5-verified ESP-IDF partition table.
pub fn detect_existing_boot_metadata_range(
    pt_offset: u32,
    sector: &[u8],
) -> Option<FlashRange> {
    let mut otadata_range: Option<FlashRange> = None;
    parse_and_verify_md5(sector, |entry| {
        if entry.raw_type == types::TYPE_DATA && entry.raw_subtype == types::SUBTYPE_DATA_OTA {
            otadata_range = Some(entry.range);
        }
    })
    .ok()?;

    let pt_range = FlashRange::new(pt_offset, PARTITION_TABLE_SIZE);
    let Some(ota) = otadata_range else {
        return Some(pt_range);
    };

    let min_start = if pt_range.offset < ota.offset {
        pt_range.offset
    } else {
        ota.offset
    };
    let pt_end = pt_range.end()?;
    let ota_end = ota.end()?;
    let max_end = if pt_end > ota_end { pt_end } else { ota_end };
    Some(FlashRange::new(min_start, max_end - min_start))
}

/// Encode a slice of [`PartitionEntry`] items into a canonical 4096-byte ESP-IDF binary partition
/// table with appended `0xEBEB` MD5 checksum entry and `0xFF` padding.
pub fn encode_partition_table_bin(
    entries: &[PartitionEntry],
) -> Result<[u8; FLASH_SECTOR_SIZE], PartitionTableError> {
    if entries.is_empty() {
        return Err(PartitionTableError::Empty);
    }
    if entries.len() > MAX_ENTRIES {
        return Err(PartitionTableError::TooManyEntries);
    }

    let mut out = [0xFFu8; FLASH_SECTOR_SIZE];
    let mut md5 = Md5::new();

    for (i, entry) in entries.iter().enumerate() {
        let raw = entry.encode();
        let off = i * RAW_ENTRY_LEN;
        out[off..off + RAW_ENTRY_LEN].copy_from_slice(&raw);
        md5.update(&raw);
    }

    let digest = md5.finalize();
    let md5_off = entries.len() * RAW_ENTRY_LEN;
    out[md5_off..md5_off + 2].copy_from_slice(&MD5_MAGIC.to_le_bytes());
    // Bytes 2..16 of the MD5 entry remain 0xFF per ESP-IDF gen_esp32part.py specification.
    out[md5_off + 16..md5_off + 32].copy_from_slice(&digest);

    Ok(out)
}
