//! Safety-critical `#![no_std]` core for single-pass Shelly-to-standard-ESP32 migration.
//!
//! Provides:
//! - Cryptographic & structural ESP-IDF image and bootloader validation ([`image`])
//! - ESP-IDF binary partition table parsing, MD5 verification, and encoding ([`partition`])
//! - ESP-IDF `otadata` entry encoding and CRC-32 ([`otadata`])
//! - Dynamic collision-avoidance planning and critical-window minimization ([`planner`])
//! - Hardware-abstracted safe migration executor ([`executor`])

#![no_std]
#![forbid(unsafe_code)]

pub mod bundle;
pub mod executor;
pub mod image;
pub mod otadata;
pub mod partition;
pub mod planner;

/// Physical SPI NOR Flash erase sector size in bytes (4 KiB).
pub const FLASH_SECTOR_SIZE: usize = 4096;

/// Physical SPI NOR Flash erase sector size as `u32`.
pub const FLASH_SECTOR_SIZE_U32: u32 = 4096;

/// Required ESP32 MMU page alignment for application partitions (64 KiB).
pub const MMU_PAGE_ALIGN: u32 = 0x0001_0000;

/// Standard ESP-IDF partition table flash offset (`0x8000`).
pub const STANDARD_PARTITION_TABLE_OFFSET: u32 = 0x0000_8000;

/// Size of the partition table erase sector (4 KiB).
pub const PARTITION_TABLE_SIZE: u32 = 0x0000_1000;

/// Standard `otadata` partition size (8 KiB = 2 erase sectors).
pub const OTADATA_SIZE: u32 = 0x0000_2000;

/// Maximum 2nd-stage bootloader size that fits before the standard `0x8000` partition table.
pub const MAX_BOOTLOADER_END: u32 = STANDARD_PARTITION_TABLE_OFFSET;

/// Maximum number of leading `target_slot` sectors that may be deferred into the critical swap
/// window (8 sectors = 32 KiB, comfortably covering Shelly's 4 KiB PT + 8 KiB otadata).
pub const MAX_DEFERRED_SECTORS: usize = 8;

/// Official ESP-IDF image header `chip_id` (`esp_chip_id_t`, bytes `12..14` LE of `0xE9` header).
pub mod chip_id {
    /// Classic ESP32 (`0x0000`).
    pub const ESP32: u16 = 0x0000;
    /// ESP32-S2 (`0x0002`).
    pub const ESP32S2: u16 = 0x0002;
    /// ESP32-C3 (`0x0005`).
    pub const ESP32C3: u16 = 0x0005;
    /// ESP32-S3 (`0x0009`).
    pub const ESP32S3: u16 = 0x0009;
    /// ESP32-C2 (`0x000C`).
    pub const ESP32C2: u16 = 0x000C;
    /// ESP32-C6 (`0x000D`).
    pub const ESP32C6: u16 = 0x000D;
    /// ESP32-H2 (`0x0010`).
    pub const ESP32H2: u16 = 0x0010;

    /// Returns the canonical 2nd-stage bootloader flash offset for `chip_id`.
    ///
    /// Classic ESP32 expects the bootloader at `0x1000`; ESP32-C3, ESP32-C6, ESP32-C2, ESP32-H2,
    /// and ESP32-S3 expect it at `0x0000`.
    pub const fn bootloader_offset(id: u16) -> Option<u32> {
        match id {
            ESP32 => Some(0x0000_1000),
            ESP32C2 | ESP32C3 | ESP32C6 | ESP32H2 | ESP32S3 => Some(0x0000_0000),
            _ => None,
        }
    }
}

/// Half-open byte range `[offset, offset + size)` in SPI Flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashRange {
    /// Start byte offset in SPI Flash.
    pub offset: u32,
    /// Length in bytes.
    pub size: u32,
}

impl FlashRange {
    /// Create a new flash range descriptor.
    pub const fn new(offset: u32, size: u32) -> Self {
        Self { offset, size }
    }

    /// Exclusive end byte offset (`offset.checked_add(size)`).
    pub const fn end(&self) -> Option<u32> {
        self.offset.checked_add(self.size)
    }

    /// Returns `true` if `self` is empty (`size == 0`).
    pub const fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Returns `true` if both `offset` and `size` are aligned to 4 KiB sectors.
    pub const fn is_sector_aligned(&self) -> bool {
        self.offset % FLASH_SECTOR_SIZE_U32 == 0 && self.size % FLASH_SECTOR_SIZE_U32 == 0
    }

    /// Returns `true` if `offset` is aligned to a 64 KiB MMU page boundary.
    pub const fn is_mmu_aligned(&self) -> bool {
        self.offset % MMU_PAGE_ALIGN == 0
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    pub const fn overlaps(&self, other: &Self) -> bool {
        if self.size == 0 || other.size == 0 {
            return false;
        }
        match (self.end(), other.end()) {
            (Some(a_end), Some(b_end)) => self.offset < b_end && other.offset < a_end,
            _ => true,
        }
    }

    /// Returns `true` if `self` fits completely inside `[0, capacity)`.
    pub const fn fits_in(&self, capacity: u32) -> bool {
        match self.end() {
            Some(end) => end <= capacity,
            None => false,
        }
    }
}

/// Round `size` upward to the next multiple of [`FLASH_SECTOR_SIZE_U32`] (4 KiB).
pub const fn align_up_sector(size: u32) -> Option<u32> {
    let rem = size % FLASH_SECTOR_SIZE_U32;
    if rem == 0 {
        Some(size)
    } else {
        size.checked_add(FLASH_SECTOR_SIZE_U32 - rem)
    }
}

/// Round `addr` downward to the nearest multiple of [`FLASH_SECTOR_SIZE_U32`] (4 KiB).
pub const fn align_down_sector(addr: u32) -> u32 {
    addr & !(FLASH_SECTOR_SIZE_U32 - 1)
}

/// Word-aligned 4 KiB SRAM buffer for SPI Flash ROM reads and writes.
///
/// Using an explicit SRAM buffer guarantees that SPI Flash ROM routines never attempt to read
/// source bytes directly from XIP-mapped flash (`.rodata` / DROM) while SPI1 is in write mode.
#[repr(C, align(4))]
#[derive(Clone)]
pub struct AlignedSector {
    /// Raw 4096-byte sector buffer.
    pub bytes: [u8; FLASH_SECTOR_SIZE],
}

impl AlignedSector {
    /// Create a zero-initialized sector buffer.
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0u8; FLASH_SECTOR_SIZE],
        }
    }

    /// Create an erased (`0xFF`) sector buffer.
    pub const fn erased() -> Self {
        Self {
            bytes: [0xFFu8; FLASH_SECTOR_SIZE],
        }
    }
}
