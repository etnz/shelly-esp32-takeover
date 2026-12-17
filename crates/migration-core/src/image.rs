//! ESP-IDF application and 2nd-stage bootloader binary validation.

use sha2::{Digest, Sha256};

/// ESP-IDF image header magic byte (`0xE9`).
pub const ESP_IMAGE_MAGIC: u8 = 0xE9;

/// Length of `esp_image_header_t` + `esp_image_extended_header_t` (24 bytes).
pub const ESP_IMAGE_HEADER_LEN: usize = 24;

/// Length of `esp_image_segment_header_t` (`load_addr: u32`, `data_len: u32`).
pub const ESP_SEGMENT_HEADER_LEN: usize = 8;

/// Maximum segment count supported by ESP-IDF bootloaders.
pub const ESP_IMAGE_MAX_SEGMENTS: u8 = 16;

/// Initial XOR checksum seed (`ESP_CHECKSUM_MAGIC`).
pub const ESP_CHECKSUM_MAGIC: u8 = 0xEF;

/// Length of the appended ESP-IDF SHA-256 trailer when `hash_appended != 0`.
pub const ESP_HASH_TRAILER_LEN: usize = 32;

/// Little-endian magic word at offset 32 (`esp_app_desc_t.magic_word = 0xABCD5432`).
pub const ESP_APP_DESC_MAGIC: [u8; 4] = [0x32, 0x54, 0xCD, 0xAB];

/// SPI flash modes encoded in `esp_image_header_t.spi_mode` (byte 2).
pub mod spi_mode {
    /// Quad I/O (4 pins for address & data).
    pub const QIO: u8 = 0x00;
    /// Quad Output (4 pins for data).
    pub const QOUT: u8 = 0x01;
    /// Dual I/O (2 pins for address & data — universal safe mode).
    pub const DIO: u8 = 0x02;
    /// Dual Output (2 pins for data — universal safe mode).
    pub const DOUT: u8 = 0x03;

    /// Returns `true` if `mode` is universally compatible with both Dual and Quad SPI flash wiring.
    pub const fn is_universal_dual(mode: u8) -> bool {
        mode == DIO || mode == DOUT
    }
}

/// Errors returned while parsing or validating an ESP-IDF image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageError {
    /// Buffer is too short or does not start with `0xE9`.
    InvalidMagic,
    /// Segment count is 0 or exceeds 16.
    InvalidSegmentCount(u8),
    /// A segment header or payload extends past the buffer or is not 4-byte aligned.
    TruncatedOrUnalignedSegment,
    /// Declared total image length does not equal the provided slice length.
    LengthMismatch {
        /// Exact length declared by the ESP-IDF header + segments + checksum (+ SHA-256).
        declared: usize,
        /// Actual length of the provided byte slice.
        actual: usize,
    },
    /// Target `chip_id` in the image header does not match expected SoC.
    ChipIdMismatch {
        /// Expected `esp_chip_id_t`.
        expected: u16,
        /// Actual `esp_chip_id_t` found in the image.
        found: u16,
    },
    /// Application binary is missing `esp_app_desc_t` magic `0xABCD5432` at offset 32.
    MissingAppDescriptor,
    /// ESP-IDF XOR checksum byte does not match.
    ChecksumMismatch,
    /// Appended 32-byte SHA-256 trailer does not match `SHA-256(image[0..padded_len])`.
    AppendedHashMismatch,
    /// Full-file SHA-256 digest does not match expected digest.
    ExpectedSha256Mismatch,
    /// SPI flash size code in header is invalid or exceeds physical flash capacity.
    UnsupportedFlashSize(u8),
    /// Bootloader SPI mode would unsafely upgrade a Dual-SPI device to Quad-SPI.
    IncompatibleSpiMode {
        /// SPI mode of the currently installed bootloader.
        current: u8,
        /// SPI mode of the candidate new bootloader.
        candidate: u8,
    },
    /// Bootloader does not fit before the partition table.
    BootloaderTooLarge {
        /// End offset (`bootloader_offset + bootloader.len()`).
        end_offset: u32,
        /// Partition table start offset.
        limit: u32,
    },
}

/// Parsed fields of the 24-byte ESP-IDF image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspImageHeader {
    /// Segment count (`1..=16`).
    pub segment_count: u8,
    /// SPI flash mode (`0=QIO, 1=QOUT, 2=DIO, 3=DOUT`).
    pub spi_mode: u8,
    /// Low nibble of byte 3: chip-specific SPI clock divider / speed code.
    pub spi_speed_code: u8,
    /// High nibble of byte 3: flash size code (`0=1MB, 1=2MB, 2=4MB, 3=8MB, 4=16MB`).
    pub spi_size_code: u8,
    /// Entry point address.
    pub entry_addr: u32,
    /// Target `esp_chip_id_t`.
    pub chip_id: u16,
    /// Minimum supported chip revision byte (`hdr[14]`).
    pub min_chip_rev: u8,
    /// Whether the 32-byte ESP-IDF SHA-256 trailer is appended (`hdr[23] != 0`).
    pub hash_appended: bool,
}

impl EspImageHeader {
    /// Parse the 24-byte ESP-IDF image header from `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, ImageError> {
        if bytes.len() < ESP_IMAGE_HEADER_LEN || bytes[0] != ESP_IMAGE_MAGIC {
            return Err(ImageError::InvalidMagic);
        }
        let segment_count = bytes[1];
        if segment_count == 0 || segment_count > ESP_IMAGE_MAX_SEGMENTS {
            return Err(ImageError::InvalidSegmentCount(segment_count));
        }
        let spi_mode = bytes[2];
        let spi_speed_size = bytes[3];
        let entry_addr = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let chip_id = u16::from_le_bytes([bytes[12], bytes[13]]);
        let min_chip_rev = bytes[14];
        let hash_appended = bytes[23] != 0;

        Ok(Self {
            segment_count,
            spi_mode,
            spi_speed_code: spi_speed_size & 0x0F,
            spi_size_code: spi_speed_size >> 4,
            entry_addr,
            chip_id,
            min_chip_rev,
            hash_appended,
        })
    }

    /// Decode `spi_size_code` into bytes (`1 MiB` .. `128 MiB`), or `None` if unknown.
    pub const fn flash_size_bytes(&self) -> Option<u32> {
        match self.spi_size_code {
            0 => Some(1 * 1024 * 1024),
            1 => Some(2 * 1024 * 1024),
            2 => Some(4 * 1024 * 1024),
            3 => Some(8 * 1024 * 1024),
            4 => Some(16 * 1024 * 1024),
            5 => Some(32 * 1024 * 1024),
            6 => Some(64 * 1024 * 1024),
            7 => Some(128 * 1024 * 1024),
            _ => None,
        }
    }
}

/// Summary of a fully validated ESP-IDF binary image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedImage {
    /// Parsed 24-byte header.
    pub header: EspImageHeader,
    /// Length up to and including the 16-byte-aligned XOR checksum byte.
    pub padded_len: usize,
    /// Exact total image length in bytes (including optional 32-byte SHA-256 trailer).
    pub total_len: usize,
    /// Full-file SHA-256 digest (`SHA-256(image[0..total_len])`).
    pub sha256: [u8; 32],
}

/// Parse only the exact total byte length of an ESP-IDF image from a buffer (which may be larger
/// than the image, e.g., when reading out of a partition or flash slice).
pub fn parse_image_length(data: &[u8]) -> Result<(EspImageHeader, usize, usize), ImageError> {
    let header = EspImageHeader::parse(data)?;
    let mut pos: usize = ESP_IMAGE_HEADER_LEN;

    for _ in 0..header.segment_count {
        let hdr_end = pos
            .checked_add(ESP_SEGMENT_HEADER_LEN)
            .ok_or(ImageError::TruncatedOrUnalignedSegment)?;
        if hdr_end > data.len() {
            return Err(ImageError::TruncatedOrUnalignedSegment);
        }
        let seg_len = u32::from_le_bytes([
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]) as usize;
        if seg_len % 4 != 0 {
            return Err(ImageError::TruncatedOrUnalignedSegment);
        }
        pos = hdr_end
            .checked_add(seg_len)
            .ok_or(ImageError::TruncatedOrUnalignedSegment)?;
        if pos > data.len() {
            return Err(ImageError::TruncatedOrUnalignedSegment);
        }
    }

    // ESP-IDF pads to the next 16-byte boundary with at least 1 byte reserved for the XOR checksum.
    let padded_len = pos
        .checked_add(16)
        .map(|v| v & !15)
        .ok_or(ImageError::TruncatedOrUnalignedSegment)?;
    let total_len = if header.hash_appended {
        padded_len
            .checked_add(ESP_HASH_TRAILER_LEN)
            .ok_or(ImageError::TruncatedOrUnalignedSegment)?
    } else {
        padded_len
    };

    if total_len > data.len() {
        return Err(ImageError::TruncatedOrUnalignedSegment);
    }

    Ok((header, padded_len, total_len))
}

/// Perform full ESP-IDF bootloader-grade validation of an in-memory image slice.
///
/// - When `require_app_desc` is `true`, verifies `esp_app_desc_t.magic_word` (`0xABCD5432`) at
///   offset `32..36` (true for application images, false for 2nd-stage bootloaders).
/// - When `expected_chip_id` is `Some(id)`, verifies `header.chip_id == id`.
/// - When `expected_sha256` is `Some(digest)`, verifies `SHA-256(data) == digest`.
pub fn validate_esp_image(
    data: &[u8],
    expected_chip_id: Option<u16>,
    expected_sha256: Option<&[u8; 32]>,
    require_app_desc: bool,
) -> Result<ValidatedImage, ImageError> {
    let (header, padded_len, total_len) = parse_image_length(data)?;
    if total_len != data.len() {
        return Err(ImageError::LengthMismatch {
            declared: total_len,
            actual: data.len(),
        });
    }

    if let Some(expected) = expected_chip_id {
        if header.chip_id != expected {
            return Err(ImageError::ChipIdMismatch {
                expected,
                found: header.chip_id,
            });
        }
    }

    if require_app_desc {
        if data.len() < 36 || data[32..36] != ESP_APP_DESC_MAGIC {
            return Err(ImageError::MissingAppDescriptor);
        }
    }

    // Verify XOR checksum over all segment payload bytes.
    let mut xor_chk: u8 = ESP_CHECKSUM_MAGIC;
    let mut pos: usize = ESP_IMAGE_HEADER_LEN;
    for _ in 0..header.segment_count {
        let seg_len = u32::from_le_bytes([
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]) as usize;
        pos += ESP_SEGMENT_HEADER_LEN;
        for &b in &data[pos..pos + seg_len] {
            xor_chk ^= b;
        }
        pos += seg_len;
    }

    if data[padded_len - 1] != xor_chk {
        return Err(ImageError::ChecksumMismatch);
    }

    // Verify appended ESP-IDF SHA-256 body trailer (when present) and compute full-file SHA-256.
    let mut hasher = Sha256::new();
    hasher.update(&data[..padded_len]);
    let full_sha256: [u8; 32] = if header.hash_appended {
        let body_digest: [u8; 32] = hasher.clone().finalize().into();
        let trailer = &data[padded_len..total_len];
        if body_digest.as_slice() != trailer {
            return Err(ImageError::AppendedHashMismatch);
        }
        hasher.update(trailer);
        hasher.finalize().into()
    } else {
        hasher.finalize().into()
    };

    if let Some(expected) = expected_sha256 {
        if &full_sha256 != expected {
            return Err(ImageError::ExpectedSha256Mismatch);
        }
    }

    Ok(ValidatedImage {
        header,
        padded_len,
        total_len,
        sha256: full_sha256,
    })
}

/// Verify that a candidate new 2nd-stage bootloader is safe to install on top of the currently
/// running hardware bootloader.
///
/// Safety invariants enforced:
/// 1. `candidate.chip_id == current.chip_id`
/// 2. `candidate.spi_mode` either matches `current.spi_mode` or uses universal Dual-SPI (`DIO` /
///    `DOUT`) — never upgrades a Dual-SPI board to Quad-SPI (`QIO` / `QOUT`).
/// 3. `candidate.flash_size_bytes()` is known and `<= detected_flash_size`.
/// 4. `bootloader_offset + candidate_len <= pt_offset`.
pub fn check_bootloader_compatible(
    current: &EspImageHeader,
    candidate: &EspImageHeader,
    bootloader_offset: u32,
    candidate_len: u32,
    pt_offset: u32,
    detected_flash_size: u32,
) -> Result<(), ImageError> {
    if candidate.chip_id != current.chip_id {
        return Err(ImageError::ChipIdMismatch {
            expected: current.chip_id,
            found: candidate.chip_id,
        });
    }

    if candidate.spi_mode != current.spi_mode && !spi_mode::is_universal_dual(candidate.spi_mode) {
        return Err(ImageError::IncompatibleSpiMode {
            current: current.spi_mode,
            candidate: candidate.spi_mode,
        });
    }

    let declared_size = candidate
        .flash_size_bytes()
        .ok_or(ImageError::UnsupportedFlashSize(candidate.spi_size_code))?;
    if declared_size > detected_flash_size {
        return Err(ImageError::UnsupportedFlashSize(candidate.spi_size_code));
    }

    let end_offset = bootloader_offset
        .checked_add(candidate_len)
        .ok_or(ImageError::BootloaderTooLarge {
            end_offset: u32::MAX,
            limit: pt_offset,
        })?;
    if end_offset > pt_offset {
        return Err(ImageError::BootloaderTooLarge {
            end_offset,
            limit: pt_offset,
        });
    }

    Ok(())
}
