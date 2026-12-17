//! Pure-Rust ELF32 -> ESP-IDF application binary (`.bin`) converter.
//!
//! Converts a linked ESP32 / ESP32-C3 / ESP32-C6 / ESP32-S3 ELF executable into a standard
//! ESP-IDF `0xE9` application binary with proper 64 KiB MMU page alignment for Flash-mapped
//! (`DROM`/`IROM`) segments, RAM segment gap packing, 16-byte-aligned XOR checksum, and appended
//! 32-byte SHA-256 trailer — removing any external `espflash` / `esptool` build dependency.

use std::collections::VecDeque;

use migration_core::{
    MMU_PAGE_ALIGN, chip_id,
    image::{
        ESP_CHECKSUM_MAGIC, ESP_IMAGE_HEADER_LEN, ESP_IMAGE_MAGIC, ESP_IMAGE_MAX_SEGMENTS,
        ESP_SEGMENT_HEADER_LEN, spi_mode, validate_esp_image,
    },
};
use object::{
    LittleEndian,
    elf::PT_LOAD,
    read::elf::{ElfFile32, ProgramHeader},
};
use sha2::{Digest, Sha256};

const MMU_PAGE_SIZE: usize = MMU_PAGE_ALIGN as usize;

/// Options controlling the 24-byte ESP-IDF image header emitted by [`elf_to_esp_idf_bin`].
#[derive(Debug, Clone, Copy)]
pub struct Elf2BinOptions {
    pub chip_id: u16,
    pub spi_mode: u8,
    pub spi_speed_code: u8,
    pub spi_size_code: u8,
    pub min_chip_rev: u8,
}

#[derive(Debug, Clone)]
struct Segment {
    vaddr: u32,
    data: Vec<u8>,
}

/// Parse `--flash-mode` CLI string into the ESP-IDF `spi_mode` byte.
pub fn parse_flash_mode(s: &str) -> Result<u8, String> {
    match s.to_ascii_lowercase().as_str() {
        "qio" => Ok(spi_mode::QIO),
        "qout" => Ok(spi_mode::QOUT),
        "dio" => Ok(spi_mode::DIO),
        "dout" => Ok(spi_mode::DOUT),
        other => Err(format!(
            "unsupported flash mode '{other}' (expected qio, qout, dio, or dout)"
        )),
    }
}

/// Parse `--flash-size` CLI string into the ESP-IDF high-nibble size code.
pub fn parse_flash_size_code(s: &str) -> Result<u8, String> {
    match s.to_ascii_lowercase().as_str() {
        "1mb" => Ok(0),
        "2mb" => Ok(1),
        "4mb" => Ok(2),
        "8mb" => Ok(3),
        "16mb" => Ok(4),
        "32mb" => Ok(5),
        other => Err(format!(
            "unsupported flash size '{other}' (expected 1mb, 2mb, 4mb, 8mb, 16mb, or 32mb)"
        )),
    }
}

/// Parse `--flash-freq` CLI string into the chip-specific ESP-IDF low-nibble SPI clock divider code.
pub fn parse_flash_freq_code(chip: u16, s: &str) -> Result<u8, String> {
    let lower = s.to_ascii_lowercase();
    match chip {
        // ESP32-C6 / ESP32-H2 use ESP-IDF's newer clock divider encoding (0 = 80 MHz, 1 = 40 MHz, 2 = 20 MHz).
        chip_id::ESP32C6 | chip_id::ESP32H2 => match lower.as_str() {
            "80mhz" | "80m" => Ok(0x0),
            "40mhz" | "40m" => Ok(0x1),
            "20mhz" | "20m" => Ok(0x2),
            other => Err(format!(
                "unsupported flash freq '{other}' for ESP32-C6/H2 (expected 80mhz, 40mhz, or 20mhz)"
            )),
        },
        // ESP32 / ESP32-C3 / ESP32-S3 / ESP32-C2 encoding (0xF = 80 MHz, 0x0 = 40 MHz, 0x1 = 26 MHz, 0x2 = 20 MHz).
        _ => match lower.as_str() {
            "80mhz" | "80m" => Ok(0xF),
            "40mhz" | "40m" => Ok(0x0),
            "26mhz" | "26m" => Ok(0x1),
            "20mhz" | "20m" => Ok(0x2),
            other => Err(format!(
                "unsupported flash freq '{other}' (expected 80mhz, 40mhz, 26mhz, or 20mhz)"
            )),
        },
    }
}

/// Returns `true` if `vaddr` lies in the chip's XIP Flash-mapped `DROM` or `IROM` address space.
fn is_flash_mapped(chip: u16, vaddr: u32) -> bool {
    match chip {
        chip_id::ESP32C6 => (0x4200_0000..0x4300_0000).contains(&vaddr),
        chip_id::ESP32C3 => {
            (0x3C00_0000..0x3C80_0000).contains(&vaddr)
                || (0x4200_0000..0x4280_0000).contains(&vaddr)
        }
        chip_id::ESP32 => {
            (0x3F40_0000..0x3F80_0000).contains(&vaddr)
                || (0x400D_0000..0x4040_0000).contains(&vaddr)
        }
        chip_id::ESP32S3 => {
            (0x3C00_0000..0x3E00_0000).contains(&vaddr)
                || (0x4200_0000..0x4400_0000).contains(&vaddr)
        }
        chip_id::ESP32C2 => {
            (0x3C00_0000..0x3C40_0000).contains(&vaddr)
                || (0x4200_0000..0x4240_0000).contains(&vaddr)
        }
        chip_id::ESP32H2 => (0x4200_0000..0x4300_0000).contains(&vaddr),
        _ => false,
    }
}

/// Convert a 32-bit little-endian ESP32 ELF executable into a self-verified ESP-IDF application
/// binary (`.bin`).
pub fn elf_to_esp_idf_bin(elf_bytes: &[u8], opts: Elf2BinOptions) -> Result<Vec<u8>, String> {
    let elf = ElfFile32::<LittleEndian>::parse(elf_bytes)
        .map_err(|e| format!("failed to parse ELF32 image: {e}"))?;
    let entry_addr = elf.elf_header().e_entry.get(LittleEndian);

    // 1. Collect all non-empty PT_LOAD program headers.
    let mut raw_segments = Vec::new();
    for phdr in elf.elf_program_headers() {
        if phdr.p_type(LittleEndian) != PT_LOAD {
            continue;
        }
        let filesz = phdr.p_filesz(LittleEndian) as usize;
        if filesz == 0 {
            continue;
        }
        let vaddr = phdr.p_vaddr(LittleEndian);
        let data = phdr
            .data(LittleEndian, elf_bytes)
            .map_err(|_| format!("ELF PT_LOAD segment at 0x{vaddr:08x} extends past EOF"))?;
        raw_segments.push(Segment {
            vaddr,
            data: data.to_vec(),
        });
    }

    if raw_segments.is_empty() {
        return Err("ELF image contains no loadable PT_LOAD segments".into());
    }

    // 2. Sort by vaddr and merge strictly contiguous segments of the same class (flash vs RAM).
    raw_segments.sort_by_key(|s| s.vaddr);
    let mut flash_segments: Vec<Segment> = Vec::new();
    let mut ram_segments: Vec<Segment> = Vec::new();

    for seg in raw_segments {
        let is_flash = is_flash_mapped(opts.chip_id, seg.vaddr);
        let target_list = if is_flash {
            &mut flash_segments
        } else {
            &mut ram_segments
        };

        if let Some(prev) = target_list.last_mut() {
            if prev.vaddr.checked_add(prev.data.len() as u32) == Some(seg.vaddr) {
                prev.data.extend_from_slice(&seg.data);
                continue;
            }
        }
        target_list.push(seg);
    }

    // 4-byte zero-pad every merged segment (required by ESP-IDF bootloader).
    for seg in flash_segments.iter_mut().chain(ram_segments.iter_mut()) {
        let aligned = (seg.data.len() + 3) & !3;
        seg.data.resize(aligned, 0);
    }

    if flash_segments.is_empty() {
        return Err("ELF image contains no Flash-mapped (DROM/IROM) segments".into());
    }

    // 3. Emit segments: align each Flash segment to its exact 64 KiB MMU page offset by packing
    //    RAM segments (splitting when needed) or zero-padding segments into any alignment gap.
    let mut out = vec![0u8; ESP_IMAGE_HEADER_LEN];
    let mut ram_queue: VecDeque<Segment> = ram_segments.into();
    let mut emitted_segments: Vec<Segment> = Vec::new();

    for fseg in flash_segments {
        let target_mod = (fseg.vaddr as usize) % MMU_PAGE_SIZE;

        while (out.len() + ESP_SEGMENT_HEADER_LEN) % MMU_PAGE_SIZE != target_mod {
            let cur_data_mod = (out.len() + ESP_SEGMENT_HEADER_LEN) % MMU_PAGE_SIZE;
            let mut gap = (target_mod + MMU_PAGE_SIZE - cur_data_mod) % MMU_PAGE_SIZE;
            if gap < ESP_SEGMENT_HEADER_LEN {
                gap += MMU_PAGE_SIZE;
            }
            let payload_budget = gap - ESP_SEGMENT_HEADER_LEN;

            if let Some(mut rseg) = ram_queue.pop_front() {
                if rseg.data.len() <= payload_budget {
                    emit_segment(&mut out, &mut emitted_segments, rseg);
                } else if payload_budget > 0 {
                    let tail_data = rseg.data.split_off(payload_budget);
                    let tail_vaddr = rseg.vaddr + payload_budget as u32;
                    emit_segment(&mut out, &mut emitted_segments, rseg);
                    ram_queue.push_front(Segment {
                        vaddr: tail_vaddr,
                        data: tail_data,
                    });
                } else {
                    // Exact 8-byte gap remaining: emit 0-byte padding segment and keep RAM segment.
                    ram_queue.push_front(rseg);
                    emit_segment(
                        &mut out,
                        &mut emitted_segments,
                        Segment {
                            vaddr: 0,
                            data: Vec::new(),
                        },
                    );
                }
            } else {
                // No RAM segments left: emit zero-filled padding segment at load_addr = 0.
                emit_segment(
                    &mut out,
                    &mut emitted_segments,
                    Segment {
                        vaddr: 0,
                        data: vec![0u8; payload_budget],
                    },
                );
            }
        }

        emit_segment(&mut out, &mut emitted_segments, fseg);
    }

    // 4. Emit any remaining RAM segments after the Flash segments.
    while let Some(rseg) = ram_queue.pop_front() {
        emit_segment(&mut out, &mut emitted_segments, rseg);
    }

    if emitted_segments.len() > ESP_IMAGE_MAX_SEGMENTS as usize {
        return Err(format!(
            "image requires {} segments, exceeding ESP-IDF maximum of {ESP_IMAGE_MAX_SEGMENTS}",
            emitted_segments.len()
        ));
    }

    // 5. Fill 24-byte ESP-IDF image header.
    let mut hdr = [0u8; ESP_IMAGE_HEADER_LEN];
    hdr[0] = ESP_IMAGE_MAGIC;
    hdr[1] = emitted_segments.len() as u8;
    hdr[2] = opts.spi_mode;
    hdr[3] = (opts.spi_size_code << 4) | (opts.spi_speed_code & 0x0F);
    hdr[4..8].copy_from_slice(&entry_addr.to_le_bytes());
    hdr[8] = 0xEE; // WP pin disabled (standard ESP-IDF default)
    hdr[12..14].copy_from_slice(&opts.chip_id.to_le_bytes());
    hdr[14] = opts.min_chip_rev;
    hdr[23] = 1; // hash_appended = 1
    out[..ESP_IMAGE_HEADER_LEN].copy_from_slice(&hdr);

    // 6. Compute ESP-IDF XOR checksum over all segment payload bytes and pad to 16-byte boundary.
    let mut xor_chk = ESP_CHECKSUM_MAGIC;
    for seg in &emitted_segments {
        for &b in &seg.data {
            xor_chk ^= b;
        }
    }
    let padded_len = (out.len() + 16) & !15;
    out.resize(padded_len, 0);
    out[padded_len - 1] = xor_chk;

    // 7. Append 32-byte SHA-256 over image body [0..padded_len].
    let body_hash: [u8; 32] = Sha256::digest(&out[..padded_len]).into();
    out.extend_from_slice(&body_hash);

    // 8. Self-verify with migration-core before returning.
    validate_esp_image(&out, Some(opts.chip_id), None, true)
        .map_err(|e| format!("internal error: generated ESP-IDF binary failed validation: {e:?}"))?;

    Ok(out)
}

fn emit_segment(out: &mut Vec<u8>, list: &mut Vec<Segment>, seg: Segment) {
    out.extend_from_slice(&seg.vaddr.to_le_bytes());
    out.extend_from_slice(&(seg.data.len() as u32).to_le_bytes());
    out.extend_from_slice(&seg.data);
    list.push(seg);
}
