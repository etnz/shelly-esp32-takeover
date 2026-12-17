//! Deterministic pure-Rust ZIP reader and `ZIP_STORED` writer tailored for Shelly OTA archives.
//!
//! Shelly's streaming Mongoose OS / Shelly OS OTA parser requires:
//! - Compression method `0` (`STORED` / uncompressed)
//! - General purpose bit flag `0` (no streaming data descriptor; exact CRC-32 and sizes present
//!   in each Local File Header)
//! - `manifest.json` as the very first archive entry at the archive root (no leading folder)
//! - Deterministic DOS timestamps for reproducible builds

use std::io::Read;

use flate2::read::DeflateDecoder;

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4B50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4B50;
const SIG_END_OF_CENTRAL_DIR: u32 = 0x0605_4B50;

/// Fixed DOS date/time (`2026-01-01 00:00:00`) for byte-reproducible ZIP archives.
const FIXED_DOS_TIME: u16 = 0x0000;
const FIXED_DOS_DATE: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;

/// One entry read from a ZIP archive.
#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub compression_method: u16,
    pub general_purpose_flags: u16,
    pub data: Vec<u8>,
}

/// Write a deterministic, strictly `ZIP_STORED` (uncompressed, flags = 0) archive containing
/// `(name, bytes)` in exact order.
pub fn write_stored_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    if entries.len() > u16::MAX as usize {
        return Err("too many ZIP entries".into());
    }

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(format!("ZIP entry name too long: {name}"));
        }
        let local_offset = u32::try_from(out.len())
            .map_err(|_| "ZIP archive exceeds 4 GiB limit".to_string())?;
        let data_len = u32::try_from(data.len())
            .map_err(|_| format!("ZIP entry '{name}' exceeds 4 GiB limit"))?;
        let crc = crc32fast::hash(data);

        // Local File Header (30 bytes + name)
        out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0u16.to_le_bytes()); // GP flags: 0 (no data descriptor)
        out.extend_from_slice(&0u16.to_le_bytes()); // method: 0 (STORED)
        out.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
        out.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        out.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central Directory File Header (46 bytes + name)
        central_dir.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // GP flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method: STORED
        central_dir.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
        central_dir.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| "ZIP central directory offset exceeds 4 GiB".to_string())?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| "ZIP central directory exceeds 4 GiB".to_string())?;
    out.extend_from_slice(&central_dir);

    // End of Central Directory Record (22 bytes)
    let count = entries.len() as u16;
    out.extend_from_slice(&SIG_END_OF_CENTRAL_DIR.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with CD
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

/// Read all entries from a ZIP archive (supporting both `STORED` method 0 and `DEFLATE` method 8)
/// in archive order, verifying CRC-32 for every entry.
pub fn read_zip(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    if bytes.len() < 22 {
        return Err("file is too small to be a valid ZIP archive".into());
    }

    // Locate End of Central Directory (searching backward from the end, max 64 KiB comment).
    let search_start = bytes.len().saturating_sub(22 + 65535);
    let eocd_pos = (search_start..=bytes.len() - 22)
        .rev()
        .find(|&pos| read_u32_le(bytes, pos) == Some(SIG_END_OF_CENTRAL_DIR))
        .ok_or_else(|| "not a valid ZIP archive (EOCD signature not found)".to_string())?;

    let total_entries = read_u16_le(bytes, eocd_pos + 10).ok_or("truncated EOCD")? as usize;
    let cd_size = read_u32_le(bytes, eocd_pos + 12).ok_or("truncated EOCD")? as usize;
    let cd_offset = read_u32_le(bytes, eocd_pos + 16).ok_or("truncated EOCD")? as usize;

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or("corrupt central directory offset/size")?;
    if cd_end > bytes.len() {
        return Err("central directory extends past end of file".into());
    }

    let mut entries = Vec::with_capacity(total_entries);
    let mut pos = cd_offset;

    for _ in 0..total_entries {
        if pos + 46 > cd_end || read_u32_le(bytes, pos) != Some(SIG_CENTRAL_DIR_HEADER) {
            return Err("invalid central directory entry header".into());
        }
        let flags = read_u16_le(bytes, pos + 8).ok_or("truncated CD")?;
        let method = read_u16_le(bytes, pos + 10).ok_or("truncated CD")?;
        let crc = read_u32_le(bytes, pos + 16).ok_or("truncated CD")?;
        let comp_size = read_u32_le(bytes, pos + 20).ok_or("truncated CD")?;
        let uncomp_size = read_u32_le(bytes, pos + 24).ok_or("truncated CD")?;
        let name_len = read_u16_le(bytes, pos + 28).ok_or("truncated CD")? as usize;
        let extra_len = read_u16_le(bytes, pos + 30).ok_or("truncated CD")? as usize;
        let comment_len = read_u16_le(bytes, pos + 32).ok_or("truncated CD")? as usize;
        let local_offset = read_u32_le(bytes, pos + 42).ok_or("truncated CD")? as usize;

        let name_end = pos + 46 + name_len;
        if name_end + extra_len + comment_len > cd_end {
            return Err("truncated central directory entry".into());
        }
        let name = String::from_utf8(bytes[pos + 46..name_end].to_vec())
            .map_err(|_| "non-UTF-8 ZIP entry filename".to_string())?;
        pos = name_end + extra_len + comment_len;

        // Parse Local File Header to find payload bytes.
        if local_offset + 30 > bytes.len()
            || read_u32_le(bytes, local_offset) != Some(SIG_LOCAL_FILE_HEADER)
        {
            return Err(format!("invalid local file header for '{name}'"));
        }
        let lfh_flags = read_u16_le(bytes, local_offset + 6).ok_or("truncated LFH")?;
        let lfh_name_len = read_u16_le(bytes, local_offset + 26).ok_or("truncated LFH")? as usize;
        let lfh_extra_len = read_u16_le(bytes, local_offset + 28).ok_or("truncated LFH")? as usize;
        let data_start = local_offset + 30 + lfh_name_len + lfh_extra_len;
        let data_end = data_start
            .checked_add(comp_size as usize)
            .ok_or("ZIP entry size overflow")?;
        if data_end > bytes.len() {
            return Err(format!("truncated payload for ZIP entry '{name}'"));
        }
        let raw_payload = &bytes[data_start..data_end];

        let data = match method {
            0 => raw_payload.to_vec(),
            8 => {
                let mut decoder = DeflateDecoder::new(raw_payload);
                let mut buf = Vec::with_capacity(uncomp_size as usize);
                decoder
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("failed to deflate '{name}': {e}"))?;
                buf
            }
            other => {
                return Err(format!(
                    "unsupported ZIP compression method {other} for '{name}'"
                ));
            }
        };

        if data.len() != uncomp_size as usize {
            return Err(format!(
                "ZIP entry '{name}' size mismatch: expected {uncomp_size}, got {}",
                data.len()
            ));
        }
        let actual_crc = crc32fast::hash(&data);
        if actual_crc != crc {
            return Err(format!(
                "ZIP entry '{name}' CRC-32 mismatch: expected 0x{crc:08x}, got 0x{actual_crc:08x}"
            ));
        }

        entries.push(ZipEntry {
            name,
            compression_method: method,
            general_purpose_flags: flags | lfh_flags,
            data,
        });
    }

    Ok(entries)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
