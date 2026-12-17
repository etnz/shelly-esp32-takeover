//! Pure-Rust ESP-IDF partition table CSV -> 4096-byte binary compiler & validator.

use migration_core::{
    FLASH_SECTOR_SIZE, FlashRange,
    partition::{
        PartitionEntry, encode_partition_table_bin, types, validate_standard_partition_table,
    },
};

/// Parse a standard ESP-IDF `partitions.csv` text into a 4096-byte MD5-checksummed binary sector
/// and validate all standard dual-OTA invariants against `flash_size`.
pub fn compile_partition_csv(
    csv: &str,
    flash_size: u32,
) -> Result<[u8; FLASH_SECTOR_SIZE], String> {
    let mut entries = Vec::new();
    let mut next_auto_offset: u32 = 0x0000_9000;

    for (line_idx, raw_line) in csv.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(|c| c.trim()).collect();
        if cols.len() < 5 {
            return Err(format!(
                "line {line_no}: expected at least 5 CSV columns (Name, Type, SubType, Offset, Size)"
            ));
        }

        let name = cols[0];
        if name.is_empty() || name.len() > 15 {
            return Err(format!(
                "line {line_no}: partition name '{name}' must be 1..=15 ASCII bytes"
            ));
        }
        let mut label = [0u8; 16];
        label[..name.len()].copy_from_slice(name.as_bytes());

        let raw_type = parse_type(cols[1])
            .ok_or_else(|| format!("line {line_no}: unknown partition type '{}'", cols[1]))?;
        let raw_subtype = parse_subtype(raw_type, cols[2])
            .ok_or_else(|| format!("line {line_no}: unknown partition subtype '{}'", cols[2]))?;

        let size = parse_size(cols[4])
            .ok_or_else(|| format!("line {line_no}: invalid partition size '{}'", cols[4]))?;

        let offset = if cols[3].is_empty() {
            let align = if raw_type == types::TYPE_APP {
                0x10000
            } else {
                0x1000
            };
            (next_auto_offset + align - 1) & !(align - 1)
        } else {
            parse_size(cols[3])
                .ok_or_else(|| format!("line {line_no}: invalid offset '{}'", cols[3]))?
        };
        next_auto_offset = offset
            .checked_add(size)
            .ok_or_else(|| format!("line {line_no}: offset + size overflow"))?;

        let flags = if cols.len() >= 6 && !cols[5].is_empty() {
            parse_flags(cols[5])
                .ok_or_else(|| format!("line {line_no}: unknown flags '{}'", cols[5]))?
        } else {
            0
        };

        entries.push(PartitionEntry {
            raw_type,
            raw_subtype,
            range: FlashRange::new(offset, size),
            label,
            flags,
        });
    }

    let bin = encode_partition_table_bin(&entries)
        .map_err(|e| format!("failed to encode partition table: {e:?}"))?;

    validate_standard_partition_table(&bin, flash_size)
        .map_err(|e| format!("partition table failed standard dual-OTA validation: {e:?}"))?;

    Ok(bin)
}

fn parse_type(s: &str) -> Option<u8> {
    match s.to_ascii_lowercase().as_str() {
        "app" => Some(types::TYPE_APP),
        "data" => Some(types::TYPE_DATA),
        other => parse_u8(other),
    }
}

fn parse_subtype(raw_type: u8, s: &str) -> Option<u8> {
    let lower = s.to_ascii_lowercase();
    match raw_type {
        types::TYPE_APP => match lower.as_str() {
            "factory" => Some(types::SUBTYPE_APP_FACTORY),
            "ota_0" => Some(types::SUBTYPE_APP_OTA0),
            "ota_1" => Some(types::SUBTYPE_APP_OTA1),
            "test" => Some(0x20),
            other => {
                if let Some(rest) = other.strip_prefix("ota_") {
                    let n: u8 = rest.parse().ok()?;
                    if n < 16 {
                        return Some(0x10 + n);
                    }
                }
                parse_u8(other)
            }
        },
        types::TYPE_DATA => match lower.as_str() {
            "ota" => Some(types::SUBTYPE_DATA_OTA),
            "phy" => Some(types::SUBTYPE_DATA_PHY),
            "nvs" => Some(types::SUBTYPE_DATA_NVS),
            "coredump" => Some(0x03),
            "nvs_keys" => Some(0x04),
            "efuse" => Some(0x05),
            "undefined" => Some(0x06),
            "esphttpd" => Some(0x80),
            "fat" => Some(0x81),
            "spiffs" => Some(types::SUBTYPE_DATA_SPIFFS),
            "littlefs" => Some(0x83),
            other => parse_u8(other),
        },
        _ => parse_u8(&lower),
    }
}

fn parse_flags(s: &str) -> Option<u32> {
    let mut flags = 0u32;
    for tok in s.split(':') {
        match tok.trim().to_ascii_lowercase().as_str() {
            "" => {}
            "encrypted" => flags |= 0x01,
            "readonly" => flags |= 0x02,
            _ => return None,
        }
    }
    Some(flags)
}

fn parse_u8(s: &str) -> Option<u8> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u8>().ok()
    }
}

fn parse_size(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if let Some(k) = s.strip_suffix('K').or_else(|| s.strip_suffix('k')) {
        return k.parse::<u32>().ok()?.checked_mul(1024);
    }
    if let Some(m) = s.strip_suffix('M').or_else(|| s.strip_suffix('m')) {
        return m.parse::<u32>().ok()?.checked_mul(1024 * 1024);
    }
    s.parse::<u32>().ok()
}
