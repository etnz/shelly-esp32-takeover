//! Shelly OTA `manifest.json` packaging, official-archive derivation, and archive verification.

use std::collections::BTreeMap;

use migration_core::{
    STANDARD_PARTITION_TABLE_OFFSET,
    bundle::{ValidatedBundleSummary, find_embedded_bundle_in_image, validate_bundle_offline},
    image::{EspImageHeader, validate_esp_image},
    partition::parse_and_verify_md5,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    registry::{DeviceEntry, platform_to_chip_id},
    sha1::{hex_lower, sha1_digest},
    zip_io::{read_zip, write_stored_zip},
};

/// Minimal Shelly `manifest.json` schema (for reading official packages and writing Stage 1 OTA
/// packages).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellyManifest {
    pub name: String,
    pub platform: String,
    pub version: String,
    pub build_id: String,
    pub build_timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compatible: Option<String>,
    pub parts: BTreeMap<String, ManifestPart>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestPart {
    #[serde(rename = "type")]
    pub part_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<u32>,
    pub size: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cs_sha1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cs_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ptn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fill: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs_size: Option<u32>,
}

/// Target device metadata used to construct a Shelly OTA archive.
#[derive(Debug, Clone)]
pub struct TargetDeviceMetadata {
    pub name: String,
    pub platform: String,
    pub compatible: Option<String>,
    pub app_src: String,
    pub app_ptn: String,
    pub max_app_size: u32,
    pub expected_flash_size: Option<u32>,
    pub official_boot_header: Option<EspImageHeader>,
}

impl From<&DeviceEntry> for TargetDeviceMetadata {
    fn from(d: &DeviceEntry) -> Self {
        let expected_flash_size = d.target.rsplit('-').next().and_then(|s| match s {
            "4mb" => Some(4 * 1024 * 1024),
            "8mb" => Some(8 * 1024 * 1024),
            "16mb" => Some(16 * 1024 * 1024),
            _ => None,
        });
        Self {
            name: d.id.clone(),
            platform: d.platform.clone(),
            compatible: d.compatible.clone(),
            app_src: d.resolved_app_src(),
            app_ptn: d.resolved_app_ptn().to_string(),
            max_app_size: d.max_app_size,
            expected_flash_size,
            official_boot_header: None,
        }
    }
}

/// Derive target device metadata directly from an official Shelly OTA ZIP archive, validating
/// every part checksum inside the official archive first.
pub fn derive_metadata_from_official_zip(zip_bytes: &[u8]) -> Result<TargetDeviceMetadata, String> {
    let entries = read_zip(zip_bytes)?;
    let manifest = parse_and_verify_archive_manifest(&entries)?;

    let app_part = manifest
        .parts
        .get("app")
        .ok_or_else(|| "official archive manifest lacks 'app' part".to_string())?;
    let app_src = app_part
        .src
        .clone()
        .unwrap_or_else(|| format!("{}.bin", manifest.name));
    let app_ptn = app_part
        .ptn
        .clone()
        .unwrap_or_else(|| "app_0".to_string());

    // Determine exact app slot capacity from official `partition-table.bin` if present.
    let mut max_app_size = 0x18_0000u32; // conservative fallback (1.5 MiB)
    if let Some(pt_part) = manifest.parts.get("pt") {
        if let Some(pt_src) = pt_part.src.as_deref() {
            if let Some(pt_entry) = entries.iter().find(|e| e.name == pt_src) {
                let mut discovered_slot_size = None;
                parse_and_verify_md5(&pt_entry.data, |pe| {
                    let lbl = std::str::from_utf8(pe.label_bytes()).unwrap_or("");
                    if lbl == app_ptn {
                        discovered_slot_size = Some(pe.range.size);
                    }
                })
                .map_err(|e| format!("official partition table invalid: {e:?}"))?;
                if let Some(sz) = discovered_slot_size {
                    max_app_size = sz;
                }
            }
        }
    }

    // Extract official bootloader header if present for additional cross-checking.
    let mut official_boot_header = None;
    let mut expected_flash_size = None;
    if let Some(boot_part) = manifest.parts.get("boot") {
        if let Some(boot_src) = boot_part.src.as_deref() {
            if let Some(boot_entry) = entries.iter().find(|e| e.name == boot_src) {
                if let Ok(hdr) = EspImageHeader::parse(&boot_entry.data) {
                    expected_flash_size = hdr.flash_size_bytes();
                    official_boot_header = Some(hdr);
                }
            }
        }
    }

    Ok(TargetDeviceMetadata {
        name: manifest.name,
        platform: manifest.platform,
        compatible: manifest.compatible,
        app_src,
        app_ptn,
        max_app_size,
        expected_flash_size,
        official_boot_header,
    })
}

/// Package a validated generic Stage 1 `.bin` firmware together with target device metadata into a
/// valid, deterministic, uncompressed (`ZIP_STORED`) Shelly OTA `.zip` archive.
///
/// Validates BOTH the outer Stage 1 ESP-IDF image AND all three embedded payloads (`bootloader`,
/// `partition_table`, and `final_app`) carried in its `SHLYTKV1` bundle.
pub fn package_shelly_ota_zip(
    meta: &TargetDeviceMetadata,
    stage1_bin: &[u8],
    version: &str,
    build_id: &str,
    build_timestamp: &str,
) -> Result<(Vec<u8>, ShellyManifest, ValidatedBundleSummary), String> {
    let expected_chip = platform_to_chip_id(&meta.platform)?;

    // 1. Strictly validate the outer Stage 1 ESP-IDF app image.
    let validated = validate_esp_image(stage1_bin, Some(expected_chip), None, true)
        .map_err(|e| format!("Stage 1 binary failed ESP-IDF image validation: {e:?}"))?;

    if stage1_bin.len() as u32 > meta.max_app_size {
        return Err(format!(
            "Stage 1 binary ({} bytes) exceeds target device '{}' app slot capacity ({} bytes)",
            stage1_bin.len(),
            meta.name,
            meta.max_app_size
        ));
    }

    // 2. Locate and cryptographically verify all three embedded payloads (bootloader, partition
    //    table, final BLE OTA firmware) inside the Stage 1 binary.
    let embedded = find_embedded_bundle_in_image(stage1_bin).map_err(|e| {
        format!(
            "Stage 1 binary is missing a valid embedded SHLYTKV1 payload bundle: {e:?}"
        )
    })?;
    if embedded.chip_id != expected_chip {
        return Err(format!(
            "embedded payload bundle targets chip_id 0x{:04x}, but device '{}' expects 0x{:04x}",
            embedded.chip_id, meta.name, expected_chip
        ));
    }
    if let Some(expected_flash) = meta.expected_flash_size {
        if embedded.target_flash_size != expected_flash {
            return Err(format!(
                "embedded payload bundle targets {} MiB flash, but device '{}' expects {} MiB flash",
                embedded.target_flash_size / (1024 * 1024),
                meta.name,
                expected_flash / (1024 * 1024)
            ));
        }
    }

    let bundle_summary =
        validate_bundle_offline(&embedded, meta.official_boot_header.as_ref()).map_err(|e| {
            format!("embedded payload verification failed inside Stage 1 binary: {e:?}")
        })?;

    let app_sha256 = hex_lower(&validated.sha256);
    let app_sha1 = hex_lower(&sha1_digest(stage1_bin));

    let mut parts = BTreeMap::new();
    parts.insert(
        "app".to_string(),
        ManifestPart {
            part_type: "app".to_string(),
            src: Some(meta.app_src.clone()),
            addr: None,
            size: stage1_bin.len() as u32,
            cs_sha1: Some(app_sha1),
            cs_sha256: Some(app_sha256),
            encrypt: Some(true),
            ptn: Some(meta.app_ptn.clone()),
            fill: None,
            min_version: None,
            fs_size: None,
        },
    );

    let manifest = ShellyManifest {
        name: meta.name.clone(),
        platform: meta.platform.clone(),
        version: version.to_string(),
        build_id: build_id.to_string(),
        build_timestamp: build_timestamp.to_string(),
        compatible: meta.compatible.clone(),
        parts,
    };

    let manifest_json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("failed to serialize manifest.json: {e}"))?;

    // CRITICAL: `manifest.json` MUST be the very first entry, and all entries MUST be ZIP_STORED!
    let zip_bytes = write_stored_zip(&[
        ("manifest.json", &manifest_json),
        (&meta.app_src, stage1_bin),
    ])?;

    // Self-verify the generated ZIP before returning it.
    let roundtrip = read_zip(&zip_bytes)?;
    if roundtrip.first().map(|e| e.name.as_str()) != Some("manifest.json") {
        return Err("internal error: manifest.json is not first entry in generated ZIP".into());
    }
    if roundtrip.iter().any(|e| e.compression_method != 0) {
        return Err("internal error: non-STORED entry in generated ZIP".into());
    }
    let _ = parse_and_verify_archive_manifest(&roundtrip)?;

    Ok((zip_bytes, manifest, bundle_summary))
}

/// Inspect and cryptographically verify any Shelly OTA ZIP archive (official or generated).
pub fn inspect_shelly_ota_zip(zip_bytes: &[u8]) -> Result<String, String> {
    let entries = read_zip(zip_bytes)?;
    let manifest = parse_and_verify_archive_manifest(&entries)?;

    let mut out = String::new();
    out.push_str(&format!(
        "Device:     {} (platform: {}, version: {})\n",
        manifest.name, manifest.platform, manifest.version
    ));
    out.push_str(&format!("Build ID:   {}\n", manifest.build_id));
    if let Some(compat) = &manifest.compatible {
        out.push_str(&format!("Compatible: {compat}\n"));
    }

    let first_is_manifest = entries.first().map(|e| e.name.as_str()) == Some("manifest.json");
    let all_stored = entries.iter().all(|e| e.compression_method == 0);
    let no_data_desc = entries.iter().all(|e| (e.general_purpose_flags & 0x0008) == 0);
    out.push_str(&format!(
        "ZIP checks: manifest-first={first_is_manifest} all-stored={all_stored} no-data-desc={no_data_desc} entries={}\n",
        entries.len()
    ));

    out.push_str("Parts:\n");
    for (key, part) in &manifest.parts {
        let src_desc = part
            .src
            .as_deref()
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("(fill 0x{:02x})", part.fill.unwrap_or(0xFF)));
        let addr_desc = part
            .addr
            .map(|a| format!("0x{a:06x}"))
            .unwrap_or_else(|| "-".to_string());
        let ptn_desc = part.ptn.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "  {key:<8} type={:<8} size={:>8}  addr={:<8}  ptn={:<8}  src={src_desc}\n",
            part.part_type, part.size, addr_desc, ptn_desc
        ));
    }

    // Show ESP-IDF header info for `boot` and `app`, plus embedded SHLYTKV1 bundle if present.
    for key in ["boot", "app"] {
        if let Some(part) = manifest.parts.get(key) {
            if let Some(src) = part.src.as_deref() {
                if let Some(e) = entries.iter().find(|ze| ze.name == src) {
                    if let Ok(hdr) = EspImageHeader::parse(&e.data) {
                        out.push_str(&format!(
                            "  [{key}] ESP header: chip_id=0x{:04x} segs={} spi_mode={} spi_speed=0x{:x} flash_size={}MB hash_appended={}\n",
                            hdr.chip_id,
                            hdr.segment_count,
                            hdr.spi_mode,
                            hdr.spi_speed_code,
                            hdr.flash_size_bytes().unwrap_or(0) / (1024 * 1024),
                            hdr.hash_appended
                        ));
                    }
                    if key == "app" {
                        if let Ok(bundle) = find_embedded_bundle_in_image(&e.data) {
                            let summary = validate_bundle_offline(&bundle, None).map_err(|err| {
                                format!("embedded SHLYTKV1 bundle invalid: {err:?}")
                            })?;
                            out.push_str("Embedded Stage 1 payloads (SHLYTKV1 — ALL VERIFIED):\n");
                            out.push_str(&format!(
                                "  bootloader:      {} bytes @ 0x{:x} (spi_mode={} flash={}MB sha256={})\n",
                                summary.bootloader.total_len,
                                bundle.bootloader_offset,
                                summary.bootloader.header.spi_mode,
                                summary.bootloader.header.flash_size_bytes().unwrap_or(0) / (1024 * 1024),
                                hex_lower(&summary.bootloader.sha256)
                            ));
                            out.push_str(&format!(
                                "  partition_table: {} bytes @ 0x{:x} (ota_0=0x{:x}/{}KiB ota_1=0x{:x}/{}KiB sha256={})\n",
                                bundle.partition_table.len(),
                                STANDARD_PARTITION_TABLE_OFFSET,
                                summary.layout.ota_0.offset,
                                summary.layout.ota_0.size / 1024,
                                summary.layout.ota_1.offset,
                                summary.layout.ota_1.size / 1024,
                                hex_lower(&summary.partition_table_sha256)
                            ));
                            out.push_str(&format!(
                                "  final_app:       {} bytes (chip_id=0x{:04x} sha256={})\n",
                                summary.final_app.total_len,
                                summary.final_app.header.chip_id,
                                hex_lower(&summary.final_app.sha256)
                            ));
                        }
                    }
                }
            }
        }
    }

    // Print partition table entries if present as a top-level official part.
    if let Some(pt_part) = manifest.parts.get("pt") {
        if let Some(src) = pt_part.src.as_deref() {
            if let Some(e) = entries.iter().find(|ze| ze.name == src) {
                out.push_str(&format!(
                    "Partition table (addr=0x{:x}):\n",
                    pt_part.addr.unwrap_or(0x10000)
                ));
                let _ = parse_and_verify_md5(&e.data, |pe| {
                    let lbl = std::str::from_utf8(pe.label_bytes()).unwrap_or("?");
                    out.push_str(&format!(
                        "  {lbl:<16} type=0x{:02x} sub=0x{:02x} offset=0x{:08x} size=0x{:08x} ({} KiB)\n",
                        pe.raw_type,
                        pe.raw_subtype,
                        pe.range.offset,
                        pe.range.size,
                        pe.range.size / 1024
                    ));
                });
            }
        }
    }

    out.push_str("Integrity:  ALL part sizes and SHA-256 checksums verified OK\n");
    Ok(out)
}

fn parse_and_verify_archive_manifest(
    entries: &[crate::zip_io::ZipEntry],
) -> Result<ShellyManifest, String> {
    let manifest_entry = entries
        .iter()
        .find(|e| e.name == "manifest.json")
        .ok_or_else(|| "archive does not contain manifest.json at root".to_string())?;
    let manifest: ShellyManifest = serde_json::from_slice(&manifest_entry.data)
        .map_err(|e| format!("invalid manifest.json: {e}"))?;

    for (key, part) in &manifest.parts {
        let Some(src) = part.src.as_deref() else {
            continue; // fill-only part such as `nvs`
        };
        let file = entries
            .iter()
            .find(|e| e.name == src)
            .ok_or_else(|| format!("part '{key}' references missing file '{src}'"))?;
        if file.data.len() as u32 != part.size {
            return Err(format!(
                "part '{key}' size mismatch: file has {} bytes, manifest declares {}",
                file.data.len(),
                part.size
            ));
        }
        if let Some(expected_sha256) = &part.cs_sha256 {
            let actual = hex_lower(&Sha256::digest(&file.data));
            if !actual.eq_ignore_ascii_case(expected_sha256) {
                return Err(format!(
                    "part '{key}' SHA-256 mismatch: expected {expected_sha256}, got {actual}"
                ));
            }
        }
        if let Some(expected_sha1) = &part.cs_sha1 {
            let actual = hex_lower(&sha1_digest(&file.data));
            if !actual.eq_ignore_ascii_case(expected_sha1) {
                return Err(format!(
                    "part '{key}' SHA-1 mismatch: expected {expected_sha1}, got {actual}"
                ));
            }
        }
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition_csv::compile_partition_csv;
    use crate::registry::load_registry;
    use migration_core::{
        bundle::encode_bundle_header,
        chip_id,
        image::{ESP_APP_DESC_MAGIC, ESP_CHECKSUM_MAGIC, ESP_IMAGE_MAGIC, spi_mode},
    };

    fn make_esp_image(chip: u16, size_code: u8, is_app: bool, extra_payload: &[u8]) -> Vec<u8> {
        let mut img = Vec::new();
        let mut hdr = [0u8; 24];
        hdr[0] = ESP_IMAGE_MAGIC;
        hdr[1] = 1;
        hdr[2] = spi_mode::DIO;
        hdr[3] = size_code << 4;
        hdr[12..14].copy_from_slice(&chip.to_le_bytes());
        hdr[23] = 1;
        img.extend_from_slice(&hdr);

        let mut payload = vec![0x42u8; 64];
        if is_app {
            payload[0..4].copy_from_slice(&ESP_APP_DESC_MAGIC);
        }
        payload.extend_from_slice(extra_payload);
        let aligned = (payload.len() + 3) & !3;
        payload.resize(aligned, 0);

        img.extend_from_slice(&0x4200_0020u32.to_le_bytes());
        img.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        img.extend_from_slice(&payload);

        let chk = payload.iter().fold(ESP_CHECKSUM_MAGIC, |acc, &b| acc ^ b);
        let padded = (img.len() + 16) & !15;
        img.resize(padded, 0);
        img[padded - 1] = chk;
        let hash: [u8; 32] = Sha256::digest(&img[..padded]).into();
        img.extend_from_slice(&hash);
        img
    }

    fn make_stage1_with_bundle(chip: u16, flash_size: u32, size_code: u8, csv: &str) -> Vec<u8> {
        let bl = make_esp_image(chip, size_code, false, &[]);
        let pt = compile_partition_csv(csv, flash_size).unwrap();
        let final_app = make_esp_image(chip, size_code, true, &[]);

        let bl_sha: [u8; 32] = Sha256::digest(&bl).into();
        let pt_sha: [u8; 32] = Sha256::digest(pt).into();
        let app_sha: [u8; 32] = Sha256::digest(&final_app).into();

        let hdr = encode_bundle_header(
            chip,
            flash_size,
            chip_id::bootloader_offset(chip).unwrap(),
            bl.len() as u32,
            &bl_sha,
            pt.len() as u32,
            &pt_sha,
            final_app.len() as u32,
            &app_sha,
        );
        let mut bundle = Vec::new();
        bundle.extend_from_slice(&hdr);
        bundle.extend_from_slice(&bl);
        bundle.extend_from_slice(&pt);
        bundle.extend_from_slice(&final_app);

        make_esp_image(chip, size_code, true, &bundle)
    }

    #[test]
    fn package_verifies_all_three_embedded_payloads_and_rejects_mismatches() {
        let reg = load_registry(None).unwrap();
        let mini = reg.find("Mini1G4").expect("Mini1G4 in registry");
        let meta = TargetDeviceMetadata::from(mini);

        let csv8 = include_str!("../../../partitions/standard-8mb.csv");
        let stage1_c6 = make_stage1_with_bundle(chip_id::ESP32C6, 8 * 1024 * 1024, 3, csv8);

        let (zip, manifest, summary) = package_shelly_ota_zip(
            &meta,
            &stage1_c6,
            "0.1.0",
            "20260101-000000/test",
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(manifest.name, "Mini1G4");
        assert_eq!(manifest.platform, "esp32c6");
        assert_eq!(summary.bootloader.header.chip_id, chip_id::ESP32C6);
        assert_eq!(summary.final_app.header.chip_id, chip_id::ESP32C6);

        let inspected = inspect_shelly_ota_zip(&zip).unwrap();
        assert!(inspected.contains("manifest-first=true all-stored=true no-data-desc=true"));
        assert!(inspected.contains("Embedded Stage 1 payloads (SHLYTKV1 — ALL VERIFIED)"));

        // Must reject a plain app without an embedded SHLYTKV1 bundle!
        let plain_app = make_esp_image(chip_id::ESP32C6, 3, true, &[]);
        let err = package_shelly_ota_zip(
            &meta,
            &plain_app,
            "0.1.0",
            "20260101-000000/test",
            "2026-01-01T00:00:00Z",
        )
        .unwrap_err();
        assert!(err.contains("SHLYTKV1"));

        // Must reject an ESP32-C6 4 MB Stage 1 when packaging for an 8 MB Mini1G4 device!
        let csv4 = include_str!("../../../partitions/standard-4mb.csv");
        let stage1_4mb = make_stage1_with_bundle(chip_id::ESP32C6, 4 * 1024 * 1024, 2, csv4);
        let err = package_shelly_ota_zip(
            &meta,
            &stage1_4mb,
            "0.1.0",
            "20260101-000000/test",
            "2026-01-01T00:00:00Z",
        )
        .unwrap_err();
        assert!(err.contains("4 MiB flash"));

        // Must reject an ESP32-C3 Stage 1 when packaging for an ESP32-C6 device!
        let stage1_c3 = make_stage1_with_bundle(chip_id::ESP32C3, 8 * 1024 * 1024, 3, csv8);
        let err = package_shelly_ota_zip(
            &meta,
            &stage1_c3,
            "0.1.0",
            "20260101-000000/test",
            "2026-01-01T00:00:00Z",
        )
        .unwrap_err();
        assert!(err.contains("ChipIdMismatch"));
    }

    #[test]
    fn standard_partition_csvs_compile_cleanly() {
        let csv8 = include_str!("../../../partitions/standard-8mb.csv");
        let bin8 = compile_partition_csv(csv8, 8 * 1024 * 1024).unwrap();
        assert_eq!(bin8.len(), 4096);

        let csv4 = include_str!("../../../partitions/standard-4mb.csv");
        let bin4 = compile_partition_csv(csv4, 4 * 1024 * 1024).unwrap();
        assert_eq!(bin4.len(), 4096);
    }
}
