use migration_core::{
    AlignedSector, FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32, FlashRange,
    STANDARD_PARTITION_TABLE_OFFSET, chip_id,
    executor::{
        HardwareContext, MigrationBundle, MigrationError, MigrationFlash, execute_migration,
    },
    image::{
        ESP_APP_DESC_MAGIC, ESP_CHECKSUM_MAGIC, ESP_IMAGE_MAGIC, ImageError, spi_mode,
        validate_esp_image,
    },
    otadata::{OTADATA_ENTRY_LEN, OtaSelectEntry, OtaSlot, OtaStateValue},
    partition::{
        PartitionEntry, PartitionTableError, encode_partition_table_bin, types,
        validate_standard_partition_table,
    },
    planner::PlanError,
};
use sha2::{Digest, Sha256};

/// Build a synthetic valid ESP-IDF binary (bootloader or application) with valid `0xE9` header,
/// 4-byte-aligned segment, optional `esp_app_desc_t` magic, 16-byte-aligned XOR checksum, and
/// appended 32-byte SHA-256 body hash trailer.
fn make_valid_esp_image(
    chip: u16,
    mode: u8,
    size_code: u8,
    speed_code: u8,
    payload_len: usize,
    is_app: bool,
    fill_seed: u8,
) -> Vec<u8> {
    assert_eq!(payload_len % 4, 0);
    assert!(payload_len >= 64);

    let mut img = Vec::new();
    // 24-byte ESP-IDF image header
    let mut hdr = [0u8; 24];
    hdr[0] = ESP_IMAGE_MAGIC;
    hdr[1] = 1; // 1 segment
    hdr[2] = mode;
    hdr[3] = (size_code << 4) | (speed_code & 0x0F);
    hdr[4..8].copy_from_slice(&0x4080_0000u32.to_le_bytes());
    hdr[12..14].copy_from_slice(&chip.to_le_bytes());
    hdr[14] = 0; // min_chip_rev = 0
    hdr[23] = 1; // hash_appended = 1
    img.extend_from_slice(&hdr);

    // 8-byte segment header
    img.extend_from_slice(&0x4200_0020u32.to_le_bytes()); // load_addr
    img.extend_from_slice(&(payload_len as u32).to_le_bytes());

    // Segment payload
    let mut payload = vec![0u8; payload_len];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = fill_seed.wrapping_add((i as u8).wrapping_mul(31));
    }
    if is_app {
        payload[0..4].copy_from_slice(&ESP_APP_DESC_MAGIC);
    }
    img.extend_from_slice(&payload);

    // XOR checksum over segment payload bytes
    let mut chk = ESP_CHECKSUM_MAGIC;
    for &b in &payload {
        chk ^= b;
    }

    // Pad to 16-byte boundary with at least 1 byte for checksum
    let padded_len = (img.len() + 16) & !15;
    img.resize(padded_len, 0);
    img[padded_len - 1] = chk;

    // Append 32-byte SHA-256 over [0..padded_len]
    let body_hash: [u8; 32] = Sha256::digest(&img[..padded_len]).into();
    img.extend_from_slice(&body_hash);
    img
}

fn label_bytes(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = s.as_bytes();
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

fn make_standard_8mb_pt() -> [u8; FLASH_SECTOR_SIZE] {
    encode_partition_table_bin(&[
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_NVS,
            range: FlashRange::new(0x0000_9000, 0x0000_5000),
            label: label_bytes("nvs"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_OTA,
            range: FlashRange::new(0x0000_E000, 0x0000_2000),
            label: label_bytes("otadata"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_APP,
            raw_subtype: types::SUBTYPE_APP_OTA0,
            range: FlashRange::new(0x0001_0000, 0x0033_0000),
            label: label_bytes("app0"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_APP,
            raw_subtype: types::SUBTYPE_APP_OTA1,
            range: FlashRange::new(0x0034_0000, 0x0033_0000),
            label: label_bytes("app1"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_SPIFFS,
            range: FlashRange::new(0x0067_0000, 0x0019_0000),
            label: label_bytes("spiffs"),
            flags: 0,
        },
    ])
    .unwrap()
}

fn make_standard_4mb_pt() -> [u8; FLASH_SECTOR_SIZE] {
    encode_partition_table_bin(&[
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_NVS,
            range: FlashRange::new(0x0000_9000, 0x0000_5000),
            label: label_bytes("nvs"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_OTA,
            range: FlashRange::new(0x0000_E000, 0x0000_2000),
            label: label_bytes("otadata"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_APP,
            raw_subtype: types::SUBTYPE_APP_OTA0,
            range: FlashRange::new(0x0001_0000, 0x001C_0000),
            label: label_bytes("app0"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_APP,
            raw_subtype: types::SUBTYPE_APP_OTA1,
            range: FlashRange::new(0x001D_0000, 0x001C_0000),
            label: label_bytes("app1"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_SPIFFS,
            range: FlashRange::new(0x0039_0000, 0x0007_0000),
            label: label_bytes("spiffs"),
            flags: 0,
        },
    ])
    .unwrap()
}

/// Real Shelly 1 Mini Gen4 partition table layout (`addr = 0x10000`).
fn make_shelly_mini1g4_pt() -> [u8; FLASH_SECTOR_SIZE] {
    encode_partition_table_bin(&[
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_OTA,
            range: FlashRange::new(0x0001_1000, 0x0000_2000),
            label: label_bytes("otadata"),
            flags: 1,
        },
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_NVS,
            range: FlashRange::new(0x0001_4000, 0x0000_C000),
            label: label_bytes("nvs"),
            flags: 0,
        },
        PartitionEntry {
            raw_type: types::TYPE_APP,
            raw_subtype: types::SUBTYPE_APP_OTA0,
            range: FlashRange::new(0x0002_0000, 0x0030_0000),
            label: label_bytes("app_0"),
            flags: 1,
        },
        PartitionEntry {
            raw_type: types::TYPE_DATA,
            raw_subtype: types::SUBTYPE_DATA_SPIFFS,
            range: FlashRange::new(0x0032_0000, 0x000E_0000),
            label: label_bytes("fs_0"),
            flags: 1,
        },
        PartitionEntry {
            raw_type: types::TYPE_APP,
            raw_subtype: types::SUBTYPE_APP_OTA1,
            range: FlashRange::new(0x0040_0000, 0x0030_0000),
            label: label_bytes("app_1"),
            flags: 1,
        },
    ])
    .unwrap()
}

/// Simulated SPI NOR Flash with strict NOR semantics (erase sets 0xFF, write ANDs bits),
/// running-region self-overwrite detector, and optional power-loss fault injection.
struct SimFlash {
    mem: Vec<u8>,
    running_region: FlashRange,
    erase_count: usize,
    write_count: usize,
    fail_after_erases: Option<usize>,
    in_critical_swap: bool,
    touched_shelly_boot_before_critical: bool,
    shelly_boot_regions: Vec<FlashRange>,
}

impl SimFlash {
    fn new(size: usize, running_region: FlashRange) -> Self {
        Self {
            mem: vec![0xFFu8; size],
            running_region,
            erase_count: 0,
            write_count: 0,
            fail_after_erases: None,
            in_critical_swap: false,
            touched_shelly_boot_before_critical: false,
            shelly_boot_regions: Vec::new(),
        }
    }

    fn write_raw(&mut self, offset: u32, data: &[u8]) {
        let start = offset as usize;
        self.mem[start..start + data.len()].copy_from_slice(data);
    }

    fn check_not_self(&self, offset: u32, len: u32) {
        let target = FlashRange::new(offset, len);
        assert!(
            !target.overlaps(&self.running_region),
            "FATAL: attempted to modify running Stage 1 flash region {:?} with write {:?}",
            self.running_region,
            target
        );
    }

    fn record_shelly_touch(&mut self, offset: u32, len: u32) {
        if !self.in_critical_swap {
            let r = FlashRange::new(offset, len);
            if self.shelly_boot_regions.iter().any(|s| s.overlaps(&r)) {
                self.touched_shelly_boot_before_critical = true;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimError {
    PowerLoss,
    OutOfBounds,
}

impl MigrationFlash for SimFlash {
    type Error = SimError;

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), Self::Error> {
        let start = offset as usize;
        let end = start + buf.len();
        if end > self.mem.len() {
            return Err(SimError::OutOfBounds);
        }
        buf.copy_from_slice(&self.mem[start..end]);
        Ok(())
    }

    fn erase_sector(&mut self, sector_offset: u32) -> Result<(), Self::Error> {
        assert_eq!(sector_offset % FLASH_SECTOR_SIZE_U32, 0);
        self.check_not_self(sector_offset, FLASH_SECTOR_SIZE_U32);
        self.record_shelly_touch(sector_offset, FLASH_SECTOR_SIZE_U32);
        if let Some(limit) = self.fail_after_erases {
            if self.erase_count >= limit {
                return Err(SimError::PowerLoss);
            }
        }
        let start = sector_offset as usize;
        let end = start + FLASH_SECTOR_SIZE;
        if end > self.mem.len() {
            return Err(SimError::OutOfBounds);
        }
        self.mem[start..end].fill(0xFF);
        self.erase_count += 1;
        Ok(())
    }

    fn write_sector(&mut self, sector_offset: u32, data: &AlignedSector) -> Result<(), Self::Error> {
        assert_eq!(sector_offset % FLASH_SECTOR_SIZE_U32, 0);
        self.check_not_self(sector_offset, FLASH_SECTOR_SIZE_U32);
        self.record_shelly_touch(sector_offset, FLASH_SECTOR_SIZE_U32);
        let start = sector_offset as usize;
        let end = start + FLASH_SECTOR_SIZE;
        if end > self.mem.len() {
            return Err(SimError::OutOfBounds);
        }
        // Strict NOR semantics: bits can only transition 1 -> 0.
        for (dst, &src) in self.mem[start..end].iter_mut().zip(data.bytes.iter()) {
            *dst &= src;
        }
        self.write_count += 1;
        Ok(())
    }

    fn execute_critical_swap(
        &mut self,
        deferred_app_sectors: &[(u32, AlignedSector)],
        final_app_offset: u32,
        final_app_len: usize,
        expected_final_app_sha256: &[u8; 32],
        bootloader_offset: u32,
        bootloader_sram: &[u8],
    ) -> Result<(), MigrationError<Self::Error>> {
        self.in_critical_swap = true;
        // Delegate to default logic by replicating it cleanly with tracking enabled.
        let mut verify = AlignedSector::zeroed();
        for (offset, sector) in deferred_app_sectors {
            migration_core::executor::write_and_verify_sector_retry(
                self,
                *offset,
                sector,
                &mut verify,
                3,
            )?;
        }
        if !deferred_app_sectors.is_empty() {
            let actual_sha = migration_core::executor::hash_flash_range(
                self,
                final_app_offset,
                final_app_len,
                &mut verify,
            )
            .map_err(MigrationError::Flash)?;
            if &actual_sha != expected_final_app_sha256 {
                return Err(MigrationError::FinalAppVerifyFailed);
            }
        }
        let mut sector_buf = AlignedSector::erased();
        let mut rel = 0usize;
        while rel < bootloader_sram.len() {
            let chunk = (bootloader_sram.len() - rel).min(FLASH_SECTOR_SIZE);
            sector_buf.bytes.fill(0xFF);
            sector_buf.bytes[..chunk].copy_from_slice(&bootloader_sram[rel..rel + chunk]);
            let dst = bootloader_offset + rel as u32;
            migration_core::executor::write_and_verify_sector_retry(
                self,
                dst,
                &sector_buf,
                &mut verify,
                3,
            )?;
            rel += FLASH_SECTOR_SIZE;
        }
        Ok(())
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[test]
fn mini1g4_migration_from_shelly_app0_writes_ota1_with_zero_deferred() {
    let running_region = FlashRange::new(0x0002_0000, 0x0008_0000); // Stage 1 in Shelly app_0
    let mut flash = SimFlash::new(8 * 1024 * 1024, running_region);

    // Populate stock Shelly Mini1G4 bootloader @ 0x0, PT @ 0x10000, otadata @ 0x11000.
    let shelly_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 20 * 1024, false, 0x11);
    let shelly_pt = make_shelly_mini1g4_pt();
    flash.write_raw(0x0000_0000, &shelly_bl);
    flash.write_raw(0x0001_0000, &shelly_pt);
    flash.write_raw(0x0001_1000, &[0xAA; 0x2000]);
    flash.shelly_boot_regions = vec![
        FlashRange::new(0x0000_0000, 0x0000_8000),
        FlashRange::new(0x0001_0000, 0x0000_3000),
    ];

    let new_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 22 * 1024, false, 0x22);
    let new_pt = make_standard_8mb_pt();
    let final_app = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 360 * 1024, true, 0x33);

    let bundle = MigrationBundle {
        chip_id: chip_id::ESP32C6,
        bootloader_offset: 0x0000_0000,
        target_flash_size: 8 * 1024 * 1024,
        bootloader: &new_bl,
        bootloader_sha256: sha256(&new_bl),
        partition_table: &new_pt,
        partition_table_sha256: sha256(&new_pt),
        final_app: &final_app,
        final_app_sha256: sha256(&final_app),
    };
    let hw = HardwareContext {
        detected_flash_size: 8 * 1024 * 1024,
        flash_encrypted: false,
        running_region,
    };

    let report = execute_migration(&mut flash, &bundle, &hw).expect("migration must succeed");

    // Must choose ota_1 @ 0x340000 with 0 deferred sectors, and never touch Shelly boot before swap.
    assert_eq!(report.plan.target_slot, OtaSlot::Slot1);
    assert_eq!(report.plan.target_slot_region.offset, 0x0034_0000);
    assert_eq!(report.plan.deferred_app_prefix_sectors, 0);
    assert!(!flash.touched_shelly_boot_before_critical);

    // Verify new bootloader, new partition table, new otadata, and final app in simulated flash.
    assert_eq!(&flash.mem[0..new_bl.len()], new_bl.as_slice());
    assert_eq!(
        &flash.mem[STANDARD_PARTITION_TABLE_OFFSET as usize
            ..STANDARD_PARTITION_TABLE_OFFSET as usize + FLASH_SECTOR_SIZE],
        &new_pt
    );
    let mut raw_ota = [0u8; OTADATA_ENTRY_LEN];
    raw_ota.copy_from_slice(&flash.mem[0x0000_E000..0x0000_E000 + OTADATA_ENTRY_LEN]);
    let decoded_ota = OtaSelectEntry::decode(&raw_ota).expect("valid otadata");
    assert_eq!(decoded_ota.selected_slot(), OtaSlot::Slot1);
    assert_eq!(decoded_ota.ota_state, OtaStateValue::Valid);
    assert_eq!(
        &flash.mem[0x0034_0000..0x0034_0000 + final_app.len()],
        final_app.as_slice()
    );
}

#[test]
fn mini1g4_migration_from_shelly_app1_writes_ota0_and_defers_shelly_pt_otadata() {
    let running_region = FlashRange::new(0x0040_0000, 0x0008_0000); // Stage 1 in Shelly app_1
    let mut flash = SimFlash::new(8 * 1024 * 1024, running_region);

    let shelly_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 20 * 1024, false, 0x11);
    let shelly_pt = make_shelly_mini1g4_pt();
    flash.write_raw(0x0000_0000, &shelly_bl);
    flash.write_raw(0x0001_0000, &shelly_pt);
    flash.write_raw(0x0001_1000, &[0xBB; 0x2000]);
    flash.shelly_boot_regions = vec![
        FlashRange::new(0x0000_0000, 0x0000_8000),
        FlashRange::new(0x0001_0000, 0x0000_3000),
    ];

    let new_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 22 * 1024, false, 0x22);
    let new_pt = make_standard_8mb_pt();
    let final_app = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 360 * 1024, true, 0x44);

    let bundle = MigrationBundle {
        chip_id: chip_id::ESP32C6,
        bootloader_offset: 0x0000_0000,
        target_flash_size: 8 * 1024 * 1024,
        bootloader: &new_bl,
        bootloader_sha256: sha256(&new_bl),
        partition_table: &new_pt,
        partition_table_sha256: sha256(&new_pt),
        final_app: &final_app,
        final_app_sha256: sha256(&final_app),
    };
    let hw = HardwareContext {
        detected_flash_size: 8 * 1024 * 1024,
        flash_encrypted: false,
        running_region,
    };

    let report = execute_migration(&mut flash, &bundle, &hw).expect("migration must succeed");

    // Must choose ota_0 @ 0x010000 and defer exactly 3 sectors (0x010000..0x013000) into critical
    // swap so Shelly's PT + otadata remain untouched throughout the main copy!
    assert_eq!(report.plan.target_slot, OtaSlot::Slot0);
    assert_eq!(report.plan.target_slot_region.offset, 0x0001_0000);
    assert_eq!(report.plan.deferred_app_prefix_sectors, 3);
    assert!(
        !flash.touched_shelly_boot_before_critical,
        "Shelly boot metadata must NEVER be touched before the brief critical swap window!"
    );

    // Final flash contents must be 100% valid and byte-exact.
    assert_eq!(&flash.mem[0..new_bl.len()], new_bl.as_slice());
    assert_eq!(
        &flash.mem[0x0001_0000..0x0001_0000 + final_app.len()],
        final_app.as_slice()
    );
    let mut raw_ota = [0u8; OTADATA_ENTRY_LEN];
    raw_ota.copy_from_slice(&flash.mem[0x0000_E000..0x0000_E000 + OTADATA_ENTRY_LEN]);
    let decoded_ota = OtaSelectEntry::decode(&raw_ota).expect("valid otadata");
    assert_eq!(decoded_ota.selected_slot(), OtaSlot::Slot0);
    assert_eq!(decoded_ota.ota_state, OtaStateValue::Valid);
}

#[test]
fn power_loss_during_main_copy_leaves_shelly_bootable_from_app1() {
    let running_region = FlashRange::new(0x0040_0000, 0x0008_0000);
    let shelly_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 20 * 1024, false, 0x11);
    let shelly_pt = make_shelly_mini1g4_pt();
    let shelly_otadata = [0xCCu8; 0x2000];
    let stage1_bytes = [0x5Au8; 0x1000];

    let new_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 22 * 1024, false, 0x22);
    let new_pt = make_standard_8mb_pt();
    let final_app = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 64 * 1024, true, 0x44);

    let bundle = MigrationBundle {
        chip_id: chip_id::ESP32C6,
        bootloader_offset: 0x0000_0000,
        target_flash_size: 8 * 1024 * 1024,
        bootloader: &new_bl,
        bootloader_sha256: sha256(&new_bl),
        partition_table: &new_pt,
        partition_table_sha256: sha256(&new_pt),
        final_app: &final_app,
        final_app_sha256: sha256(&final_app),
    };
    let hw = HardwareContext {
        detected_flash_size: 8 * 1024 * 1024,
        flash_encrypted: false,
        running_region,
    };

    // Simulate power loss at erase #1, #5, #10, and right before critical swap (erase #20).
    // 64 KiB app = 17 sectors (3 deferred -> 14 non-deferred) + 1 PT + 5 NVS + 2 otadata = 22 erases before critical!
    for fail_at in [0, 1, 5, 14, 21] {
        let mut flash = SimFlash::new(8 * 1024 * 1024, running_region);
        flash.write_raw(0x0000_0000, &shelly_bl);
        flash.write_raw(0x0001_0000, &shelly_pt);
        flash.write_raw(0x0001_1000, &shelly_otadata);
        flash.write_raw(0x0040_0000, &stage1_bytes);
        flash.fail_after_erases = Some(fail_at);

        let err = execute_migration(&mut flash, &bundle, &hw).unwrap_err();
        assert_eq!(err, MigrationError::Flash(SimError::PowerLoss));

        // Shelly's bootloader, partition table, otadata, and Stage 1 MUST ALL BE 100% INTACT!
        assert_eq!(&flash.mem[0..shelly_bl.len()], shelly_bl.as_slice());
        assert_eq!(&flash.mem[0x0001_0000..0x0001_1000], &shelly_pt);
        assert_eq!(&flash.mem[0x0001_1000..0x0001_3000], &shelly_otadata);
        assert_eq!(&flash.mem[0x0040_0000..0x0040_1000], &stage1_bytes);
    }
}

#[test]
fn aborts_with_zero_writes_on_corrupted_payloads_or_unsafe_hardware() {
    let running_region = FlashRange::new(0x0002_0000, 0x0008_0000);
    let shelly_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 20 * 1024, false, 0x11);
    let new_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 22 * 1024, false, 0x22);
    let new_pt = make_standard_8mb_pt();
    let final_app = make_valid_esp_image(chip_id::ESP32C6, spi_mode::DIO, 3, 0, 64 * 1024, true, 0x33);

    let hw = HardwareContext {
        detected_flash_size: 8 * 1024 * 1024,
        flash_encrypted: false,
        running_region,
    };

    // 1. Flash encryption enabled -> zero writes.
    {
        let mut flash = SimFlash::new(8 * 1024 * 1024, running_region);
        flash.write_raw(0, &shelly_bl);
        let bundle = MigrationBundle {
            chip_id: chip_id::ESP32C6,
            bootloader_offset: 0,
            target_flash_size: 8 * 1024 * 1024,
            bootloader: &new_bl,
            bootloader_sha256: sha256(&new_bl),
            partition_table: &new_pt,
            partition_table_sha256: sha256(&new_pt),
            final_app: &final_app,
            final_app_sha256: sha256(&final_app),
        };
        let enc_hw = HardwareContext {
            flash_encrypted: true,
            ..hw
        };
        assert_eq!(
            execute_migration(&mut flash, &bundle, &enc_hw),
            Err(MigrationError::Plan(PlanError::FlashEncryptionEnabled))
        );
        assert_eq!(flash.erase_count, 0);
        assert_eq!(flash.write_count, 0);
    }

    // 2. Unsafe QIO bootloader on a DIO device -> zero writes.
    {
        let mut flash = SimFlash::new(8 * 1024 * 1024, running_region);
        flash.write_raw(0, &shelly_bl);
        let qio_bl = make_valid_esp_image(chip_id::ESP32C6, spi_mode::QIO, 3, 0, 22 * 1024, false, 0x22);
        let bundle = MigrationBundle {
            chip_id: chip_id::ESP32C6,
            bootloader_offset: 0,
            target_flash_size: 8 * 1024 * 1024,
            bootloader: &qio_bl,
            bootloader_sha256: sha256(&qio_bl),
            partition_table: &new_pt,
            partition_table_sha256: sha256(&new_pt),
            final_app: &final_app,
            final_app_sha256: sha256(&final_app),
        };
        assert_eq!(
            execute_migration(&mut flash, &bundle, &hw),
            Err(MigrationError::InvalidBootloader(
                ImageError::IncompatibleSpiMode {
                    current: spi_mode::DIO,
                    candidate: spi_mode::QIO,
                }
            ))
        );
        assert_eq!(flash.erase_count, 0);
    }

    // 3. Corrupted final app SHA-256 -> zero writes.
    {
        let mut flash = SimFlash::new(8 * 1024 * 1024, running_region);
        flash.write_raw(0, &shelly_bl);
        let mut bad_sha = sha256(&final_app);
        bad_sha[0] ^= 0xFF;
        let bundle = MigrationBundle {
            chip_id: chip_id::ESP32C6,
            bootloader_offset: 0,
            target_flash_size: 8 * 1024 * 1024,
            bootloader: &new_bl,
            bootloader_sha256: sha256(&new_bl),
            partition_table: &new_pt,
            partition_table_sha256: sha256(&new_pt),
            final_app: &final_app,
            final_app_sha256: bad_sha,
        };
        assert_eq!(
            execute_migration(&mut flash, &bundle, &hw),
            Err(MigrationError::InvalidFinalApp(
                ImageError::ExpectedSha256Mismatch
            ))
        );
        assert_eq!(flash.erase_count, 0);
    }

    // 4. Detected 4 MB flash with 8 MB target -> zero writes.
    {
        let mut flash = SimFlash::new(4 * 1024 * 1024, running_region);
        flash.write_raw(0, &shelly_bl);
        let bundle = MigrationBundle {
            chip_id: chip_id::ESP32C6,
            bootloader_offset: 0,
            target_flash_size: 8 * 1024 * 1024,
            bootloader: &new_bl,
            bootloader_sha256: sha256(&new_bl),
            partition_table: &new_pt,
            partition_table_sha256: sha256(&new_pt),
            final_app: &final_app,
            final_app_sha256: sha256(&final_app),
        };
        let small_hw = HardwareContext {
            detected_flash_size: 4 * 1024 * 1024,
            ..hw
        };
        assert_eq!(
            execute_migration(&mut flash, &bundle, &small_hw),
            Err(MigrationError::InvalidBootloader(
                ImageError::UnsupportedFlashSize(3)
            ))
        );
        assert_eq!(flash.erase_count, 0);
    }

    // 5. Corrupted partition table MD5 -> zero writes.
    {
        let mut flash = SimFlash::new(8 * 1024 * 1024, running_region);
        flash.write_raw(0, &shelly_bl);
        let mut bad_pt = new_pt;
        bad_pt[4] ^= 0x01;
        let bundle = MigrationBundle {
            chip_id: chip_id::ESP32C6,
            bootloader_offset: 0,
            target_flash_size: 8 * 1024 * 1024,
            bootloader: &new_bl,
            bootloader_sha256: sha256(&new_bl),
            partition_table: &bad_pt,
            partition_table_sha256: sha256(&bad_pt),
            final_app: &final_app,
            final_app_sha256: sha256(&final_app),
        };
        assert_eq!(
            execute_migration(&mut flash, &bundle, &hw),
            Err(MigrationError::InvalidPartitionTable(
                PartitionTableError::Md5Mismatch
            ))
        );
        assert_eq!(flash.erase_count, 0);
    }
}

#[test]
fn standard_4mb_layout_validates_and_migrates_cleanly() {
    let pt4 = make_standard_4mb_pt();
    let layout = validate_standard_partition_table(&pt4, 4 * 1024 * 1024).unwrap();
    assert_eq!(layout.ota_0, FlashRange::new(0x0001_0000, 0x001C_0000));
    assert_eq!(layout.ota_1, FlashRange::new(0x001D_0000, 0x001C_0000));

    let running_region = FlashRange::new(0x001E_0000, 0x0007_0000);
    let mut flash = SimFlash::new(4 * 1024 * 1024, running_region);
    let bl = make_valid_esp_image(chip_id::ESP32C3, spi_mode::DIO, 2, 0xF, 20 * 1024, false, 0x55);
    let app = make_valid_esp_image(chip_id::ESP32C3, spi_mode::DIO, 2, 0xF, 128 * 1024, true, 0x66);
    flash.write_raw(0, &bl);

    let bundle = MigrationBundle {
        chip_id: chip_id::ESP32C3,
        bootloader_offset: 0,
        target_flash_size: 4 * 1024 * 1024,
        bootloader: &bl,
        bootloader_sha256: sha256(&bl),
        partition_table: &pt4,
        partition_table_sha256: sha256(&pt4),
        final_app: &app,
        final_app_sha256: sha256(&app),
    };
    let hw = HardwareContext {
        detected_flash_size: 4 * 1024 * 1024,
        flash_encrypted: false,
        running_region,
    };

    let report = execute_migration(&mut flash, &bundle, &hw).unwrap();
    assert_eq!(report.plan.target_slot, OtaSlot::Slot0);
    assert_eq!(
        validate_esp_image(
            &flash.mem[0x0001_0000..0x0001_0000 + app.len()],
            Some(chip_id::ESP32C3),
            Some(&sha256(&app)),
            true,
        )
        .unwrap()
        .total_len,
        app.len()
    );
}
