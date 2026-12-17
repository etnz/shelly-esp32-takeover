# Architecture, Audit & Build Guide

Technical details on what Stage 1 writes to flash, how archives are verified, and how to rebuild bootloaders and firmwares reproducibly from source.

---

## 1. What Changes on Flash

Shelly Gen3/Gen4 devices keep their partition table at a non-standard offset (`0x10000` or `0x0F000`) and use a proprietary `otadata` state format. Stage 1 converts the chip to a standard ESP-IDF / ESPHome / `esp32-ble-ota` layout:

| Region | Stock Shelly Gen4 (8 MB) | Post-Takeover Standard 8 MB ([standard-8mb.csv](../partitions/standard-8mb.csv)) | Post-Takeover Standard 4 MB ([standard-4mb.csv](../partitions/standard-4mb.csv)) |
| --- | --- | --- | --- |
| **2nd-Stage Bootloader** | `0x000000` (Shelly loader) | `0x000000` (ESP-IDF rollback, DIO, 80 MHz) | `0x000000` (ESP-IDF rollback, DIO, 80 MHz) |
| **Partition Table** | `0x010000` | `0x008000` (4 KiB, MD5 verified) | `0x008000` (4 KiB, MD5 verified) |
| **`nvs`** | `0x014000` (48 KiB) | `0x009000` (20 KiB, erased clean) | `0x009000` (20 KiB, erased clean) |
| **`otadata`** | `0x011000` (8 KiB, `SH0S`) | `0x00E000` (8 KiB, standard ESP-IDF CRC-32) | `0x00E000` (8 KiB, standard ESP-IDF CRC-32) |
| **`app0` (`ota_0`)** | `0x020000` (3,072 KiB) | `0x010000` (3,264 KiB) | `0x010000` (1,792 KiB) |
| **`app1` (`ota_1`)** | `0x400000` (3,072 KiB) | `0x340000` (3,264 KiB) | `0x1D0000` (1,792 KiB) |
| **`spiffs`** | `fs_0` / `fs_1` + vendor slots | `0x670000` (1,600 KiB) | `0x390000` (448 KiB) |

Notice that standard `0x008000..0x00FFFF` sits in free gap space on Shelly Gen3/Gen4, and both new OTA slots (`0x010000..0x340000` and `0x340000..0x670000`) are completely disjoint from Shelly's opposite app slot.

---

## 2. Stage 1 Execution & Safety Invariants

The takeover archive (`takeover-<Model>.zip`) is an uncompressed (`ZIP_STORED`, `manifest.json`-first, no data descriptors) app-only Shelly OTA archive. Shelly's updater writes Stage 1 into its inactive slot (`app_0` or `app_1`), marks an uncommitted boot (3 attempts), and reboots into Stage 1.

Stage 1 ([crates/migration-core/src/executor.rs](../crates/migration-core/src/executor.rs)) then executes in strict order:

1. **Watchdog & Hardware Checks (Read-Only):**
   - `esp_hal::init` immediately disables RTC WDT, SWD, and TIMG0/1 WDTs so Shelly's 9 s bootloader WDT cannot interrupt flash writes.
   - Aborts with zero writes if hardware flash encryption is enabled (`esp_storage::flash_encryption()`) or physical flash capacity (RDID) is smaller than the target table.
2. **Cryptographic Payload & Compatibility Verification (Read-Only):**
   - Parses the embedded `SHLYTKV1` payload bundle ([bundle.rs](../crates/migration-core/src/bundle.rs)) and verifies SHA-256, `0xE9` header, `chip_id`, segment bounds, XOR checksum, and appended SHA-256 trailer of both `bootloader` and `final_app`, plus MD5 and alignment invariants of `partition_table`.
   - Reads the currently installed bootloader header at `0x0000` and refuses to upgrade Dual-SPI (`DIO`/`DOUT`) hardware to Quad-SPI (`QIO`/`QOUT`).
3. **Dynamic MMU Collision Avoidance (Read-Only):**
   - Reads hardware MMU registers directly (`SPI0` indexed MMU on ESP32-C6, `MMU_TABLE` on ESP32-C3; [mmu_detect.rs](../firmware/stage1-migrator/src/mmu_detect.rs)) to determine Stage 1's exact physical flash pages without assuming Shelly's partition table offset.
   - Selects the disjoint target OTA slot (`ota_0` or `ota_1`).
   - Detects Shelly's existing partition table (`0x10000` or `0x0F000`) and `otadata`. If Stage 1 is running from Shelly's `app_1` and therefore targets `ota_0` (`0x010000`), the 3 overlapping Shelly boot-metadata sectors (`0x010000..0x013000`) are **deferred** until the final critical window so power loss during the main copy leaves Shelly's boot path intact.
4. **Non-Destructive Writes & Readback Verification:**
   - Every flash write copies data into a word-aligned SRAM buffer (`AlignedSector`) before calling SPI flash ROM routines—never passing `.rodata` (DROM/XIP) pointers to `esp_rom_spiflash_write`.
   - Writes and byte-verifies `final_app` into the target slot, writes & verifies the standard partition table (`0x8000`), erases `nvs` (`0x9000..0xE000`), and writes & verifies `otadata` (`0xE000`, `Valid`, selecting the target slot).
5. **Brief Critical Swap Window (~120–200 ms):**
   - Copies the bootloader (and any deferred prefix sectors) into internal SRAM and re-verifies SHA-256 in SRAM.
   - Disables interrupts (`critical_section::with`) and runs `#[ram]` functions ([flash_hw.rs](../firmware/stage1-migrator/src/flash_hw.rs)) calling ROM SPI flash routines directly to write & byte-verify any deferred sectors (plus full `final_app` SHA-256) and swap the bootloader at `0x0000` (with up to 3 retries per sector).
   - Immediately triggers `esp_hal::system::software_reset()`.

Any failure before step 5 aborts with zero destructive writes and resets, allowing Shelly's 3-attempt rollback counter to revert automatically to stock firmware.

---

## 3. Auditing Any Archive

`shelly-takeover inspect` verifies ZIP structure, part hashes, ESP-IDF image headers, and all three embedded `SHLYTKV1` payloads inside any Stage 1 archive:

```bash
shelly-takeover inspect dist/takeover-Mini1G4.zip
```

---

## 4. Building Everything from Source

### Prerequisites

- Rust with embedded RISC-V targets (`rustup target add riscv32imac-unknown-none-elf riscv32imc-unknown-none-elf`)
- GNU `make`
- Local ESP-IDF (`idf.py` or `~/.espressif/tools/activate_idf_*.sh`) **or** Docker (`espressif/idf:v5.4`) — needed **only** to build or verify bootloaders not already in `bootloader/out/`

No `espflash` or `esptool` binary is required for building; ELF → ESP-IDF `.bin` conversion is built into `shelly-takeover elf2bin` ([elf2bin.rs](../tools/shelly-takeover/src/elf2bin.rs)).

### Build Commands

```bash
# Run host unit & power-loss fault-injection tests
make test

# Build generic Stage 1 binary + verified Shelly OTA ZIP for Mini1G4
make TARGET=esp32c6-8mb DEVICE=Mini1G4

# Cross-check embedded bootloader against an official Shelly archive during packaging
make TARGET=esp32c6-8mb DEVICE=Mini1G4 OFFICIAL_REF=official-mini1g4.zip

# Build generic Stage 1 binaries for other targets
make TARGET=esp32c6-4mb
make TARGET=esp32c3-8mb DEVICE=Mini1G3
make TARGET=esp32c3-4mb
```

### Rebuilding / Auditing Bootloaders Independently

Bootloaders are built from [bootloader/sdkconfig.defaults](../bootloader/sdkconfig.defaults) via [bootloader/build_bootloader.sh](../bootloader/build_bootloader.sh):

```bash
./bootloader/build_bootloader.sh esp32c6 8mb
# Output: bootloader/out/bootloader-esp32c6-8mb.bin
```

`make` automatically reuses existing files in `bootloader/out/`; run `make clean-bootloaders` to force a clean rebuild from ESP-IDF.
