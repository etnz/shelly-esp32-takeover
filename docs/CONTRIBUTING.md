# Contributing & Hardware Testing

Guide for developing the firmware or CLI, running tests safely on dev boards, and adding new ESP32 chip targets.

---

## 1. Repository Layout

```text
shelly-esp32-takeover/
├── crates/migration-core/     # #![no_std], #![forbid(unsafe_code)] verification, planner, bundle & executor
├── firmware/ble-ota/          # Hardware-agnostic final BLE GATT OTA firmware (zero GPIOs)
├── firmware/stage1-migrator/  # Self-extracting Stage 1 firmware (MMU detect + #[ram] bootloader swap)
├── bootloader/                # Rollback-enabled ESP-IDF 2nd-stage bootloader sdkconfig & builder
├── partitions/                # Standard 8 MB & 4 MB dual-OTA CSV partition tables
├── registry/devices.toml      # Device metadata registry (embedded into CLI at compile time)
├── tools/shelly-takeover/     # Standalone CLI (elf2bin, gen-partition-table, package, inspect)
└── Makefile                   # Reproducible multi-stage build pipeline
```

All safety-critical logic lives in `crates/migration-core` behind the `MigrationFlash` trait so the exact same code runs on ESP32 silicon and in host fault-injection tests.

---

## 2. Host Simulation & Fault-Injection Tests

Run the full host test suite before touching hardware:

```bash
make test
```

`crates/migration-core/tests/migration_tests.rs` runs a strict NOR flash simulator (enforcing `1 → 0` write semantics and panicking on any write overlapping Stage 1's executing range) across:
- Shelly `app_0` (`0x020000`) → `ota_1` (0 deferred sectors)
- Shelly `app_1` (`0x400000`) → `ota_0` (3 deferred sectors covering Shelly PT + `otadata`)
- Power-loss fault injection at pre-critical erase boundaries (verifying Shelly's bootloader, PT, `otadata`, and Stage 1 remain 100% intact)
- Zero-write aborts on flash encryption, unsafe QIO-on-DIO upgrade, insufficient flash capacity, corrupted SHA-256, and corrupted partition table MD5

`tools/shelly-takeover` tests validate SHA-1/SHA-256, `ZIP_STORED` archive invariants, partition table CSV compilation, and `SHLYTKV1` 3-payload bundle verification.

---

## 3. Safe Hardware Validation Without Risking a Real Shelly

Never validate a new Stage 1 build or MCU target first on a sealed Shelly unit. Instead, use a cheap USB-C dev board with the **same SoC** (for example, an **ESP32-C6 Super Mini 4 MB** to validate Gen4 / ESP32-C6 changes, or an **ESP32-C3 Super Mini 4 MB** for Gen3) so UART recovery is always one command away.

> **Note:** An automated dev-board test harness CLI is planned; below is the manual procedure.

### Strategy: Simulate Shelly's `0x10000` Partition Table in Both Slots

1. **Build the 4 MB dev-board target:**
   ```bash
   make TARGET=esp32c6-4mb
   ```
2. **Build a temporary `0x10000`-offset test bootloader** (same `sdkconfig.defaults` as `bootloader/`, except `CONFIG_PARTITION_TABLE_OFFSET=0x10000` and `CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y`) and compile a matching 4 MB Shelly-like partition table CSV placed at `0x10000`:
   ```csv
   otadata, data, ota,    0x011000, 0x002000,
   nvs,     data, nvs,    0x014000, 0x00C000,
   app_0,   app,  ota_0,  0x020000, 0x1A0000,
   fs_0,    data, spiffs, 0x1C0000, 0x020000,
   app_1,   app,  ota_1,  0x1E0000, 0x1A0000,
   fs_1,    data, spiffs, 0x380000, 0x080000,
   ```
3. **Test Scenario A (`app_0` → `ota_1`, 0 deferred sectors):**
   - Erase flash (`espflash erase-flash`), write the `0x10000`-PT test bootloader at `0x0`, the Shelly-like partition table at `0x10000`, and `dist/esp32c6-4mb/stage1-esp32c6-4mb.bin` at `0x20000`.
   - Monitor serial at 115200 baud: verify Stage 1 prints steps `1/5`–`5/5`, swaps the bootloader, reboots into the standard `0x8000` partition table, loads `ble-ota-final` from `0x1d0000`, and logs `Advertising as ESP32-BLE-OTA (open access)`.
4. **Test Scenario B (`app_1` → `ota_0`, 3 deferred sectors):**
   - Repeat with an `otadata` image at `0x11000` selecting `app_1` (`ota_seq = 2`, `ota_state = Valid`) and `stage1-esp32c6-4mb.bin` at `0x1e0000`.
   - Confirm Stage 1 reports `deferred prefix sectors: 3`, completes the critical swap, and boots `ble-ota-final` from `0x10000`.
5. **Verify physical flash readback** (`espflash read-flash`) for `0x000000` (bootloader), `0x008000` (partition table), `0x009000` (clean `0xFF` NVS), `0x00e000` (`otadata`), and the active app slot against `dist/esp32c6-4mb/`.

---

## 4. Extending to a New MCU (e.g., Classic ESP32 / Gen2 Xtensa)

To add support for another ESP32 family member:

1. **`crates/migration-core`**: Verify `chip_id::bootloader_offset` (`0x1000` for classic ESP32; `0x0000` for C/S/H series).
2. **`firmware/stage1-migrator`**:
   - Add the chip Cargo feature and target triple (e.g., `xtensa-esp32-none-elf` via `espup`).
   - Implement MMU running-region detection for the new chip in [mmu_detect.rs](../firmware/stage1-migrator/src/mmu_detect.rs) (note: classic ESP32 uses `MMU_TABLE` at `0x3FF10000`, and dual-core chips must park core 1 or ensure it never executes from flash during writes).
   - Ensure `ram_swap_bootloader` / `ram_write_verify_sector` stay in `.rwtext` / IRAM (`readelf -sW`).
3. **`firmware/ble-ota`**: Add the chip Cargo feature and check any chip-specific `esp_radio::ble::Config` defaults (e.g., ESP32-C6 requires `multi_adv_instances >= 2` and `ext_adv_max_size >= 251`).
4. **`tools/shelly-takeover`**: Verify `is_flash_mapped` and `parse_flash_freq_code` in [elf2bin.rs](../tools/shelly-takeover/src/elf2bin.rs).
5. **`Makefile` & `registry/devices.toml`**: Add the new `TARGET` block to [Makefile](../Makefile) and mark corresponding models in [registry/devices.toml](../registry/devices.toml).
