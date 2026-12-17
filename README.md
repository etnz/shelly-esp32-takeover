# `shelly-esp32-takeover`

[Shelly](https://www.shelly.com/) makes compact, mains-rated smart-home switches and sensors built around Espressif's [ESP32](https://www.espressif.com/en/products/socs/esp32) family of microcontrollers. Because they store their software in standard internal flash memory and allow local firmware updates, their hardware can be repurposed into general-purpose, vendor-free ESP32 devices.

**`shelly-esp32-takeover`** converts a stock Shelly Wi-Fi device into a standard ESP32 in a **single over-the-air (OTA) upload**—no opening the enclosure, no soldering, and no serial adapter.

> **A note of thanks to Shelly:** Shelly deserves real credit for shipping well-engineered, genuinely open hardware with great stock firmware and local APIs. Most people are best served by their stock firmware. This project exists only for the cases where you want to reuse their compact hardware for completely different custom applications.

---

## What the Takeover Does (and the Risks)

Uploading a takeover `.zip` through Shelly's native firmware updater replaces **everything** stored on the device's flash chip:

- **Removed:** Shelly's custom bootloader, Shelly's custom flash layout, and Shelly's stock firmware (Wi-Fi, web UI, Matter, Zigbee, scripts, and saved settings).
- **Installed:** A standard rollback-enabled [ESP-IDF](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c6/) bootloader, a standard dual-slot OTA partition table (`0x8000`), and a minimal firmware running **exclusively** an open-access Bluetooth Low Energy (BLE) firmware-update service ([`esp32-ble-ota`](https://github.com/etnz/esp32-ble-ota)).

After ~5–10 seconds, the device reboots and advertises itself over Bluetooth as **`ESP32-BLE-OTA`**, ready to receive your own ESP32 firmware over BLE.

> [!CAUTION]
> **Read before flashing:**
> - **Brief unrecoverable power-loss window (~150–200 ms):** Replacing the bootloader is a critical operation. Losing power during that brief window leaves the device unbootable over OTA and recoverable only via physical UART serial pins. Do not unplug or switch off the breaker during the takeover.
> - **Open BLE access until you flash your firmware:** The installed BLE OTA receiver has no authentication by design. Flash your target firmware promptly so the device is not left open in Bluetooth range.
> - **No one-click return over Wi-Fi:** Once converted, Shelly's Wi-Fi web UI is gone; returning to stock firmware requires flashing over BLE or UART.
> - **Battery-powered devices** : Use USB power or manual wake-up during the update, and flash your sleep-capable firmware soon afterward since the BLE OTA receiver does not handle low power and will drain the battery quickly.

---

## Quick Start

### 1. Download the `.zip` for your model

| Model | Code | Target | Download |
| --- | --- | --- | --- |
| **Shelly 1 Mini Gen4** *(Matter & Zigbee)* | `S4SW-001X8EU` | `esp32c6-8mb` | [takeover-Mini1G4.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-Mini1G4.zip) |
| **Shelly 1PM Mini Gen4** | `S4SW-001P8EU` | `esp32c6-8mb` | [takeover-Mini1PMG4.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-Mini1PMG4.zip) |
| **Shelly PM Mini Gen4** | `S4PM-001P8EU` | `esp32c6-8mb` | [takeover-MiniPMG4.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-MiniPMG4.zip) |
| **Shelly 1 Gen4** | `S4SW-001X16EU` | `esp32c6-8mb` | [takeover-S1G4.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-S1G4.zip) |
| **Shelly 1PM Gen4** | `S4SW-001P16EU` | `esp32c6-8mb` | [takeover-S1PMG4.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-S1PMG4.zip) |
| **Shelly 2PM Gen4** | `S4SW-002P16EU` | `esp32c6-8mb` | [takeover-S2PMG4.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-S2PMG4.zip) |
| **Shelly Plug S Gen4** | `S4PL-00112EU` | `esp32c6-8mb` | [takeover-PlugSG4.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-PlugSG4.zip) |
| **Shelly 1 Mini Gen3** | `S3SW-001X8EU` | `esp32c3-8mb` | [takeover-Mini1G3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-Mini1G3.zip) |
| **Shelly 1PM Mini Gen3** | `S3SW-001P8EU` | `esp32c3-8mb` | [takeover-Mini1PMG3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-Mini1PMG3.zip) |
| **Shelly PM Mini Gen3** | `S3PM-001P8EU` | `esp32c3-8mb` | [takeover-MiniPMG3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-MiniPMG3.zip) |
| **Shelly 1 Gen3** | `S3SW-001X16EU` | `esp32c3-8mb` | [takeover-S1G3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-S1G3.zip) |
| **Shelly 1PM Gen3** | `S3SW-001P16EU` | `esp32c3-8mb` | [takeover-S1PMG3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-S1PMG3.zip) |
| **Shelly 2PM Gen3** | `S3SW-002P16EU` | `esp32c3-8mb` | [takeover-S2PMG3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-S2PMG3.zip) |
| **Shelly Plug S Gen3** | `S3PL-00112EU` | `esp32c3-8mb` | [takeover-PlugSG3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-PlugSG3.zip) |
| **Shelly H&T Gen3** *(battery)* | `S3SN-0U12A` | `esp32c3-8mb` | [takeover-HTG3.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-HTG3.zip) |
| **Shelly Plus 1 Mini** | `SNSW-001X8EU` | `esp32c3-4mb` | [takeover-Plus1Mini.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-Plus1Mini.zip) |
| **Shelly Plus 1PM Mini** | `SNSW-001P8EU` | `esp32c3-4mb` | [takeover-Plus1PMMini.zip](https://github.com/etnz/shelly-esp32-takeover/releases/latest/download/takeover-Plus1PMMini.zip) |

All release files (including `SHA256SUMS.txt`, raw bootloaders, and generic firmware `.bin` files) are on the [GitHub Releases](https://github.com/etnz/shelly-esp32-takeover/releases/latest) page. You can also package or build the `.zip` locally—see [Adding & Reporting Hardware](docs/HARDWARE.md) or [Architecture, Audit & Building from Source](docs/AUDIT_AND_BUILD.md).

**Model not listed yet?** Because the takeover firmware does not interact with relays, sensors, or buttons, any Shelly built on one of the hardware configurations below will very likely work—it is just a matter of packaging, and you can help add it ([Adding & Reporting Hardware](docs/HARDWARE.md)):

| Shelly Family | SoC & Flash | Generic Target |
| --- | --- | --- |
| **Gen4** | ESP32-C6, 8 MB | `esp32c6-8mb` |
| **Gen3** | ESP32-C3, 8 MB | `esp32c3-8mb` |
| **Gen2** *(Plus Mini)* | ESP32-C3, 4 MB | `esp32c3-4mb` |
| **Gen2** *(Plus / Pro)* | ESP32, 4 MB / 8 MB | *planned* |

### 2. Upload via Shelly's native OTA

1. Open your Shelly's local web UI (`http://<device-ip>`) → **Settings → Firmware** (or call the local `Shelly.Update` RPC with a local HTTP URL).
2. Upload `takeover-<Model>.zip` and wait ~10 seconds without cutting power.
3. Scan for Bluetooth devices: you should see **`ESP32-BLE-OTA`**, ready to accept your custom ESP32 firmware via the [`esp32-ble-ota` GATT protocol](https://github.com/etnz/esp32-ble-ota/blob/master/docs/OTA_PROTOCOL.md).

---

## Own a Shelly? Help Grow Hardware Support!

You **do not need to know Rust or compile firmware** to help this project:

- **Tested a listed model?** Open a GitHub issue with your exact model code (e.g., `S4SW-001X8EU`), the stock Shelly firmware version it ran before takeover, whether it succeeded, and any hardware details you noticed.
- **Own an unlisted model?** You can generate a package directly from Shelly's official firmware archive using `--from-official`, test it, and open a 6-line PR to [registry/devices.toml](registry/devices.toml).

👉 **Step-by-step guide:** [Adding & Reporting Hardware](docs/HARDWARE.md)

---

## Known Limitations

- **No standalone BLE OTA uploader CLI yet:** After takeover, the device runs the `esp32-ble-ota` GATT service and is ready to receive firmware over Bluetooth, but a ready-to-run BLE uploader CLI is not yet shipped here or in `esp32-ble-ota`. For now, use a BLE client implementing the [`esp32-ble-ota` protocol](https://github.com/etnz/esp32-ble-ota/blob/master/docs/OTA_PROTOCOL.md).
- **No automated dev-board test harness yet:** Validating new targets safely on a USB-C ESP32 dev board (simulating Shelly's `0x10000` partition table across both app slots) is currently a manual procedure documented in [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md).
- **Classic ESP32 (Gen2 Xtensa) support is not yet implemented:** Current firmware targets RISC-V ESP32-C6 (Gen4) and ESP32-C3 (Gen3 / Plus Mini).

---

## Further Documentation

- **[Architecture, Audit & Building from Source](docs/AUDIT_AND_BUILD.md)** — Flash layout before and after, Stage 1 safety ordering, verifying archives, and rebuilding bootloaders and firmwares from source.
- **[Adding & Reporting Hardware](docs/HARDWARE.md)** — Reporting tested devices, packaging for unlisted models, and adding entries to the device registry.
- **[Contributing & Hardware Testing](docs/CONTRIBUTING.md)** — Repository layout, host fault-injection tests, safe dev-board testing without risking a Shelly, and adding new SoCs.
