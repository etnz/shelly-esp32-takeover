# Adding & Reporting Hardware

You do **not** need Rust, ESP-IDF, or any embedded programming experience to report hardware results or add a new Shelly model. Because the takeover firmware is hardware-agnostic (it touches zero relays, buttons, LEDs, or sensors), adding a new model only requires declaring its metadata.

---

## 1. Report a Tested Device

If you ran the takeover on a Shelly device (listed or unlisted), please open a GitHub issue with:

- **Product name & hardware model code** (printed on the enclosure or shown in `http://<device-ip>/rpc/Shelly.GetDeviceInfo`, e.g., `S4SW-001X8EU`)
- **Shelly `app` ID** (from `Shelly.GetDeviceInfo`, e.g., `Mini1G4` or `Mini1G4ZB`)
- **Stock firmware version** before takeover (e.g., `2.2.0`)
- **Takeover binary / archive used** (e.g., `stage1-esp32c6-8mb.bin`)
- **Outcome & notes** (did `ESP32-BLE-OTA` appear over Bluetooth? Any hardware quirks, revision label, or flash size notes?)

Hardware reports directly promote devices from *supported/planned* to *hardware-verified*.

---

## 2. Package Locally (Registered or Unlisted Models, No Recompilation)

For a model already in [registry/devices.toml](../registry/devices.toml), pass `--device`:

```bash
shelly-takeover package \
  --device Mini1G4 \
  --firmware stage1-esp32c6-8mb.bin \
  -o takeover-Mini1G4.zip
```

For an **unlisted** model, every official Shelly OTA `.zip` contains the exact identification metadata (`name`, `platform`, `compatible`, app slot size, and bootloader header) needed for packaging:

1. **Inspect the official Shelly OTA `.zip`** for your model (downloadable via `https://updates.shelly.cloud/update/<AppId>`):
   ```bash
   shelly-takeover inspect official-model.zip
   ```
   Check the printed `platform` (`esp32c6` or `esp32c3`) and `[boot] ESP header: ... flash_size=...MB` to pick the matching generic Stage 1 binary (e.g., `stage1-esp32c6-8mb.bin` or `stage1-esp32c3-8mb.bin`).

2. **Package directly from the official archive:**
   ```bash
   shelly-takeover package \
     --from-official official-model.zip \
     --firmware stage1-esp32c6-8mb.bin \
     -o takeover-MyModel.zip
   ```
   `shelly-takeover` automatically verifies that the Stage 1 binary and all three of its embedded payloads match your device's chip, flash size, SPI mode, and app slot capacity before writing the `.zip`.

3. **Upload `takeover-MyModel.zip`** via Shelly's web UI (**Settings → Firmware**) and confirm `ESP32-BLE-OTA` appears over Bluetooth.

---

## 3. Add Your Model to the Registry

Once verified (or after inspecting an official archive), open a Pull Request adding a `[[device]]` block to [registry/devices.toml](../registry/devices.toml):

```toml
[[device]]
id = "Mini1G4"                 # Exact "name" from official manifest.json
display_name = "Shelly 1 Mini Gen4"
model = "S4SW-001X8EU"         # Hardware model code
generation = "gen4"            # gen4 | gen3 | gen2
target = "esp32c6-8mb"         # Generic Stage 1 target (<chip>-<flash>)
platform = "esp32c6"           # Exact "platform" from official manifest.json
compatible = "Mini1G4*"        # Optional: exact "compatible" glob if present
app_src = "Mini1G4.bin"        # Exact parts.app.src from official manifest.json
app_ptn = "app_0"              # Exact parts.app.ptn from official manifest.json
max_app_size = 0x300000        # app_0 size from official partition table
status = "supported"           # supported | planned
```

No firmware recompilation is required—CI validates the registry automatically via `make test`.
