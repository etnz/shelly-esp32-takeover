# shelly-esp32-takeover build pipeline
#
# Usage:
#   make TARGET=esp32c6-8mb                        # Build generic Stage 1 binary
#   make TARGET=esp32c6-8mb DEVICE=Mini1G4         # Build Stage 1 + package Shelly OTA ZIP
#   make TARGET=esp32c6-4mb                        # Build 4 MB ESP32-C6 dev-board Stage 1 binary
#   make TARGET=esp32c3-8mb DEVICE=Mini1G3         # Build Gen3 (ESP32-C3 8 MB) + package ZIP
#   make test                                      # Run host unit & fault-injection tests
#   make clean                                     # Remove dist/ (keeps built bootloaders)

TARGET          ?= esp32c6-8mb
DEVICE          ?=
OFFICIAL_REF    ?=
VERSION         ?=
BUILD_ID        ?=
BUILD_TIMESTAMP ?=
CARGO_FLAGS     ?=

SUPPORTED_TARGETS := esp32c6-8mb esp32c6-4mb esp32c3-8mb esp32c3-4mb

FLASH_MODE   := dio
FLASH_FREQ   := 80mhz

ifeq ($(TARGET),esp32c6-8mb)
  CHIP           := esp32c6
  RUST_TARGET    := riscv32imac-unknown-none-elf
  FLASH_SIZE     := 8mb
  FLASH_FEATURE  := flash-8mb
  PARTITIONS_CSV := partitions/standard-8mb.csv
else ifeq ($(TARGET),esp32c6-4mb)
  CHIP           := esp32c6
  RUST_TARGET    := riscv32imac-unknown-none-elf
  FLASH_SIZE     := 4mb
  FLASH_FEATURE  := flash-4mb
  PARTITIONS_CSV := partitions/standard-4mb.csv
else ifeq ($(TARGET),esp32c3-8mb)
  CHIP           := esp32c3
  RUST_TARGET    := riscv32imc-unknown-none-elf
  FLASH_SIZE     := 8mb
  FLASH_FEATURE  := flash-8mb
  PARTITIONS_CSV := partitions/standard-8mb.csv
else ifeq ($(TARGET),esp32c3-4mb)
  CHIP           := esp32c3
  RUST_TARGET    := riscv32imc-unknown-none-elf
  FLASH_SIZE     := 4mb
  FLASH_FEATURE  := flash-4mb
  PARTITIONS_CSV := partitions/standard-4mb.csv
else
  $(error Unsupported TARGET '$(TARGET)'. Supported: esp32c6-8mb, esp32c6-4mb, esp32c3-8mb, esp32c3-4mb)
endif

DIST_DIR       := dist/$(TARGET)
CLI            := tools/shelly-takeover/target/release/shelly-takeover
BOOTLOADER_BIN := bootloader/out/bootloader-$(CHIP)-$(FLASH_SIZE).bin
PT_BIN         := $(DIST_DIR)/partition-table-$(TARGET).bin
FINAL_ELF      := firmware/ble-ota/target/$(RUST_TARGET)/release/ble-ota-final
FINAL_BIN      := $(DIST_DIR)/ble-ota-final-$(TARGET).bin
STAGE1_ELF     := firmware/stage1-migrator/target/$(RUST_TARGET)/release/stage1-migrator
STAGE1_BIN     := $(DIST_DIR)/stage1-$(TARGET).bin
PACKAGE_ZIP    := dist/takeover-$(DEVICE).zip

OFFICIAL_REF_FLAG    := $(if $(OFFICIAL_REF),--official-ref $(OFFICIAL_REF),)
VERSION_FLAG         := $(if $(VERSION),--version $(VERSION),)
BUILD_ID_FLAG        := $(if $(BUILD_ID),--build-id $(BUILD_ID),)
BUILD_TIMESTAMP_FLAG := $(if $(BUILD_TIMESTAMP),--build-timestamp $(BUILD_TIMESTAMP),)
PACKAGE_META_FLAGS   := $(OFFICIAL_REF_FLAG) $(VERSION_FLAG) $(BUILD_ID_FLAG) $(BUILD_TIMESTAMP_FLAG)

.PHONY: all cli bootloader stage1 package release test clean clean-bootloaders FORCE

ifeq ($(DEVICE),)
all: stage1
else
all: package
endif

# Step 1: Build shelly-takeover host CLI.
cli: $(CLI)
$(CLI): FORCE
	cargo build --release $(CARGO_FLAGS) --manifest-path tools/shelly-takeover/Cargo.toml

# Step 2: Build rollback-enabled ESP-IDF 2nd-stage bootloader (skipped automatically if already on disk).
bootloader: $(BOOTLOADER_BIN)
$(BOOTLOADER_BIN):
	./bootloader/build_bootloader.sh $(CHIP) $(FLASH_SIZE)

# Step 3: Compile standard ESP-IDF partition table CSV -> 4096-byte binary.
$(PT_BIN): $(PARTITIONS_CSV) $(CLI)
	@mkdir -p $(DIST_DIR)
	$(CLI) gen-partition-table $(PARTITIONS_CSV) --flash-size $(FLASH_SIZE) -o $@

# Step 4: Build minimal hardware-agnostic BLE GATT OTA final firmware & convert ELF -> .bin.
$(FINAL_ELF): FORCE
	cargo build --release $(CARGO_FLAGS) \
		--manifest-path firmware/ble-ota/Cargo.toml \
		--target $(RUST_TARGET) \
		--features $(CHIP) \
		--bin ble-ota-final

$(FINAL_BIN): $(FINAL_ELF) $(CLI)
	@mkdir -p $(DIST_DIR)
	$(CLI) elf2bin $(FINAL_ELF) \
		--chip $(CHIP) \
		--flash-mode $(FLASH_MODE) \
		--flash-freq $(FLASH_FREQ) \
		--flash-size $(FLASH_SIZE) \
		-o $@

# Step 5 + 6: Validate & embed all 3 payloads inside Stage 1 (build.rs) and convert ELF -> .bin.
$(STAGE1_ELF): $(BOOTLOADER_BIN) $(PT_BIN) $(FINAL_BIN) FORCE
	TAKEOVER_BOOTLOADER_BIN=$(abspath $(BOOTLOADER_BIN)) \
	TAKEOVER_PARTITION_TABLE_BIN=$(abspath $(PT_BIN)) \
	TAKEOVER_FINAL_APP_BIN=$(abspath $(FINAL_BIN)) \
	cargo build --release $(CARGO_FLAGS) \
		--manifest-path firmware/stage1-migrator/Cargo.toml \
		--target $(RUST_TARGET) \
		--features $(CHIP),$(FLASH_FEATURE) \
		--bin stage1-migrator

$(STAGE1_BIN): $(STAGE1_ELF) $(CLI)
	@mkdir -p $(DIST_DIR)
	$(CLI) elf2bin $(STAGE1_ELF) \
		--chip $(CHIP) \
		--flash-mode $(FLASH_MODE) \
		--flash-freq $(FLASH_FREQ) \
		--flash-size $(FLASH_SIZE) \
		-o $@

stage1: $(STAGE1_BIN)

# Step 7: Verify all 3 embedded payloads and package a Shelly OTA ZIP archive.
package: $(STAGE1_BIN) $(CLI)
	@test -n "$(DEVICE)" || (echo "error: set DEVICE=<id> (e.g., make TARGET=esp32c6-8mb DEVICE=Mini1G4)" >&2; exit 1)
	$(CLI) package \
		--device $(DEVICE) \
		--firmware $(STAGE1_BIN) \
		$(PACKAGE_META_FLAGS) \
		-o $(PACKAGE_ZIP)
	$(CLI) inspect $(PACKAGE_ZIP)

# Build all supported targets, package every registered device, and stage release assets in dist/release/.
release: $(CLI)
	rm -rf dist/release
	mkdir -p dist/release
	cp bootloader/out/bootloader-*.bin dist/release/
	@set -eu; \
	for t in $(SUPPORTED_TARGETS); do \
		$(MAKE) --no-print-directory TARGET=$$t stage1; \
		cp dist/$$t/stage1-$$t.bin dist/$$t/ble-ota-final-$$t.bin dist/$$t/partition-table-$$t.bin dist/release/; \
		for dev in $$($(CLI) list-devices --target $$t | awk 'NR > 2 { print $$1 }'); do \
			$(CLI) package \
				--device $$dev \
				--firmware dist/$$t/stage1-$$t.bin \
				$(PACKAGE_META_FLAGS) \
				-o dist/release/takeover-$$dev.zip; \
			$(CLI) inspect dist/release/takeover-$$dev.zip; \
		done; \
	done
	cd dist/release && LC_ALL=C sha256sum *.zip *.bin > SHA256SUMS.txt

test:
	cargo test $(CARGO_FLAGS) --manifest-path crates/migration-core/Cargo.toml
	cargo test $(CARGO_FLAGS) --manifest-path tools/shelly-takeover/Cargo.toml

clean:
	rm -rf dist

clean-bootloaders:
	rm -rf bootloader/out

FORCE:
