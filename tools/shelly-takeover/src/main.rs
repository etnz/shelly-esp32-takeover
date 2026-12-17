//! `shelly-takeover` — standalone cross-platform CLI tool for compiling ESP-IDF images,
//! partition tables, and packaging/inspecting Shelly single-pass ESP32 takeover archives.

mod elf2bin;
mod partition_csv;
mod registry;
mod sha1;
mod shelly;
mod zip_io;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use migration_core::STANDARD_PARTITION_TABLE_OFFSET;
use sha2::{Digest, Sha256};

use crate::{
    elf2bin::{
        Elf2BinOptions, elf_to_esp_idf_bin, parse_flash_freq_code, parse_flash_mode,
        parse_flash_size_code,
    },
    partition_csv::compile_partition_csv,
    registry::{load_registry, platform_to_chip_id},
    sha1::hex_lower,
    shelly::{
        TargetDeviceMetadata, derive_metadata_from_official_zip, inspect_shelly_ota_zip,
        package_shelly_ota_zip,
    },
};

#[derive(Parser)]
#[command(
    name = "shelly-takeover",
    version,
    about = "Build, package, inspect, and verify open-source Shelly ESP32 single-pass OTA takeover archives"
)]
struct Cli {
    /// Optional path to a custom devices.toml registry overriding the embedded registry.
    #[arg(long, global = true)]
    registry: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List Shelly devices declared in the device registry.
    ListDevices {
        /// Filter by generic target profile (e.g. esp32c6-8mb, esp32c3-8mb).
        #[arg(long)]
        target: Option<String>,
        /// Filter by generation (gen4, gen3, gen2).
        #[arg(long)]
        generation: Option<String>,
    },

    /// Convert a linked ESP32 ELF executable into a validated ESP-IDF application binary (.bin).
    Elf2bin {
        /// Path to the input ELF executable.
        elf: PathBuf,

        /// Output path for the generated ESP-IDF .bin application image.
        #[arg(short, long)]
        output: PathBuf,

        /// Target SoC (esp32c6, esp32c3, esp32, esp32s3, esp32c2, esp32h2).
        #[arg(long)]
        chip: String,

        /// SPI flash mode (dio, dout, qio, qout).
        #[arg(long, default_value = "dio")]
        flash_mode: String,

        /// SPI flash frequency (80mhz, 40mhz, 26mhz, 20mhz).
        #[arg(long, default_value = "80mhz")]
        flash_freq: String,

        /// SPI flash capacity (1mb, 2mb, 4mb, 8mb, 16mb, 32mb).
        #[arg(long, default_value = "8mb")]
        flash_size: String,

        /// Minimum chip revision byte recorded in the image header.
        #[arg(long, default_value_t = 0)]
        min_chip_rev: u8,
    },

    /// Compile an ESP-IDF partitions.csv file into a validated 4096-byte binary partition table.
    GenPartitionTable {
        /// Path to the input partitions.csv file.
        csv: PathBuf,

        /// Target SPI Flash size (4mb, 8mb, 16mb).
        #[arg(long, default_value = "8mb")]
        flash_size: String,

        /// Output path for the 4096-byte partition-table.bin file.
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Verify all three embedded Stage 1 payloads and package a Shelly OTA ZIP archive.
    Package {
        /// Device ID or model code from the registry (e.g. Mini1G4 or S4SW-001X8EU).
        #[arg(long, conflicts_with = "from_official", required_unless_present = "from_official")]
        device: Option<String>,

        /// Derive device metadata directly from an official Shelly OTA ZIP archive.
        #[arg(long, conflicts_with = "device", required_unless_present = "device")]
        from_official: Option<PathBuf>,

        /// Optional official Shelly OTA ZIP to cross-check bootloader SPI compatibility when
        /// packaging with `--device`.
        #[arg(long, conflicts_with = "from_official")]
        official_ref: Option<PathBuf>,

        /// Path to the generic Stage 1 ESP-IDF application binary (.bin).
        #[arg(long)]
        firmware: PathBuf,

        /// Output path for the generated Shelly OTA ZIP archive.
        #[arg(short, long)]
        output: PathBuf,

        /// Firmware version string recorded in manifest.json.
        #[arg(long, default_value = "0.1.0")]
        version: String,

        /// Build identifier recorded in manifest.json.
        #[arg(long, default_value = "20260101-000000/shelly-takeover-0.1.0")]
        build_id: String,

        /// ISO-8601 build timestamp recorded in manifest.json.
        #[arg(long, default_value = "2026-01-01T00:00:00Z")]
        build_timestamp: String,
    },

    /// Inspect and verify the integrity of a Shelly OTA ZIP archive (official or generated).
    Inspect {
        /// Path to the Shelly OTA ZIP archive.
        archive: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::ListDevices { target, generation } => {
            let reg = load_registry(cli.registry.as_deref())?;
            println!(
                "{:<14} {:<16} {:<13} {:<6} {:<10} {}",
                "ID", "MODEL", "TARGET", "GEN", "STATUS", "NAME"
            );
            println!("{}", "-".repeat(82));
            for d in &reg.devices {
                if let Some(t) = &target {
                    if !d.target.eq_ignore_ascii_case(t) {
                        continue;
                    }
                }
                if let Some(g) = &generation {
                    if !d.generation.eq_ignore_ascii_case(g) {
                        continue;
                    }
                }
                println!(
                    "{:<14} {:<16} {:<13} {:<6} {:<10} {}",
                    d.id, d.model, d.target, d.generation, d.status, d.display_name
                );
            }
            Ok(())
        }

        Commands::Elf2bin {
            elf,
            output,
            chip,
            flash_mode,
            flash_freq,
            flash_size,
            min_chip_rev,
        } => {
            let target_chip = platform_to_chip_id(&chip)?;
            let opts = Elf2BinOptions {
                chip_id: target_chip,
                spi_mode: parse_flash_mode(&flash_mode)?,
                spi_speed_code: parse_flash_freq_code(target_chip, &flash_freq)?,
                spi_size_code: parse_flash_size_code(&flash_size)?,
                min_chip_rev,
            };
            let elf_bytes = read_file(&elf)?;
            let bin = elf_to_esp_idf_bin(&elf_bytes, opts)?;
            write_file(&output, &bin)?;
            println!(
                "Converted ELF -> ESP-IDF binary: {} ({} bytes, chip={}, sha256={})",
                output.display(),
                bin.len(),
                chip,
                hex_lower(&Sha256::digest(&bin))
            );
            Ok(())
        }

        Commands::GenPartitionTable {
            csv,
            flash_size,
            output,
        } => {
            let flash_bytes = parse_flash_size_arg(&flash_size)?;
            let text = std::fs::read_to_string(&csv)
                .map_err(|e| format!("failed to read {}: {e}", csv.display()))?;
            let bin = compile_partition_csv(&text, flash_bytes)?;
            write_file(&output, &bin)?;
            println!(
                "Generated validated partition table: {} (4096 bytes, sha256={})",
                output.display(),
                hex_lower(&Sha256::digest(bin))
            );
            Ok(())
        }

        Commands::Package {
            device,
            from_official,
            official_ref,
            firmware,
            output,
            version,
            build_id,
            build_timestamp,
        } => {
            let mut meta = if let Some(dev_query) = device {
                let reg = load_registry(cli.registry.as_deref())?;
                let entry = reg.find(&dev_query).ok_or_else(|| {
                    format!(
                        "unknown device '{dev_query}'. Run `shelly-takeover list-devices` or pass `--from-official <official.zip>`."
                    )
                })?;
                if let Some(note) = &entry.notes {
                    eprintln!("note ({}): {note}", entry.id);
                }
                TargetDeviceMetadata::from(entry)
            } else if let Some(official_path) = from_official {
                let official_bytes = read_file(&official_path)?;
                derive_metadata_from_official_zip(&official_bytes)?
            } else {
                return Err("either --device or --from-official must be provided".into());
            };

            if let Some(ref_path) = official_ref {
                let ref_bytes = read_file(&ref_path)?;
                let ref_meta = derive_metadata_from_official_zip(&ref_bytes)?;
                meta.official_boot_header = ref_meta.official_boot_header;
            }

            let fw_bytes = read_file(&firmware)?;
            let (zip_bytes, manifest, bundle) = package_shelly_ota_zip(
                &meta,
                &fw_bytes,
                &version,
                &build_id,
                &build_timestamp,
            )?;

            write_file(&output, &zip_bytes)?;

            let zip_sha = hex_lower(&Sha256::digest(&zip_bytes));
            println!("Verified all 3 embedded Stage 1 payloads:");
            println!(
                "  Bootloader:      {} bytes (spi_mode={} flash={}MB sha256={})",
                bundle.bootloader.total_len,
                bundle.bootloader.header.spi_mode,
                bundle.bootloader.header.flash_size_bytes().unwrap_or(0) / (1024 * 1024),
                hex_lower(&bundle.bootloader.sha256)
            );
            println!(
                "  Partition table: 4096 bytes @ 0x{:x} (ota_0=0x{:x}/{}KiB ota_1=0x{:x}/{}KiB sha256={})",
                STANDARD_PARTITION_TABLE_OFFSET,
                bundle.layout.ota_0.offset,
                bundle.layout.ota_0.size / 1024,
                bundle.layout.ota_1.offset,
                bundle.layout.ota_1.size / 1024,
                hex_lower(&bundle.partition_table_sha256)
            );
            println!(
                "  Final BLE app:   {} bytes (chip_id=0x{:04x} sha256={})",
                bundle.final_app.total_len,
                bundle.final_app.header.chip_id,
                hex_lower(&bundle.final_app.sha256)
            );
            println!("Packaged Shelly OTA archive: {}", output.display());
            println!("  Device:      {} ({})", manifest.name, manifest.platform);
            if let Some(compat) = &manifest.compatible {
                println!("  Compatible:  {compat}");
            }
            println!("  Stage 1 bin: {} bytes", fw_bytes.len());
            println!(
                "  Archive:     {} bytes (ZIP_STORED, manifest-first)",
                zip_bytes.len()
            );
            println!("  SHA-256:     {zip_sha}");
            Ok(())
        }

        Commands::Inspect { archive } => {
            let bytes = read_file(&archive)?;
            let summary = inspect_shelly_ota_zip(&bytes)?;
            print!("{summary}");
            Ok(())
        }
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    std::fs::write(path, bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn parse_flash_size_arg(s: &str) -> Result<u32, String> {
    match s.to_ascii_lowercase().as_str() {
        "4mb" => Ok(4 * 1024 * 1024),
        "8mb" => Ok(8 * 1024 * 1024),
        "16mb" => Ok(16 * 1024 * 1024),
        other => Err(format!(
            "unsupported flash size '{other}' (expected 4mb, 8mb, or 16mb)"
        )),
    }
}
