//! Contributor-friendly Shelly device registry (`registry/devices.toml`).

use std::path::Path;

use migration_core::chip_id;
use serde::Deserialize;

/// Built-in device registry embedded at compile time so `shelly-takeover` works as a zero-file
/// standalone executable for end users.
pub const EMBEDDED_REGISTRY_TOML: &str = include_str!("../../../registry/devices.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct Registry {
    #[serde(rename = "device")]
    pub devices: Vec<DeviceEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceEntry {
    /// Shelly `manifest.json` `"name"` (e.g. `"Mini1G4"`).
    pub id: String,
    /// Human-readable product name (e.g. `"Shelly 1 Mini Gen4"`).
    pub display_name: String,
    /// Shelly hardware model code (e.g. `"S4SW-001X8EU"`).
    pub model: String,
    /// Hardware generation (`"gen4"`, `"gen3"`, `"gen2"`).
    pub generation: String,
    /// Generic Stage 1 binary profile (`"esp32c6-8mb"`, `"esp32c3-8mb"`, `"esp32-4mb"`, ...).
    pub target: String,
    /// Shelly `manifest.json` `"platform"` (`"esp32c6"`, `"esp32c3"`, `"esp32"`).
    pub platform: String,
    /// Optional Shelly `manifest.json` `"compatible"` glob (e.g. `"Mini1G4*"`).
    pub compatible: Option<String>,
    /// App binary filename inside the OTA ZIP (defaults to `"<id>.bin"`).
    pub app_src: Option<String>,
    /// Target partition label in `manifest.json` `"parts.app.ptn"` (defaults to `"app_0"`).
    pub app_ptn: Option<String>,
    /// Conservative maximum allowed Stage 1 binary size in bytes.
    pub max_app_size: u32,
    /// Support status (`"primary"`, `"supported"`, `"planned"`).
    pub status: String,
    /// Optional operational notes (e.g., battery wake-up guidance).
    pub notes: Option<String>,
}

impl DeviceEntry {
    pub fn resolved_app_src(&self) -> String {
        self.app_src
            .clone()
            .unwrap_or_else(|| format!("{}.bin", self.id))
    }

    pub fn resolved_app_ptn(&self) -> &str {
        self.app_ptn.as_deref().unwrap_or("app_0")
    }
}

/// Map Shelly `platform` strings to official ESP-IDF `chip_id` values.
pub fn platform_to_chip_id(platform: &str) -> Result<u16, String> {
    match platform {
        "esp32" => Ok(chip_id::ESP32),
        "esp32c3" => Ok(chip_id::ESP32C3),
        "esp32c6" => Ok(chip_id::ESP32C6),
        "esp32s3" => Ok(chip_id::ESP32S3),
        "esp32c2" => Ok(chip_id::ESP32C2),
        "esp32h2" => Ok(chip_id::ESP32H2),
        other => Err(format!("unsupported platform '{other}'")),
    }
}

/// Load the registry from `override_path` if provided, otherwise parse the embedded default registry.
pub fn load_registry(override_path: Option<&Path>) -> Result<Registry, String> {
    let text = match override_path {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read registry {}: {e}", path.display()))?,
        None => EMBEDDED_REGISTRY_TOML.to_string(),
    };
    let reg: Registry = toml::from_str(&text).map_err(|e| format!("invalid registry TOML: {e}"))?;
    if reg.devices.is_empty() {
        return Err("device registry is empty".into());
    }
    Ok(reg)
}

impl Registry {
    /// Look up a device by exact `id` (case-insensitive) or hardware `model` code.
    pub fn find(&self, query: &str) -> Option<&DeviceEntry> {
        self.devices
            .iter()
            .find(|d| d.id.eq_ignore_ascii_case(query) || d.model.eq_ignore_ascii_case(query))
    }
}
