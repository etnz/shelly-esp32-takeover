//! ESP-IDF `otadata` partition entry encoding and CRC-32 calculation.
//!
//! Matches ESP-IDF's `esp_ota_select_entry_t` and `esp32-ble-ota`'s `otadata` module byte-for-byte.

/// Byte length of one `esp_ota_select_entry_t` record.
pub const OTADATA_ENTRY_LEN: usize = 32;

/// Target A/B OTA application slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OtaSlot {
    /// Application slot 0 (`ota_0` / `app0`).
    Slot0 = 0,
    /// Application slot 1 (`ota_1` / `app1`).
    Slot1 = 1,
}

impl OtaSlot {
    /// Initial `ota_seq` value selecting this slot in a 2-slot layout:
    /// - `Slot0`: `ota_seq = 1` (`(1 - 1) % 2 == 0`)
    /// - `Slot1`: `ota_seq = 2` (`(2 - 1) % 2 == 1`)
    pub const fn initial_seq(self) -> u32 {
        match self {
            Self::Slot0 => 1,
            Self::Slot1 => 2,
        }
    }
}

/// ESP-IDF `esp_ota_img_states_t` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum OtaStateValue {
    /// Newly flashed OTA image awaiting first boot.
    New = 0x0,
    /// First boot under rollback protection awaiting confirmation.
    PendingVerify = 0x1,
    /// Confirmed valid application image.
    Valid = 0x2,
    /// Explicitly marked invalid.
    Invalid = 0x3,
    /// Aborted by bootloader rollback.
    Aborted = 0x4,
    /// Uninitialized / undefined.
    Undefined = 0xFFFF_FFFF,
}

/// One 32-byte `esp_ota_select_entry_t` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaSelectEntry {
    /// Monotonic OTA sequence number (`>= 1`).
    pub ota_seq: u32,
    /// Bootloader verification state.
    pub ota_state: OtaStateValue,
}

impl OtaSelectEntry {
    /// Construct the initial post-migration entry selecting `slot` as [`OtaStateValue::Valid`].
    ///
    /// Marking the initial migrated final firmware `Valid` is deliberate: immediately after
    /// Stage 1 migration, the opposite slot does not contain a standard rollback target (it holds
    /// the retired Stage 1 image or empty flash). Subsequent BLE OTA updates performed by
    /// `esp32-ble-ota` transition to `New -> PendingVerify -> Valid` with full rollback back to
    /// this confirmed baseline slot.
    pub const fn initial_valid_for(slot: OtaSlot) -> Self {
        Self {
            ota_seq: slot.initial_seq(),
            ota_state: OtaStateValue::Valid,
        }
    }

    /// Encode into the canonical 32-byte ESP-IDF `esp_ota_select_entry_t` representation.
    pub fn encode(&self) -> [u8; OTADATA_ENTRY_LEN] {
        let mut out = [0xFFu8; OTADATA_ENTRY_LEN];
        out[0..4].copy_from_slice(&self.ota_seq.to_le_bytes());
        out[24..28].copy_from_slice(&(self.ota_state as u32).to_le_bytes());
        let crc = esp_otadata_crc32(&self.ota_seq.to_le_bytes());
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decode and CRC-verify a 32-byte raw `otadata` record.
    pub fn decode(raw: &[u8; OTADATA_ENTRY_LEN]) -> Option<Self> {
        let ota_seq = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let state_raw = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let stored_crc = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);

        if ota_seq == 0 || ota_seq == 0xFFFF_FFFF {
            return None;
        }
        let ota_state = match state_raw {
            0x0 => OtaStateValue::New,
            0x1 => OtaStateValue::PendingVerify,
            0x2 => OtaStateValue::Valid,
            0x3 => OtaStateValue::Invalid,
            0x4 => OtaStateValue::Aborted,
            0xFFFF_FFFF => OtaStateValue::Undefined,
            _ => return None,
        };
        if esp_otadata_crc32(&ota_seq.to_le_bytes()) != stored_crc {
            return None;
        }
        Some(Self { ota_seq, ota_state })
    }

    /// Returns the `OtaSlot` selected by this entry in a 2-slot layout.
    pub const fn selected_slot(&self) -> OtaSlot {
        if ((self.ota_seq - 1) & 1) == 0 {
            OtaSlot::Slot0
        } else {
            OtaSlot::Slot1
        }
    }
}

/// Exact CRC-32 used by ESP-IDF `otadata` (`esp_rom_crc32_le(UINT32_MAX, data, len)`).
pub fn esp_otadata_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
