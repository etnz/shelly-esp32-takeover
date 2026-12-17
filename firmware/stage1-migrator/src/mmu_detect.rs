//! Hardware MMU inspection to dynamically detect the exact physical SPI Flash range from which
//! Stage 1 is currently executing.
//!
//! Because Shelly Gen2/Gen3/Gen4 devices keep their partition tables at non-standard addresses
//! (`0x10000`, `0xF000`, etc.) and Shelly's stock OTA may flash Stage 1 into either `app_0` or
//! `app_1`, reading the hardware MMU registers directly is the only layout-independent way to know
//! Stage 1's true physical flash location.

use migration_core::FlashRange;

/// Inspect the SoC flash MMU and return the contiguous physical flash range `[min_paddr, max_end)`
/// covering all currently valid flash MMU mappings for Stage 1.
///
/// Returns `None` if no valid MMU mapping is found (which triggers an immediate safe abort).
pub fn detect_running_flash_region() -> Option<FlashRange> {
    #[cfg(feature = "esp32c6")]
    {
        detect_esp32c6_mmu()
    }

    #[cfg(feature = "esp32c3")]
    {
        detect_esp32c3_mmu()
    }
}

#[cfg(feature = "esp32c6")]
fn detect_esp32c6_mmu() -> Option<FlashRange> {
    // ESP32-C6 has an indexed flash MMU accessed via SPI0 (256 entries, page size controlled by
    // SPI_MEM_C_MMU_POWER_CTRL_REG.SPI_MMU_PAGE_SIZE: 0 => 64 KiB, 1 => 32 KiB, 2 => 16 KiB, 3 => 8 KiB).
    const ENTRY_COUNT: u32 = 256;

    critical_section::with(|_| {
        let spi0 = esp_hal::peripherals::SPI0::regs();
        let code = spi0.mmu_power_ctrl().read().spi_mmu_page_size().bits() as u32;
        let page_size = 0x1_0000u32 >> code;

        let mut min_paddr: Option<u32> = None;
        let mut max_end: u32 = 0;

        for entry_id in 0..ENTRY_COUNT {
            spi0.mmu_item_index()
                .write(|w| unsafe { w.mmu_item_index().bits(entry_id) });
            let item = spi0.mmu_item_content().read();
            if item.valid().bit() {
                let paddr = (item.paddr().bits() as u32).saturating_mul(page_size);
                let end = paddr.saturating_add(page_size);
                min_paddr = Some(match min_paddr {
                    Some(cur) => cur.min(paddr),
                    None => paddr,
                });
                if end > max_end {
                    max_end = end;
                }
            }
        }

        min_paddr.and_then(|start| {
            max_end
                .checked_sub(start)
                .filter(|&sz| sz > 0)
                .map(|sz| FlashRange::new(start, sz))
        })
    })
}

#[cfg(feature = "esp32c3")]
fn detect_esp32c3_mmu() -> Option<FlashRange> {
    // ESP32-C3 has a direct-mapped MMU_TABLE peripheral (128 entries, fixed 64 KiB page size).
    const PAGE_SIZE: u32 = 0x1_0000;

    critical_section::with(|_| {
        let mmu = esp_hal::peripherals::MMU_TABLE::regs();
        let mut min_paddr: Option<u32> = None;
        let mut max_end: u32 = 0;

        for entry in mmu.entry_iter() {
            let val = entry.read();
            if !val.invalid().bit() {
                let paddr = (val.paddr().bits() as u32) << 16;
                let end = paddr.saturating_add(PAGE_SIZE);
                min_paddr = Some(match min_paddr {
                    Some(cur) => cur.min(paddr),
                    None => paddr,
                });
                if end > max_end {
                    max_end = end;
                }
            }
        }

        min_paddr.and_then(|start| {
            max_end
                .checked_sub(start)
                .filter(|&sz| sz > 0)
                .map(|sz| FlashRange::new(start, sz))
        })
    })
}
