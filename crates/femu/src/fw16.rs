//! Framework Laptop 16 (Lotus): AMD Ryzen 7040HS (Phoenix) + ChromeOS EC.

use std::cell::RefCell;
use std::error::Error;
use std::io::Write;
use std::rc::Rc;

use femu_amd::fabric::CoreCount;
use femu_amd::phoenix::{Phoenix, PhoenixConfig};
use femu_amd::psp_boot;
use femu_bus::{Clock, Device, Latch, Width};
use femu_pc::chromeec::{ChromeEcCmdPort, ChromeEcMemmap, ChromeEcPacket, ChromeEcState};
use femu_pci::Bdf;

/// M.2 2280 NVMe SSD GPP Root Port on Framework 16 (`00:02.4`).
const FW16_NVME_BRIDGE: Bdf = Bdf::new(0, 0x02, 4);

pub fn chipset(
    flash: Vec<u8>,
    clock: Clock,
    console: Box<dyn Write>,
    cores: CoreCount,
) -> Result<Phoenix, Box<dyn Error>> {
    let boot = psp_boot::load_psp_boot_image(&flash)?;
    eprintln!(
        "fw16: PSP loaded 0x62 ({:#x} bytes) at {:#010x}, CS.base={:#010x}, $BL2 at {:#010x}, APOB at {:?}, cores={}",
        boot.reset_image.len(),
        boot.reset_dst,
        boot.reset_cs_base,
        boot.bl2_ram_addr,
        boot.apob_dst.map(|a| format!("{a:#010x}")),
        cores.get(),
    );
    let mut phoenix = Phoenix::with_config(
        flash,
        boot,
        clock,
        console,
        PhoenixConfig {
            nvme_bridge: FW16_NVME_BRIDGE,
            cores,
            ..Default::default()
        },
    );
    // Keep FCH ACPI PM1/PM_TMR at 0x400..0x40c so it does not shadow ChromeOS EC 0x800..0x900.
    phoenix.set_acpi_pm_base(0x400);
    // Lotus negotiates open-drain ALERT# with the NPCX EC.
    phoenix.enable_espi_open_drain_support();

    // ChromeOS EC (NPCX/Zephyr) on eSPI:
    //   0x62, 0x66: ACPI data / command
    //   0x200..0x208: host command / status
    //   0x800..0x900: v3 packet buffer
    //   0xe00..0xf00: EC memory map ("EC" at 0xe20)
    //   0xf00..0x1000: Framework extended memmap (expansion bay config at 0xf50 = 0x00 => x8 bay)
    phoenix
        .io
        .map(0x62, 5, "ec_acpi", femu_pc::ec::AcpiEc::default())?;
    let ec = Rc::new(RefCell::new(ChromeEcState::default()));
    phoenix
        .io
        .map(0x200, 8, "chromeec_cmd", ChromeEcCmdPort(Rc::clone(&ec)))?;
    phoenix
        .io
        .map(0x800, 256, "chromeec_pkt", ChromeEcPacket(Rc::clone(&ec)))?;
    phoenix
        .io
        .map(0xe00, 256, "chromeec_mem", ChromeEcMemmap(ec))?;
    let mut ec_ext = Latch::<256>::default();
    // Framework EC UCSI 2.0 version at memmap 0x112..0x113 (I/O 0xf12..0xf13).
    ec_ext.write(0x12, Width::B2, 0x0200);
    phoenix.io.map(0xf00, 256, "chromeec_ext", ec_ext)?;

    Ok(phoenix)
}
