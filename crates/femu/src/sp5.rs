//! AMD SP5 / SP6 server boards:
//! - Tyan S8040 (SP6, EPYC 8004 Siena + AST2600 BMC)
//! - MSI S4056 / MS-S378 (SP5, paired 32 MiB Genoa + Turin + AST2600 BMC)

use std::error::Error;
use std::io::Write;
use std::rc::Rc;

use femu_amd::fabric::{CoreCount, SocketCount};
use femu_amd::fch::SerialIrq;
use femu_amd::phoenix::{Phoenix, PhoenixConfig};
use femu_amd::psp_boot::{self, PspBootOptions, PspBootSlot};
use femu_amd::smn::AmdSoc;
use femu_aspeed::host::{Ast2600Kcs, Ast2600SuperIo, AstVga, BmcIdentity};
use femu_bus::Clock;
use femu_net::{IntelGbE, IntelGbEConfig, LoopbackWire, MacFamily};
use femu_pci::Bdf;

/// Options for building an SP5/SP6 server board.
#[derive(Debug, Clone)]
pub struct Sp5BoardOptions {
    pub soc: AmdSoc,
    pub sockets: SocketCount,
    pub cores: CoreCount,
    pub slot: Option<PspBootSlot>,
    pub spi_lock: bool,
    pub spi_protected_ranges: Vec<(String, std::ops::Range<u32>)>,
    pub mmconf_base: Option<u64>,
}

fn build_sp5_chipset(
    board_name: &str,
    flash: Vec<u8>,
    clock: Clock,
    console_writer: &dyn Fn() -> Box<dyn Write>,
    opts: Sp5BoardOptions,
    bmc_id: BmcIdentity,
    kcs_channels: &[(u16, u16)],
) -> Result<Phoenix, Box<dyn Error>> {
    let boot = psp_boot::load_psp_boot_image_with_options(
        &flash,
        PspBootOptions {
            preferred_slot: opts.slot,
            efs_gen_word: opts.soc.efs_gen_word(),
            ..PspBootOptions::default()
        },
    )?;
    let boot_summary = format!(
        "BOOT board={board_name} soc={} efs={:#x}(gen={:#010x}) window={:#x} slot={:?} bios_dir={:#x} reset_dst={:#010x}({:#x}B) cs_base={:#010x} apob={:?} cores={} spi_lock={}",
        opts.soc.name(),
        boot.efs_off,
        boot.efs_gen_word,
        boot.flash_window_base,
        boot.boot_slot,
        boot.bios_dir_off,
        boot.reset_dst,
        boot.reset_image.len(),
        boot.reset_cs_base,
        boot.apob_dst.map(|a| format!("{a:#010x}")),
        opts.cores.get(),
        opts.spi_lock,
    );
    eprintln!("{board_name}: {boot_summary}");

    let mut soc = Phoenix::with_config(
        flash,
        boot,
        clock,
        console_writer(),
        PhoenixConfig {
            nvme_bridge: Bdf::new(0, 0x02, 5),
            cores: opts.cores,
            sockets: opts.sockets,
            soc: opts.soc,
            spi_lock: opts.spi_lock,
            spi_protected_ranges: opts.spi_protected_ranges,
            mmconf_base: opts.mmconf_base,
        },
    );
    soc.extra_events.borrow_mut().push(boot_summary);

    // AST2600 Super I/O at 0x2e/0x2f (COM1/COM2/KCS decode) + BMC SOL UARTs at 0x3f8 & 0x2f8.
    // COM1 and COM2 interrupt on serial IRQ 4 and 3 over eSPI.
    soc.io
        .map(0x2e, 2, "ast2600_sio", Ast2600SuperIo::default())?;
    let com1_irq = soc.serial_irq_line(SerialIrq::Irq4);
    let com2_irq = soc.serial_irq_line(SerialIrq::Irq3);
    soc.io.map(
        0x3f8,
        8,
        "bmc_com1",
        femu_pc::uart::Uart::new(console_writer()).with_interrupt(com1_irq),
    )?;
    soc.io.map(
        0x2f8,
        8,
        "bmc_com2",
        femu_pc::uart::Uart::new(console_writer()).with_interrupt(com2_irq),
    )?;

    // AST2600 IPMI KCS channels.
    for &(port, spacing) in kcs_channels {
        let len = u64::from(spacing) + 1;
        let kcs = Ast2600Kcs::new(port, spacing, bmc_id.clone(), Rc::clone(&soc.extra_events));
        soc.io.map(u64::from(port), len, "ast2600_kcs", kcs)?;
    }

    Ok(soc)
}

/// Tyan S8040GM2NE: SP6 EPYC 8004 (Siena) + AST2600 BMC (KCS2 at `0xca8` spacing 4, KCS3 at `0xca2` spacing 1).
pub fn tyan_s8040(
    flash: Vec<u8>,
    clock: Clock,
    console_writer: &dyn Fn() -> Box<dyn Write>,
    opts: Sp5BoardOptions,
) -> Result<Phoenix, Box<dyn Error>> {
    let mut soc = build_sp5_chipset(
        "s8040",
        flash,
        clock,
        console_writer,
        opts,
        BmcIdentity {
            manufacturer: "TYAN".into(),
            product: "S8040GM2NE".into(),
            part_number: "S8040GM2NE".into(),
            serial: "FEMU-S8040-0001".into(),
            device_rev: 0x81,
            fw_rev: [0x02, 0x01],
            manufacturer_id: [0x7e, 0x00, 0x00],
            product_id: [0x00, 0x26],
            msi_sku: None,
            oem_netfn_2e: None,
            guid: [
                0x53, 0x38, 0x30, 0x34, 0x30, 0x00, 0x40, 0x00, 0x80, 0x00, 0xfe, 0xed, 0xfa, 0xce,
                0x80, 0x40,
            ],
        },
        &[(0x0ca8, 4), (0x0ca2, 1)],
    )?;
    // Onboard ASPEED AST1150 -> AST2600 VGA on IOS0 (40:05.3).
    soc.attach_pcie_endpoint(
        Bdf::new(0x40, 0x05, 3),
        Some(AstVga::ast1150_bridge()),
        Box::new(AstVga::ast2600()),
    );
    // Onboard I210 LAN1 (lane 132, 40:05.1, the Siena NIC slot that --nic
    // and --pxe replace) and LAN2 (lane 133, 40:05.2).
    let i210 = |mac| {
        let cfg = IntelGbEConfig::new(MacFamily::DiscreteI210).with_mac(mac);
        Box::new(IntelGbE::new(cfg, Box::new(LoopbackWire::new())))
    };
    soc.attach_nic(i210([0x00, 0x16, 0x3e, 0x80, 0x40, 0x01]));
    soc.attach_pcie_endpoint(
        Bdf::new(0x40, 0x05, 2),
        None,
        i210([0x00, 0x16, 0x3e, 0x80, 0x40, 0x02]),
    );
    Ok(soc)
}

/// MSI S4056 (MS-S378): SP5 EPYC 9004 (Genoa) or EPYC 9005 (Turin) + AST2600 BMC (KCS3 at `0xca2` spacing 1).
pub fn msi_s4056(
    flash: Vec<u8>,
    clock: Clock,
    console_writer: &dyn Fn() -> Box<dyn Write>,
    opts: Sp5BoardOptions,
) -> Result<Phoenix, Box<dyn Error>> {
    let name = match opts.soc {
        AmdSoc::Genoa => "s4056-genoa",
        AmdSoc::Turin => "s4056-turin",
        _ => "s4056",
    };
    let mut soc = build_sp5_chipset(
        name,
        flash,
        clock,
        console_writer,
        opts,
        BmcIdentity {
            manufacturer: "MSI".into(),
            product: "MS-S378".into(),
            part_number: "S4056X171RAU12".into(),
            serial: "FEMU-S4056-0001".into(),
            device_rev: 0x81,
            fw_rev: [0x02, 0x01],
            manufacturer_id: [0x7e, 0x00, 0x00],
            product_id: [0x00, 0x26],
            msi_sku: Some("S4056X171RAU12".into()),
            oem_netfn_2e: None,
            guid: [
                0x53, 0x34, 0x30, 0x35, 0x36, 0x00, 0x40, 0x00, 0x80, 0x00, 0xfe, 0xed, 0xfa, 0xce,
                0x40, 0x56,
            ],
        },
        &[(0x0ca2, 1)],
    )?;
    // Onboard ASPEED AST1150 -> AST2600 VGA on primary RB0 (00:02.3, VGA/ISA decode).
    soc.attach_pcie_endpoint(
        Bdf::new(0x00, 0x02, 3),
        Some(AstVga::ast1150_bridge()),
        Box::new(AstVga::ast2600()),
    );
    Ok(soc)
}
