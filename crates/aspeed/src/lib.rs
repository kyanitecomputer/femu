//! ASPEED AST2500 and AST2400 BMC SoC model implementing [`femu_arm::Soc`].

#![forbid(unsafe_code)]

pub mod adc;
pub mod ast2600;
pub mod ast2700;
pub mod fan;
pub mod fmc;
pub mod ftgmac100;
pub mod gic;
pub mod gpio;
pub mod host;
pub mod i2c;
pub mod lpc;
pub mod rtl8211e;
pub mod scu;
pub mod snapshot;
pub mod timer;
pub mod vic;

use std::io::Write;

use adc::Adc;
use fan::FanController;
use femu_arm::{MemAccess, Soc};
use femu_bus::{Clock, Device, Hit, Latch, Ram, Reg};
use femu_core::KcsBmcSide;
use femu_core::uart::Uart;

use crate::fmc::{Fmc, FmcCtrl, FmcFlashWindow};
use crate::ftgmac100::{DmaMem, Ftgmac100};
use crate::gpio::Gpio;
use crate::i2c::AspeedI2c;
use crate::lpc::Lpc;
use crate::rtl8211e::Rtl8211e;
use crate::scu::{Ahbc, Scu, Sdmc, Wdt};
use crate::timer::Timers;
use crate::vic::{
    IRQ_GPIO, IRQ_LPC, IRQ_MAC1, IRQ_MAC2, IRQ_TIMER1, IRQ_TIMER2, IRQ_TIMER3, IRQ_UART1,
    IRQ_UART2, IRQ_UART3, IRQ_UART4, IRQ_UART5, Vic,
};

/// 512 MiB AST2500 SDRAM base and size.
pub const SDRAM_BASE: u32 = 0x8000_0000;
pub const SDRAM_SIZE: usize = 512 * 1024 * 1024;
/// Internal SRAM base.
pub const SRAM_BASE: u32 = 0x1e72_0000;
/// FMC CE0 flash window base.
pub const FMC_CE0_BASE: u32 = 0x2000_0000;
/// SPI1 CE0 (host flash) window base.
pub const SPI1_CE0_BASE: u32 = 0x3000_0000;

/// The two chips that [`Ast2500`] models. They have the same blocks at the same
/// addresses, apart from the SDRAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chip {
    /// AST2400 and AST1250, with an ARM926EJ-S.
    Ast2400,
    /// AST2500, with an ARM1176JZF-S.
    Ast2500,
}

impl Chip {
    const fn sdram_base(self) -> u32 {
        match self {
            Self::Ast2400 => 0x4000_0000,
            Self::Ast2500 => SDRAM_BASE,
        }
    }

    const fn sram_size(self) -> usize {
        match self {
            Self::Ast2400 => 32 * 1024,
            Self::Ast2500 => 36 * 1024,
        }
    }
}

/// Passive 4 KiB MMIO latch for unmodelled AST2500 blocks.
#[derive(Device, Default)]
pub(crate) struct ScratchBlock {
    #[block(0x00, len = 0x1000)]
    regs: Latch<0x1000>,
}

/// Minimal AST2500 SDHCI stub (`0x1e74_0000`): self-clears software reset bits
/// (`+0x00` bit 0, slot `+0x12c`/`+0x22c` bits 26:24) so absent-card probes finish.
#[derive(Device, Default)]
pub(crate) struct SdhciStub {
    #[reg(0x00, mask = 0xffff_fffe)]
    top_ctrl: Reg<u32>,
    #[block(0x04, len = 0x128)]
    low: Latch<0x128>,
    #[reg(0x12c, mask = 0xf8ff_ffff)]
    slot0_clk_rst: Reg<u32>,
    #[block(0x130, len = 0xfc)]
    mid: Latch<0xfc>,
    #[reg(0x22c, mask = 0xf8ff_ffff)]
    slot1_clk_rst: Reg<u32>,
    #[block(0x230, len = 0x1d0)]
    high: Latch<0x1d0>,
}

pub struct Ast2500 {
    chip: Chip,
    pub fmc: Fmc,
    fmc_ctrl: FmcCtrl,
    fmc_win: FmcFlashWindow,
    pub spi1: Fmc,
    spi1_ctrl: FmcCtrl,
    spi1_win: FmcFlashWindow,
    pub ahbc: Ahbc,
    pub vic: Vic,
    /// Raw VIC status sampled since the last tick or MMIO access.
    irq_raw: Option<u64>,
    pub sdmc: Sdmc,
    pub scu: Scu,
    pub sram: Ram,
    pub gpio: Gpio,
    pub timers: Timers,
    pub wdt: Wdt,
    pub lpc: Lpc,
    pub uart1: Uart,
    pub uart2: Uart,
    pub uart3: Uart,
    pub uart4: Uart,
    pub uart5: Uart,
    pub sdram: Ram,
    pub i2c: AspeedI2c,
    sdhci_scratch: SdhciStub,
    /// MAC1 is the NC-SI port on MJ11: no PHY on its MDIO bus.
    pub mac1: Ftgmac100,
    /// MAC2 has an RTL8211E at PHY address 0.
    pub mac2: Ftgmac100,
    pub adc: Adc,
    pub fans: FanController,
    kcs_irqs: Vec<femu_bus::Line>,
    misc_scratch: ScratchBlock,
}

/// Board-specific hardware straps and flash/PHY configuration for [`Ast2500`].
#[derive(Clone, Copy, Debug)]
pub struct Ast2500Config {
    pub chip: Chip,
    /// Bytes of SDRAM.
    pub sdram_size: usize,
    /// Initial `SCU70` hardware strap value.
    pub hwstrap: u32,
    /// JEDEC ID of the BMC SPI flash attached to FMC CE0.
    pub fmc_jedec_id: [u8; 3],
    /// JEDEC ID of the host SPI flash attached to SPI1 CE0 when not shared.
    pub spi1_jedec_id: [u8; 3],
    /// Optional RTL8211E PHY address on MAC2's MDIO bus.
    pub mac2_phy_addr: Option<u8>,
}

impl Ast2500Config {
    /// Gigabyte MJ11-EC1: MT25QL512ABB on FMC, W25Q128JV on SPI1, RTL8211E@0 on MAC2.
    pub const fn mj11() -> Self {
        Self {
            chip: Chip::Ast2500,
            sdram_size: SDRAM_SIZE,
            hwstrap: scu::HWSTRAP_AST2500_DEFAULT,
            fmc_jedec_id: [0x20, 0xba, 0x20],
            spi1_jedec_id: [0xef, 0x40, 0x18],
            mac2_phy_addr: Some(0),
        }
    }

    /// Tyan S8030GM2NE: 64 MiB N25Q512A on FMC, 32 MiB W25Q256JV on SPI1, RTL8211E@0 on MAC2.
    pub const fn s8030() -> Self {
        Self {
            chip: Chip::Ast2500,
            sdram_size: SDRAM_SIZE,
            hwstrap: scu::HWSTRAP_AST2500_DEFAULT,
            fmc_jedec_id: [0x20, 0xba, 0x20],
            spi1_jedec_id: [0xef, 0x40, 0x19],
            mac2_phy_addr: Some(0),
        }
    }

    /// OCP Leopard: an AST1250 with 128 MiB, MX25L25635F on FMC, and MAC1 on the NC-SI sideband
    /// of the host's NIC.
    pub const fn leopard() -> Self {
        Self {
            chip: Chip::Ast2400,
            sdram_size: 128 * 1024 * 1024,
            hwstrap: scu::HWSTRAP_AST2400_LEOPARD,
            fmc_jedec_id: [0xc2, 0x20, 0x19],
            spi1_jedec_id: [0xef, 0x40, 0x18],
            mac2_phy_addr: None,
        }
    }
}

impl Ast2500 {
    /// Lines only change on a tick or an MMIO access, so sample them once in between.
    #[inline]
    fn sampled_irqs(&mut self) -> u64 {
        if let Some(raw) = self.irq_raw {
            return raw;
        }
        let raw = self.vic.raw_status();
        self.irq_raw = Some(raw);
        raw
    }

    /// Creates an AST2500 configured according to `config`.
    pub fn new(
        config: Ast2500Config,
        bmc_flash: Vec<u8>,
        host_flash: Option<femu_spi::NorFlash>,
        clock: Clock,
        console: Box<dyn Write>,
        kcs3: Option<KcsBmcSide>,
        kcs4: Option<KcsBmcSide>,
    ) -> Self {
        let vic = Vic::new();
        let timers = Timers::new(
            clock.clone(),
            vic.line(IRQ_TIMER1),
            vic.line(IRQ_TIMER2),
            vic.line(IRQ_TIMER3),
        );
        let mac1 = Ftgmac100::new(clock.clone(), vic.line(IRQ_MAC1));
        let mut mac2 = Ftgmac100::new(clock.clone(), vic.line(IRQ_MAC2));
        if let Some(phy_addr) = config.mac2_phy_addr {
            mac2 = mac2.with_phy(Rtl8211e::new(phy_addr));
        }
        let wdt = Wdt::new(config.chip, clock.clone());
        let i2c = AspeedI2c::new(vic.line(12));
        let fans = FanController::new(clock.clone());
        let fmc = Fmc::ast2500_fmc(bmc_flash, config.fmc_jedec_id, clock);
        let fmc_ctrl = fmc.ctrl_device();
        let fmc_win = fmc.flash_window();

        let spi1 = match host_flash {
            Some(nor) => Fmc::from_nor_flash(nor),
            None => Fmc::new(Vec::new(), config.spi1_jedec_id),
        };
        let spi1_ctrl = spi1.ctrl_device();
        let spi1_win = spi1.flash_window();

        let uart1 = Uart::new(Box::new(std::io::sink()))
            .with_register_shift(2)
            .with_interrupt(vic.line(IRQ_UART1));
        let uart2 = Uart::new(Box::new(std::io::sink()))
            .with_register_shift(2)
            .with_interrupt(vic.line(IRQ_UART2));
        let uart3 = Uart::new(Box::new(std::io::sink()))
            .with_register_shift(2)
            .with_interrupt(vic.line(IRQ_UART3));
        let uart4 = Uart::new(Box::new(std::io::sink()))
            .with_register_shift(2)
            .with_interrupt(vic.line(IRQ_UART4));
        let uart5 = Uart::new(console)
            .with_register_shift(2)
            .with_interrupt(vic.line(IRQ_UART5));

        let gpio = Gpio::with_irq(vic.line(IRQ_GPIO));
        Self {
            chip: config.chip,
            fmc,
            fmc_ctrl,
            fmc_win,
            spi1,
            spi1_ctrl,
            spi1_win,
            ahbc: Ahbc::default(),
            vic,
            irq_raw: None,
            sdmc: Sdmc::new(config.chip, config.sdram_size),
            scu: Scu::new(config.chip, config.hwstrap),
            sram: Ram::new(config.chip.sram_size()),
            gpio,
            timers,
            wdt,
            lpc: Lpc::new(kcs3, kcs4),
            uart1,
            uart2,
            uart3,
            uart4,
            uart5,
            sdram: Ram::new(config.sdram_size),
            i2c,
            sdhci_scratch: SdhciStub::default(),
            mac1,
            mac2,
            adc: Adc::default(),
            fans,
            kcs_irqs: Vec::new(),
            misc_scratch: ScratchBlock::default(),
        }
    }

    /// Creates an AST2500 configured for Gigabyte MJ11-EC1.
    ///
    /// `bmc_flash` is the 64 MiB BMC SPI flash (`mtd0`); `host_flash` is optional host SPI flash.
    /// `console` receives UART5 (`ttyS4`, `0x1e78_4000`) output.
    pub fn mj11(
        bmc_flash: Vec<u8>,
        host_flash: Option<femu_spi::NorFlash>,
        clock: Clock,
        console: Box<dyn Write>,
        kcs3: Option<KcsBmcSide>,
        kcs4: Option<KcsBmcSide>,
    ) -> Self {
        Self::new(
            Ast2500Config::mj11(),
            bmc_flash,
            host_flash,
            clock,
            console,
            kcs3,
            kcs4,
        )
    }

    /// Creates an AST2500 configured for Tyan S8030GM2NE.
    pub fn s8030(
        bmc_flash: Vec<u8>,
        host_flash: Option<femu_spi::NorFlash>,
        clock: Clock,
        console: Box<dyn Write>,
        kcs3: Option<KcsBmcSide>,
        kcs4: Option<KcsBmcSide>,
    ) -> Self {
        Self::new(
            Ast2500Config::s8030(),
            bmc_flash,
            host_flash,
            clock,
            console,
            kcs3,
            kcs4,
        )
    }

    /// Where `addr` is in the SDRAM, if it is.
    #[inline]
    fn sdram_offset(&self, addr: u32) -> Option<u32> {
        let offset = addr.checked_sub(self.chip.sdram_base())?;
        ((offset as usize) < self.sdram.len()).then_some(offset)
    }

    /// Where `addr` is in the internal SRAM, if it is.
    #[inline]
    fn sram_offset(&self, addr: u32) -> Option<u32> {
        let offset = addr.checked_sub(SRAM_BASE)?;
        ((offset as usize) < self.sram.len()).then_some(offset)
    }

    /// Applies the SCU04 reset and SCU0C clock-stop bits of the two MACs.
    fn sync_macs(&mut self) {
        let edges = std::mem::take(&mut self.scu.mac_reset_edges);
        if edges & 1 != 0 {
            self.mac1.assert_reset();
        }
        if edges & 2 != 0 {
            self.mac2.assert_reset();
        }
        // SCU04 (system reset) and SCU0C (clock stop).
        let (reset, clock) = (self.scu.regs[1], self.scu.regs[3]);
        self.mac1
            .set_power(reset & (1 << 11) != 0, clock & (1 << 20) != 0);
        self.mac2
            .set_power(reset & (1 << 12) != 0, clock & (1 << 21) != 0);
    }

    pub fn lpc_irq_line(&self) -> femu_bus::Line {
        self.vic.line(IRQ_LPC)
    }

    /// Allocates a private per-channel KCS IRQ line that is OR-combined onto
    /// `IRQ_LPC` so multiple KCS channels (e.g. KCS2 + KCS3 on S8030) never
    /// clobber each other's interrupt state.
    pub fn kcs_irq_line(&mut self, _channel: u8) -> femu_bus::Line {
        let line = femu_bus::Line::new();
        self.kcs_irqs.push(line.clone());
        line
    }

    fn sync_kcs_irqs(&mut self) {
        if !self.kcs_irqs.is_empty() {
            let any = self.kcs_irqs.iter().any(femu_bus::Line::level);
            let lpc_line = self.vic.line(IRQ_LPC);
            if lpc_line.level() != any {
                lpc_line.set(any);
                self.irq_raw = None;
            }
        }
    }
}

impl Soc for Ast2500 {
    // The AST2500 has no global exclusive monitor: LDREX/STREX only work on
    // non-shareable normal memory, which needs the MMU.
    fn global_exclusive_monitor(&self) -> bool {
        false
    }

    fn memory(&mut self, addr: u32, _access: MemAccess) -> Option<Hit<'_>> {
        // SDRAM (quiet)
        if let Some(offset) = self.sdram_offset(addr) {
            return Some(Hit::new(&mut self.sdram, u64::from(offset), "sdram").quiet());
        }
        // Boot flash alias at 0x0000_0000..0x0400_0000 (quiet for normal fetches/reads)
        if (addr as usize) < self.fmc.len() {
            return Some(Hit::new(&mut self.fmc_win, u64::from(addr), "boot_flash").quiet());
        }
        // FMC CE0 window at 0x2000_0000..0x2400_0000
        if (FMC_CE0_BASE..FMC_CE0_BASE + 0x0400_0000).contains(&addr) {
            return Some(
                Hit::new(&mut self.fmc_win, u64::from(addr - FMC_CE0_BASE), "fmc_ce0").quiet(),
            );
        }
        // SPI1 CE0 window (host SPI flash) at 0x3000_0000.. (16 MiB or 32 MiB)
        let spi1_len = (self.spi1.len() as u32).clamp(0x0100_0000, 0x0800_0000);
        if (SPI1_CE0_BASE..SPI1_CE0_BASE + spi1_len).contains(&addr) {
            return Some(Hit::new(
                &mut self.spi1_win,
                u64::from(addr - SPI1_CE0_BASE),
                "spi1_ce0",
            ));
        }
        // Internal SRAM at 0x1e72_0000 (quiet)
        if let Some(offset) = self.sram_offset(addr) {
            return Some(Hit::new(&mut self.sram, u64::from(offset), "sram").quiet());
        }

        // MMIO peripheral blocks, any of which may move an interrupt line
        self.irq_raw = None;
        match addr {
            0x1e60_0000..=0x1e60_00ff => Some(Hit::new(
                &mut self.ahbc,
                u64::from(addr - 0x1e60_0000),
                "ahbc",
            )),
            0x1e62_0000..=0x1e62_00ff => Some(Hit::new(
                &mut self.fmc_ctrl,
                u64::from(addr - 0x1e62_0000),
                "fmc",
            )),
            0x1e63_0000..=0x1e63_00ff => Some(Hit::new(
                &mut self.spi1_ctrl,
                u64::from(addr - 0x1e63_0000),
                "spi1",
            )),
            0x1e66_0000..=0x1e66_0fff => {
                self.sync_macs();
                Some(Hit::new(
                    &mut self.mac1,
                    u64::from(addr - 0x1e66_0000),
                    "mac1",
                ))
            }
            0x1e68_0000..=0x1e68_0fff => {
                self.sync_macs();
                Some(Hit::new(
                    &mut self.mac2,
                    u64::from(addr - 0x1e68_0000),
                    "mac2",
                ))
            }
            0x1e6c_0000..=0x1e6c_01ff => Some(Hit::new(
                &mut self.vic,
                u64::from(addr - 0x1e6c_0000),
                "vic",
            )),
            0x1e6e_0000..=0x1e6e_03ff => Some(Hit::new(
                &mut self.sdmc,
                u64::from(addr - 0x1e6e_0000),
                "sdmc",
            )),
            0x1e6e_2000..=0x1e6e_21ff => Some(Hit::new(
                &mut self.scu,
                u64::from(addr - 0x1e6e_2000),
                "scu",
            )),
            0x1e74_0000..=0x1e74_0fff => Some(Hit::new(
                &mut self.sdhci_scratch,
                u64::from(addr - 0x1e74_0000),
                "sdhci",
            )),
            0x1e78_0000..=0x1e78_01ff => Some(Hit::new(
                &mut self.gpio,
                u64::from(addr - 0x1e78_0000),
                "gpio",
            )),
            0x1e78_2000..=0x1e78_207f => Some(Hit::new(
                &mut self.timers,
                u64::from(addr - 0x1e78_2000),
                "timers",
            )),
            0x1e78_3000..=0x1e78_301f => Some(Hit::new(
                &mut self.uart1,
                u64::from(addr - 0x1e78_3000),
                "uart1",
            )),
            0x1e78_4000..=0x1e78_401f => Some(Hit::new(
                &mut self.uart5,
                u64::from(addr - 0x1e78_4000),
                "uart5",
            )),
            0x1e78_5000..=0x1e78_507f => Some(Hit::new(
                &mut self.wdt,
                u64::from(addr - 0x1e78_5000),
                "wdt",
            )),
            0x1e78_6000..=0x1e78_607f => Some(Hit::new(
                &mut self.fans,
                u64::from(addr - 0x1e78_6000),
                "fans",
            )),
            0x1e78_d000..=0x1e78_d01f => Some(Hit::new(
                &mut self.uart2,
                u64::from(addr - 0x1e78_d000),
                "uart2",
            )),
            0x1e78_9000..=0x1e78_91ff => Some(Hit::new(
                &mut self.lpc,
                u64::from(addr - 0x1e78_9000),
                "lpc",
            )),
            0x1e78_e000..=0x1e78_e01f => Some(Hit::new(
                &mut self.uart3,
                u64::from(addr - 0x1e78_e000),
                "uart3",
            )),
            0x1e78_f000..=0x1e78_f01f => Some(Hit::new(
                &mut self.uart4,
                u64::from(addr - 0x1e78_f000),
                "uart4",
            )),
            0x1e78_a000..=0x1e78_afff => Some(Hit::new(
                &mut self.i2c,
                u64::from(addr - 0x1e78_a000),
                "i2c",
            )),
            0x1e6e_6000..=0x1e6e_6fff => Some(Hit::new(
                &mut self.misc_scratch,
                u64::from(addr - 0x1e6e_6000),
                "gfx",
            )),
            0x1e6e_9000..=0x1e6e_9fff => Some(Hit::new(
                &mut self.adc,
                u64::from(addr - 0x1e6e_9000),
                "adc",
            )),
            _ => None,
        }
    }

    fn peek(&mut self, addr: u32, buf: &mut [u8]) -> usize {
        if let Some(offset) = self.sdram_offset(addr) {
            let off = offset as usize;
            let slice = self.sdram.bytes().unwrap();
            let n = buf.len().min(slice.len() - off);
            buf[..n].copy_from_slice(&slice[off..off + n]);
            return n;
        }
        if (addr as usize) < self.fmc.len() {
            return self.fmc.peek(addr, buf);
        }
        if (FMC_CE0_BASE..FMC_CE0_BASE + 0x0400_0000).contains(&addr) {
            return self.fmc.peek(addr - FMC_CE0_BASE, buf);
        }
        if let Some(offset) = self.sram_offset(addr) {
            let off = offset as usize;
            let slice = self.sram.bytes().unwrap();
            let n = buf.len().min(slice.len() - off);
            buf[..n].copy_from_slice(&slice[off..off + n]);
            return n;
        }
        0
    }

    #[inline]
    fn ram_window(&mut self) -> Option<(u32, &mut [u8])> {
        Some((self.chip.sdram_base(), self.sdram.as_mut_slice()))
    }

    fn tick(&mut self) {
        if let Some(bytes) = self.sdmc.take_ecc_init() {
            let init = self.sdmc.regs[0x7c / 4].to_le_bytes();
            let dram = self.sdram.as_mut_slice();
            let bytes = bytes.min(dram.len());
            for (i, b) in dram[..bytes].iter_mut().enumerate() {
                *b = init[i % 4];
            }
            self.sdmc.finish_ecc_init();
        }
        let sdram_base = self.chip.sdram_base();
        self.irq_raw = None;
        self.sync_kcs_irqs();
        self.timers.tick();
        self.wdt.tick();
        self.fans.tick();
        self.i2c.service_dma(sdram_base, self.sdram.as_mut_slice());
        self.fmc.service_dma(sdram_base, self.sdram.as_mut_slice());
        self.spi1.service_dma(sdram_base, self.sdram.as_mut_slice());
        self.sync_macs();
        let mut mem = DmaMem::new(
            sdram_base,
            self.sdram.as_mut_slice(),
            SRAM_BASE,
            self.sram.as_mut_slice(),
        );
        self.mac1.tick(&mut mem);
        self.mac2.tick(&mut mem);
    }

    fn next_event_ns(&self) -> Option<u64> {
        [
            self.timers.next_event_ns(),
            self.wdt.next_event_ns(),
            self.mac1.next_event_ns(),
            self.mac2.next_event_ns(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    #[inline]
    fn irq_pending(&mut self) -> bool {
        self.sync_kcs_irqs();
        let raw = self.sampled_irqs();
        (raw & self.vic.enable & !self.vic.select) != 0
    }

    #[inline]
    fn fiq_pending(&mut self) -> bool {
        let raw = self.sampled_irqs();
        (raw & self.vic.enable & self.vic.select) != 0
    }

    fn take_poll(&mut self) -> Option<u64> {
        self.fmc.take_poll()
    }

    fn take_reset(&mut self) -> bool {
        std::mem::take(&mut self.wdt.reset_requested)
    }

    fn reset(&mut self) {
        // What a watchdog reset leaves alone: the SDRAM controller unless its
        // reset mask or a full-chip reset takes it, and with it the DRAM
        // contents and the handshake that tells the loader to skip training;
        // the SCU's reset flags, which gain the flag of the watchdog.
        let cause = self.wdt.take_cause();
        let keep_sdram = cause.is_some_and(|c| !c.resets_sdram);
        let flags = self.scu.regs[0x3c / 4];
        let handshake = self.scu.regs[0x40 / 4];

        self.fmc_ctrl.reset();
        self.spi1_ctrl.reset();
        self.ahbc.reset();
        self.vic.reset();
        self.irq_raw = None;
        if !keep_sdram {
            self.sdmc.reset();
        }
        self.scu.reset();
        if let Some(c) = cause {
            let flag = match self.chip {
                // One flag for both watchdogs.
                Chip::Ast2400 => 1 << 1,
                Chip::Ast2500 => 1 << (2 + c.channel),
            };
            self.scu.regs[0x3c / 4] = flags | flag;
        }
        if keep_sdram {
            self.scu.regs[0x40 / 4] = handshake;
        }
        self.gpio.reset();
        self.timers.reset();
        self.wdt.reset();
        self.lpc.reset();
        self.uart1.reset();
        self.uart2.reset();
        self.uart3.reset();
        self.uart4.reset();
        self.uart5.reset();
        self.i2c.reset();
        self.sdhci_scratch.reset();
        self.mac1.reset();
        self.mac2.reset();
        self.adc.reset();
        self.fans.reset();
        self.misc_scratch.reset();
    }

    fn take_trace_events(&mut self) -> Vec<String> {
        self.lpc.take_trace_events()
    }
}
