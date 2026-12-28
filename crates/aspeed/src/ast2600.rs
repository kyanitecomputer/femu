//! ASPEED AST2600 BMC SoC model implementing [`femu_arm::Soc`].
//!
//! Uses a Cortex-A7 (ARMv7-A) CPU with GIC-400 (`0x4046_0000`), 88 KiB internal
//! SRAM (`0x1000_0000`), FMC/SPI1/SPI2 flash windows, AST2600 SCU/SDMC/WDT, and
//! shared ASPEED UART/Timer/GPIO/I2C/LPC/FTGMAC100/ADC/Fan peripherals.

use std::cell::RefCell;
use std::io::Write;
use std::rc::Rc;

use femu_arm::{MemAccess, Soc};
use femu_bus::{Clock, Device, Hit, Latch, Ram, Width};
use femu_core::KcsBmcSide;
use femu_core::uart::Uart;
use sha1::Digest as _;

use crate::adc::Adc;
use crate::fan::Ast2600FanController;
use crate::fmc::{Fmc, FmcCtrl, FmcFlashWindow};
use crate::ftgmac100::{DmaMem, Ftgmac100, SharedPhy};
use crate::gic::{
    Gic400, Gicc, Gicd, IRQ_GPIO0, IRQ_GPIO1, IRQ_HACE, IRQ_I2C_BASE, IRQ_KCS1, IRQ_KCS2, IRQ_KCS3,
    IRQ_KCS4, IRQ_LPC, IRQ_MAC1, IRQ_MAC2, IRQ_MAC3, IRQ_MAC4, IRQ_TIMER1, IRQ_TIMER2, IRQ_TIMER3,
    IRQ_UART1, IRQ_UART2, IRQ_UART3, IRQ_UART4, IRQ_UART5, PPI_PHYS_TIMER, PPI_VIRT_TIMER,
};
use crate::gpio::Gpio;
use crate::i2c::AspeedI2c;
use crate::lpc::Lpc;
use crate::rtl8211e::Rtl8211e;
use crate::timer::Timers;
use crate::{ScratchBlock, SdhciStub};

/// AST2600 GIC-400 base address (reported via Cortex-A7 `CBAR`).
pub const GIC_BASE: u32 = 0x4046_0000;
/// 88 KiB internal SRAM (`0x1000_0000`, used by U-Boot SPL).
pub const SRAM_BASE: u32 = 0x1000_0000;
pub const SRAM_SIZE: usize = 88 * 1024;
/// SDRAM base (`0x8000_0000`); 512 MiB on server boards (fits alongside a 2 GiB host in wasm32).
pub const SDRAM_BASE: u32 = 0x8000_0000;
pub const SDRAM_SIZE: usize = 512 * 1024 * 1024;
/// FMC CE0 flash window (`0x2000_0000`, up to 128 MiB).
pub const FMC_CE0_BASE: u32 = 0x2000_0000;
/// SPI1 CE0 (host flash) window (`0x3000_0000`).
pub const SPI1_CE0_BASE: u32 = 0x3000_0000;

/// AST2600 SCU unlock key (`SCU000`).
const SCU_KEY: u32 = 0x1688_a8a8;
/// AST2600 SDMC unlock key (`MCR000`).
const SDMC_KEY: u32 = 0xfc60_0309;
/// AST2600-A3 silicon revision (`SCU004` / `SCU014`).
pub const AST2600_A3_REV: u32 = 0x0503_0303;

/// AST2600 System Control Unit (`0x1e6e_2000`, 4 KiB).
pub struct Ast2600Scu {
    pub(crate) unlocked: bool,
    pub(crate) regs: [u32; 0x400],
    pub(crate) rng: u32,
    hwstrap1: u32,
    hwstrap2: u32,
}

impl Ast2600Scu {
    pub fn new(hwstrap1: u32, hwstrap2: u32) -> Self {
        let mut s = Self {
            unlocked: false,
            regs: [0; 0x400],
            rng: 0x2468_ace1,
            hwstrap1,
            hwstrap2,
        };
        s.reset();
        s
    }

    fn set(&mut self, offset: usize, val: u32) {
        self.regs[offset / 4] = val;
    }
}

impl Device for Ast2600Scu {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let off = (offset & !3) as usize;
        match off {
            0x000 => u64::from(u32::from(self.unlocked)),
            // PLL extended parameter registers: bit 31 = PLL locked (DPLL is at 0x264)
            0x204 | 0x214 | 0x224 | 0x244 | 0x254 | 0x264 => {
                u64::from(self.regs[off / 4] | (1 << 31))
            }
            // The valid flag of the second generator, which has a new number
            // whenever it is enabled.
            0x530 if self.regs[off / 4] & 1 == 0 => u64::from(self.regs[off / 4] | 1 << 31),
            0x534 if self.regs[0x530 / 4] & 1 != 0 => 0,
            0x524 | 0x534 => {
                self.rng = self.rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                u64::from(self.rng)
            }
            _ => self.regs.get(off / 4).copied().map(u64::from).unwrap_or(0),
        }
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        let off = (offset & !3) as usize;
        let v = value as u32;
        if off == 0x000 {
            self.unlocked = v == SCU_KEY;
            return;
        }
        if !self.unlocked {
            return;
        }
        match off {
            // SCU500/SCU510 HWSTRAP1/2: W1S; SCU504/SCU514: W1C
            0x500 => self.regs[0x500 / 4] |= v,
            0x504 => self.regs[0x500 / 4] &= !v,
            0x510 => self.regs[0x510 / 4] |= v,
            0x514 => self.regs[0x510 / 4] &= !v,
            // Reset set (W1S) and clear (W1C) registers
            0x040 => self.regs[0x040 / 4] |= v,
            0x044 => self.regs[0x040 / 4] &= !v,
            0x050 => self.regs[0x050 / 4] |= v,
            0x054 => self.regs[0x050 / 4] &= !v,
            // Reset log registers: W1C
            0x064 => self.regs[0x064 / 4] &= !v,
            0x074 => self.regs[0x074 / 4] &= !v,
            // Clock stop set (W1S) and clear (W1C) registers
            0x080 => self.regs[0x080 / 4] |= v,
            0x084 => self.regs[0x080 / 4] &= !v,
            0x090 => self.regs[0x090 / 4] |= v,
            0x094 => self.regs[0x090 / 4] &= !v,
            _ if off / 4 < self.regs.len() => self.regs[off / 4] = v,
            _ => {}
        }
    }

    fn reset(&mut self) {
        self.unlocked = false;
        self.regs.fill(0);
        self.set(0x004, AST2600_A3_REV); // Silicon revision ID
        self.set(0x014, AST2600_A3_REV); // Silicon revision ID alias
        self.set(0x040, 0xf7c3_fed8); // Reset control set 1 default (peripherals in reset)
        self.set(0x050, 0x0dff_fffc); // Reset control set 2 default
        self.set(0x064, 0x0000_0001); // System reset log: power-on reset
        self.set(0x074, 0x0000_0001); // SRST# log
        self.set(0x530, 0x0000_000e); // second random number generator
        self.set(0x080, 0xffff_7f8a); // Clock stop set 1 default (clocks gated)
        self.set(0x090, 0xfff0_fff0); // Clock stop set 2 default
        // HPLL (1200 MHz), APLL (800 MHz), MPLL (400 MHz), DPLL, EPLL
        self.set(0x200, 0x1000_408f); // HPLL (1200 MHz)
        self.set(0x210, 0x1000_405f); // APLL (800 MHz)
        self.set(0x220, 0x1008_405f); // MPLL
        self.set(0x240, 0x1000_405f); // EPLL
        self.set(0x300, 0x0000_0000); // Clock selection 1
        self.set(0x304, 0x0000_0000); // Clock selection 2
        self.set(0x310, 0x0000_0000); // Clock selection 4
        self.set(0x500, self.hwstrap1);
        self.set(0x510, self.hwstrap2);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("scu_{:#05x}", offset & !3))
    }
}

/// AST2600 SDRAM Memory Controller (`0x1e6e_0000`, 4 KiB).
pub struct Ast2600Sdmc {
    pub(crate) unlocked: bool,
    pub(crate) regs: [u32; 0x200],
    /// `MCR04[1:0]`: 256 MiB shifted left by this.
    size: u32,
}

impl Ast2600Sdmc {
    pub fn new(sdram_size: usize) -> Self {
        let mut s = Self {
            unlocked: false,
            regs: [0; 0x200],
            size: (sdram_size >> 28).trailing_zeros(),
        };
        s.reset();
        s
    }
}

impl Device for Ast2600Sdmc {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let off = (offset & !3) as usize;
        match off {
            0x00 => u64::from(u32::from(self.unlocked)),
            // DDR4 PHY training eye-window results (phy_status base 0x400: +0x50, +0x68, +0x7c, +0x88, +0x90, +0xc8)
            0x450 | 0x468 | 0x47c | 0x488 | 0x490 | 0x4c8 => 0x0080_0080,
            _ => self.regs.get(off / 4).copied().map(u64::from).unwrap_or(0),
        }
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        let off = (offset & !3) as usize;
        let v = value as u32;
        if off == 0x00 {
            self.unlocked = v == SDMC_KEY;
            return;
        }
        if !self.unlocked {
            return;
        }
        if off / 4 < self.regs.len() {
            self.regs[off / 4] = v;
        }
        // MCR04: the size bits always show the memory that is there
        if off == 0x04 {
            self.regs[1] = (v & !0x03) | self.size;
        }
        // MCR60: bit 0 starts DDR4 PHY init and self-clears once complete.
        if off == 0x60 && (v & 1) != 0 {
            self.regs[0x60 / 4] &= !1;
        }
        // MCR70: BIST / ECC init finishes immediately (bit 12 = done, bit 13 = 0 pass).
        if off == 0x70 && (v & ((1 << 9) | 1)) != 0 {
            self.regs[0x70 / 4] = (v & !1) | (1 << 12);
        }
    }

    fn reset(&mut self) {
        self.unlocked = false;
        self.regs.fill(0);
        // AST2600 MCR04: DDR4, 16 MiB VGA
        self.regs[1] = 0x0000_0014 | self.size;
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("sdmc_{:#04x}", offset & !3))
    }
}

/// Board configuration for [`Ast2600`].
#[derive(Clone, Copy, Debug)]
pub struct Ast2600Config {
    pub hwstrap1: u32,
    pub hwstrap2: u32,
    pub fmc_jedec_id: [u8; 3],
    pub spi1_jedec_id: [u8; 3],
    pub phy: PhyWiring,
    /// SDRAM size in bytes, a power of two from 256 MiB to 2 GiB.
    pub sdram_size: usize,
}

/// Where the RTL8211 of the dedicated management port is.
#[derive(Clone, Copy, Debug)]
pub struct PhyWiring {
    /// The MAC its RGMII goes to, 0 to 3.
    pub mac: usize,
    /// The MDIO controller it answers on, 0 to 3.
    pub mdio: usize,
    pub address: u8,
}

impl Ast2600Config {
    /// Tyan S8040GM2NE: 64 MiB BMC flash, 32 MiB host flash, MAC0/MAC3.
    pub const fn s8040() -> Self {
        Self {
            // AST2600: 25 MHz CLKIN, SPI boot, MAC0 RGMII, MAC3 RMII
            hwstrap1: 0x0000_00c0,
            hwstrap2: 0x0000_0000,
            fmc_jedec_id: [0x20, 0xba, 0x20], // MT25QL512ABB (64 MiB)
            spi1_jedec_id: [0xef, 0x40, 0x19],
            phy: PhyWiring {
                mac: 0,
                mdio: 0,
                address: 0,
            },
            sdram_size: SDRAM_SIZE,
        }
    }

    /// MSI S4056 (MS-S378): 128 MiB BMC flash, 32 MiB host flash, MAC1 RGMII.
    pub const fn s4056() -> Self {
        Self {
            hwstrap1: 0x0000_00c0,
            hwstrap2: 0x0000_0000,
            fmc_jedec_id: [0x20, 0xba, 0x21], // MT25QL01G (128 MiB)
            spi1_jedec_id: [0xef, 0x40, 0x19],
            phy: PhyWiring {
                mac: 1,
                mdio: 1,
                address: 0,
            },
            sdram_size: SDRAM_SIZE,
        }
    }

    /// ASRock Rack TURIN2D24TM3-2L+: 64 MiB BMC flash, 32 MiB host flash, MAC2 RGMII + MDIO0.
    pub const fn turin2d24tm3() -> Self {
        Self {
            hwstrap1: 0x0000_00c0,
            hwstrap2: 0x0000_0000,
            fmc_jedec_id: [0x20, 0xba, 0x20], // MT25QL512ABB (64 MiB)
            spi1_jedec_id: [0xef, 0x40, 0x19],
            phy: PhyWiring {
                mac: 2,
                mdio: 0,
                address: 0,
            },
            sdram_size: SDRAM_SIZE,
        }
    }

    /// Asus Kommando, a BMC on a PCIe card: 64 MiB BMC flash, no host flash,
    /// 1 GiB of DRAM, MAC2 RGMII + MDIO2.
    pub const fn kommando() -> Self {
        Self {
            hwstrap1: 0x0000_00c0,
            hwstrap2: 0x0000_0001,            // MAC2 RGMII
            fmc_jedec_id: [0xc2, 0x25, 0x3a], // MX66U51235F (64 MiB)
            spi1_jedec_id: [0xff, 0xff, 0xff],
            phy: PhyWiring {
                mac: 2,
                mdio: 2,
                address: 0,
            },
            sdram_size: 1024 * 1024 * 1024,
        }
    }
}

/// AST2600 standalone MDIO controller (`0x1e65_0000`, 4 buses at stride `0x08`).
pub struct Ast2600Mdio {
    ctrl: [u32; 4],
    data: [u32; 4],
    phys: [Option<SharedPhy>; 4],
}

impl Ast2600Mdio {
    pub(crate) fn new(bus: usize, phy: SharedPhy) -> Self {
        let mut phys = [const { None }; 4];
        phys[bus] = Some(phy);
        Self {
            ctrl: [0; 4],
            data: [1 << 16; 4], // bit 16 = IDLE
            phys,
        }
    }
}

impl Device for Ast2600Mdio {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let bus = ((offset & !3) / 8) as usize;
        if bus >= 4 {
            return 0;
        }
        match offset & 7 {
            0 => u64::from(self.ctrl[bus]),
            4 => u64::from(self.data[bus]),
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        let bus = ((offset & !3) / 8) as usize;
        if bus >= 4 || (offset & 7) != 0 {
            return;
        }
        let v = value as u32;
        if (v & (1 << 31)) == 0 {
            self.ctrl[bus] = v;
            return;
        }
        // Clause 22 (ST=0b01): OP=0b01 Write, OP=0b10 Read
        let st = (v >> 28) & 3;
        let op = (v >> 26) & 3;
        let phyad = ((v >> 21) & 0x1f) as u8;
        let regad = ((v >> 16) & 0x1f) as u8;
        let wdata = (v & 0xffff) as u16;
        if st == 1 {
            match op {
                1 => {
                    if let Some(mut phy) = self.phys[bus].as_ref().map(|phy| phy.borrow_mut())
                        && phy.addr() == phyad
                    {
                        phy.write(regad, wdata);
                    }
                    self.data[bus] = 1 << 16;
                }
                2 => {
                    let rdata = match self.phys[bus].as_ref().map(|phy| phy.borrow_mut()) {
                        Some(mut phy) if phy.addr() == phyad => phy.read(regad),
                        _ => 0xffff,
                    };
                    self.data[bus] = (1 << 16) | u32::from(rdata);
                }
                _ => self.data[bus] = (1 << 16) | 0xffff,
            }
        } else {
            self.data[bus] = (1 << 16) | 0xffff;
        }
        // Clear FIRE bit immediately to signal completion.
        self.ctrl[bus] = v & !(1 << 31);
    }

    fn reset(&mut self) {
        self.ctrl = [0; 4];
        self.data = [1 << 16; 4];
    }

    fn name(&self, offset: u64) -> Option<String> {
        let bus = (offset & !3) / 8;
        let reg = if (offset & 7) == 0 { "ctrl" } else { "data" };
        Some(format!("mdio{bus}.{reg}"))
    }
}

/// AST2600 4-channel Watchdog Timer (`0x1e78_5000`, stride `0x40`, fixed 1 MHz).
pub struct Ast2600Wdt {
    clock: Clock,
    pub(crate) regs: [[u32; 16]; 4],
    pub(crate) last_ns: [u64; 4],
    pub reset_requested: bool,
    /// `(channel, reset_mode)` where `reset_mode` is `WDT_CTRL[6:5]` (0=SoC, 1=full chip, 2=ARM).
    pub last_reset_channel: Option<(usize, u32)>,
}

impl Ast2600Wdt {
    pub fn new(clock: Clock) -> Self {
        let mut s = Self {
            clock,
            regs: [[0; 16]; 4],
            last_ns: [0; 4],
            reset_requested: false,
            last_reset_channel: None,
        };
        s.reset();
        s
    }

    pub fn next_event_ns(&self) -> Option<u64> {
        (0..4)
            .filter(|&ch| self.regs[ch][3] & 1 != 0)
            .map(|ch| {
                let ticks = u64::from(self.regs[ch][0]);
                let left = ticks * 1_000; // 1 MHz -> 1000 ns/tick
                self.last_ns[ch].saturating_add(left)
            })
            .min()
    }

    pub fn tick(&mut self) {
        let now = self.clock.now();
        for ch in 0..4 {
            let ctrl = self.regs[ch][3];
            if ctrl & 1 == 0 {
                self.last_ns[ch] = now;
                continue;
            }
            let elapsed_ns = now.saturating_sub(self.last_ns[ch]);
            let ticks = elapsed_ns / 1_000; // 1 MHz
            if ticks == 0 {
                continue;
            }
            self.last_ns[ch] = self.last_ns[ch].saturating_add(ticks * 1_000);
            let cur = self.regs[ch][0];
            if ticks >= u64::from(cur) {
                self.regs[ch][0] = 0;
                let status = self.regs[ch][4] | 1;
                self.regs[ch][4] = (status & !0xff00) | (((status >> 8) + 1) & 0xff) << 8;
                self.regs[ch][3] &= !0x03;
                if ctrl & (1 << 1) != 0 {
                    let reset_mode = (ctrl >> 5) & 0x3;
                    let mask = self.regs[ch][7];
                    if reset_mode != 0 || (mask & 1) != 0 {
                        self.reset_requested = true;
                        self.last_reset_channel = Some((ch, reset_mode));
                    }
                }
            } else {
                self.regs[ch][0] = cur - ticks as u32;
            }
        }
    }
    /// Resets WDT registers while preserving timeout status/counters across a watchdog reset.
    pub fn reset_preserving_status(&mut self) {
        let saved: [u32; 4] = std::array::from_fn(|ch| self.regs[ch][4]);
        self.reset();
        for ch in 0..4 {
            self.regs[ch][4] = saved[ch];
        }
    }
}

impl Device for Ast2600Wdt {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        self.tick();
        let ch = ((offset & !3) / 0x40) as usize;
        let reg = (((offset & !3) % 0x40) / 4) as usize;
        self.regs
            .get(ch)
            .and_then(|c| c.get(reg))
            .copied()
            .map(u64::from)
            .unwrap_or(0)
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        self.tick();
        let ch = ((offset & !3) / 0x40) as usize;
        let reg_off = (offset & !3) % 0x40;
        let reg = (reg_off / 4) as usize;
        if ch >= 4 || reg >= 16 {
            return;
        }
        let v = value as u32;
        match reg_off {
            0x08 => {
                if v == 0x4755 {
                    self.regs[ch][0] = self.regs[ch][1];
                    self.last_ns[ch] = self.clock.now();
                }
            }
            0x10 => {}
            0x14 => {
                let status = &mut self.regs[ch][4];
                if v & 1 != 0 {
                    *status &= !1;
                }
                if v & 0xfe == 0x76 {
                    *status &= !0xff00;
                }
            }
            0x0c => {
                self.regs[ch][reg] = v;
                self.last_ns[ch] = self.clock.now();
            }
            _ => self.regs[ch][reg] = v,
        }
    }

    fn reset(&mut self) {
        self.regs = [[0; 16]; 4];
        for ch in &mut self.regs {
            ch[7] = 0x03ff_ffff;
            ch[8] = 0x0003_ffff;
        }
        self.last_ns = [self.clock.now(); 4];
        self.reset_requested = false;
    }

    fn name(&self, offset: u64) -> Option<String> {
        let ch = (offset & !3) / 0x40 + 1;
        let reg = (offset & !3) % 0x40;
        Some(format!("wdt{ch}+{reg:#04x}"))
    }
}

/// AST2600 Hash and Crypto Engine (`0x1e6d_0000`, HACE).
///
/// Models direct and scatter-gather DMA hashing (SHA-1, SHA-224, SHA-256,
/// SHA-384, SHA-512) in both one-shot and accumulative mode, raising GIC SPI 4
/// when `HASH_CMD_INT_ENABLE` (bit 9) is set.
pub struct Ast2600Hace {
    sts: u32,
    hash_src: u32,
    hash_digest: u32,
    hash_key_buff: u32,
    hash_data_len: u32,
    hash_cmd: u32,
    pending_hash: bool,
    irq: femu_bus::Line,
}

impl Ast2600Hace {
    const STS_HASH_INT: u32 = 1 << 9;
    const CMD_HMAC_MODE: u32 = 1 << 7;
    const CMD_ACC_MODE: u32 = 1 << 8;
    const CMD_IRQ_EN: u32 = 1 << 9;
    const CMD_SG_EN: u32 = 1 << 18;

    pub fn new(irq: femu_bus::Line) -> Self {
        Self {
            sts: 0,
            hash_src: 0,
            hash_digest: 0,
            hash_key_buff: 0,
            hash_data_len: 0,
            hash_cmd: 0,
            pending_hash: false,
            irq,
        }
    }

    pub fn service_dma(&mut self, sdram_base: u32, sdram: &mut [u8]) {
        if !self.pending_hash {
            return;
        }
        self.pending_hash = false;
        // HMAC mode (bit 7) is not modelled; never return a plain hash as success.
        if (self.hash_cmd & Self::CMD_HMAC_MODE) != 0 {
            return;
        }

        let mut data: Vec<u8> = Vec::new();
        if (self.hash_cmd & Self::CMD_SG_EN) != 0 {
            let mut sg_addr = self.hash_src;
            let mut saw_last = false;
            for _ in 0..1024 {
                let Some(off) = sg_addr.checked_sub(sdram_base).map(|o| o as usize) else {
                    return;
                };
                if off + 8 > sdram.len() {
                    return;
                }
                let raw_len = u32::from_le_bytes(sdram[off..off + 4].try_into().unwrap());
                let addr = u32::from_le_bytes(sdram[off + 4..off + 8].try_into().unwrap());
                let len = (raw_len & 0x0fff_ffff) as usize;
                let last = (raw_len & (1 << 31)) != 0;
                if len > 0 {
                    let Some(data_off) = addr.checked_sub(sdram_base).map(|o| o as usize) else {
                        return;
                    };
                    let Some(end) = data_off.checked_add(len) else {
                        return;
                    };
                    if end > sdram.len() {
                        return;
                    }
                    data.extend_from_slice(&sdram[data_off..end]);
                }
                if last {
                    saw_last = true;
                    break;
                }
                sg_addr = sg_addr.wrapping_add(8);
            }
            if !saw_last {
                return;
            }
        } else {
            let len = self.hash_data_len as usize;
            let Some(off) = self.hash_src.checked_sub(sdram_base).map(|o| o as usize) else {
                return;
            };
            let Some(end) = off.checked_add(len) else {
                return;
            };
            if end > sdram.len() {
                return;
            }
            data.extend_from_slice(&sdram[off..end]);
        }

        // AST2600 HACE_HASH_CMD (Linux aspeed-hace.h):
        //   bits[6:4]: 2=SHA1, 4=SHA224, 5=SHA256, 6=SHA512 series
        //   bits[11:10] (for SHA512 series): 0=SHA512, 1=SHA384
        // In accumulative mode (bit 8), software writes the current big-endian
        // IV/state into `hash_digest` and supplies padded blocks; HACE updates
        // that state in place.
        let algo = (self.hash_cmd >> 4) & 0x7;
        let sha512_sub = (self.hash_cmd >> 10) & 0x3;
        let acc_mode = (self.hash_cmd & Self::CMD_ACC_MODE) != 0;

        let state_len = match (algo, sha512_sub) {
            (2, _) => 20,
            (4, _) => {
                if acc_mode {
                    32
                } else {
                    28
                }
            }
            (5, _) => 32,
            (6, 0) => 64,
            (6, 1) => {
                if acc_mode {
                    64
                } else {
                    48
                }
            }
            _ => return,
        };
        let Some(dst_off) = self.hash_digest.checked_sub(sdram_base).map(|o| o as usize) else {
            return;
        };
        let Some(dst_end) = dst_off.checked_add(state_len) else {
            return;
        };
        if dst_end > sdram.len() {
            return;
        }

        let digest: Vec<u8> = if acc_mode {
            let state = &sdram[dst_off..dst_end];
            match (algo, sha512_sub) {
                (2, _) => sha1_raw_blocks(state, &data).to_vec(),
                (4, _) | (5, _) => sha256_raw_blocks(state, &data).to_vec(),
                (6, 0) | (6, 1) => sha512_raw_blocks(state, &data).to_vec(),
                _ => return,
            }
        } else {
            match (algo, sha512_sub) {
                (2, _) => sha1::Sha1::digest(&data).to_vec(),
                (4, _) => sha2::Sha224::digest(&data).to_vec(),
                (5, _) => sha2::Sha256::digest(&data).to_vec(),
                (6, 0) => sha2::Sha512::digest(&data).to_vec(),
                (6, 1) => sha2::Sha384::digest(&data).to_vec(),
                _ => return,
            }
        };

        sdram[dst_off..dst_off + digest.len()].copy_from_slice(&digest);
        self.sts |= Self::STS_HASH_INT;
        if (self.hash_cmd & Self::CMD_IRQ_EN) != 0 {
            self.irq.set(true);
        }
    }
}

/// Raw SHA-1 block compression starting from the 20-byte big-endian state in `init`.
fn sha1_raw_blocks(init: &[u8], data: &[u8]) -> [u8; 20] {
    let mut h = [0u32; 5];
    for (i, word) in h.iter_mut().enumerate() {
        *word = u32::from_be_bytes(init[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for block in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e]) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Raw SHA-256/SHA-224 block compression starting from the 32-byte big-endian state in `init`.
fn sha256_raw_blocks(init: &[u8], data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h = [0u32; 8];
    for (i, word) in h.iter_mut().enumerate() {
        *word = u32::from_be_bytes(init[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for block in data.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Raw SHA-512/SHA-384 block compression starting from the 64-byte big-endian state in `init`.
fn sha512_raw_blocks(init: &[u8], data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];
    let mut h = [0u64; 8];
    for (i, word) in h.iter_mut().enumerate() {
        *word = u64::from_be_bytes(init[i * 8..i * 8 + 8].try_into().unwrap());
    }
    for block in data.as_chunks::<128>().0 {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl Device for Ast2600Hace {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let v = match offset & !3 {
            0x1c => self.sts,
            0x20 => self.hash_src,
            0x24 => self.hash_digest,
            0x28 => self.hash_key_buff,
            0x2c => self.hash_data_len,
            0x30 => self.hash_cmd,
            _ => 0,
        };
        u64::from(v)
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        let v = value as u32;
        match offset & !3 {
            0x1c => {
                self.sts &= !v; // W1C
                if (self.sts & Self::STS_HASH_INT) == 0 {
                    self.irq.set(false);
                }
            }
            0x20 => self.hash_src = v,
            0x24 => self.hash_digest = v,
            0x28 => self.hash_key_buff = v,
            0x2c => self.hash_data_len = v,
            0x30 => {
                self.hash_cmd = v;
                self.pending_hash = true;
            }
            _ => {}
        }
    }

    fn reset(&mut self) {
        self.sts = 0;
        self.hash_src = 0;
        self.hash_digest = 0;
        self.hash_key_buff = 0;
        self.hash_data_len = 0;
        self.hash_cmd = 0;
        self.pending_hash = false;
        self.irq.set(false);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("hace+{:#04x}", offset & !3))
    }
}

pub struct Ast2600 {
    pub gic: Gic400,
    gicd: Gicd,
    gicc: Gicc,
    pub fmc: Fmc,
    fmc_ctrl: FmcCtrl,
    fmc_win: FmcFlashWindow,
    pub spi1: Fmc,
    spi1_ctrl: FmcCtrl,
    spi1_win: FmcFlashWindow,
    pub scu: Ast2600Scu,
    pub sdmc: Ast2600Sdmc,
    pub sram: Ram,
    pub sdram: Ram,
    pub gpio0: Gpio,
    pub gpio1: Gpio,
    pub timers: Timers,
    pub wdt: Ast2600Wdt,
    pub lpc: Lpc,
    pub uart1: Uart,
    pub uart2: Uart,
    pub uart3: Uart,
    pub uart4: Uart,
    pub uart5: Uart,
    pub i2c: AspeedI2c,
    pub mac0: Ftgmac100,
    pub mac1: Ftgmac100,
    pub mac2: Ftgmac100,
    pub mac3: Ftgmac100,
    /// Which of them has the PHY.
    phy_mac: usize,
    pub mdio: Ast2600Mdio,
    pub adc0: Adc,
    pub adc1: Adc,
    pub fans: Ast2600FanController,
    pub hace: Ast2600Hace,
    sdhci_scratch: SdhciStub,
    emmc_scratch: SdhciStub,
    misc_scratch: ScratchBlock,
    sbc_scratch: Latch<0x100>,
}

impl Ast2600 {
    pub fn new(
        config: Ast2600Config,
        bmc_flash: Vec<u8>,
        host_flash: Option<femu_spi::NorFlash>,
        clock: Clock,
        console: Box<dyn Write>,
        kcs3: Option<KcsBmcSide>,
        kcs4: Option<KcsBmcSide>,
    ) -> Self {
        let gic = Gic400::new();
        let gicd = gic.distributor();
        let gicc = gic.cpu_interface();

        let timers = Timers::new(
            clock.clone(),
            gic.line(IRQ_TIMER1),
            gic.line(IRQ_TIMER2),
            gic.line(IRQ_TIMER3),
        );
        let phy = Rc::new(RefCell::new(Rtl8211e::new(config.phy.address)));
        let mac = |number: usize, irq| {
            let mac = Ftgmac100::new(clock.clone(), gic.line(irq));
            if number == config.phy.mac {
                mac.with_shared_phy(phy.clone())
            } else {
                mac
            }
        };
        let mac0 = mac(0, IRQ_MAC1);
        let mac1 = mac(1, IRQ_MAC2);
        let mac2 = mac(2, IRQ_MAC3);
        let mac3 = mac(3, IRQ_MAC4);
        let fmc = Fmc::ast2500_fmc(bmc_flash, config.fmc_jedec_id, clock.clone());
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
            .with_interrupt(gic.line(IRQ_UART1));
        let uart2 = Uart::new(Box::new(std::io::sink()))
            .with_register_shift(2)
            .with_interrupt(gic.line(IRQ_UART2));
        let uart3 = Uart::new(Box::new(std::io::sink()))
            .with_register_shift(2)
            .with_interrupt(gic.line(IRQ_UART3));
        let uart4 = Uart::new(Box::new(std::io::sink()))
            .with_register_shift(2)
            .with_interrupt(gic.line(IRQ_UART4));
        let uart5 = Uart::new(console)
            .with_register_shift(2)
            .with_interrupt(gic.line(IRQ_UART5));

        let i2c_irqs = std::array::from_fn(|bus| gic.line(IRQ_I2C_BASE + bus as u32));

        Self {
            gicd,
            gicc,
            fmc,
            fmc_ctrl,
            fmc_win,
            spi1,
            spi1_ctrl,
            spi1_win,
            scu: Ast2600Scu::new(config.hwstrap1, config.hwstrap2),
            sdmc: Ast2600Sdmc::new(config.sdram_size),
            sram: Ram::new(SRAM_SIZE),
            sdram: Ram::new(config.sdram_size),
            gpio0: Gpio::with_irq(gic.line(IRQ_GPIO0)),
            gpio1: Gpio::with_irq(gic.line(IRQ_GPIO1)),
            timers,
            wdt: Ast2600Wdt::new(clock.clone()),
            lpc: Lpc::new(kcs3, kcs4),
            uart1,
            uart2,
            uart3,
            uart4,
            uart5,
            i2c: AspeedI2c::new_ast2600(i2c_irqs, clock.clone()),
            mac0,
            mac1,
            mac2,
            mac3,
            phy_mac: config.phy.mac,
            mdio: Ast2600Mdio::new(config.phy.mdio, phy),
            adc0: Adc::ast2600(),
            adc1: Adc::ast2600(),
            fans: Ast2600FanController::new(clock),
            hace: Ast2600Hace::new(gic.line(IRQ_HACE)),
            sdhci_scratch: SdhciStub::default(),
            emmc_scratch: SdhciStub::default(),
            misc_scratch: ScratchBlock::default(),
            sbc_scratch: Latch::default(),
            gic,
        }
    }

    /// The MAC of the dedicated management port, the one with the PHY.
    pub fn management_mac(&mut self) -> &mut Ftgmac100 {
        match self.phy_mac {
            0 => &mut self.mac0,
            1 => &mut self.mac1,
            2 => &mut self.mac2,
            _ => &mut self.mac3,
        }
    }

    /// Connects the Cortex-A7 Generic Timer IRQ lines to GIC PPI 30 and PPI 27,
    /// and sets the hardware counter rate from `SCU500[10:8]` (HPLL strap, per
    /// ASPEED U-Boot `platform.S` `timer_init`).
    pub fn attach_cpu_timers(&self, cpu: &mut femu_arm::Cpu) {
        cpu.cp15.timer_hz = match (self.scu.hwstrap1 >> 8) & 0x7 {
            0 | 2 => 1_200_000_000,
            1 | 3 => 1_600_000_000,
            _ => 800_000_000,
        };
        cpu.cp15
            .attach_timer_irqs(self.gic.line(PPI_PHYS_TIMER), self.gic.line(PPI_VIRT_TIMER));
    }

    pub fn lpc_irq_line(&self) -> femu_bus::Line {
        self.gic.line(IRQ_LPC)
    }

    /// Per-channel AST2600 KCS GIC SPI line (1..=4 -> SPIs 138..=141).
    pub fn kcs_irq_line(&self, channel: u8) -> femu_bus::Line {
        let irq = match channel {
            1 => IRQ_KCS1,
            2 => IRQ_KCS2,
            3 => IRQ_KCS3,
            4 => IRQ_KCS4,
            _ => IRQ_LPC,
        };
        self.gic.line(irq)
    }
}

impl Soc for Ast2600 {
    fn global_exclusive_monitor(&self) -> bool {
        true
    }

    fn memory(&mut self, addr: u32, _access: MemAccess) -> Option<Hit<'_>> {
        // SDRAM at 0x8000_0000..
        if addr >= SDRAM_BASE && ((addr - SDRAM_BASE) as usize) < self.sdram.len() {
            return Some(Hit::new(&mut self.sdram, u64::from(addr - SDRAM_BASE), "sdram").quiet());
        }
        // Boot flash alias at 0x0000_0000..
        if (addr as usize) < self.fmc.len().min(0x0800_0000) {
            return Some(Hit::new(&mut self.fmc_win, u64::from(addr), "boot_flash").quiet());
        }
        // Internal SRAM at 0x1000_0000..0x1001_6000
        if (SRAM_BASE..SRAM_BASE + SRAM_SIZE as u32).contains(&addr) {
            return Some(Hit::new(&mut self.sram, u64::from(addr - SRAM_BASE), "sram").quiet());
        }
        // FMC CE0 window at 0x2000_0000..0x2800_0000 (up to 128 MiB)
        if (FMC_CE0_BASE..FMC_CE0_BASE + 0x0800_0000).contains(&addr) {
            return Some(
                Hit::new(&mut self.fmc_win, u64::from(addr - FMC_CE0_BASE), "fmc_ce0").quiet(),
            );
        }
        // SPI1 CE0 window at 0x3000_0000..
        let spi1_len = (self.spi1.len() as u32).clamp(0x0100_0000, 0x0800_0000);
        if (SPI1_CE0_BASE..SPI1_CE0_BASE + spi1_len).contains(&addr) {
            return Some(Hit::new(
                &mut self.spi1_win,
                u64::from(addr - SPI1_CE0_BASE),
                "spi1_ce0",
            ));
        }

        match addr {
            // GIC-400 Distributor & CPU Interface
            0x4046_1000..=0x4046_1fff => Some(Hit::new(
                &mut self.gicd,
                u64::from(addr - 0x4046_1000),
                "gicd",
            )),
            0x4046_2000..=0x4046_3fff => Some(Hit::new(
                &mut self.gicc,
                u64::from(addr - 0x4046_2000),
                "gicc",
            )),
            // Secure Boot Controller (SBC) at 0x1e6f_2000 (report non-secure / unlocked)
            0x1e6f_2000..=0x1e6f_20ff => Some(Hit::new(
                &mut self.sbc_scratch,
                u64::from(addr - 0x1e6f_2000),
                "sbc",
            )),
            0x1e61_0000..=0x1e61_0fff => Some(Hit::new(
                &mut self.fans,
                u64::from(addr - 0x1e61_0000),
                "pwm_tach",
            )),
            0x1e62_0000..=0x1e62_0fff => Some(Hit::new(
                &mut self.fmc_ctrl,
                u64::from(addr - 0x1e62_0000),
                "fmc",
            )),
            0x1e63_0000..=0x1e63_0fff => Some(Hit::new(
                &mut self.spi1_ctrl,
                u64::from(addr - 0x1e63_0000),
                "spi1",
            )),
            0x1e65_0000..=0x1e65_001f => Some(Hit::new(
                &mut self.mdio,
                u64::from(addr - 0x1e65_0000),
                "mdio",
            )),
            0x1e66_0000..=0x1e66_0fff => Some(Hit::new(
                &mut self.mac0,
                u64::from(addr - 0x1e66_0000),
                "mac0",
            )),
            0x1e68_0000..=0x1e68_0fff => Some(Hit::new(
                &mut self.mac1,
                u64::from(addr - 0x1e68_0000),
                "mac1",
            )),
            0x1e67_0000..=0x1e67_0fff => Some(Hit::new(
                &mut self.mac2,
                u64::from(addr - 0x1e67_0000),
                "mac2",
            )),
            0x1e69_0000..=0x1e69_0fff => Some(Hit::new(
                &mut self.mac3,
                u64::from(addr - 0x1e69_0000),
                "mac3",
            )),
            0x1e6d_0000..=0x1e6d_00ff => Some(Hit::new(
                &mut self.hace,
                u64::from(addr - 0x1e6d_0000),
                "hace",
            )),
            0x1e6e_0000..=0x1e6e_0fff => Some(Hit::new(
                &mut self.sdmc,
                u64::from(addr - 0x1e6e_0000),
                "sdmc",
            )),
            0x1e6e_2000..=0x1e6e_2fff => Some(Hit::new(
                &mut self.scu,
                u64::from(addr - 0x1e6e_2000),
                "scu",
            )),
            0x1e6e_9000..=0x1e6e_90ff => Some(Hit::new(
                &mut self.adc0,
                u64::from(addr - 0x1e6e_9000),
                "adc0",
            )),
            0x1e6e_9100..=0x1e6e_91ff => Some(Hit::new(
                &mut self.adc1,
                u64::from(addr - 0x1e6e_9100),
                "adc1",
            )),
            0x1e74_0000..=0x1e74_0fff => Some(Hit::new(
                &mut self.sdhci_scratch,
                u64::from(addr - 0x1e74_0000),
                "sdhci",
            )),
            0x1e75_0000..=0x1e75_0fff => Some(Hit::new(
                &mut self.emmc_scratch,
                u64::from(addr - 0x1e75_0000),
                "emmc",
            )),
            0x1e78_0000..=0x1e78_01ff => Some(Hit::new(
                &mut self.gpio0,
                u64::from(addr - 0x1e78_0000),
                "gpio0",
            )),
            0x1e78_0800..=0x1e78_09ff => Some(Hit::new(
                &mut self.gpio1,
                u64::from(addr - 0x1e78_0800),
                "gpio1",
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
            0x1e78_5000..=0x1e78_50ff => Some(Hit::new(
                &mut self.wdt,
                u64::from(addr - 0x1e78_5000),
                "wdt",
            )),
            0x1e78_9000..=0x1e78_91ff => Some(Hit::new(
                &mut self.lpc,
                u64::from(addr - 0x1e78_9000),
                "lpc",
            )),
            0x1e78_a000..=0x1e78_afff => Some(Hit::new(
                &mut self.i2c,
                u64::from(addr - 0x1e78_a000),
                "i2c",
            )),
            0x1e78_d000..=0x1e78_d01f => Some(Hit::new(
                &mut self.uart2,
                u64::from(addr - 0x1e78_d000),
                "uart2",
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
            0x1e6e_6000..=0x1e6e_6fff => Some(Hit::new(
                &mut self.misc_scratch,
                u64::from(addr - 0x1e6e_6000),
                "gfx",
            )),
            _ => None,
        }
    }

    fn peek(&mut self, addr: u32, buf: &mut [u8]) -> usize {
        if addr >= SDRAM_BASE && ((addr - SDRAM_BASE) as usize) < self.sdram.len() {
            let off = (addr - SDRAM_BASE) as usize;
            let slice = self.sdram.as_mut_slice();
            let n = buf.len().min(slice.len().saturating_sub(off));
            buf[..n].copy_from_slice(&slice[off..off + n]);
            return n;
        }
        if (addr as usize) < self.fmc.len().min(0x0800_0000) {
            return self.fmc.peek(addr, buf);
        }
        if (FMC_CE0_BASE..FMC_CE0_BASE + 0x0800_0000).contains(&addr) {
            return self.fmc.peek(addr - FMC_CE0_BASE, buf);
        }
        if (SRAM_BASE..SRAM_BASE + SRAM_SIZE as u32).contains(&addr) {
            let off = (addr - SRAM_BASE) as usize;
            let slice = self.sram.as_mut_slice();
            let n = buf.len().min(slice.len().saturating_sub(off));
            buf[..n].copy_from_slice(&slice[off..off + n]);
            return n;
        }
        0
    }

    fn ram_window(&mut self) -> Option<(u32, &mut [u8])> {
        Some((SDRAM_BASE, self.sdram.as_mut_slice()))
    }

    fn tick(&mut self) {
        self.timers.tick();
        self.wdt.tick();
        self.fans.tick();
        self.i2c.tick();
        self.i2c.service_dma(SDRAM_BASE, self.sdram.as_mut_slice());
        self.fmc.service_dma(SDRAM_BASE, self.sdram.as_mut_slice());
        self.spi1.service_dma(SDRAM_BASE, self.sdram.as_mut_slice());
        self.hace.service_dma(SDRAM_BASE, self.sdram.as_mut_slice());
        let mut dma = DmaMem::new(
            SDRAM_BASE,
            self.sdram.as_mut_slice(),
            SRAM_BASE,
            self.sram.as_mut_slice(),
        );
        self.mac0.tick(&mut dma);
        self.mac1.tick(&mut dma);
        self.mac2.tick(&mut dma);
        self.mac3.tick(&mut dma);
    }

    fn irq_pending(&mut self) -> bool {
        self.gic.irq_pending()
    }

    fn fiq_pending(&mut self) -> bool {
        false
    }

    fn take_reset(&mut self) -> bool {
        std::mem::take(&mut self.wdt.reset_requested)
    }

    fn reset(&mut self) {
        let wdt_ch = self.wdt.last_reset_channel.take();
        self.gic.reset();
        self.fmc_ctrl.reset();
        self.spi1_ctrl.reset();
        self.scu.reset();
        if let Some((ch, reset_mode)) = wdt_ch {
            // AST2600 SCU064 (vendor U-Boot) & SCU074 (Linux): WDT1..4 reset event bits
            // start at 16 + ch*4 (bit 0 = SoC reset, bit 1 = full chip, bit 2 = ARM CPU).
            let bit = match reset_mode {
                1 => 1u32 << (16 + ch * 4 + 1),
                2 => 1u32 << (16 + ch * 4 + 2),
                _ => 1u32 << (16 + ch * 4),
            };
            self.scu.set(0x064, bit);
            self.scu.set(0x074, bit);
            self.wdt.reset_preserving_status();
        } else {
            self.sdmc.reset();
            self.wdt.reset();
        }
        self.gpio0.reset();
        self.gpio1.reset();
        self.timers.reset();
        self.lpc.reset();
        self.uart1.reset();
        self.uart2.reset();
        self.uart3.reset();
        self.uart4.reset();
        self.uart5.reset();
        self.i2c.reset();
        self.mac0.reset();
        self.mac1.reset();
        self.mac2.reset();
        self.mac3.reset();
        self.mdio.reset();
        self.adc0.reset();
        self.adc1.reset();
        self.fans.reset();
        self.hace.reset();
    }

    fn next_event_ns(&self) -> Option<u64> {
        [
            self.timers.next_event_ns(),
            self.wdt.next_event_ns(),
            self.i2c.next_event_ns(),
            self.mac0.next_event_ns(),
            self.mac1.next_event_ns(),
            self.mac2.next_event_ns(),
            self.mac3.next_event_ns(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn take_trace_events(&mut self) -> Vec<String> {
        self.lpc.take_trace_events()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use femu_bus::Line;

    fn sha256_pad(msg: &[u8]) -> Vec<u8> {
        let mut out = msg.to_vec();
        out.push(0x80);
        while out.len() % 64 != 56 {
            out.push(0);
        }
        out.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
        out
    }

    fn sha512_pad(msg: &[u8]) -> Vec<u8> {
        let mut out = msg.to_vec();
        out.push(0x80);
        while out.len() % 128 != 112 {
            out.push(0);
        }
        out.extend_from_slice(&((msg.len() as u128) * 8).to_be_bytes());
        out
    }

    #[test]
    fn hace_accumulative_multi_chunk_sha256_sha1_sha384_and_irq() {
        let irq = Line::new();
        let mut hace = Ast2600Hace::new(irq.clone());
        let base = 0x8000_0000u32;
        let mut ram = vec![0u8; 4096];

        // 1. Multi-chunk accumulative SHA-256 (2 chunks of 64 bytes) with IRQ enable.
        let msg = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefhello";
        let padded = sha256_pad(msg);
        assert_eq!(padded.len(), 128);
        let iv256: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        for (i, w) in iv256.iter().enumerate() {
            ram[0x200 + i * 4..0x200 + i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        ram[0x000..0x080].copy_from_slice(&padded);

        // Chunk 1 (first 64 bytes)
        hace.write(0x20, Width::B4, u64::from(base));
        hace.write(0x24, Width::B4, u64::from(base + 0x200));
        hace.write(0x2c, Width::B4, 64);
        hace.write(0x30, Width::B4, (5 << 4) | (1 << 8) | (1 << 9));
        hace.service_dma(base, &mut ram);
        assert!(irq.level(), "HACE SPI 4 must assert when IRQ_EN is set");
        assert_ne!(hace.read(0x1c, Width::B4) & (1 << 9), 0);
        hace.write(0x1c, Width::B4, 1 << 9); // W1C
        assert!(!irq.level(), "W1C of STS_HASH_INT must lower SPI 4");

        // Chunk 2 (second 64 bytes, continues from intermediate state in 0x200)
        hace.write(0x20, Width::B4, u64::from(base + 64));
        hace.write(0x2c, Width::B4, 64);
        hace.write(0x30, Width::B4, (5 << 4) | (1 << 8));
        hace.service_dma(base, &mut ram);
        assert_eq!(&ram[0x200..0x220], sha2::Sha256::digest(msg).as_slice());

        // 2. Accumulative SHA-1
        let padded1 = sha256_pad(b"abc");
        let iv1: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
        for (i, w) in iv1.iter().enumerate() {
            ram[0x300 + i * 4..0x300 + i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        ram[0x100..0x140].copy_from_slice(&padded1);
        hace.write(0x20, Width::B4, u64::from(base + 0x100));
        hace.write(0x24, Width::B4, u64::from(base + 0x300));
        hace.write(0x2c, Width::B4, 64);
        hace.write(0x30, Width::B4, (2 << 4) | (1 << 8));
        hace.service_dma(base, &mut ram);
        assert_eq!(&ram[0x300..0x314], sha1::Sha1::digest(b"abc").as_slice());

        // 3. Accumulative SHA-384 (algo=6, sha512_sub=1)
        let padded384 = sha512_pad(b"abc");
        let iv384: [u64; 8] = [
            0xcbbb9d5dc1059ed8,
            0x629a292a367cd507,
            0x9159015a3070dd17,
            0x152fecd8f70e5939,
            0x67332667ffc00b31,
            0x8eb44a8768581511,
            0xdb0c2e0d64f98fa7,
            0x47b5481dbefa4fa4,
        ];
        for (i, w) in iv384.iter().enumerate() {
            ram[0x400 + i * 8..0x400 + i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        ram[0x500..0x580].copy_from_slice(&padded384);
        hace.write(0x20, Width::B4, u64::from(base + 0x500));
        hace.write(0x24, Width::B4, u64::from(base + 0x400));
        hace.write(0x2c, Width::B4, 128);
        hace.write(0x30, Width::B4, (6 << 4) | (1 << 8) | (1 << 10));
        hace.service_dma(base, &mut ram);
        assert_eq!(&ram[0x400..0x430], sha2::Sha384::digest(b"abc").as_slice());

        // 4. Invalid address must NOT report completion.
        hace.write(0x1c, Width::B4, 1 << 9);
        hace.write(0x20, Width::B4, 0x1000);
        hace.write(0x2c, Width::B4, 64);
        hace.write(0x30, Width::B4, (5 << 4) | (1 << 8));
        hace.service_dma(base, &mut ram);
        assert_eq!(hace.read(0x1c, Width::B4) & (1 << 9), 0);
    }

    #[test]
    fn scu_reset_log_is_w1c_and_wdt_updates_both_logs() {
        let mut scu = Ast2600Scu::new(0x00c0, 0);
        assert_eq!(scu.read(0x064, Width::B4), 1);
        assert_eq!(scu.read(0x074, Width::B4), 1);

        // Unlock SCU and write 0xf0000 to SCU074 (W1C): must NOT set WDT bits!
        scu.write(0x000, Width::B4, u64::from(SCU_KEY));
        scu.write(0x074, Width::B4, 0x000f_0000);
        assert_eq!(scu.read(0x074, Width::B4), 1);
        scu.write(0x074, Width::B4, 1);
        assert_eq!(scu.read(0x074, Width::B4), 0);

        // Full-chip WDT1 reset updates both SCU064 (U-Boot) and SCU074 (Linux).
        let clock = Clock::new();
        let mut soc = Ast2600::new(
            Ast2600Config::s8040(),
            vec![0xff; 64 * 1024],
            None,
            clock,
            Box::new(std::io::sink()),
            None,
            None,
        );
        soc.wdt.last_reset_channel = Some((0, 1));
        soc.reset();
        assert_eq!(soc.scu.read(0x064, Width::B4), 0x2_0000);
        assert_eq!(soc.scu.read(0x074, Width::B4), 0x2_0000);
    }

    #[test]
    fn second_random_number_generator_is_valid_while_enabled() {
        let mut scu = Ast2600Scu::new(0, 0);
        assert_eq!(scu.read(0x530, Width::B4), 0x8000_000e);
        assert_ne!(scu.read(0x534, Width::B4), scu.read(0x534, Width::B4));

        scu.write(0x000, Width::B4, u64::from(SCU_KEY));
        scu.write(0x530, Width::B4, 0xf);
        assert_eq!(scu.read(0x530, Width::B4), 0xf);
        assert_eq!(scu.read(0x534, Width::B4), 0);
    }
}
