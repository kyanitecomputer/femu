//! ASPEED AST2500 and AST2400 System Control Unit (`0x1e6e_2000`), SDRAM Memory Controller (`0x1e6e_0000`),
//! Watchdogs (`0x1e78_5000`), and AHB Controller (`0x1e60_0000`).

use femu_bus::{Device, Width};

use crate::Chip;
use crate::timer::PCLK_HZ;

/// SCU unlock magic key (`SCU00`).
const SCU_KEY: u32 = 0x1688_a8a8;
/// SDMC unlock magic key (`MCR00`).
const SDMC_KEY: u32 = 0xfc60_0309;
/// AHBC unlock magic key (`AHBC00`).
const AHBC_KEY: u32 = 0xaeed_1a03;
/// `SCU74` bit 0: RNG disable control (AST2500 v1.6 p.372; 0 = enable, 1 = disable).
const SCU74_RNG_DISABLE: u32 = 1 << 0;

/// ASPEED AST2500 System Control Unit (`0x1e6e_2000`, 0x200 bytes).
pub struct Scu {
    chip: Chip,
    pub(crate) unlocked: bool,
    pub(crate) regs: [u32; 0x80],
    pub(crate) rng: u32,
    /// SCU04 MAC1 (bit 0) / MAC2 (bit 1) reset bits that rose since the SoC last looked.
    pub(crate) mac_reset_edges: u8,
    /// Board hardware strap (`SCU70`) latched on reset.
    initial_hwstrap: u32,
}

/// Default AST2500 A2 strap value for boards with MAC1=RMII/NC-SI, MAC2=RGMII,
/// Super I/O enabled at 0x2e, 24 MHz CLKIN, SPI boot (MJ11-EC1, Tyan S8030).
pub const HWSTRAP_AST2500_DEFAULT: u32 = 0xf100_d28a;

/// Strap value of the OCP Leopard: SPI boot, 24 MHz CLKIN, 360 MHz H-PLL with half of it for
/// the AHB, 128 MiB DDR3, both MACs RMII/NC-SI.
pub const HWSTRAP_AST2400_LEOPARD: u32 = 0x0a00_1502;

/// `SCU40` bit 6: the DRAM is initialised.
const SCU40_DRAM_READY: u32 = 1 << 6;

impl Scu {
    /// Creates the SCU of `chip`, seeded with the given board hardware straps (`SCU70`).
    pub fn new(chip: Chip, hwstrap: u32) -> Self {
        let mut s = Self {
            chip,
            unlocked: false,
            regs: [0; 0x80],
            rng: 0x1357_9bdf,
            mac_reset_edges: 0,
            initial_hwstrap: hwstrap,
        };
        s.reset();
        s
    }

    fn set_raw(&mut self, offset: usize, val: u32) {
        self.regs[offset / 4] = val;
    }
}

impl Device for Scu {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let off = (offset & !3) as usize;
        if off == 0x00 {
            return u64::from(u32::from(self.unlocked));
        }
        if off == 0x78 {
            // AST2500 v1.6 p.372 leaves disabled SCU78 readback unspecified; return 0
            // so firmware health checks see a stalled generator.
            if self.regs[0x74 / 4] & SCU74_RNG_DISABLE != 0 {
                return 0;
            }
            // Hardware RNG data register
            self.rng = self.rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            return u64::from(self.rng);
        }
        if off / 4 < self.regs.len() {
            u64::from(self.regs[off / 4])
        } else {
            0
        }
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        let off = (offset & !3) as usize;
        let v = value as u32;
        if off == 0x00 {
            self.unlocked = v == SCU_KEY;
            return;
        }
        if !self.unlocked {
            return;
        }
        match off {
            // SCU70 (HWSTRAP): writing 1 sets strap bits.
            0x70 => self.regs[0x70 / 4] |= v,
            // SCU7C: reads return silicon revision, writes clear SCU70 strap bits.
            0x7c => self.regs[0x70 / 4] &= !v,
            0x04 => {
                let rose = v & !self.regs[1];
                self.mac_reset_edges |= ((rose >> 11) & 3) as u8;
                self.regs[1] = v;
            }
            _ if off / 4 < self.regs.len() => self.regs[off / 4] = v,
            _ => {}
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        let name = match offset & !3 {
            0x00 => "protect",
            0x04 => "sys_reset",
            0x08 => "clk_sel",
            0x0c => "clk_stop",
            0x18 => "m_pll",
            0x24 => "h_pll",
            0x2c => "misc1",
            0x3c => "sys_reset_status",
            0x48 => "mac_clk_delay",
            0x70 => "hwstrap",
            0x74 => "rng_ctrl",
            0x78 => "rng_data",
            0x7c => "silicon_rev",
            0x80..=0x94 => "pinctrl_80",
            0xa0..=0xac => "pinctrl_a0",
            _ => return None,
        };
        Some(name.into())
    }

    fn reset(&mut self) {
        self.unlocked = false;
        self.mac_reset_edges = 0;
        self.regs.fill(0);
        self.set_raw(0x3c, 0x0000_0001); // power-on reset flag
        self.set_raw(0x70, self.initial_hwstrap);
        self.set_raw(0x74, 0x0000_000e); // RNG enabled, mode 7
        if self.chip == Chip::Ast2400 {
            self.set_raw(0x04, 0xffcf_fedc); // sys_reset
            self.set_raw(0x08, 0xf3f4_0000); // clk_sel
            self.set_raw(0x0c, 0x19fc_3e8b); // clk_stop
            self.set_raw(0x20, 0x0003_0291); // m_pll
            self.set_raw(0x24, 0x0000_0291); // h_pll (from the strap)
            // The training of the DRAM is not modelled: it is found done.
            self.set_raw(0x40, SCU40_DRAM_READY);
            self.set_raw(0x7c, 0x0201_0303); // AST2400 A1 and AST1250 A1
            return;
        }
        // Seed with live MJ11-EC1 AST2500 A2 hardware values.
        self.set_raw(0x04, 0xf70e_a098); // sys_reset
        self.set_raw(0x08, 0x03f2_9000); // clk_sel
        self.set_raw(0x0c, 0xf1c4_7e80); // clk_stop
        self.set_raw(0x18, 0x003d_0000); // m_pll
        self.set_raw(0x24, 0x9300_0400); // h_pll (792 MHz)
        self.set_raw(0x7c, 0x0403_0303); // AST2500 A2 silicon rev
    }
}

/// ASPEED AST2500 SDRAM Memory Controller + DDR PHY (`0x1e6e_0000`, 0x400 bytes).
pub struct Sdmc {
    chip: Chip,
    dram_size: usize,
    pub(crate) unlocked: bool,
    pub(crate) regs: [u32; 0x100],
    /// Bytes of DRAM an ECC initialisation (MCR70 bit 9) was started for. The
    /// machine writes them and then reports the engine done.
    pending_ecc_init: Option<usize>,
}

impl Sdmc {
    /// Creates the controller of `chip` with `dram_size` bytes of DRAM.
    pub fn new(chip: Chip, dram_size: usize) -> Self {
        let mut s = Self {
            chip,
            dram_size,
            unlocked: false,
            regs: [0; 0x100],
            pending_ecc_init: None,
        };
        s.reset();
        s
    }

    /// Takes the ECC initialisation that was started: the DRAM from its base
    /// up to the returned size is written with the initial value (MCR7C), as
    /// the engine does to give every word valid ECC.
    pub fn take_ecc_init(&mut self) -> Option<usize> {
        self.pending_ecc_init.take()
    }

    /// Reports the engine done, after the machine did its work.
    pub fn finish_ecc_init(&mut self) {
        self.regs[0x70 / 4] |= 1 << 12;
    }
}

impl Device for Sdmc {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let off = (offset & !3) as usize;
        if off == 0x00 {
            return u64::from(u32::from(self.unlocked));
        }
        if off / 4 < self.regs.len() {
            u64::from(self.regs[off / 4])
        } else {
            0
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
            // MCR04 bit 6 (DDR init done), bit 12 -> bit 19 (cache/ECC init done).
            if off == 0x04 {
                self.regs[1] |= 1 << 6;
                if v & (1 << 12) != 0 {
                    self.regs[1] |= 1 << 19;
                }
            }
            if off == 0x60 {
                // Bit 0 is busy/trigger and self-clears when PHY operation completes.
                self.regs[0x60 / 4] = v & !1;
            }
            if off == 0x70 {
                // Memory BIST: report immediately done + pass (bit 12 = done, bit 13 = fail=0).
                self.regs[0x70 / 4] = (v & !(1 << 13)) | (1 << 12);
                // ECC initialisation (bit 9) writes the whole ECC range
                // (MCR54, in MiB steps below its end) before it is done.
                if v & 0x201 == 0x201 {
                    let range = (self.regs[0x54 / 4] & 0x3ff0_0000) as usize + (1 << 20);
                    self.pending_ecc_init = Some(range);
                    self.regs[0x70 / 4] &= !(1 << 12);
                }
            }
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        let name = match offset & !3 {
            0x00 => "protect",
            0x04 => "config",
            0x70 => "bist_ctrl",
            _ => return None,
        };
        Some(name.into())
    }

    fn reset(&mut self) {
        self.unlocked = false;
        self.regs.fill(0);
        self.pending_ecc_init = None;
        if self.chip == Chip::Ast2400 {
            // MCR04 bits 1:0: 64 MiB, 128 MiB, 256 MiB or 512 MiB.
            self.regs[1] = (self.dram_size >> 26).max(1).ilog2();
            return;
        }
        // 512 MiB DDR4 (bits[1:0] = 3), init done (bit 6).
        self.regs[1] = 0x0000_0043;
        // DDR4 PHY eye-training window results (>= 0x150 per 16-bit lane).
        for off in [0x3a0, 0x3a4, 0x3a8, 0x3ac, 0x3d0, 0x3d4, 0x3d8, 0x3dc] {
            self.regs[off / 4] = 0x0200_0200;
        }
    }
}

/// ASPEED AST2500 Watchdog Timers WDT1..3 (`0x1e78_5000`, 0x80 bytes). The AST2400 has two,
/// without a reset mask.
pub struct Wdt {
    chip: Chip,
    pub(crate) clock: femu_bus::Clock,
    pub(crate) regs: [u32; 0x20],
    pub(crate) last_ns: [u64; 3],
    pub reset_requested: bool,
    cause: Option<WdtCause>,
}

/// The watchdog timeout that asked for a reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WdtCause {
    /// Index of the watchdog, 0 for WDT1.
    pub channel: usize,
    /// Whether the reset takes the SDRAM controller with it: a full-chip reset
    /// does, an SoC reset only if its reset mask (bit 2) says so.
    pub resets_sdram: bool,
}

/// WDTx1C reset mask at reset (AST2500 v1.6 p.647): every block except the
/// SDRAM controller, AHB bridges, MCTP, X-DMA, and SPI controller; bit 0 resets the ARM.
const WDT_RESET_MASK_INIT: u32 = 0x023f_fff3;
const NS_PER_SEC: u128 = 1_000_000_000;
const WDT_REG_RESTART: u64 = 0x08;
const WDT_REG_CTRL: u64 = 0x0c;
const WDT_REG_TIMEOUT_STATUS: u64 = 0x10;
const WDT_REG_TIMEOUT_CLEAR: u64 = 0x14;
const WDT_REG_RESET_MASK: u64 = 0x1c;
/// AST2400: count at 1 MHz instead of the APB clock.
const WDT_CTRL_1MHZ: u32 = 1 << 4;
const WDT_RESTART_KEY: u32 = 0x4755;
const WDT_STATUS_TIMEOUT: u32 = 0x0001;
const WDT_STATUS_COUNT_MASK: u32 = 0xff00;
const WDT_CLR_TIMEOUT: u32 = 0x0001;
const WDT_CLR_COUNT_MASK: u32 = 0x00fe;
const WDT_CLR_COUNT_KEY: u32 = 0x0076; // 0x3b in bits [7:1]

impl Wdt {
    pub fn new(chip: Chip, clock: femu_bus::Clock) -> Self {
        let mut wdt = Self {
            chip,
            clock,
            regs: [0; 0x20],
            last_ns: [0; 3],
            reset_requested: false,
            cause: None,
        };
        wdt.reset_registers();
        wdt
    }

    fn reset_registers(&mut self) {
        self.regs.fill(0);
        if self.chip == Chip::Ast2500 {
            for ch in 0..3 {
                self.regs[ch * 8 + 7] = WDT_RESET_MASK_INIT;
            }
        }
    }

    /// When the first running watchdog times out.
    pub fn next_event_ns(&self) -> Option<u64> {
        let running = (0..3).filter(|ch| self.regs[ch * 8 + 3] & 1 != 0);
        running
            .map(|ch| {
                let ticks = u64::from(self.regs[ch * 8]);
                let left = (ticks * 1_000_000_000).div_ceil(self.freq_hz(ch));
                self.last_ns[ch] + left
            })
            .min()
    }

    fn freq_hz(&self, ch: usize) -> u64 {
        if self.chip == Chip::Ast2400 && self.regs[ch * 8 + 3] & WDT_CTRL_1MHZ == 0 {
            return PCLK_HZ;
        }
        // AST2500 WDT is always clocked at 1 MHz (WDT0C bit 4 is reserved on AST2500;
        // Linux aspeed_wdt does not set bit 4 on AST2500).
        1_000_000
    }

    pub fn tick(&mut self) {
        let now = self.clock.now();
        for ch in 0..3 {
            let base = ch * 8;
            let ctrl = self.regs[base + 3]; // +0x0c
            if ctrl & 1 == 0 {
                self.last_ns[ch] = now;
                continue;
            }
            let freq_hz = self.freq_hz(ch);
            let elapsed_ns = now.saturating_sub(self.last_ns[ch]);
            let ticks = (u128::from(elapsed_ns) * u128::from(freq_hz) / 1_000_000_000) as u64;
            if ticks == 0 {
                continue;
            }
            // Advance last_ns by exact consumed ticks so fractional ticks are not lost.
            let consumed_ns = u64::try_from(u128::from(ticks) * NS_PER_SEC / u128::from(freq_hz))
                .unwrap_or(u64::MAX);
            self.last_ns[ch] = self.last_ns[ch].saturating_add(consumed_ns);
            let cur = self.regs[base];
            if ticks >= u64::from(cur) {
                self.regs[base] = 0;
                // Timeout status (+0x10): bit 0 flags it, bits 15:8 count the events.
                let status = self.regs[base + 4] | 1;
                self.regs[base + 4] = (status & !0xff00) | (((status >> 8) + 1) & 0xff) << 8;
                // Clear enable & reset bits in ctrl (+0x0c)
                self.regs[base + 3] &= !0x03;
                if ctrl & (1 << 1) != 0 {
                    let reset_mode = (ctrl >> 5) & 0x3;
                    // +0x1c reset mask
                    let mask = match self.chip {
                        Chip::Ast2400 => WDT_RESET_MASK_INIT,
                        Chip::Ast2500 => self.regs[base + 7],
                    };
                    // Full-chip (1), ARM-only (2), or SOC reset (0) with ARM bit 0 set resets CPU.
                    if reset_mode != 0 || (mask & 1) != 0 {
                        self.reset_requested = true;
                        self.cause = Some(WdtCause {
                            channel: ch,
                            resets_sdram: reset_mode == 1 || (mask & (1 << 2)) != 0,
                        });
                    }
                }
            } else {
                self.regs[base] = cur - ticks as u32;
            }
        }
    }
}

impl Device for Wdt {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        self.tick();
        let idx = ((offset & !3) / 4) as usize;
        self.regs.get(idx).copied().map(u64::from).unwrap_or(0)
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        self.tick();
        let idx = ((offset & !3) / 4) as usize;
        let v = value as u32;
        if idx < self.regs.len() {
            let ch = (offset / 0x20) as usize;
            let reg_in_wdt = offset & 0x1c;
            let base_idx = idx & !7;
            match reg_in_wdt {
                WDT_REG_RESTART => {
                    // Restart register is write-only; magic 0x4755 reloads counter.
                    if v == WDT_RESTART_KEY {
                        self.regs[base_idx] = self.regs[base_idx + 1];
                        if ch < 3 {
                            self.last_ns[ch] = self.clock.now();
                        }
                    }
                }
                WDT_REG_TIMEOUT_STATUS => {
                    // Timeout status is read-only.
                }
                WDT_REG_TIMEOUT_CLEAR => {
                    // Clear timeout (bit 0) and, with key 0x3b in bits 7:1, event counter.
                    let status = &mut self.regs[base_idx + 4];
                    if v & WDT_CLR_TIMEOUT != 0 {
                        *status &= !WDT_STATUS_TIMEOUT;
                    }
                    if v & WDT_CLR_COUNT_MASK == WDT_CLR_COUNT_KEY {
                        *status &= !WDT_STATUS_COUNT_MASK;
                    }
                }
                WDT_REG_CTRL => {
                    self.regs[idx] = v;
                    if ch < 3 {
                        self.last_ns[ch] = self.clock.now();
                    }
                }
                WDT_REG_RESET_MASK if self.chip == Chip::Ast2400 => {}
                _ => self.regs[idx] = v,
            }
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        let wdt = (offset / 0x20) + 1;
        let reg = match offset & 0x1c {
            0x00 => "status",
            0x04 => "reload",
            0x08 => "restart",
            0x0c => "ctrl",
            0x10 => "timeout_status",
            0x14 => "timeout_clear",
            _ => return None,
        };
        Some(format!("wdt{wdt}.{reg}"))
    }

    /// Resets what a watchdog reset resets. The timeout status and the reset
    /// mask only change on SRST#, so the firmware that runs after the reset
    /// sees the status and the mask it left.
    fn reset(&mut self) {
        let kept: Vec<(usize, u32, u32)> = (0..3)
            .map(|ch| (ch, self.regs[ch * 8 + 4], self.regs[ch * 8 + 7]))
            .collect();
        self.reset_registers();
        for (ch, status, mask) in kept {
            self.regs[ch * 8 + 4] = status;
            self.regs[ch * 8 + 7] = mask;
        }
        self.reset_requested = false;
    }
}

impl Wdt {
    /// Takes the watchdog timeout behind the reset that is about to happen.
    pub fn take_cause(&mut self) -> Option<WdtCause> {
        self.cause.take()
    }
}

/// ASPEED AST2500 AHB Controller (`0x1e60_0000`, 0x100 bytes).
pub struct Ahbc {
    pub(crate) unlocked: bool,
    pub(crate) regs: [u32; 0x40],
}

impl Default for Ahbc {
    fn default() -> Self {
        Self {
            unlocked: false,
            regs: [0; 0x40],
        }
    }
}

impl Device for Ahbc {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let off = (offset & !3) as usize;
        if off == 0x00 {
            return u64::from(u32::from(self.unlocked));
        }
        self.regs.get(off / 4).copied().map(u64::from).unwrap_or(0)
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        let off = (offset & !3) as usize;
        let v = value as u32;
        if off == 0x00 {
            self.unlocked = v == AHBC_KEY;
            return;
        }
        if self.unlocked && off / 4 < self.regs.len() {
            self.regs[off / 4] = v;
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match offset & !3 {
            0x00 => Some("protect".into()),
            0x8c => Some("remap".into()),
            _ => None,
        }
    }

    fn reset(&mut self) {
        self.unlocked = false;
        self.regs.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wdt_soc_reset_uses_default_reset_mask() {
        let clock = femu_bus::Clock::new();
        let mut wdt = Wdt::new(Chip::Ast2500, clock.clone());
        wdt.write(0x04, Width::B4, 1000);
        wdt.write(0x08, Width::B4, 0x4755);
        wdt.write(0x0c, Width::B4, 1 << 0 | 1 << 1 | 1 << 4);
        clock.advance(2_000_000);
        wdt.tick();
        assert!(wdt.reset_requested);
        Device::reset(&mut wdt);
        assert_eq!(wdt.read(0x1c, Width::B4), u64::from(WDT_RESET_MASK_INIT));
    }

    fn time_out(wdt: &mut Wdt, clock: &femu_bus::Clock, base: u64, mode: u32) {
        wdt.write(base + 0x04, Width::B4, 1000);
        wdt.write(base + 0x08, Width::B4, 0x4755);
        wdt.write(
            base + 0x0c,
            Width::B4,
            u64::from(mode << 5 | 1 << 0 | 1 << 1 | 1 << 4),
        );
        clock.advance(2_000_000);
        wdt.tick();
    }

    #[test]
    fn wdt_timeout_status_counts_survives_the_reset_and_clears() {
        let clock = femu_bus::Clock::new();
        let mut wdt = Wdt::new(Chip::Ast2500, clock.clone());
        for want in 1..=2u32 {
            time_out(&mut wdt, &clock, 0, 0);
            assert_eq!(wdt.read(0x10, Width::B4), u64::from(want << 8 | 1));
            Device::reset(&mut wdt);
            assert_eq!(
                wdt.read(0x10, Width::B4),
                u64::from(want << 8 | 1),
                "after reset {want}"
            );
        }
        wdt.write(0x14, Width::B4, 1);
        assert_eq!(wdt.read(0x10, Width::B4), 2 << 8, "the timeout bit only");
        wdt.write(0x14, Width::B4, 0x3b << 1 | 1);
        assert_eq!(wdt.read(0x10, Width::B4), 0);
    }

    #[test]
    fn wdt_cause_says_whether_the_sdram_controller_resets() {
        let clock = femu_bus::Clock::new();
        let mut wdt = Wdt::new(Chip::Ast2500, clock.clone());
        time_out(&mut wdt, &clock, 0x20, 0);
        assert_eq!(
            wdt.take_cause(),
            Some(WdtCause {
                channel: 1,
                resets_sdram: false
            })
        );
        time_out(&mut wdt, &clock, 0, 1);
        assert_eq!(
            wdt.take_cause(),
            Some(WdtCause {
                channel: 0,
                resets_sdram: true
            })
        );
        assert_eq!(wdt.take_cause(), None);
    }

    #[test]
    fn sdmc_ecc_initialisation_waits_for_the_machine() {
        let mut sdmc = Sdmc::new(Chip::Ast2500, crate::SDRAM_SIZE);
        sdmc.write(0x00, Width::B4, u64::from(SDMC_KEY));
        sdmc.write(0x54, Width::B4, 0x1a70_0000);
        sdmc.write(0x70, Width::B4, 0x221);
        assert_eq!(sdmc.read(0x70, Width::B4) & (1 << 12), 0, "not done yet");
        assert_eq!(sdmc.take_ecc_init(), Some(424 << 20));
        sdmc.finish_ecc_init();
        assert_ne!(sdmc.read(0x70, Width::B4) & (1 << 12), 0);
        assert_eq!(sdmc.take_ecc_init(), None);
    }
}
