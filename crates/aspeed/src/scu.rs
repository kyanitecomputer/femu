//! ASPEED AST2500 System Control Unit (`0x1e6e_2000`), SDRAM Memory Controller (`0x1e6e_0000`),
//! Watchdogs (`0x1e78_5000`), and AHB Controller (`0x1e60_0000`).

use femu_bus::{Device, Width};

/// SCU unlock magic key (`SCU00`).
const SCU_KEY: u32 = 0x1688_a8a8;
/// SDMC unlock magic key (`MCR00`).
const SDMC_KEY: u32 = 0xfc60_0309;
/// AHBC unlock magic key (`AHBC00`).
const AHBC_KEY: u32 = 0xaeed_1a03;

/// ASPEED AST2500 System Control Unit (`0x1e6e_2000`, 0x200 bytes).
pub struct Scu {
    pub(crate) unlocked: bool,
    pub(crate) regs: [u32; 0x80],
    pub(crate) rng: u32,
}

impl Scu {
    /// Creates an AST2500 SCU seeded with live MJ11-EC1 straps and silicon revision.
    pub fn mj11() -> Self {
        let mut s = Self {
            unlocked: false,
            regs: [0; 0x80],
            rng: 0x1357_9bdf,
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
            // A disabled generator (SCU74 bit 0) outputs nothing.
            if self.regs[0x74 / 4] & 1 != 0 {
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
        self.regs.fill(0);
        // Seed with live MJ11-EC1 AST2500 A2 hardware values.
        self.set_raw(0x04, 0xf70e_a098); // sys_reset
        self.set_raw(0x08, 0x03f2_9000); // clk_sel
        self.set_raw(0x0c, 0xf1c4_7e80); // clk_stop
        self.set_raw(0x18, 0x003d_0000); // m_pll
        self.set_raw(0x24, 0x9300_0400); // h_pll (792 MHz)
        self.set_raw(0x3c, 0x0000_0001); // power-on reset flag
        self.set_raw(0x70, 0xf100_d28a); // MJ11 HWSTRAP
        self.set_raw(0x74, 0x0000_000e); // RNG enabled, mode 7
        self.set_raw(0x7c, 0x0403_0303); // AST2500 A2 silicon rev
    }
}

/// ASPEED AST2500 SDRAM Memory Controller + DDR PHY (`0x1e6e_0000`, 0x400 bytes).
pub struct Sdmc {
    pub(crate) unlocked: bool,
    pub(crate) regs: [u32; 0x100],
}

impl Default for Sdmc {
    fn default() -> Self {
        let mut s = Self {
            unlocked: false,
            regs: [0; 0x100],
        };
        s.reset();
        s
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
        // 512 MiB DDR4 (bits[1:0] = 3), init done (bit 6).
        self.regs[1] = 0x0000_0043;
        // DDR4 PHY eye-training window results (>= 0x150 per 16-bit lane).
        for off in [0x3a0, 0x3a4, 0x3a8, 0x3ac, 0x3d0, 0x3d4, 0x3d8, 0x3dc] {
            self.regs[off / 4] = 0x0200_0200;
        }
    }
}

/// ASPEED AST2500 Watchdog Timers WDT1..3 (`0x1e78_5000`, 0x80 bytes).
pub struct Wdt {
    pub(crate) clock: femu_bus::Clock,
    pub(crate) regs: [u32; 0x20],
    pub(crate) last_ns: [u64; 3],
    pub reset_requested: bool,
}

/// WDTx1C reset mask at reset: every block but the SDRAM controller, the
/// AHB bridges, MCTP, X-DMA and the SPI controller; bit 0 resets the ARM.
const WDT_RESET_MASK_INIT: u32 = 0x023F_FFF3;

impl Wdt {
    pub fn new(clock: femu_bus::Clock) -> Self {
        let mut wdt = Self {
            clock,
            regs: [0; 0x20],
            last_ns: [0; 3],
            reset_requested: false,
        };
        wdt.reset_registers();
        wdt
    }

    fn reset_registers(&mut self) {
        self.regs.fill(0);
        for ch in 0..3 {
            self.regs[ch * 8 + 7] = WDT_RESET_MASK_INIT;
        }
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
            // Bit 4 = 1 MHz clock (otherwise PCLK 24 MHz)
            let freq_hz: u64 = if ctrl & (1 << 4) != 0 {
                1_000_000
            } else {
                24_000_000
            };
            let elapsed_ns = now.saturating_sub(self.last_ns[ch]);
            let ticks = (u128::from(elapsed_ns) * u128::from(freq_hz) / 1_000_000_000) as u64;
            if ticks == 0 {
                continue;
            }
            self.last_ns[ch] = now;
            let cur = self.regs[base];
            if ticks >= u64::from(cur) {
                self.regs[base] = 0;
                // Increment timeout counter (+0x10)
                self.regs[base + 4] = self.regs[base + 4].wrapping_add(1);
                // Clear enable & reset bits in ctrl (+0x0c)
                self.regs[base + 3] &= !0x03;
                if ctrl & (1 << 1) != 0 {
                    let reset_mode = (ctrl >> 5) & 0x3;
                    let mask = self.regs[base + 7]; // +0x1c reset mask
                    // Full-chip (1), ARM-only (2), or SOC reset (0) with ARM bit 0 set resets CPU.
                    if reset_mode != 0 || (mask & 1) != 0 {
                        self.reset_requested = true;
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
            self.regs[idx] = v;
            if reg_in_wdt == 0x08 && v == 0x4755 {
                self.regs[base_idx] = self.regs[base_idx + 1];
                if ch < 3 {
                    self.last_ns[ch] = self.clock.now();
                }
            } else if reg_in_wdt == 0x0c && ch < 3 {
                self.last_ns[ch] = self.clock.now();
            } else if reg_in_wdt == 0x14 {
                // Clear timeout status (+0x10)
                self.regs[base_idx + 4] = 0;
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

    fn reset(&mut self) {
        self.reset_registers();
        self.reset_requested = false;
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
    fn wdt_soc_reset_with_the_reset_mask_resets_the_arm() {
        let clock = femu_bus::Clock::new();
        let mut wdt = Wdt::new(clock.clone());
        // What cairn and Linux write: 1 ms at 1 MHz, SoC reset mode.
        wdt.write(0x04, Width::B4, 1000);
        wdt.write(0x08, Width::B4, 0x4755);
        wdt.write(0x0c, Width::B4, 1 << 0 | 1 << 1 | 1 << 4);
        clock.advance(2_000_000);
        wdt.tick();
        assert!(wdt.reset_requested);
        Device::reset(&mut wdt);
        assert_eq!(wdt.read(0x1c, Width::B4), u64::from(WDT_RESET_MASK_INIT));
    }
}
