//! The system control units: SCU0 on the CPU die (`0x12c0_2000`) and SCU1 on
//! the I/O die (`0x14c0_2000`).
//!
//! Both decode 4 KiB of registers, of which this model acts on the resets,
//! clock gates, straps, PLLs, the frequency counter and the random numbers.
//! The rest holds what firmware writes, and the access log says so.

use femu_bus::{Device, Width};

use super::timer::WatchdogReset;

/// Silicon revisions with images for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revision {
    A1,
    A2,
}

impl Revision {
    /// `SCU000` of both dies: the chip in bits 7:0, the revision in 23:16.
    fn chip_id(self) -> u32 {
        match self {
            Self::A1 => 0x0601_0003,
            Self::A2 => 0x0602_0003,
        }
    }
}

/// What a write to a register does.
#[derive(Clone, Copy)]
enum Action {
    /// Sets the written ones in the register at this offset.
    Set(u16),
    /// Clears the written ones in the register at this offset.
    Clear(u16),
}

const WORDS: usize = 0x1000 / 4;
const REFERENCE_HZ: u64 = 25_000_000;
const PLL_LOCKED: u32 = 1 << 31;
const PLL_RESET: u32 = 1 << 25;

struct Registers([u32; WORDS]);

impl Registers {
    fn get(&self, offset: u64) -> u32 {
        self.0[(offset as usize & 0xfff) / 4]
    }

    fn set(&mut self, offset: u64, value: u32) {
        self.0[(offset as usize & 0xfff) / 4] = value;
    }

    /// Merges a write of any width into the word.
    fn merge(&self, offset: u64, width: Width, value: u64) -> u32 {
        let shift = 8 * (offset & 3);
        let mask = (width.mask() << shift) as u32;
        self.get(offset) & !mask | (value << shift) as u32 & mask
    }

    /// Acts on a write of any width.
    fn act_on_part(&mut self, action: Action, offset: u64, width: Width, value: u64) {
        let shift = 8 * (offset & 3);
        self.act(action, ((value & width.mask()) << shift) as u32);
    }

    fn act(&mut self, action: Action, value: u32) {
        let (target, new) = match action {
            Action::Set(target) => (target, self.get(target.into()) | value),
            Action::Clear(target) => (target, self.get(target.into()) & !value),
        };
        self.set(target.into(), new);
    }
}

/// A deterministic stand-in for the random number generator.
struct Noise(u32);

impl Noise {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

/// A Cortex-M4 that SCU0 holds in reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coprocessor {
    Ssp,
    Tsp,
}

/// Where a coprocessor sees memory: `size` bytes at `base` are at `target`.
#[derive(Clone, Copy, Debug)]
pub struct Remap {
    pub base: u32,
    pub size: u32,
    pub target: u64,
}

pub struct Scu0 {
    regs: Registers,
    noise: Noise,
    revision: Revision,
}

impl Scu0 {
    pub const CA35_RELEASE: u64 = 0x10c;
    const CA35_RVBAR: u64 = 0x110;
    const SSP_CTRL: u64 = 0x120;
    const TSP_CTRL: u64 = 0x160;
    const COPROCESSOR_ENABLE: u32 = 1 << 0;
    const COPROCESSOR_RESET: u32 = 1 << 1;
    const COPROCESSOR_IN_RESET: u32 = 1 << 8;
    const MPLL: u64 = 0x310;
    const FREQ_CTRL: u64 = 0x3a0;
    const FREQ_RESULT: u64 = 0x3b0;

    pub fn new(revision: Revision) -> Self {
        let mut scu = Self {
            regs: Registers([0; WORDS]),
            noise: Noise(0x2700_0a35),
            revision,
        };
        scu.reset();
        scu
    }

    /// Resets the unit and logs the watchdog that did it.
    pub fn watchdog_reset(&mut self, cause: WatchdogReset) {
        const WATCHDOG_LOG: u64 = 0x070;
        let log = self.regs.get(WATCHDOG_LOG) | cause.log_bit();
        self.reset();
        self.regs.set(0x050, 0);
        self.regs.set(WATCHDOG_LOG, log);
    }

    /// Whether firmware let the Cortex-A35 cluster run.
    pub fn ca35_released(&self) -> bool {
        self.regs.get(Self::CA35_RELEASE) & 1 != 0
    }

    pub fn reset_vector(&self, core: usize) -> u64 {
        u64::from(self.regs.get(Self::CA35_RVBAR + 4 * core as u64)) << 4
    }

    pub fn coprocessor_running(&self, which: Coprocessor) -> bool {
        let control = self.regs.get(match which {
            Coprocessor::Ssp => Self::SSP_CTRL,
            Coprocessor::Tsp => Self::TSP_CTRL,
        });
        let run = Self::COPROCESSOR_ENABLE | Self::COPROCESSOR_RESET;
        control & run == run
    }

    /// The windows through which a coprocessor reaches the DRAM and its
    /// tightly coupled memory.
    pub fn remaps(&self, which: Coprocessor) -> Vec<Remap> {
        let get = |offset| self.regs.get(offset);
        let remap = |base, size, target| Remap { base, size, target };
        match which {
            Coprocessor::Ssp => vec![
                remap(get(0x140), get(0x144), super::SSP_TCM_BASE),
                remap(get(0x150), get(0x154), u64::from(get(0x128)) << 4),
                remap(get(0x148), get(0x14c), u64::from(get(0x124)) << 4),
            ],
            Coprocessor::Tsp => vec![remap(0, get(0x194), u64::from(get(0x168)) << 4)],
        }
    }

    /// The rate of the system counter, which the MPLL drives.
    pub fn counter_hz(&self) -> u64 {
        self.pll_hz(Self::MPLL)
    }

    fn pll_hz(&self, offset: u64) -> u64 {
        let value = u64::from(self.regs.get(offset));
        let m = value & 0x1fff;
        let n = (value >> 13 & 0x3f) + 1;
        let od = (value >> 19 & 0xf) + 1;
        REFERENCE_HZ * m / n / od
    }

    /// The frequency counter counts the selected clock against 512 cycles of
    /// the reference clock.
    fn count_frequency(&mut self, control: u32) {
        const DONE: u32 = 1 << 6;
        const OSCILLATOR: u32 = 1 << 1;
        const MPLL_DIV4: u32 = 5;
        let done = control & OSCILLATOR != 0;
        if done && control >> 2 & 0xf == MPLL_DIV4 {
            let count = 512 * (self.pll_hz(Self::MPLL) / 4) / REFERENCE_HZ;
            self.regs
                .set(Self::FREQ_RESULT, count.saturating_sub(1) as u32);
        }
        let control = control & !DONE | if done { DONE } else { 0 };
        self.regs.set(Self::FREQ_CTRL, control);
    }
}

/// Set and clear registers that both units have in the same places.
fn common_action(offset: u64) -> Option<Action> {
    Some(match offset {
        0x010 => Action::Set(0x010),
        0x014 => Action::Clear(0x010),
        0x050 | 0x060 | 0x070 => Action::Clear(offset as u16),
        0x200 => Action::Set(0x200),
        0x204 => Action::Clear(0x200),
        0x220 => Action::Set(0x220),
        0x224 => Action::Clear(0x220),
        0x240 => Action::Set(0x240),
        0x244 => Action::Clear(0x240),
        _ => return None,
    })
}

impl Device for Scu0 {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let word = match offset & !3 {
            0x0f4 => self.noise.next(),
            // The PLLs lock as soon as they leave reset.
            status @ (0x304 | 0x30c | 0x314) => {
                let running = self.regs.get(status - 4) & PLL_RESET == 0;
                self.regs.get(status) & !PLL_LOCKED | if running { PLL_LOCKED } else { 0 }
            }
            offset => self.regs.get(offset),
        };
        u64::from(word) >> (8 * (offset & 3)) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if let Some(action) = common_action(offset & !3) {
            return self.regs.act_on_part(action, offset, width, value);
        }
        let word = self.regs.merge(offset, width, value);
        match offset & !3 {
            0x000 | Self::FREQ_RESULT => {}
            // Alerts of the clock monitor, cleared by ones. It never trips.
            0x1c4 => {}
            Self::FREQ_CTRL => self.count_frequency(word),
            offset @ (Self::SSP_CTRL | Self::TSP_CTRL) => {
                let run = Self::COPROCESSOR_ENABLE | Self::COPROCESSOR_RESET;
                let held = word & run != run;
                let status = if held { Self::COPROCESSOR_IN_RESET } else { 0 };
                self.regs
                    .set(offset, word & !Self::COPROCESSOR_IN_RESET | status);
            }
            offset => self.regs.set(offset, word),
        }
    }

    fn storage_only(&self, offset: u64) -> bool {
        common_action(offset & !3).is_none()
            && !matches!(offset & !3, 0x000 | 0x0f4 | 0x10c..=0x194 | 0x300..=0x314 | 0x3a0..=0x3b0)
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("scu0{:03x}", offset & !3))
    }

    fn reset(&mut self) {
        self.regs = Registers([0; WORDS]);
        for (offset, value) in [
            (0x000, self.revision.chip_id()),
            (0x050, 1),
            (Self::SSP_CTRL, Self::COPROCESSOR_IN_RESET),
            (Self::TSP_CTRL, Self::COPROCESSOR_IN_RESET),
            // 1.6 GHz from the 25 MHz reference. These two multiply by half
            // of M + 1, the MPLL by M.
            (0x300, 0x7f),
            (0x308, 0x7f),
            (Self::MPLL, 0x40),
        ] {
            self.regs.set(offset, value);
        }
    }
}

/// How the board straps SCU1.
#[derive(Clone, Copy, Debug)]
pub struct Straps {
    pub strap1: u32,
    pub strap2: u32,
}

impl Straps {
    /// `SCU010` bit 10: the board has DDR4.
    pub const DDR4: u32 = 1 << 10;
    /// `SCU030` bits 15:13: the flash holds 128 MiB.
    pub const FLASH_128M: u32 = 5 << 13;
}

pub struct Scu1 {
    regs: Registers,
    noise: Noise,
    revision: Revision,
    straps: Straps,
}

impl Scu1 {
    const MCU_REMAP: u64 = 0x110;
    const CALIPTRA: u64 = 0x130;
    const CALIPTRA_READY: u32 = 1 << 18;
    const SCRATCH31: u64 = 0x1fc;
    const SLI0_READY: u32 = 1 << 0;

    pub fn new(revision: Revision, straps: Straps) -> Self {
        let mut scu = Self {
            regs: Registers([0; WORDS]),
            noise: Noise(0x2700_0c1a),
            revision,
            straps,
        };
        scu.reset();
        scu
    }

    /// Resets the unit and logs the watchdog that did it.
    pub fn watchdog_reset(&mut self, cause: WatchdogReset) {
        const WATCHDOG_LOG: u64 = 0x080;
        let log = self.regs.get(WATCHDOG_LOG) | cause.log_bit();
        self.reset();
        self.regs.set(0x050, 0);
        self.regs.set(WATCHDOG_LOG, log);
    }

    /// Where the BootMCU sees the memory bus: one window at `0x8000_0000` and
    /// one at `0xc000_0000`, each 1 GiB.
    pub fn bootmcu_window(&self, upper: bool) -> u64 {
        let shift = if upper { 16 } else { 8 };
        u64::from(self.regs.get(Self::MCU_REMAP) >> shift & 0x7f) << 28
    }

    /// The state the mask ROMs leave behind: Caliptra runs its firmware, and
    /// the CPU die has trained its receiver of the link between the dies.
    pub fn hand_off(&mut self) {
        self.regs
            .act(Action::Set(Self::CALIPTRA as u16), Self::CALIPTRA_READY);
        self.regs
            .act(Action::Set(Self::SCRATCH31 as u16), Self::SLI0_READY);
    }
}

fn scu1_action(offset: u64) -> Option<Action> {
    Some(match offset {
        0x030 => Action::Set(0x030),
        0x034 => Action::Clear(0x030),
        0x080 => Action::Clear(0x080),
        0x260 => Action::Set(0x260),
        0x264 => Action::Clear(0x260),
        _ => return common_action(offset),
    })
}

impl Device for Scu1 {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let word = match offset & !3 {
            0x0f4 if self.regs.get(0x0f0) & 1 != 0 => 0,
            0x0f4 => self.noise.next(),
            // Random numbers are always ready, unless the generator is off.
            0x0f0 if self.regs.get(0x0f0) & 1 == 0 => self.regs.get(0x0f0) | 1 << 31,
            status @ (0x304 | 0x314 | 0x324) => self.regs.get(status) | PLL_LOCKED,
            offset => self.regs.get(offset),
        };
        u64::from(word) >> (8 * (offset & 3)) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if let Some(action) = scu1_action(offset & !3) {
            return self.regs.act_on_part(action, offset, width, value);
        }
        let word = self.regs.merge(offset, width, value);
        if offset & !3 != 0 {
            self.regs.set(offset, word);
        }
    }

    fn storage_only(&self, offset: u64) -> bool {
        scu1_action(offset & !3).is_none()
            && !matches!(
                offset & !3,
                0x000 | 0x0f0 | 0x0f4 | 0x110 | 0x130 | 0x300..=0x324
            )
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("scu1{:03x}", offset & !3))
    }

    fn reset(&mut self) {
        self.regs = Registers([0; WORDS]);
        for (offset, value) in [
            (0x000, self.revision.chip_id()),
            (0x010, self.straps.strap1),
            (0x030, self.straps.strap2),
            (0x050, 1),
            // Clocks that software has to start, and the clock dividers.
            (0x240, 0xffff_8400),
            (0x260, 0x0000_5f30),
            (0x280, 0x8690_0000),
            (0x284, 0x0040_0000),
            // The 1 GHz HPLL, the 800 MHz APLL and the DPLL
            (0x300, 0x1000_0027),
            (0x310, 0x1000_001f),
            (0x320, 0x106e_42ce),
            // The UART clocks of 24 MHz and 192 MHz, divided from these
            (0x330, 0x0001_4506),
            (0x334, 0x0001_45c0),
            // Both windows start at the DRAM.
            (Self::MCU_REMAP, 0x0040_4000),
        ] {
            self.regs.set(offset, value);
        }
    }
}
