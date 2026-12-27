//! ASPEED AST2500 32-bit countdown timers (`0x1e78_2000`).
//!
//! Linux 3.14 uses Timer 1 (`IRQ 16`) as clockevent and Timer 2 (`IRQ 17`) as clocksource.

use femu_bus::block::{Read, Write};
use femu_bus::{Clock, Device, Line, Width};

/// AST2500 APB PCLK = 24 MHz (or 1 MHz when external 1 MHz clock selected).
pub(crate) const PCLK_HZ: u64 = 24_000_000;
const EXTCLK_HZ: u64 = 1_000_000;

pub(crate) struct Channel {
    pub(crate) status: u32,
    pub(crate) reload: u32,
    pub(crate) match1: u32,
    pub(crate) match2: u32,
    pub(crate) enabled: bool,
    pub(crate) ext_clk: bool,
    pub(crate) overflow_irq_en: bool,
    pub(crate) last_tick_ns: u64,
    pub(crate) irq: Line,
}

impl Channel {
    fn new(irq: Line) -> Self {
        Self {
            status: 0,
            reload: 0,
            match1: 0,
            match2: 0,
            enabled: false,
            ext_clk: false,
            overflow_irq_en: false,
            last_tick_ns: 0,
            irq,
        }
    }

    fn freq_hz(&self) -> u64 {
        if self.ext_clk { EXTCLK_HZ } else { PCLK_HZ }
    }

    fn advance(&mut self, now_ns: u64) {
        if !self.enabled {
            self.last_tick_ns = now_ns;
            return;
        }
        let elapsed_ns = now_ns.saturating_sub(self.last_tick_ns);
        let ticks = (u128::from(elapsed_ns) * u128::from(self.freq_hz()) / 1_000_000_000) as u64;
        if ticks == 0 {
            return;
        }
        // Advance last_tick_ns by exact consumed ticks to avoid drift.
        let consumed_ns = (u128::from(ticks) * 1_000_000_000 / u128::from(self.freq_hz())) as u64;
        self.last_tick_ns = self.last_tick_ns.saturating_add(consumed_ns);

        if ticks > u64::from(self.status) {
            if self.overflow_irq_en {
                // Pulse low->high so edge-triggered VIC sees a fresh rising edge every period.
                self.irq.set(false);
                self.irq.set(true);
            }
            let period = u64::from(self.reload).saturating_add(1);
            let rem = (ticks - u64::from(self.status) - 1) % period;
            self.status = self.reload.saturating_sub(rem as u32);
        } else {
            self.status -= ticks as u32;
        }
    }

    fn next_event_ns(&self) -> Option<u64> {
        if !self.enabled || !self.overflow_irq_en {
            return None;
        }
        let ticks_left = u64::from(self.status).saturating_add(1);
        let dt_ns =
            (u128::from(ticks_left) * 1_000_000_000 / u128::from(self.freq_hz())).max(1) as u64;
        Some(self.last_tick_ns.saturating_add(dt_ns))
    }
}

pub struct Timers {
    pub(crate) clock: Clock,
    pub(crate) ch: [Channel; 3],
    pub(crate) ctrl1: u32,
    pub(crate) ctrl2: u32,
}

impl Timers {
    pub fn new(clock: Clock, irq1: Line, irq2: Line, irq3: Line) -> Self {
        Self {
            clock,
            ch: [Channel::new(irq1), Channel::new(irq2), Channel::new(irq3)],
            ctrl1: 0,
            ctrl2: 0,
        }
    }

    pub fn tick(&mut self) {
        let now = self.clock.now();
        for c in &mut self.ch {
            c.advance(now);
        }
    }

    pub fn next_event_ns(&self) -> Option<u64> {
        self.ch.iter().filter_map(Channel::next_event_ns).min()
    }

    fn sync_ctrl(&mut self) {
        let now = self.clock.now();
        for (i, c) in self.ch.iter_mut().enumerate() {
            c.advance(now);
            let shift = i * 4;
            let was_en = c.enabled;
            c.enabled = (self.ctrl1 >> shift) & 1 != 0;
            c.ext_clk = (self.ctrl1 >> (shift + 1)) & 1 != 0;
            c.overflow_irq_en = (self.ctrl1 >> (shift + 2)) & 1 != 0;
            if !was_en && c.enabled {
                c.last_tick_ns = now;
                if c.status == 0 {
                    c.status = c.reload;
                }
            }
            if !c.enabled || !c.overflow_irq_en {
                c.irq.set(false);
            }
        }
    }
}

impl Device for Timers {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let now = self.clock.now();
        let aligned = offset & !3;
        let val = match aligned {
            0x00..=0x2c => {
                let idx = usize::try_from(aligned / 0x10).unwrap_or(0);
                let reg = aligned % 0x10;
                self.ch[idx].advance(now);
                match reg {
                    0x00 => self.ch[idx].status,
                    0x04 => self.ch[idx].reload,
                    0x08 => self.ch[idx].match1,
                    0x0c => self.ch[idx].match2,
                    _ => 0,
                }
            }
            0x30 => self.ctrl1,
            0x34 => self.ctrl2,
            0x38 => {
                // Interrupt status: bits 0..2 for timers 1..3
                let mut st = 0u32;
                for (i, c) in self.ch.iter().enumerate() {
                    if c.irq.level() {
                        st |= 1 << i;
                    }
                }
                st
            }
            _ => 0,
        };
        let mut read = Read::new(offset, width);
        read.supply(aligned, 4, u64::from(val));
        read.finish(0)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let now = self.clock.now();
        let aligned = offset & !3;
        let Some(part) = Write::new(offset, width, value).part(aligned, 4) else {
            return;
        };
        let apply_rw = |old: u32| {
            u32::try_from(part.apply(u64::from(old), u64::from(u32::MAX), 0)).unwrap_or(old)
        };
        let clear_mask = u32::try_from(part.apply(0, u64::from(u32::MAX), 0)).unwrap_or(0);
        match aligned {
            0x00..=0x2c => {
                let idx = usize::try_from(aligned / 0x10).unwrap_or(0);
                let reg = aligned % 0x10;
                self.ch[idx].advance(now);
                match reg {
                    0x00 => self.ch[idx].status = apply_rw(self.ch[idx].status),
                    0x04 => {
                        let next = apply_rw(self.ch[idx].reload);
                        self.ch[idx].reload = next;
                        if !self.ch[idx].enabled {
                            self.ch[idx].status = next;
                        }
                    }
                    0x08 => self.ch[idx].match1 = apply_rw(self.ch[idx].match1),
                    0x0c => self.ch[idx].match2 = apply_rw(self.ch[idx].match2),
                    _ => {}
                }
            }
            0x30 => {
                self.ctrl1 = apply_rw(self.ctrl1);
                self.sync_ctrl();
            }
            0x34 => self.ctrl2 = apply_rw(self.ctrl2),
            0x38 => {
                // W1C interrupt status
                for (i, c) in self.ch.iter_mut().enumerate() {
                    if clear_mask & (1 << i) != 0 {
                        c.irq.set(false);
                    }
                }
            }
            0x3c => {
                // AST2500 Control Register 1 Clear (write-1-to-clear ctrl1 bits)
                self.ctrl1 &= !clear_mask;
                self.sync_ctrl();
            }
            _ => {}
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        let name = match offset & !3 {
            0x00 => "tm1_status",
            0x04 => "tm1_reload",
            0x10 => "tm2_status",
            0x14 => "tm2_reload",
            0x20 => "tm3_status",
            0x24 => "tm3_reload",
            0x30 => "ctrl1",
            0x34 => "ctrl2",
            0x38 => "irq_status",
            0x3c => "ctrl1_clr",
            _ => return None,
        };
        Some(name.into())
    }

    fn reset(&mut self) {
        let now = self.clock.now();
        self.ctrl1 = 0;
        self.ctrl2 = 0;
        for c in &mut self.ch {
            c.status = 0;
            c.reload = 0;
            c.match1 = 0;
            c.match2 = 0;
            c.enabled = false;
            c.ext_clk = false;
            c.overflow_irq_en = false;
            c.last_tick_ns = now;
            c.irq.set(false);
        }
    }
}
