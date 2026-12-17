//! ASPEED AST2500 64-source Vector Interrupt Controller (`0x1e6c_0000`).

use femu_bus::{Device, Line, Width};

/// AST2500 VIC IRQ numbers.
pub const IRQ_MAC1: u32 = 2;
pub const IRQ_MAC2: u32 = 3;
pub const IRQ_LPC: u32 = 8;
pub const IRQ_UART1: u32 = 9;
pub const IRQ_UART5: u32 = 10;
pub const IRQ_TIMER1: u32 = 16;
pub const IRQ_TIMER2: u32 = 17;
pub const IRQ_TIMER3: u32 = 18;
pub const IRQ_GPIO: u32 = 20;
pub const IRQ_UART2: u32 = 32;
pub const IRQ_UART3: u32 = 33;
pub const IRQ_UART4: u32 = 34;

pub struct Vic {
    /// Connected external interrupt lines (0..64).
    lines: Vec<Line>,
    /// Latched edge-triggered interrupts.
    pub(crate) edge_latched: u64,
    /// Software-triggered interrupts.
    pub(crate) soft: u64,
    /// Interrupt enable mask (1 = enabled).
    pub(crate) enable: u64,
    /// Interrupt select (0 = IRQ, 1 = FIQ).
    pub(crate) select: u64,
    /// Trigger sense (0 = edge, 1 = level).
    pub(crate) sense: u64,
    /// Event polarity (0 = falling/low, 1 = rising/high).
    pub(crate) event: u64,
    /// Dual-edge trigger.
    pub(crate) dual_edge: u64,
}

impl Default for Vic {
    fn default() -> Self {
        Self::new()
    }
}

/// Default AST2500 VIC sense mask: level-sensitive (1) for peripheral IRQs (LPC, UART, I2C, GPIO),
/// edge-triggered (0) for Timers 1..3 (IRQs 16..18) and Timers 4..8 (IRQs 35..39).
const DEFAULT_SENSE: u64 = !((0x7u64 << 16) | (0x1fu64 << 35));

impl Vic {
    pub fn new() -> Self {
        Self {
            lines: (0..64).map(|_| Line::new()).collect(),
            edge_latched: 0,
            soft: 0,
            enable: 0,
            select: 0,
            sense: DEFAULT_SENSE,
            event: u64::MAX,
            dual_edge: 0,
        }
    }

    pub fn line(&self, irq: u32) -> Line {
        self.lines[irq as usize].clone()
    }

    /// Samples all 64 lines and returns raw active interrupt bitmap.
    pub(crate) fn raw_status(&mut self) -> u64 {
        let mut level = 0u64;
        for (i, line) in self.lines.iter().enumerate() {
            let bit = 1u64 << i;
            if line.take_edge() {
                self.edge_latched |= bit;
            }
            if line.level() {
                level |= bit;
            }
        }
        // Level-triggered sources use live level; edge-triggered sources use latched edges.
        self.soft | (level & self.sense) | (self.edge_latched & !self.sense)
    }

    pub fn irq_pending(&mut self) -> bool {
        let raw = self.raw_status();
        (raw & self.enable & !self.select) != 0
    }

    pub fn fiq_pending(&mut self) -> bool {
        let raw = self.raw_status();
        (raw & self.enable & self.select) != 0
    }
}

impl Device for Vic {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let raw = self.raw_status();
        let val = match offset {
            // AST2500 VIC new mapping (base +0x80, low at +0, high at +4) + legacy aliases (+0x00..+0x38).
            0x00 | 0x80 => (raw & self.enable & !self.select) as u32,
            0x84 => ((raw & self.enable & !self.select) >> 32) as u32,
            0x04 | 0x88 => (raw & self.enable & self.select) as u32,
            0x8c => ((raw & self.enable & self.select) >> 32) as u32,
            0x08 | 0x90 => raw as u32,
            0x94 => (raw >> 32) as u32,
            0x0c | 0x98 => self.select as u32,
            0x9c => (self.select >> 32) as u32,
            0x10 | 0xa0 => self.enable as u32,
            0xa4 => (self.enable >> 32) as u32,
            0x18 | 0xb0 => self.soft as u32,
            0xb4 => (self.soft >> 32) as u32,
            0x24 | 0xc0 => self.sense as u32,
            0xc4 => (self.sense >> 32) as u32,
            0x28 | 0xc8 => self.dual_edge as u32,
            0xcc => (self.dual_edge >> 32) as u32,
            0x2c | 0xd0 => self.event as u32,
            0xd4 => (self.event >> 32) as u32,
            0x34 | 0xe0 => self.edge_latched as u32,
            0xe4 => (self.edge_latched >> 32) as u32,
            _ => 0,
        };
        u64::from(val)
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        let v = value as u32;
        match offset {
            0x0c | 0x98 => self.select = (self.select & 0xffff_ffff_0000_0000) | u64::from(v),
            0x9c => self.select = (self.select & 0x0000_0000_ffff_ffff) | (u64::from(v) << 32),
            0x10 | 0xa0 => self.enable |= u64::from(v),
            0xa4 => self.enable |= u64::from(v) << 32,
            0x14 | 0xa8 => self.enable &= !u64::from(v),
            0xac => self.enable &= !(u64::from(v) << 32),
            0x18 | 0xb0 => self.soft |= u64::from(v),
            0xb4 => self.soft |= u64::from(v) << 32,
            0x1c | 0xb8 => self.soft &= !u64::from(v),
            0xbc => self.soft &= !(u64::from(v) << 32),
            0x24 | 0xc0 => self.sense = (self.sense & 0xffff_ffff_0000_0000) | u64::from(v),
            0xc4 => self.sense = (self.sense & 0x0000_0000_ffff_ffff) | (u64::from(v) << 32),
            0x28 | 0xc8 => self.dual_edge = (self.dual_edge & 0xffff_ffff_0000_0000) | u64::from(v),
            0xcc => {
                self.dual_edge = (self.dual_edge & 0x0000_0000_ffff_ffff) | (u64::from(v) << 32)
            }
            0x2c | 0xd0 => self.event = (self.event & 0xffff_ffff_0000_0000) | u64::from(v),
            0xd4 => self.event = (self.event & 0x0000_0000_ffff_ffff) | (u64::from(v) << 32),
            0x38 | 0xd8 => self.edge_latched &= !u64::from(v),
            0xdc => self.edge_latched &= !(u64::from(v) << 32),
            _ => {}
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        let name = match offset {
            0x80 => "irq_status_lo",
            0x84 => "irq_status_hi",
            0x90 => "raw_status_lo",
            0x94 => "raw_status_hi",
            0xa0 => "enable_lo",
            0xa4 => "enable_hi",
            0xa8 => "enable_clr_lo",
            0xac => "enable_clr_hi",
            0xc0 => "sense_lo",
            0xc4 => "sense_hi",
            0xd8 => "edge_clr_lo",
            0xdc => "edge_clr_hi",
            _ => return None,
        };
        Some(name.into())
    }

    fn reset(&mut self) {
        self.edge_latched = 0;
        self.soft = 0;
        self.enable = 0;
        self.select = 0;
        self.sense = DEFAULT_SENSE;
        self.event = u64::MAX;
        self.dual_edge = 0;
    }
}
