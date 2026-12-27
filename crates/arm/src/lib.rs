//! ARM instruction interpreter for the ARM926EJ-S, ARM1176JZF-S and Cortex-A7, CP15, MMU, and SoC machine loop.

#![forbid(unsafe_code)]

mod arith;
mod arm;
pub mod cortex_m;
pub mod cp15;
pub mod cpu;
mod decode;
pub mod machine;
pub mod mmu;
#[cfg(kani)]
mod proofs;
mod thumb;
mod thumb2;
pub mod vfp;

use femu_bus::{Hit, Width};
use femu_core::Audit;

pub use cortex_m::CortexM;
pub use cpu::{Cpu, Mode};
pub use machine::{Machine, NANOSECONDS_PER_INSTRUCTION};

/// Traps that stop the ARM CPU interpreter when not handled as an architectural exception.
#[derive(Debug)]
pub enum Trap {
    Unimplemented(String),
    FetchedUnmapped(u32),
}

/// Builds [`Trap::Unimplemented`] without pulling `core::fmt` and allocation
/// into Kani CBMC harnesses.
#[cfg(not(kani))]
macro_rules! unimplemented_trap {
    ($($arg:tt)*) => {
        crate::Trap::Unimplemented(format!($($arg)*))
    };
}
#[cfg(kani)]
macro_rules! unimplemented_trap {
    ($($arg:tt)*) => {
        crate::Trap::Unimplemented(String::new())
    };
}
pub(crate) use unimplemented_trap;

/// Physical memory and interrupt environment provided to [`Cpu`].
pub trait Env {
    fn read_phys(&mut self, addr: u32, width: Width) -> u32;
    fn write_phys(&mut self, addr: u32, width: Width, value: u32);
    fn fetch_phys(&mut self, addr: u32, width: Width) -> Option<u32>;
    fn irq_pending(&mut self) -> bool {
        false
    }
    fn fiq_pending(&mut self) -> bool {
        false
    }
    /// The instruction at `pc` starts.
    fn begin(&mut self, _pc: u32) {}
    /// It ended.
    fn retired(&mut self) {}
    /// Whether the machine wants a look before the next instruction, for
    /// example because an interrupt may be pending now.
    fn paused(&self) -> bool {
        false
    }
    fn on_wfi(&mut self) {}
    /// Lets the time of up to `rounds` rounds of a loop that only waits pass at
    /// once. Returns how many passed, which is fewer if an event comes first.
    fn skip_rounds(&mut self, _rounds: u32, _instructions: u32) -> u32 {
        0
    }
    /// Whether the system has a global exclusive monitor, which store-exclusives
    /// to strongly ordered (MMU off) or shareable memory depend on.
    fn global_exclusive_monitor(&self) -> bool {
        true
    }
    /// Current virtual clock time in nanoseconds (used by the ARMv7 Generic Timer).
    fn clock_now_ns(&self) -> u64 {
        0
    }
    /// Called on ARMv7 Generic Timer counter reads (`CNTPCT`/`CNTVCT`) to catch
    /// up the virtual clock and fast-forward busy-wait polling loops.
    fn poll_timer(&mut self) {}
    fn cp15_unmodelled(
        &mut self,
        _crn: u8,
        _opc1: u8,
        _crm: u8,
        _opc2: u8,
        _write: bool,
        _val: u32,
    ) {
    }
}

/// Attributes of an ARM SoC memory transaction.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemAccess {
    pub write: bool,
    pub fetch: bool,
}

/// MMIO-native SoC interface for ARM platforms (e.g. ASPEED AST2500).
pub trait Soc {
    fn memory(&mut self, addr: u32, access: MemAccess) -> Option<Hit<'_>>;
    fn peek(&mut self, addr: u32, buf: &mut [u8]) -> usize;
    /// Optional direct backing slice for primary SDRAM `(base_phys, slice)` to fast-path
    /// instruction fetches and quiet RAM reads/writes.
    fn ram_window(&mut self) -> Option<(u32, &mut [u8])> {
        None
    }
    fn tick(&mut self) {}
    fn global_exclusive_monitor(&self) -> bool {
        true
    }
    fn next_event_ns(&self) -> Option<u64> {
        None
    }
    fn irq_pending(&mut self) -> bool {
        false
    }
    fn fiq_pending(&mut self) -> bool {
        false
    }
    /// When a device will be done that software keeps polling. Asked after every
    /// device read, so that it is about that read.
    fn take_poll(&mut self) -> Option<u64> {
        None
    }
    fn take_reset(&mut self) -> bool {
        false
    }
    /// Reset all SoC peripherals (called on watchdog or cold reset).
    fn reset(&mut self) {}
    fn report_gaps(&self, _audit: &mut Audit) {}
    fn take_trace_events(&mut self) -> Vec<String> {
        Vec::new()
    }
}
