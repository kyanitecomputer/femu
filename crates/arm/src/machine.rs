//! ARM SoC machine loop: ties [`Cpu`] to a [`Soc`], shared [`Clock`], [`Trace`], and [`femu_core::Audit`].

use std::fmt::Arguments;
use std::io;

use femu_bus::{Clock, Hit, Width};
use femu_core::{AccessEvent, Coverage, Pc, Runnable, StopReason, Trace};

use crate::{Cpu, Env, MemAccess, Soc, Trap};

/// Nanoseconds of machine time per ARM instruction executed.
pub const NANOSECONDS_PER_INSTRUCTION: u64 = 10;

/// Devices catch up with the clock once per this many instructions.
const QUANTUM: u64 = 64;

fn suffix(width: Width) -> char {
    match width {
        Width::B1 => 'b',
        Width::B2 => 'w',
        Width::B4 => 'l',
        Width::B8 => 'q',
    }
}

pub struct Machine<S: Soc> {
    pub cpu: Cpu,
    pub soc: S,
    pub clock: Clock,
    pub trace: Trace,
    pub instructions: u64,
    pub fast_forward: bool,
    /// When false (e.g. inside DualMachine), caller drains `soc.take_trace_events()`.
    pub drain_soc_events: bool,
    idle_timer_reads: u32,
    trace_error: Option<io::Error>,
}

impl<S: Soc> Machine<S> {
    pub fn new(soc: S, clock: Clock, trace: Trace) -> Self {
        Self {
            cpu: Cpu::reset(),
            soc,
            clock,
            trace,
            instructions: 0,
            fast_forward: true,
            drain_soc_events: true,
            idle_timer_reads: 0,
            trace_error: None,
        }
    }

    pub fn step_once(&mut self) -> Result<(), StopReason> {
        if self.cpu.halted || self.instructions.is_multiple_of(QUANTUM) {
            self.soc.tick();
            if self.drain_soc_events {
                for event in self.soc.take_trace_events() {
                    if let Err(err) = self.trace.firmware_event(format_args!("{event}")) {
                        return Err(StopReason::Trace(err));
                    }
                }
            }
            if self.soc.take_reset() {
                self.soc.reset();
                self.cpu = Cpu::reset();
                if let Err(err) = self.trace.event(format_args!("RESET")) {
                    return Err(StopReason::Trace(err));
                }
            }
        }

        // If halted in WFI with interrupts masked and no pending wake, check if fast-forwarding helps.
        if self.cpu.halted && !self.soc.irq_pending() && !self.soc.fiq_pending() {
            if self.cpu.cpsr & crate::cpu::CPSR_I != 0 && self.cpu.cpsr & crate::cpu::CPSR_F != 0 {
                return Err(StopReason::Halted);
            }
            if self.fast_forward {
                let now = self.clock.now();
                let target = self
                    .soc
                    .next_event_ns()
                    .filter(|&t| t > now)
                    .unwrap_or(now + 100_000);
                self.clock.advance(target - now);
                self.soc.tick();
                self.instructions += 1;
                return Ok(());
            }
        }

        self.trace.at = Pc::Flat(u64::from(self.cpu.r[15]));
        let mut env = MachineEnv {
            soc: &mut self.soc,
            clock: &self.clock,
            trace: &mut self.trace,
            fast_forward: self.fast_forward,
            idle_timer_reads: &mut self.idle_timer_reads,
            trace_error: &mut self.trace_error,
        };
        let res = self.cpu.step(&mut env);
        if let Some(err) = self.trace_error.take() {
            return Err(StopReason::Trace(err));
        }
        self.clock.advance(NANOSECONDS_PER_INSTRUCTION);
        self.instructions += 1;

        match res {
            Ok(()) => Ok(()),
            Err(Trap::Unimplemented(what)) => Err(StopReason::Unimplemented(what)),
            Err(Trap::FetchedUnmapped(addr)) => Err(StopReason::FetchedUnmapped(u64::from(addr))),
        }
    }
}

struct MachineEnv<'a, S: Soc> {
    soc: &'a mut S,
    clock: &'a Clock,
    trace: &'a mut Trace,
    fast_forward: bool,
    idle_timer_reads: &'a mut u32,
    trace_error: &'a mut Option<io::Error>,
}

impl<S: Soc> MachineEnv<'_, S> {
    fn log(&mut self, what: Arguments<'_>) {
        if self.trace_error.is_none()
            && let Err(err) = self.trace.event(what)
        {
            *self.trace_error = Some(err);
        }
    }

    fn log_hit(
        trace: &mut Trace,
        trace_error: &mut Option<io::Error>,
        hit: &Hit<'_>,
        addr: u32,
        width: Width,
        write: bool,
        value: u32,
    ) {
        if hit.quiet {
            return;
        }
        if let Some(audit) = &mut trace.audit {
            audit.record(AccessEvent {
                target: &hit.label,
                offset: hit.offset,
                width,
                write,
                value: u64::from(value),
                coverage: Coverage::Decoded,
            });
        }
        if !trace.text_enabled() {
            return;
        }
        let op = if write { "write" } else { "read" };
        let arrow = if write { "<=" } else { "=>" };
        let s = suffix(width);
        let name = hit
            .device
            .name(hit.offset)
            .unwrap_or_else(|| format!("+{:#x}", hit.offset));
        if trace_error.is_none()
            && let Err(err) = trace.event(format_args!(
                "MEM {op}{s} {addr:08x} {arrow} {value:08x}  {} {name}",
                hit.label
            ))
        {
            *trace_error = Some(err);
        }
    }

    fn log_unmapped(&mut self, addr: u32, width: Width, write: bool, value: u32) {
        if let Some(audit) = &mut self.trace.audit {
            audit.record(AccessEvent {
                target: "ARM_MEM",
                offset: u64::from(addr),
                width,
                write,
                value: u64::from(value),
                coverage: Coverage::Unmapped,
            });
        }
        if !self.trace.text_enabled() {
            return;
        }
        let op = if write { "write" } else { "read" };
        let arrow = if write { "<=" } else { "=>" };
        let s = suffix(width);
        self.log(format_args!(
            "MEM {op}{s} {addr:08x} {arrow} {value:08x}  (unmapped)"
        ));
    }
}

impl<S: Soc> Env for MachineEnv<'_, S> {
    #[inline]
    fn read_phys(&mut self, addr: u32, width: Width) -> u32 {
        if let Some((base, ram)) = self.soc.ram_window()
            && addr >= base
        {
            let off = (addr - base) as usize;
            let len = width.bytes() as usize;
            if off + len <= ram.len() {
                return match width {
                    Width::B1 => u32::from(ram[off]),
                    Width::B2 => u32::from(u16::from_le_bytes([ram[off], ram[off + 1]])),
                    Width::B4 | Width::B8 => {
                        u32::from_le_bytes([ram[off], ram[off + 1], ram[off + 2], ram[off + 3]])
                    }
                };
            }
        }
        let access = MemAccess {
            write: false,
            fetch: false,
        };
        if let Some(hit) = self.soc.memory(addr, access) {
            let is_timer = !hit.quiet && matches!(hit.label.as_ref(), "timers" | "vic");
            let val = hit.device.read(hit.offset, width) as u32;
            Self::log_hit(self.trace, self.trace_error, &hit, addr, width, false, val);
            if is_timer && self.fast_forward {
                *self.idle_timer_reads = self.idle_timer_reads.saturating_add(1);
                if *self.idle_timer_reads >= 32 {
                    self.clock.advance(50_000);
                    self.soc.tick();
                }
            }
            val
        } else {
            let val = width.mask() as u32;
            self.log_unmapped(addr, width, false, val);
            val
        }
    }

    #[inline]
    fn write_phys(&mut self, addr: u32, width: Width, value: u32) {
        if let Some((base, ram)) = self.soc.ram_window()
            && addr >= base
        {
            let off = (addr - base) as usize;
            let len = width.bytes() as usize;
            if off + len <= ram.len() {
                match width {
                    Width::B1 => ram[off] = value as u8,
                    Width::B2 => ram[off..off + 2].copy_from_slice(&(value as u16).to_le_bytes()),
                    Width::B4 | Width::B8 => {
                        ram[off..off + 4].copy_from_slice(&value.to_le_bytes())
                    }
                }
                return;
            }
        }
        let access = MemAccess {
            write: true,
            fetch: false,
        };
        if let Some(hit) = self.soc.memory(addr, access) {
            if !hit.quiet {
                *self.idle_timer_reads = 0;
            }
            hit.device.write(hit.offset, width, u64::from(value));
            Self::log_hit(self.trace, self.trace_error, &hit, addr, width, true, value);
        } else {
            self.log_unmapped(addr, width, true, value);
        }
    }

    #[inline]
    fn fetch_phys(&mut self, addr: u32, width: Width) -> Option<u32> {
        if let Some((base, ram)) = self.soc.ram_window()
            && addr >= base
        {
            let off = (addr - base) as usize;
            let len = width.bytes() as usize;
            if off + len <= ram.len() {
                return Some(match width {
                    Width::B2 => u32::from(u16::from_le_bytes([ram[off], ram[off + 1]])),
                    _ => u32::from_le_bytes([ram[off], ram[off + 1], ram[off + 2], ram[off + 3]]),
                });
            }
        }
        let mut buf = [0u8; 4];
        let n = width.bytes() as usize;
        if self.soc.peek(addr, &mut buf[..n]) == n {
            Some(u32::from_le_bytes(buf) & (width.mask() as u32))
        } else {
            None
        }
    }

    fn irq_pending(&mut self) -> bool {
        self.soc.irq_pending()
    }

    fn fiq_pending(&mut self) -> bool {
        self.soc.fiq_pending()
    }

    fn on_wfi(&mut self) {
        if self.fast_forward {
            let now = self.clock.now();
            if let Some(next) = self.soc.next_event_ns()
                && next > now
            {
                self.clock.advance(next - now);
            }
        }
    }

    fn global_exclusive_monitor(&self) -> bool {
        self.soc.global_exclusive_monitor()
    }

    fn cp15_unmodelled(&mut self, crn: u8, opc1: u8, crm: u8, opc2: u8, write: bool, val: u32) {
        let key = (u32::from(crn) << 12)
            | (u32::from(opc1) << 8)
            | (u32::from(crm) << 4)
            | u32::from(opc2);
        if let Some(audit) = &mut self.trace.audit {
            audit.sysreg("arm.cp15", key, write, u64::from(val), Coverage::Unmodelled);
        }
        let op = if write { "mcr" } else { "mrc" };
        self.log(format_args!(
            "CP15 {op} p15, {opc1}, c{crn}, c{crm}, {opc2} = {val:#010x} (unmodelled)"
        ));
    }
}

impl<S: Soc> Runnable for Machine<S> {
    fn step(&mut self) -> Result<(), StopReason> {
        self.step_once()
    }

    fn pc(&self) -> Pc {
        Pc::Flat(u64::from(self.cpu.r[15]))
    }

    fn disassemble(&mut self) -> String {
        let pc = self.cpu.r[15];
        let mut buf = [0u8; 4];
        let n = if self.cpu.is_thumb() { 2 } else { 4 };
        // Best-effort peek (physical if MMU off, else raw VA hex).
        if !self.cpu.cp15.mmu_enabled() && self.soc.peek(pc, &mut buf[..n]) == n {
            if self.cpu.is_thumb() {
                format!("thumb {:04x}", u16::from_le_bytes([buf[0], buf[1]]))
            } else {
                format!("arm   {:08x}", u32::from_le_bytes(buf))
            }
        } else {
            format!("pc={pc:08x}")
        }
    }

    fn instructions(&self) -> u64 {
        self.instructions
    }

    fn trace(&self) -> &Trace {
        &self.trace
    }

    fn trace_mut(&mut self) -> &mut Trace {
        &mut self.trace
    }

    fn peek_memory(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        self.soc.peek(addr as u32, buf)
    }

    fn report_gaps(&mut self) {
        if let Some(audit) = &mut self.trace.audit {
            self.soc.report_gaps(audit);
        }
    }

    fn dump_state(&self) {
        eprintln!("{}", self.cpu);
    }
}
