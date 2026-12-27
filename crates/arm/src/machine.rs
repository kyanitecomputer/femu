//! ARM SoC machine loop: ties [`Cpu`] to a [`Soc`], shared [`Clock`], [`Trace`], and [`femu_core::Audit`].

use std::fmt::Arguments;
use std::io;

use femu_bus::{Clock, Hit, HitKind, Width};
use femu_core::{AccessEvent, Coverage, Pc, Recent, Runnable, StopReason, Trace};

use crate::{Cpu, Env, MemAccess, Soc, Trap};

/// Nanoseconds of machine time per instruction of an ARM9 or ARM11.
pub const NANOSECONDS_PER_INSTRUCTION: u64 = 10;
/// The same for a Cortex-A7. The AST2600 has two at 1.2 GHz, and software that
/// expects both of them runs into its timeouts on much less.
const CORTEX_A7_NANOSECONDS_PER_INSTRUCTION: u64 = 1;

/// Devices catch up with the clock once per this many instructions, a power of
/// two.
const QUANTUM: u64 = 64;
/// The same for a Cortex-A7, which runs more instructions in the same time.
const CORTEX_A7_QUANTUM: u64 = 256;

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
    /// Nanoseconds of machine time per instruction.
    instruction_ns: u64,
    quantum: u64,
    /// When the devices of a sleeping processor need the next look.
    next_look_ns: u64,
    /// When false (e.g. inside DualMachine), caller drains `soc.take_trace_events()`.
    pub drain_soc_events: bool,
    idle_timer_reads: u32,
    trace_error: Option<io::Error>,
}

impl<S: Soc> Machine<S> {
    pub fn new(soc: S, clock: Clock, trace: Trace) -> Self {
        Self::with_cpu(Cpu::reset(), soc, clock, trace)
    }

    pub fn new_arm926(soc: S, clock: Clock, trace: Trace) -> Self {
        Self::with_cpu(Cpu::reset_arm926(), soc, clock, trace)
    }

    pub fn new_cortex_a7(soc: S, clock: Clock, trace: Trace, cbar: u32) -> Self {
        Self {
            instruction_ns: CORTEX_A7_NANOSECONDS_PER_INSTRUCTION,
            quantum: CORTEX_A7_QUANTUM,
            ..Self::with_cpu(Cpu::reset_cortex_a7(cbar), soc, clock, trace)
        }
    }

    fn with_cpu(cpu: Cpu, soc: S, clock: Clock, trace: Trace) -> Self {
        Self {
            cpu,
            soc,
            clock,
            trace,
            instructions: 0,
            fast_forward: true,
            instruction_ns: NANOSECONDS_PER_INSTRUCTION,
            quantum: QUANTUM,
            next_look_ns: 0,
            drain_soc_events: true,
            idle_timer_reads: 0,
            trace_error: None,
        }
    }

    /// Until when the processor sleeps if nobody wakes it. `None` if it is
    /// awake.
    pub fn sleeps_until_ns(&mut self) -> Option<u64> {
        if !self.cpu.halted {
            return None;
        }
        let now = self.clock.now();
        self.cpu.cp15.tick_timers(now);
        if self.soc.irq_pending() || self.soc.fiq_pending() {
            return None;
        }
        let timer = self.cpu.cp15.next_timer_ns(now);
        let events = [self.soc.next_event_ns(), timer];
        Some(events.into_iter().flatten().min().unwrap_or(u64::MAX))
    }

    pub fn step_once(&mut self) -> Result<(), StopReason> {
        if self.cpu.halted || self.instructions & (self.quantum - 1) == 0 {
            self.cpu.cp15.tick_timers(self.clock.now());
            self.soc.tick();
            self.next_look_ns = self.clock.now() + self.quantum * self.instruction_ns;
            if self.drain_soc_events {
                for event in self.soc.take_trace_events() {
                    if let Err(err) = self.trace.firmware_event(format_args!("{event}")) {
                        return Err(StopReason::Trace(err));
                    }
                }
            }
            if self.soc.take_reset() {
                let arch = self.cpu.cp15.arch;
                let cbar = self.cpu.cp15.cbar;
                let cntp_irq = self.cpu.cp15.cntp_irq.clone();
                let cntv_irq = self.cpu.cp15.cntv_irq.clone();
                let timer_hz = self.cpu.cp15.timer_hz;
                self.soc.reset();
                self.cpu = match arch {
                    crate::cp15::ArmArch::Armv5 => Cpu::reset_arm926(),
                    crate::cp15::ArmArch::Armv6 => Cpu::reset(),
                    crate::cp15::ArmArch::Armv7A => Cpu::reset_cortex_a7(cbar),
                };
                self.cpu.cp15.timer_hz = timer_hz;
                if let (Some(p), Some(v)) = (cntp_irq, cntv_irq) {
                    self.cpu.cp15.attach_timer_irqs(p, v);
                }
                if let Err(err) = self.trace.event(format_args!("RESET")) {
                    return Err(StopReason::Trace(err));
                }
            }
        }

        // On ARMv6/v7, WFI wakes on masked or unmasked pending IRQ/FIQ.
        if self.cpu.halted
            && !self.soc.irq_pending()
            && !self.soc.fiq_pending()
            && self.fast_forward
        {
            let now = self.clock.now();
            let soc_next = self.soc.next_event_ns().filter(|&t| t > now);
            let timer_next = self.cpu.cp15.next_timer_ns(now).filter(|&t| t > now);
            let target = match (soc_next, timer_next) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => now + 100_000,
            };
            self.clock.advance(target - now);
            self.cpu.cp15.tick_timers(self.clock.now());
            self.soc.tick();
            self.instructions += 1;
            return Ok(());
        }

        self.run(self.instructions + 1, None)
    }

    /// Runs at least one instruction, up to `until` in total. Stops after one
    /// that accessed a device or put the processor to sleep.
    fn run(&mut self, until: u64, recent: Option<&mut Recent>) -> Result<(), StopReason> {
        let mut env = MachineEnv {
            soc: &mut self.soc,
            clock: &self.clock,
            trace: &mut self.trace,
            fast_forward: self.fast_forward,
            instruction_ns: self.instruction_ns,
            idle_timer_reads: &mut self.idle_timer_reads,
            trace_error: &mut self.trace_error,
            recent,
            pc: self.cpu.r[15],
            retired: 0,
            passed: 0,
            observable: false,
        };
        let limit = until.saturating_sub(self.instructions).max(1);
        let result = loop {
            let left = limit - env.retired;
            let result = self.cpu.run(&mut env, left);
            if result.is_err() || env.retired == limit || env.observable || self.cpu.halted {
                break result;
            }
        };
        env.catch_up();
        self.instructions += env.retired;
        if let Some(err) = self.trace_error.take() {
            return Err(StopReason::Trace(err));
        }
        result.map_err(|trap| match trap {
            Trap::Unimplemented(what) => StopReason::Unimplemented(what),
            Trap::FetchedUnmapped(addr) => StopReason::FetchedUnmapped(u64::from(addr)),
        })
    }
}

struct MachineEnv<'a, S: Soc> {
    soc: &'a mut S,
    clock: &'a Clock,
    trace: &'a mut Trace,
    fast_forward: bool,
    instruction_ns: u64,
    idle_timer_reads: &'a mut u32,
    trace_error: &'a mut Option<io::Error>,
    recent: Option<&'a mut Recent>,
    /// The instruction that runs.
    pc: u32,
    /// Instructions that ended, and how many of them the clock shows.
    retired: u64,
    passed: u64,
    /// An instruction did something the runner may be waiting for.
    observable: bool,
}

impl<S: Soc> MachineEnv<'_, S> {
    /// Brings the clock and the trace to the running instruction. Only what
    /// looks at them needs that, not every instruction.
    fn catch_up(&mut self) {
        let behind = self.retired - self.passed;
        self.clock.advance(behind * self.instruction_ns);
        self.passed = self.retired;
        self.trace.at = Pc::Flat(u64::from(self.pc));
    }

    /// Moves the clock to `until`, or to the next event if that is earlier.
    fn wait(&mut self, until: u64) {
        let now = self.clock.now();
        let until = self.soc.next_event_ns().map_or(until, |at| at.min(until));
        if until > now {
            self.clock.advance(until - now);
            self.soc.tick();
            self.observable = true;
        }
    }

    fn log(&mut self, what: Arguments<'_>) {
        self.observable = true;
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
        if hit.kind != HitKind::Register {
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
        self.observable = true;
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
                    Width::B4 => {
                        u32::from_le_bytes([ram[off], ram[off + 1], ram[off + 2], ram[off + 3]])
                    }
                    Width::B8 => unreachable!("ARMv6 Env::read_phys is 32-bit"),
                };
            }
        }
        self.catch_up();
        let access = MemAccess {
            write: false,
            fetch: false,
        };
        if let Some(hit) = self.soc.memory(addr, access) {
            self.observable |= hit.kind == HitKind::Register;
            let is_timer =
                hit.kind == HitKind::Register && matches!(hit.label.as_ref(), "timers" | "vic");
            let val = hit.device.read(hit.offset, width) as u32;
            Self::log_hit(self.trace, self.trace_error, &hit, addr, width, false, val);
            if is_timer && self.fast_forward {
                *self.idle_timer_reads = self.idle_timer_reads.saturating_add(1);
                if *self.idle_timer_reads >= 32 {
                    self.clock.advance(50_000);
                    self.soc.tick();
                }
            }
            let poll = self.soc.take_poll();
            if self.fast_forward
                && let Some(done) = poll
            {
                self.wait(done);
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
                    Width::B4 => ram[off..off + 4].copy_from_slice(&value.to_le_bytes()),
                    Width::B8 => unreachable!("ARMv6 Env::write_phys is 32-bit"),
                }
                return;
            }
        }
        self.catch_up();
        let access = MemAccess {
            write: true,
            fetch: false,
        };
        if let Some(hit) = self.soc.memory(addr, access) {
            self.observable = true;
            if hit.kind == HitKind::Register {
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

    fn clock_now_ns(&self) -> u64 {
        self.clock.now()
    }

    fn poll_timer(&mut self) {
        self.catch_up();
        if self.fast_forward {
            *self.idle_timer_reads = self.idle_timer_reads.saturating_add(1);
            if *self.idle_timer_reads >= 32 {
                self.clock.advance(50_000);
                self.soc.tick();
            }
        }
    }

    fn irq_pending(&mut self) -> bool {
        self.soc.irq_pending()
    }

    fn fiq_pending(&mut self) -> bool {
        self.soc.fiq_pending()
    }

    #[inline]
    fn begin(&mut self, pc: u32) {
        self.pc = pc;
        if let Some(recent) = &mut self.recent {
            recent.push(Pc::Flat(u64::from(pc)));
        }
    }

    #[inline]
    fn retired(&mut self) {
        self.retired += 1;
    }

    #[inline]
    fn paused(&self) -> bool {
        self.observable
    }

    fn on_wfi(&mut self) {
        if self.fast_forward {
            self.catch_up();
            let now = self.clock.now();
            if let Some(next) = self.soc.next_event_ns()
                && next > now
            {
                self.clock.advance(next - now);
            }
        }
    }

    fn skip_rounds(&mut self, rounds: u32, instructions: u32) -> u32 {
        if !self.fast_forward {
            return 0;
        }
        self.catch_up();
        let round_ns = u64::from(instructions) * self.instruction_ns;
        let now = self.clock.now();
        let rounds = self.soc.next_event_ns().map_or(rounds, |at| {
            // The running instruction still has to end.
            let room = at.saturating_sub(now + self.instruction_ns) / round_ns;
            u32::try_from(room).map_or(rounds, |room| room.min(rounds))
        });
        self.clock.advance(u64::from(rounds) * round_ns);
        rounds
    }

    fn global_exclusive_monitor(&self) -> bool {
        self.soc.global_exclusive_monitor()
    }

    fn cp15_unmodelled(&mut self, crn: u8, opc1: u8, crm: u8, opc2: u8, write: bool, val: u32) {
        self.catch_up();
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

    fn burst(&mut self, limit: u64, recent: &mut Recent) -> Result<(), StopReason> {
        // The next multiple is the step that ticks the devices.
        let until = limit.min(self.instructions.next_multiple_of(self.quantum));
        if self.cpu.halted {
            // Someone else runs the clock. Sleep until the devices need a look,
            // which is a step.
            if !self.fast_forward
                && self.clock.now() < self.next_look_ns
                && !self.soc.irq_pending()
                && !self.soc.fiq_pending()
            {
                self.instructions = self.instructions.max(limit);
            }
            return Ok(());
        }
        if self.instructions >= until {
            return Ok(());
        }
        self.run(until, Some(recent))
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
        let Ok(addr) = u32::try_from(addr) else {
            return 0;
        };
        self.soc.peek(addr, buf)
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
