//! The processor and everything it can reach, with every access that
//! reaches a device, or nothing, written to the access log.

use std::io;

use femu_bus::{Clock, Device, Hit, Width};
use femu_core::{AccessEvent, Coverage, Pc, Runnable, StopReason, Trace};
use femu_x86::{Cpu, DecodeCache, Env, Outcome, Segment, Trap, seg};

use crate::car::{self, CacheAsRam};
use crate::lapic::{ICR, LocalApic};
use crate::msr::{MsrBank, MsrWrite};
use crate::{
    Access, Chipset, CpuModel, CpuTopology, CpuVendor, NANOSECONDS_PER_INSTRUCTION,
    NANOSECONDS_PER_IO,
};

/// Devices catch up with the clock, and interrupts are looked for, once per
/// this many instructions.
const QUANTUM: u64 = 64;
const IA32_APIC_BASE: u32 = 0x1b;
const IA32_BIOS_UPDT_TRIG: u32 = 0x79;
const IA32_BIOS_SIGN_ID: u32 = 0x8b;
/// AMD's microcode patch loader (MSR C001_0020).
const AMD_PATCH_LOADER: u32 = 0xc001_0020;
const AMD_SMM_BASE: u32 = 0xc001_0111;

fn suffix(width: Width) -> char {
    match width {
        Width::B1 => 'b',
        Width::B2 => 'w',
        Width::B4 => 'l',
        Width::B8 => 'q',
    }
}

#[derive(Clone, Copy)]
enum Space {
    Memory,
    Io,
}

/// Why a machine cannot go on.
#[derive(Debug)]
pub enum Stop {
    /// HLT with interrupts disabled: nothing can wake the processor.
    Halted,
    Trap(Trap),
    /// The processor fetched code from an address nothing decodes.
    FetchedUnmapped(u64),
    Trace(io::Error),
}

pub struct Machine<C: Chipset> {
    /// The boot processor first.
    pub cpus: Vec<Cpu>,
    /// Processors that were reset by INIT and wait for a start-up command.
    waiting: Vec<bool>,
    /// Processors with a system management interrupt to take.
    smi: Vec<bool>,
    /// The state RESET# and INIT leave a processor in, with the model's
    /// signature, vendor, SMM format and XSAVE layout.
    reset_state: Cpu,
    /// Initial `CS.base` for cores released at the reset vector (default `0xffff_0000`,
    /// overridden on AMD PSP platforms where the reset image is loaded in RAM).
    reset_cs_base: u64,
    decode_cache: DecodeCache,
    pub system: System<C>,
}

/// Per-core state outside the instruction interpreter.
struct CoreState {
    topology: CpuTopology,
    lapic: LocalApic,
    cr0: u64,
    cache: CacheAsRam,
    /// Revision of the microcode update loaded on this core; zero for none.
    microcode_revision: u64,
    /// A parked AP can be back in wait-for-SIPI after firmware ran on it.
    /// Like the routing MSRs, this survives an INIT IPI.
    started: bool,
    tsc_offset: u64,
}

impl CoreState {
    fn new(topology: CpuTopology, clock: Clock, amd: bool) -> Self {
        Self {
            lapic: LocalApic::new(topology.apic_id, clock, amd),
            topology,
            // Caches are off after reset.
            cr0: 0x6000_0010,
            cache: CacheAsRam::default(),
            microcode_revision: 0,
            started: false,
            tsc_offset: 0,
        }
    }
}

/// Everything outside the processor core.
pub struct System<C: Chipset> {
    pub chipset: C,
    /// Per-core state (local APIC, CR0, CAR, microcode revision).
    cores: Vec<CoreState>,
    /// The processor whose instruction is being executed.
    current: usize,
    /// Whether the current processor is in system management mode.
    smm: bool,
    cpuid: fn(u32, u32, CpuTopology) -> [u32; 4],
    vendor: CpuVendor,
    msrs: MsrBank,
    tsc_mhz: u64,
    clock: Clock,
    pub trace: Trace,
    /// Instructions executed, counting the time spent halted as if it had
    /// been spent executing.
    pub instructions: u64,
    fast_forward: bool,
    idle_time_reads: u32,
    fetched_unmapped: Option<u64>,
    trace_error: Option<io::Error>,
}

impl<C: Chipset> Machine<C> {
    /// `clock` is the one the chipset's devices were built with.
    pub fn new(chipset: C, model: CpuModel, clock: Clock, trace: Trace) -> Self {
        if !model.topology.is_empty() {
            assert_eq!(
                model.topology.len(),
                model.cores,
                "CpuModel::topology length must match CpuModel::cores"
            );
        }
        let mismatches = model.cpuid_mismatches();
        assert!(
            mismatches.is_empty(),
            "CPUID disagrees with the interpreter or itself: {mismatches:?}"
        );
        let topologies = model.topologies();
        let core_sockets: Vec<u8> = topologies.iter().map(|t| t.socket).collect();
        let mut msrs = MsrBank::new_with_sockets(&model.msrs, &core_sockets);
        // Only the boot processor has the BSP flag (bit 8) in IA32_APIC_BASE.
        if let Some(apic_base) = msrs.read(0, IA32_APIC_BASE) {
            msrs.set_raw(0, IA32_APIC_BASE, apic_base | (1 << 8));
            for core in 1..model.cores {
                msrs.set_raw(core, IA32_APIC_BASE, apic_base & !(1 << 8));
            }
        }
        let is_amd = model.vendor == CpuVendor::Amd;
        let mut reset_state = Cpu::reset(model.signature);
        reset_state.smm_format = model.smm_format;
        reset_state.vendor = model.vendor;
        let boot = model.topologies()[0];
        reset_state.xsave = femu_x86::isa::XsaveLayout::from_cpuid(|leaf, subleaf| {
            (model.cpuid)(leaf, subleaf, boot)
        });
        let cpus = vec![reset_state.clone(); model.cores];
        Self {
            cpus,
            // Only the boot processor runs from the reset vector.
            waiting: (0..model.cores).map(|index| index != 0).collect(),
            smi: vec![false; model.cores],
            reset_state,
            reset_cs_base: 0xffff_0000,
            decode_cache: DecodeCache::new(),
            system: System {
                chipset,
                cores: topologies
                    .into_iter()
                    .map(|topo| CoreState::new(topo, clock.clone(), is_amd))
                    .collect(),
                current: 0,
                smm: false,
                cpuid: model.cpuid,
                vendor: model.vendor,
                msrs,
                tsc_mhz: model.tsc_mhz,
                clock,
                trace,
                instructions: 0,
                fast_forward: false,
                idle_time_reads: 0,
                fetched_unmapped: None,
                trace_error: None,
            },
        }
    }

    /// Enables or disables spin-wait and halt clock fast-forwarding.
    ///
    /// When enabled, repeated `rdtsc` polls without device writes and
    /// interruptible `HLT` states advance the virtual clock toward
    /// [`Chipset::next_event_ns`] (or in up to 1 ms steps) so multi-second
    /// firmware timeouts finish in milliseconds of wall time.
    pub fn set_fast_forward(&mut self, enabled: bool) {
        self.system.fast_forward = enabled;
        self.system.idle_time_reads = 0;
    }

    /// Runs one instruction on every running processor, advances the shared
    /// clock, and delivers interrupts to any processor that has one pending.
    pub fn step(&mut self) -> Result<(), Stop> {
        let all_halted = self
            .cpus
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.waiting[*i])
            .all(|(_, cpu)| cpu.halted);
        if all_halted || self.system.instructions.is_multiple_of(QUANTUM) {
            self.system.chipset.tick();
            self.drain_chipset_events();
            for core in &mut self.system.cores {
                core.lapic.tick();
            }
        }

        let mut any_retired = false;
        let mut any_interruptible_halt = false;
        for index in 0..self.cpus.len() {
            if self.waiting[index] {
                continue;
            }
            match self.step_cpu(index)? {
                Outcome::Retired => any_retired = true,
                Outcome::Halted if self.cpus[index].interruptible() => {
                    any_interruptible_halt = true;
                }
                Outcome::Halted => {}
            }
        }

        if let Some(kind) = self.system.chipset.take_reset() {
            self.drain_chipset_events();
            self.reset(kind);
            return Ok(());
        }

        let elapsed = if any_retired {
            1
        } else if any_interruptible_halt {
            if self.system.fast_forward {
                let now = self.system.clock.now();
                if let Some(next) = self.system.next_event_ns()
                    && next > now
                {
                    self.system.instructions += QUANTUM;
                    self.system.clock.advance(next - now);
                    return Ok(());
                }
            }
            QUANTUM
        } else {
            return Err(Stop::Halted);
        };
        self.system.instructions += elapsed;
        self.system
            .clock
            .advance(elapsed * NANOSECONDS_PER_INSTRUCTION);
        Ok(())
    }

    /// Sets the reset vector `CS.base` used for the BSP and any AP released
    /// from reset by the platform (e.g. AMD PSP RAM reset vector).
    ///
    /// Assumption: on Phoenix, APs released via `SMU::THREAD_ENABLE` start at
    /// the same PSP-loaded RAM reset view (`reset_cs_base`) as the BSP.
    pub fn set_reset_cs_base(&mut self, base: u64) {
        self.reset_cs_base = base;
        self.cpus[0].seg[seg::CS].base = base;
    }

    fn drain_chipset_events(&mut self) {
        for event in self.system.chipset.take_trace_events() {
            let _ = self.system.trace.firmware_event(format_args!("{event}"));
        }
        let mut released = Vec::new();
        self.system.chipset.drain_released_cores(&mut released);
        for target in released {
            if target > 0 && target < self.cpus.len() && self.waiting[target] {
                self.cpus[target] = self.reset_state.clone();
                self.cpus[target].seg[seg::CS].base = self.reset_cs_base;
                self.waiting[target] = false;
                self.system.cores[target].started = true;
                let apic_id = self.system.cores[target].topology.apic_id;
                self.system.log(format_args!(
                    "AP {target} (apic={apic_id:#x}) released at reset vector CS.base={:#010x}",
                    self.reset_cs_base
                ));
            }
        }
    }

    fn reset(&mut self, kind: crate::ResetKind) {
        if kind == crate::ResetKind::Platform {
            self.system.chipset.warm_reset();
        }
        for (index, cpu) in self.cpus.iter_mut().enumerate() {
            *cpu = self.reset_state.clone();
            if index == 0 {
                cpu.seg[seg::CS].base = self.reset_cs_base;
            }
            self.waiting[index] = index != 0;
            self.smi[index] = false;
            let topology = self.system.cores[index].topology;
            self.system.cores[index] = CoreState::new(
                topology,
                self.system.clock.clone(),
                self.system.vendor == CpuVendor::Amd,
            );
        }
        self.system.smm = false;
    }

    fn step_cpu(&mut self, index: usize) -> Result<Outcome, Stop> {
        let (cpu, system) = (&mut self.cpus[index], &mut self.system);
        system.current = index;
        system.smm = cpu.smm;
        system.trace.cpu = index;
        system.trace.at = Pc::Segmented(cpu.seg[seg::CS].selector, cpu.ip);
        if self.smi[index] && !cpu.smm {
            self.smi[index] = false;
            system.smm = true;
            system.log(format_args!("SMI"));
            cpu.enter_smm(system);
            system.trace.at = Pc::Segmented(cpu.seg[seg::CS].selector, cpu.ip);
        }
        if cpu.interruptible() {
            let apic_id = system.cores[index].topology.apic_id;
            let vector = system.cores[index].lapic.next_vector().or_else(|| {
                system.chipset.interrupt_pending_for(apic_id).then(|| {
                    let vec = system.chipset.acknowledge_interrupt_for(apic_id);
                    system.cores[index].lapic.mark_in_service(vec);
                    vec
                })
            });
            if let Some(vector) = vector {
                system.idle_time_reads = 0;
                system.log(format_args!("INT {vector:02x}"));
                cpu.interrupt(system, vector).map_err(Stop::Trap)?;
                system.trace.at = Pc::Segmented(cpu.seg[seg::CS].selector, cpu.ip);
            }
        }
        let is_amd_smm = cpu.smm_format == femu_x86::SmmFormat::Amd64;
        let prev_smbase = cpu.smbase;
        let prev_msr_smbase = if is_amd_smm {
            system.msrs.read(index, AMD_SMM_BASE)
        } else {
            None
        };
        let outcome = cpu.step_cached(system, &mut self.decode_cache);
        if is_amd_smm {
            if cpu.smbase != prev_smbase {
                system.msrs.set_raw(index, AMD_SMM_BASE, cpu.smbase);
            } else if let Some(msr_val) = system.msrs.read(index, AMD_SMM_BASE)
                && Some(msr_val) != prev_msr_smbase
            {
                cpu.smbase = msr_val & 0xffff_ffff;
            }
        }
        // Checked first: what was fetched there is not an instruction, so
        // whatever the processor made of it means nothing.
        if let Some(addr) = system.fetched_unmapped.take() {
            return Err(Stop::FetchedUnmapped(addr));
        }
        if let Some(error) = system.trace_error.take() {
            return Err(Stop::Trace(error));
        }
        let outcome = match outcome {
            Ok(outcome) => outcome,
            // Protected-mode kernels also need to handle demand paging and
            // exception-table fixups. Keep the pre-paging firmware stop policy.
            Err(Trap::Fault(fault)) if cpu.long_mode() || cpu.paging() => {
                system.log(format_args!("FAULT {fault:?}"));
                cpu.deliver(system, fault)
                    .map_err(|_| Stop::Trap(Trap::Fault(fault)))?;
                Outcome::Retired
            }
            Err(trap) => return Err(Stop::Trap(trap)),
        };
        if system.chipset.take_smi() {
            self.smi.fill(true);
        }
        if let Some(vector) = system.cores[index].lapic.take_eoi() {
            system.chipset.eoi(vector);
        }
        if let Some((command, destination)) = system.cores[index].lapic.take_command() {
            self.interprocessor_interrupt(index, command, destination);
        }
        Ok(outcome)
    }

    /// Carries out an interrupt command. INIT puts a processor back into its
    /// reset state, waiting; a start-up command then starts it in real mode
    /// at the page the vector names. Other delivery modes are logged only.
    fn interprocessor_interrupt(
        &mut self,
        from: usize,
        command: femu_bus::Reg<u32, ICR::Register>,
        destination: u32,
    ) {
        use ICR::DELIVERY_MODE::Value as Mode;
        use ICR::SHORTHAND::Value as Shorthand;

        let vector = command.read(ICR::VECTOR);
        let mode = command.read_as_enum(ICR::DELIVERY_MODE);
        let shorthand = command.read_as_enum(ICR::SHORTHAND);
        // An INIT that de-asserts a level only resynchronises arbitration.
        let deassert = !command.is_set(ICR::ASSERT) && command.is_set(ICR::LEVEL_TRIGGERED);
        for target in 0..self.cpus.len() {
            let addressed = match shorthand {
                Some(Shorthand::ToSelf) => target == from,
                Some(Shorthand::All) => true,
                Some(Shorthand::AllButSelf) => target != from,
                _ => self.system.cores[target].topology.apic_id == destination,
            };
            if !addressed {
                continue;
            }
            match mode {
                Some(Mode::Fixed | Mode::LowestPriority) => {
                    self.system.cores[target].lapic.raise(vector as u8);
                }
                Some(Mode::Init) if !deassert => {
                    // INIT keeps SMBASE and SMM format.
                    let smbase = self.cpus[target].smbase;
                    self.cpus[target] = self.reset_state.clone();
                    self.cpus[target].smbase = smbase;
                    self.system.cores[target].cr0 = 0x6000_0010;
                    self.waiting[target] = true;
                }
                Some(Mode::Smi) => self.smi[target] = true,
                Some(Mode::StartUp) if self.waiting[target] => {
                    let cpu = &mut self.cpus[target];
                    cpu.seg[seg::CS] = Segment {
                        selector: (vector << 8) as u16,
                        base: u64::from(vector) << 12,
                        ..cpu.seg[seg::CS]
                    };
                    cpu.ip = 0;
                    self.waiting[target] = false;
                    self.system.cores[target].started = true;
                }
                _ => {}
            }
        }
        let what = format_args!("IPI {:08x} to {destination:02x}", command.get());
        self.system.log(what);
    }

    /// The next instruction as text.
    pub fn disassemble(&mut self) -> String {
        self.system.current = 0;
        self.system.smm = self.cpus[0].smm;
        self.cpus[0].disassemble(&mut self.system)
    }
}

impl<C: Chipset> System<C> {
    /// The earliest scheduled event of the chipset and the local APIC
    /// timers, for clock fast-forwarding.
    fn clock_ticks(&self) -> u64 {
        (u128::from(self.clock.now()) * u128::from(self.tsc_mhz) / 1000) as u64
    }

    fn tsc(&self) -> u64 {
        self.clock_ticks()
            .wrapping_add(self.cores[self.current].tsc_offset)
    }

    fn next_event_ns(&self) -> Option<u64> {
        let timers = self
            .cores
            .iter()
            .filter_map(|core| core.lapic.next_event_ns());
        self.chipset.next_event_ns().into_iter().chain(timers).min()
    }

    fn log(&mut self, what: std::fmt::Arguments<'_>) {
        if let Err(error) = self.trace.event(what) {
            self.trace_error.get_or_insert(error);
        }
    }

    /// Re-evaluates cache-as-RAM after CR0 or a range register changed.
    fn update_cache(&mut self) {
        let current = self.current;
        let msrs = &self.msrs;
        let core = &mut self.cores[current];
        if core
            .cache
            .update(core.cr0, |index| msrs.read(current, index).unwrap_or(0))
        {
            let spans: Vec<_> = self.cores[current].cache.spans().collect();
            match spans.as_slice() {
                [] => self.log(format_args!("CAR off")),
                spans => {
                    for (first, last) in spans {
                        self.log(format_args!("CAR {first:08x}..={last:08x}"));
                    }
                }
            }
        }
    }

    /// An access to memory the cache holds because the bus cannot.
    fn cached(&mut self, addr: u64, width: Width, write: Option<u64>) -> u64 {
        let chipset = &mut self.chipset;
        let cache = &mut self.cores[self.current].cache;
        let access = Access {
            write: false,
            fetch: false,
            smm: self.smm,
        };
        let mut value = write.unwrap_or(0);
        for i in 0..width.bytes() {
            // Bytes the bus does not supply stay all ones.
            let backing = |base: u64, page: &mut [u8]| {
                chipset.peek(base, access, page);
            };
            match write {
                Some(written) => {
                    cache.write(addr + i, (written >> (8 * i)) as u8, backing);
                }
                None => value |= u64::from(cache.read(addr + i, backing)) << (8 * i),
            }
        }
        value & width.mask()
    }

    /// One read (`write` is `None`) or write. An access nothing decodes
    /// reads all ones, as an undriven bus does.
    fn access(&mut self, space: Space, addr: u64, width: Width, write: Option<u64>) -> u64 {
        // The local APIC is part of the processor: IA32_APIC_BASE places and
        // enables its page, ahead of anything the chipset decodes.
        let apic_base = self.msrs.read(self.current, IA32_APIC_BASE).unwrap_or(0);
        let apic_page = (apic_base & 1 << 11 != 0)
            .then(|| addr.checked_sub(apic_base & 0xf_ffff_f000))
            .flatten()
            .filter(|offset| *offset < LocalApic::LEN);
        let cache_covers =
            matches!(space, Space::Memory) && self.cores[self.current].cache.holds(addr);
        let mut hit = match (space, apic_page) {
            (Space::Memory, Some(offset)) => {
                let apic = &mut self.cores[self.current].lapic;
                Some(Hit::new(apic, offset, "lapic"))
            }
            (Space::Memory, None) => self.chipset.memory(
                addr,
                Access {
                    write: write.is_some(),
                    fetch: false,
                    smm: self.smm,
                },
            ),
            (Space::Io, _) => self.chipset.port(addr as u16, width),
        };
        let written_back = hit.as_ref().is_some_and(|hit| !hit.rom);
        if cache_covers && !written_back {
            return self.cached(addr, width, write);
        }
        let (name, digits) = match space {
            Space::Memory => ("MEM", 8),
            Space::Io => ("IO ", 4),
        };
        let value = match &mut hit {
            Some(hit) => {
                let value = match write {
                    Some(value) => {
                        hit.device.write(hit.offset, width, value & width.mask());
                        value
                    }
                    None => hit.device.read(hit.offset, width),
                };
                if hit.quiet {
                    return value & width.mask();
                }
                if write.is_some() {
                    self.idle_time_reads = 0;
                }
                value
            }
            None => write.unwrap_or(width.mask()),
        } & width.mask();
        if let Some(audit) = &mut self.trace.audit {
            let (target, offset, coverage) = match &hit {
                Some(h) => (
                    h.label.as_ref(),
                    h.offset,
                    if h.device.storage_only(h.offset) {
                        Coverage::StorageOnly
                    } else {
                        Coverage::Decoded
                    },
                ),
                None => (name.trim(), addr, Coverage::Unmapped),
            };
            audit.record(AccessEvent {
                target,
                offset,
                width,
                write: write.is_some(),
                value,
                coverage,
            });
        }
        if !self.trace.text_enabled() {
            self.trace.events += 1;
            return value;
        }
        let target = match hit {
            Some(hit) => match hit.device.name(hit.offset) {
                Some(register) => format!("{} {register}", hit.label),
                None => format!("{} +{:x}", hit.label, hit.offset),
            },
            None => "(unmapped)".to_owned(),
        };
        let (op, arrow) = if write.is_some() {
            ("write", "<=")
        } else {
            ("read", "=>")
        };
        let op = format!("{op}{}", suffix(width));
        let value_digits = width.bytes() as usize * 2;
        self.log(format_args!(
            "{name} {op:6} {addr:0digits$x} {arrow} {value:0value_digits$x}  {target}"
        ));
        value
    }
}

impl<C: Chipset> Env for System<C> {
    fn mem_read(&mut self, addr: u64, width: Width) -> u64 {
        self.access(Space::Memory, addr, width, None)
    }

    fn mem_write(&mut self, addr: u64, width: Width, value: u64) {
        self.access(Space::Memory, addr, width, Some(value));
    }

    fn fetch(&mut self, addr: u64, buf: &mut [u8]) {
        let access = Access {
            write: false,
            fetch: true,
            smm: self.smm,
        };
        let mut done = 0;
        while done < buf.len() {
            let got = self
                .chipset
                .peek(addr + done as u64, access, &mut buf[done..]);
            if got == 0 {
                break;
            }
            done += got;
        }
        if done == 0 {
            self.fetched_unmapped = Some(addr);
        }
        buf[done..].fill(0xff);
    }

    fn io_read(&mut self, port: u16, width: Width) -> u64 {
        self.clock.advance(NANOSECONDS_PER_IO);
        self.access(Space::Io, port.into(), width, None)
    }

    fn io_write(&mut self, port: u16, width: Width, value: u64) {
        self.clock.advance(NANOSECONDS_PER_IO);
        self.access(Space::Io, port.into(), width, Some(value));
    }

    fn cpuid(&mut self, leaf: u32, subleaf: u32) -> [u32; 4] {
        let topology = self.cores[self.current].topology;
        let mut regs = (self.cpuid)(leaf, subleaf, topology);
        if leaf == 1 {
            if self.vendor == CpuVendor::Intel {
                // Intel CPUID leaf 1 loads the microcode revision into bits 63:32
                // of IA32_BIOS_SIGN_ID (which software zeroes first). AMD's
                // PATCH_LEVEL holds the patch ID in bits 31:0 and CPUID leaves it alone.
                let rev = self.cores[self.current].microcode_revision;
                self.msrs
                    .set_raw(self.current, IA32_BIOS_SIGN_ID, rev << 32);
            }
            // Initial APIC ID is owned by System (matching CoreState::new(topology)).
            regs[1] = (regs[1] & 0x00ff_ffff) | ((topology.apic_id & 0xff) << 24);
        }
        if (leaf == 0xb || leaf == 0x8000_0026) && regs[1] != 0 {
            // Extended topology reports the processor's own x2APIC ID.
            regs[3] = topology.apic_id;
        }
        let [a, b, c, d] = regs;
        self.log(format_args!(
            "CPUID {leaf:08x}.{subleaf:x} => {a:08x} {b:08x} {c:08x} {d:08x}"
        ));
        regs
    }

    fn rdmsr(&mut self, index: u32) -> Option<u64> {
        if (0x800..=0x83f).contains(&index) {
            let apic_base = self.msrs.read(self.current, 0x1b).unwrap_or(0);
            // x2APIC MSRs require IA32_APIC_BASE.EN (bit 11) and EXTD (bit 10).
            if (apic_base & 0xc00) != 0xc00 {
                return None;
            }
            let lapic = &mut self.cores[self.current].lapic;
            let value = match index {
                0x802 => u64::from(lapic.x2apic_id()),
                0x830 => lapic.read_x2apic_icr(),
                _ => lapic.read(u64::from(index - 0x800) << 4, Width::B4),
            };
            self.log(format_args!(
                "MSR read   {index:08x} => {value:016x}  (x2apic)"
            ));
            return Some(value);
        }
        // A register the model does not know reads as zero and is flagged,
        // rather than faulting: firmware written for this processor only
        // touches registers that exist, so the gap is ours.
        let (value, note) = match self.msrs.read(self.current, index) {
            _ if index == 0x10 => (self.tsc(), ""),
            Some(value) => (value, ""),
            None => {
                if let Some(audit) = &mut self.trace.audit {
                    audit.msr(self.current, index, false, 0, Coverage::Unmodelled);
                }
                (0, "  (unmodelled)")
            }
        };
        self.log(format_args!("MSR read   {index:08x} => {value:016x}{note}"));
        Some(value)
    }

    fn wrmsr(&mut self, index: u32, value: u64) -> Option<()> {
        if (0x800..=0x83f).contains(&index) {
            let apic_base = self.msrs.read(self.current, 0x1b).unwrap_or(0);
            if (apic_base & 0xc00) != 0xc00 {
                return None;
            }
            let lapic = &mut self.cores[self.current].lapic;
            match index {
                0x830 => lapic.write_x2apic_icr(value),
                _ => {
                    lapic.write(
                        u64::from(index - 0x800) << 4,
                        Width::B4,
                        value & 0xffff_ffff,
                    );
                }
            }
            if let Some(audit) = &mut self.trace.audit {
                audit.msr(self.current, index, true, value, Coverage::Decoded);
            }
            self.log(format_args!(
                "MSR write  {index:08x} <= {value:016x}  (x2apic)"
            ));
            self.idle_time_reads = 0;
            return Some(());
        }
        let result = if index == 0x10 {
            // IA32_TIME_STAMP_COUNTER changes this core's epoch, not device time.
            self.cores[self.current].tsc_offset = value.wrapping_sub(self.clock_ticks());
            MsrWrite::Written
        } else {
            self.msrs.write(self.current, index, value)
        };
        let (coverage, note) = match result {
            MsrWrite::Written => (Coverage::Decoded, ""),
            MsrWrite::Locked => (Coverage::Locked, "  (locked)"),
            MsrWrite::ReadOnly => (Coverage::ReadOnly, "  (read-only)"),
            MsrWrite::Unmodelled => (Coverage::Unmodelled, "  (unmodelled)"),
        };
        if let Some(audit) = &mut self.trace.audit {
            let status = match index {
                AMD_PATCH_LOADER | IA32_BIOS_UPDT_TRIG => Coverage::AssumedSuccess,
                0x250 | 0x258..=0x259 | 0x268..=0x26f if coverage == Coverage::Decoded => {
                    Coverage::StorageOnly
                }
                _ => coverage,
            };
            audit.msr(self.current, index, true, value, status);
        }
        self.log(format_args!("MSR write  {index:08x} <= {value:016x}{note}"));
        if car::is_range_register(index) {
            self.update_cache();
        }
        if index == AMD_PATCH_LOADER {
            // The value is the patch's address; its header has the patch ID
            // at +4, which PATCH_LEVEL (8Bh) reports in bits 31:0. The patch
            // is not checked or applied.
            let revision = self.access(Space::Memory, value + 4, Width::B4, None);
            self.msrs.set_raw(self.current, IA32_BIOS_SIGN_ID, revision);
        }
        if index == IA32_BIOS_UPDT_TRIG && value >= 48 {
            // The value points at the update's data, 48 bytes into it; the
            // header has the revision. The update is not checked or applied.
            let revision = self.access(Space::Memory, value - 48 + 4, Width::B4, None);
            self.cores[self.current].microcode_revision = revision;
        }
        self.idle_time_reads = 0;
        self.chipset.msr_written(index, value);
        Some(())
    }

    fn rdtsc(&mut self) -> u64 {
        if !self.fast_forward {
            self.clock.advance(NANOSECONDS_PER_IO);
        } else {
            self.idle_time_reads = self.idle_time_reads.saturating_add(1);
            let max_step = match self.idle_time_reads {
                0..=15 => NANOSECONDS_PER_IO,
                16..=31 => 10_000,
                32..=63 => 100_000,
                _ => 1_000_000,
            };
            let now = self.clock.now();
            match self.next_event_ns() {
                Some(next) if next <= now => {
                    self.chipset.tick();
                    self.clock.advance(NANOSECONDS_PER_IO);
                }
                Some(next) => {
                    let step = (next - now).min(max_step);
                    self.clock.advance(step);
                    if step > NANOSECONDS_PER_IO {
                        self.chipset.tick();
                    }
                }
                None => {
                    self.clock.advance(max_step);
                    if max_step > NANOSECONDS_PER_IO {
                        self.chipset.tick();
                    }
                }
            }
        }
        self.tsc()
    }

    fn cr0_written(&mut self, cr0: u64) {
        self.cores[self.current].cr0 = cr0;
        self.update_cache();
    }

    fn cache_invalidated(&mut self) {
        if self.cores[self.current].cache.invalidate() {
            self.log(format_args!("CAR invalidated"));
        }
    }
}

impl From<Stop> for StopReason {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Halted => Self::Halted,
            Stop::Trap(Trap::Fault(fault)) => Self::Fault(format!("{fault:?}")),
            Stop::Trap(Trap::Unimplemented(what)) => Self::Unimplemented(what),
            Stop::FetchedUnmapped(addr) => Self::FetchedUnmapped(addr),
            Stop::Trace(err) => Self::Trace(err),
        }
    }
}

impl<C: Chipset> Runnable for Machine<C> {
    fn step(&mut self) -> Result<(), StopReason> {
        Machine::step(self).map_err(StopReason::from)
    }

    fn pc(&self) -> Pc {
        Pc::Segmented(self.cpus[0].seg[seg::CS].selector, self.cpus[0].ip)
    }

    fn disassemble(&mut self) -> String {
        Machine::disassemble(self)
    }

    fn instructions(&self) -> u64 {
        self.system.instructions
    }

    fn trace(&self) -> &Trace {
        &self.system.trace
    }

    fn trace_mut(&mut self) -> &mut Trace {
        &mut self.system.trace
    }

    fn peek_memory(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        self.system.chipset.peek(
            addr,
            Access {
                write: false,
                fetch: false,
                smm: false,
            },
            buf,
        )
    }

    fn report_gaps(&mut self) {
        if let Some(audit) = &mut self.system.trace.audit {
            self.system.chipset.report_gaps(audit);
            if self.system.vendor != CpuVendor::Amd {
                return;
            }
            // AMD C-state reads terminate at the CPU, before a peripheral
            // can respond. Check the programmed port on each core against
            // the chipset's current decode without issuing an I/O read.
            let msrs = &self.system.msrs;
            for cpu in 0..self.cpus.len() {
                if let Some(base) = msrs.read(cpu, 0xc001_0073).filter(|&v| v != 0)
                    && let Some(hit) = self.system.chipset.port(base as u16, Width::B1)
                {
                    let gap = format!(
                        "FirmwareGap CStateBaseAddr {base:#x} overlaps {}",
                        hit.label
                    );
                    *audit.gaps.entry(gap).or_default() += 1;
                }
                // Compare only cores firmware has initialized, not APs
                // still held at reset. Ignore transient MTRR edit access.
                if cpu == 0
                    || !self.system.cores[cpu].started
                    || self.system.cores[cpu].topology.socket
                        != self.system.cores[0].topology.socket
                {
                    continue;
                }
                for (index, mask, name) in [
                    (0xc001_0010, 0x74_0000, "SYSCFG DRAM routing"),
                    (0xc001_001a, u64::MAX, "TOP_MEM"),
                    (0xc001_001d, u64::MAX, "TOP_MEM2"),
                    (0xc001_0058, u64::MAX, "MMIO_CFG_BASE"),
                ] {
                    if let (Some(bsp), Some(ap)) = (msrs.read(0, index), msrs.read(cpu, index))
                        && (bsp ^ ap) & mask != 0
                    {
                        let gap = format!(
                            "FirmwareGap cpu{cpu} {name} {ap:#x} differs from BSP {bsp:#x}"
                        );
                        *audit.gaps.entry(gap).or_default() += 1;
                    }
                }
            }
        }
    }

    fn dump_state(&self) {
        eprintln!("{}", self.cpus[0]);
        if self.cpus.len() > 1 {
            eprintln!("cpu1:\n{}", self.cpus[1]);
        }
    }
}

#[cfg(test)]
mod tests {
    use femu_bus::{Device, Line, Rom};

    use super::*;
    use crate::pic::Pic;
    use crate::pit::Pit;

    const CAR: u64 = 0xfef0_0000;
    const FLASH: u64 = 0xfffe_0000;

    /// Flash below 4 GiB, low RAM, and the timer on the interrupt
    /// controller: the least a PC can be.
    struct Minimal {
        flash: Rom,
        ram: femu_bus::Ram,
        pic: Pic,
        pit: Pit,
    }

    impl Minimal {
        /// The flash is decoded below 4 GiB and again below 1 MiB.
        fn flash_offset(addr: u64) -> Option<u64> {
            match addr {
                0xe_0000..0x10_0000 => Some(addr - 0xe_0000),
                FLASH..0x1_0000_0000 => Some(addr - FLASH),
                _ => None,
            }
        }
    }

    impl Chipset for Minimal {
        fn memory(&mut self, addr: u64, _access: Access) -> Option<Hit<'_>> {
            if let Some(offset) = Self::flash_offset(addr) {
                return Some(Hit::new(&mut self.flash, offset, "flash").rom());
            }
            (addr < 0x1_0000).then(|| Hit::new(&mut self.ram, addr, "ram").quiet())
        }

        fn port(&mut self, port: u16, _width: Width) -> Option<Hit<'_>> {
            let offset = u64::from(port & 3);
            match port {
                0x20..0x22 => Some(Hit::new(&mut self.pic.master, offset, "pic")),
                0x40..0x44 => Some(Hit::new(&mut self.pit, offset, "pit")),
                _ => None,
            }
        }

        fn peek(&mut self, addr: u64, _access: Access, buf: &mut [u8]) -> usize {
            let Some(offset) = Self::flash_offset(addr) else {
                return 0;
            };
            let bytes = &self.flash.bytes().expect("a ROM has bytes")[offset as usize..];
            let len = bytes.len().min(buf.len());
            buf[..len].copy_from_slice(&bytes[..len]);
            len
        }

        fn tick(&mut self) {
            self.pit.tick();
        }

        fn interrupt_pending(&mut self) -> bool {
            self.pic.pending()
        }

        fn acknowledge_interrupt(&mut self) -> u8 {
            self.pic.acknowledge()
        }
    }

    /// A machine whose flash holds each `(offset in segment F000h, bytes)`
    /// and starts executing at the first of them.
    fn machine_with_cores(code: &[(u16, &[u8])], cores: usize) -> Machine<Minimal> {
        let mut flash: Vec<u8> = (0..0x2_0000u32).map(|i| i as u8).collect();
        for (at, bytes) in code {
            let base = 0x1_0000 + usize::from(*at);
            flash[base..base + bytes.len()].copy_from_slice(bytes);
        }
        // A near jump from the reset vector at f000:fff0.
        let entry = code.first().map_or(0, |(at, _)| *at);
        flash[0x1_fff0] = 0xe9;
        flash[0x1_fff1..0x1_fff3].copy_from_slice(&entry.wrapping_sub(0xfff3).to_le_bytes());
        let (clock, irq0) = (Clock::new(), Line::new());
        let mut lines: [Line; 16] = std::array::from_fn(|_| Line::new());
        lines[0] = irq0.clone();
        let chipset = Minimal {
            flash: Rom::new(flash),
            ram: femu_bus::Ram::new(0x1_0000),
            pic: Pic::new(lines),
            pit: Pit::new(clock.clone(), irq0),
        };
        let mut msrs: Vec<_> = (0x200..0x210)
            .chain([0x2ff])
            .map(|index| crate::MsrSpec::rw(index, 0))
            .collect();
        msrs.push(crate::MsrSpec::rw(IA32_APIC_BASE, 0xfee0_0800));
        let model = CpuModel {
            vendor: CpuVendor::Intel,
            signature: 0x6e8,
            cpuid: |_, _, _| [0; 4],
            msrs,
            cores,
            topology: Vec::new(),
            tsc_mhz: 1000,
            smm_format: femu_x86::SmmFormat::Intel,
        };
        Machine::new(chipset, model, clock, Trace::new(Box::new(io::sink())))
    }

    fn machine(code: &[(u16, &[u8])]) -> Machine<Minimal> {
        machine_with_cores(code, 1)
    }

    #[test]
    fn resetting_the_tsc_does_not_rewind_devices_or_other_cores() {
        let mut system = machine_with_cores(&[], 2).system;
        system.clock.advance(500);
        system.wrmsr(0x10, 0).unwrap();
        assert_eq!(system.rdmsr(0x10), Some(0));
        assert_eq!(system.rdtsc(), NANOSECONDS_PER_IO);
        system.current = 1;
        assert_eq!(system.rdmsr(0x10), Some(500 + NANOSECONDS_PER_IO));
    }

    /// The sequence firmware uses: a write-back range, ranges on, cache on.
    fn enable(system: &mut System<Minimal>, base: u64, len: u64) {
        system.wrmsr(0x200, base | 6);
        system.wrmsr(0x201, !(len - 1) & 0xf_ffff_f000 | 1 << 11);
        system.wrmsr(0x2ff, 1 << 11);
        system.cr0_written(0x0000_0011);
    }

    #[test]
    fn a_write_back_range_over_nothing_holds_data() {
        let mut system = machine(&[]).system;
        system.mem_write(CAR, Width::B4, 0x1234_5678);
        assert_eq!(system.mem_read(CAR, Width::B4), 0xffff_ffff, "no cache yet");

        enable(&mut system, CAR, 0x8_0000);
        assert_eq!(system.mem_read(CAR + 0x10, Width::B4), 0xffff_ffff);
        system.mem_write(CAR + 0x7_fffc, Width::B4, 0x1234_5678);
        system.mem_write(CAR + 0xffe, Width::B4, 0xaabb_ccdd); // across two pages
        assert_eq!(system.mem_read(CAR + 0x7_fffc, Width::B4), 0x1234_5678);
        assert_eq!(system.mem_read(CAR + 0xffe, Width::B4), 0xaabb_ccdd);
        // One byte past the range is still open bus.
        system.mem_write(CAR + 0x8_0000, Width::B1, 0);
        assert_eq!(system.mem_read(CAR + 0x8_0000, Width::B1), 0xff);

        // Disabling the cache stops new fills but keeps the lines it holds.
        system.cr0_written(0x4000_0011);
        assert_eq!(system.mem_read(CAR + 0x7_fffc, Width::B4), 0x1234_5678);
        assert_eq!(system.mem_read(CAR + 0x1_0000, Width::B4), 0xffff_ffff);
        system.mem_write(CAR + 0x1_0000, Width::B4, 0);
        assert_eq!(system.mem_read(CAR + 0x1_0000, Width::B4), 0xffff_ffff);
        system.cr0_written(0x0000_0011);
        assert_eq!(system.mem_read(CAR + 0x7_fffc, Width::B4), 0x1234_5678);

        // INVD drops them.
        system.cache_invalidated();
        assert_eq!(system.mem_read(CAR + 0x7_fffc, Width::B4), 0xffff_ffff);
    }

    #[test]
    fn a_write_back_range_over_flash_reads_it_and_keeps_writes() {
        let mut system = machine(&[]).system;
        let top = 0xffff_e000;
        enable(&mut system, top, 0x1000);
        assert_eq!(system.mem_read(top + 0x123, Width::B1), 0x23);
        system.mem_write(top + 0x123, Width::B1, 0x99);
        assert_eq!(system.mem_read(top + 0x123, Width::B1), 0x99);
        assert_eq!(system.mem_read(top + 0x124, Width::B1), 0x24);
        // Flash outside the range is still read-only.
        system.mem_write(top - 0x1000, Width::B1, 0x99);
        assert_eq!(system.mem_read(top - 0x1000, Width::B1), 0x00);
    }

    #[test]
    fn real_ram_and_other_range_types_are_left_alone() {
        let mut system = machine(&[]).system;
        // Over RAM the cache is transparent: the write reaches the RAM.
        enable(&mut system, 0, 0x1_0000);
        system.mem_write(0x100, Width::B2, 0xbeef);
        assert_eq!(system.chipset.ram.read(0x100, Width::B2), 0xbeef);
        // A write-protect range holds nothing.
        enable(&mut system, CAR, 0x8_0000);
        system.wrmsr(0x200, CAR | 5);
        system.mem_write(CAR, Width::B1, 0x12);
        assert_eq!(system.mem_read(CAR, Width::B1), 0xff);
    }

    /// The timer interrupt, end to end: the 8254 raises IRQ0, the 8259
    /// requests the processor, HLT wakes and the handler runs.
    #[test]
    fn the_timer_interrupt_wakes_a_halted_processor() {
        #[rustfmt::skip]
        let code = [
            0x31, 0xc0, 0x8e, 0xd0, 0x8e, 0xd8,       // xor ax,ax; mov ss,ax; mov ds,ax
            0xbc, 0x00, 0x80,                         // mov sp,8000h
            0xc7, 0x06, 0x20, 0x00, 0x40, 0x01,       // mov word [20h],0140h   (vector 8)
            0x8c, 0x0e, 0x22, 0x00,                   // mov [22h],cs
            0xb0, 0x11, 0xe6, 0x20,                   // ICW1
            0xb0, 0x08, 0xe6, 0x21,                   // ICW2: vectors from 08h
            0xb0, 0x04, 0xe6, 0x21,                   // ICW3
            0xb0, 0x01, 0xe6, 0x21,                   // ICW4
            0xb0, 0xfe, 0xe6, 0x21,                   // unmask IRQ0 only
            0xb0, 0x34, 0xe6, 0x43,                   // counter 0, rate generator
            0xb0, 0xa9, 0xe6, 0x40, 0xb0, 0x04, 0xe6, 0x40, // 1193 counts: 1 ms
            0xfb,                                     // sti
            0xf4,                                     // hlt
            0xfa, 0xf4,                               // cli; hlt
        ];
        // The handler: count in BX, end of interrupt, return.
        let handler = [0x43, 0xb0, 0x20, 0xe6, 0x20, 0xcf];
        let mut machine = machine(&[(0x100, &code), (0x140, &handler)]);

        let stop = loop {
            if let Err(stop) = machine.step() {
                break stop;
            }
            assert!(machine.system.instructions < 1_000_000, "never interrupted");
        };
        assert!(matches!(stop, Stop::Halted), "{stop:?}");
        assert_eq!(machine.cpus[0].gpr[femu_x86::gpr::BX] & 0xffff, 1);
        // One millisecond of machine time went by before the interrupt.
        let elapsed = machine.system.clock.now();
        assert!((1_000_000..1_100_000).contains(&elapsed), "{elapsed} ns");
    }

    #[test]
    fn ap_gets_per_core_msrs_and_wakes_on_fixed_ipi() {
        // Minimal chipset peek() only fetches from flash; also allow RAM fetch
        // by starting the AP at page 0xfe (physical 0xfe000, inside flash).
        // AP entry at f000:e000 (physical 0xfe000, SIPI vector 0xfe):
        //   xor ax, ax; mov ss, ax; mov ds, ax; mov sp, 0x7000
        //   mov word [0x100], 0xe040; mov [0x102], cs   ; IVT vector 0x40
        //   mov byte [0x500], 1                         ; ready flag
        //   sti; hlt
        //   cli; hlt
        #[rustfmt::skip]
        let ap_code = [
            0x31, 0xc0, 0x8e, 0xd0, 0x8e, 0xd8, // xor ax,ax; mov ss,ax; mov ds,ax
            0xbc, 0x00, 0x70,                   // mov sp, 7000h
            0xc7, 0x06, 0x00, 0x01, 0x40, 0x00, // mov word [100h], 0040h
            0x8c, 0x0e, 0x02, 0x01,             // mov [102h], cs
            0xc6, 0x06, 0x00, 0x05, 0x01,       // mov byte [500h], 1
            0xfb, 0xf4,                         // sti; hlt
            0xfa, 0xf4,                         // cli; hlt
        ];
        // AP interrupt handler at f000:e040:
        //   mov byte [0x501], 0x42; iret
        let ap_handler = [0xc6, 0x06, 0x01, 0x05, 0x42, 0xcf];
        // BSP just halts uninterruptibly; we send IPIs directly via LAPIC.
        let bsp_code = [0xfa, 0xf4]; // cli; hlt

        let mut machine = machine_with_cores(
            &[
                (0x0100, &bsp_code),
                (0xe000, &ap_code),
                (0xe040, &ap_handler),
            ],
            2,
        );

        // Core 0 has BSP bit set in IA32_APIC_BASE; core 1 does not.
        assert_eq!(
            machine.system.msrs.read(0, IA32_APIC_BASE),
            Some(0xfee0_0900)
        );
        assert_eq!(
            machine.system.msrs.read(1, IA32_APIC_BASE),
            Some(0xfee0_0800)
        );

        // Send INIT + SIPI (vector 0xfe -> 0xfe000) to AP 1.
        machine.system.cores[0]
            .lapic
            .write(0x310, Width::B4, 1 << 24);
        machine.system.cores[0]
            .lapic
            .write(0x300, Width::B4, 0x0000_4500);
        let (cmd, dst) = machine.system.cores[0].lapic.take_command().unwrap();
        machine.interprocessor_interrupt(0, cmd, dst);

        machine.system.cores[0]
            .lapic
            .write(0x300, Width::B4, 0x0000_46fe);
        let (cmd, dst) = machine.system.cores[0].lapic.take_command().unwrap();
        machine.interprocessor_interrupt(0, cmd, dst);

        // Step until AP sets ready flag [0x500] = 1 and enters HLT.
        for _ in 0..100 {
            machine.step().unwrap();
            if machine.system.chipset.ram.read(0x500, Width::B1) == 1 && machine.cpus[1].halted {
                break;
            }
        }
        assert_eq!(machine.system.chipset.ram.read(0x500, Width::B1), 1);
        assert!(machine.cpus[1].halted);

        // Send Fixed IPI vector 0x40 to AP 1.
        machine.system.cores[0]
            .lapic
            .write(0x310, Width::B4, 1 << 24);
        machine.system.cores[0]
            .lapic
            .write(0x300, Width::B4, 0x0000_4040);
        let (cmd, dst) = machine.system.cores[0].lapic.take_command().unwrap();
        machine.interprocessor_interrupt(0, cmd, dst);

        let before = machine.system.clock.now();
        let stop = loop {
            if let Err(stop) = machine.step() {
                break stop;
            }
            assert!(machine.system.instructions < 10_000, "AP never finished");
        };
        assert!(matches!(stop, Stop::Halted), "{stop:?}");
        assert_eq!(machine.system.chipset.ram.read(0x501, Width::B1), 0x42);
        assert!(
            machine.system.clock.now() > before,
            "clock advanced while AP ran"
        );
    }
}
