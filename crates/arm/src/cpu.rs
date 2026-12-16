//! ARM1176JZF-S (ARMv6) CPU state, banked registers, exceptions, and stepping.

use std::fmt;

use femu_bus::Width;

use crate::cp15::{Cp15, SCTLR_U};
use crate::mmu::{AccessKind, MmuFault, Tlb};
use crate::{Env, Trap, arm, thumb};

/// CPSR flag bit positions.
pub const CPSR_N: u32 = 1 << 31;
pub const CPSR_Z: u32 = 1 << 30;
pub const CPSR_C: u32 = 1 << 29;
pub const CPSR_V: u32 = 1 << 28;
pub const CPSR_Q: u32 = 1 << 27;
pub const CPSR_E: u32 = 1 << 9;
pub const CPSR_A: u32 = 1 << 8;
pub const CPSR_I: u32 = 1 << 7;
pub const CPSR_F: u32 = 1 << 6;
pub const CPSR_T: u32 = 1 << 5;
pub const CPSR_MODE_MASK: u32 = 0x1f;

/// ARM processor modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Mode {
    User = 0x10,
    Fiq = 0x11,
    Irq = 0x12,
    Svc = 0x13,
    Abort = 0x17,
    Undef = 0x1b,
    System = 0x1f,
}

impl Mode {
    pub fn from_cpsr(cpsr: u32) -> Self {
        match cpsr & CPSR_MODE_MASK {
            0x10 => Self::User,
            0x11 => Self::Fiq,
            0x12 => Self::Irq,
            0x13 => Self::Svc,
            0x17 => Self::Abort,
            0x1b => Self::Undef,
            0x1f => Self::System,
            _ => Self::Svc,
        }
    }

    pub fn is_privileged(self) -> bool {
        self != Self::User
    }

    fn bank_index(self) -> usize {
        match self {
            Self::User | Self::System => 0,
            Self::Fiq => 1,
            Self::Irq => 2,
            Self::Svc => 3,
            Self::Abort => 4,
            Self::Undef => 5,
        }
    }
}

/// ARMv6 exception kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exception {
    Undef,
    Svc,
    PrefetchAbort,
    DataAbort,
    Irq,
    Fiq,
}

/// ARM1176JZF-S processor state.
pub struct Cpu {
    /// Active R0..R15. `r[15]` holds the address of the current instruction.
    pub r: [u32; 16],
    /// Current Program Status Register.
    pub cpsr: u32,
    /// Saved Program Status Registers for Fiq/Irq/Svc/Abort/Undef (indexed by `bank_index()`).
    spsr: [u32; 6],
    /// Banked R13 (SP) and R14 (LR) per mode bank.
    banked_r13: [u32; 6],
    banked_r14: [u32; 6],
    /// Banked R8..R12 for non-FIQ (0) and FIQ (1).
    banked_r8_12_usr: [u32; 5],
    banked_r8_12_fiq: [u32; 5],
    /// System control coprocessor (CP15).
    pub cp15: Cp15,
    /// Software TLB for v6 MMU.
    pub tlb: Tlb,
    /// Exclusive monitor address for `LDREX`/`STREX`.
    pub exclusive_addr: Option<u32>,
    /// True when sleeping in `WFI` waiting for an interrupt.
    pub halted: bool,
    /// Set by an instruction that modified PC (branch, LDM pc, exception).
    pub(crate) pc_written: bool,
}

impl Default for Cpu {
    fn default() -> Self {
        Self::reset()
    }
}

impl Cpu {
    /// Whether a store-exclusive to `addr` succeeds. With the MMU off every
    /// access is strongly ordered, shareable memory: its exclusives need a
    /// global monitor, which the AST2500 does not have, so they always fail.
    pub fn exclusive_monitor_ok(&self, env: &impl Env, addr: u32) -> bool {
        self.exclusive_addr == Some(addr)
            && (self.cp15.mmu_enabled() || env.global_exclusive_monitor())
    }

    /// ARM1176JZF-S reset state: Supervisor mode, IRQ/FIQ masked, ARM state, PC = 0.
    pub fn reset() -> Self {
        Self {
            r: [0; 16],
            cpsr: (Mode::Svc as u32) | CPSR_I | CPSR_F,
            spsr: [0; 6],
            banked_r13: [0; 6],
            banked_r14: [0; 6],
            banked_r8_12_usr: [0; 5],
            banked_r8_12_fiq: [0; 5],
            cp15: Cp15::default(),
            tlb: Tlb::default(),
            exclusive_addr: None,
            halted: false,
            pc_written: false,
        }
    }

    pub fn save_state(&self, out: &mut Vec<u8>) {
        let mut w32 = |v: u32| out.extend_from_slice(&v.to_le_bytes());
        for &v in &self.r {
            w32(v);
        }
        w32(self.cpsr);
        for &v in &self.spsr {
            w32(v);
        }
        for &v in &self.banked_r13 {
            w32(v);
        }
        for &v in &self.banked_r14 {
            w32(v);
        }
        for &v in &self.banked_r8_12_usr {
            w32(v);
        }
        for &v in &self.banked_r8_12_fiq {
            w32(v);
        }
        w32(self.cp15.sctlr);
        w32(self.cp15.actlr);
        w32(self.cp15.cpacr);
        w32(self.cp15.ttbr0);
        w32(self.cp15.ttbr1);
        w32(self.cp15.ttbcr);
        w32(self.cp15.dacr);
        w32(self.cp15.dfsr);
        w32(self.cp15.ifsr);
        w32(self.cp15.dfar);
        w32(self.cp15.ifar);
        w32(self.cp15.fcseidr);
        w32(self.cp15.contextidr);
        w32(self.cp15.tpidrurw);
        w32(self.cp15.tpidruro);
        w32(self.cp15.tpidrprw);
        w32(self.cp15.ppremap);
        w32(self.cp15.pmnc);
        w32(self.cp15.ccnt);
        out.push(u8::from(self.halted));
    }

    pub fn load_state(&mut self, data: &mut &[u8]) -> Result<(), String> {
        let r32 = |d: &mut &[u8]| -> Result<u32, String> {
            if d.len() < 4 {
                return Err("truncated cpu snapshot".into());
            }
            let v = u32::from_le_bytes(d[..4].try_into().unwrap());
            *d = &d[4..];
            Ok(v)
        };
        for slot in &mut self.r {
            *slot = r32(data)?;
        }
        self.cpsr = r32(data)?;
        for slot in &mut self.spsr {
            *slot = r32(data)?;
        }
        for slot in &mut self.banked_r13 {
            *slot = r32(data)?;
        }
        for slot in &mut self.banked_r14 {
            *slot = r32(data)?;
        }
        for slot in &mut self.banked_r8_12_usr {
            *slot = r32(data)?;
        }
        for slot in &mut self.banked_r8_12_fiq {
            *slot = r32(data)?;
        }
        self.cp15.sctlr = r32(data)?;
        self.cp15.actlr = r32(data)?;
        self.cp15.cpacr = r32(data)?;
        self.cp15.ttbr0 = r32(data)?;
        self.cp15.ttbr1 = r32(data)?;
        self.cp15.ttbcr = r32(data)?;
        self.cp15.dacr = r32(data)?;
        self.cp15.dfsr = r32(data)?;
        self.cp15.ifsr = r32(data)?;
        self.cp15.dfar = r32(data)?;
        self.cp15.ifar = r32(data)?;
        self.cp15.fcseidr = r32(data)?;
        self.cp15.contextidr = r32(data)?;
        self.cp15.tpidrurw = r32(data)?;
        self.cp15.tpidruro = r32(data)?;
        self.cp15.tpidrprw = r32(data)?;
        self.cp15.ppremap = r32(data)?;
        self.cp15.pmnc = r32(data)?;
        self.cp15.ccnt = r32(data)?;
        if data.is_empty() {
            return Err("truncated cpu halted flag".into());
        }
        self.halted = data[0] != 0;
        *data = &data[1..];
        self.exclusive_addr = None;
        self.tlb.flush();
        Ok(())
    }

    pub fn mode(&self) -> Mode {
        Mode::from_cpsr(self.cpsr)
    }

    pub fn is_thumb(&self) -> bool {
        self.cpsr & CPSR_T != 0
    }

    pub fn privileged(&self) -> bool {
        self.mode().is_privileged()
    }

    /// Reads register `reg`, returning `PC + 8` (ARM) or `PC + 4` (Thumb) for R15.
    #[inline]
    pub fn reg(&self, reg: usize) -> u32 {
        if reg == 15 {
            self.r[15].wrapping_add(if self.is_thumb() { 4 } else { 8 })
        } else {
            self.r[reg]
        }
    }

    /// Writes register `reg`. Writing R15 sets `pc_written` and aligns PC.
    #[inline]
    pub fn set_reg(&mut self, reg: usize, val: u32) {
        if reg == 15 {
            self.r[15] = if self.is_thumb() { val & !1 } else { val & !3 };
            self.pc_written = true;
        } else {
            self.r[reg] = val;
        }
    }

    /// Interworking write to PC (e.g. `BX`, `BLX`, ARMv5+ `LDR pc` / `LDM pc`).
    #[inline]
    pub fn branch_exchange(&mut self, target: u32) {
        if target & 1 != 0 {
            self.cpsr |= CPSR_T;
            self.r[15] = target & !1;
        } else {
            self.cpsr &= !CPSR_T;
            self.r[15] = target & !3;
        }
        self.pc_written = true;
    }

    pub fn spsr(&self) -> u32 {
        let idx = self.mode().bank_index();
        if idx == 0 { self.cpsr } else { self.spsr[idx] }
    }

    pub fn set_spsr(&mut self, val: u32) {
        let idx = self.mode().bank_index();
        if idx != 0 {
            self.spsr[idx] = val;
        }
    }

    /// Switches CPSR (including banked registers if mode changes).
    pub fn write_cpsr(&mut self, new_cpsr: u32) {
        let old_mode = self.mode();
        let new_mode = Mode::from_cpsr(new_cpsr);
        if old_mode != new_mode {
            let old_bank = old_mode.bank_index();
            let new_bank = new_mode.bank_index();
            self.banked_r13[old_bank] = self.r[13];
            self.banked_r14[old_bank] = self.r[14];
            if old_mode == Mode::Fiq {
                self.banked_r8_12_fiq.copy_from_slice(&self.r[8..13]);
                self.r[8..13].copy_from_slice(&self.banked_r8_12_usr);
            } else if new_mode == Mode::Fiq {
                self.banked_r8_12_usr.copy_from_slice(&self.r[8..13]);
                self.r[8..13].copy_from_slice(&self.banked_r8_12_fiq);
            }
            self.r[13] = self.banked_r13[new_bank];
            self.r[14] = self.banked_r14[new_bank];
        }
        self.cpsr = new_cpsr;
    }

    /// Reads a user-bank register (for `STM ^` / `LDM ^`).
    pub fn read_user_reg(&self, reg: usize) -> u32 {
        let mode = self.mode();
        match reg {
            8..=12 if mode == Mode::Fiq => self.banked_r8_12_usr[reg - 8],
            13 if mode.bank_index() != 0 => self.banked_r13[0],
            14 if mode.bank_index() != 0 => self.banked_r14[0],
            _ => self.reg(reg),
        }
    }

    /// Writes a user-bank register (for `LDM ^` without PC).
    pub fn write_user_reg(&mut self, reg: usize, val: u32) {
        let mode = self.mode();
        match reg {
            8..=12 if mode == Mode::Fiq => self.banked_r8_12_usr[reg - 8] = val,
            13 if mode.bank_index() != 0 => self.banked_r13[0] = val,
            14 if mode.bank_index() != 0 => self.banked_r14[0] = val,
            _ => self.set_reg(reg, val),
        }
    }

    #[inline]
    pub fn cond_passed(&self, cond: u32) -> bool {
        let n = (self.cpsr & CPSR_N) != 0;
        let z = (self.cpsr & CPSR_Z) != 0;
        let c = (self.cpsr & CPSR_C) != 0;
        let v = (self.cpsr & CPSR_V) != 0;
        match cond & 0xf {
            0x0 => z,              // EQ
            0x1 => !z,             // NE
            0x2 => c,              // CS/HS
            0x3 => !c,             // CC/LO
            0x4 => n,              // MI
            0x5 => !n,             // PL
            0x6 => v,              // VS
            0x7 => !v,             // VC
            0x8 => c && !z,        // HI
            0x9 => !c || z,        // LS
            0xa => n == v,         // GE
            0xb => n != v,         // LT
            0xc => !z && (n == v), // GT
            0xd => z || (n != v),  // LE
            0xe | 0xf => true,     // AL
            _ => unreachable!(),
        }
    }

    #[inline]
    pub fn set_nz(&mut self, val: u32) {
        let mut cpsr = self.cpsr & !(CPSR_N | CPSR_Z);
        if val & 0x8000_0000 != 0 {
            cpsr |= CPSR_N;
        }
        if val == 0 {
            cpsr |= CPSR_Z;
        }
        self.cpsr = cpsr;
    }

    #[inline]
    pub fn set_nzc(&mut self, val: u32, carry: bool) {
        let mut cpsr = self.cpsr & !(CPSR_N | CPSR_Z | CPSR_C);
        if val & 0x8000_0000 != 0 {
            cpsr |= CPSR_N;
        }
        if val == 0 {
            cpsr |= CPSR_Z;
        }
        if carry {
            cpsr |= CPSR_C;
        }
        self.cpsr = cpsr;
    }

    #[inline]
    pub fn set_nzcv(&mut self, val: u32, carry: bool, overflow: bool) {
        let mut cpsr = self.cpsr & !(CPSR_N | CPSR_Z | CPSR_C | CPSR_V);
        if val & 0x8000_0000 != 0 {
            cpsr |= CPSR_N;
        }
        if val == 0 {
            cpsr |= CPSR_Z;
        }
        if carry {
            cpsr |= CPSR_C;
        }
        if overflow {
            cpsr |= CPSR_V;
        }
        self.cpsr = cpsr;
    }

    pub fn take_exception(&mut self, exc: Exception) {
        let old_cpsr = self.cpsr;
        let thumb = self.is_thumb();
        let instr_len = if thumb { 2 } else { 4 };
        let (target_mode, vector_off, lr_val, mask_fiq) = match exc {
            Exception::Undef => (Mode::Undef, 0x04, self.r[15].wrapping_add(instr_len), false),
            Exception::Svc => (Mode::Svc, 0x08, self.r[15].wrapping_add(instr_len), false),
            Exception::PrefetchAbort => (Mode::Abort, 0x0c, self.r[15].wrapping_add(4), false),
            Exception::DataAbort => (Mode::Abort, 0x10, self.r[15].wrapping_add(8), false),
            Exception::Irq => (Mode::Irq, 0x18, self.r[15].wrapping_add(4), false),
            Exception::Fiq => (Mode::Fiq, 0x1c, self.r[15].wrapping_add(4), true),
        };
        let mut new_cpsr = (old_cpsr & !(CPSR_MODE_MASK | CPSR_T)) | (target_mode as u32) | CPSR_I;
        if mask_fiq {
            new_cpsr |= CPSR_F;
        }
        if matches!(
            exc,
            Exception::DataAbort | Exception::PrefetchAbort | Exception::Irq | Exception::Fiq
        ) {
            new_cpsr |= CPSR_A;
        }
        self.write_cpsr(new_cpsr);
        self.set_spsr(old_cpsr);
        self.r[14] = lr_val;
        let base = if self.cp15.high_vectors() {
            0xffff_0000
        } else {
            self.cp15.vbar
        };
        self.r[15] = base + vector_off;
        self.exclusive_addr = None;
        self.halted = false;
        self.pc_written = true;
    }

    pub fn data_abort(&mut self, fault: MmuFault) {
        self.cp15.dfsr = fault.fsr;
        self.cp15.dfar = fault.far;
        self.take_exception(Exception::DataAbort);
    }

    pub fn prefetch_abort(&mut self, fault: MmuFault) {
        self.cp15.ifsr = fault.fsr;
        self.cp15.ifar = fault.far;
        self.take_exception(Exception::PrefetchAbort);
    }

    pub fn read_mem(
        &mut self,
        env: &mut impl Env,
        va: u32,
        width: Width,
        force_user: bool,
    ) -> Result<u32, MmuFault> {
        let priv_mode = !force_user && self.privileged();
        let align = width.bytes() as u32;
        if (va & (align - 1)) == 0 {
            let pa = self
                .tlb
                .translate(&self.cp15, env, va, AccessKind::Read, priv_mode)?;
            return Ok(env.read_phys(pa, width));
        }
        // Unaligned access
        if self.cp15.sctlr & SCTLR_U != 0 {
            // ARMv6 unaligned model: read individual bytes (handles page boundary crossings).
            let mut val = 0u32;
            for i in 0..align {
                let pa = self.tlb.translate(
                    &self.cp15,
                    env,
                    va.wrapping_add(i),
                    AccessKind::Read,
                    priv_mode,
                )?;
                val |= (env.read_phys(pa, Width::B1) & 0xff) << (i * 8);
            }
            Ok(val)
        } else {
            // Legacy ARMv5 rotated-word behavior for unaligned LDR.
            let aligned_va = va & !(align - 1);
            let pa =
                self.tlb
                    .translate(&self.cp15, env, aligned_va, AccessKind::Read, priv_mode)?;
            let raw = env.read_phys(pa, width);
            if width == Width::B4 {
                Ok(raw.rotate_right((va & 3) * 8))
            } else {
                Ok(raw)
            }
        }
    }

    pub fn write_mem(
        &mut self,
        env: &mut impl Env,
        va: u32,
        width: Width,
        val: u32,
        force_user: bool,
    ) -> Result<(), MmuFault> {
        let priv_mode = !force_user && self.privileged();
        let align = width.bytes() as u32;
        if (va & (align - 1)) == 0 {
            let pa = self
                .tlb
                .translate(&self.cp15, env, va, AccessKind::Write, priv_mode)?;
            env.write_phys(pa, width, val);
            return Ok(());
        }
        if self.cp15.sctlr & SCTLR_U != 0 {
            for i in 0..align {
                let pa = self.tlb.translate(
                    &self.cp15,
                    env,
                    va.wrapping_add(i),
                    AccessKind::Write,
                    priv_mode,
                )?;
                env.write_phys(pa, Width::B1, (val >> (i * 8)) & 0xff);
            }
            Ok(())
        } else {
            let aligned_va = va & !(align - 1);
            let pa =
                self.tlb
                    .translate(&self.cp15, env, aligned_va, AccessKind::Write, priv_mode)?;
            env.write_phys(pa, width, val);
            Ok(())
        }
    }

    /// Executes one instruction (or delivers a pending FIQ/IRQ).
    pub fn step(&mut self, env: &mut impl Env) -> Result<(), Trap> {
        // Check interrupts first (also wakes from WFI).
        if env.fiq_pending() {
            self.halted = false;
            if self.cpsr & CPSR_F == 0 {
                self.take_exception(Exception::Fiq);
                return Ok(());
            }
        }
        if env.irq_pending() {
            self.halted = false;
            if self.cpsr & CPSR_I == 0 {
                self.take_exception(Exception::Irq);
                return Ok(());
            }
        }
        if self.halted {
            env.on_wfi();
            return Ok(());
        }

        self.cp15.ccnt = self.cp15.ccnt.wrapping_add(1);
        self.pc_written = false;

        let pc = self.r[15];
        let priv_mode = self.privileged();
        if self.is_thumb() {
            let pa = match self
                .tlb
                .translate(&self.cp15, env, pc, AccessKind::Fetch, priv_mode)
            {
                Ok(pa) => pa,
                Err(fault) => {
                    self.prefetch_abort(fault);
                    return Ok(());
                }
            };
            let Some(raw) = env.fetch_phys(pa, Width::B2) else {
                return Err(Trap::FetchedUnmapped(pa));
            };
            let instr = raw as u16;
            thumb::exec(self, env, instr)?;
            if !self.pc_written {
                self.r[15] = self.r[15].wrapping_add(2);
            }
        } else {
            let pa = match self
                .tlb
                .translate(&self.cp15, env, pc, AccessKind::Fetch, priv_mode)
            {
                Ok(pa) => pa,
                Err(fault) => {
                    self.prefetch_abort(fault);
                    return Ok(());
                }
            };
            let Some(instr) = env.fetch_phys(pa, Width::B4) else {
                return Err(Trap::FetchedUnmapped(pa));
            };
            arm::exec(self, env, instr)?;
            if !self.pc_written {
                self.r[15] = self.r[15].wrapping_add(4);
            }
        }
        Ok(())
    }
}

impl fmt::Display for Cpu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "r0={:08x} r1={:08x} r2={:08x} r3={:08x} r4={:08x} r5={:08x} r6={:08x} r7={:08x}",
            self.r[0], self.r[1], self.r[2], self.r[3], self.r[4], self.r[5], self.r[6], self.r[7]
        )?;
        writeln!(
            f,
            "r8={:08x} r9={:08x} r10={:08x} r11={:08x} r12={:08x} sp={:08x} lr={:08x} pc={:08x}",
            self.r[8],
            self.r[9],
            self.r[10],
            self.r[11],
            self.r[12],
            self.r[13],
            self.r[14],
            self.r[15]
        )?;
        write!(
            f,
            "cpsr={:08x} ({:?} {}{}{}{}{}{}{}) sctlr={:08x} ttbr0={:08x}",
            self.cpsr,
            self.mode(),
            if self.cpsr & CPSR_N != 0 { 'N' } else { '-' },
            if self.cpsr & CPSR_Z != 0 { 'Z' } else { '-' },
            if self.cpsr & CPSR_C != 0 { 'C' } else { '-' },
            if self.cpsr & CPSR_V != 0 { 'V' } else { '-' },
            if self.cpsr & CPSR_I != 0 { 'I' } else { '-' },
            if self.cpsr & CPSR_F != 0 { 'F' } else { '-' },
            if self.cpsr & CPSR_T != 0 { 'T' } else { 'A' },
            self.cp15.sctlr,
            self.cp15.ttbr0,
        )
    }
}
