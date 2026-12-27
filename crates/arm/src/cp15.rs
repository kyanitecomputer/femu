//! ARMv5TE (ARM926EJ-S), ARMv6 (ARM1176JZF-S) and ARMv7-A (Cortex-A7) System Control Coprocessor (CP15)
//! plus the ARMv7 Generic Timer.

#[cfg(not(verus_only))]
use femu_bus::Line;

use crate::Env;

/// CPU architecture profile modelled by [`Cp15`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmArch {
    /// ARM926EJ-S (ARMv5TE, AST2400).
    Armv5,
    /// ARM1176JZF-S (ARMv6, AST2500).
    Armv6,
    /// ARM Cortex-A7 (ARMv7-A, AST2600).
    Armv7A,
}

/// SCTLR (c1, c0, 0) bits.
pub const SCTLR_M: u32 = 1 << 0; // MMU enable
pub const SCTLR_A: u32 = 1 << 1; // Alignment check
pub const SCTLR_C: u32 = 1 << 2; // Data cache enable
pub const SCTLR_W: u32 = 1 << 3; // Write buffer
pub const SCTLR_S: u32 = 1 << 8; // System protection: AP 0 lets the kernel read (ARMv5)
pub const SCTLR_R: u32 = 1 << 9; // ROM protection: AP 0 lets everyone read (ARMv5)
pub const SCTLR_Z: u32 = 1 << 11; // Branch prediction
pub const SCTLR_I: u32 = 1 << 12; // Instruction cache enable
pub const SCTLR_V: u32 = 1 << 13; // High exception vectors (0xffff_0000)
pub const SCTLR_U: u32 = 1 << 22; // Unaligned data access model (ARMv6; RES1 on v7A)
pub const SCTLR_XP: u32 = 1 << 23; // Subpage AP bits disabled (v6 page tables; RES1 on v7A)
pub const SCTLR_EE: u32 = 1 << 25; // Exception endianness

/// ARMv7 Generic Timer control bits (`CNTP_CTL` / `CNTV_CTL`).
const TIMER_CTL_ENABLE: u32 = 1 << 0;
const TIMER_CTL_IMASK: u32 = 1 << 1;
const TIMER_CTL_ISTATUS: u32 = 1 << 2;

/// `SCTLR` bits that always read as one on the ARM926EJ-S, and those that can be set.
const SCTLR_ARMV5_ONES: u32 = 0x0005_0078;
const SCTLR_ARMV5_WRITABLE: u32 = 0x0000_f387;

/// CP15 state for ARM926EJ-S (ARMv5TE), ARM1176JZF-S (ARMv6) or Cortex-A7 (ARMv7-A).
#[derive(Clone, Debug)]
pub struct Cp15 {
    pub arch: ArmArch,
    /// Main ID Register.
    pub midr: u32,
    /// Cache Type Register.
    pub ctr: u32,
    /// System Control Register (c1, c0, 0).
    pub sctlr: u32,
    /// Auxiliary Control Register (c1, c0, 1).
    pub actlr: u32,
    /// Coprocessor Access Control Register (c1, c0, 2).
    pub cpacr: u32,
    /// Translation Table Base Register 0 (c2, c0, 0).
    pub ttbr0: u32,
    /// Translation Table Base Register 1 (c2, c0, 1).
    pub ttbr1: u32,
    /// Translation Table Base Control Register (c2, c0, 2).
    pub ttbcr: u32,
    /// Domain Access Control Register (c3, c0, 0).
    pub dacr: u32,
    /// Data Fault Status Register (c5, c0, 0).
    pub dfsr: u32,
    /// Instruction Fault Status Register (c5, c0, 1).
    pub ifsr: u32,
    /// Data Fault Address Register (c6, c0, 0).
    pub dfar: u32,
    /// Instruction Fault Address Register (c6, c0, 2).
    pub ifar: u32,
    /// Primary Region Remap Register (c10, c2, 0, ARMv7-A).
    pub prrr: u32,
    /// Normal Memory Remap Register (c10, c2, 1, ARMv7-A).
    pub nmrr: u32,
    /// Vector Base Address Register (c12, c0, 0).
    pub vbar: u32,
    /// FCSE PID Register (c13, c0, 0).
    pub fcseidr: u32,
    /// Context ID Register (c13, c0, 1).
    pub contextidr: u32,
    /// User Read/Write Thread ID (c13, c0, 2).
    pub tpidrurw: u32,
    /// User Read-Only Thread ID (c13, c0, 3).
    pub tpidruro: u32,
    /// Privileged Only Thread ID (c13, c0, 4).
    pub tpidrprw: u32,
    /// Cache Size Selection Register (c0, 2, c0, 0, ARMv7-A).
    pub csselr: u32,
    /// Configuration Base Address Register (c15, 4, c0, 0, Cortex-A7 GIC base).
    pub cbar: u32,
    /// Peripheral Port Memory Remap Register (c15, c2, 4, ARM1176).
    pub ppremap: u32,
    /// Performance Monitor Control Register (c15, c12, 0).
    pub pmnc: u32,
    /// Cycle Counter Register (c15, c12, 1).
    pub ccnt: u32,
    // ARMv7 Generic Timer state (Cortex-A7)
    /// Hardware clock rate of the generic timer counter in Hz (decoupled from `CNTFRQ`,
    /// which is purely software-programmed informational metadata).
    pub timer_hz: u32,
    pub cntfrq: u32,
    pub cntp_cval: u64,
    pub cntp_ctl: u32,
    pub cntv_cval: u64,
    pub cntv_ctl: u32,
    #[cfg(not(verus_only))]
    pub(crate) cntp_irq: Option<Line>,
    #[cfg(not(verus_only))]
    pub(crate) cntv_irq: Option<Line>,
}

impl Default for Cp15 {
    fn default() -> Self {
        Self::armv6()
    }
}

/// Side effect requested by a CP15 write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cp15Effect {
    None,
    FlushTlb,
    WaitForInterrupt,
}

impl Cp15 {
    /// ARM926EJ-S r0p5 (ARMv5TE) reset state.
    pub fn arm926() -> Self {
        Self {
            arch: ArmArch::Armv5,
            midr: 0x4106_9265,
            ctr: 0x1d15_2152, // Harvard 16KB I/D, 4-way, 32B line
            sctlr: SCTLR_ARMV5_ONES,
            actlr: 0,
            ..Self::armv6()
        }
    }

    /// ARM1176JZF-S r0p7 (ARMv6) reset state.
    pub fn armv6() -> Self {
        Self {
            arch: ArmArch::Armv6,
            midr: 0x410f_b767, // ARM1176JZF-S r0p7
            ctr: 0x1d15_2152,  // Harvard 16KB I/D, 4-way, 32B line
            sctlr: 0x0005_0078,
            actlr: 0x0000_0007,
            cpacr: 0,
            ttbr0: 0,
            ttbr1: 0,
            ttbcr: 0,
            dacr: 0,
            dfsr: 0,
            ifsr: 0,
            dfar: 0,
            ifar: 0,
            prrr: 0,
            nmrr: 0,
            vbar: 0,
            fcseidr: 0,
            contextidr: 0,
            tpidrurw: 0,
            tpidruro: 0,
            tpidrprw: 0,
            csselr: 0,
            cbar: 0,
            ppremap: 0,
            pmnc: 0,
            ccnt: 0,
            timer_hz: 0,
            cntfrq: 0,
            cntp_cval: 0,
            cntp_ctl: 0,
            cntv_cval: 0,
            cntv_ctl: 0,
            #[cfg(not(verus_only))]
            cntp_irq: None,
            #[cfg(not(verus_only))]
            cntv_irq: None,
        }
    }

    /// ARM Cortex-A7 r0p5 (ARMv7-A) reset state.
    pub fn cortex_a7(cbar: u32) -> Self {
        Self {
            arch: ArmArch::Armv7A,
            midr: 0x410f_c075, // Cortex-A7 r0p5
            ctr: 0x8444_8003,  // 64-byte D/I cache lines, PIPT/VIPT
            sctlr: 0x00c5_0878,
            actlr: 0x0000_0040, // SMP bit
            cpacr: 0,
            ttbr0: 0,
            ttbr1: 0,
            ttbcr: 0,
            dacr: 0,
            dfsr: 0,
            ifsr: 0,
            dfar: 0,
            ifar: 0,
            prrr: 0x0009_8aa4,
            nmrr: 0x44e0_48e0,
            vbar: 0,
            fcseidr: 0,
            contextidr: 0,
            tpidrurw: 0,
            tpidruro: 0,
            tpidrprw: 0,
            csselr: 0,
            cbar,
            ppremap: 0,
            pmnc: 0,
            ccnt: 0,
            timer_hz: 1_200_000_000, // Default HPLL generic timer rate (overridden by SoC strap)
            cntfrq: 1_200_000_000,   // Default CNTFRQ (software-writable informational reg)
            cntp_cval: 0,
            cntp_ctl: 0,
            cntv_cval: 0,
            cntv_ctl: 0,
            #[cfg(not(verus_only))]
            cntp_irq: None,
            #[cfg(not(verus_only))]
            cntv_irq: None,
        }
    }

    /// Connects the ARMv7 Generic Timer physical (PPI 30) and virtual (PPI 27) IRQ lines.
    #[cfg(not(verus_only))]
    pub fn attach_timer_irqs(&mut self, phys: Line, virt: Line) {
        self.cntp_irq = Some(phys);
        self.cntv_irq = Some(virt);
    }

    pub fn is_v7(&self) -> bool {
        self.arch == ArmArch::Armv7A
    }

    pub fn is_v5(&self) -> bool {
        self.arch == ArmArch::Armv5
    }

    /// Whether ARMv5TE has the register. It lacks what ARMv6 added: the feature
    /// registers, the coprocessor access control, the second translation table,
    /// the vector base and the thread IDs.
    fn armv5_has(crn: u8, opc1: u8, crm: u8, opc2: u8) -> bool {
        matches!(
            (crn, opc1, crm, opc2),
            (0, 0, 0, 0..=2)
                | (1 | 2 | 3 | 6, 0, 0, 0)
                | (5 | 13, 0, 0, 0 | 1)
                | (7..=10 | 15, _, _, _)
        )
    }

    pub fn mmu_enabled(&self) -> bool {
        self.sctlr & SCTLR_M != 0
    }

    pub fn high_vectors(&self) -> bool {
        self.sctlr & SCTLR_V != 0
    }

    pub fn xp_enabled(&self) -> bool {
        self.is_v7() || (self.sctlr & SCTLR_XP != 0)
    }

    /// Current 64-bit generic timer counter value for virtual time `now_ns`.
    pub fn timer_count(&self, now_ns: u64) -> u64 {
        let freq = u128::from(if self.timer_hz == 0 { 1 } else { self.timer_hz });
        (u128::from(now_ns).wrapping_mul(freq) / 1_000_000_000) as u64
    }

    /// Updates generic timer ISTATUS and IRQ lines for virtual time `now_ns`.
    pub fn tick_timers(&mut self, now_ns: u64) {
        if !self.is_v7() {
            return;
        }
        let now = self.timer_count(now_ns);
        let p_en = (self.cntp_ctl & TIMER_CTL_ENABLE) != 0;
        let p_fired = p_en && now >= self.cntp_cval;
        if p_fired {
            self.cntp_ctl |= TIMER_CTL_ISTATUS;
        } else {
            self.cntp_ctl &= !TIMER_CTL_ISTATUS;
        }
        #[cfg(not(verus_only))]
        if let Some(line) = &self.cntp_irq {
            line.set(p_fired && (self.cntp_ctl & TIMER_CTL_IMASK) == 0);
        }

        let v_en = (self.cntv_ctl & TIMER_CTL_ENABLE) != 0;
        let v_fired = v_en && now >= self.cntv_cval;
        if v_fired {
            self.cntv_ctl |= TIMER_CTL_ISTATUS;
        } else {
            self.cntv_ctl &= !TIMER_CTL_ISTATUS;
        }
        #[cfg(not(verus_only))]
        if let Some(line) = &self.cntv_irq {
            line.set(v_fired && (self.cntv_ctl & TIMER_CTL_IMASK) == 0);
        }
    }

    /// Earliest virtual timestamp (ns) at which an enabled, unmasked generic timer will fire.
    #[cfg(not(verus_only))]
    pub fn next_timer_ns(&self, now_ns: u64) -> Option<u64> {
        if !self.is_v7() {
            return None;
        }
        let freq = u128::from(self.timer_hz.max(1));
        let now = self.timer_count(now_ns);
        let one = |ctl: u32, cval: u64| -> Option<u64> {
            if (ctl & TIMER_CTL_ENABLE) != 0 && (ctl & TIMER_CTL_IMASK) == 0 && cval > now {
                let ns = (u128::from(cval) * 1_000_000_000).div_ceil(freq);
                Some(u64::try_from(ns).unwrap_or(u64::MAX))
            } else {
                None
            }
        };
        match (
            one(self.cntp_ctl, self.cntp_cval),
            one(self.cntv_ctl, self.cntv_cval),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn read(&self, env: &mut impl Env, crn: u8, opc1: u8, crm: u8, opc2: u8) -> u32 {
        if self.is_v5() && !Self::armv5_has(crn, opc1, crm, opc2) {
            env.cp15_unmodelled(crn, opc1, crm, opc2, false, 0);
            return 0;
        }
        match (crn, opc1, crm, opc2) {
            // ID registers (c0)
            (0, 0, 0, 0) => self.midr,
            (0, 0, 0, 1) => self.ctr,
            (0, 0, 0, 2) => 0x0000_0000, // TCM status
            (0, 0, 0, 3) => 0x0000_0000, // TLB type
            // MPIDR (c0, 0, c0, 5): multiprocessor extensions, CPU0 on v7A
            (0, 0, 0, 5) if self.is_v7() => 0x8000_0000,
            (0, 0, 1, 0) => {
                if self.is_v7() {
                    0x0000_0131 // ARM + Thumb-2 (no ThumbEE)
                } else {
                    0x0000_0111 // ARM + Thumb
                }
            }
            (0, 0, 1, 1) => {
                if self.is_v7() {
                    0x0001_1011 // Generic Timer + Security + Prog model
                } else {
                    0x0000_0011
                }
            }
            (0, 0, 1, 2) => 0x0000_0002, // ID_DFR0
            (0, 0, 1, 3) => 0x0000_0000, // ID_AFR0
            (0, 0, 1, 4) => {
                if self.is_v7() {
                    0x1010_1105 // VMSAv7 (short-descriptor + PXN)
                } else {
                    0x0113_0003 // VMSAv6
                }
            }
            (0, 0, 1, 5) => 0x1003_0302, // ID_MMFR1
            (0, 0, 1, 6) => 0x0122_2110, // ID_MMFR2
            (0, 0, 1, 7) => {
                if self.is_v7() {
                    0x0210_2211
                } else {
                    0x0000_0000
                }
            }
            (0, 0, 2, 0) if self.is_v7() => 0x0210_1110, // ID_ISAR0 (SDIV/UDIV in ARM+Thumb)
            (0, 0, 2, 1) if self.is_v7() => 0x1311_2111, // ID_ISAR1
            (0, 0, 2, 2) if self.is_v7() => 0x2123_2041, // ID_ISAR2
            (0, 0, 2, 3) if self.is_v7() => 0x1111_2131, // ID_ISAR3
            (0, 0, 2, 4) if self.is_v7() => 0x1001_1142, // ID_ISAR4
            (0, 0, 2, 5) if self.is_v7() => 0x0000_0000, // ID_ISAR5
            (0, 0, 2, 0..=5) => 0x0000_0000,
            // Cache Level ID / Cache Size ID / Cache Size Select (ARMv7-A)
            (0, 1, 0, 0) if self.is_v7() => {
                // CCSIDR: L1 32 KiB 4-way 64B line (D) or 2-way (I)
                if self.csselr & 1 != 0 {
                    0x200f_e019
                } else {
                    0x700f_e019
                }
            }
            (0, 1, 0, 1) if self.is_v7() => 0x0a20_0023, // CLIDR: L1 I+D, L2 unified
            (0, 2, 0, 0) if self.is_v7() => self.csselr,
            // System control (c1)
            (1, 0, 0, 0) => self.sctlr,
            (1, 0, 0, 1) => self.actlr,
            (1, 0, 0, 2) => self.cpacr,
            // Translation table bases (c2)
            (2, 0, 0, 0) => self.ttbr0,
            (2, 0, 0, 1) => self.ttbr1,
            (2, 0, 0, 2) => self.ttbcr,
            // Domain access (c3)
            (3, 0, 0, 0) => self.dacr,
            // Fault status & address (c5, c6)
            (5, 0, 0, 0) => self.dfsr,
            (5, 0, 0, 1) => self.ifsr,
            (5, 0, 1, 0) if self.is_v7() => 0, // ADFSR
            (5, 0, 1, 1) if self.is_v7() => 0, // AIFSR
            (6, 0, 0, 0) => self.dfar,
            (6, 0, 0, 2) => self.ifar,
            // Cache/branch/TLB ops (c7) - test & clean returns Z=1 (done)
            (7, 0, 10, 3) | (7, 0, 14, 3) => 1 << 30,
            // Memory attribute remap (c10, ARMv7-A)
            (10, 0, 2, 0) if self.is_v7() => self.prrr,
            (10, 0, 2, 1) if self.is_v7() => self.nmrr,
            // Vector base address (c12); monitor vector base is not modelled
            (12, 0, 0, 0) => self.vbar,
            (12, 0, 0, 1) => 0,
            // Process/thread IDs (c13)
            (13, 0, 0, 0) => self.fcseidr,
            (13, 0, 0, 1) => self.contextidr,
            (13, 0, 0, 2) => self.tpidrurw,
            (13, 0, 0, 3) => self.tpidruro,
            (13, 0, 0, 4) => self.tpidrprw,
            // ARMv7 Generic Timer (c14)
            (14, 0, 0, 0) if self.is_v7() => self.cntfrq,
            (14, 0, 1, 0) if self.is_v7() => 0, // CNTKCTL
            (14, 0, 2, 0) if self.is_v7() => {
                let now = self.timer_count(env.clock_now_ns());
                self.cntp_cval.wrapping_sub(now) as u32
            }
            (14, 0, 2, 1) if self.is_v7() => {
                let now = self.timer_count(env.clock_now_ns());
                let fired = (self.cntp_ctl & TIMER_CTL_ENABLE) != 0 && now >= self.cntp_cval;
                (self.cntp_ctl & !TIMER_CTL_ISTATUS) | if fired { TIMER_CTL_ISTATUS } else { 0 }
            }
            (14, 0, 3, 0) if self.is_v7() => {
                let now = self.timer_count(env.clock_now_ns());
                self.cntv_cval.wrapping_sub(now) as u32
            }
            (14, 0, 3, 1) if self.is_v7() => {
                let now = self.timer_count(env.clock_now_ns());
                let fired = (self.cntv_ctl & TIMER_CTL_ENABLE) != 0 && now >= self.cntv_cval;
                (self.cntv_ctl & !TIMER_CTL_ISTATUS) | if fired { TIMER_CTL_ISTATUS } else { 0 }
            }
            // Implementation defined (c15)
            (15, 4, 0, 0) if self.is_v7() => self.cbar,
            (15, 0, 2, 4) => self.ppremap,
            (15, 0, 12, 0) => self.pmnc,
            (15, 0, 12, 1) => self.ccnt,
            (15, 0, 12, 2 | 3) => 0,
            _ => {
                env.cp15_unmodelled(crn, opc1, crm, opc2, false, 0);
                0
            }
        }
    }

    /// 64-bit CP15 read (`MRRC p15, opc1, Rt, Rt2, CRm`), used by the ARMv7 Generic Timer.
    pub fn read64(&self, env: &mut impl Env, opc1: u8, crm: u8) -> u64 {
        match (opc1, crm) {
            (0, 14) if self.is_v7() => {
                env.poll_timer();
                self.timer_count(env.clock_now_ns())
            }
            (1, 14) if self.is_v7() => {
                env.poll_timer();
                self.timer_count(env.clock_now_ns())
            }
            (2, 14) if self.is_v7() => self.cntp_cval,
            (3, 14) if self.is_v7() => self.cntv_cval,
            _ => {
                env.cp15_unmodelled(0, opc1, crm, 0, false, 0);
                0
            }
        }
    }

    /// 64-bit CP15 write (`MCRR p15, opc1, Rt, Rt2, CRm`), used by the ARMv7 Generic Timer.
    pub fn write64(&mut self, env: &mut impl Env, opc1: u8, crm: u8, val: u64) {
        match (opc1, crm) {
            (2, 14) if self.is_v7() => {
                self.cntp_cval = val;
                self.tick_timers(env.clock_now_ns());
            }
            (3, 14) if self.is_v7() => {
                self.cntv_cval = val;
                self.tick_timers(env.clock_now_ns());
            }
            _ => env.cp15_unmodelled(0, opc1, crm, 0, true, val as u32),
        }
    }

    pub fn write(
        &mut self,
        env: &mut impl Env,
        crn: u8,
        opc1: u8,
        crm: u8,
        opc2: u8,
        val: u32,
    ) -> Cp15Effect {
        if self.is_v5() {
            if !Self::armv5_has(crn, opc1, crm, opc2) {
                env.cp15_unmodelled(crn, opc1, crm, opc2, true, val);
                return Cp15Effect::None;
            }
            if (crn, opc1, crm, opc2) == (1, 0, 0, 0) {
                self.sctlr = val & SCTLR_ARMV5_WRITABLE | SCTLR_ARMV5_ONES;
                return Cp15Effect::FlushTlb;
            }
        }
        match (crn, opc1, crm, opc2) {
            (0, 2, 0, 0) if self.is_v7() => {
                self.csselr = val & 0xf;
                Cp15Effect::None
            }
            (1, 0, 0, 0) => {
                let old = self.sctlr;
                if self.is_v7() {
                    self.sctlr = (val & !0x00c0_0078) | 0x00c0_0078;
                } else {
                    // Keep SBO bits [6:3] set as on ARM1176.
                    self.sctlr = (val & !0x78) | 0x78;
                }
                if (old ^ self.sctlr) & (SCTLR_M | SCTLR_XP | SCTLR_U) != 0 {
                    Cp15Effect::FlushTlb
                } else {
                    Cp15Effect::None
                }
            }
            (1, 0, 0, 1) => {
                self.actlr = val;
                Cp15Effect::None
            }
            (1, 0, 0, 2) => {
                self.cpacr = val;
                Cp15Effect::None
            }
            (2, 0, 0, 0) => {
                self.ttbr0 = val;
                Cp15Effect::FlushTlb
            }
            (2, 0, 0, 1) => {
                self.ttbr1 = val;
                Cp15Effect::FlushTlb
            }
            (2, 0, 0, 2) => {
                self.ttbcr = val & 0x7;
                Cp15Effect::FlushTlb
            }
            (3, 0, 0, 0) => {
                self.dacr = val;
                Cp15Effect::None
            }
            (5, 0, 0, 0) => {
                self.dfsr = val;
                Cp15Effect::None
            }
            (5, 0, 0, 1) => {
                self.ifsr = val;
                Cp15Effect::None
            }
            (5, 0, 1, 0) if self.is_v7() => Cp15Effect::None,
            (5, 0, 1, 1) if self.is_v7() => Cp15Effect::None,
            (6, 0, 0, 0) => {
                self.dfar = val;
                Cp15Effect::None
            }
            (6, 0, 0, 2) => {
                self.ifar = val;
                Cp15Effect::None
            }
            // Wait For Interrupt (ARMv6 CP15 c7, c0, 4)
            (7, 0, 0, 4) => Cp15Effect::WaitForInterrupt,
            // Cache / branch predictor / DSB / DMB / ISB maintenance (c7): no-ops in emulator
            (7, 0, _, _) => Cp15Effect::None,
            // TLB invalidation (c8)
            (8, 0, _, _) => Cp15Effect::FlushTlb,
            // Cache lockdown / TCM / PMU (c9, c10)
            (9, 0, _, _) => Cp15Effect::None,
            (10, 0, 2, 0) if self.is_v7() => {
                self.prrr = val;
                Cp15Effect::None
            }
            (10, 0, 2, 1) if self.is_v7() => {
                self.nmrr = val;
                Cp15Effect::None
            }
            (10, 0, _, _) => Cp15Effect::None,
            // Vector base address (c12); the monitor vector base is not modelled
            (12, 0, 0, 0) => {
                self.vbar = val & !0x1f;
                Cp15Effect::None
            }
            (12, 0, 0, 1) => Cp15Effect::None,
            // Process / Thread IDs (c13)
            (13, 0, 0, 0) => {
                self.fcseidr = val & 0xfe00_0000;
                Cp15Effect::FlushTlb
            }
            (13, 0, 0, 1) => {
                self.contextidr = val;
                Cp15Effect::FlushTlb
            }
            (13, 0, 0, 2) => {
                self.tpidrurw = val;
                Cp15Effect::None
            }
            (13, 0, 0, 3) => {
                self.tpidruro = val;
                Cp15Effect::None
            }
            (13, 0, 0, 4) => {
                self.tpidrprw = val;
                Cp15Effect::None
            }
            // ARMv7 Generic Timer (c14)
            (14, 0, 0, 0) if self.is_v7() => {
                self.cntfrq = val;
                Cp15Effect::None
            }
            (14, 0, 1, 0) if self.is_v7() => Cp15Effect::None, // CNTKCTL
            (14, 0, 2, 0) if self.is_v7() => {
                let now = self.timer_count(env.clock_now_ns());
                self.cntp_cval = now.wrapping_add(i64::from(val as i32) as u64);
                self.tick_timers(env.clock_now_ns());
                Cp15Effect::None
            }
            (14, 0, 2, 1) if self.is_v7() => {
                self.cntp_ctl = (self.cntp_ctl & TIMER_CTL_ISTATUS) | (val & 0x3);
                self.tick_timers(env.clock_now_ns());
                Cp15Effect::None
            }
            (14, 0, 3, 0) if self.is_v7() => {
                let now = self.timer_count(env.clock_now_ns());
                self.cntv_cval = now.wrapping_add(i64::from(val as i32) as u64);
                self.tick_timers(env.clock_now_ns());
                Cp15Effect::None
            }
            (14, 0, 3, 1) if self.is_v7() => {
                self.cntv_ctl = (self.cntv_ctl & TIMER_CTL_ISTATUS) | (val & 0x3);
                self.tick_timers(env.clock_now_ns());
                Cp15Effect::None
            }
            // Implementation defined (c15): peripheral port remap, perf counters
            (15, 0, 2, 4) => {
                self.ppremap = val;
                Cp15Effect::None
            }
            (15, 0, 12, 0) => {
                if val & (1 << 2) != 0 {
                    self.ccnt = 0;
                }
                self.pmnc = val & !0x6;
                Cp15Effect::None
            }
            (15, 0, 12, 1) => {
                self.ccnt = val;
                Cp15Effect::None
            }
            (15, 0, 12, 2 | 3) => Cp15Effect::None,
            _ => {
                env.cp15_unmodelled(crn, opc1, crm, opc2, true, val);
                Cp15Effect::None
            }
        }
    }
}
