//! ARM1176JZF-S (ARMv6) System Control Coprocessor (CP15).

use crate::Env;

/// SCTLR (c1, c0, 0) bits.
pub const SCTLR_M: u32 = 1 << 0; // MMU enable
pub const SCTLR_A: u32 = 1 << 1; // Alignment check
pub const SCTLR_C: u32 = 1 << 2; // Data cache enable
pub const SCTLR_W: u32 = 1 << 3; // Write buffer
pub const SCTLR_Z: u32 = 1 << 11; // Branch prediction
pub const SCTLR_I: u32 = 1 << 12; // Instruction cache enable
pub const SCTLR_V: u32 = 1 << 13; // High exception vectors (0xffff_0000)
pub const SCTLR_U: u32 = 1 << 22; // Unaligned data access model (ARMv6)
pub const SCTLR_XP: u32 = 1 << 23; // Subpage AP bits disabled (v6 page tables)
pub const SCTLR_EE: u32 = 1 << 25; // Exception endianness

/// ARM1176JZF-S CP15 state.
#[derive(Clone, Debug)]
pub struct Cp15 {
    /// Main ID Register: ARM1176JZF-S r0p7 (matches live MJ11 AST2500).
    pub midr: u32,
    /// Cache Type Register: 16 KiB I-cache, 16 KiB D-cache, 32-byte lines, 4-way.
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
    /// Vector Base Address Register (c12, c0, 0), Security Extensions.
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
    /// Peripheral Port Memory Remap Register (c15, c2, 4).
    pub ppremap: u32,
    /// Performance Monitor Control Register (c15, c12, 0).
    pub pmnc: u32,
    /// Cycle Counter Register (c15, c12, 1).
    pub ccnt: u32,
}

impl Default for Cp15 {
    fn default() -> Self {
        Self {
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
            vbar: 0,
            fcseidr: 0,
            contextidr: 0,
            tpidrurw: 0,
            tpidruro: 0,
            tpidrprw: 0,
            ppremap: 0,
            pmnc: 0,
            ccnt: 0,
        }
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
    pub fn mmu_enabled(&self) -> bool {
        self.sctlr & SCTLR_M != 0
    }

    pub fn high_vectors(&self) -> bool {
        self.sctlr & SCTLR_V != 0
    }

    pub fn xp_enabled(&self) -> bool {
        self.sctlr & SCTLR_XP != 0
    }

    pub fn read(&self, env: &mut impl Env, crn: u8, opc1: u8, crm: u8, opc2: u8) -> u32 {
        match (crn, opc1, crm, opc2) {
            // ID registers (c0)
            (0, 0, 0, 0) => self.midr,
            (0, 0, 0, 1) => self.ctr,
            (0, 0, 0, 2) => 0x0000_0000,     // TCM status
            (0, 0, 0, 3) => 0x0000_0000,     // TLB type
            (0, 0, 1, 0) => 0x0000_0111,     // ID_PFR0 (ARM + Thumb)
            (0, 0, 1, 1) => 0x0000_0011,     // ID_PFR1 (Prog model + Security)
            (0, 0, 1, 2) => 0x0000_0002,     // ID_DFR0
            (0, 0, 1, 3) => 0x0000_0000,     // ID_AFR0
            (0, 0, 1, 4) => 0x0113_0003,     // ID_MMFR0 (VMSAv6)
            (0, 0, 1, 5) => 0x1003_0302,     // ID_MMFR1
            (0, 0, 1, 6) => 0x0122_2110,     // ID_MMFR2
            (0, 0, 1, 7) => 0x0000_0000,     // ID_MMFR3
            (0, 0, 2, 0..=5) => 0x0000_0000, // ID_ISAR0..5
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
            (6, 0, 0, 0) => self.dfar,
            (6, 0, 0, 2) => self.ifar,
            // Cache/branch/TLB ops (c7) - test & clean returns Z=1 (done)
            (7, 0, 10, 3) | (7, 0, 14, 3) => 1 << 30,
            // Vector base address (c12)
            (12, 0, 0, 0) => self.vbar,
            // Process/thread IDs (c13)
            (13, 0, 0, 0) => self.fcseidr,
            (13, 0, 0, 1) => self.contextidr,
            (13, 0, 0, 2) => self.tpidrurw,
            (13, 0, 0, 3) => self.tpidruro,
            (13, 0, 0, 4) => self.tpidrprw,
            // Implementation defined (c15)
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

    pub fn write(
        &mut self,
        env: &mut impl Env,
        crn: u8,
        opc1: u8,
        crm: u8,
        opc2: u8,
        val: u32,
    ) -> Cp15Effect {
        match (crn, opc1, crm, opc2) {
            (1, 0, 0, 0) => {
                let old = self.sctlr;
                // Keep SBO bits [6:3] set as on ARM1176.
                self.sctlr = (val & !0x78) | 0x78;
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
                // TLB entries store their domain and check live DACR on hit.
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
            // Cache lockdown / TCM (c9, c10)
            (9 | 10, 0, _, _) => Cp15Effect::None,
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
