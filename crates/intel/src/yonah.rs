//! Intel Yonah (family 6, model 14), the processor of the 945GM platform.
//!
//! The values were read from a Core Duo T2400 (signature 06E8h) in a
//! ThinkPad X60.

use femu_pc::{CpuModel, MsrSpec};

const SIGNATURE: u32 = 0x6e8;

/// `(leaf, subleaf)` to EAX, EBX, ECX, EDX.
const CPUID: &[((u32, u32), [u32; 4])] = &[
    (
        (0x0, 0),
        [0x0000_000a, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
    ),
    // Leaf 1: VMX (ECX bit 5) clear; the interpreter has no VMX instructions.
    ((0x1, 0), [SIGNATURE, 0x0002_0800, 0x0000_c189, 0xbfe9_fbff]),
    (
        (0x2, 0),
        [0x02b3_b001, 0x0000_00f0, 0x0000_0000, 0x2c04_307d],
    ),
    (
        (0x4, 0),
        [0x0400_0121, 0x01c0_003f, 0x0000_003f, 0x0000_0001],
    ),
    (
        (0x4, 1),
        [0x0400_0122, 0x01c0_003f, 0x0000_003f, 0x0000_0001],
    ),
    (
        (0x4, 2),
        [0x0400_4143, 0x01c0_003f, 0x0000_0fff, 0x0000_0001],
    ),
    (
        (0x5, 0),
        [0x0000_0040, 0x0000_0040, 0x0000_0003, 0x0002_2220],
    ),
    (
        (0x6, 0),
        [0x0000_0001, 0x0000_0002, 0x0000_0001, 0x0000_0000],
    ),
    (
        (0xa, 0),
        [0x0728_0201, 0x0000_0000, 0x0000_0000, 0x0000_0000],
    ),
    ((0x8000_0000, 0), [0x8000_0008, 0, 0, 0]),
    ((0x8000_0001, 0), [0, 0, 0, 0x0010_0000]),
    (
        (0x8000_0002, 0),
        [0x756e_6547, 0x2065_6e69, 0x6574_6e49, 0x2952_286c],
    ),
    (
        (0x8000_0003, 0),
        [0x5550_4320, 0x2020_2020, 0x2020_2020, 0x5420_2020],
    ),
    (
        (0x8000_0004, 0),
        [0x3030_3432, 0x2040_2020, 0x3338_2e31, 0x007a_4847],
    ),
    ((0x8000_0006, 0), [0, 0, 0x0800_6040, 0]),
    ((0x8000_0008, 0), [0x0000_2020, 0, 0, 0]),
];

const MAX_BASIC: u32 = 0xa;
const MAX_EXTENDED: u32 = 0x8000_0008;

fn cpuid(leaf: u32, subleaf: u32, _topology: femu_pc::CpuTopology) -> [u32; 4] {
    // A leaf past the maximum reads as the highest basic leaf.
    let leaf = match leaf {
        0x8000_0000.. if leaf > MAX_EXTENDED => MAX_BASIC,
        ..0x8000_0000 if leaf > MAX_BASIC => MAX_BASIC,
        _ => leaf,
    };
    // Only the cache leaf has subleaves.
    let subleaf = if leaf == 4 { subleaf } else { 0 };
    let entry = CPUID.iter().find(|(key, _)| *key == (leaf, subleaf));
    entry.map_or([0; 4], |(_, regs)| *regs)
}

/// Model-specific registers that exist on this processor. The values are
/// what a running system read back, not reset values, except that no
/// microcode update is loaded yet (8Bh) and the memory type ranges are off.
/// This processor has no no-eviction mode register (2E0h).
fn msrs() -> Vec<MsrSpec> {
    let mut msrs = vec![
        MsrSpec::package_ro(0x17, 0x0014_0000_d804_85ac), // IA32_PLATFORM_ID
        MsrSpec::rw(0x1b, 0x0000_0000_fee0_0800),         // IA32_APIC_BASE (BSP bit set on core 0)
        MsrSpec::ro(0x2a, 0x0000_0000_42c8_0000),         // MSR_EBL_CR_POWERON
        MsrSpec::rw(0x3a, 0).with_lock(1),                // IA32_FEATURE_CONTROL
        MsrSpec::rw(0x79, 0),                             // IA32_BIOS_UPDT_TRIG
        MsrSpec::rw(0x8b, 0),                             // IA32_BIOS_SIGN_ID
        MsrSpec::package_ro(0xcd, 0x0000_0000_0000_0133), // MSR_FSB_FREQ
        MsrSpec::package_ro(0xce, 0x2c13_0b00_3f53_8000), // MSR_PLATFORM_INFO
        MsrSpec::ro(0xfe, 0x0000_0000_0000_0508),         // IA32_MTRRCAP
        MsrSpec::package_ro(0x198, 0x0613_0b2c_0600_0b2c), // IA32_PERF_STATUS
        MsrSpec::package_rw(0x199, 0x0000_0000_0000_0b2c), // IA32_PERF_CTL
        MsrSpec::rw(0x19a, 0x0000_0000_0000_0002),        // IA32_CLOCK_MODULATION
        MsrSpec::rw(0x1a0, 0x0000_0003_6497_3488),        // IA32_MISC_ENABLE
        MsrSpec::rw(0x2ff, 0),                            // IA32_MTRR_DEF_TYPE
    ];
    // MTRRCAP.FIX. Preserve fixed-range programming for readback, not
    // cache timing. CAR tracks only the variable write-back ranges.
    msrs.extend(
        [0x250, 0x258, 0x259]
            .into_iter()
            .chain(0x268..=0x26f)
            .map(|index| MsrSpec::rw(index, 0)),
    );
    // Eight variable ranges, per MTRRcap (FEh), private to each core.
    msrs.extend((0x200..0x210).map(|index| MsrSpec::rw(index, 0)));
    msrs
}

/// A Core Duo T2400: 11 times a 166 MHz bus.
pub fn t2400() -> CpuModel {
    CpuModel {
        vendor: femu_pc::CpuVendor::Intel,
        signature: SIGNATURE,
        cpuid,
        msrs: msrs(),
        cores: 2,
        topology: Vec::new(),
        tsc_mhz: 1833,
        smm_format: femu_pc::SmmFormat::Intel,
    }
}
