//! Intel Merom (Core 2 Duo, family 6, model 15), the processor of the GM965 platform.

use femu_pc::{CpuModel, MsrSpec};

const SIGNATURE: u32 = 0x06fb;

const CPUID: &[((u32, u32), [u32; 4])] = &[
    (
        (0x0, 0),
        [0x0000_000a, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
    ),
    // Leaf 1: signature 06FBh, 2 logical processors, SSE3/SSSE3/EST/TM2. VMX
    // (ECX bit 5) clear; the interpreter has no VMX instructions.
    ((0x1, 0), [SIGNATURE, 0x0002_0800, 0x0000_e39d, 0xbfeb_fbff]),
    (
        (0x2, 0),
        [0x05b0_b101, 0x0056_57f0, 0x0000_0000, 0x2cb4_3049],
    ),
    // L1D, L1I, L2 (4 MiB, 16-way)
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
        [0x0400_4143, 0x03c0_003f, 0x0000_0fff, 0x0000_0001],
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
        [0x0728_0202, 0x0000_0000, 0x0000_0000, 0x0000_0000],
    ),
    ((0x8000_0000, 0), [0x8000_0008, 0, 0, 0]),
    // Leaf 8000_0001: EDX bit 29 = LM (Intel 64), bit 20 = NX, bit 11 = SYSCALL
    ((0x8000_0001, 0), [0, 0, 0x0000_0001, 0x2010_0800]),
    (
        (0x8000_0002, 0),
        [0x6574_6e49, 0x2952_286c, 0x726f_4320, 0x3228_6565],
    ),
    (
        (0x8000_0003, 0),
        [0x7544_2029, 0x5043_206f, 0x2020_2055, 0x3754_2020],
    ),
    (
        (0x8000_0004, 0),
        [0x2030_3033, 0x2e32_2040, 0x4730_3030, 0x0000_7a48],
    ),
    ((0x8000_0006, 0), [0, 0, 0x1000_8040, 0]),
    // 36-bit physical, 48-bit virtual address space
    ((0x8000_0008, 0), [0x0000_3024, 0, 0, 0]),
];

const MAX_BASIC: u32 = 0xa;
const MAX_EXTENDED: u32 = 0x8000_0008;

fn cpuid(leaf: u32, subleaf: u32, _topology: femu_pc::CpuTopology) -> [u32; 4] {
    let leaf = match leaf {
        0x8000_0000.. if leaf > MAX_EXTENDED => MAX_BASIC,
        ..0x8000_0000 if leaf > MAX_BASIC => MAX_BASIC,
        _ => leaf,
    };
    let subleaf = if leaf == 4 { subleaf } else { 0 };
    let entry = CPUID.iter().find(|(key, _)| *key == (leaf, subleaf));
    entry.map_or([0; 4], |(_, regs)| *regs)
}

fn msrs() -> Vec<MsrSpec> {
    let mut msrs = vec![
        MsrSpec::package_ro(0x17, 0x001c_0000_0000_0000), // IA32_PLATFORM_ID (mobile Socket P)
        MsrSpec::rw(0x1b, 0x0000_0000_fee0_0800),         // IA32_APIC_BASE
        MsrSpec::ro(0x2a, 0x0000_0000_42c8_0000),         // MSR_EBL_CR_POWERON
        MsrSpec::rw(0x3a, 0).with_lock(1),                // IA32_FEATURE_CONTROL
        MsrSpec::rw(0x79, 0),                             // IA32_BIOS_UPDT_TRIG
        MsrSpec::rw(0x8b, 0),                             // IA32_BIOS_SIGN_ID
        MsrSpec::package_ro(0xcd, 0x0000_0000_0000_0102), // MSR_FSB_FREQ (2 = 800 MHz)
        MsrSpec::package_ro(0xce, 0x0a1c_0600_0a1c_0600), // MSR_PLATFORM_INFO
        MsrSpec::ro(0xfe, 0x0000_0000_0000_0508),         // IA32_MTRRCAP
        MsrSpec::package_ro(0x198, 0x0616_0a28_0600_0a28), // IA32_PERF_STATUS
        MsrSpec::package_rw(0x199, 0x0000_0000_0000_0a28), // IA32_PERF_CTL
        MsrSpec::rw(0x19a, 0x0000_0000_0000_0002),        // IA32_CLOCK_MODULATION
        MsrSpec::rw(0x1a0, 0x0000_0003_6497_3488),        // IA32_MISC_ENABLE
        MsrSpec::rw(0x2ff, 0),                            // IA32_MTRR_DEF_TYPE
        MsrSpec::rw(0xc000_0080, 0),                      // IA32_EFER
    ];
    // Fixed-range MTRRs + 8 variable ranges.
    msrs.push(MsrSpec::rw(0x250, 0));
    msrs.push(MsrSpec::rw(0x258, 0));
    msrs.push(MsrSpec::rw(0x259, 0));
    msrs.extend((0x268..=0x26f).map(|index| MsrSpec::rw(index, 0)));
    msrs.extend((0x200..0x210).map(|index| MsrSpec::rw(index, 0)));
    msrs
}

/// A Core 2 Duo T7300: 10 times a 200 MHz (800 MT/s) bus.
pub fn t7300() -> CpuModel {
    CpuModel {
        vendor: femu_pc::CpuVendor::Intel,
        signature: SIGNATURE,
        cpuid,
        msrs: msrs(),
        cores: 2,
        topology: Vec::new(),
        tsc_mhz: 2000,
        smm_format: femu_pc::SmmFormat::Intel,
    }
}
