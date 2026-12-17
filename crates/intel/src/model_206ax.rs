//! Intel Sandy Bridge (2nd generation Core, family 6, model 42), the
//! processor of the ThinkPad X220.
//!
//! CPUID leaves and MSR reset values were read from a Core i5-2540M
//! (stepping 7, microcode revision 0x2f) running coreboot.

use femu_pc::{CpuModel, CpuTopology, CpuVendor, MsrSpec};

const SIGNATURE: u32 = 0x0002_06a7;

const CPUID: &[((u32, u32), [u32; 4])] = &[
    (
        (0x0, 0),
        [0x0000_000d, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
    ),
    // Leaf 1: 16 addressable logical processor IDs, SSE4.2/AES/PCLMULQDQ/x2APIC.
    // AVX, SMX and VMX are clear: the interpreter has none of their instructions.
    ((0x1, 0), [SIGNATURE, 0x0110_0800, 0x0fba_e39f, 0xbfeb_fbff]),
    (
        (0x2, 0),
        [0x7603_5a01, 0x00f0_b2ff, 0x0000_0000, 0x00ca_0000],
    ),
    // Deterministic cache parameters: L1D, L1I, L2 (256 KiB), L3 (3 MiB).
    (
        (0x4, 0),
        [0x1c00_4121, 0x01c0_003f, 0x0000_003f, 0x0000_0000],
    ),
    (
        (0x4, 1),
        [0x1c00_4122, 0x01c0_003f, 0x0000_003f, 0x0000_0000],
    ),
    (
        (0x4, 2),
        [0x1c00_4143, 0x01c0_003f, 0x0000_01ff, 0x0000_0000],
    ),
    (
        (0x4, 3),
        [0x1c03_c163, 0x02c0_003f, 0x0000_0fff, 0x0000_0006],
    ),
    (
        (0x5, 0),
        [0x0000_0040, 0x0000_0040, 0x0000_0003, 0x0002_1120],
    ),
    (
        (0x6, 0),
        [0x0000_0077, 0x0000_0002, 0x0000_0009, 0x0000_0000],
    ),
    (
        (0x7, 0),
        [0x0000_0000, 0x0000_0000, 0x0000_0000, 0x9c00_0400],
    ),
    (
        (0xa, 0),
        [0x0730_0403, 0x0000_0000, 0x0000_0000, 0x0000_0603],
    ),
    // Extended topology: 2 threads per core, 4 logical processors per package.
    // EDX (x2APIC ID) is filled in per processor by the machine.
    (
        (0xb, 0),
        [0x0000_0001, 0x0000_0002, 0x0000_0100, 0x0000_0000],
    ),
    (
        (0xb, 1),
        [0x0000_0004, 0x0000_0004, 0x0000_0201, 0x0000_0000],
    ),
    (
        (0xb, 2),
        [0x0000_0000, 0x0000_0000, 0x0000_0002, 0x0000_0000],
    ),
    // Leaf 0xd.0..1: XSAVE of x87 and SSE state, 576 bytes. The interpreter has
    // no AVX, so there is no YMM component.
    (
        (0xd, 0),
        [0x0000_0003, 0x0000_0240, 0x0000_0240, 0x0000_0000],
    ),
    (
        (0xd, 1),
        [0x0000_0001, 0x0000_0000, 0x0000_0000, 0x0000_0000],
    ),
    ((0x8000_0000, 0), [0x8000_0008, 0, 0, 0]),
    // LAHF, SYSCALL, NX, RDTSCP, Intel 64.
    ((0x8000_0001, 0), [0, 0, 0x0000_0001, 0x2810_0800]),
    // "        Intel(R) Core(TM) i5-2540M CPU @ 2.60GHz"
    (
        (0x8000_0002, 0),
        [0x2020_2020, 0x4920_2020, 0x6c65_746e, 0x2029_5228],
    ),
    (
        (0x8000_0003, 0),
        [0x6572_6f43, 0x294d_5428, 0x2d35_6920, 0x3034_3532],
    ),
    (
        (0x8000_0004, 0),
        [0x5043_204d, 0x2040_2055, 0x3036_2e32, 0x007a_4847],
    ),
    ((0x8000_0006, 0), [0, 0, 0x0100_6040, 0]),
    ((0x8000_0007, 0), [0, 0, 0, 0x0000_0100]),
    // 36-bit physical, 48-bit virtual address space.
    ((0x8000_0008, 0), [0x0000_3024, 0, 0, 0]),
];

const MAX_BASIC: u32 = 0xd;
const MAX_EXTENDED: u32 = 0x8000_0008;

fn cpuid(leaf: u32, subleaf: u32, _topology: CpuTopology) -> [u32; 4] {
    let leaf = match leaf {
        0x8000_0000.. if leaf > MAX_EXTENDED => MAX_BASIC,
        ..0x8000_0000 if leaf > MAX_BASIC => MAX_BASIC,
        _ => leaf,
    };
    let subleaf = if matches!(leaf, 4 | 0xb | 0xd) {
        subleaf
    } else {
        0
    };
    let entry = CPUID.iter().find(|(key, _)| *key == (leaf, subleaf));
    entry.map_or([0; 4], |(_, regs)| *regs)
}

/// Variable-range MTRR pairs (IA32_MTRRCAP.VCNT).
const VARIABLE_MTRRS: u32 = 10;

fn msrs() -> Vec<MsrSpec> {
    let mut msrs = vec![
        MsrSpec::package_ro(0x17, 0x0010_0000_0000_0000), // IA32_PLATFORM_ID (platform 4)
        MsrSpec::rw(0x1b, 0x0000_0000_fee0_0800),         // IA32_APIC_BASE
        // MSR_CORE_THREAD_COUNT: 2 cores, 4 threads.
        MsrSpec::package_ro(0x35, 0x0000_0000_0002_0004),
        MsrSpec::rw(0x3a, 0).with_lock(1), // IA32_FEATURE_CONTROL
        MsrSpec::rw(0x79, 0),              // IA32_BIOS_UPDT_TRIG
        MsrSpec::rw(0x8b, 0),              // IA32_BIOS_SIGN_ID
        // MSR_PLATFORM_INFO: max non-turbo ratio 26 (2.6 GHz at 100 MHz
        // BCLK), max efficiency ratio 8, programmable TDP/ratio limits.
        MsrSpec::package_ro(0xce, 0x0000_0800_6001_1a00),
        // MSR_PKG_CST_CONFIG_CONTROL, locked by bit 15.
        MsrSpec::rw(0xe2, 0x0000_0000_0000_0405).with_lock(1 << 15),
        MsrSpec::rw(0xe4, 0), // MSR_PMG_IO_CAPTURE_BASE
        // IA32_MTRRCAP: SMRR, write-combining, fixed ranges, 10 variable.
        MsrSpec::ro(0xfe, 0x0000_0000_0000_0d00 | u64::from(VARIABLE_MTRRS)),
        MsrSpec::package_rw(0x194, 0x0000_0000_0001_0000), // MSR_FLEX_RATIO
        MsrSpec::package_ro(0x198, 0x0000_25f3_0000_1a00), // IA32_PERF_STATUS
        MsrSpec::package_rw(0x199, 0x0000_0000_0000_1a00), // IA32_PERF_CTL
        MsrSpec::rw(0x1a0, 0x0000_0000_0085_0089),         // IA32_MISC_ENABLE
        // MSR_TEMPERATURE_TARGET: TjMax 100 C.
        MsrSpec::package_rw(0x1a2, 0x0000_0000_0064_0000),
        MsrSpec::package_rw(0x1aa, 0x0000_0000_0040_0000), // MSR_MISC_PWR_MGMT
        MsrSpec::package_rw(0x1ad, 0x0000_0000_1f1f_1f21), // MSR_TURBO_RATIO_LIMIT
        MsrSpec::rw(0x1b0, 0x0000_0000_0000_0006),         // IA32_ENERGY_PERF_BIAS
        MsrSpec::package_rw(0x1fc, 0x0000_0000_0004_005d), // MSR_POWER_CTL
        MsrSpec::rw(0x2ff, 0),                             // IA32_MTRR_DEF_TYPE
        MsrSpec::rw(0x2e0, 0),                             // no-eviction mode
        MsrSpec::package_rw(0x601, 0x0010_1494_8000_0310), // PP0_CURRENT_CONFIG
        MsrSpec::package_ro(0x606, 0x0000_0000_000a_1003), // MSR_RAPL_POWER_UNIT
        MsrSpec::package_rw(0x610, 0x0000_815e_0020_8118), // MSR_PKG_POWER_LIMIT
        MsrSpec::package_ro(0x614, 0x0010_01c0_00c0_0118), // MSR_PKG_POWER_SKU
        MsrSpec::rw(0xc000_0080, 0),                       // IA32_EFER
    ];
    // Fixed-range MTRRs, SMRR, and the variable ranges.
    msrs.push(MsrSpec::rw(0x250, 0));
    msrs.push(MsrSpec::rw(0x258, 0));
    msrs.push(MsrSpec::rw(0x259, 0));
    msrs.extend((0x268..=0x26f).map(|index| MsrSpec::rw(index, 0)));
    msrs.push(MsrSpec::rw(0x1f2, 0)); // IA32_SMRR_PHYSBASE
    msrs.push(MsrSpec::rw(0x1f3, 0)); // IA32_SMRR_PHYSMASK
    msrs.extend((0x200..0x200 + 2 * VARIABLE_MTRRS).map(|index| MsrSpec::rw(index, 0)));
    msrs
}

/// A Core i5-2540M: two cores with two threads each, 26 times a 100 MHz
/// base clock.
pub fn i5_2540m() -> CpuModel {
    CpuModel {
        vendor: CpuVendor::Intel,
        signature: SIGNATURE,
        cpuid,
        msrs: msrs(),
        cores: 4,
        topology: Vec::new(),
        tsc_mhz: 2600,
        smm_format: femu_pc::SmmFormat::Intel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_clamps_leaves_and_keeps_subleaves() {
        let topo = CpuTopology::flat(0, 4);
        assert_eq!(cpuid(1, 7, topo)[0], SIGNATURE);
        assert_eq!(cpuid(4, 3, topo)[0], 0x1c03_c163);
        assert_eq!(cpuid(0xb, 1, topo)[1], 4);
        // Leaves past the maximum return the highest basic leaf.
        assert_eq!(cpuid(0x20, 0, topo), cpuid(0xd, 0, topo));
        assert_eq!(cpuid(0x8000_0008, 0, topo)[0] & 0xff, 36);
    }
}
