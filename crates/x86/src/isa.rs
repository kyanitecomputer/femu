//! The CPUID feature flags that promise instructions, and which of them the
//! interpreter has semantics for.
//!
//! A CPU model may advertise an [`Extension`] only if its [`Support`] is
//! [`Support::advertisable`] and its prerequisites are advertised too
//! ([`mismatches`]): software that tests a flag before using an
//! instruction (the Go runtime's AES hash, glibc's string functions, kernel
//! crypto) would otherwise stop the machine on an instruction it was told
//! exists. `tests/isa.rs` decodes the 0F, 0F38 and 0F3A opcode maps in
//! their legacy and VEX encodings, executes every instruction found and keeps
//! each [`Support`] value true.

use iced_x86::CpuidFeature as F;

/// A CPUID output register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Register {
    Eax,
    Ebx,
    Ecx,
    Edx,
}

/// One feature flag: bit `bit` of `register` in `CPUID.(leaf, subleaf)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuidBit {
    pub leaf: u32,
    pub subleaf: u32,
    pub register: Register,
    pub bit: u8,
}

impl CpuidBit {
    /// Whether the flag is set in `[EAX, EBX, ECX, EDX]`.
    pub const fn is_set(self, regs: [u32; 4]) -> bool {
        regs[self.register as usize] & (1 << self.bit) != 0
    }
}

/// How much of an extension the interpreter implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    /// Every instruction of the extension has semantics.
    Complete,
    /// Part of the x86-64 baseline. Compilers emit these instructions without
    /// testing CPUID, so clearing the flag would not keep a guest away from
    /// the missing ones; those stop the machine as unimplemented.
    Baseline,
    /// Some instructions have no semantics. No CPU model may advertise it.
    Incomplete,
    /// Every instruction has semantics, but not all of the behavior the
    /// extension promises (a privilege check or an MSR). No CPU model may
    /// advertise it.
    Inexact,
}

impl Support {
    /// Whether a CPU model may advertise an extension with this support.
    pub const fn advertisable(self) -> bool {
        matches!(self, Self::Complete | Self::Baseline)
    }
}

macro_rules! extensions {
    ($(
        $(#[$doc:meta])*
        $name:ident = ($leaf:expr, $subleaf:expr, $register:ident, $bit:expr),
            [$($feature:ident),+], $support:ident;
    )*) => {
        /// A CPUID feature flag that promises instructions.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Extension {
            $($(#[$doc])* $name,)*
        }

        impl Extension {
            /// Every extension, in CPUID leaf order.
            pub const ALL: &[Extension] = &[$(Self::$name),*];

            /// The flag that advertises the extension.
            pub const fn cpuid(self) -> CpuidBit {
                match self {
                    $(Self::$name => CpuidBit {
                        leaf: $leaf,
                        subleaf: $subleaf,
                        register: Register::$register,
                        bit: $bit,
                    },)*
                }
            }

            /// The instruction classes, as `iced-x86` names them, that the
            /// flag promises.
            pub const fn instructions(self) -> &'static [F] {
                match self {
                    $(Self::$name => &[$(F::$feature),+],)*
                }
            }

            /// How much of the extension the interpreter implements.
            pub const fn support(self) -> Support {
                match self {
                    $(Self::$name => Support::$support,)*
                }
            }
        }
    };
}

extensions! {
    Fpu = (0x1, 0, Edx, 0), [FPU, FPU287, FPU387], Baseline;
    Tsc = (0x1, 0, Edx, 4), [TSC], Complete;
    Msr = (0x1, 0, Edx, 5), [MSR], Complete;
    Cx8 = (0x1, 0, Edx, 8), [CX8], Complete;
    /// SYSENTER and SYSEXIT.
    Sep = (0x1, 0, Edx, 11), [SEP], Complete;
    Cmov = (0x1, 0, Edx, 15), [CMOV], Baseline;
    Clfsh = (0x1, 0, Edx, 19), [CLFSH], Complete;
    Mmx = (0x1, 0, Edx, 23), [MMX], Baseline;
    Fxsr = (0x1, 0, Edx, 24), [FXSR], Complete;
    Sse = (0x1, 0, Edx, 25), [SSE], Baseline;
    Sse2 = (0x1, 0, Edx, 26), [SSE2], Baseline;
    Sse3 = (0x1, 0, Ecx, 0), [SSE3], Complete;
    Pclmulqdq = (0x1, 0, Ecx, 1), [PCLMULQDQ], Complete;
    Monitor = (0x1, 0, Ecx, 3), [MONITOR], Complete;
    Vmx = (0x1, 0, Ecx, 5), [VMX, INVEPT, INVVPID], Incomplete;
    Smx = (0x1, 0, Ecx, 6), [SMX], Incomplete;
    Ssse3 = (0x1, 0, Ecx, 9), [SSSE3], Complete;
    Fma = (0x1, 0, Ecx, 12), [FMA], Incomplete;
    Cx16 = (0x1, 0, Ecx, 13), [CMPXCHG16B], Complete;
    Sse41 = (0x1, 0, Ecx, 19), [SSE4_1], Complete;
    Sse42 = (0x1, 0, Ecx, 20), [SSE4_2], Complete;
    Movbe = (0x1, 0, Ecx, 22), [MOVBE], Complete;
    Popcnt = (0x1, 0, Ecx, 23), [POPCNT], Complete;
    Aes = (0x1, 0, Ecx, 25), [AES], Complete;
    Xsave = (0x1, 0, Ecx, 26), [XSAVE], Complete;
    Avx = (0x1, 0, Ecx, 28), [AVX], Incomplete;
    F16c = (0x1, 0, Ecx, 29), [F16C], Incomplete;
    Rdrand = (0x1, 0, Ecx, 30), [RDRAND], Complete;
    Fsgsbase = (0x7, 0, Ebx, 0), [FSGSBASE], Complete;
    Bmi1 = (0x7, 0, Ebx, 3), [BMI1], Complete;
    /// XTEST, which iced files under HLE or RTM.
    Hle = (0x7, 0, Ebx, 4), [HLE_or_RTM], Incomplete;
    Avx2 = (0x7, 0, Ebx, 5), [AVX2], Incomplete;
    Bmi2 = (0x7, 0, Ebx, 8), [BMI2], Complete;
    Invpcid = (0x7, 0, Ebx, 10), [INVPCID], Complete;
    Rtm = (0x7, 0, Ebx, 11), [RTM, HLE_or_RTM], Incomplete;
    Mpx = (0x7, 0, Ebx, 14), [MPX], Incomplete;
    Avx512f = (0x7, 0, Ebx, 16), [AVX512F], Incomplete;
    Avx512dq = (0x7, 0, Ebx, 17), [AVX512DQ], Incomplete;
    Rdseed = (0x7, 0, Ebx, 18), [RDSEED], Complete;
    Adx = (0x7, 0, Ebx, 19), [ADX], Complete;
    /// CLAC and STAC.
    Smap = (0x7, 0, Ebx, 20), [SMAP], Complete;
    Avx512ifma = (0x7, 0, Ebx, 21), [AVX512_IFMA], Incomplete;
    Clflushopt = (0x7, 0, Ebx, 23), [CLFLUSHOPT], Complete;
    Clwb = (0x7, 0, Ebx, 24), [CLWB], Complete;
    Avx512pf = (0x7, 0, Ebx, 26), [AVX512PF], Incomplete;
    Avx512er = (0x7, 0, Ebx, 27), [AVX512ER], Incomplete;
    Avx512cd = (0x7, 0, Ebx, 28), [AVX512CD], Incomplete;
    Sha = (0x7, 0, Ebx, 29), [SHA], Complete;
    Avx512bw = (0x7, 0, Ebx, 30), [AVX512BW], Incomplete;
    Avx512vl = (0x7, 0, Ebx, 31), [AVX512VL], Incomplete;
    Prefetchwt1 = (0x7, 0, Ecx, 0), [PREFETCHWT1], Incomplete;
    Avx512vbmi = (0x7, 0, Ecx, 1), [AVX512_VBMI], Incomplete;
    /// RDPKRU and WRPKRU.
    Pku = (0x7, 0, Ecx, 3), [PKU], Incomplete;
    Waitpkg = (0x7, 0, Ecx, 5), [WAITPKG], Incomplete;
    Avx512vbmi2 = (0x7, 0, Ecx, 6), [AVX512_VBMI2], Incomplete;
    /// Shadow stacks.
    CetSs = (0x7, 0, Ecx, 7), [CET_SS], Incomplete;
    Gfni = (0x7, 0, Ecx, 8), [GFNI], Incomplete;
    Vaes = (0x7, 0, Ecx, 9), [VAES], Incomplete;
    Vpclmulqdq = (0x7, 0, Ecx, 10), [VPCLMULQDQ], Incomplete;
    Avx512vnni = (0x7, 0, Ecx, 11), [AVX512_VNNI], Incomplete;
    Avx512bitalg = (0x7, 0, Ecx, 12), [AVX512_BITALG], Incomplete;
    Avx512vpopcntdq = (0x7, 0, Ecx, 14), [AVX512_VPOPCNTDQ], Incomplete;
    Rdpid = (0x7, 0, Ecx, 22), [RDPID], Complete;
    /// Key Locker.
    Kl = (0x7, 0, Ecx, 23), [KL, AESKLE, WIDE_KL], Incomplete;
    Cldemote = (0x7, 0, Ecx, 25), [CLDEMOTE], Incomplete;
    Movdiri = (0x7, 0, Ecx, 27), [MOVDIRI], Incomplete;
    Movdir64b = (0x7, 0, Ecx, 28), [MOVDIR64B], Incomplete;
    Enqcmd = (0x7, 0, Ecx, 29), [ENQCMD], Incomplete;
    Avx5124vnniw = (0x7, 0, Edx, 2), [AVX512_4VNNIW], Incomplete;
    Avx5124fmaps = (0x7, 0, Edx, 3), [AVX512_4FMAPS], Incomplete;
    Uintr = (0x7, 0, Edx, 5), [UINTR], Incomplete;
    Avx512vp2intersect = (0x7, 0, Edx, 8), [AVX512_VP2INTERSECT], Incomplete;
    Serialize = (0x7, 0, Edx, 14), [SERIALIZE], Complete;
    Tsxldtrk = (0x7, 0, Edx, 16), [TSXLDTRK], Incomplete;
    Pconfig = (0x7, 0, Edx, 18), [PCONFIG], Incomplete;
    /// ENDBR32 and ENDBR64.
    CetIbt = (0x7, 0, Edx, 20), [CET_IBT], Complete;
    AmxBf16 = (0x7, 0, Edx, 22), [AMX_BF16], Incomplete;
    Avx512fp16 = (0x7, 0, Edx, 23), [AVX512_FP16], Incomplete;
    AmxTile = (0x7, 0, Edx, 24), [AMX_TILE], Incomplete;
    AmxInt8 = (0x7, 0, Edx, 25), [AMX_INT8], Incomplete;
    AvxVnni = (0x7, 1, Eax, 4), [AVX_VNNI], Incomplete;
    Avx512bf16 = (0x7, 1, Eax, 5), [AVX512_BF16], Incomplete;
    Cmpccxadd = (0x7, 1, Eax, 7), [CMPCCXADD], Incomplete;
    Hreset = (0x7, 1, Eax, 22), [HRESET], Incomplete;
    AvxIfma = (0x7, 1, Eax, 23), [AVX_IFMA], Incomplete;
    AvxVnniInt8 = (0x7, 1, Edx, 4), [AVX_VNNI_INT8], Incomplete;
    AvxNeConvert = (0x7, 1, Edx, 5), [AVX_NE_CONVERT], Incomplete;
    Xsaveopt = (0xd, 1, Eax, 0), [XSAVEOPT], Complete;
    Xsavec = (0xd, 1, Eax, 1), [XSAVEC], Complete;
    /// XSAVES and XRSTORS run as XSAVEC and XRSTOR: no CPL check, and
    /// IA32_XSS is ignored.
    Xsaves = (0xd, 1, Eax, 3), [XSAVES], Inexact;
    /// VMRUN, VMLOAD, VMSAVE, CLGI, INVLPGA and VMMCALL, and STGI, which
    /// SKINIT also provides.
    Svm = (0x8000_0001, 0, Ecx, 2), [SVM, SKINIT_or_SVM], Incomplete;
    /// LZCNT (AMD's ABM flag; POPCNT has its own).
    Lzcnt = (0x8000_0001, 0, Ecx, 5), [LZCNT], Complete;
    Sse4a = (0x8000_0001, 0, Ecx, 6), [SSE4A], Complete;
    /// PREFETCH and PREFETCHW (AMD's 3DNowPrefetch flag).
    Prefetchw = (0x8000_0001, 0, Ecx, 8), [PREFETCHW], Complete;
    Xop = (0x8000_0001, 0, Ecx, 11), [XOP], Incomplete;
    /// SKINIT and STGI, which iced files under SKINIT or SVM.
    Skinit = (0x8000_0001, 0, Ecx, 12), [SKINIT_or_SVM], Incomplete;
    Lwp = (0x8000_0001, 0, Ecx, 15), [LWP], Incomplete;
    Fma4 = (0x8000_0001, 0, Ecx, 16), [FMA4], Incomplete;
    Tbm = (0x8000_0001, 0, Ecx, 21), [TBM], Incomplete;
    Monitorx = (0x8000_0001, 0, Ecx, 29), [MONITORX], Complete;
    /// SYSCALL and SYSRET.
    Syscall = (0x8000_0001, 0, Edx, 11), [SYSCALL], Complete;
    Rdtscp = (0x8000_0001, 0, Edx, 27), [RDTSCP], Complete;
    D3nowExt = (0x8000_0001, 0, Edx, 30), [D3NOWEXT], Incomplete;
    D3now = (0x8000_0001, 0, Edx, 31), [D3NOW], Incomplete;
    Clzero = (0x8000_0008, 0, Ebx, 0), [CLZERO], Complete;
    /// INVLPGB and TLBSYNC.
    Invlpgb = (0x8000_0008, 0, Ebx, 3), [INVLPGB], Incomplete;
    Rdpru = (0x8000_0008, 0, Ebx, 4), [RDPRU], Complete;
    Mcommit = (0x8000_0008, 0, Ebx, 8), [MCOMMIT], Incomplete;
    Wbnoinvd = (0x8000_0008, 0, Ebx, 9), [WBNOINVD], Complete;
    /// VMGEXIT.
    SevEs = (0x8000_001f, 0, Eax, 3), [SEV_ES], Incomplete;
    /// PVALIDATE, RMPUPDATE, RMPADJUST and PSMASH.
    SevSnp = (0x8000_001f, 0, Eax, 4), [SEV_SNP, RMPQUERY], Incomplete;
}

impl Extension {
    /// Whether `cpuid` sets this extension's flag, reading only leaves and
    /// subleaves the processor reports as present.
    pub fn advertised(self, cpuid: &mut impl FnMut(u32, u32) -> [u32; 4]) -> bool {
        let bit = self.cpuid();
        let range = if bit.leaf >= 0x8000_0000 {
            0x8000_0000
        } else {
            0
        };
        if bit.leaf > cpuid(range, 0)[0] {
            return false;
        }
        // Leaf 7 reports its last subleaf in EAX; leaf 0xd subleaf 1 always exists.
        if bit.leaf == 0x7 && bit.subleaf > cpuid(0x7, 0)[0] {
            return false;
        }
        bit.is_set(cpuid(bit.leaf, bit.subleaf))
    }
}

/// Flags that need another flag: the instructions or the state they use
/// belong to the other extension (VEX encoding to AVX, YMM state to XSAVE).
const PREREQUISITES: &[(Extension, Extension)] = {
    use Extension::*;
    &[
        (Fxsr, Fpu),
        (Sse, Fxsr),
        (Sse2, Sse),
        (Sse3, Sse2),
        (Ssse3, Sse2),
        (Sse41, Sse2),
        (Sse42, Sse2),
        (Pclmulqdq, Sse2),
        (Aes, Sse2),
        (Sha, Sse2),
        (Gfni, Sse2),
        (Xsave, Fxsr),
        (Xsaveopt, Xsave),
        (Xsavec, Xsave),
        (Xsaves, Xsave),
        (Avx, Xsave),
        (Mpx, Xsave),
        (Pku, Xsave),
        (Fma, Avx),
        (F16c, Avx),
        (Avx2, Avx),
        (Vaes, Avx),
        (Vpclmulqdq, Avx),
        (AvxVnni, Avx),
        (AvxIfma, Avx),
        (AvxVnniInt8, Avx),
        (AvxNeConvert, Avx),
        (Avx512f, Avx),
        (Avx512dq, Avx512f),
        (Avx512ifma, Avx512f),
        (Avx512pf, Avx512f),
        (Avx512er, Avx512f),
        (Avx512cd, Avx512f),
        (Avx512bw, Avx512f),
        (Avx512vl, Avx512f),
        (Avx512vbmi, Avx512f),
        (Avx5124vnniw, Avx512f),
        (Avx5124fmaps, Avx512f),
        (Avx512vpopcntdq, Avx512f),
        (Avx512vbmi2, Avx512vl),
        (Avx512vnni, Avx512vl),
        (Avx512bitalg, Avx512vl),
        (Avx512vp2intersect, Avx512vl),
        (Avx512bf16, Avx512vl),
        (Avx512fp16, Avx512bw),
        (Enqcmd, Xsaves),
        (AmxBf16, AmxTile),
        (AmxInt8, AmxTile),
    ]
};

/// The user state components above SSE and the extension that owns each.
const XSAVE_COMPONENTS: [(u8, Extension); 7] = [
    (2, Extension::Avx),
    (3, Extension::Mpx),
    (4, Extension::Mpx),
    (5, Extension::Avx512f),
    (6, Extension::Avx512f),
    (7, Extension::Avx512f),
    (9, Extension::Pku),
];

/// The XCR0 bits the interpreter keeps state for: x87, SSE and YMM.
pub const XCR0_IMPLEMENTED: u64 = 0b111;

/// XCR0 bits up to the highest the interpreter keeps state for.
const XCR0_BITS: usize = (u64::BITS - XCR0_IMPLEMENTED.leading_zeros()) as usize;

/// The XSAVE state a processor supports, read from its CPUID leaf 0xd once,
/// when the machine is built. Executing XSETBV or CPUID then needs no CPUID
/// call of its own, which would show up in the access trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XsaveLayout {
    /// The XCR0 bits XSETBV accepts: CPUID 0xd.0 EDX:EAX, limited to
    /// [`XCR0_IMPLEMENTED`].
    supported: u64,
    /// Where the area of each component ends (0xd.i EBX + EAX), by XCR0
    /// bit. The legacy region and header hold x87 and SSE in 576 bytes.
    ends: [u32; XCR0_BITS],
}

impl XsaveLayout {
    /// The layout `cpuid` reports, or `None` if it does not advertise XSAVE
    /// or has no leaf 0xd.
    pub fn from_cpuid(mut cpuid: impl FnMut(u32, u32) -> [u32; 4]) -> Option<Self> {
        if !Extension::Xsave.advertised(&mut cpuid) || cpuid(0, 0)[0] < 0xd {
            return None;
        }
        let [eax, _, _, edx] = cpuid(0xd, 0);
        let supported = (u64::from(edx) << 32 | u64::from(eax)) & XCR0_IMPLEMENTED;
        let ends = core::array::from_fn(|bit| {
            if bit >= 2 && supported >> bit & 1 != 0 {
                let [size, offset, ..] = cpuid(0xd, bit as u32);
                offset + size
            } else {
                576
            }
        });
        Some(Self { supported, ends })
    }

    /// The XCR0 bits XSETBV accepts.
    pub fn supported(self) -> u64 {
        self.supported
    }

    /// CPUID 0xd.0 EBX: the size of the area for the components `xcr0`
    /// enables.
    pub fn size(self, xcr0: u64) -> u32 {
        (0..XCR0_BITS)
            .filter(|bit| xcr0 >> bit & 1 != 0)
            .map(|bit| self.ends[bit])
            .fold(576, u32::max)
    }
}

/// Where a CPU model's CPUID disagrees with the interpreter or with itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// An advertised extension has instructions without semantics.
    Unimplemented(Extension),
    /// An advertised extension needs one that is not advertised.
    Prerequisite {
        extension: Extension,
        requires: Extension,
    },
    /// User state component `component` is listed in leaf 0xd.0 EAX without
    /// the extension that owns it, or the extension is advertised without it.
    /// Linux enables only components whose extension it sees.
    XsaveComponent {
        component: u8,
        extension: Extension,
        listed: bool,
    },
    /// Leaf 0xd.0 ECX is not the size of the listed components. (The
    /// interpreter computes EBX, the size for the components XCR0 enables.)
    XsaveSize { reported: u32, expected: u32 },
}

/// Everything wrong with `cpuid`. A CPU model must return nothing.
pub fn mismatches(mut cpuid: impl FnMut(u32, u32) -> [u32; 4]) -> Vec<Mismatch> {
    let advertised: Vec<Extension> = Extension::ALL
        .iter()
        .copied()
        .filter(|ext| ext.advertised(&mut cpuid))
        .collect();
    let mut found: Vec<Mismatch> = advertised
        .iter()
        .filter(|ext| !ext.support().advertisable())
        .map(|&ext| Mismatch::Unimplemented(ext))
        .collect();
    found.extend(
        PREREQUISITES
            .iter()
            .filter(|(ext, requires)| advertised.contains(ext) && !advertised.contains(requires))
            .map(|&(extension, requires)| Mismatch::Prerequisite {
                extension,
                requires,
            }),
    );
    if advertised.contains(&Extension::Xsave) && cpuid(0, 0)[0] >= 0xd {
        let [listed, _, max, _] = cpuid(0xd, 0);
        found.extend(
            XSAVE_COMPONENTS
                .iter()
                .filter_map(|&(component, extension)| {
                    let listed = listed >> component & 1 != 0;
                    (listed != advertised.contains(&extension)).then_some(
                        Mismatch::XsaveComponent {
                            component,
                            extension,
                            listed,
                        },
                    )
                }),
        );
        // The legacy region and header hold x87 and SSE; each other
        // component reports its size and offset in 0xd.i EAX and EBX.
        let expected = XSAVE_COMPONENTS
            .iter()
            .filter(|&&(component, _)| listed >> component & 1 != 0)
            .map(|&(component, _)| {
                let [size, offset, ..] = cpuid(0xd, u32::from(component));
                offset + size
            })
            .fold(576, u32::max);
        if max != expected {
            found.push(Mismatch::XsaveSize {
                reported: max,
                expected,
            });
        }
    }
    found
}
