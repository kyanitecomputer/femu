//! Keeps `femu_x86::isa` true, and checks the vector and bit-manipulation
//! instructions against the processor running the tests.
//!
//! The instructions come from decoding the legacy and VEX opcode space with
//! `iced-x86`, the decoder the interpreter uses, in 64-bit mode.

use std::collections::{BTreeMap, BTreeSet};

use femu_x86::isa::{Extension, Support};
use femu_x86::{Cpu, Env, Trap, Width, seg};
use iced_x86::{
    Code, CpuidFeature, Decoder, DecoderOptions, EncodingKind, Instruction, OpKind, Register,
};

/// Where the interpreter runs the instruction under test.
const CODE: u64 = 0x10_0000;

/// One decoded instruction per [`Code`], preferring forms whose register
/// operands differ from each other.
fn opcode_space() -> Vec<Instruction> {
    let mut found: BTreeMap<Code, (usize, Instruction)> = BTreeMap::new();
    let mut add = |bytes: &[u8]| {
        let mut decoder = Decoder::with_ip(64, bytes, CODE, DecoderOptions::NONE);
        let instr = decoder.decode();
        // Memory operands are [rcx], which the host comparison points at a buffer.
        let memory = (0..instr.op_count()).any(|op| instr.op_kind(op) == OpKind::Memory);
        if instr.is_invalid()
            || memory
                && (instr.memory_base() != Register::RCX || instr.memory_index() != Register::None)
        {
            return;
        }
        let mut regs: Vec<_> = (0..instr.op_count())
            .filter(|&op| instr.op_kind(op) == OpKind::Register)
            .map(|op| instr.op_register(op).full_register())
            .collect();
        regs.sort();
        regs.dedup();
        let distinct = regs.len();
        found
            .entry(instr.code())
            .and_modify(|best| {
                if distinct > best.0 {
                    *best = (distinct, instr);
                }
            })
            .or_insert((distinct, instr));
    };
    // Every register form, and a [rcx] form for every ModRM.reg value. The
    // zero tail supplies immediates.
    let modrms: Vec<u8> = (0xc0..=0xff)
        .chain((0..8).map(|reg| reg << 3 | 1))
        .collect();
    let tail = [0u8; 8];
    for prefix in [None, Some(0x66u8), Some(0xf2), Some(0xf3)] {
        for rex in [None, Some(0x48u8)] {
            for map in [&[][..], &[0x0f], &[0x0f, 0x38], &[0x0f, 0x3a]] {
                for opcode in 0..=0xffu8 {
                    for &modrm in &modrms {
                        let mut bytes = Vec::with_capacity(16);
                        bytes.extend(prefix);
                        bytes.extend(rex);
                        bytes.extend_from_slice(map);
                        bytes.extend([opcode, modrm]);
                        bytes.extend(tail);
                        add(&bytes);
                    }
                }
            }
        }
    }
    for map in 1..=3u8 {
        for w in 0..2u8 {
            // vvvv = xmm1, or unused.
            for vvvv in [0b1110u8, 0b1111] {
                for l in 0..2u8 {
                    for pp in 0..4u8 {
                        for opcode in 0..=0xffu8 {
                            for &modrm in &modrms {
                                let mut bytes = vec![
                                    0xc4,
                                    0xe0 | map,
                                    w << 7 | vvvv << 3 | l << 2 | pp,
                                    opcode,
                                    modrm,
                                ];
                                bytes.extend(tail);
                                add(&bytes);
                            }
                        }
                    }
                }
            }
        }
    }
    found.into_values().map(|(_, instr)| instr).collect()
}

fn encode(instr: &Instruction) -> Vec<u8> {
    let mut encoder = iced_x86::Encoder::new(64);
    encoder.encode(instr, CODE).unwrap();
    encoder.take_buffer()
}

/// The extensions that promise one of the instruction's classes.
fn extensions_of(feature: CpuidFeature) -> impl Iterator<Item = Extension> {
    Extension::ALL
        .iter()
        .copied()
        .filter(move |ext| ext.instructions().contains(&feature))
}

/// 1 MiB of flat memory, enough for any `[reg]` operand below it.
struct Scratch {
    ram: Vec<u8>,
    code: Vec<u8>,
}

impl Env for Scratch {
    fn mem_read(&mut self, addr: u64, width: Width) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, byte) in bytes.iter_mut().take(width.bytes() as usize).enumerate() {
            let at = addr.wrapping_add(i as u64);
            *byte = match at.checked_sub(CODE) {
                Some(off) if (off as usize) < self.code.len() => self.code[off as usize],
                _ => self.ram[at as usize & 0xf_ffff],
            };
        }
        u64::from_le_bytes(bytes)
    }

    fn mem_write(&mut self, addr: u64, width: Width, value: u64) {
        for (i, byte) in value.to_le_bytes()[..width.bytes() as usize]
            .iter()
            .enumerate()
        {
            self.ram[addr.wrapping_add(i as u64) as usize & 0xf_ffff] = *byte;
        }
    }

    fn io_read(&mut self, _port: u16, _width: Width) -> u64 {
        0
    }

    fn io_write(&mut self, _port: u16, _width: Width, _value: u64) {}

    fn cpuid(&mut self, _leaf: u32, _subleaf: u32) -> [u32; 4] {
        [0; 4]
    }

    fn rdmsr(&mut self, _index: u32) -> Option<u64> {
        Some(0)
    }

    fn wrmsr(&mut self, _index: u32, _value: u64) -> Option<()> {
        Some(())
    }

    fn rdtsc(&mut self) -> u64 {
        0
    }
}

/// A processor in 64-bit mode with SSE, AVX and their state enabled.
fn long_mode_cpu() -> Cpu {
    let mut cpu = Cpu::reset(0);
    cpu.cr0 = 0x11; // PE, ET
    cpu.cr4 = 1 << 9 | 1 << 10 | 1 << 16 | 1 << 18; // OSFXSR, OSXMMEXCPT, FSGSBASE, OSXSAVE
    cpu.efer = 0x500; // LME, LMA
    cpu.xcr0 = 7; // x87, SSE, AVX
    cpu.seg[seg::CS].long = true;
    cpu.ip = CODE;
    cpu
}

/// Whether the interpreter has semantics for `instr`.
fn has_semantics(instr: &Instruction) -> bool {
    let mut env = Scratch {
        ram: vec![0; 0x10_0000],
        code: encode(instr),
    };
    let mut cpu = long_mode_cpu();
    cpu.gpr = [0x8000; 16];
    !matches!(cpu.step(&mut env), Err(Trap::Unimplemented(_)))
}

/// Every instruction of a [`Support::Complete`] extension runs, and every
/// other extension still has a gap; promote it once it has none.
#[test]
fn support_matches_the_interpreter() {
    let instrs = opcode_space();
    let mut gaps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut errors = Vec::new();
    for &ext in Extension::ALL {
        let mut promised = 0;
        let mut missing = Vec::new();
        for instr in &instrs {
            let features = instr.cpuid_features();
            if !features.iter().any(|f| ext.instructions().contains(f)) {
                continue;
            }
            // Instructions that also need an incomplete extension are never promised.
            let other_incomplete = features.iter().any(|&f| {
                extensions_of(f).any(|other| other != ext && !other.support().advertisable())
            });
            if other_incomplete
                || !matches!(instr.encoding(), EncodingKind::Legacy | EncodingKind::VEX)
            {
                continue;
            }
            promised += 1;
            if !has_semantics(instr) {
                missing.push(format!("{:?}", instr.code()));
            }
        }
        match ext.support() {
            Support::Complete if !missing.is_empty() => {
                errors.push(format!("{ext:?} is Complete but lacks {missing:?}"));
            }
            Support::Baseline | Support::Incomplete if promised > 0 && missing.is_empty() => {
                errors.push(format!("{ext:?} has every instruction; mark it Complete"));
            }
            _ => {}
        }
        if !missing.is_empty() {
            gaps.insert(format!("{ext:?} ({:?})", ext.support()), missing);
        }
    }
    for (ext, missing) in &gaps {
        println!("{ext}: {missing:?}");
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// iced instruction classes that no [`Extension`] row covers: the base
/// architecture, which has no CPUID flag, and instructions of other vendors,
/// other eras or other modes that no CPU model in femu advertises.
const NO_ROW: &[CpuidFeature] = {
    use CpuidFeature::*;
    &[
        // The base architecture.
        INTEL8086,
        INTEL8086_ONLY,
        INTEL186,
        INTEL286,
        INTEL286_ONLY,
        INTEL386,
        INTEL386_ONLY,
        INTEL386_A0_ONLY,
        INTEL486,
        INTEL486_A_ONLY,
        X64,
        CPUID,
        PAUSE,
        MULTIBYTENOP,
        SMM,
        RDPMC,
        FPU287XL_ONLY,
        FPU387SL_ONLY,
        UMOV,
        MOV_TR,
        // Other vendors, eras and modes.
        IA64,
        KNC,
        UDBG,
        OSS,
        CENTAUR_AIS,
        CL1INVMB,
        PCOMMIT,
        CYRIX_D3NOW,
        CYRIX_DDI,
        CYRIX_DMI,
        CYRIX_EMMI,
        CYRIX_FPU,
        CYRIX_SHR,
        CYRIX_SMINT,
        CYRIX_SMINT_0F7E,
        CYRIX_SMM,
        PADLOCK_ACE,
        PADLOCK_GMI,
        PADLOCK_PHE,
        PADLOCK_PMM,
        PADLOCK_RNG,
        PADLOCK_UNDOC,
        SGX1,
        TDX,
        TSE,
        // Recent Intel extensions no femu CPU model has.
        AMX_COMPLEX,
        AMX_FP16,
        AVX_VNNI_INT16,
        FRED,
        LKGS,
        MSRLIST,
        PREFETCHITI,
        PTWRITE,
        RAO_INT,
        SHA512,
        SM3,
        SM4,
        WRMSRNS,
    ]
};

/// Every instruction class iced knows has an [`Extension`] row or is in
/// [`NO_ROW`], and every class a row names has instructions, so a row
/// cannot promise nothing and a model cannot advertise an unlisted class.
#[test]
fn every_instruction_class_has_one_place() {
    let rows: Vec<CpuidFeature> = Extension::ALL
        .iter()
        .flat_map(|ext| ext.instructions().iter().copied())
        .collect();
    let used: Vec<CpuidFeature> = Code::values()
        .flat_map(|code| code.cpuid_features().iter().copied())
        .collect();
    let unplaced: BTreeSet<String> = used
        .iter()
        .filter(|f| !rows.contains(f) && !NO_ROW.contains(f))
        .map(|f| format!("{f:?}"))
        .collect();
    let vacuous: BTreeSet<String> = rows
        .iter()
        .chain(NO_ROW)
        .filter(|f| !used.contains(f))
        .map(|f| format!("{f:?}"))
        .collect();
    let both: BTreeSet<String> = NO_ROW
        .iter()
        .filter(|f| rows.contains(f))
        .map(|f| format!("{f:?}"))
        .collect();
    assert!(
        unplaced.is_empty() && vacuous.is_empty() && both.is_empty(),
        "classes with no row: {unplaced:?}; classes no instruction has: {vacuous:?}; \
         classes in a row and in NO_ROW: {both:?}"
    );
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod host {
    //! Runs each instruction on the host and in the interpreter from the same
    //! random state and compares every register, the flags it defines and
    //! the memory it may write.

    use std::arch::asm;
    use std::mem::offset_of;

    use femu_x86::{Cpu, Env, Outcome, Width};
    use iced_x86::code_asm::*;
    use iced_x86::{CpuidFeature, Instruction, Mnemonic, OpKind, RflagsBits};

    use super::{CODE, encode, long_mode_cpu, opcode_space};

    /// Register and memory state, shared by the host thunk and the interpreter.
    #[repr(C, align(64))]
    #[derive(Clone, PartialEq, Debug)]
    struct State {
        /// Memory `[rcx]` points at, and MASKMOVQ's `[rdi]`.
        mem: [[u8; 64]; 2],
        gpr: [u64; 16],
        flags: u64,
        /// Low 128 bits then high 128 bits of each YMM register.
        ymm: [[u128; 2]; 16],
        mm: [u64; 8],
        mxcsr: u32,
        host_rsp: u64,
        /// What RSP points at while the instruction runs.
        stack: [u64; 32],
    }

    const RCX: usize = 1;
    const RSP: usize = 4;
    const RDI: usize = 7;
    /// Holds the [`State`] pointer in the thunk; the opcode-space forms never
    /// name it.
    const R15: usize = 15;
    const STATUS: u64 = 0x8d5; // OF SF ZF AF PF CF

    /// The x86 status flags iced marks undefined after `instr`.
    fn undefined_flags(instr: &Instruction) -> u64 {
        let undefined = instr.rflags_undefined();
        [
            (RflagsBits::OF, 0x800),
            (RflagsBits::SF, 0x80),
            (RflagsBits::ZF, 0x40),
            (RflagsBits::AF, 0x10),
            (RflagsBits::PF, 0x4),
            (RflagsBits::CF, 0x1),
        ]
        .into_iter()
        .filter(|&(bit, _)| undefined & bit != 0)
        .map(|(_, flag)| flag)
        .sum()
    }

    fn host_has(feature: CpuidFeature) -> Option<bool> {
        use CpuidFeature as F;
        Some(match feature {
            F::INTEL8086 | F::INTEL186 | F::INTEL286 | F::INTEL386 | F::INTEL486 | F::X64 => true,
            F::MMX | F::SSE | F::SSE2 => true,
            F::SSE3 => is_x86_feature_detected!("sse3"),
            F::SSSE3 => is_x86_feature_detected!("ssse3"),
            F::SSE4_1 => is_x86_feature_detected!("sse4.1"),
            F::SSE4_2 => is_x86_feature_detected!("sse4.2"),
            F::SSE4A => is_x86_feature_detected!("sse4a"),
            F::AES => is_x86_feature_detected!("aes"),
            F::PCLMULQDQ => is_x86_feature_detected!("pclmulqdq"),
            F::AVX => is_x86_feature_detected!("avx"),
            F::AVX2 => is_x86_feature_detected!("avx2"),
            F::BMI1 => is_x86_feature_detected!("bmi1"),
            F::BMI2 => is_x86_feature_detected!("bmi2"),
            F::ADX => is_x86_feature_detected!("adx"),
            F::MOVBE => is_x86_feature_detected!("movbe"),
            F::POPCNT => is_x86_feature_detected!("popcnt"),
            F::LZCNT => is_x86_feature_detected!("lzcnt"),
            F::SHA => is_x86_feature_detected!("sha"),
            _ => return None,
        })
    }

    /// Instructions the host comparison skips: they fault on random input
    /// or change state outside [`State`].
    fn excluded(instr: &Instruction) -> bool {
        matches!(
            instr.mnemonic(),
            Mnemonic::Ldmxcsr | Mnemonic::Vldmxcsr | Mnemonic::Stmxcsr | Mnemonic::Vstmxcsr
        ) || instr.is_stack_instruction()
            || instr.flow_control() != iced_x86::FlowControl::Next
    }

    /// An RWX page holding the thunk.
    struct Thunk(*mut u8);

    const THUNK_LEN: usize = 0x2000;

    impl Thunk {
        fn new() -> Self {
            let addr: isize;
            // mmap(NULL, len, RWX, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
            unsafe {
                asm!("syscall",
                    inlateout("rax") 9isize => addr,
                    in("rdi") 0usize, in("rsi") THUNK_LEN, in("rdx") 7usize,
                    in("r10") 0x22usize, in("r8") -1isize, in("r9") 0usize,
                    lateout("rcx") _, lateout("r11") _, options(nostack));
            }
            assert!(addr > 0, "mmap failed: {addr}");
            Self(addr as *mut u8)
        }

        /// Runs `bytes` with every register loaded from `state`, then stores
        /// them back.
        fn run(&self, bytes: &[u8], state: &mut State, avx: bool) {
            let code = assemble(self.0 as u64, bytes, avx);
            assert!(code.len() <= THUNK_LEN);
            unsafe {
                std::ptr::copy_nonoverlapping(code.as_ptr(), self.0, code.len());
                let f: extern "sysv64" fn(*mut State) = std::mem::transmute(self.0);
                f(state);
            }
        }
    }

    impl Drop for Thunk {
        fn drop(&mut self) {
            unsafe {
                asm!("syscall",
                    inlateout("rax") 11isize => _,
                    in("rdi") self.0, in("rsi") THUNK_LEN,
                    lateout("rcx") _, lateout("r11") _, options(nostack));
            }
        }
    }

    fn assemble(ip: u64, bytes: &[u8], avx: bool) -> Vec<u8> {
        let gprs = [
            rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14,
        ];
        let mms = [mm0, mm1, mm2, mm3, mm4, mm5, mm6, mm7];
        let xmms = [
            xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13,
            xmm14, xmm15,
        ];
        let ymms = [
            ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11, ymm12, ymm13,
            ymm14, ymm15,
        ];
        let gpr = |i: usize| (offset_of!(State, gpr) + i * 8) as i32;
        let ymm = |i: usize| (offset_of!(State, ymm) + i * 32) as i32;
        let mm = |i: usize| (offset_of!(State, mm) + i * 8) as i32;
        let flags = offset_of!(State, flags) as i32;
        let mxcsr = offset_of!(State, mxcsr) as i32;
        let host_rsp = offset_of!(State, host_rsp) as i32;

        let build = |a: &mut CodeAssembler| -> Result<(), IcedError> {
            for r in [rbx, rbp, r12, r13, r14, r15] {
                a.push(r)?;
            }
            a.mov(r15, rdi)?;
            a.mov(qword_ptr(r15 + host_rsp), rsp)?;
            a.ldmxcsr(dword_ptr(r15 + mxcsr))?;
            for (i, &r) in mms.iter().enumerate() {
                a.movq(r, qword_ptr(r15 + mm(i)))?;
            }
            for i in 0..16 {
                if avx {
                    a.vmovdqu(ymms[i], ymmword_ptr(r15 + ymm(i)))?;
                } else {
                    a.movdqu(xmms[i], xmmword_ptr(r15 + ymm(i)))?;
                }
            }
            a.push(qword_ptr(r15 + flags))?;
            a.popfq()?;
            for (i, &r) in gprs.iter().enumerate() {
                a.mov(r, qword_ptr(r15 + gpr(i)))?;
            }
            a.db(bytes)?;
            for (i, &r) in gprs.iter().enumerate() {
                a.mov(qword_ptr(r15 + gpr(i)), r)?;
            }
            a.mov(rsp, qword_ptr(r15 + host_rsp))?;
            a.pushfq()?;
            a.pop(qword_ptr(r15 + flags))?;
            for i in 0..16 {
                if avx {
                    a.vmovdqu(ymmword_ptr(r15 + ymm(i)), ymms[i])?;
                } else {
                    a.movdqu(xmmword_ptr(r15 + ymm(i)), xmms[i])?;
                }
            }
            for (i, &r) in mms.iter().enumerate() {
                a.movq(qword_ptr(r15 + mm(i)), r)?;
            }
            a.emms()?;
            for r in [r15, r14, r13, r12, rbp, rbx] {
                a.pop(r)?;
            }
            a.ret()
        };
        let mut a = CodeAssembler::new(64).unwrap();
        build(&mut a).unwrap();
        a.assemble(ip).unwrap()
    }

    /// xorshift64*.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// Random bits, small integers, characters from a tiny alphabet,
        /// ordinary floating-point numbers or IEEE special values, so that
        /// comparisons, string matches, arithmetic and NaN handling hit their
        /// interesting cases.
        fn value(&mut self, style: u64) -> u64 {
            let r = self.next();
            match style {
                0 => r,
                1 => r & 0x0303_0303_0303_0303,
                2 => {
                    let lane = |x: u64| f32::from((x % 16) as u8) - 4.0;
                    u64::from(lane(r).to_bits()) | u64::from(lane(r >> 8).to_bits()) << 32
                }
                3 => ((r % 64) as f64 - 16.0).to_bits(),
                4 => self.special(Float::F32) | self.special(Float::F32) << 32,
                _ => self.special(Float::F64),
            }
        }

        /// A value of a random IEEE class in `format`, with a random sign
        /// and random significand bits where the class has any.
        fn special(&mut self, format: Float) -> u64 {
            let (exponent_bits, fraction_bits) = match format {
                Float::F32 => (8, 23),
                Float::F64 => (11, 52),
            };
            let r = self.next();
            let sign = (r & 1) << (exponent_bits + fraction_bits);
            let max_exponent = (1u64 << exponent_bits) - 1;
            let quiet = 1u64 << (fraction_bits - 1);
            let fraction = (r >> 8) & (quiet - 1);
            let (exponent, fraction) = match (r >> 1) % 8 {
                0 => (0, 0),                                // zero
                1 => (max_exponent, 0),                     // infinity
                2 => (max_exponent, quiet | fraction),      // quiet NaN
                3 => (max_exponent, fraction.max(1)),       // signalling NaN
                4 => (0, fraction.max(1)),                  // denormal
                5 => (max_exponent - 1, quiet - 1 + quiet), // largest finite
                // The integer indefinite, 0x8000_0000 or its 64-bit form.
                6 => return 1 << (exponent_bits + fraction_bits),
                _ => ((r >> 4) % 8 + (max_exponent >> 1) - 2, fraction), // ordinary
            };
            sign | exponent << fraction_bits | fraction
        }
    }

    /// A floating-point format.
    #[derive(Clone, Copy)]
    enum Float {
        F32,
        F64,
    }

    /// Fills `state` with random values; RCX and RDI point into its memory.
    fn randomize(rng: &mut Rng, state: &mut State) {
        let style = rng.next() % 6;
        for chunk in state.mem.iter_mut() {
            for word in chunk.chunks_mut(8) {
                word.copy_from_slice(&rng.value(style).to_le_bytes());
            }
        }
        for r in &mut state.gpr {
            *r = if rng.next().is_multiple_of(2) {
                rng.next()
            } else {
                rng.next() % 40
            };
        }
        state.gpr[RCX] = state.mem[0].as_ptr() as u64;
        state.gpr[RDI] = state.mem[1].as_ptr() as u64;
        state.gpr[RSP] = state.stack.as_ptr() as u64 + 8 * 16;
        state.gpr[R15] = 0;
        state.flags = 0x202 | rng.next() & STATUS;
        for reg in &mut state.ymm {
            for half in reg.iter_mut() {
                *half = u128::from(rng.value(style)) | u128::from(rng.value(style)) << 64;
            }
        }
        for r in &mut state.mm {
            *r = rng.value(style);
        }
        state.mxcsr = 0x1f80;
    }

    /// The interpreter's view of `state`'s memory: the two `mem` buffers at
    /// their host addresses and the instruction at [`CODE`].
    struct Mirror<'a> {
        /// Where the guest sees `state.mem`: the host's buffer.
        base: u64,
        state: &'a mut State,
        code: Vec<u8>,
        stray: Option<u64>,
    }

    impl Mirror<'_> {
        fn byte(&mut self, addr: u64) -> Option<&mut u8> {
            match addr.checked_sub(self.base) {
                Some(off) if off < 128 => {
                    Some(&mut self.state.mem[off as usize / 64][off as usize % 64])
                }
                _ => {
                    self.stray.get_or_insert(addr);
                    None
                }
            }
        }
    }

    impl Env for Mirror<'_> {
        fn mem_read(&mut self, addr: u64, width: Width) -> u64 {
            let mut bytes = [0u8; 8];
            for (i, byte) in bytes.iter_mut().take(width.bytes() as usize).enumerate() {
                let at = addr.wrapping_add(i as u64);
                *byte = match at.checked_sub(CODE) {
                    // The decoder fetches up to 15 bytes.
                    Some(off) if off < 16 => self.code.get(off as usize).copied().unwrap_or(0),
                    _ => self.byte(at).map_or(0, |b| *b),
                };
            }
            u64::from_le_bytes(bytes)
        }

        fn mem_write(&mut self, addr: u64, width: Width, value: u64) {
            for (i, byte) in value.to_le_bytes()[..width.bytes() as usize]
                .iter()
                .enumerate()
            {
                if let Some(b) = self.byte(addr.wrapping_add(i as u64)) {
                    *b = *byte;
                }
            }
        }

        fn io_read(&mut self, _port: u16, _width: Width) -> u64 {
            0
        }

        fn io_write(&mut self, _port: u16, _width: Width, _value: u64) {}

        fn cpuid(&mut self, _leaf: u32, _subleaf: u32) -> [u32; 4] {
            [0; 4]
        }

        fn rdmsr(&mut self, _index: u32) -> Option<u64> {
            None
        }

        fn wrmsr(&mut self, _index: u32, _value: u64) -> Option<()> {
            None
        }

        fn rdtsc(&mut self) -> u64 {
            0
        }
    }

    /// Runs `bytes` in the interpreter; an error if it faults or has no semantics.
    fn interpret(bytes: &[u8], base: u64, state: &mut State) -> Result<(), String> {
        let mut cpu: Cpu = long_mode_cpu();
        cpu.gpr = state.gpr;
        cpu.flags = state.flags as u32;
        for (i, [lo, hi]) in state.ymm.iter().enumerate() {
            cpu.xmm[i] = *lo;
            cpu.ymm_hi[i] = *hi;
        }
        cpu.mm = state.mm;
        cpu.mxcsr = state.mxcsr;
        let mut env = Mirror {
            base,
            state,
            code: bytes.to_vec(),
            stray: None,
        };
        let result = cpu.step(&mut env);
        if let Some(addr) = env.stray {
            return Err(format!("access outside the operands at {addr:#x}"));
        }
        match result {
            Ok(Outcome::Retired) => {}
            other => return Err(format!("{other:?}")),
        }
        state.gpr = cpu.gpr;
        state.flags = u64::from(cpu.flags);
        for (i, reg) in state.ymm.iter_mut().enumerate() {
            *reg = [cpu.xmm[i], cpu.ymm_hi[i]];
        }
        state.mm = cpu.mm;
        Ok(())
    }

    #[test]
    fn dot_products_compare_quiet_nans_only_in_enabled_lanes() {
        // DPPS xmm0,xmm1,95h: CI and femu forwarded different NaNs in lane 2.
        let host = 0x00000000_7ff0f640_00000000_ffffffff;
        let emulated = 0x00000000_ffffffff_00000000_ffffffff;
        let compare = |x| dot_result(x, 0x95, Float::F32);
        assert_eq!(compare(host), compare(emulated));
        assert_ne!(compare(host), compare(0x7f80_0001 << 64 | 0xffff_ffff));
        assert_ne!(compare(host), compare(0xffff_ffff));
        assert_ne!(compare(host), compare(host | (0xffff_ffff << 32)));

        // DPPD xmm0,xmm1,32h: both products were NaNs, only lane 1 enabled.
        let host = 0xffffdd2096dee811_0000000000000000;
        let emulated = 0x7ffcf3e6884e6798_0000000000000000;
        let compare = |x| dot_result(x, 0x32, Float::F64);
        assert_eq!(compare(host), compare(emulated));
        assert_ne!(compare(host), compare(0x7ff0_0000_0000_0001 << 64));
        assert_ne!(compare(host), compare(host | (1 << 63)));
    }

    /// Intel SDM, DPPS and DPPD: horizontal NaN priority is implementation dependent.
    /// Only canonicalize quiet NaNs where the sum is broadcast. Masked
    /// lanes, infinities, signaling NaNs and signed zeros stay bit-exact.
    fn dot_result(mut value: u128, imm: u8, format: Float) -> u128 {
        let (bits, quiet_nan) = match format {
            Float::F32 => (32, 0x7fc0_0000_u128),
            Float::F64 => (64, 0x7ff8_0000_0000_0000_u128),
        };
        let mask = (1_u128 << bits) - 1;
        for lane in 0..128 / bits {
            let shift = bits * lane;
            if imm & (1 << lane) != 0 && (value >> shift) & quiet_nan == quiet_nan {
                value &= !(mask << shift);
                value |= quiet_nan << shift;
            }
        }
        value
    }

    #[test]
    fn instructions_match_the_host() {
        let avx = is_x86_feature_detected!("avx");
        let thunk = Thunk::new();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        // The host runs the instruction on this copy, at a fixed address.
        let mut shared = Box::new(State {
            mem: [[0; 64]; 2],
            gpr: [0; 16],
            flags: 0,
            ymm: [[0; 2]; 16],
            mm: [0; 8],
            mxcsr: 0,
            host_rsp: 0,
            stack: [0; 32],
        });
        let base = shared.mem.as_ptr() as u64;
        let mut checked = 0;
        let mut failures = Vec::new();
        for instr in opcode_space() {
            let features = instr.cpuid_features();
            if !features.iter().all(|&f| host_has(f) == Some(true))
                || features.iter().all(|&f| {
                    matches!(
                        f,
                        CpuidFeature::INTEL8086
                            | CpuidFeature::INTEL186
                            | CpuidFeature::INTEL286
                            | CpuidFeature::INTEL386
                            | CpuidFeature::INTEL486
                            | CpuidFeature::X64
                    )
                })
                || excluded(&instr)
                || (!avx && instr.encoding() == iced_x86::EncodingKind::VEX)
            {
                continue;
            }
            let imm8 = (0..instr.op_count()).any(|op| instr.op_kind(op) == OpKind::Immediate8);
            let mut implemented = true;
            for _ in 0..256 {
                let mut instr = instr;
                if imm8 {
                    instr.set_immediate8(rng.next() as u8);
                    if (0..instr.op_count()).any(|op| instr.op_kind(op) == OpKind::Immediate8_2nd) {
                        instr.set_immediate8_2nd(rng.next() as u8);
                    }
                }
                let bytes = encode(&instr);
                randomize(&mut rng, &mut shared);
                let input = (*shared).clone();
                let mut emulated = input.clone();
                match interpret(&bytes, base, &mut emulated) {
                    Ok(()) => {}
                    Err(e) if e.starts_with("Err(Unimplemented") => {
                        implemented = false;
                        break;
                    }
                    Err(e) => {
                        failures.push(format!("{instr} ({:?}): {e}", instr.code()));
                        break;
                    }
                }
                thunk.run(&bytes, &mut shared, avx);
                let mut native = (*shared).clone();
                let defined = STATUS & !undefined_flags(&instr);
                native.flags &= defined;
                emulated.flags &= defined;
                native.host_rsp = 0;
                emulated.host_rsp = 0;
                native.mxcsr = 0;
                emulated.mxcsr = 0;
                emulated.gpr[R15] = native.gpr[R15];
                let dot_format = match instr.mnemonic() {
                    Mnemonic::Dpps => Some(Float::F32),
                    Mnemonic::Dppd => Some(Float::F64),
                    _ => None,
                };
                if let Some(format) = dot_format {
                    let dst = instr.op0_register().number();
                    for state in [&mut native, &mut emulated] {
                        state.ymm[dst][0] =
                            dot_result(state.ymm[dst][0], instr.immediate8(), format);
                    }
                }
                if !avx {
                    for (n, e) in native.ymm.iter_mut().zip(emulated.ymm.iter_mut()) {
                        n[1] = 0;
                        e[1] = 0;
                    }
                }
                if native != emulated {
                    failures.push(describe(&instr, &input, &native, &emulated));
                    break;
                }
            }
            if implemented {
                checked += 1;
            }
        }
        println!("{checked} instructions match the host");
        assert!(
            failures.is_empty(),
            "{} mismatches:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    fn describe(instr: &Instruction, input: &State, native: &State, emulated: &State) -> String {
        let mut out = format!("{instr} ({:?}):", instr.code());
        for i in 0..16 {
            if native.gpr[i] != emulated.gpr[i] {
                out += &format!(
                    "\n  gpr{i}: in {:#x} host {:#x} femu {:#x}",
                    input.gpr[i], native.gpr[i], emulated.gpr[i]
                );
            }
            if native.ymm[i] != emulated.ymm[i] {
                out += &format!(
                    "\n  ymm{i}: in {:032x}:{:032x} host {:032x}:{:032x} femu {:032x}:{:032x}",
                    input.ymm[i][1],
                    input.ymm[i][0],
                    native.ymm[i][1],
                    native.ymm[i][0],
                    emulated.ymm[i][1],
                    emulated.ymm[i][0]
                );
            }
        }
        for i in 0..8 {
            if native.mm[i] != emulated.mm[i] {
                out += &format!(
                    "\n  mm{i}: in {:#x} host {:#x} femu {:#x}",
                    input.mm[i], native.mm[i], emulated.mm[i]
                );
            }
        }
        if native.flags != emulated.flags {
            out += &format!(
                "\n  flags: in {:#x} host {:#x} femu {:#x}",
                input.flags, native.flags, emulated.flags
            );
        }
        if native.mem != emulated.mem {
            out += &format!(
                "\n  memory: host {:x?}\n          femu {:x?}",
                native.mem, emulated.mem
            );
        }
        out
    }
}
