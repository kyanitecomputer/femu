//! Instruction semantics.

mod vector;

use femu_bus::Width;
use iced_x86::{
    Code, ConditionCode, CpuidFeature, EncodingKind, Instruction, Mnemonic, OpKind, Register,
};

use crate::alu::{self, AF, CF, DF, IF, OF, PF, SF, STATUS, Shift, ZF};
use crate::cpu::{
    CR0_PG, CR4_PAE, Cpu, CpuVendor, EFER_LMA, EFER_LME, Env, Exec, Fault, IA32_CSTAR, IA32_EFER,
    IA32_FMASK, IA32_FS_BASE, IA32_GS_BASE, IA32_KERNEL_GS_BASE, IA32_LSTAR, IA32_STAR,
    IA32_SYSENTER_CS, IA32_SYSENTER_EIP, IA32_SYSENTER_ESP, Table, unimplemented,
};
use crate::system::{RF, VM};
use crate::{gpr, seg, simd};

/// How many iterations of a repeated string instruction run per step. The
/// instruction is restarted for the rest, as it is after an interrupt.
const REP_BATCH: u32 = 4096;

fn width_of(bytes: usize) -> Exec<Width> {
    match Width::from_bytes(bytes) {
        Some(width) => Ok(width),
        None => unimplemented(format!("{bytes}-byte operand")),
    }
}

/// The arithmetic of ADD, SUB, MUL and DIV in their PS and SS forms.
fn sse_op_f32(mnemonic: Mnemonic) -> fn(f32, f32) -> f32 {
    use Mnemonic as M;
    match mnemonic {
        M::Addps | M::Addss => |x, y| x + y,
        M::Subps | M::Subss => |x, y| x - y,
        M::Mulps | M::Mulss => |x, y| x * y,
        _ => |x, y| x / y,
    }
}

/// The arithmetic of ADD, SUB, MUL and DIV in their PD and SD forms.
fn sse_op_f64(mnemonic: Mnemonic) -> fn(f64, f64) -> f64 {
    use Mnemonic as M;
    match mnemonic {
        M::Addpd | M::Addsd => |x, y| x + y,
        M::Subpd | M::Subsd => |x, y| x - y,
        M::Mulpd | M::Mulsd => |x, y| x * y,
        _ => |x, y| x / y,
    }
}

fn gpr_index(reg: Register) -> usize {
    reg.full_register().number()
}

fn is_high_byte(reg: Register) -> bool {
    matches!(
        reg,
        Register::AH | Register::CH | Register::DH | Register::BH
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringOp {
    Movs,
    Stos,
    Lods,
    Cmps,
    Scas,
    Ins,
    Outs,
}

fn string_op(instr: &Instruction) -> Option<(StringOp, Width)> {
    use Mnemonic as M;
    use StringOp as S;
    use Width::{B1, B2, B4, B8};
    // MOVSD and CMPSD are also SSE2 mnemonics; those have no string operand.
    if !instr.is_string_instruction() {
        return None;
    }
    Some(match instr.mnemonic() {
        M::Movsb => (S::Movs, B1),
        M::Movsw => (S::Movs, B2),
        M::Movsd => (S::Movs, B4),
        M::Movsq => (S::Movs, B8),
        M::Stosb => (S::Stos, B1),
        M::Stosw => (S::Stos, B2),
        M::Stosd => (S::Stos, B4),
        M::Stosq => (S::Stos, B8),
        M::Lodsb => (S::Lods, B1),
        M::Lodsw => (S::Lods, B2),
        M::Lodsd => (S::Lods, B4),
        M::Lodsq => (S::Lods, B8),
        M::Cmpsb => (S::Cmps, B1),
        M::Cmpsw => (S::Cmps, B2),
        M::Cmpsd => (S::Cmps, B4),
        M::Cmpsq => (S::Cmps, B8),
        M::Scasb => (S::Scas, B1),
        M::Scasw => (S::Scas, B2),
        M::Scasd => (S::Scas, B4),
        M::Scasq => (S::Scas, B8),
        M::Insb => (S::Ins, B1),
        M::Insw => (S::Ins, B2),
        M::Insd => (S::Ins, B4),
        M::Outsb => (S::Outs, B1),
        M::Outsw => (S::Outs, B2),
        M::Outsd => (S::Outs, B4),
        _ => return None,
    })
}

impl Cpu {
    /// The operand size of an instruction whose operands do not spell it out
    /// (PUSH, RET, IRET, far pointers).
    fn operand_width(&self, instr: &Instruction) -> Width {
        match instr.op_code().operand_size() {
            16 => Width::B2,
            32 => Width::B4,
            64 => Width::B8,
            _ if self.bitness() == 64 => Width::B8,
            _ if self.bitness() == 32 => Width::B4,
            _ => Width::B2,
        }
    }

    fn width(&self, instr: &Instruction, op: u32) -> Exec<Width> {
        match instr.op_kind(op) {
            OpKind::Register => width_of(instr.op_register(op).size()),
            OpKind::Memory => width_of(instr.memory_size().size()),
            kind => unimplemented(format!("width of operand kind {kind:?}")),
        }
    }

    fn read_register(&self, reg: Register) -> Exec<u64> {
        if reg.is_gpr() {
            let value = self.gpr[gpr_index(reg)];
            Ok(if is_high_byte(reg) {
                value >> 8 & 0xff
            } else {
                value & width_of(reg.size())?.mask()
            })
        } else if reg.is_segment_register() {
            Ok(u64::from(self.seg[reg.number()].selector))
        } else if reg.is_mm() {
            Ok(self.mm[reg.number()])
        } else if reg.is_xmm() {
            Ok(self.xmm[reg.number()] as u64)
        } else {
            unimplemented(format!("read of register {reg:?}"))
        }
    }

    fn write_register(&mut self, reg: Register, value: u64) -> Exec {
        if reg.is_mm() {
            self.mm[reg.number()] = value;
            return Ok(());
        }
        if reg.is_xmm() {
            self.xmm[reg.number()] = u128::from(value);
            return Ok(());
        }
        if !reg.is_gpr() {
            return unimplemented(format!("write of register {reg:?}"));
        }
        let index = gpr_index(reg);
        if is_high_byte(reg) {
            self.gpr[index] = self.gpr[index] & !0xff00 | (value & 0xff) << 8;
        } else {
            self.set_reg(index, width_of(reg.size())?, value);
        }
        Ok(())
    }

    /// Segment index and offset of the memory operand.
    fn effective_address(&self, instr: &Instruction) -> Exec<(usize, u64)> {
        let (base, index) = (instr.memory_base(), instr.memory_index());
        // iced-x86 already resolves RIP-relative addresses in memory_displacement64().
        if base == Register::RIP {
            return Ok((
                instr.memory_segment().number(),
                instr.memory_displacement64(),
            ));
        }
        if base == Register::EIP {
            return Ok((
                instr.memory_segment().number(),
                instr.memory_displacement64() & 0xffff_ffff,
            ));
        }
        let address_bytes = if base != Register::None {
            base.size()
        } else if index != Register::None {
            index.size()
        } else {
            instr.memory_displ_size() as usize
        };
        let aw = width_of(address_bytes)?;
        let mut offset = instr.memory_displacement64();
        if base != Register::None {
            offset = offset.wrapping_add(self.read_register(base)?);
        }
        if index != Register::None {
            let scaled = self.read_register(index)? * u64::from(instr.memory_index_scale());
            offset = offset.wrapping_add(scaled);
        }
        Ok((instr.memory_segment().number(), offset & aw.mask()))
    }

    fn read(&mut self, env: &mut impl Env, instr: &Instruction, op: u32) -> Exec<u64> {
        match instr.op_kind(op) {
            OpKind::Register => self.read_register(instr.op_register(op)),
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                let width = width_of(instr.memory_size().size())?;
                self.read_linear(env, self.linear(segment, offset), width)
            }
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Ok(instr.immediate(op)),
            kind => unimplemented(format!("read of operand kind {kind:?}")),
        }
    }

    fn write(&mut self, env: &mut impl Env, instr: &Instruction, op: u32, value: u64) -> Exec {
        match instr.op_kind(op) {
            OpKind::Register => self.write_register(instr.op_register(op), value),
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                let width = width_of(instr.memory_size().size())?;
                self.write_linear(
                    env,
                    self.linear(segment, offset),
                    width,
                    value & width.mask(),
                )
            }
            kind => unimplemented(format!("write of operand kind {kind:?}")),
        }
    }

    fn read_xmm_lo32(&self, env: &mut impl Env, instr: &Instruction, op: u32) -> Exec<u32> {
        match instr.op_kind(op) {
            OpKind::Register => Ok(self.xmm[instr.op_register(op).number()] as u32),
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                Ok(self.read_linear(env, self.linear(segment, offset), Width::B4)? as u32)
            }
            kind => unimplemented(format!("xmm32 read of operand kind {kind:?}")),
        }
    }

    fn read_xmm_lo64(&self, env: &mut impl Env, instr: &Instruction, op: u32) -> Exec<u64> {
        match instr.op_kind(op) {
            OpKind::Register => Ok(self.xmm[instr.op_register(op).number()] as u64),
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                self.read_linear(env, self.linear(segment, offset), Width::B8)
            }
            kind => unimplemented(format!("xmm64 read of operand kind {kind:?}")),
        }
    }

    fn mxcsr_rc(&self) -> u8 {
        ((self.mxcsr >> 13) & 3) as u8
    }

    fn read_xmm(&self, env: &mut impl Env, instr: &Instruction, op: u32) -> Exec<u128> {
        match instr.op_kind(op) {
            OpKind::Register => Ok(self.xmm[instr.op_register(op).number()]),
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                let lo = self.read_linear(env, self.linear(segment, offset), Width::B8)?;
                let hi =
                    self.read_linear(env, self.linear(segment, offset.wrapping_add(8)), Width::B8)?;
                Ok(u128::from(lo) | u128::from(hi) << 64)
            }
            kind => unimplemented(format!("xmm read of operand kind {kind:?}")),
        }
    }

    fn write_xmm(&mut self, env: &mut impl Env, instr: &Instruction, op: u32, value: u128) -> Exec {
        match instr.op_kind(op) {
            OpKind::Register => {
                self.xmm[instr.op_register(op).number()] = value;
                Ok(())
            }
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                self.write_linear(env, self.linear(segment, offset), Width::B8, value as u64)?;
                self.write_linear(
                    env,
                    self.linear(segment, offset.wrapping_add(8)),
                    Width::B8,
                    (value >> 64) as u64,
                )
            }
            kind => unimplemented(format!("xmm write of operand kind {kind:?}")),
        }
    }

    /// Whether a VEX instruction may run. One that uses vector state needs
    /// CR4.OSXSAVE and XCR0 bits 1 and 2 (SDM Vol. 1 14.3); the VEX-encoded
    /// general-register instructions of BMI1 and BMI2 do not.
    fn vex_enabled(&self, instr: &Instruction) -> bool {
        let gpr_only = instr
            .cpuid_features()
            .iter()
            .all(|f| matches!(f, CpuidFeature::BMI1 | CpuidFeature::BMI2));
        gpr_only || self.cr4 & (1 << 18) != 0 && self.xcr0 & 0b110 == 0b110
    }

    fn ensure_vex(instr: &Instruction) -> Exec {
        if instr.encoding() != EncodingKind::VEX {
            return unimplemented(format!(
                "{:?} with {:?} encoding",
                instr.mnemonic(),
                instr.encoding()
            ));
        }
        Ok(())
    }

    fn is_ymm_op(instr: &Instruction, op: u32) -> bool {
        match instr.op_kind(op) {
            OpKind::Register => instr.op_register(op).is_ymm(),
            OpKind::Memory => instr.memory_size().size() == 32,
            _ => false,
        }
    }

    fn read_ymm(&self, env: &mut impl Env, instr: &Instruction, op: u32) -> Exec<(u128, u128)> {
        match instr.op_kind(op) {
            OpKind::Register => {
                let r = instr.op_register(op);
                let idx = r.number();
                if (!r.is_xmm() && !r.is_ymm()) || idx >= 16 {
                    return unimplemented(format!("vector register {r:?}"));
                }
                let hi = if r.is_ymm() { self.ymm_hi[idx] } else { 0 };
                Ok((self.xmm[idx], hi))
            }
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                let read128 = |off: u64, env: &mut _| -> Exec<u128> {
                    let lo = self.read_linear(env, self.linear(segment, off), Width::B8)?;
                    let hi = self.read_linear(
                        env,
                        self.linear(segment, off.wrapping_add(8)),
                        Width::B8,
                    )?;
                    Ok(u128::from(lo) | (u128::from(hi) << 64))
                };
                let lo = read128(offset, env)?;
                let hi = if instr.memory_size().size() == 32 {
                    read128(offset.wrapping_add(16), env)?
                } else {
                    0
                };
                Ok((lo, hi))
            }
            kind => unimplemented(format!("ymm read of operand kind {kind:?}")),
        }
    }

    fn write_ymm(
        &mut self,
        env: &mut impl Env,
        instr: &Instruction,
        op: u32,
        (lo, hi): (u128, u128),
    ) -> Exec {
        match instr.op_kind(op) {
            OpKind::Register => {
                let r = instr.op_register(op);
                let idx = r.number();
                if (!r.is_xmm() && !r.is_ymm()) || idx >= 16 {
                    return unimplemented(format!("vector register {r:?}"));
                }
                self.xmm[idx] = lo;
                self.ymm_hi[idx] = if r.is_ymm() { hi } else { 0 };
                Ok(())
            }
            OpKind::Memory => {
                let (segment, offset) = self.effective_address(instr)?;
                let write128 = |off: u64, val: u128, env: &mut _| -> Exec {
                    self.write_linear(env, self.linear(segment, off), Width::B8, val as u64)?;
                    self.write_linear(
                        env,
                        self.linear(segment, off.wrapping_add(8)),
                        Width::B8,
                        (val >> 64) as u64,
                    )
                };
                write128(offset, lo, env)?;
                if instr.memory_size().size() == 32 {
                    write128(offset.wrapping_add(16), hi, env)?;
                }
                Ok(())
            }
            kind => unimplemented(format!("ymm write of operand kind {kind:?}")),
        }
    }

    fn set_status(&mut self, status: u32) {
        self.flags = self.flags & !STATUS | status & STATUS;
    }

    pub(crate) fn set_flag(&mut self, bit: u32, on: bool) {
        self.flags = if on {
            self.flags | bit
        } else {
            self.flags & !bit
        };
    }

    fn condition(&self, cc: ConditionCode) -> bool {
        let f = |bit| self.flags & bit != 0;
        match cc {
            ConditionCode::None => true,
            ConditionCode::o => f(OF),
            ConditionCode::no => !f(OF),
            ConditionCode::b => f(CF),
            ConditionCode::ae => !f(CF),
            ConditionCode::e => f(ZF),
            ConditionCode::ne => !f(ZF),
            ConditionCode::be => f(CF) || f(ZF),
            ConditionCode::a => !f(CF) && !f(ZF),
            ConditionCode::s => f(SF),
            ConditionCode::ns => !f(SF),
            ConditionCode::p => f(PF),
            ConditionCode::np => !f(PF),
            ConditionCode::l => f(SF) != f(OF),
            ConditionCode::ge => f(SF) == f(OF),
            ConditionCode::le => f(ZF) || f(SF) != f(OF),
            ConditionCode::g => !f(ZF) && f(SF) == f(OF),
        }
    }

    /// A far pointer operand: `(selector, offset)`.
    fn far_pointer(
        &mut self,
        env: &mut impl Env,
        instr: &Instruction,
        width: Width,
    ) -> Exec<(u16, u64)> {
        match instr.op0_kind() {
            OpKind::FarBranch16 => Ok((instr.far_branch_selector(), instr.far_branch16().into())),
            OpKind::FarBranch32 => Ok((instr.far_branch_selector(), instr.far_branch32().into())),
            OpKind::Memory => {
                // On AMD64, indirect far CALL/JMP (`FF /3`, `FF /5`) ignore `REX.W`
                // and read a 6-byte `m16:32` pointer (4-byte offset + 2-byte selector).
                let ptr_width = if self.smm_format == crate::SmmFormat::Amd64 && width == Width::B8
                {
                    Width::B4
                } else {
                    width
                };
                self.far_pointer_at(env, instr, ptr_width)
            }
            kind => unimplemented(format!("far pointer of kind {kind:?}")),
        }
    }

    /// Reads `offset` then `selector` from the memory operand.
    fn far_pointer_at(
        &mut self,
        env: &mut impl Env,
        instr: &Instruction,
        width: Width,
    ) -> Exec<(u16, u64)> {
        let (segment, at) = self.effective_address(instr)?;
        let offset = self.read_linear(env, self.linear(segment, at), width)?;
        let selector =
            self.read_linear(env, self.linear(segment, at + width.bytes()), Width::B2)?;
        Ok((selector as u16, offset))
    }

    fn jump(&mut self, target: u64, width: Width) {
        self.ip = target & width.mask();
    }

    pub(crate) fn execute(&mut self, env: &mut impl Env, instr: &Instruction) -> Exec {
        use Mnemonic as M;

        if instr.is_invalid() || instr.encoding() == EncodingKind::VEX && !self.vex_enabled(instr) {
            return Err(Fault::InvalidOpcode.into());
        }
        if let Some((op, width)) = string_op(instr) {
            return self.string(env, instr, op, width);
        }
        if instr.is_jcc_short_or_near() {
            if self.condition(instr.condition_code()) {
                self.jump(instr.near_branch_target(), self.operand_width(instr));
            }
            return Ok(());
        }

        let carry = self.flags & CF != 0;
        match instr.mnemonic() {
            // One instruction at a time and no store buffer: every access is
            // already ordered. MONITOR/MWAIT may wake spuriously.
            M::Nop
            | M::Pause
            | M::Wait
            | M::Mfence
            | M::Lfence
            | M::Sfence
            | M::Monitor
            | M::Mwait
            | M::Monitorx
            | M::Mwaitx
            | M::Prefetcht0
            | M::Prefetcht1
            | M::Prefetcht2
            | M::Prefetchnta
            | M::Prefetchw
            | M::Clflushopt
            | M::Clwb => {}
            M::Ud1 | M::Ud2 => return Err(Fault::InvalidOpcode.into()),
            M::Mov => return self.mov(env, instr),
            // A non-temporal store is a store: there is no cache to bypass.
            M::Movnti => {
                let value = self.read(env, instr, 1)?;
                return self.write(env, instr, 0, value);
            }
            // Between MMX/XMM registers, general registers and memory. The
            // narrower source of MOVD/MOVQ is zero-extended into MMX/XMM.
            M::Movd | M::Movq => {
                let width = match instr.op_kind(1) {
                    OpKind::Register if instr.op_register(1).is_xmm() => {
                        if instr.mnemonic() == M::Movd {
                            Width::B4
                        } else {
                            Width::B8
                        }
                    }
                    _ => self.width(instr, 1)?,
                };
                let value = self.read(env, instr, 1)? & width.mask();
                self.write(env, instr, 0, value)?;
            }
            M::Movdqa
            | M::Movdqu
            | M::Movaps
            | M::Movups
            | M::Movapd
            | M::Movupd
            | M::Lddqu
            | M::Movntdq
            | M::Movntdqa
            | M::Movntps
            | M::Movntpd => {
                let value = self.read_xmm(env, instr, 1)?;
                self.write_xmm(env, instr, 0, value)?;
            }
            M::Addpd | M::Subpd | M::Mulpd | M::Divpd => {
                let dst = instr.op_register(0).number();
                let op = sse_op_f64(instr.mnemonic());
                let (a, b) = (self.xmm[dst], self.read_xmm(env, instr, 1)?);
                let (x, y) = (simd::f64_lanes(a), simd::f64_lanes(b));
                self.xmm[dst] = simd::from_f64_lanes([
                    simd::sse_f64(x[0], y[0], op),
                    simd::sse_f64(x[1], y[1], op),
                ]);
            }
            M::Movsd | M::Movss => {
                let is_64 = instr.mnemonic() == M::Movsd;
                let width = if is_64 { Width::B8 } else { Width::B4 };
                let src_val = match instr.op_kind(1) {
                    OpKind::Register => {
                        self.xmm[instr.op_register(1).number()] as u64 & width.mask()
                    }
                    OpKind::Memory => {
                        let (seg, off) = self.effective_address(instr)?;
                        self.read_linear(env, self.linear(seg, off), width)?
                    }
                    _ => return unimplemented("movsd/movss src"),
                };
                match instr.op_kind(0) {
                    OpKind::Register => {
                        let dst = &mut self.xmm[instr.op_register(0).number()];
                        if instr.op_kind(1) == OpKind::Memory {
                            // Load from memory zeros upper bits.
                            *dst = u128::from(src_val);
                        } else {
                            // Register-to-register preserves upper bits.
                            *dst = (*dst & !u128::from(width.mask())) | u128::from(src_val);
                        }
                    }
                    OpKind::Memory => {
                        let (seg, off) = self.effective_address(instr)?;
                        self.write_linear(env, self.linear(seg, off), width, src_val)?;
                    }
                    _ => return unimplemented("movsd/movss dst"),
                }
            }
            M::Pshufd => {
                let src = self.read_xmm(env, instr, 1)?;
                let imm = instr.immediate8();
                let mut res = 0u128;
                for i in 0..4u32 {
                    let sel = u32::from((imm >> (i * 2)) & 3);
                    let lane = ((src >> (sel * 32)) as u32) as u128;
                    res |= lane << (i * 32);
                }
                self.write_xmm(env, instr, 0, res)?;
            }
            M::Palignr => {
                let dst_reg = instr.op_register(0);
                let imm = instr.immediate8();
                if dst_reg.is_xmm() {
                    let dst = self.xmm[dst_reg.number()];
                    let src = self.read_xmm(env, instr, 1)?;
                    self.xmm[dst_reg.number()] = simd::palignr(dst, src, imm);
                } else {
                    let dst = self.mm[dst_reg.number()];
                    let src = self.read(env, instr, 1)?;
                    self.mm[dst_reg.number()] = simd::palignr_64(dst, src, imm);
                }
            }
            M::Pshufw => {
                let src = self.read(env, instr, 1)?;
                let imm = instr.immediate8();
                let mut out = 0u64;
                for lane in 0..4u32 {
                    let sel = u32::from((imm >> (lane * 2)) & 3);
                    let w = (src >> (sel * 16)) & 0xffff;
                    out |= w << (lane * 16);
                }
                self.mm[instr.op_register(0).number()] = out;
            }
            M::Pshuflw => {
                let src = self.read_xmm(env, instr, 1)?;
                let imm = instr.immediate8();
                let mut lo = 0u128;
                for lane in 0..4u32 {
                    let sel = u32::from((imm >> (lane * 2)) & 3);
                    let w = (src >> (sel * 16)) & 0xffff;
                    lo |= w << (lane * 16);
                }
                self.xmm[instr.op_register(0).number()] = (src & !0xffff_ffff_ffff_ffffu128) | lo;
            }
            M::Pshufhw => {
                let src = self.read_xmm(env, instr, 1)?;
                let imm = instr.immediate8();
                let mut hi = 0u128;
                for lane in 0..4u32 {
                    let sel = u32::from((imm >> (lane * 2)) & 3);
                    let w = (src >> (64 + sel * 16)) & 0xffff;
                    hi |= w << (64 + lane * 16);
                }
                self.xmm[instr.op_register(0).number()] = (src & 0xffff_ffff_ffff_ffffu128) | hi;
            }
            M::Pcmpeqb
            | M::Pcmpeqw
            | M::Pcmpeqd
            | M::Pcmpeqq
            | M::Pcmpgtb
            | M::Pcmpgtw
            | M::Pcmpgtd
            | M::Pcmpgtq => {
                let (lane_bytes, greater) = match instr.mnemonic() {
                    M::Pcmpeqb => (1, false),
                    M::Pcmpeqw => (2, false),
                    M::Pcmpeqd => (4, false),
                    M::Pcmpeqq => (8, false),
                    M::Pcmpgtb => (1, true),
                    M::Pcmpgtw => (2, true),
                    M::Pcmpgtd => (4, true),
                    M::Pcmpgtq => (8, true),
                    _ => unreachable!(),
                };
                let dst_reg = instr.op_register(0);
                if dst_reg.is_xmm() {
                    let a = self.xmm[dst_reg.number()];
                    let b = self.read_xmm(env, instr, 1)?;
                    self.xmm[dst_reg.number()] = simd::packed_cmp_128(a, b, lane_bytes, greater);
                } else {
                    let a = self.mm[dst_reg.number()];
                    let b = self.read(env, instr, 1)?;
                    self.mm[dst_reg.number()] = simd::packed_cmp_64(a, b, lane_bytes, greater);
                }
            }
            M::Shufps => {
                let dst_idx = instr.op_register(0).number();
                let a = self.xmm[dst_idx];
                let b = self.read_xmm(env, instr, 1)?;
                let imm = instr.immediate8();
                let l0 = ((a >> (u32::from(imm & 3) * 32)) as u32) as u128;
                let l1 = ((a >> (u32::from((imm >> 2) & 3) * 32)) as u32) as u128;
                let l2 = ((b >> (u32::from((imm >> 4) & 3) * 32)) as u32) as u128;
                let l3 = ((b >> (u32::from((imm >> 6) & 3) * 32)) as u32) as u128;
                self.xmm[dst_idx] = l0 | (l1 << 32) | (l2 << 64) | (l3 << 96);
            }
            M::Shufpd => {
                let dst_idx = instr.op_register(0).number();
                let a = self.xmm[dst_idx];
                let b = self.read_xmm(env, instr, 1)?;
                let imm = instr.immediate8();
                let lo = ((a >> (u32::from(imm & 1) * 64)) as u64) as u128;
                let hi = ((b >> (u32::from((imm >> 1) & 1) * 64)) as u64) as u128;
                self.xmm[dst_idx] = lo | (hi << 64);
            }
            M::Movlps | M::Movlpd => {
                if instr.op_kind(0) == OpKind::Register {
                    let v = self.read_xmm_lo64(env, instr, 1)?;
                    let dst = &mut self.xmm[instr.op_register(0).number()];
                    *dst = (*dst & !0xffff_ffff_ffff_ffffu128) | u128::from(v);
                } else {
                    let v = self.xmm[instr.op_register(1).number()] as u64;
                    let (seg, off) = self.effective_address(instr)?;
                    self.write_linear(env, self.linear(seg, off), Width::B8, v)?;
                }
            }
            M::Movhps | M::Movhpd => {
                if instr.op_kind(0) == OpKind::Register {
                    let v = self.read_xmm_lo64(env, instr, 1)?;
                    let dst = &mut self.xmm[instr.op_register(0).number()];
                    *dst = (*dst & 0xffff_ffff_ffff_ffffu128) | (u128::from(v) << 64);
                } else {
                    let v = (self.xmm[instr.op_register(1).number()] >> 64) as u64;
                    let (seg, off) = self.effective_address(instr)?;
                    self.write_linear(env, self.linear(seg, off), Width::B8, v)?;
                }
            }
            M::Addss | M::Subss | M::Mulss | M::Divss => {
                let dst = instr.op_register(0).number();
                let b = self.read_xmm_lo32(env, instr, 1)?;
                let res = simd::sse_f32(self.xmm[dst] as u32, b, sse_op_f32(instr.mnemonic()));
                self.xmm[dst] = (self.xmm[dst] & !0xffff_ffffu128) | u128::from(res);
            }
            // MINSS and MAXSS return the second operand when either is a NaN
            // or both are zero, which is what the comparison gives.
            M::Minss | M::Maxss => {
                let dst_idx = instr.op_register(0).number();
                let a = f32::from_bits(self.xmm[dst_idx] as u32);
                let b = f32::from_bits(self.read_xmm_lo32(env, instr, 1)?);
                let first = if instr.mnemonic() == M::Minss {
                    a < b
                } else {
                    a > b
                };
                let res = if first { a } else { b };
                self.xmm[dst_idx] =
                    (self.xmm[dst_idx] & !0xffff_ffffu128) | u128::from(res.to_bits());
            }
            M::Sqrtss => {
                let dst_idx = instr.op_register(0).number();
                let b = f32::from_bits(self.read_xmm_lo32(env, instr, 1)?);
                self.xmm[dst_idx] =
                    (self.xmm[dst_idx] & !0xffff_ffffu128) | u128::from(b.sqrt().to_bits());
            }
            M::Addsd | M::Subsd | M::Mulsd | M::Divsd => {
                let dst = instr.op_register(0).number();
                let b = self.read_xmm_lo64(env, instr, 1)?;
                let res = simd::sse_f64(self.xmm[dst] as u64, b, sse_op_f64(instr.mnemonic()));
                self.xmm[dst] = (self.xmm[dst] & !0xffff_ffff_ffff_ffffu128) | u128::from(res);
            }
            M::Minsd | M::Maxsd => {
                let dst_idx = instr.op_register(0).number();
                let a = f64::from_bits(self.xmm[dst_idx] as u64);
                let b = f64::from_bits(self.read_xmm_lo64(env, instr, 1)?);
                let first = if instr.mnemonic() == M::Minsd {
                    a < b
                } else {
                    a > b
                };
                let res = if first { a } else { b };
                self.xmm[dst_idx] =
                    (self.xmm[dst_idx] & !0xffff_ffff_ffff_ffffu128) | u128::from(res.to_bits());
            }
            M::Sqrtsd => {
                let dst_idx = instr.op_register(0).number();
                let b = f64::from_bits(self.read_xmm_lo64(env, instr, 1)?);
                self.xmm[dst_idx] = (self.xmm[dst_idx] & !0xffff_ffff_ffff_ffffu128)
                    | u128::from(b.sqrt().to_bits());
            }
            M::Cvtss2sd => {
                let dst_idx = instr.op_register(0).number();
                let v = f64::from(f32::from_bits(self.read_xmm_lo32(env, instr, 1)?));
                self.xmm[dst_idx] =
                    (self.xmm[dst_idx] & !0xffff_ffff_ffff_ffffu128) | u128::from(v.to_bits());
            }
            M::Cvtsd2ss => {
                let dst_idx = instr.op_register(0).number();
                let v = f64::from_bits(self.read_xmm_lo64(env, instr, 1)?) as f32;
                self.xmm[dst_idx] =
                    (self.xmm[dst_idx] & !0xffff_ffffu128) | u128::from(v.to_bits());
            }
            M::Cvtsi2ss | M::Cvtsi2sd => {
                let dst_idx = instr.op_register(0).number();
                let width = self.width(instr, 1)?;
                let raw = self.read(env, instr, 1)?;
                let is_64 = width == Width::B8;
                if instr.mnemonic() == M::Cvtsi2ss {
                    let v = if is_64 {
                        (raw as i64) as f32
                    } else {
                        (raw as i32) as f32
                    };
                    self.xmm[dst_idx] =
                        (self.xmm[dst_idx] & !0xffff_ffffu128) | u128::from(v.to_bits());
                } else {
                    let v = if is_64 {
                        (raw as i64) as f64
                    } else {
                        f64::from(raw as i32)
                    };
                    self.xmm[dst_idx] =
                        (self.xmm[dst_idx] & !0xffff_ffff_ffff_ffffu128) | u128::from(v.to_bits());
                }
            }
            M::Cvtss2si | M::Cvttss2si | M::Cvtsd2si | M::Cvttsd2si => {
                let width = self.width(instr, 0)?;
                let rc = match instr.mnemonic() {
                    M::Cvttss2si | M::Cvttsd2si => 3,
                    _ => self.mxcsr_rc(),
                };
                let val = match instr.mnemonic() {
                    M::Cvtss2si | M::Cvttss2si => {
                        let v = f32::from_bits(self.read_xmm_lo32(env, instr, 1)?);
                        if width == Width::B8 {
                            simd::f32_to_i64_x86(v, rc) as u64
                        } else {
                            u64::from(simd::f32_to_i32_x86(v, rc) as u32)
                        }
                    }
                    _ => {
                        let v = f64::from_bits(self.read_xmm_lo64(env, instr, 1)?);
                        if width == Width::B8 {
                            simd::f64_to_i64_x86(v, rc) as u64
                        } else {
                            u64::from(simd::f64_to_i32_x86(v, rc) as u32)
                        }
                    }
                };
                self.write(env, instr, 0, val)?;
            }
            M::Cvtpd2dq | M::Cvttpd2dq => {
                let dst_idx = instr.op_register(0).number();
                let src = self.read_xmm(env, instr, 1)?;
                let rc = if instr.mnemonic() == M::Cvttpd2dq {
                    3
                } else {
                    self.mxcsr_rc()
                };
                let lo = simd::f64_to_i32_x86(f64::from_bits(src as u64), rc) as u32;
                let hi = simd::f64_to_i32_x86(f64::from_bits((src >> 64) as u64), rc) as u32;
                self.xmm[dst_idx] = u128::from(lo) | (u128::from(hi) << 32);
            }
            M::Cvtdq2pd => {
                let dst_idx = instr.op_register(0).number();
                let src = self.read_xmm_lo64(env, instr, 1)?;
                let lo = f64::from(src as i32).to_bits();
                let hi = f64::from((src >> 32) as i32).to_bits();
                self.xmm[dst_idx] = u128::from(lo) | (u128::from(hi) << 64);
            }
            M::Cvtdq2ps => {
                let dst_idx = instr.op_register(0).number();
                let src = self.read_xmm(env, instr, 1)?;
                let mut res = 0u128;
                for i in 0..4u32 {
                    let lane = ((src >> (i * 32)) as i32) as f32;
                    res |= u128::from(lane.to_bits()) << (i * 32);
                }
                self.xmm[dst_idx] = res;
            }
            M::Cvtps2dq | M::Cvttps2dq => {
                let dst_idx = instr.op_register(0).number();
                let src = self.read_xmm(env, instr, 1)?;
                let rc = if instr.mnemonic() == M::Cvttps2dq {
                    3
                } else {
                    self.mxcsr_rc()
                };
                let mut res = 0u128;
                for i in 0..4u32 {
                    let v = f32::from_bits((src >> (i * 32)) as u32);
                    let iv = simd::f32_to_i32_x86(v, rc) as u32;
                    res |= u128::from(iv) << (i * 32);
                }
                self.xmm[dst_idx] = res;
            }
            M::Roundss | M::Roundsd => {
                let dst = instr.op_register(0).number();
                let imm = instr.immediate8();
                let rc = if imm & 4 != 0 {
                    self.mxcsr_rc()
                } else {
                    imm & 3
                };
                self.xmm[dst] = if instr.mnemonic() == M::Roundss {
                    let v = simd::round_f32_bits(self.read_xmm_lo32(env, instr, 1)?, rc);
                    (self.xmm[dst] & !0xffff_ffffu128) | u128::from(v)
                } else {
                    let v = simd::round_f64_bits(self.read_xmm_lo64(env, instr, 1)?, rc);
                    (self.xmm[dst] & !0xffff_ffff_ffff_ffffu128) | u128::from(v)
                };
            }
            M::Pmovmskb => {
                let src_reg = instr.op_register(1);
                let mut mask = 0u64;
                if src_reg.is_xmm() {
                    let bytes = self.xmm[src_reg.number()].to_le_bytes();
                    for (i, &b) in bytes.iter().enumerate() {
                        if b & 0x80 != 0 {
                            mask |= 1 << i;
                        }
                    }
                } else {
                    let bytes = self.mm[src_reg.number()].to_le_bytes();
                    for (i, &b) in bytes.iter().enumerate() {
                        if b & 0x80 != 0 {
                            mask |= 1 << i;
                        }
                    }
                }
                self.write(env, instr, 0, mask)?;
            }
            M::Paddb
            | M::Paddw
            | M::Paddd
            | M::Paddq
            | M::Psubb
            | M::Psubw
            | M::Psubd
            | M::Psubq => {
                let dst_reg = instr.op_register(0);
                let add = matches!(instr.mnemonic(), M::Paddb | M::Paddw | M::Paddd | M::Paddq);
                let elem = match instr.mnemonic() {
                    M::Paddb | M::Psubb => 1,
                    M::Paddw | M::Psubw => 2,
                    M::Paddd | M::Psubd => 4,
                    M::Paddq | M::Psubq => 8,
                    _ => unreachable!(),
                };
                if dst_reg.is_xmm() {
                    let a = self.xmm[dst_reg.number()].to_le_bytes();
                    let b = self.read_xmm(env, instr, 1)?.to_le_bytes();
                    let mut out = [0u8; 16];
                    for i in 0..(16 / elem) {
                        let off = i * elem;
                        match elem {
                            1 => {
                                out[off] = if add {
                                    a[off].wrapping_add(b[off])
                                } else {
                                    a[off].wrapping_sub(b[off])
                                };
                            }
                            2 => {
                                let x = u16::from_le_bytes(a[off..off + 2].try_into().unwrap());
                                let y = u16::from_le_bytes(b[off..off + 2].try_into().unwrap());
                                let r = if add {
                                    x.wrapping_add(y)
                                } else {
                                    x.wrapping_sub(y)
                                };
                                out[off..off + 2].copy_from_slice(&r.to_le_bytes());
                            }
                            4 => {
                                let x = u32::from_le_bytes(a[off..off + 4].try_into().unwrap());
                                let y = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
                                let r = if add {
                                    x.wrapping_add(y)
                                } else {
                                    x.wrapping_sub(y)
                                };
                                out[off..off + 4].copy_from_slice(&r.to_le_bytes());
                            }
                            8 => {
                                let x = u64::from_le_bytes(a[off..off + 8].try_into().unwrap());
                                let y = u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
                                let r = if add {
                                    x.wrapping_add(y)
                                } else {
                                    x.wrapping_sub(y)
                                };
                                out[off..off + 8].copy_from_slice(&r.to_le_bytes());
                            }
                            _ => unreachable!(),
                        }
                    }
                    self.xmm[dst_reg.number()] = u128::from_le_bytes(out);
                } else {
                    let a = self.mm[dst_reg.number()].to_le_bytes();
                    let b = self.read(env, instr, 1)?.to_le_bytes();
                    let mut out = [0u8; 8];
                    for i in 0..(8 / elem) {
                        let off = i * elem;
                        match elem {
                            1 => {
                                out[off] = if add {
                                    a[off].wrapping_add(b[off])
                                } else {
                                    a[off].wrapping_sub(b[off])
                                };
                            }
                            2 => {
                                let x = u16::from_le_bytes(a[off..off + 2].try_into().unwrap());
                                let y = u16::from_le_bytes(b[off..off + 2].try_into().unwrap());
                                let r = if add {
                                    x.wrapping_add(y)
                                } else {
                                    x.wrapping_sub(y)
                                };
                                out[off..off + 2].copy_from_slice(&r.to_le_bytes());
                            }
                            4 => {
                                let x = u32::from_le_bytes(a[off..off + 4].try_into().unwrap());
                                let y = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
                                let r = if add {
                                    x.wrapping_add(y)
                                } else {
                                    x.wrapping_sub(y)
                                };
                                out[off..off + 4].copy_from_slice(&r.to_le_bytes());
                            }
                            8 => {
                                let x = u64::from_le_bytes(a);
                                let y = u64::from_le_bytes(b);
                                let r = if add {
                                    x.wrapping_add(y)
                                } else {
                                    x.wrapping_sub(y)
                                };
                                out.copy_from_slice(&r.to_le_bytes());
                            }
                            _ => unreachable!(),
                        }
                    }
                    self.mm[dst_reg.number()] = u64::from_le_bytes(out);
                }
            }
            M::Pslld | M::Psrld | M::Psrad => {
                let reg = instr.op_register(0);
                let count = match instr.op_kind(1) {
                    OpKind::Immediate8 => u64::from(instr.immediate8()),
                    OpKind::Register => {
                        let src = instr.op_register(1);
                        if src.is_mm() {
                            self.mm[src.number()]
                        } else {
                            self.xmm[src.number()] as u64
                        }
                    }
                    OpKind::Memory => {
                        let (seg, off) = self.effective_address(instr)?;
                        self.read_linear(env, self.linear(seg, off), Width::B8)?
                    }
                    _ => return unimplemented("packed dword shift count"),
                };
                let shift_lane = |lane: u32| -> u32 {
                    match instr.mnemonic() {
                        M::Pslld => {
                            if count >= 32 {
                                0
                            } else {
                                lane << count
                            }
                        }
                        M::Psrld => {
                            if count >= 32 {
                                0
                            } else {
                                lane >> count
                            }
                        }
                        M::Psrad => ((lane as i32) >> count.min(31)) as u32,
                        _ => unreachable!(),
                    }
                };
                if reg.is_mm() {
                    let a = self.mm[reg.number()].to_le_bytes();
                    let mut out = [0u8; 8];
                    for i in 0..2 {
                        let off = i * 4;
                        let x = u32::from_le_bytes(a[off..off + 4].try_into().unwrap());
                        out[off..off + 4].copy_from_slice(&shift_lane(x).to_le_bytes());
                    }
                    self.mm[reg.number()] = u64::from_le_bytes(out);
                } else {
                    let a = self.xmm[reg.number()].to_le_bytes();
                    let mut out = [0u8; 16];
                    for i in 0..4 {
                        let off = i * 4;
                        let x = u32::from_le_bytes(a[off..off + 4].try_into().unwrap());
                        out[off..off + 4].copy_from_slice(&shift_lane(x).to_le_bytes());
                    }
                    self.xmm[reg.number()] = u128::from_le_bytes(out);
                }
            }
            M::Movlhps => {
                let dst = self.xmm[instr.op_register(0).number()];
                let src = self.xmm[instr.op_register(1).number()];
                self.xmm[instr.op_register(0).number()] =
                    (dst & 0xffff_ffff_ffff_ffff) | (src << 64);
            }
            M::Movhlps => {
                let dst = self.xmm[instr.op_register(0).number()];
                let src = self.xmm[instr.op_register(1).number()];
                self.xmm[instr.op_register(0).number()] =
                    (dst & !0xffff_ffff_ffff_ffff) | (src >> 64);
            }
            M::Pslldq => {
                let reg = instr.op_register(0);
                let shift = (instr.immediate8() as u32).min(16) * 8;
                let dst = &mut self.xmm[reg.number()];
                *dst = if shift >= 128 { 0 } else { *dst << shift };
            }
            M::Psrldq => {
                let reg = instr.op_register(0);
                let shift = (instr.immediate8() as u32).min(16) * 8;
                let dst = &mut self.xmm[reg.number()];
                *dst = if shift >= 128 { 0 } else { *dst >> shift };
            }
            M::Psllq | M::Psrlq => {
                let reg = instr.op_register(0);
                let count = match instr.op_kind(1) {
                    OpKind::Immediate8 => u64::from(instr.immediate8()),
                    _ => self.read(env, instr, 1)?,
                };
                let left = instr.mnemonic() == M::Psllq;
                let shift_lane = |lane: u64| -> u64 {
                    if count >= 64 {
                        0
                    } else if left {
                        lane << count
                    } else {
                        lane >> count
                    }
                };
                if reg.is_xmm() {
                    let v = self.xmm[reg.number()];
                    let lo = shift_lane(v as u64);
                    let hi = shift_lane((v >> 64) as u64);
                    self.xmm[reg.number()] = u128::from(lo) | (u128::from(hi) << 64);
                } else {
                    let dst = &mut self.mm[reg.number()];
                    *dst = shift_lane(*dst);
                }
            }
            M::Pinsrw => {
                let reg = instr.op_register(0);
                let word = self.read(env, instr, 1)? & 0xffff;
                if reg.is_xmm() {
                    let lane = u32::from(instr.immediate8() & 7) * 16;
                    let dst = &mut self.xmm[reg.number()];
                    *dst = (*dst & !(0xffffu128 << lane)) | (u128::from(word) << lane);
                } else {
                    let lane = u32::from(instr.immediate8() & 3) * 16;
                    let dst = &mut self.mm[reg.number()];
                    *dst = (*dst & !(0xffffu64 << lane)) | (word << lane);
                }
            }
            M::Pextrw => {
                let src = instr.op_register(1);
                let word = if src.is_xmm() {
                    let lane = u32::from(instr.immediate8() & 7) * 16;
                    ((self.xmm[src.number()] >> lane) & 0xffff) as u64
                } else {
                    let lane = u32::from(instr.immediate8() & 3) * 16;
                    (self.mm[src.number()] >> lane) & 0xffff
                };
                self.write(env, instr, 0, word)?;
            }
            M::Pinsrb | M::Pinsrd | M::Pinsrq => {
                let reg = instr.op_register(0);
                let (mask, shift) = match instr.mnemonic() {
                    M::Pinsrb => (0xffu128, u32::from(instr.immediate8() & 15) * 8),
                    M::Pinsrd => (0xffff_ffffu128, u32::from(instr.immediate8() & 3) * 32),
                    M::Pinsrq => (u128::from(u64::MAX), u32::from(instr.immediate8() & 1) * 64),
                    _ => unreachable!(),
                };
                let val = u128::from(self.read(env, instr, 1)?) & mask;
                let dst = &mut self.xmm[reg.number()];
                *dst = (*dst & !(mask << shift)) | (val << shift);
            }
            M::Pextrb | M::Pextrd | M::Pextrq => {
                let src = instr.op_register(1);
                let (mask, shift) = match instr.mnemonic() {
                    M::Pextrb => (0xffu128, u32::from(instr.immediate8() & 15) * 8),
                    M::Pextrd => (0xffff_ffffu128, u32::from(instr.immediate8() & 3) * 32),
                    M::Pextrq => (u128::from(u64::MAX), u32::from(instr.immediate8() & 1) * 64),
                    _ => unreachable!(),
                };
                let val = ((self.xmm[src.number()] >> shift) & mask) as u64;
                self.write(env, instr, 0, val)?;
            }
            M::Ucomisd | M::Comisd => {
                let a = f64::from_bits(self.xmm[instr.op_register(0).number()] as u64);
                let b_bits = if instr.op_kind(1) == OpKind::Register {
                    self.xmm[instr.op_register(1).number()] as u64
                } else {
                    self.read(env, instr, 1)?
                };
                let b = f64::from_bits(b_bits);
                self.flags &= !(OF | SF | AF | ZF | PF | CF);
                match a.partial_cmp(&b) {
                    None => self.flags |= ZF | PF | CF,
                    Some(core::cmp::Ordering::Equal) => self.flags |= ZF,
                    Some(core::cmp::Ordering::Less) => self.flags |= CF,
                    Some(core::cmp::Ordering::Greater) => {}
                }
            }
            M::Ucomiss | M::Comiss => {
                let a = f32::from_bits(self.xmm[instr.op_register(0).number()] as u32);
                let b_bits = if instr.op_kind(1) == OpKind::Register {
                    self.xmm[instr.op_register(1).number()] as u32
                } else {
                    self.read(env, instr, 1)? as u32
                };
                let b = f32::from_bits(b_bits);
                self.flags &= !(OF | SF | AF | ZF | PF | CF);
                match a.partial_cmp(&b) {
                    None => self.flags |= ZF | PF | CF,
                    Some(core::cmp::Ordering::Equal) => self.flags |= ZF,
                    Some(core::cmp::Ordering::Less) => self.flags |= CF,
                    Some(core::cmp::Ordering::Greater) => {}
                }
            }
            // SHA-NI instructions
            M::Sha1rnds4 => {
                let dst = instr.op_register(0).number();
                let src2 = self.read_xmm(env, instr, 1)?;
                self.xmm[dst] = simd::sha1rnds4(self.xmm[dst], src2, instr.immediate8());
            }
            M::Sha1nexte => {
                let dst = instr.op_register(0).number();
                let src2 = self.read_xmm(env, instr, 1)?;
                self.xmm[dst] = simd::sha1nexte(self.xmm[dst], src2);
            }
            M::Sha1msg1 => {
                let dst = instr.op_register(0).number();
                let src2 = self.read_xmm(env, instr, 1)?;
                self.xmm[dst] = simd::sha1msg1(self.xmm[dst], src2);
            }
            M::Sha1msg2 => {
                let dst = instr.op_register(0).number();
                let src2 = self.read_xmm(env, instr, 1)?;
                self.xmm[dst] = simd::sha1msg2(self.xmm[dst], src2);
            }
            M::Sha256rnds2 => {
                let dst = instr.op_register(0).number();
                let src2 = self.read_xmm(env, instr, 1)?;
                self.xmm[dst] = simd::sha256rnds2(self.xmm[dst], src2, self.xmm[0]);
            }
            M::Sha256msg1 => {
                let dst = instr.op_register(0).number();
                let src2 = self.read_xmm(env, instr, 1)?;
                self.xmm[dst] = simd::sha256msg1(self.xmm[dst], src2);
            }
            M::Sha256msg2 => {
                let dst = instr.op_register(0).number();
                let src2 = self.read_xmm(env, instr, 1)?;
                self.xmm[dst] = simd::sha256msg2(self.xmm[dst], src2);
            }
            // AVX / AVX2 state management and moves (VEX only; reject EVEX cleanly)
            M::Vzeroupper => {
                Self::ensure_vex(instr)?;
                self.ymm_hi = [0; 16];
            }
            M::Vzeroall => {
                Self::ensure_vex(instr)?;
                self.xmm = [0; 16];
                self.ymm_hi = [0; 16];
            }
            M::Vmovdqu
            | M::Vmovdqa
            | M::Vmovups
            | M::Vmovupd
            | M::Vmovaps
            | M::Vmovapd
            | M::Vmovntdq
            | M::Vmovntdqa => {
                Self::ensure_vex(instr)?;
                let val = self.read_ymm(env, instr, 1)?;
                self.write_ymm(env, instr, 0, val)?;
            }
            M::Vmovd | M::Vmovq => {
                Self::ensure_vex(instr)?;
                if instr.op_kind(0) == OpKind::Register && instr.op_register(0).is_xmm() {
                    let val =
                        if instr.op_kind(1) == OpKind::Register && instr.op_register(1).is_xmm() {
                            self.xmm[instr.op_register(1).number()] as u64
                        } else {
                            self.read(env, instr, 1)?
                        };
                    let masked = if instr.mnemonic() == M::Vmovd {
                        val & 0xffff_ffff
                    } else {
                        val
                    };
                    let idx = instr.op_register(0).number();
                    self.xmm[idx] = u128::from(masked);
                    self.ymm_hi[idx] = 0;
                } else {
                    let src = self.xmm[instr.op_register(1).number()] as u64;
                    let masked = if instr.mnemonic() == M::Vmovd {
                        src & 0xffff_ffff
                    } else {
                        src
                    };
                    self.write(env, instr, 0, masked)?;
                }
            }
            M::Vpbroadcastb
            | M::Vpbroadcastw
            | M::Vpbroadcastd
            | M::Vpbroadcastq
            | M::Vbroadcastss
            | M::Vbroadcastsd => {
                Self::ensure_vex(instr)?;
                let raw = if instr.op_kind(1) == OpKind::Register && instr.op_register(1).is_xmm() {
                    self.xmm[instr.op_register(1).number()] as u64
                } else {
                    self.read(env, instr, 1)?
                };
                let lane = match instr.mnemonic() {
                    M::Vpbroadcastb => u128::from_le_bytes([raw as u8; 16]),
                    M::Vpbroadcastw => {
                        let w = (raw as u16).to_le_bytes();
                        let mut b = [0u8; 16];
                        for i in (0..16).step_by(2) {
                            b[i..i + 2].copy_from_slice(&w);
                        }
                        u128::from_le_bytes(b)
                    }
                    M::Vpbroadcastd | M::Vbroadcastss => {
                        let d = u128::from(raw as u32);
                        d | (d << 32) | (d << 64) | (d << 96)
                    }
                    M::Vpbroadcastq | M::Vbroadcastsd => u128::from(raw) | (u128::from(raw) << 64),
                    _ => unreachable!(),
                };
                self.write_ymm(env, instr, 0, (lane, lane))?;
            }
            M::Vbroadcasti128 | M::Vbroadcastf128 => {
                Self::ensure_vex(instr)?;
                let v = self.read_xmm(env, instr, 1)?;
                self.write_ymm(env, instr, 0, (v, v))?;
            }
            M::Vinserti128 | M::Vinsertf128 => {
                Self::ensure_vex(instr)?;
                let (mut lo, mut hi) = self.read_ymm(env, instr, 1)?;
                let src = self.read_xmm(env, instr, 2)?;
                if instr.immediate8() & 1 == 0 {
                    lo = src;
                } else {
                    hi = src;
                }
                self.write_ymm(env, instr, 0, (lo, hi))?;
            }
            M::Vextracti128 | M::Vextractf128 => {
                Self::ensure_vex(instr)?;
                let (lo, hi) = self.read_ymm(env, instr, 1)?;
                let v = if instr.immediate8() & 1 == 0 { lo } else { hi };
                self.write_ymm(env, instr, 0, (v, 0))?;
            }
            M::Vperm2i128 | M::Vperm2f128 => {
                Self::ensure_vex(instr)?;
                let (a_lo, a_hi) = self.read_ymm(env, instr, 1)?;
                let (b_lo, b_hi) = self.read_ymm(env, instr, 2)?;
                let imm = instr.immediate8();
                let pick = |sel: u8| -> u128 {
                    if sel & 0x08 != 0 {
                        0
                    } else {
                        match sel & 3 {
                            0 => a_lo,
                            1 => a_hi,
                            2 => b_lo,
                            _ => b_hi,
                        }
                    }
                };
                self.write_ymm(env, instr, 0, (pick(imm & 0xf), pick(imm >> 4)))?;
            }
            M::Vpermq | M::Vpermpd => {
                Self::ensure_vex(instr)?;
                let (lo, hi) = self.read_ymm(env, instr, 1)?;
                let imm = instr.immediate8();
                let q = [lo as u64, (lo >> 64) as u64, hi as u64, (hi >> 64) as u64];
                let r_lo = u128::from(q[(imm & 3) as usize])
                    | (u128::from(q[((imm >> 2) & 3) as usize]) << 64);
                let r_hi = u128::from(q[((imm >> 4) & 3) as usize])
                    | (u128::from(q[((imm >> 6) & 3) as usize]) << 64);
                self.write_ymm(env, instr, 0, (r_lo, r_hi))?;
            }
            M::Vpermd | M::Vpermps => {
                Self::ensure_vex(instr)?;
                let (idx_lo, idx_hi) = self.read_ymm(env, instr, 1)?;
                let (src_lo, src_hi) = self.read_ymm(env, instr, 2)?;
                let src: [u32; 8] = [
                    src_lo as u32,
                    (src_lo >> 32) as u32,
                    (src_lo >> 64) as u32,
                    (src_lo >> 96) as u32,
                    src_hi as u32,
                    (src_hi >> 32) as u32,
                    (src_hi >> 64) as u32,
                    (src_hi >> 96) as u32,
                ];
                let map_lane = |idx_v: u128| -> u128 {
                    let mut out = 0u128;
                    for i in 0..4 {
                        let sel = ((idx_v >> (i * 32)) & 7) as usize;
                        out |= u128::from(src[sel]) << (i * 32);
                    }
                    out
                };
                self.write_ymm(env, instr, 0, (map_lane(idx_lo), map_lane(idx_hi)))?;
            }
            // AVX / AVX2 bitwise & integer ALU (128-bit and 256-bit)
            M::Vpxor
            | M::Vxorps
            | M::Vxorpd
            | M::Vpor
            | M::Vorps
            | M::Vorpd
            | M::Vpand
            | M::Vandps
            | M::Vandpd
            | M::Vpandn
            | M::Vandnps
            | M::Vandnpd
            | M::Vpaddb
            | M::Vpaddw
            | M::Vpaddd
            | M::Vpaddq
            | M::Vpsubb
            | M::Vpsubw
            | M::Vpsubd
            | M::Vpsubq
            | M::Vpmuludq
            | M::Vpmulld
            | M::Vpshufb
            | M::Vpunpcklbw
            | M::Vpunpckhbw
            | M::Vpunpcklwd
            | M::Vpunpckhwd
            | M::Vpunpckldq
            | M::Vpunpckhdq
            | M::Vpunpcklqdq
            | M::Vpunpckhqdq
            | M::Vpcmpeqb
            | M::Vpcmpeqw
            | M::Vpcmpeqd
            | M::Vpcmpeqq
            | M::Vpcmpgtb
            | M::Vpcmpgtw
            | M::Vpcmpgtd => {
                Self::ensure_vex(instr)?;
                let (a_lo, a_hi) = self.read_ymm(env, instr, 1)?;
                let (b_lo, b_hi) = self.read_ymm(env, instr, 2)?;
                let apply = |a: u128, b: u128| match instr.mnemonic() {
                    M::Vpxor | M::Vxorps | M::Vxorpd => a ^ b,
                    M::Vpor | M::Vorps | M::Vorpd => a | b,
                    M::Vpand | M::Vandps | M::Vandpd => a & b,
                    M::Vpandn | M::Vandnps | M::Vandnpd => !a & b,
                    M::Vpaddb => simd::padd_b(a, b),
                    M::Vpaddw => simd::padd_w(a, b),
                    M::Vpaddd => simd::padd_d(a, b),
                    M::Vpaddq => simd::padd_q(a, b),
                    M::Vpsubb => simd::psub_b(a, b),
                    M::Vpsubw => simd::psub_w(a, b),
                    M::Vpsubd => simd::psub_d(a, b),
                    M::Vpsubq => simd::psub_q(a, b),
                    M::Vpmuludq => simd::pmuludq(a, b),
                    M::Vpmulld => simd::pmulld(a, b),
                    M::Vpshufb => simd::pshufb(a, b),
                    M::Vpunpcklbw => simd::punpck_b(a, b, false),
                    M::Vpunpckhbw => simd::punpck_b(a, b, true),
                    M::Vpunpcklwd => simd::punpck_w(a, b, false),
                    M::Vpunpckhwd => simd::punpck_w(a, b, true),
                    M::Vpunpckldq => simd::punpck_d(a, b, false),
                    M::Vpunpckhdq => simd::punpck_d(a, b, true),
                    M::Vpunpcklqdq => simd::punpck_q(a, b, false),
                    M::Vpunpckhqdq => simd::punpck_q(a, b, true),
                    M::Vpcmpeqb => simd::pcmpeq_b(a, b),
                    M::Vpcmpeqw => simd::pcmpeq_w(a, b),
                    M::Vpcmpeqd => simd::pcmpeq_d(a, b),
                    M::Vpcmpeqq => simd::pcmpeq_q(a, b),
                    M::Vpcmpgtb => simd::pcmpgt_b(a, b),
                    M::Vpcmpgtw => simd::pcmpgt_w(a, b),
                    M::Vpcmpgtd => simd::pcmpgt_d(a, b),
                    _ => unreachable!(),
                };
                self.write_ymm(env, instr, 0, (apply(a_lo, b_lo), apply(a_hi, b_hi)))?;
            }
            M::Vpshufd => {
                Self::ensure_vex(instr)?;
                let (a_lo, a_hi) = self.read_ymm(env, instr, 1)?;
                let imm = instr.immediate8();
                self.write_ymm(
                    env,
                    instr,
                    0,
                    (simd::pshufd(a_lo, imm), simd::pshufd(a_hi, imm)),
                )?;
            }
            M::Vpalignr => {
                Self::ensure_vex(instr)?;
                let (a_lo, a_hi) = self.read_ymm(env, instr, 1)?;
                let (b_lo, b_hi) = self.read_ymm(env, instr, 2)?;
                let imm = instr.immediate8();
                self.write_ymm(
                    env,
                    instr,
                    0,
                    (
                        simd::palignr(a_lo, b_lo, imm),
                        simd::palignr(a_hi, b_hi, imm),
                    ),
                )?;
            }
            M::Vpsllw
            | M::Vpsrlw
            | M::Vpsraw
            | M::Vpslld
            | M::Vpsrld
            | M::Vpsrad
            | M::Vpsllq
            | M::Vpsrlq => {
                Self::ensure_vex(instr)?;
                let (a_lo, a_hi) = self.read_ymm(env, instr, 1)?;
                let count = match instr.op_kind(2) {
                    OpKind::Immediate8 => u64::from(instr.immediate8()),
                    _ => self.read_xmm(env, instr, 2)? as u64,
                };
                let shift = |v: u128| match instr.mnemonic() {
                    M::Vpsllw => simd::pshift_w(v, count, 0),
                    M::Vpsrlw => simd::pshift_w(v, count, 1),
                    M::Vpsraw => simd::pshift_w(v, count, 2),
                    M::Vpslld => simd::pshift_d(v, count, 0),
                    M::Vpsrld => simd::pshift_d(v, count, 1),
                    M::Vpsrad => simd::pshift_d(v, count, 2),
                    M::Vpsllq => simd::pshift_q(v, count, true),
                    M::Vpsrlq => simd::pshift_q(v, count, false),
                    _ => unreachable!(),
                };
                self.write_ymm(env, instr, 0, (shift(a_lo), shift(a_hi)))?;
            }
            M::Vpslldq | M::Vpsrldq => {
                Self::ensure_vex(instr)?;
                let (a_lo, a_hi) = self.read_ymm(env, instr, 1)?;
                let imm = instr.immediate8();
                let left = instr.mnemonic() == M::Vpslldq;
                self.write_ymm(
                    env,
                    instr,
                    0,
                    (
                        simd::pshift_dq(a_lo, imm, left),
                        simd::pshift_dq(a_hi, imm, left),
                    ),
                )?;
            }
            M::Vpmovmskb => {
                Self::ensure_vex(instr)?;
                let (lo, hi) = self.read_ymm(env, instr, 1)?;
                let mut mask = simd::pmovmskb(lo);
                if Self::is_ymm_op(instr, 1) {
                    mask |= simd::pmovmskb(hi) << 16;
                }
                self.write(env, instr, 0, u64::from(mask))?;
            }
            M::Vptest => {
                Self::ensure_vex(instr)?;
                let (a_lo, a_hi) = self.read_ymm(env, instr, 0)?;
                let (b_lo, b_hi) = self.read_ymm(env, instr, 1)?;
                let is_256 = Self::is_ymm_op(instr, 0);
                let zf = (a_lo & b_lo) == 0 && (!is_256 || (a_hi & b_hi) == 0);
                let cf = (!a_lo & b_lo) == 0 && (!is_256 || (!a_hi & b_hi) == 0);
                self.flags &= !(OF | SF | AF | PF | ZF | CF);
                self.set_flag(ZF, zf);
                self.set_flag(CF, cf);
            }
            M::Pxor
            | M::Xorps
            | M::Xorpd
            | M::Por
            | M::Orps
            | M::Orpd
            | M::Pand
            | M::Andps
            | M::Andpd
            | M::Pandn
            | M::Andnps
            | M::Andnpd => {
                let dst_reg = instr.op_register(0);
                if dst_reg.is_xmm() {
                    let a = self.xmm[dst_reg.number()];
                    let b = self.read_xmm(env, instr, 1)?;
                    self.xmm[dst_reg.number()] = match instr.mnemonic() {
                        M::Pxor | M::Xorps | M::Xorpd => a ^ b,
                        M::Por | M::Orps | M::Orpd => a | b,
                        M::Pand | M::Andps | M::Andpd => a & b,
                        M::Pandn | M::Andnps | M::Andnpd => !a & b,
                        _ => unreachable!(),
                    };
                } else {
                    let a = self.mm[dst_reg.number()];
                    let b = self.read(env, instr, 1)?;
                    self.mm[dst_reg.number()] = match instr.mnemonic() {
                        M::Pxor => a ^ b,
                        M::Por => a | b,
                        M::Pand => a & b,
                        M::Pandn => !a & b,
                        _ => unreachable!(),
                    };
                }
            }
            M::Emms => {}
            M::Ldmxcsr => {
                self.mxcsr = self.read(env, instr, 0)? as u32;
            }
            M::Stmxcsr => {
                self.write(env, instr, 0, u64::from(self.mxcsr))?;
            }
            M::Xgetbv => {
                if self.cr4 & (1 << 18) == 0 {
                    return Err(Fault::InvalidOpcode.into());
                }
                if self.gpr[gpr::CX] as u32 != 0 {
                    return Err(Fault::GeneralProtection(0).into());
                }
                self.set_reg(gpr::AX, Width::B4, self.xcr0);
                self.set_reg(gpr::DX, Width::B4, self.xcr0 >> 32);
            }
            M::Xsetbv => {
                let Some(xsave) = self.xsave.filter(|_| self.cr4 & (1 << 18) != 0) else {
                    return Err(Fault::InvalidOpcode.into());
                };
                if self.cpl() != 0 || self.gpr[gpr::CX] as u32 != 0 {
                    return Err(Fault::GeneralProtection(0).into());
                }
                let val = (self.reg(gpr::DX, Width::B4) << 32) | self.reg(gpr::AX, Width::B4);
                // x87 (bit 0) must be set; AVX (bit 2) requires SSE (bit 1).
                if val & 1 == 0 || (val & 4 != 0 && val & 2 == 0) || val & !xsave.supported() != 0 {
                    return Err(Fault::GeneralProtection(0).into());
                }
                self.xcr0 = val;
            }
            M::Fxsave
            | M::Fxsave64
            | M::Xsave
            | M::Xsave64
            | M::Xsaveopt
            | M::Xsaveopt64
            | M::Xsavec
            | M::Xsavec64
            | M::Xsaves
            | M::Xsaves64 => {
                let (segment, offset) = self.effective_address(instr)?;
                let base = self.linear(segment, offset);
                let fxsave = matches!(instr.mnemonic(), M::Fxsave | M::Fxsave64);
                // The requested-feature bitmap: XSAVE stores only the
                // components in XCR0 and EDX:EAX; FXSAVE stores x87 and SSE.
                let bv = if fxsave {
                    0b11
                } else {
                    let mask = (self.reg(gpr::DX, Width::B4) << 32) | self.reg(gpr::AX, Width::B4);
                    self.xcr0 & mask
                };
                if bv & 1 != 0 {
                    for off in (0..0x18u64).chain(0x20..0xa0).step_by(8) {
                        self.write_linear(env, base.wrapping_add(off), Width::B8, 0)?;
                    }
                    self.write_linear(env, base, Width::B2, u64::from(self.fpu_cw))?;
                    self.write_linear(
                        env,
                        base.wrapping_add(2),
                        Width::B2,
                        u64::from(self.fpu_sw),
                    )?;
                    for (i, &m) in self.mm.iter().enumerate() {
                        let at = base.wrapping_add(0x20 + i as u64 * 16);
                        self.write_linear(env, at, Width::B8, m)?;
                    }
                }
                // MXCSR belongs to both SSE and AVX state.
                if bv & 0b110 != 0 {
                    let at = base.wrapping_add(0x18);
                    self.write_linear(env, at, Width::B4, u64::from(self.mxcsr))?;
                    self.write_linear(env, at.wrapping_add(4), Width::B4, 0x0000_ffff)?;
                }
                if bv & 0b10 != 0 {
                    for (i, &x) in self.xmm.iter().enumerate() {
                        let at = base.wrapping_add(0xa0 + i as u64 * 16);
                        self.write_linear(env, at, Width::B8, x as u64)?;
                        self.write_linear(env, at.wrapping_add(8), Width::B8, (x >> 64) as u64)?;
                    }
                }
                if !fxsave {
                    let compact = matches!(
                        instr.mnemonic(),
                        M::Xsavec | M::Xsavec64 | M::Xsaves | M::Xsaves64
                    );
                    let xcomp = if compact { (1u64 << 63) | bv } else { 0 };
                    let stored_bv = if compact {
                        bv
                    } else {
                        let existing = self.read_linear(env, base.wrapping_add(512), Width::B8)?;
                        existing | bv
                    };
                    self.write_linear(env, base.wrapping_add(512), Width::B8, stored_bv)?;
                    self.write_linear(env, base.wrapping_add(520), Width::B8, xcomp)?;
                    for off in (528..576u64).step_by(8) {
                        self.write_linear(env, base.wrapping_add(off), Width::B8, 0)?;
                    }
                    if bv & (1 << 2) != 0 {
                        for (i, &hi) in self.ymm_hi.iter().enumerate() {
                            let at = base.wrapping_add(576 + i as u64 * 16);
                            self.write_linear(env, at, Width::B8, hi as u64)?;
                            self.write_linear(
                                env,
                                at.wrapping_add(8),
                                Width::B8,
                                (hi >> 64) as u64,
                            )?;
                        }
                    }
                }
            }
            M::Fxrstor | M::Fxrstor64 | M::Xrstor | M::Xrstor64 | M::Xrstors | M::Xrstors64 => {
                let (segment, offset) = self.effective_address(instr)?;
                let base = self.linear(segment, offset);
                let is_xrstor = !matches!(instr.mnemonic(), M::Fxrstor | M::Fxrstor64);
                let req_mask = if is_xrstor {
                    let mask = (self.reg(gpr::DX, Width::B4) << 32) | self.reg(gpr::AX, Width::B4);
                    self.xcr0 & mask
                } else {
                    0b11
                };
                let xstate_bv = if is_xrstor {
                    self.read_linear(env, base.wrapping_add(512), Width::B8)?
                } else {
                    0b11
                };
                if req_mask & 1 != 0 {
                    if xstate_bv & 1 != 0 {
                        self.fpu_cw = self.read_linear(env, base, Width::B2)? as u16;
                        self.fpu_sw =
                            self.read_linear(env, base.wrapping_add(2), Width::B2)? as u16;
                        for i in 0..8 {
                            self.mm[i] = self.read_linear(
                                env,
                                base.wrapping_add(0x20 + i as u64 * 16),
                                Width::B8,
                            )?;
                        }
                    } else {
                        self.fpu_cw = 0x037f;
                        self.fpu_sw = 0;
                        self.mm = [0; 8];
                    }
                }
                if req_mask & 0b110 != 0 {
                    self.mxcsr = self.read_linear(env, base.wrapping_add(0x18), Width::B4)? as u32;
                }
                if req_mask & 2 != 0 {
                    if xstate_bv & 2 != 0 {
                        for i in 0..16 {
                            let at = base.wrapping_add(0xa0 + i as u64 * 16);
                            let lo = self.read_linear(env, at, Width::B8)?;
                            let hi = self.read_linear(env, at.wrapping_add(8), Width::B8)?;
                            self.xmm[i] = u128::from(lo) | (u128::from(hi) << 64);
                        }
                    } else {
                        self.xmm = [0; 16];
                    }
                }
                if req_mask & 4 != 0 {
                    if xstate_bv & 4 != 0 {
                        for i in 0..16 {
                            let at = base.wrapping_add(576 + i as u64 * 16);
                            let lo = self.read_linear(env, at, Width::B8)?;
                            let hi = self.read_linear(env, at.wrapping_add(8), Width::B8)?;
                            self.ymm_hi[i] = u128::from(lo) | (u128::from(hi) << 64);
                        }
                    } else {
                        self.ymm_hi = [0; 16];
                    }
                }
            }
            M::Fninit => {
                self.fpu_cw = 0x037f;
                self.fpu_sw = 0;
                self.fpu_st = [0; 8];
            }
            M::Fnclex => self.fpu_sw &= !0x80ff,
            M::Fnstsw => self.write(env, instr, 0, u64::from(self.fpu_sw))?,
            M::Fnstcw => self.write(env, instr, 0, u64::from(self.fpu_cw))?,
            M::Fldcw => self.fpu_cw = self.read(env, instr, 0)? as u16,
            M::Fldz => self.fpu_push(0.0),
            M::Fld1 => self.fpu_push(1.0),
            M::Fild => {
                let raw = self.read(env, instr, 0)?;
                let v = match instr.memory_size().size() {
                    2 => f64::from(raw as i16),
                    4 => f64::from(raw as i32),
                    _ => (raw as i64) as f64,
                };
                self.fpu_push(v);
            }
            M::Fld => {
                let v = self.read_fpu_operand(env, instr, 0)?;
                self.fpu_push(v);
            }
            M::Fst | M::Fstp => {
                let v = self.fpu_get(0);
                self.write_fpu_operand(env, instr, 0, v)?;
                if instr.mnemonic() == M::Fstp {
                    self.fpu_pop();
                }
            }
            M::Fist | M::Fistp | M::Fisttp => {
                let v = self.fpu_get(0);
                let rounded = if instr.mnemonic() == M::Fisttp {
                    v.trunc()
                } else {
                    v.round_ties_even()
                };
                let bits = match instr.memory_size().size() {
                    2 => (rounded as i16 as u16) as u64,
                    4 => (rounded as i32 as u32) as u64,
                    _ => rounded as i64 as u64,
                };
                self.write(env, instr, 0, bits)?;
                if matches!(instr.mnemonic(), M::Fistp | M::Fisttp) {
                    self.fpu_pop();
                }
            }
            M::Fxch => {
                let i = if instr.op_count() > 0 && instr.op_kind(0) == OpKind::Register {
                    instr.op_register(0).number()
                } else {
                    1
                };
                let a = self.fpu_get(0);
                let b = self.fpu_get(i);
                self.fpu_set(0, b);
                self.fpu_set(i, a);
            }
            M::Fchs => {
                let v = -self.fpu_get(0);
                self.fpu_set(0, v);
            }
            M::Fabs => {
                let v = self.fpu_get(0).abs();
                self.fpu_set(0, v);
            }
            M::Fsqrt => {
                let v = self.fpu_get(0).sqrt();
                self.fpu_set(0, v);
            }
            M::Frndint => {
                let v = self.fpu_get(0).round_ties_even();
                self.fpu_set(0, v);
            }
            M::Fadd
            | M::Faddp
            | M::Fsub
            | M::Fsubp
            | M::Fsubr
            | M::Fsubrp
            | M::Fmul
            | M::Fmulp
            | M::Fdiv
            | M::Fdivp
            | M::Fdivr
            | M::Fdivrp => {
                let (dst_idx, a, b) = if instr.op_count() == 1 {
                    (0, self.fpu_get(0), self.read_fpu_operand(env, instr, 0)?)
                } else if instr.op_count() == 2 {
                    let di = instr.op_register(0).number();
                    let si = instr.op_register(1).number();
                    (di, self.fpu_get(di), self.fpu_get(si))
                } else {
                    (1, self.fpu_get(1), self.fpu_get(0))
                };
                let res = match instr.mnemonic() {
                    M::Fadd | M::Faddp => a + b,
                    M::Fsub | M::Fsubp => a - b,
                    M::Fsubr | M::Fsubrp => b - a,
                    M::Fmul | M::Fmulp => a * b,
                    M::Fdiv | M::Fdivp => a / b,
                    M::Fdivr | M::Fdivrp => b / a,
                    _ => unreachable!(),
                };
                self.fpu_set(dst_idx, res);
                if matches!(
                    instr.mnemonic(),
                    M::Faddp | M::Fsubp | M::Fsubrp | M::Fmulp | M::Fdivp | M::Fdivrp
                ) {
                    self.fpu_pop();
                }
            }
            M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip => {
                let a = self.fpu_get(0);
                let b = self.fpu_get(instr.op_register(1).number());
                let (zf, pf, cf) = if a.is_nan() || b.is_nan() {
                    (true, true, true)
                } else if a < b {
                    (false, false, true)
                } else if a > b {
                    (false, false, false)
                } else {
                    (true, false, false)
                };
                self.set_flag(ZF, zf);
                self.set_flag(PF, pf);
                self.set_flag(CF, cf);
                self.set_flag(OF, false);
                self.set_flag(SF, false);
                self.set_flag(AF, false);
                if matches!(instr.mnemonic(), M::Fcomip | M::Fucomip) {
                    self.fpu_pop();
                }
            }
            M::Movzx => {
                let value = self.read(env, instr, 1)?;
                self.write(env, instr, 0, value)?;
            }
            M::Movsx | M::Movsxd => {
                let value = self.width(instr, 1)?.sign_extend(self.read(env, instr, 1)?);
                self.write(env, instr, 0, value)?;
            }
            M::Lea => {
                let (_, offset) = self.effective_address(instr)?;
                self.write(env, instr, 0, offset)?;
            }
            M::Xchg => {
                let (a, b) = (self.read(env, instr, 0)?, self.read(env, instr, 1)?);
                self.write(env, instr, 0, b)?;
                self.write(env, instr, 1, a)?;
            }
            M::Cmova
            | M::Cmovae
            | M::Cmovb
            | M::Cmovbe
            | M::Cmove
            | M::Cmovg
            | M::Cmovge
            | M::Cmovl
            | M::Cmovle
            | M::Cmovne
            | M::Cmovno
            | M::Cmovnp
            | M::Cmovns
            | M::Cmovo
            | M::Cmovp
            | M::Cmovs => {
                let value = self.read(env, instr, 1)?;
                if self.condition(instr.condition_code()) {
                    self.write(env, instr, 0, value)?;
                }
            }
            M::Seta
            | M::Setae
            | M::Setb
            | M::Setbe
            | M::Sete
            | M::Setg
            | M::Setge
            | M::Setl
            | M::Setle
            | M::Setne
            | M::Setno
            | M::Setnp
            | M::Setns
            | M::Seto
            | M::Setp
            | M::Sets => {
                let value = u64::from(self.condition(instr.condition_code()));
                self.write(env, instr, 0, value)?;
            }

            M::Push => {
                let width = self.operand_width(instr);
                let value = self.read(env, instr, 0)?;
                self.push(env, width, value)?;
            }
            M::Pop => {
                let width = self.operand_width(instr);
                // The stack pointer moves first: POP [ESP+n] addresses with
                // the new value and POP ESP keeps what was popped.
                let value = self.pop(env, width)?;
                let reg = instr.op0_register();
                if instr.op0_kind() == OpKind::Register && reg.is_segment_register() {
                    self.load_data_segment(env, reg, value as u16)?;
                } else {
                    self.write(env, instr, 0, value)?;
                }
            }
            M::Pusha | M::Pushad => {
                let width = self.operand_width(instr);
                let sp = self.gpr[gpr::SP];
                for index in 0..8 {
                    let value = if index == gpr::SP {
                        sp
                    } else {
                        self.gpr[index]
                    };
                    self.push(env, width, value)?;
                }
            }
            M::Popa | M::Popad => {
                let width = self.operand_width(instr);
                for index in (0..8).rev() {
                    let value = self.pop(env, width)?;
                    if index != gpr::SP {
                        self.set_reg(index, width, value);
                    }
                }
            }
            M::Pushf | M::Pushfd | M::Pushfq => {
                // The saved image never has VM or RF set.
                let image = u64::from(self.flags & 0x00fc_ffff);
                let width = match instr.mnemonic() {
                    M::Pushfq => Width::B8,
                    _ => self.operand_width(instr),
                };
                self.push(env, width, image)?;
            }
            M::Popf | M::Popfd | M::Popfq => {
                let width = match instr.mnemonic() {
                    M::Popfq => Width::B8,
                    _ => self.operand_width(instr),
                };
                self.pop_flags(env, width)?;
            }
            M::Lahf => {
                let image = u64::from(self.flags & 0xff);
                self.write_register(Register::AH, image)?;
            }
            M::Sahf => {
                let ah = self.read_register(Register::AH)? as u32;
                self.set_status(self.flags & OF | ah & (SF | ZF | AF | PF | CF));
            }

            M::Add | M::Adc | M::Sub | M::Sbb | M::Cmp | M::And | M::Or | M::Xor | M::Test => {
                let w = self.width(instr, 0)?;
                let a = self.read(env, instr, 0)?;
                let b = self.read(env, instr, 1)? & w.mask();
                let (res, status) = match instr.mnemonic() {
                    M::Add => alu::add(w, a, b, false),
                    M::Adc => alu::add(w, a, b, carry),
                    M::Sub | M::Cmp => alu::sub(w, a, b, false),
                    M::Sbb => alu::sub(w, a, b, carry),
                    M::And | M::Test => (a & b, alu::logic(w, a & b)),
                    M::Or => (a | b, alu::logic(w, a | b)),
                    _ => (a ^ b, alu::logic(w, a ^ b)),
                };
                if !matches!(instr.mnemonic(), M::Cmp | M::Test) {
                    self.write(env, instr, 0, res)?;
                }
                self.set_status(status);
            }
            M::Inc | M::Dec => {
                let w = self.width(instr, 0)?;
                let a = self.read(env, instr, 0)?;
                let (res, flags) = if instr.mnemonic() == M::Inc {
                    alu::inc(w, a, self.flags)
                } else {
                    alu::dec(w, a, self.flags)
                };
                self.write(env, instr, 0, res)?;
                self.flags = flags;
            }
            M::Neg => {
                let w = self.width(instr, 0)?;
                let a = self.read(env, instr, 0)?;
                let (res, status) = alu::sub(w, 0, a, false);
                self.write(env, instr, 0, res)?;
                self.set_status(status);
            }
            M::Not => {
                let a = self.read(env, instr, 0)?;
                self.write(env, instr, 0, !a)?;
            }
            M::Rol | M::Ror | M::Rcl | M::Rcr | M::Shl | M::Sal | M::Shr | M::Sar => {
                let op = match instr.mnemonic() {
                    M::Rol => Shift::Rol,
                    M::Ror => Shift::Ror,
                    M::Rcl => Shift::Rcl,
                    M::Rcr => Shift::Rcr,
                    M::Shr => Shift::Shr,
                    M::Sar => Shift::Sar,
                    _ => Shift::Shl,
                };
                let w = self.width(instr, 0)?;
                let a = self.read(env, instr, 0)?;
                let count = self.read(env, instr, 1)?;
                let (res, flags) = alu::shift(op, w, a, count, self.flags);
                self.write(env, instr, 0, res)?;
                self.flags = flags;
            }
            M::Shld | M::Shrd => {
                let w = self.width(instr, 0)?;
                let a = self.read(env, instr, 0)?;
                let fill = self.read(env, instr, 1)?;
                let count = self.read(env, instr, 2)?;
                let left = instr.mnemonic() == M::Shld;
                let (res, flags) = alu::shift_double(left, w, a, fill, count, self.flags);
                self.write(env, instr, 0, res)?;
                self.flags = flags;
            }
            M::Mul | M::Imul if instr.op_count() == 1 => {
                let w = self.width(instr, 0)?;
                let a = self.reg(gpr::AX, w);
                let b = self.read(env, instr, 0)?;
                let (lo, hi, status) = if instr.mnemonic() == M::Mul {
                    alu::mul(w, a, b)
                } else {
                    alu::imul(w, a, b)
                };
                self.set_double(w, lo, hi);
                self.set_status(status);
            }
            M::Imul => {
                let w = self.width(instr, 0)?;
                let a = self.read(env, instr, 1)?;
                let b = if instr.op_count() == 3 {
                    self.read(env, instr, 2)?
                } else {
                    self.read(env, instr, 0)?
                };
                let (lo, _, status) = alu::imul(w, a, b);
                self.write(env, instr, 0, lo)?;
                self.set_status(status);
            }
            M::Div | M::Idiv => {
                let w = self.width(instr, 0)?;
                let divisor = self.read(env, instr, 0)?;
                let (lo, hi) = if w == Width::B1 {
                    (self.reg(gpr::AX, w), self.gpr[gpr::AX] >> 8)
                } else {
                    (self.reg(gpr::AX, w), self.reg(gpr::DX, w))
                };
                let divided = if instr.mnemonic() == M::Div {
                    alu::div(w, lo, hi, divisor)
                } else {
                    alu::idiv(w, lo, hi, divisor)
                };
                let (quotient, remainder) = divided.ok_or(Fault::DivideError)?;
                self.set_double(w, quotient, remainder);
            }
            M::Cbw => self.set_reg(gpr::AX, Width::B2, Width::B1.sign_extend(self.gpr[gpr::AX])),
            M::Cwde => self.set_reg(gpr::AX, Width::B4, Width::B2.sign_extend(self.gpr[gpr::AX])),
            M::Cdqe => self.set_reg(gpr::AX, Width::B8, Width::B4.sign_extend(self.gpr[gpr::AX])),
            M::Cwd => {
                let sign = Width::B2.sign_extend(self.gpr[gpr::AX]) >> 16;
                self.set_reg(gpr::DX, Width::B2, sign);
            }
            M::Cdq => {
                let sign = Width::B4.sign_extend(self.gpr[gpr::AX]) >> 32;
                self.set_reg(gpr::DX, Width::B4, sign);
            }
            M::Cqo => {
                let sign = if (self.gpr[gpr::AX] as i64) < 0 {
                    u64::MAX
                } else {
                    0
                };
                self.set_reg(gpr::DX, Width::B8, sign);
            }
            M::Bt | M::Bts | M::Btr | M::Btc => return self.bit_test(env, instr),
            M::Bsf | M::Bsr => {
                let w = self.width(instr, 0)?;
                let src = self.read(env, instr, 1)? & w.mask();
                self.set_flag(ZF, src == 0);
                // A zero source leaves the destination as it was.
                if src != 0 {
                    let index = if instr.mnemonic() == M::Bsf {
                        src.trailing_zeros()
                    } else {
                        63 - src.leading_zeros()
                    };
                    self.write(env, instr, 0, u64::from(index))?;
                }
            }
            M::Tzcnt => {
                let w = self.width(instr, 0)?;
                let src = self.read(env, instr, 1)? & w.mask();
                let bits = w.bits();
                let count = if src == 0 { bits } else { src.trailing_zeros() };
                self.set_flag(CF, src == 0);
                self.set_flag(ZF, count == 0);
                self.write(env, instr, 0, u64::from(count))?;
            }
            M::Lzcnt => {
                let w = self.width(instr, 0)?;
                let src = self.read(env, instr, 1)? & w.mask();
                let bits = w.bits();
                let count = if src == 0 {
                    bits
                } else {
                    src.leading_zeros() - (64 - bits)
                };
                self.set_flag(CF, src == 0);
                self.set_flag(ZF, count == 0);
                self.write(env, instr, 0, u64::from(count))?;
            }
            M::Movbe => {
                let value = self.read(env, instr, 1)?;
                let swapped = match self.width(instr, 0)? {
                    Width::B2 => u64::from((value as u16).swap_bytes()),
                    Width::B4 => u64::from((value as u32).swap_bytes()),
                    _ => value.swap_bytes(),
                };
                self.write(env, instr, 0, swapped)?;
            }
            M::Pdep | M::Pext => {
                let w = self.width(instr, 0)?;
                let src = self.read(env, instr, 1)? & w.mask();
                let mask = self.read(env, instr, 2)? & w.mask();
                let deposit = instr.mnemonic() == M::Pdep;
                // The set bits of the mask, lowest first, pair with the low bits.
                let result = (0..64).filter(|bit| mask >> bit & 1 != 0).enumerate().fold(
                    0u64,
                    |acc, (low, bit)| {
                        let (from, to) = if deposit { (low, bit) } else { (bit, low) };
                        acc | (src >> from & 1) << to
                    },
                );
                self.write(env, instr, 0, result)?;
            }
            // ADCX carries through CF only, ADOX through OF only.
            M::Adcx | M::Adox => {
                let w = self.width(instr, 0)?;
                let flag = if instr.mnemonic() == M::Adcx { CF } else { OF };
                let a = self.read(env, instr, 0)? & w.mask();
                let b = self.read(env, instr, 1)? & w.mask();
                let sum = u128::from(a) + u128::from(b) + u128::from(self.flags & flag != 0);
                self.set_flag(flag, sum >> w.bits() != 0);
                self.write(env, instr, 0, sum as u64 & w.mask())?;
            }
            M::Popcnt => {
                let w = self.width(instr, 0)?;
                let src = self.read(env, instr, 1)? & w.mask();
                let count = src.count_ones();
                self.flags &= !(CF | OF | SF | AF | PF);
                self.set_flag(ZF, count == 0);
                self.write(env, instr, 0, u64::from(count))?;
            }
            M::Shlx | M::Shrx | M::Sarx | M::Rorx => {
                let w = self.width(instr, 0)?;
                let src = self.read(env, instr, 1)? & w.mask();
                let cnt = self.read(env, instr, 2)? as u32;
                let shift = cnt & if w == Width::B8 { 63 } else { 31 };
                let res = match (instr.mnemonic(), w) {
                    (M::Shlx, Width::B8) => src.wrapping_shl(shift),
                    (M::Shlx, _) => u64::from((src as u32).wrapping_shl(shift)),
                    (M::Shrx, Width::B8) => src.wrapping_shr(shift),
                    (M::Shrx, _) => u64::from((src as u32).wrapping_shr(shift)),
                    (M::Sarx, Width::B8) => ((src as i64).wrapping_shr(shift)) as u64,
                    (M::Sarx, _) => u64::from(((src as i32).wrapping_shr(shift)) as u32),
                    (M::Rorx, Width::B8) => src.rotate_right(shift),
                    (M::Rorx, _) => u64::from((src as u32).rotate_right(shift)),
                    _ => unreachable!(),
                };
                self.write(env, instr, 0, res)?;
            }
            M::Andn => {
                let w = self.width(instr, 0)?;
                let a = self.read(env, instr, 1)?;
                let b = self.read(env, instr, 2)?;
                let res = (!a & b) & w.mask();
                self.flags &= !(CF | OF);
                self.set_flag(ZF, res == 0);
                self.set_flag(SF, (res >> (w.bits() - 1)) & 1 != 0);
                self.write(env, instr, 0, res)?;
            }
            M::Bextr => {
                let w = self.width(instr, 0)?;
                let src = self.read(env, instr, 1)? & w.mask();
                let ctl = self.read(env, instr, 2)?;
                let start = (ctl & 0xff) as u32;
                let len = ((ctl >> 8) & 0xff) as u32;
                let bits = w.bits();
                let res = if start >= bits || len == 0 {
                    0
                } else {
                    let shifted = src >> start;
                    if len >= bits {
                        shifted
                    } else {
                        shifted & ((1u64 << len) - 1)
                    }
                };
                self.flags &= !(CF | OF);
                self.set_flag(ZF, res == 0);
                self.write(env, instr, 0, res)?;
            }
            M::Blsi | M::Blsmsk | M::Blsr => {
                let w = self.width(instr, 0)?;
                let s = self.read(env, instr, 1)? & w.mask();
                let (res, cf) = match instr.mnemonic() {
                    M::Blsi => (s.isolate_lowest_one() & w.mask(), s != 0),
                    M::Blsmsk => ((s.wrapping_sub(1) ^ s) & w.mask(), s == 0),
                    M::Blsr => ((s.wrapping_sub(1) & s) & w.mask(), s == 0),
                    _ => unreachable!(),
                };
                self.flags &= !OF;
                self.set_flag(CF, cf);
                self.set_flag(ZF, res == 0);
                self.set_flag(SF, (res >> (w.bits() - 1)) & 1 != 0);
                self.write(env, instr, 0, res)?;
            }
            M::Bzhi => {
                let w = self.width(instr, 0)?;
                let s = self.read(env, instr, 1)? & w.mask();
                let idx = (self.read(env, instr, 2)? & 0xff) as u32;
                let bits = w.bits();
                let res = if idx >= bits {
                    s
                } else {
                    s & ((1u64 << idx) - 1)
                };
                self.flags &= !OF;
                self.set_flag(CF, idx >= bits);
                self.set_flag(ZF, res == 0);
                self.set_flag(SF, (res >> (bits - 1)) & 1 != 0);
                self.write(env, instr, 0, res)?;
            }
            M::Mulx => {
                let w = self.width(instr, 0)?;
                let a = self.reg(gpr::DX, w) & w.mask();
                let b = self.read(env, instr, 2)? & w.mask();
                let prod = u128::from(a) * u128::from(b);
                let lo = (prod as u64) & w.mask();
                let hi = ((prod >> w.bits()) as u64) & w.mask();
                // SDM: if op0 == op1, high half wins; write low first.
                self.write(env, instr, 1, lo)?;
                self.write(env, instr, 0, hi)?;
            }
            M::Bswap => {
                let w = self.width(instr, 0)?;
                let value = self.read(env, instr, 0)?;
                let swapped = match w {
                    Width::B8 => value.swap_bytes(),
                    Width::B4 => u64::from((value as u32).swap_bytes()),
                    _ => 0,
                };
                self.write(env, instr, 0, swapped)?;
            }
            M::Xadd => {
                let w = self.width(instr, 0)?;
                let (a, b) = (self.read(env, instr, 0)?, self.read(env, instr, 1)?);
                let (res, status) = alu::add(w, a, b, false);
                self.write(env, instr, 1, a)?;
                self.write(env, instr, 0, res)?;
                self.set_status(status);
            }
            M::Cmpxchg => {
                let w = self.width(instr, 0)?;
                let dest = self.read(env, instr, 0)?;
                let accumulator = self.reg(gpr::AX, w);
                let (_, status) = alu::sub(w, accumulator, dest, false);
                if status & ZF != 0 {
                    let src = self.read(env, instr, 1)?;
                    self.write(env, instr, 0, src)?;
                } else {
                    self.set_reg(gpr::AX, w, dest);
                }
                self.set_status(status);
            }
            M::Cmpxchg8b => {
                let (segment, offset) = self.effective_address(instr)?;
                let vaddr = self.linear(segment, offset);
                let dest = self.read_linear(env, vaddr, Width::B8)?;
                let expected = self.reg(gpr::DX, Width::B4) << 32 | self.reg(gpr::AX, Width::B4);
                let eq = dest == expected;
                let value = if eq {
                    self.reg(gpr::CX, Width::B4) << 32 | self.reg(gpr::BX, Width::B4)
                } else {
                    dest
                };
                // Hardware checks write permission on the full operand (and writes back dest on mismatch).
                self.write_linear(env, vaddr, Width::B8, value)?;
                if !eq {
                    self.set_reg(gpr::AX, Width::B4, dest);
                    self.set_reg(gpr::DX, Width::B4, dest >> 32);
                }
                self.set_flag(ZF, eq);
            }
            M::Cmpxchg16b => {
                let (segment, offset) = self.effective_address(instr)?;
                let vaddr = self.linear(segment, offset);
                if vaddr & 0xF != 0 {
                    return Err(Fault::GeneralProtection(0).into());
                }
                let paddr_lo = self.translate(env, vaddr, true, false)?;
                let paddr_hi = self.translate(env, vaddr.wrapping_add(8), true, false)?;
                let dest_lo = env.mem_read(paddr_lo, Width::B8);
                let dest_hi = env.mem_read(paddr_hi, Width::B8);
                let exp_lo = self.gpr[gpr::AX];
                let exp_hi = self.gpr[gpr::DX];
                let eq = dest_lo == exp_lo && dest_hi == exp_hi;
                if eq {
                    env.mem_write(paddr_lo, Width::B8, self.gpr[gpr::BX]);
                    env.mem_write(paddr_hi, Width::B8, self.gpr[gpr::CX]);
                } else {
                    self.gpr[gpr::AX] = dest_lo;
                    self.gpr[gpr::DX] = dest_hi;
                }
                self.set_flag(ZF, eq);
            }
            M::Daa | M::Das => {
                let al = self.gpr[gpr::AX] as u8;
                let (res, flags) = alu::decimal_adjust(instr.mnemonic() == M::Das, al, self.flags);
                self.set_reg(gpr::AX, Width::B1, u64::from(res));
                self.flags = flags;
            }
            M::Aaa | M::Aas => {
                let ax = self.gpr[gpr::AX] as u16;
                let (res, flags) = alu::ascii_adjust(instr.mnemonic() == M::Aas, ax, self.flags);
                self.set_reg(gpr::AX, Width::B2, u64::from(res));
                self.flags = flags;
            }
            M::Aam => {
                let base = instr.immediate8();
                let al = self.gpr[gpr::AX] as u8;
                if base == 0 {
                    return Err(Fault::DivideError.into());
                }
                let ax = u16::from(al / base) << 8 | u16::from(al % base);
                self.set_reg(gpr::AX, Width::B2, u64::from(ax));
                self.flags = alu::ascii_mul_div(ax as u8, self.flags);
            }
            M::Aad => {
                let ax = self.gpr[gpr::AX] as u16;
                let high = ((ax >> 8) as u8).wrapping_mul(instr.immediate8());
                let al = (ax as u8).wrapping_add(high);
                self.set_reg(gpr::AX, Width::B2, u64::from(al));
                self.flags = alu::ascii_mul_div(al, self.flags);
            }
            M::Xlatb => {
                let (segment, offset) = self.effective_address(instr)?;
                let value = env.mem_read(self.linear(segment, offset), Width::B1);
                self.set_reg(gpr::AX, Width::B1, value);
            }

            M::Jmp if instr.is_jmp_far() || instr.is_jmp_far_indirect() => {
                let width = self.operand_width(instr);
                let (selector, offset) = self.far_pointer(env, instr, width)?;
                self.far_jump(env, selector, offset, width)?;
            }
            M::Jmp => {
                let width = self.operand_width(instr);
                let target = self.near_target(env, instr)?;
                self.jump(target, width);
            }
            M::Call if instr.is_call_far() || instr.is_call_far_indirect() => {
                let width = self.operand_width(instr);
                let (selector, offset) = self.far_pointer(env, instr, width)?;
                self.far_call(env, selector, offset, width)?;
            }
            M::Call => {
                let width = self.operand_width(instr);
                let target = self.near_target(env, instr)?;
                self.push(env, width, self.ip)?;
                self.jump(target, width);
            }
            M::Ret => {
                let width = self.operand_width(instr);
                let target = self.pop(env, width)?;
                self.release(instr);
                self.jump(target, width);
            }
            M::Retf => {
                let width = self.operand_width(instr);
                let release = if instr.op_count() == 1 {
                    instr.immediate(0)
                } else {
                    0
                };
                self.far_return(env, width, release)?;
            }
            M::Loop | M::Loope | M::Loopne => {
                let cw = match instr.code() {
                    Code::Loop_rel8_16_CX
                    | Code::Loop_rel8_32_CX
                    | Code::Loope_rel8_16_CX
                    | Code::Loope_rel8_32_CX
                    | Code::Loopne_rel8_16_CX
                    | Code::Loopne_rel8_32_CX => Width::B2,
                    Code::Loop_rel8_64_RCX | Code::Loope_rel8_64_RCX | Code::Loopne_rel8_64_RCX => {
                        Width::B8
                    }
                    _ => Width::B4,
                };
                let count = self.reg(gpr::CX, cw).wrapping_sub(1) & cw.mask();
                self.set_reg(gpr::CX, cw, count);
                let zero = self.flags & ZF != 0;
                let taken = match instr.mnemonic() {
                    M::Loope => zero,
                    M::Loopne => !zero,
                    _ => true,
                };
                if count != 0 && taken {
                    self.jump(instr.near_branch_target(), self.operand_width(instr));
                }
            }
            M::Jcxz | M::Jecxz | M::Jrcxz => {
                let cw = match instr.mnemonic() {
                    M::Jcxz => Width::B2,
                    M::Jecxz => Width::B4,
                    M::Jrcxz => Width::B8,
                    _ => unreachable!(),
                };
                if self.reg(gpr::CX, cw) == 0 {
                    self.jump(instr.near_branch_target(), self.operand_width(instr));
                }
            }
            M::Int => self.enter_handler(env, instr.immediate8(), None, true)?,
            M::Int3 => self.enter_handler(env, 3, None, true)?,
            M::Into => {
                if self.flags & OF != 0 {
                    self.enter_handler(env, 4, None, true)?;
                }
            }
            M::Iret | M::Iretd | M::Iretq => {
                let width = self.operand_width(instr);
                self.interrupt_return(env, width)?;
            }
            M::Verr | M::Verw => {
                let selector = self.read(env, instr, 0)? as u16;
                self.verify_segment(env, selector, instr.mnemonic() == M::Verw)?;
            }
            M::Swapgs => {
                std::mem::swap(&mut self.seg[seg::GS].base, &mut self.kernel_gs_base);
            }
            M::Syscall => {
                self.gpr[gpr::CX] = self.ip;
                self.gpr[11] = u64::from(self.flags);
                self.ip = self.lstar;
                self.flags = (self.flags & !(self.fmask as u32)) | 2;
                let cs_sel = ((self.star >> 32) as u16) & !3;
                let ss_sel = cs_sel.wrapping_add(8);
                self.seg[seg::CS] = crate::Segment {
                    selector: cs_sel,
                    base: 0,
                    limit: 0xffff_ffff,
                    big: false,
                    long: true,
                };
                self.seg[seg::SS] = crate::Segment {
                    selector: ss_sel,
                    base: 0,
                    limit: 0xffff_ffff,
                    big: true,
                    long: false,
                };
            }
            // AMD has no SYSENTER or SYSEXIT in long mode (APM vol. 3).
            M::Sysenter | M::Sysexit | M::Sysexitq
                if self.vendor == CpuVendor::Amd && self.efer & EFER_LMA != 0 =>
            {
                return Err(Fault::InvalidOpcode.into());
            }
            M::Sysenter => {
                let cs = (self.sysenter_cs as u16) & !3;
                if !self.protected() || cs == 0 {
                    return Err(Fault::GeneralProtection(0).into());
                }
                let long = self.efer & EFER_LMA != 0;
                self.flags &= !(IF | VM | RF);
                self.seg[seg::CS] = crate::Segment {
                    selector: cs,
                    base: 0,
                    limit: 0xffff_ffff,
                    big: !long,
                    long,
                };
                self.seg[seg::SS] = crate::Segment {
                    selector: cs.wrapping_add(8),
                    base: 0,
                    limit: 0xffff_ffff,
                    big: true,
                    long: false,
                };
                if long {
                    self.gpr[gpr::SP] = self.sysenter_esp;
                    self.ip = self.sysenter_eip;
                } else {
                    self.set_reg(gpr::SP, Width::B4, self.sysenter_esp);
                    self.ip = self.sysenter_eip & 0xffff_ffff;
                }
            }
            M::Sysexit | M::Sysexitq => {
                let cs = (self.sysenter_cs as u16) & !3;
                if !self.protected() || self.cpl() != 0 || cs == 0 {
                    return Err(Fault::GeneralProtection(0).into());
                }
                let long = instr.mnemonic() == M::Sysexitq;
                let (code, stack) = if long { (32, 40) } else { (16, 24) };
                self.seg[seg::CS] = crate::Segment {
                    selector: cs.wrapping_add(code) | 3,
                    base: 0,
                    limit: 0xffff_ffff,
                    big: !long,
                    long,
                };
                self.seg[seg::SS] = crate::Segment {
                    selector: cs.wrapping_add(stack) | 3,
                    base: 0,
                    limit: 0xffff_ffff,
                    big: true,
                    long: false,
                };
                if long {
                    self.gpr[gpr::SP] = self.gpr[gpr::CX];
                    self.ip = self.gpr[gpr::DX];
                } else {
                    self.set_reg(gpr::SP, Width::B4, self.gpr[gpr::CX]);
                    self.ip = self.gpr[gpr::DX] & 0xffff_ffff;
                }
            }
            M::Sysret | M::Sysretq => {
                self.ip = self.gpr[gpr::CX];
                self.flags = ((self.gpr[11] as u32) & 0x003c_7fd7) | 2;
                let base_sel = (self.star >> 48) as u16;
                let cs_sel = base_sel.wrapping_add(16) | 3;
                let ss_sel = base_sel.wrapping_add(8) | 3;
                self.seg[seg::CS] = crate::Segment {
                    selector: cs_sel,
                    base: 0,
                    limit: 0xffff_ffff,
                    big: false,
                    long: true,
                };
                self.seg[seg::SS] = crate::Segment {
                    selector: ss_sel,
                    base: 0,
                    limit: 0xffff_ffff,
                    big: true,
                    long: false,
                };
            }
            M::Enter => {
                if instr.immediate8_2nd() != 0 {
                    return unimplemented("ENTER with a nesting level");
                }
                let width = self.operand_width(instr);
                let sw = self.stack_width();
                self.push(env, width, self.gpr[gpr::BP])?;
                let frame = self.reg(gpr::SP, sw);
                self.set_reg(gpr::BP, sw, frame);
                self.set_stack_pointer(frame.wrapping_sub(instr.immediate(0)));
            }
            M::Leave => {
                let width = self.operand_width(instr);
                let sw = self.stack_width();
                self.set_stack_pointer(self.reg(gpr::BP, sw));
                let value = self.pop(env, width)?;
                self.set_reg(gpr::BP, width, value);
            }

            M::In => {
                let width = self.width(instr, 0)?;
                let port = self.read(env, instr, 1)? as u16;
                let value = env.io_read(port, width);
                self.write(env, instr, 0, value)?;
            }
            M::Out => {
                let width = self.width(instr, 1)?;
                let port = self.read(env, instr, 0)? as u16;
                let value = self.read(env, instr, 1)?;
                env.io_write(port, width, value);
            }

            M::Clc => self.set_flag(CF, false),
            M::Stc => self.set_flag(CF, true),
            M::Cmc => self.set_flag(CF, !carry),
            M::Cld => self.set_flag(DF, false),
            M::Std => self.set_flag(DF, true),
            M::Cli => self.set_flag(IF, false),
            M::Sti => {
                self.interrupt_shadow = self.flags & IF == 0;
                self.set_flag(IF, true);
            }
            M::Clac => self.flags &= !(1 << 18),
            M::Stac => self.flags |= 1 << 18,
            M::Rdfsbase => {
                let v = self.seg[seg::FS].base;
                self.write(env, instr, 0, v)?;
            }
            M::Rdgsbase => {
                let v = self.seg[seg::GS].base;
                self.write(env, instr, 0, v)?;
            }
            M::Wrfsbase => {
                self.seg[seg::FS].base = self.read(env, instr, 0)?;
            }
            M::Wrgsbase => {
                self.seg[seg::GS].base = self.read(env, instr, 0)?;
            }
            M::Hlt => self.halted = true,
            M::Rsm => self.resume_from_smm(env)?,

            M::Lds | M::Les | M::Lfs | M::Lgs | M::Lss => {
                let width = self.width(instr, 0)?;
                let (selector, offset) = self.far_pointer_at(env, instr, width)?;
                let segment = match instr.mnemonic() {
                    M::Lds => Register::DS,
                    M::Les => Register::ES,
                    M::Lfs => Register::FS,
                    M::Lgs => Register::GS,
                    _ => Register::SS,
                };
                self.load_data_segment(env, segment, selector)?;
                self.write(env, instr, 0, offset)?;
            }
            M::Lgdt | M::Lidt => {
                let (segment, at) = self.effective_address(instr)?;
                let limit = self.read_linear(env, self.linear(segment, at), Width::B2)? as u16;
                let base = if self.long_mode() {
                    self.read_linear(env, self.linear(segment, at + 2), Width::B8)?
                } else {
                    let mut b = self.read_linear(env, self.linear(segment, at + 2), Width::B4)?;
                    if self.operand_width(instr) == Width::B2 {
                        b &= 0x00ff_ffff;
                    }
                    b
                };
                let table = Table { base, limit };
                if instr.mnemonic() == M::Lgdt {
                    self.gdtr = table;
                } else {
                    self.idtr = table;
                }
            }
            M::Sgdt | M::Sidt => {
                let table = if instr.mnemonic() == M::Sgdt {
                    self.gdtr
                } else {
                    self.idtr
                };
                let (segment, at) = self.effective_address(instr)?;
                self.write_linear(
                    env,
                    self.linear(segment, at),
                    Width::B2,
                    u64::from(table.limit),
                )?;
                let base_w = if self.long_mode() {
                    Width::B8
                } else {
                    Width::B4
                };
                self.write_linear(env, self.linear(segment, at + 2), base_w, table.base)?;
            }
            M::Lldt | M::Ltr => {
                if !self.protected() {
                    return Err(Fault::InvalidOpcode.into());
                }
                let selector = self.read(env, instr, 0)? as u16;
                if instr.mnemonic() == M::Lldt {
                    self.ldtr = self.load_system_segment(env, selector, false)?;
                } else {
                    self.tr = self.load_system_segment(env, selector, true)?;
                }
            }
            M::Sldt | M::Str => {
                if !self.protected() {
                    return Err(Fault::InvalidOpcode.into());
                }
                let selector = if instr.mnemonic() == M::Sldt {
                    self.ldtr.selector
                } else {
                    self.tr.selector
                };
                self.write(env, instr, 0, selector.into())?;
            }
            M::Smsw => self.write(env, instr, 0, self.cr0)?,
            M::Lmsw => {
                // LMSW reaches PE, MP, EM and TS, and cannot clear PE.
                let value = self.read(env, instr, 0)? & 0xf;
                self.cr0 = self.cr0 & !0xe | value;
                env.cr0_written(self.cr0);
            }
            M::Clts => self.cr0 &= !(1 << 3),
            M::Invd | M::Wbinvd => env.cache_invalidated(),
            // Write-back without invalidation: there is nothing to write back.
            M::Wbnoinvd => {}
            M::Invlpg | M::Invpcid => self.flush_tlb(),
            M::Clflush | M::Prefetch | M::Serialize | M::Endbr32 | M::Endbr64 => {}
            M::Cpuid => {
                let leaf = self.gpr[gpr::AX] as u32;
                let subleaf = self.gpr[gpr::CX] as u32;
                let mut regs = env.cpuid(leaf, subleaf);
                if leaf == 1 {
                    // CPUID.01H:ECX.OSXSAVE[bit 27] dynamically mirrors CR4.OSXSAVE[bit 18].
                    if self.cr4 & (1 << 18) != 0 {
                        regs[2] |= 1 << 27;
                    } else {
                        regs[2] &= !(1 << 27);
                    }
                }
                // EBX is the XSAVE area size for the components XCR0 enables.
                if leaf == 0xd
                    && subleaf == 0
                    && let Some(xsave) = self.xsave
                {
                    regs[1] = xsave.size(self.xcr0);
                }
                for (index, value) in [gpr::AX, gpr::BX, gpr::CX, gpr::DX].into_iter().zip(regs) {
                    self.set_reg(index, Width::B4, value.into());
                }
            }
            M::Rdmsr => {
                let index = self.gpr[gpr::CX] as u32;
                let value = match index {
                    IA32_EFER => self.efer,
                    IA32_SYSENTER_CS => self.sysenter_cs,
                    IA32_SYSENTER_ESP => self.sysenter_esp,
                    IA32_SYSENTER_EIP => self.sysenter_eip,
                    IA32_STAR => self.star,
                    IA32_LSTAR => self.lstar,
                    IA32_CSTAR => self.cstar,
                    IA32_FMASK => self.fmask,
                    IA32_FS_BASE => self.seg[seg::FS].base,
                    IA32_GS_BASE => self.seg[seg::GS].base,
                    IA32_KERNEL_GS_BASE => self.kernel_gs_base,
                    _ => env.rdmsr(index).ok_or(Fault::GeneralProtection(0))?,
                };
                self.set_reg(gpr::AX, Width::B4, value);
                self.set_reg(gpr::DX, Width::B4, value >> 32);
            }
            M::Wrmsr => {
                let index = self.gpr[gpr::CX] as u32;
                let value = self.reg(gpr::DX, Width::B4) << 32 | self.reg(gpr::AX, Width::B4);
                match index {
                    IA32_SYSENTER_CS => self.sysenter_cs = value,
                    IA32_SYSENTER_ESP => self.sysenter_esp = value,
                    IA32_SYSENTER_EIP => self.sysenter_eip = value,
                    IA32_STAR => self.star = value,
                    IA32_LSTAR => self.lstar = value,
                    IA32_CSTAR => self.cstar = value,
                    IA32_FMASK => self.fmask = value,
                    IA32_FS_BASE => self.seg[seg::FS].base = value,
                    IA32_GS_BASE => self.seg[seg::GS].base = value,
                    IA32_KERNEL_GS_BASE => self.kernel_gs_base = value,
                    _ => {
                        env.wrmsr(index, value).ok_or(Fault::GeneralProtection(0))?;
                        if index == IA32_EFER {
                            let lma = self.efer & EFER_LMA;
                            self.efer = (value & !EFER_LMA) | lma;
                            self.flush_tlb();
                        }
                    }
                }
            }
            M::Rdtsc => {
                let value = env.rdtsc();
                self.set_reg(gpr::AX, Width::B4, value);
                self.set_reg(gpr::DX, Width::B4, value >> 32);
            }
            M::Rdpid => {
                let aux = env.rdmsr(0xc000_0103).unwrap_or(0);
                self.write(env, instr, 0, aux)?;
            }
            // AMD RDPRU: register 0 is MPERF, 1 is APERF; others read as
            // zero with CF clear.
            M::Rdpru => {
                let msr = match self.gpr[gpr::CX] as u32 {
                    0 => Some(0xe7),
                    1 => Some(0xe8),
                    _ => None,
                };
                let value = msr.map_or(0, |index| env.rdmsr(index).unwrap_or(0));
                self.set_reg(gpr::AX, Width::B4, value);
                self.set_reg(gpr::DX, Width::B4, value >> 32);
                self.flags &= !STATUS;
                self.set_flag(CF, msr.is_some());
            }
            // Zeroes the 64-byte line rAX points into.
            M::Clzero => {
                let width = match instr.code() {
                    Code::Clzerow => Width::B2,
                    Code::Clzerod => Width::B4,
                    _ => Width::B8,
                };
                let segment = match instr.segment_prefix() {
                    Register::None => seg::DS,
                    reg => reg.number(),
                };
                let line = self.reg(gpr::AX, width) & !63;
                for offset in (0..64).step_by(8) {
                    let at = self.linear(segment, line + offset);
                    self.write_linear(env, at, Width::B8, 0)?;
                }
            }
            M::Rdtscp => {
                let value = env.rdtsc();
                self.set_reg(gpr::AX, Width::B4, value);
                self.set_reg(gpr::DX, Width::B4, value >> 32);
                let aux = env.rdmsr(0xc000_0103).unwrap_or(0);
                self.set_reg(gpr::CX, Width::B4, aux);
            }
            M::Rdrand | M::Rdseed => {
                // Deterministic SplitMix64 mixing of TSC + RIP for reproducible runs.
                let mut z = env
                    .rdtsc()
                    .wrapping_add(self.ip)
                    .wrapping_add(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                self.write(env, instr, 0, z)?;
                self.flags = (self.flags & !alu::STATUS) | alu::CF;
            }
            // SSE/SSE2 packed floating-point conversions and arithmetic.
            M::Cvtpd2ps => {
                let src = self.read_xmm(env, instr, 1)?;
                let lo = (f64::from_bits(src as u64) as f32).to_bits();
                let hi = (f64::from_bits((src >> 64) as u64) as f32).to_bits();
                self.write_xmm(env, instr, 0, u128::from(lo) | (u128::from(hi) << 32))?;
            }
            M::Cvtps2pd => {
                let src = self.read_xmm_lo64(env, instr, 1)?;
                let lo = f64::from(f32::from_bits(src as u32)).to_bits();
                let hi = f64::from(f32::from_bits((src >> 32) as u32)).to_bits();
                self.write_xmm(env, instr, 0, u128::from(lo) | (u128::from(hi) << 64))?;
            }
            M::Addps | M::Subps | M::Mulps | M::Divps => {
                let dst = instr.op0_register().number();
                let op = sse_op_f32(instr.mnemonic());
                let (x, y) = (
                    simd::f32_lanes(self.xmm[dst]),
                    simd::f32_lanes(self.read_xmm(env, instr, 1)?),
                );
                self.xmm[dst] =
                    simd::from_f32_lanes(core::array::from_fn(|i| simd::sse_f32(x[i], y[i], op)));
            }
            _ => return self.execute_vector(env, instr),
        }
        Ok(())
    }

    /// Writes a double-width result: AH:AL for bytes, DX:AX otherwise.
    fn set_double(&mut self, w: Width, lo: u64, hi: u64) {
        if w == Width::B1 {
            self.set_reg(gpr::AX, Width::B2, hi << 8 | lo & 0xff);
        } else {
            self.set_reg(gpr::AX, w, lo);
            self.set_reg(gpr::DX, w, hi);
        }
    }

    fn near_target(&mut self, env: &mut impl Env, instr: &Instruction) -> Exec<u64> {
        match instr.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Ok(instr.near_branch_target())
            }
            _ => self.read(env, instr, 0),
        }
    }

    /// RET imm16: drops the callee's arguments.
    fn release(&mut self, instr: &Instruction) {
        if instr.op_count() == 1 {
            let sw = self.stack_width();
            self.set_stack_pointer(self.reg(gpr::SP, sw).wrapping_add(instr.immediate(0)));
        }
    }

    fn load_data_segment(&mut self, env: &mut impl Env, reg: Register, selector: u16) -> Exec {
        if reg == Register::CS {
            return Err(Fault::InvalidOpcode.into());
        }
        self.load_segment(env, reg.number(), selector)?;
        self.interrupt_shadow |= reg == Register::SS;
        Ok(())
    }

    fn mov(&mut self, env: &mut impl Env, instr: &Instruction) -> Exec {
        let (dst, src) = (instr.op0_register(), instr.op1_register());
        if instr.op0_kind() == OpKind::Register && dst.is_segment_register() {
            let selector = self.read(env, instr, 1)? as u16;
            return self.load_data_segment(env, dst, selector);
        }
        if instr.op0_kind() == OpKind::Register && (dst.is_cr() || dst.is_dr()) {
            let value = if self.long_mode() {
                self.read_register(src)?
            } else {
                self.read_register(src)? & 0xffff_ffff
            };
            self.write_control(dst, value)?;
            if dst == Register::CR0 {
                env.cr0_written(self.cr0);
            }
            return Ok(());
        }
        if instr.op1_kind() == OpKind::Register && (src.is_cr() || src.is_dr()) {
            let value = match (src.is_cr(), src.number()) {
                (true, 0) => self.cr0,
                (true, 2) => self.cr2,
                (true, 3) => self.cr3,
                (true, 4) => self.cr4,
                (true, 8) => self.cr8,
                (false, n) => self.dr[n],
                _ => return Err(Fault::InvalidOpcode.into()),
            };
            return self.write_register(dst, value);
        }
        let value = self.read(env, instr, 1)?;
        self.write(env, instr, 0, value)
    }

    fn write_control(&mut self, reg: Register, value: u64) -> Exec {
        match (reg.is_cr(), reg.number()) {
            (true, 0) => {
                if value & CR0_PG != 0 {
                    if self.efer & EFER_LME != 0 {
                        self.efer |= EFER_LMA;
                    } else if self.cr4 & CR4_PAE == 0 {
                        return unimplemented("32-bit non-PAE paging");
                    }
                } else {
                    self.efer &= !EFER_LMA;
                }
                // ET is hardwired on anything with a built-in FPU.
                self.cr0 = value | 1 << 4;
                self.flush_tlb();
            }
            (true, 2) => self.cr2 = value,
            (true, 3) => {
                self.cr3 = value;
                self.flush_tlb();
            }
            (true, 4) => {
                self.cr4 = value;
                self.flush_tlb();
            }
            (true, 8) => self.cr8 = value & 0xf,
            (false, n) => self.dr[n] = value,
            _ => return Err(Fault::InvalidOpcode.into()),
        }
        Ok(())
    }

    fn bit_test(&mut self, env: &mut impl Env, instr: &Instruction) -> Exec {
        let w = self.width(instr, 0)?;
        let bits = u64::from(w.bits());
        let selector = self.read(env, instr, 1)?;
        let bit = selector & (bits - 1);
        // With a register bit offset, a memory operand is a bit string: the
        // offset is signed and can reach outside the addressed word.
        let memory_bit_string =
            instr.op0_kind() == OpKind::Memory && instr.op1_kind() == OpKind::Register;
        let location = if instr.op0_kind() == OpKind::Memory {
            let (segment, mut offset) = self.effective_address(instr)?;
            if memory_bit_string {
                let words = (w.sign_extend(selector) as i64) >> bits.trailing_zeros();
                offset = offset.wrapping_add((words * w.bytes() as i64) as u64);
            }
            Some(self.linear(segment, offset))
        } else {
            None
        };
        let value = match location {
            Some(addr) => self.read_linear(env, addr, w)?,
            None => self.read(env, instr, 0)?,
        };
        let res = match instr.mnemonic() {
            Mnemonic::Bts => value | 1 << bit,
            Mnemonic::Btr => value & !(1 << bit),
            Mnemonic::Btc => value ^ 1 << bit,
            _ => value,
        };
        if instr.mnemonic() != Mnemonic::Bt {
            match location {
                Some(addr) => self.write_linear(env, addr, w, res)?,
                None => self.write(env, instr, 0, res)?,
            }
        }
        self.set_flag(CF, value >> bit & 1 != 0);
        Ok(())
    }

    fn string(&mut self, env: &mut impl Env, instr: &Instruction, op: StringOp, w: Width) -> Exec {
        let aw = if instr.op_kinds().any(|kind| {
            matches!(
                kind,
                OpKind::MemorySegSI | OpKind::MemoryESDI | OpKind::MemorySegDI
            )
        }) {
            Width::B2
        } else if instr.op_kinds().any(|kind| {
            matches!(
                kind,
                OpKind::MemorySegRSI | OpKind::MemoryESRDI | OpKind::MemorySegRDI
            )
        }) {
            Width::B8
        } else {
            Width::B4
        };
        let source = instr.memory_segment().number();
        let compares = matches!(op, StringOp::Cmps | StringOp::Scas);
        let repeat = instr.has_rep_prefix() || instr.has_repne_prefix();
        let step = self.direction(w);
        let port = self.gpr[gpr::DX] as u16;

        for _ in 0..REP_BATCH {
            if repeat && self.reg(gpr::CX, aw) == 0 {
                return Ok(());
            }
            let si = self.linear(source, self.reg(gpr::SI, aw));
            let di = self.linear(seg::ES, self.reg(gpr::DI, aw));
            let (uses_si, uses_di) = match op {
                StringOp::Movs => {
                    let value = self.read_linear(env, si, w)?;
                    self.write_linear(env, di, w, value)?;
                    (true, true)
                }
                StringOp::Stos => {
                    self.write_linear(env, di, w, self.reg(gpr::AX, w))?;
                    (false, true)
                }
                StringOp::Lods => {
                    let value = self.read_linear(env, si, w)?;
                    self.set_reg(gpr::AX, w, value);
                    (true, false)
                }
                StringOp::Cmps => {
                    let (a, b) = (self.read_linear(env, si, w)?, self.read_linear(env, di, w)?);
                    self.set_status(alu::sub(w, a, b, false).1);
                    (true, true)
                }
                StringOp::Scas => {
                    let value = self.read_linear(env, di, w)?;
                    self.set_status(alu::sub(w, self.reg(gpr::AX, w), value, false).1);
                    (false, true)
                }
                StringOp::Ins => {
                    let value = env.io_read(port, w);
                    self.write_linear(env, di, w, value)?;
                    (false, true)
                }
                StringOp::Outs => {
                    let value = self.read_linear(env, si, w)?;
                    env.io_write(port, w, value);
                    (true, false)
                }
            };
            if uses_si {
                let next = self.reg(gpr::SI, aw).wrapping_add(step);
                self.set_reg(gpr::SI, aw, next);
            }
            if uses_di {
                let next = self.reg(gpr::DI, aw).wrapping_add(step);
                self.set_reg(gpr::DI, aw, next);
            }
            if !repeat {
                return Ok(());
            }
            let count = self.reg(gpr::CX, aw).wrapping_sub(1);
            self.set_reg(gpr::CX, aw, count);
            let zero = self.flags & ZF != 0;
            if compares && zero != instr.has_repe_prefix() {
                return Ok(());
            }
        }
        // More to do: run this instruction again.
        self.ip = instr.ip();
        Ok(())
    }

    fn fpu_top(&self) -> usize {
        usize::from((self.fpu_sw >> 11) & 7)
    }

    fn fpu_set_top(&mut self, top: usize) {
        self.fpu_sw = (self.fpu_sw & !(7 << 11)) | (((top & 7) as u16) << 11);
    }

    fn fpu_push(&mut self, val: f64) {
        let top = (self.fpu_top() + 7) & 7;
        self.fpu_set_top(top);
        self.fpu_st[top] = val.to_bits();
    }

    fn fpu_pop(&mut self) {
        let top = (self.fpu_top() + 1) & 7;
        self.fpu_set_top(top);
    }

    fn fpu_get(&self, idx: usize) -> f64 {
        f64::from_bits(self.fpu_st[(self.fpu_top() + idx) & 7])
    }

    fn fpu_set(&mut self, idx: usize, val: f64) {
        let slot = (self.fpu_top() + idx) & 7;
        self.fpu_st[slot] = val.to_bits();
    }

    fn read_fpu_operand<E: Env>(&mut self, env: &mut E, instr: &Instruction, op: u32) -> Exec<f64> {
        if instr.op_kind(op) == OpKind::Register {
            return Ok(self.fpu_get(instr.op_register(op).number()));
        }
        let (seg, off) = self.effective_address(instr)?;
        let base = self.linear(seg, off);
        match instr.memory_size().size() {
            4 => Ok(f64::from(f32::from_bits(
                self.read_linear(env, base, Width::B4)? as u32,
            ))),
            8 => Ok(f64::from_bits(self.read_linear(env, base, Width::B8)?)),
            10 => {
                let mant = self.read_linear(env, base, Width::B8)?;
                let exp_sign = self.read_linear(env, base.wrapping_add(8), Width::B2)? as u16;
                Ok(f80_to_f64(mant, exp_sign))
            }
            _ => unimplemented(format!("fpu mem read: {instr}")),
        }
    }

    fn write_fpu_operand<E: Env>(
        &mut self,
        env: &mut E,
        instr: &Instruction,
        op: u32,
        val: f64,
    ) -> Exec {
        if instr.op_kind(op) == OpKind::Register {
            self.fpu_set(instr.op_register(op).number(), val);
            return Ok(());
        }
        let (seg, off) = self.effective_address(instr)?;
        let base = self.linear(seg, off);
        match instr.memory_size().size() {
            4 => self.write_linear(env, base, Width::B4, u64::from((val as f32).to_bits())),
            8 => self.write_linear(env, base, Width::B8, val.to_bits()),
            10 => {
                let (mant, exp_sign) = f64_to_f80(val);
                self.write_linear(env, base, Width::B8, mant)?;
                self.write_linear(env, base.wrapping_add(8), Width::B2, u64::from(exp_sign))
            }
            _ => unimplemented(format!("fpu mem write: {instr}")),
        }
    }
}

fn f80_to_f64(mant: u64, exp_sign: u16) -> f64 {
    let sign = if exp_sign & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = i32::from(exp_sign & 0x7fff);
    if exp == 0 && mant == 0 {
        return sign * 0.0;
    }
    if exp == 0x7fff {
        return if mant & 0x7fff_ffff_ffff_ffff == 0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        };
    }
    let val = (mant as f64) * 2.0f64.powi(exp - 16383 - 63);
    sign * val
}

fn f64_to_f80(val: f64) -> (u64, u16) {
    let bits = val.to_bits();
    let sign = ((bits >> 63) as u16) << 15;
    let exp64 = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0x000f_ffff_ffff_ffff;
    if exp64 == 0 && frac == 0 {
        return (0, sign);
    }
    if exp64 == 0x7ff {
        let mant = if frac == 0 {
            1u64 << 63
        } else {
            (1u64 << 63) | (frac << 11)
        };
        return (mant, sign | 0x7fff);
    }
    if exp64 == 0 {
        let lz = frac.leading_zeros() as i32 - 11;
        let exp80 = (16383 - 1022 - lz) as u16;
        let mant = frac << (11 + lz);
        return (mant, sign | exp80);
    }
    let exp80 = (exp64 - 1023 + 16383) as u16;
    let mant = (1u64 << 63) | (frac << 11);
    (mant, sign | exp80)
}
