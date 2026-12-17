//! SSE3 through SSE4.2, SSE4A, AES-NI and PCLMULQDQ, and the MMX forms of
//! SSSE3 and PUNPCK.
//!
//! The legacy forms write their first operand. The VEX forms exist here only
//! at 128 bits (AES-NI and PCLMULQDQ); they zero the upper half of the YMM
//! register.

use femu_bus::Width;
use iced_x86::{EncodingKind, Instruction, Mnemonic, OpKind};

use crate::alu::{AF, CF, OF, PF, SF, ZF};
use crate::cpu::{Cpu, Env, Exec, unimplemented};
use crate::pcmpstr::{self, Lengths};
use crate::simd::{self, sse_f32, sse_f64};
use crate::{crypto, gpr};

/// The register a two-operand MMX or SSE packed-integer instruction writes.
#[derive(Clone, Copy)]
enum Packed {
    Mm(usize),
    Xmm(usize),
}

impl Packed {
    /// Operand width in bytes.
    fn bytes(self) -> usize {
        match self {
            Self::Mm(_) => 8,
            Self::Xmm(_) => 16,
        }
    }
}

impl Cpu {
    /// The destination and both operands of an MMX or SSE `op0, op1`
    /// instruction. MMX values occupy the low 64 bits.
    fn packed(&mut self, env: &mut impl Env, instr: &Instruction) -> Exec<(Packed, u128, u128)> {
        let reg = instr.op_register(0);
        let n = reg.number();
        if reg.is_mm() {
            let src = self.read(env, instr, 1)?;
            Ok((Packed::Mm(n), u128::from(self.mm[n]), u128::from(src)))
        } else {
            let src = self.read_vector(env, instr, 1)?;
            Ok((Packed::Xmm(n), self.xmm[n], src))
        }
    }

    fn set_packed(&mut self, dst: Packed, value: u128) {
        match dst {
            Packed::Mm(n) => self.mm[n] = value as u64,
            Packed::Xmm(n) => self.xmm[n] = value,
        }
    }

    /// An XMM register, or as many bytes of memory as the operand has,
    /// zero-extended.
    fn read_vector(&mut self, env: &mut impl Env, instr: &Instruction, op: u32) -> Exec<u128> {
        if instr.op_kind(op) != OpKind::Memory {
            return self.read_xmm(env, instr, op);
        }
        let (segment, offset) = self.effective_address(instr)?;
        let size = instr.memory_size().size() as u64;
        let mut value = 0u128;
        let mut at = 0;
        while at < size {
            let width = match size - at {
                8.. => Width::B8,
                4.. => Width::B4,
                2.. => Width::B2,
                _ => Width::B1,
            };
            let part =
                self.read_linear(env, self.linear(segment, offset.wrapping_add(at)), width)?;
            value |= u128::from(part) << (8 * at);
            at += width.bytes();
        }
        Ok(value)
    }

    /// Rejects the 256-bit VEX forms, which belong to AVX2 and VAES.
    fn vex128(instr: &Instruction) -> Exec {
        let ymm = (0..instr.op_count()).any(|op| match instr.op_kind(op) {
            OpKind::Register => instr.op_register(op).is_ymm(),
            OpKind::Memory => instr.memory_size().size() == 32,
            _ => false,
        });
        if ymm {
            return unimplemented(format!("{:?} on YMM registers", instr.mnemonic()));
        }
        Ok(())
    }

    /// The two sources of `dst, src` (legacy) or `dst, src1, src2` (VEX).
    fn sources(&mut self, env: &mut impl Env, instr: &Instruction) -> Exec<(u128, u128)> {
        if instr.encoding() == EncodingKind::VEX {
            Self::vex128(instr)?;
            Ok((
                self.read_vector(env, instr, 1)?,
                self.read_vector(env, instr, 2)?,
            ))
        } else {
            Ok((
                self.read_vector(env, instr, 0)?,
                self.read_vector(env, instr, 1)?,
            ))
        }
    }

    /// Writes the destination XMM register; a VEX form clears bits 255:128.
    fn set_result(&mut self, instr: &Instruction, value: u128) {
        let n = instr.op_register(0).number();
        self.xmm[n] = value;
        if instr.encoding() == EncodingKind::VEX {
            self.ymm_hi[n] = 0;
        }
    }

    /// Runs `instr` if it belongs to this module's extensions.
    pub(super) fn execute_vector(&mut self, env: &mut impl Env, instr: &Instruction) -> Exec {
        use Mnemonic as M;
        let imm = instr.immediate8();
        match instr.mnemonic() {
            // AES-NI and PCLMULQDQ.
            M::Aesenc | M::Vaesenc => self.binary(env, instr, crypto::aesenc)?,
            M::Aesenclast | M::Vaesenclast => self.binary(env, instr, crypto::aesenclast)?,
            M::Aesdec | M::Vaesdec => self.binary(env, instr, crypto::aesdec)?,
            M::Aesdeclast | M::Vaesdeclast => self.binary(env, instr, crypto::aesdeclast)?,
            M::Aesimc | M::Vaesimc => self.unary(env, instr, crypto::aesimc)?,
            M::Aeskeygenassist | M::Vaeskeygenassist => {
                self.unary(env, instr, |v| crypto::aeskeygenassist(v, imm))?;
            }
            M::Pclmulqdq | M::Vpclmulqdq => {
                self.binary(env, instr, |a, b| crypto::pclmulqdq(a, b, imm))?;
            }

            // SSE3.
            M::Addsubps => self.binary(env, instr, |a, b| {
                let (x, y) = (simd::f32_lanes(a), simd::f32_lanes(b));
                simd::from_f32_lanes(core::array::from_fn(|i| {
                    sse_f32(
                        x[i],
                        y[i],
                        if i % 2 == 0 {
                            |p, q| p - q
                        } else {
                            |p, q| p + q
                        },
                    )
                }))
            })?,
            M::Addsubpd => self.binary(env, instr, |a, b| {
                let (x, y) = (simd::f64_lanes(a), simd::f64_lanes(b));
                simd::from_f64_lanes([
                    sse_f64(x[0], y[0], |p, q| p - q),
                    sse_f64(x[1], y[1], |p, q| p + q),
                ])
            })?,
            M::Haddps | M::Hsubps => {
                let sub = instr.mnemonic() == M::Hsubps;
                self.binary(env, instr, |a, b| {
                    let (x, y) = (simd::f32_lanes(a), simd::f32_lanes(b));
                    let op = |p: u32, q: u32| sse_f32(p, q, |p, q| if sub { p - q } else { p + q });
                    simd::from_f32_lanes([
                        op(x[0], x[1]),
                        op(x[2], x[3]),
                        op(y[0], y[1]),
                        op(y[2], y[3]),
                    ])
                })?;
            }
            M::Haddpd | M::Hsubpd => {
                let sub = instr.mnemonic() == M::Hsubpd;
                self.binary(env, instr, |a, b| {
                    let (x, y) = (simd::f64_lanes(a), simd::f64_lanes(b));
                    let op = |p: u64, q: u64| sse_f64(p, q, |p, q| if sub { p - q } else { p + q });
                    simd::from_f64_lanes([op(x[0], x[1]), op(y[0], y[1])])
                })?;
            }
            M::Movddup => self.unary(env, instr, |v| {
                let lo = v as u64;
                simd::from_f64_lanes([lo, lo])
            })?,
            M::Movshdup => self.unary(env, instr, |v| {
                let x = simd::f32_lanes(v);
                simd::from_f32_lanes([x[1], x[1], x[3], x[3]])
            })?,
            M::Movsldup => self.unary(env, instr, |v| {
                let x = simd::f32_lanes(v);
                simd::from_f32_lanes([x[0], x[0], x[2], x[2]])
            })?,

            // SSSE3, MMX and XMM forms.
            M::Pabsb | M::Pabsw | M::Pabsd => {
                let size = lane_size(instr.mnemonic());
                let (dst, _, src) = self.packed(env, instr)?;
                self.set_packed(dst, simd::pabs(src, size, dst.bytes()));
            }
            M::Psignb | M::Psignw | M::Psignd => {
                let size = lane_size(instr.mnemonic());
                let (dst, a, b) = self.packed(env, instr)?;
                self.set_packed(dst, simd::psign(a, b, size, dst.bytes()));
            }
            M::Phaddw | M::Phaddd | M::Phaddsw | M::Phsubw | M::Phsubd | M::Phsubsw => {
                let mnemonic = instr.mnemonic();
                let size = lane_size(mnemonic);
                let sub = matches!(mnemonic, M::Phsubw | M::Phsubd | M::Phsubsw);
                let sat = matches!(mnemonic, M::Phaddsw | M::Phsubsw);
                let (dst, a, b) = self.packed(env, instr)?;
                self.set_packed(dst, simd::phadd(a, b, size, dst.bytes(), sub, sat));
            }
            M::Pmaddubsw => {
                let (dst, a, b) = self.packed(env, instr)?;
                self.set_packed(dst, simd::pmaddubsw(a, b, dst.bytes()));
            }
            M::Pmulhrsw => {
                let (dst, a, b) = self.packed(env, instr)?;
                self.set_packed(dst, simd::pmulhrsw(a, b, dst.bytes()));
            }
            M::Pshufb => {
                let (dst, a, b) = self.packed(env, instr)?;
                self.set_packed(dst, simd::pshufb_n(a, b, dst.bytes()));
            }
            // MMX and SSE2.
            M::Punpcklbw
            | M::Punpcklwd
            | M::Punpckldq
            | M::Punpcklqdq
            | M::Punpckhbw
            | M::Punpckhwd
            | M::Punpckhdq
            | M::Punpckhqdq => {
                let mnemonic = instr.mnemonic();
                let high = matches!(
                    mnemonic,
                    M::Punpckhbw | M::Punpckhwd | M::Punpckhdq | M::Punpckhqdq
                );
                let (dst, a, b) = self.packed(env, instr)?;
                self.set_packed(
                    dst,
                    simd::punpck(a, b, lane_size(mnemonic), dst.bytes(), high),
                );
            }

            // SSE4.1.
            M::Pminsb
            | M::Pminsd
            | M::Pminuw
            | M::Pminud
            | M::Pmaxsb
            | M::Pmaxsd
            | M::Pmaxuw
            | M::Pmaxud => {
                let mnemonic = instr.mnemonic();
                let size = lane_size(mnemonic);
                let signed = matches!(mnemonic, M::Pminsb | M::Pminsd | M::Pmaxsb | M::Pmaxsd);
                let max = matches!(mnemonic, M::Pmaxsb | M::Pmaxsd | M::Pmaxuw | M::Pmaxud);
                self.binary(env, instr, |a, b| simd::pminmax(a, b, size, signed, max))?;
            }
            M::Pmovsxbw
            | M::Pmovsxbd
            | M::Pmovsxbq
            | M::Pmovsxwd
            | M::Pmovsxwq
            | M::Pmovsxdq
            | M::Pmovzxbw
            | M::Pmovzxbd
            | M::Pmovzxbq
            | M::Pmovzxwd
            | M::Pmovzxwq
            | M::Pmovzxdq => {
                let (from, to, signed) = match instr.mnemonic() {
                    M::Pmovsxbw => (1, 2, true),
                    M::Pmovsxbd => (1, 4, true),
                    M::Pmovsxbq => (1, 8, true),
                    M::Pmovsxwd => (2, 4, true),
                    M::Pmovsxwq => (2, 8, true),
                    M::Pmovsxdq => (4, 8, true),
                    M::Pmovzxbw => (1, 2, false),
                    M::Pmovzxbd => (1, 4, false),
                    M::Pmovzxbq => (1, 8, false),
                    M::Pmovzxwd => (2, 4, false),
                    M::Pmovzxwq => (2, 8, false),
                    _ => (4, 8, false),
                };
                self.unary(env, instr, |v| simd::pmovx(v, from, to, signed))?;
            }
            M::Packusdw => self.binary(env, instr, simd::packusdw)?,
            M::Pmuldq => self.binary(env, instr, simd::pmuldq)?,
            M::Pmulld => self.binary(env, instr, simd::pmulld)?,
            M::Phminposuw => self.unary(env, instr, simd::phminposuw)?,
            M::Mpsadbw => self.binary(env, instr, |a, b| simd::mpsadbw(a, b, imm))?,
            M::Blendps => self.binary(env, instr, |a, b| {
                simd::blend(a, b, 4, |i| imm >> i & 1 != 0)
            })?,
            M::Blendpd => self.binary(env, instr, |a, b| {
                simd::blend(a, b, 8, |i| imm >> i & 1 != 0)
            })?,
            M::Pblendw => self.binary(env, instr, |a, b| {
                simd::blend(a, b, 2, |i| imm >> i & 1 != 0)
            })?,
            M::Blendvps | M::Blendvpd | M::Pblendvb => {
                let size = match instr.mnemonic() {
                    M::Blendvps => 4,
                    M::Blendvpd => 8,
                    _ => 1,
                };
                let mask = self.xmm[0];
                self.binary(env, instr, |a, b| {
                    simd::blend(a, b, size, |i| simd::lane_sign(mask, size, i))
                })?;
            }
            M::Ptest => {
                let (a, b) = self.sources(env, instr)?;
                self.flags &= !(OF | SF | AF | PF);
                self.set_flag(ZF, a & b == 0);
                self.set_flag(CF, !a & b == 0);
            }
            M::Roundps | M::Roundpd => {
                let rc = if imm & 4 != 0 {
                    self.mxcsr_rc()
                } else {
                    imm & 3
                };
                let pd = instr.mnemonic() == M::Roundpd;
                self.unary(env, instr, |v| {
                    if pd {
                        simd::from_f64_lanes(
                            simd::f64_lanes(v).map(|x| simd::round_f64_bits(x, rc)),
                        )
                    } else {
                        simd::from_f32_lanes(
                            simd::f32_lanes(v).map(|x| simd::round_f32_bits(x, rc)),
                        )
                    }
                })?;
            }
            M::Dpps => self.binary(env, instr, |a, b| {
                let (x, y) = (simd::f32_lanes(a), simd::f32_lanes(b));
                let t: [u32; 4] = core::array::from_fn(|i| {
                    if imm >> (4 + i) & 1 != 0 {
                        sse_f32(x[i], y[i], |p, q| p * q)
                    } else {
                        0
                    }
                });
                let add = |p, q| sse_f32(p, q, |p, q| p + q);
                let sum = add(add(t[0], t[1]), add(t[2], t[3]));
                simd::from_f32_lanes(core::array::from_fn(|i| {
                    if imm >> i & 1 != 0 { sum } else { 0 }
                }))
            })?,
            M::Dppd => self.binary(env, instr, |a, b| {
                let (x, y) = (simd::f64_lanes(a), simd::f64_lanes(b));
                let t: [u64; 2] = core::array::from_fn(|i| {
                    if imm >> (4 + i) & 1 != 0 {
                        sse_f64(x[i], y[i], |p, q| p * q)
                    } else {
                        0
                    }
                });
                let sum = sse_f64(t[0], t[1], |p, q| p + q);
                simd::from_f64_lanes(core::array::from_fn(|i| {
                    if imm >> i & 1 != 0 { sum } else { 0 }
                }))
            })?,
            M::Insertps => {
                let dst = self.xmm[instr.op_register(0).number()];
                let src = if instr.op_kind(1) == OpKind::Register {
                    simd::f32_lanes(self.xmm[instr.op_register(1).number()])[usize::from(imm >> 6)]
                } else {
                    self.read_vector(env, instr, 1)? as u32
                };
                let mut lanes = simd::f32_lanes(dst);
                lanes[usize::from(imm >> 4 & 3)] = src;
                for (i, lane) in lanes.iter_mut().enumerate() {
                    if imm >> i & 1 != 0 {
                        *lane = 0;
                    }
                }
                self.set_result(instr, simd::from_f32_lanes(lanes));
            }
            M::Extractps => {
                let src = self.xmm[instr.op_register(1).number()];
                let lane = simd::f32_lanes(src)[usize::from(imm & 3)];
                self.write(env, instr, 0, u64::from(lane))?;
            }

            // SSE4.2.
            M::Crc32 => {
                let crc = self.read(env, instr, 0)? as u32;
                let src = self.read(env, instr, 1)?;
                let bytes = self.width(instr, 1)?.bytes() as usize;
                let crc = crypto::crc32c(crc, &src.to_le_bytes()[..bytes]);
                self.write(env, instr, 0, u64::from(crc))?;
            }
            M::Pcmpestri
            | M::Pcmpestri64
            | M::Pcmpestrm
            | M::Pcmpestrm64
            | M::Pcmpistri
            | M::Pcmpistrm => {
                let (a, b) = self.sources(env, instr)?;
                let lengths = match instr.mnemonic() {
                    M::Pcmpestri | M::Pcmpestrm => Lengths::Explicit(
                        i64::from(self.gpr[gpr::AX] as i32),
                        i64::from(self.gpr[gpr::DX] as i32),
                    ),
                    M::Pcmpestri64 | M::Pcmpestrm64 => {
                        Lengths::Explicit(self.gpr[gpr::AX] as i64, self.gpr[gpr::DX] as i64)
                    }
                    _ => Lengths::Implicit,
                };
                let result = pcmpstr::compare(a, b, lengths, imm);
                if matches!(
                    instr.mnemonic(),
                    M::Pcmpestri | M::Pcmpestri64 | M::Pcmpistri
                ) {
                    self.set_reg(gpr::CX, Width::B4, u64::from(result.index(imm)));
                } else {
                    self.xmm[0] = result.mask(imm);
                }
                self.flags &= !(AF | PF);
                self.set_flag(CF, result.carry);
                self.set_flag(ZF, result.zero);
                self.set_flag(SF, result.sign);
                self.set_flag(OF, result.overflow);
            }

            // SSE4A.
            M::Extrq => {
                let n = instr.op_register(0).number();
                let (len, index) = if instr.op_kind(1) == OpKind::Register {
                    let ctl = self.xmm[instr.op_register(1).number()];
                    (ctl as u8, (ctl >> 8) as u8)
                } else {
                    (imm, instr.immediate8_2nd())
                };
                self.xmm[n] = simd::extrq(self.xmm[n], len, index);
            }
            M::Insertq => {
                let n = instr.op_register(0).number();
                let src = self.xmm[instr.op_register(1).number()];
                let (len, index) = if instr.op_count() == 2 {
                    ((src >> 64) as u8, (src >> 72) as u8)
                } else {
                    (imm, instr.immediate8_2nd())
                };
                self.xmm[n] = simd::insertq(self.xmm[n], src, len, index);
            }
            M::Movntss | M::Movntsd => {
                let value = self.xmm[instr.op_register(1).number()] as u64;
                self.write(env, instr, 0, value)?;
            }
            _ => return unimplemented("no semantics"),
        }
        Ok(())
    }

    /// `dst = f(src1, src2)` for a two-source SSE instruction.
    fn binary(
        &mut self,
        env: &mut impl Env,
        instr: &Instruction,
        f: impl Fn(u128, u128) -> u128,
    ) -> Exec {
        let (a, b) = self.sources(env, instr)?;
        self.set_result(instr, f(a, b));
        Ok(())
    }

    /// `dst = f(src)` for a one-source SSE instruction.
    fn unary(&mut self, env: &mut impl Env, instr: &Instruction, f: impl Fn(u128) -> u128) -> Exec {
        if instr.encoding() == EncodingKind::VEX {
            Self::vex128(instr)?;
        }
        let src = self.read_vector(env, instr, 1)?;
        self.set_result(instr, f(src));
        Ok(())
    }
}

/// Lane size in bytes from the mnemonic's B/W/D/Q suffix.
fn lane_size(mnemonic: Mnemonic) -> usize {
    use Mnemonic as M;
    match mnemonic {
        M::Pabsb | M::Psignb | M::Pminsb | M::Pmaxsb | M::Punpcklbw | M::Punpckhbw => 1,
        M::Pabsw
        | M::Psignw
        | M::Phaddw
        | M::Phaddsw
        | M::Phsubw
        | M::Phsubsw
        | M::Pminuw
        | M::Pmaxuw
        | M::Punpcklwd
        | M::Punpckhwd => 2,
        M::Pabsd
        | M::Psignd
        | M::Phaddd
        | M::Phsubd
        | M::Pminsd
        | M::Pminud
        | M::Pmaxsd
        | M::Pmaxud
        | M::Punpckldq
        | M::Punpckhdq => 4,
        _ => 8,
    }
}
