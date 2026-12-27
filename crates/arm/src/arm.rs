//! Executor of 32-bit ARM instructions.

use femu_bus::Width;

use crate::cp15::Cp15Effect;
use crate::cpu::{
    CPSR_C, CPSR_E, CPSR_MODE_MASK, CPSR_N, CPSR_Q, CPSR_V, CPSR_Z, Cpu, Exception, Stop,
};
use crate::decode::{
    AS_USER, BYTE, DOWN, Decoded, OPCODE, Op, PRE_INDEX, ROTATED, SET_FLAGS, WRITE_BACK,
};
use crate::{Env, Trap};

use crate::arith::{add_with_carry, shift_imm, shift_reg};

pub(crate) fn rev16(val: u32) -> u32 {
    let [b0, b1, b2, b3] = val.to_le_bytes();
    u32::from_le_bytes([b1, b0, b3, b2])
}

pub(crate) fn revsh(val: u32) -> u32 {
    let [b0, b1, ..] = val.to_le_bytes();
    i32::from(i16::from_be_bytes([b0, b1])).cast_unsigned()
}

/// Decodes and runs one instruction.
#[cfg(kani)]
pub fn exec(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Stop> {
    run(cpu, env, instr, &Decoded::new(instr))
}

/// Runs `instr`, which was decoded to `d`.
#[inline]
pub(crate) fn run(cpu: &mut Cpu, env: &mut impl Env, instr: u32, d: &Decoded) -> Result<(), Stop> {
    if d.conditions >> (cpu.cpsr >> 28) & 1 == 0 {
        return Ok(());
    }
    let carry = cpu.cpsr & CPSR_C != 0;
    let shifted = |cpu: &Cpu| {
        let (kind, amount) = (u32::from(d.shift >> 5), u32::from(d.shift & 0x1f));
        shift_imm(read(cpu, d.rm), kind, amount, carry)
    };
    match d.op {
        Op::DataImm => {
            let shifter_carry = if d.flags & ROTATED != 0 {
                d.imm >> 31 != 0
            } else {
                carry
            };
            data(cpu, d, read(cpu, d.rn), d.imm, shifter_carry);
        }
        Op::DataReg => data(cpu, d, read(cpu, d.rn), read(cpu, d.rm), carry),
        Op::DataShift => {
            let (op2, shifter_carry) = shifted(cpu);
            data(cpu, d, read(cpu, d.rn), op2, shifter_carry);
        }
        Op::DataShiftReg => {
            // Reading the shift amount takes a cycle, and the PC moves on.
            let late = |reg| read(cpu, reg).wrapping_add(if reg == 15 { 4 } else { 0 });
            let (kind, amount) = (u32::from(d.shift >> 5), read(cpu, d.shift & 0xf));
            let (op2, shifter_carry) = shift_reg(late(d.rm), kind, amount, carry);
            data(cpu, d, late(d.rn), op2, shifter_carry);
        }
        Op::LoadImm => load(cpu, env, d, d.imm)?,
        Op::StoreImm => store(cpu, env, d, d.imm)?,
        Op::LoadReg | Op::StoreReg => {
            let offset = shifted(cpu).0;
            let offset = if d.flags & DOWN != 0 {
                offset.wrapping_neg()
            } else {
                offset
            };
            if d.op == Op::LoadReg {
                load(cpu, env, d, offset)?;
            } else {
                store(cpu, env, d, offset)?;
            }
        }
        Op::Branch => branch(cpu, d.imm),
        Op::BranchLink => {
            cpu.r[14] = cpu.r[15].wrapping_add(4);
            branch(cpu, d.imm);
        }
        Op::Countdown => {
            branch(cpu, d.imm);
            skip_countdown(cpu, env);
        }
        Op::ExtraLoadStore => exec_extra_load_store(cpu, env, instr)?,
        Op::MulOrSync => exec_mul_or_sync(cpu, env, instr)?,
        Op::Misc => exec_misc(cpu, instr)?,
        Op::MiscImm => exec_misc_imm(cpu, instr),
        Op::Media => exec_media(cpu, instr)?,
        Op::LdmStm => exec_ldm_stm(cpu, env, instr)?,
        Op::CoprocOrSvc => exec_coproc_or_svc(cpu, env, instr)?,
        Op::Unconditional => exec_unconditional(cpu, env, instr)?,
        Op::Undefined => return Err(Stop::Undefined),
    }
    Ok(())
}

/// A register as an ARM instruction reads it.
#[inline]
fn read(cpu: &Cpu, reg: u8) -> u32 {
    let value = cpu.r[usize::from(reg & 0xf)];
    value.wrapping_add(if reg == 15 { 8 } else { 0 })
}

/// Writes a register from an ARM data-processing instruction (`ALUWritePC`).
/// On ARMv7-A, `ALUWritePC` interworks (switches to Thumb if bit 0 is set).
#[inline]
fn write(cpu: &mut Cpu, reg: u8, value: u32) {
    if reg == 15 {
        if cpu.cp15.is_v7() {
            cpu.branch_exchange(value);
            cpu.context_changed = true;
        } else {
            cpu.r[15] = value & !3;
            cpu.pc_written = true;
        }
    } else {
        cpu.r[usize::from(reg & 0xf)] = value;
    }
}

#[inline]
fn branch(cpu: &mut Cpu, offset: u32) {
    cpu.r[15] = cpu.r[15].wrapping_add(offset);
    cpu.pc_written = true;
}

/// Where a transfer goes, how wide it is, and what a write-back leaves in its
/// base register.
#[inline]
fn transfer(cpu: &Cpu, d: &Decoded, offset: u32) -> (u32, Width, u32) {
    let base = read(cpu, d.rn);
    let moved = base.wrapping_add(offset);
    let addr = if d.flags & PRE_INDEX != 0 {
        moved
    } else {
        base
    };
    let width = if d.flags & BYTE != 0 {
        Width::B1
    } else {
        Width::B4
    };
    (addr, width, moved)
}

#[inline]
fn load(cpu: &mut Cpu, env: &mut impl Env, d: &Decoded, offset: u32) -> Result<(), Stop> {
    let (addr, width, moved) = transfer(cpu, d, offset);
    let value = cpu.read_mem(env, addr, width, d.flags & AS_USER != 0)?;
    if d.flags & WRITE_BACK != 0 {
        write(cpu, d.rn, moved);
    }
    if d.rd == 15 {
        cpu.branch_exchange(value);
    } else {
        write(cpu, d.rd, value);
    }
    Ok(())
}

#[inline]
fn store(cpu: &mut Cpu, env: &mut impl Env, d: &Decoded, offset: u32) -> Result<(), Stop> {
    let (addr, width, moved) = transfer(cpu, d, offset);
    // A stored PC is 12 ahead.
    let value = read(cpu, d.rd).wrapping_add(if d.rd == 15 { 4 } else { 0 });
    cpu.write_mem(env, addr, width, value, d.flags & AS_USER != 0)?;
    if d.flags & WRITE_BACK != 0 {
        write(cpu, d.rn, moved);
    }
    Ok(())
}

/// Data processing on operands that are ready.
#[inline]
fn data(cpu: &mut Cpu, d: &Decoded, rn: u32, op2: u32, shifter_carry: bool) {
    let carry = cpu.cpsr & CPSR_C != 0;
    if d.flags & SET_FLAGS == 0 {
        let result = match d.flags & OPCODE {
            0x0 => rn & op2,
            0x1 => rn ^ op2,
            0x2 => rn.wrapping_sub(op2),
            0x3 => op2.wrapping_sub(rn),
            0x4 => rn.wrapping_add(op2),
            0x5 => rn.wrapping_add(op2).wrapping_add(carry.into()),
            0x6 => rn.wrapping_sub(op2).wrapping_sub((!carry).into()),
            0x7 => op2.wrapping_sub(rn).wrapping_sub((!carry).into()),
            0xc => rn | op2,
            0xd => op2,
            0xe => rn & !op2,
            0xf => !op2,
            _ => unreachable!("a compare without S decodes to something else"),
        };
        write(cpu, d.rd, result);
        return;
    }
    let (a, b, carry_in) = match d.flags & OPCODE {
        0x2 | 0xa => (rn, !op2, true), // SUB, CMP
        0x3 => (!rn, op2, true),       // RSB
        0x4 | 0xb => (rn, op2, false), // ADD, CMN
        0x5 => (rn, op2, carry),       // ADC
        0x6 => (rn, !op2, carry),      // SBC
        0x7 => (!rn, op2, carry),      // RSC
        logical => {
            let result = match logical {
                0x0 | 0x8 => rn & op2, // AND, TST
                0x1 | 0x9 => rn ^ op2, // EOR, TEQ
                0xc => rn | op2,
                0xd => op2,
                0xe => rn & !op2,
                _ => !op2,
            };
            if !finish(cpu, d, result) {
                cpu.set_nzc(result, shifter_carry);
            }
            return;
        }
    };
    let (result, carry, overflow) = add_with_carry(a, b, carry_in);
    if !finish(cpu, d, result) {
        cpu.set_nzcv(result, carry, overflow);
    }
}

/// Writes the result of an instruction with S, unless it only compares.
/// True if that was an exception return, which takes its flags from the SPSR.
#[inline]
fn finish(cpu: &mut Cpu, d: &Decoded, result: u32) -> bool {
    if d.flags & 0xc == 0x8 {
        return false;
    }
    if d.rd == 15 {
        let spsr = cpu.spsr();
        cpu.write_cpsr(spsr);
        cpu.set_reg(15, result);
        return true;
    }
    write(cpu, d.rd, result);
    false
}

fn exec_unconditional(cpu: &mut Cpu, _env: &mut impl Env, instr: u32) -> Result<(), Trap> {
    // BLX immediate: 1111 101H imm24
    if (instr & 0xfe00_0000) == 0xfa00_0000 {
        let h = (instr >> 24) & 1;
        let imm24 = (((instr & 0x00ff_ffff) as i32) << 8) >> 6; // sign-extend * 4
        let target = cpu.reg(15).wrapping_add(imm24 as u32).wrapping_add(h << 1);
        cpu.r[14] = cpu.r[15].wrapping_add(4);
        cpu.branch_exchange(target | 1);
        return Ok(());
    }
    // CPS: 1111 0001 0000 imod[19:18] mmod[17] 0 ...
    if (instr & 0xfff1_0020) == 0xf100_0000 {
        if cpu.privileged() {
            let imod = (instr >> 18) & 3;
            let mmod = (instr >> 17) & 1;
            let mut cpsr = cpu.cpsr;
            if imod == 2 {
                // Enable (clear A/I/F)
                cpsr &= !(instr & 0x1c0);
            } else if imod == 3 {
                // Disable (set A/I/F)
                cpsr |= instr & 0x1c0;
            }
            if mmod != 0 {
                cpsr = (cpsr & !CPSR_MODE_MASK) | (instr & CPSR_MODE_MASK);
            }
            cpu.write_cpsr(cpsr);
        }
        return Ok(());
    }
    // SETEND: 1111 0001 0000 0001 ...
    if (instr & 0xffff_fdff) == 0xf101_0000 {
        if (instr & (1 << 9)) != 0 {
            cpu.cpsr |= CPSR_E;
        } else {
            cpu.cpsr &= !CPSR_E;
        }
        return Ok(());
    }
    // PLD / PLDW / PLI / DMB / DSB / ISB / CLREX
    if (instr & 0xfd30_f000) == 0xf510_f000 || (instr & 0xfd70_f000) == 0xf450_f000 {
        // PLD / PLDW / PLI (cache preload hints) -> NOP
        return Ok(());
    }
    if instr == 0xf57f_f01f {
        // CLREX
        cpu.exclusive_addr = None;
        return Ok(());
    }
    if (instr & 0xffff_ff00) == 0xf57f_f000 {
        // DSB / DMB / ISB -> NOP
        return Ok(());
    }
    Err(crate::unimplemented_trap!("ARM uncond {instr:#010x}"))
}

/// Hints and MSR with an immediate.
fn exec_misc_imm(cpu: &mut Cpu, instr: u32) {
    // MOVW (0x0300_0000) / MOVT (0x0340_0000) on ARMv7-A
    let op = (instr >> 20) & 0xff;
    if op == 0x30 || op == 0x34 {
        if !cpu.cp15.is_v7() {
            cpu.take_exception(Exception::Undef);
            return;
        }
        let rd = ((instr >> 12) & 0xf) as usize;
        let imm16 = ((instr >> 4) & 0xf000) | (instr & 0x0fff);
        if op == 0x30 {
            cpu.set_reg(rd, imm16);
        } else {
            let low = cpu.reg(rd) & 0xffff;
            cpu.set_reg(rd, (imm16 << 16) | low);
        }
        return;
    }
    if (instr & 0x0fb0_0000) != 0x0320_0000 {
        cpu.take_exception(Exception::Undef);
        return;
    }
    // Hint instructions when mask == 0 (NOP, YIELD, WFE, WFI, SEV)
    let mask = (instr >> 16) & 0xf;
    let r = (instr >> 22) & 1;
    if r == 0 && mask == 0 {
        // WFI, which ARMv5 only has in CP15
        if instr & 0xff == 3 && !cpu.cp15.is_v5() {
            cpu.halted = true;
            cpu.context_changed = true;
        }
        return;
    }
    let imm8 = instr & 0xff;
    let rot = ((instr >> 8) & 0xf) * 2;
    write_psr(cpu, r != 0, mask, imm8.rotate_right(rot));
}

fn write_psr(cpu: &mut Cpu, to_spsr: bool, field_mask: u32, val: u32) {
    let mut mask = 0u32;
    if field_mask & 1 != 0 {
        mask |= 0x0000_00ff;
    }
    if field_mask & 2 != 0 {
        mask |= 0x0000_ff00;
    }
    if field_mask & 4 != 0 {
        mask |= 0x00ff_0000;
    }
    if field_mask & 8 != 0 {
        mask |= 0xff00_0000;
    }
    if cpu.cp15.is_v5() {
        // No J, GE, E and A.
        mask &= 0xf800_00ff;
    }
    if to_spsr {
        let old = cpu.spsr();
        cpu.set_spsr((old & !mask) | (val & mask));
    } else {
        if !cpu.privileged() {
            // User mode can only modify N, Z, C, V, Q, GE[3:0].
            mask &= 0xf80f_0000;
        }
        let new_cpsr = (cpu.cpsr & !mask) | (val & mask);
        cpu.write_cpsr(new_cpsr);
    }
}

fn exec_misc(cpu: &mut Cpu, instr: u32) -> Result<(), Trap> {
    let op2 = (instr >> 4) & 0xf;
    let op1 = (instr >> 21) & 0x3;
    match op2 {
        0 => {
            let r = (instr >> 22) & 1 != 0;
            if (op1 & 1) == 0 {
                // MRS
                let rd = ((instr >> 12) & 0xf) as usize;
                let val = if r { cpu.spsr() } else { cpu.cpsr };
                cpu.set_reg(rd, val);
            } else {
                // MSR register
                let rm = (instr & 0xf) as usize;
                let mask = (instr >> 16) & 0xf;
                let val = cpu.reg(rm);
                write_psr(cpu, r, mask, val);
            }
            Ok(())
        }
        1 => {
            if op1 == 1 {
                // BX Rm
                let rm = (instr & 0xf) as usize;
                let target = cpu.reg(rm);
                cpu.branch_exchange(target);
                Ok(())
            } else if op1 == 3 {
                // CLZ Rd, Rm
                let rd = ((instr >> 12) & 0xf) as usize;
                let rm = (instr & 0xf) as usize;
                let val = cpu.reg(rm).leading_zeros();
                cpu.set_reg(rd, val);
                Ok(())
            } else {
                Err(crate::unimplemented_trap!("ARM misc op2=1 {instr:#010x}"))
            }
        }
        3 => {
            if op1 == 1 {
                // BLX Rm
                let rm = (instr & 0xf) as usize;
                let target = cpu.reg(rm);
                cpu.r[14] = cpu.r[15].wrapping_add(4);
                cpu.branch_exchange(target);
                Ok(())
            } else {
                Err(crate::unimplemented_trap!("ARM misc op2=3 {instr:#010x}"))
            }
        }
        5 => {
            // Saturating QADD/QSUB/QDADD/QDSUB
            let rn = ((instr >> 16) & 0xf) as usize;
            let rd = ((instr >> 12) & 0xf) as usize;
            let rm = (instr & 0xf) as usize;
            let a = cpu.reg(rm) as i32 as i64;
            let mut b = cpu.reg(rn) as i32 as i64;
            if op1 & 2 != 0 {
                b *= 2;
                if b > i32::MAX as i64 {
                    b = i32::MAX as i64;
                    cpu.cpsr |= CPSR_Q;
                } else if b < i32::MIN as i64 {
                    b = i32::MIN as i64;
                    cpu.cpsr |= CPSR_Q;
                }
            }
            let sum = if op1 & 1 == 0 { a + b } else { a - b };
            let res = if sum > i32::MAX as i64 {
                cpu.cpsr |= CPSR_Q;
                i32::MAX
            } else if sum < i32::MIN as i64 {
                cpu.cpsr |= CPSR_Q;
                i32::MIN
            } else {
                sum as i32
            };
            cpu.set_reg(rd, res as u32);
            Ok(())
        }
        7 => match op1 {
            1 => {
                // BKPT -> PrefetchAbort
                cpu.take_exception(Exception::PrefetchAbort);
                Ok(())
            }
            3 => {
                // SMC is UNDEFINED in User mode; privileged SMC needs Monitor mode.
                if cpu.privileged() {
                    Err(crate::unimplemented_trap!("SMC: Monitor mode not modelled"))
                } else {
                    cpu.take_exception(Exception::Undef);
                    Ok(())
                }
            }
            _ => {
                cpu.take_exception(Exception::Undef);
                Ok(())
            }
        },
        8 | 10 | 12 | 14 => {
            // Signed halfword multiply (SMLAxy, SMLAWy, SMULWy, SMLALxy, SMULxy)
            exec_signed_halfword_mul(cpu, instr)
        }
        _ => Err(crate::unimplemented_trap!("ARM misc {instr:#010x}")),
    }
}

fn exec_signed_halfword_mul(cpu: &mut Cpu, instr: u32) -> Result<(), Trap> {
    let op = (instr >> 21) & 3;
    let rd = ((instr >> 16) & 0xf) as usize;
    let rn = ((instr >> 12) & 0xf) as usize;
    let rs = ((instr >> 8) & 0xf) as usize;
    let rm = (instr & 0xf) as usize;
    let x_high = (instr >> 5) & 1 != 0;
    let y_high = (instr >> 6) & 1 != 0;

    let op1_half = |v: u32, high: bool| -> i32 {
        if high {
            (v >> 16) as i16 as i32
        } else {
            v as i16 as i32
        }
    };
    let y = op1_half(cpu.reg(rs), y_high);

    match op {
        0 => {
            // SMLAxy
            let x = op1_half(cpu.reg(rm), x_high);
            let prod = i64::from(x) * i64::from(y);
            let acc = prod + i64::from(cpu.reg(rn) as i32);
            if acc != i64::from(acc as i32) {
                cpu.cpsr |= CPSR_Q;
            }
            cpu.set_reg(rd, acc as u32);
        }
        1 => {
            // SMLAWy / SMULWy
            let x = i64::from(cpu.reg(rm) as i32);
            let prod = (x * i64::from(y)) >> 16;
            if !x_high {
                let acc = prod + i64::from(cpu.reg(rn) as i32);
                if acc != i64::from(acc as i32) {
                    cpu.cpsr |= CPSR_Q;
                }
                cpu.set_reg(rd, acc as u32);
            } else {
                cpu.set_reg(rd, prod as u32);
            }
        }
        2 => {
            // SMLALxy
            let x = op1_half(cpu.reg(rm), x_high);
            let prod = i64::from(x) * i64::from(y);
            let acc = ((u64::from(cpu.reg(rd)) << 32) | u64::from(cpu.reg(rn))) as i64;
            let res = acc.wrapping_add(prod) as u64;
            cpu.set_reg(rn, res as u32);
            cpu.set_reg(rd, (res >> 32) as u32);
        }
        3 => {
            // SMULxy
            let x = op1_half(cpu.reg(rm), x_high);
            cpu.set_reg(rd, x.wrapping_mul(y) as u32);
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn exec_mul_or_sync(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Stop> {
    let op = (instr >> 20) & 0x1f;
    // Synchronization primitives: bit24 == 1
    if op & 0x10 != 0 {
        let rn = ((instr >> 16) & 0xf) as usize;
        let rd = ((instr >> 12) & 0xf) as usize;
        let rm = (instr & 0xf) as usize;
        let addr = cpu.reg(rn);
        return match op {
            // SWP / SWPB
            0x10 | 0x14 => {
                let width = if op == 0x14 { Width::B1 } else { Width::B4 };
                let old = cpu.read_mem(env, addr, width, false)?;
                cpu.write_mem(env, addr, width, cpu.reg(rm), false)?;
                cpu.set_reg(rd, old);
                Ok(())
            }
            // STREX
            0x18 => {
                if cpu.exclusive_monitor_ok(env, addr) {
                    cpu.write_mem(env, addr, Width::B4, cpu.reg(rm), false)?;
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREX
            0x19 => {
                let v = cpu.read_mem(env, addr, Width::B4, false)?;
                cpu.exclusive_addr = Some(addr);
                cpu.set_reg(rd, v);
                Ok(())
            }
            // STREXD (ARMv6K)
            0x1a => {
                // Pair register must be even and < 14 (r14 pairs with PC, r15 overflows r[16]).
                if rm & 1 != 0 || rm >= 14 {
                    cpu.take_exception(Exception::Undef);
                    return Ok(());
                }
                if cpu.exclusive_monitor_ok(env, addr) {
                    cpu.write_mem(env, addr, Width::B4, cpu.reg(rm), false)?;
                    cpu.write_mem(env, addr.wrapping_add(4), Width::B4, cpu.reg(rm + 1), false)?;
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREXD (ARMv6K)
            0x1b => {
                if rd & 1 != 0 || rd >= 14 {
                    cpu.take_exception(Exception::Undef);
                    return Ok(());
                }
                let lo = cpu.read_mem(env, addr, Width::B4, false)?;
                let hi = cpu.read_mem(env, addr.wrapping_add(4), Width::B4, false)?;
                cpu.exclusive_addr = Some(addr);
                cpu.set_reg(rd, lo);
                cpu.set_reg(rd + 1, hi);
                Ok(())
            }
            // STREXB (ARMv6K)
            0x1c => {
                if cpu.exclusive_monitor_ok(env, addr) {
                    cpu.write_mem(env, addr, Width::B1, cpu.reg(rm) & 0xff, false)?;
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREXB (ARMv6K)
            0x1d => {
                let v = cpu.read_mem(env, addr, Width::B1, false)?;
                cpu.exclusive_addr = Some(addr);
                cpu.set_reg(rd, v & 0xff);
                Ok(())
            }
            // STREXH (ARMv6K)
            0x1e => {
                if cpu.exclusive_monitor_ok(env, addr) {
                    cpu.write_mem(env, addr, Width::B2, cpu.reg(rm) & 0xffff, false)?;
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREXH (ARMv6K)
            0x1f => {
                let v = cpu.read_mem(env, addr, Width::B2, false)?;
                cpu.exclusive_addr = Some(addr);
                cpu.set_reg(rd, v & 0xffff);
                Ok(())
            }
            _ => Err(crate::unimplemented_trap!("ARM sync {instr:#010x}").into()),
        };
    }

    // Multiply instructions
    let rd = ((instr >> 16) & 0xf) as usize;
    let rn = ((instr >> 12) & 0xf) as usize;
    let rs = ((instr >> 8) & 0xf) as usize;
    let rm = (instr & 0xf) as usize;
    let s = (op & 1) != 0;

    match op >> 1 {
        0 => {
            // MUL
            let res = cpu.reg(rm).wrapping_mul(cpu.reg(rs));
            cpu.set_reg(rd, res);
            if s {
                cpu.set_nz(res);
            }
        }
        1 => {
            // MLA
            let res = cpu
                .reg(rm)
                .wrapping_mul(cpu.reg(rs))
                .wrapping_add(cpu.reg(rn));
            cpu.set_reg(rd, res);
            if s {
                cpu.set_nz(res);
            }
        }
        2 if !s => {
            // UMAAL (s == 0 only; op == 5 / s == 1 is undefined on ARMv6)
            let res = u64::from(cpu.reg(rm)) * u64::from(cpu.reg(rs))
                + u64::from(cpu.reg(rn))
                + u64::from(cpu.reg(rd));
            cpu.set_reg(rn, res as u32);
            cpu.set_reg(rd, (res >> 32) as u32);
        }
        2 => cpu.take_exception(Exception::Undef),
        3 if !s && cpu.cp15.is_v7() => {
            // MLS: Rd = Rn - (Rm * Rs)
            let prod = cpu.reg(rm).wrapping_mul(cpu.reg(rs));
            cpu.set_reg(rd, cpu.reg(rn).wrapping_sub(prod));
        }
        4 => {
            // UMULL
            let res = u64::from(cpu.reg(rm)) * u64::from(cpu.reg(rs));
            cpu.set_reg(rn, res as u32);
            cpu.set_reg(rd, (res >> 32) as u32);
            if s {
                set_nz64(cpu, res);
            }
        }
        5 => {
            // UMLAL
            let acc = (u64::from(cpu.reg(rd)) << 32) | u64::from(cpu.reg(rn));
            let res = acc.wrapping_add(u64::from(cpu.reg(rm)) * u64::from(cpu.reg(rs)));
            cpu.set_reg(rn, res as u32);
            cpu.set_reg(rd, (res >> 32) as u32);
            if s {
                set_nz64(cpu, res);
            }
        }
        6 => {
            // SMULL
            let res = (i64::from(cpu.reg(rm) as i32) * i64::from(cpu.reg(rs) as i32)) as u64;
            cpu.set_reg(rn, res as u32);
            cpu.set_reg(rd, (res >> 32) as u32);
            if s {
                set_nz64(cpu, res);
            }
        }
        7 => {
            // SMLAL
            let acc = ((u64::from(cpu.reg(rd)) << 32) | u64::from(cpu.reg(rn))) as i64;
            let res = acc
                .wrapping_add(i64::from(cpu.reg(rm) as i32) * i64::from(cpu.reg(rs) as i32))
                as u64;
            cpu.set_reg(rn, res as u32);
            cpu.set_reg(rd, (res >> 32) as u32);
            if s {
                set_nz64(cpu, res);
            }
        }
        _ => return Err(crate::unimplemented_trap!("ARM mul {instr:#010x}").into()),
    }
    Ok(())
}

fn set_nz64(cpu: &mut Cpu, val: u64) {
    let mut cpsr = cpu.cpsr & !(CPSR_N | CPSR_Z);
    if val & (1 << 63) != 0 {
        cpsr |= CPSR_N;
    }
    if val == 0 {
        cpsr |= CPSR_Z;
    }
    cpu.cpsr = cpsr;
}

fn exec_extra_load_store(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Stop> {
    let p = (instr >> 24) & 1 != 0;
    let u = (instr >> 23) & 1 != 0;
    let i = (instr >> 22) & 1 != 0;
    let w = (instr >> 21) & 1 != 0;
    let l = (instr >> 20) & 1 != 0;
    let rn_idx = ((instr >> 16) & 0xf) as usize;
    let rd_idx = ((instr >> 12) & 0xf) as usize;
    let op = (instr >> 5) & 3;

    let offset = if i {
        ((instr >> 4) & 0xf0) | (instr & 0x0f)
    } else {
        cpu.reg((instr & 0xf) as usize)
    };
    let base = cpu.reg(rn_idx);
    let offset_addr = if u {
        base.wrapping_add(offset)
    } else {
        base.wrapping_sub(offset)
    };
    let addr = if p { offset_addr } else { base };
    let writeback = !p || w;

    match (l, op) {
        // STRH
        (false, 1) => {
            cpu.write_mem(env, addr, Width::B2, cpu.reg(rd_idx) & 0xffff, false)?;
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
        }
        // LDRD
        (false, 2) => {
            if rd_idx & 1 != 0 || rd_idx >= 14 {
                cpu.take_exception(Exception::Undef);
                return Ok(());
            }
            let lo = cpu.read_mem(env, addr, Width::B4, false)?;
            let hi = cpu.read_mem(env, addr.wrapping_add(4), Width::B4, false)?;
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, lo);
            cpu.set_reg(rd_idx + 1, hi);
        }
        // STRD
        (false, 3) => {
            if rd_idx & 1 != 0 || rd_idx >= 14 {
                cpu.take_exception(Exception::Undef);
                return Ok(());
            }
            cpu.write_mem(env, addr, Width::B4, cpu.reg(rd_idx), false)?;
            cpu.write_mem(
                env,
                addr.wrapping_add(4),
                Width::B4,
                cpu.reg(rd_idx + 1),
                false,
            )?;
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
        }
        // LDRH
        (true, 1) => {
            let val = cpu.read_mem(env, addr, Width::B2, false)? & 0xffff;
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, val);
        }
        // LDRSB
        (true, 2) => {
            let val = (cpu.read_mem(env, addr, Width::B1, false)? as i8) as i32 as u32;
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, val);
        }
        // LDRSH
        (true, 3) => {
            let val = (cpu.read_mem(env, addr, Width::B2, false)? as i16) as i32 as u32;
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, val);
        }
        _ => {
            return Err(crate::unimplemented_trap!("ARM extra ld/st {instr:#010x}").into());
        }
    }
    Ok(())
}

fn exec_ldm_stm(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Stop> {
    let p = (instr >> 24) & 1 != 0;
    let u = (instr >> 23) & 1 != 0;
    let s = (instr >> 22) & 1 != 0;
    let w = (instr >> 21) & 1 != 0;
    let l = (instr >> 20) & 1 != 0;
    let rn_idx = ((instr >> 16) & 0xf) as usize;
    let reg_list = instr & 0xffff;

    let count = reg_list.count_ones();
    let base = cpu.reg(rn_idx);
    let mut addr = match (u, p) {
        (true, false) => base,                                          // IA
        (true, true) => base.wrapping_add(4),                           // IB
        (false, false) => base.wrapping_sub(count * 4).wrapping_add(4), // DA
        (false, true) => base.wrapping_sub(count * 4),                  // DB
    };
    let final_base = if u {
        base.wrapping_add(count * 4)
    } else {
        base.wrapping_sub(count * 4)
    };

    if l {
        let mut loaded = [0u32; 16];
        for (i, slot) in loaded.iter_mut().enumerate() {
            if reg_list & (1 << i) != 0 {
                *slot = cpu.read_mem(env, addr, Width::B4, false)?;
                addr = addr.wrapping_add(4);
            }
        }
        let load_pc = reg_list & (1 << 15) != 0;
        let user_bank = s && !load_pc;
        if w && (reg_list & (1 << rn_idx)) == 0 {
            cpu.set_reg(rn_idx, final_base);
        }
        for (i, &val) in loaded.iter().enumerate().take(15) {
            if reg_list & (1 << i) != 0 {
                if user_bank {
                    cpu.write_user_reg(i, val);
                } else {
                    cpu.set_reg(i, val);
                }
            }
        }
        if load_pc {
            if s {
                let spsr = cpu.spsr();
                cpu.write_cpsr(spsr);
                cpu.set_reg(15, loaded[15]);
            } else {
                cpu.branch_exchange(loaded[15]);
            }
        }
    } else {
        let lowest = reg_list.trailing_zeros() as usize;
        for i in 0..16 {
            if reg_list & (1 << i) != 0 {
                let val = if s {
                    cpu.read_user_reg(i)
                } else if i == rn_idx && w && i != lowest {
                    final_base
                } else if i == 15 {
                    cpu.r[15].wrapping_add(12)
                } else {
                    cpu.reg(i)
                };
                cpu.write_mem(env, addr, Width::B4, val, false)?;
                addr = addr.wrapping_add(4);
            }
        }
        if w {
            cpu.set_reg(rn_idx, final_base);
        }
    }
    Ok(())
}

/// `bhi` and `bne` to the instruction before them.
pub(crate) const BHI_BACK_ONE: u32 = 0x8aff_fffd;
pub(crate) const BNE_BACK_ONE: u32 = 0x1aff_fffd;

/// Runs a delay loop, `subs rN, rN, #1` and a branch back to it, down to its
/// last rounds at once. The branch was just taken.
fn skip_countdown(cpu: &mut Cpu, env: &mut impl Env) {
    // It ran just before the branch, so it is where the branch goes.
    let counter = cpu.previous;
    let reg = (counter >> 12 & 0xf) as usize;
    if counter & 0xfff0_0fff != 0xe250_0001 || (counter >> 16 & 0xf) as usize != reg || reg == 15 {
        return;
    }
    // Leave the last rounds to the interpreter, which sets the flags.
    let rounds = env.skip_rounds(cpu.r[reg].saturating_sub(2), 2);
    cpu.r[reg] -= rounds;
    cpu.cp15.ccnt = cpu.cp15.ccnt.wrapping_add(rounds.wrapping_mul(2));
}

fn exec_media(cpu: &mut Cpu, instr: u32) -> Result<(), Trap> {
    let op1 = (instr >> 20) & 0x1f;
    let rn = ((instr >> 16) & 0xf) as usize;
    let rd = ((instr >> 12) & 0xf) as usize;
    let rot = ((instr >> 10) & 0x3) * 8;
    let op2 = (instr >> 5) & 0x7;
    let rm = (instr & 0xf) as usize;

    // Parallel addition and subtraction (ARMv6/v7, op1 in 0x01..=0x07, bits[11:8] == 0xf)
    if (0x01..=0x07).contains(&op1) && ((instr >> 8) & 0xf) == 0xf {
        let a = cpu.reg(rn);
        let b = cpu.reg(rm);
        let set_ge = |cpu: &mut Cpu, ge: u32| {
            cpu.cpsr = (cpu.cpsr & !(0xf << 16)) | ((ge & 0xf) << 16);
        };
        match (op1, op2) {
            // SADD8 / SSUB8
            (0x01, 4 | 7) => {
                let sub = op2 == 7;
                let (mut res, mut ge) = (0u32, 0u32);
                for i in 0..4 {
                    let x = ((a >> (i * 8)) as i8) as i32;
                    let y = ((b >> (i * 8)) as i8) as i32;
                    let sum = if sub { x - y } else { x + y };
                    if sum >= 0 {
                        ge |= 1 << i;
                    }
                    res |= ((sum as u8) as u32) << (i * 8);
                }
                set_ge(cpu, ge);
                cpu.set_reg(rd, res);
                return Ok(());
            }
            // QADD8 / QSUB8 (signed saturating)
            (0x02, 4 | 7) => {
                let sub = op2 == 7;
                let mut res = 0u32;
                for i in 0..4 {
                    let x = (a >> (i * 8)) as i8;
                    let y = (b >> (i * 8)) as i8;
                    let v = if sub {
                        x.saturating_sub(y)
                    } else {
                        x.saturating_add(y)
                    };
                    res |= ((v as u8) as u32) << (i * 8);
                }
                cpu.set_reg(rd, res);
                return Ok(());
            }
            // UADD8 / USUB8
            (0x05, 4 | 7) => {
                let sub = op2 == 7;
                let (mut res, mut ge) = (0u32, 0u32);
                for i in 0..4 {
                    let x = ((a >> (i * 8)) & 0xff) as i32;
                    let y = ((b >> (i * 8)) & 0xff) as i32;
                    let sum = if sub { x - y } else { x + y };
                    if (sub && sum >= 0) || (!sub && sum >= 0x100) {
                        ge |= 1 << i;
                    }
                    res |= ((sum as u8) as u32) << (i * 8);
                }
                set_ge(cpu, ge);
                cpu.set_reg(rd, res);
                return Ok(());
            }
            // UQADD8 / UQSUB8 (unsigned saturating)
            (0x06, 4 | 7) => {
                let sub = op2 == 7;
                let mut res = 0u32;
                for i in 0..4 {
                    let x = (a >> (i * 8)) as u8;
                    let y = (b >> (i * 8)) as u8;
                    let v = if sub {
                        x.saturating_sub(y)
                    } else {
                        x.saturating_add(y)
                    };
                    res |= u32::from(v) << (i * 8);
                }
                cpu.set_reg(rd, res);
                return Ok(());
            }
            // SADD16 / SSUB16
            (0x01, 0 | 3) => {
                let sub = op2 == 3;
                let (mut res, mut ge) = (0u32, 0u32);
                for i in 0..2 {
                    let x = ((a >> (i * 16)) as i16) as i32;
                    let y = ((b >> (i * 16)) as i16) as i32;
                    let sum = if sub { x - y } else { x + y };
                    if sum >= 0 {
                        ge |= 0x3 << (i * 2);
                    }
                    res |= ((sum as u16) as u32) << (i * 16);
                }
                set_ge(cpu, ge);
                cpu.set_reg(rd, res);
                return Ok(());
            }
            // UADD16 / USUB16
            (0x05, 0 | 3) => {
                let sub = op2 == 3;
                let (mut res, mut ge) = (0u32, 0u32);
                for i in 0..2 {
                    let x = ((a >> (i * 16)) & 0xffff) as i32;
                    let y = ((b >> (i * 16)) & 0xffff) as i32;
                    let sum = if sub { x - y } else { x + y };
                    if (sub && sum >= 0) || (!sub && sum >= 0x1_0000) {
                        ge |= 0x3 << (i * 2);
                    }
                    res |= ((sum as u16) as u32) << (i * 16);
                }
                set_ge(cpu, ge);
                cpu.set_reg(rd, res);
                return Ok(());
            }
            // UQADD16 / UQSUB16
            (0x06, 0 | 3) => {
                let sub = op2 == 3;
                let mut res = 0u32;
                for i in 0..2 {
                    let x = (a >> (i * 16)) as u16;
                    let y = (b >> (i * 16)) as u16;
                    let v = if sub {
                        x.saturating_sub(y)
                    } else {
                        x.saturating_add(y)
                    };
                    res |= u32::from(v) << (i * 16);
                }
                cpu.set_reg(rd, res);
                return Ok(());
            }
            _ => {}
        }
    }

    // Extend / Pack / Byte reverse (op1 in 0x08..=0x0f)
    if (0x08..=0x0f).contains(&op1) {
        let rm_val = cpu.reg(rm);
        let rotated = rm_val.rotate_right(rot);
        let rn_val = if rn == 15 { 0 } else { cpu.reg(rn) };

        match (op1, op2) {
            // PKHBT / PKHTB
            (0x08, 0 | 2 | 4 | 6) => {
                let shift = (instr >> 7) & 0x1f;
                let res = if (instr >> 6) & 1 == 0 {
                    (cpu.reg(rn) & 0xffff) | ((rm_val << shift) & 0xffff_0000)
                } else {
                    let s = if shift == 0 { 32 } else { shift };
                    let shifted = if s == 32 {
                        ((rm_val as i32) >> 31) as u32
                    } else {
                        ((rm_val as i32) >> s) as u32
                    };
                    (cpu.reg(rn) & 0xffff_0000) | (shifted & 0xffff)
                };
                cpu.set_reg(rd, res);
                return Ok(());
            }
            // SXTAB / SXTB
            (0x0a, 3) => {
                let ext = (rotated as i8) as i32 as u32;
                cpu.set_reg(rd, rn_val.wrapping_add(ext));
                return Ok(());
            }
            // SXTAH / SXTH
            (0x0b, 3) => {
                let ext = (rotated as i16) as i32 as u32;
                cpu.set_reg(rd, rn_val.wrapping_add(ext));
                return Ok(());
            }
            // UXTAB / UXTB
            (0x0e, 3) => {
                let ext = rotated & 0xff;
                cpu.set_reg(rd, rn_val.wrapping_add(ext));
                return Ok(());
            }
            // UXTAH / UXTH
            (0x0f, 3) => {
                let ext = rotated & 0xffff;
                cpu.set_reg(rd, rn_val.wrapping_add(ext));
                return Ok(());
            }
            // REV
            (0x0b, 1) => {
                cpu.set_reg(rd, rm_val.swap_bytes());
                return Ok(());
            }
            // REV16
            (0x0b, 5) => {
                cpu.set_reg(rd, rev16(rm_val));
                return Ok(());
            }
            // RBIT (ARMv7-A)
            (0x0f, 1) if cpu.cp15.is_v7() => {
                cpu.set_reg(rd, rm_val.reverse_bits());
                return Ok(());
            }
            // REVSH
            (0x0f, 5) => {
                cpu.set_reg(rd, revsh(rm_val));
                return Ok(());
            }
            // SEL
            (0x08, 5) => {
                let ge = (cpu.cpsr >> 16) & 0xf;
                let mut res = 0u32;
                let a = cpu.reg(rn);
                for i in 0..4 {
                    let byte = if ge & (1 << i) != 0 {
                        (a >> (i * 8)) & 0xff
                    } else {
                        (rm_val >> (i * 8)) & 0xff
                    };
                    res |= byte << (i * 8);
                }
                cpu.set_reg(rd, res);
                return Ok(());
            }
            _ => {}
        }
    }

    // SSAT / USAT (op1 in {0x0a, 0x0b, 0x0e, 0x0f} with op2 bit 0 == 0)
    if (op1 & 0x1a) == 0x0a && (op2 & 1) == 0 {
        let unsigned = (op1 & 4) != 0;
        let sat_imm = (instr >> 16) & 0x1f;
        let sh = (instr >> 6) & 1 != 0;
        let shift = (instr >> 7) & 0x1f;
        let raw = cpu.reg(rm) as i32;
        let val = if sh {
            i64::from(if shift == 0 { raw >> 31 } else { raw >> shift })
        } else {
            // Shift is 32-bit (ARMv6/v7 Shift(R[n], SRType_LSL, shift_n, ...));
            // bits shifted past bit 31 are discarded before saturating.
            i64::from(raw.wrapping_shl(shift))
        };
        let res = if unsigned {
            let max = (1i64 << sat_imm) - 1;
            if val > max {
                cpu.cpsr |= CPSR_Q;
                max as u32
            } else if val < 0 {
                cpu.cpsr |= CPSR_Q;
                0
            } else {
                val as u32
            }
        } else {
            let max = (1i64 << sat_imm) - 1;
            let min = -(1i64 << sat_imm);
            if val > max {
                cpu.cpsr |= CPSR_Q;
                max as u32
            } else if val < min {
                cpu.cpsr |= CPSR_Q;
                min as u32
            } else {
                val as u32
            }
        };
        cpu.set_reg(rd, res);
        return Ok(());
    }

    // ARMv7-A SDIV (op1=0x11) / UDIV (op1=0x13), bits[15:12] == 0xf, bits[7:4] == 0x1
    if cpu.cp15.is_v7() && (op1 == 0x11 || op1 == 0x13) && rd == 0xf && op2 == 0 {
        let dest = rn;
        let divisor_reg = ((instr >> 8) & 0xf) as usize;
        let dividend = cpu.reg(rm);
        let divisor = cpu.reg(divisor_reg);
        let res = if divisor == 0 {
            0
        } else if op1 == 0x11 {
            let a = dividend as i32;
            let b = divisor as i32;
            if a == i32::MIN && b == -1 {
                i32::MIN as u32
            } else {
                (a / b) as u32
            }
        } else {
            dividend / divisor
        };
        cpu.set_reg(dest, res);
        return Ok(());
    }

    // ARMv7-A Bitfield instructions: SBFX (0x1a|0x1b, op2=2|6), UBFX (0x1e|0x1f, op2=2|6), BFI/BFC (0x1c|0x1d, op2=0|4)
    if cpu.cp15.is_v7() {
        let lsb = (instr >> 7) & 0x1f;
        if (op1 == 0x1a || op1 == 0x1b || op1 == 0x1e || op1 == 0x1f) && (op2 & 3) == 2 {
            let width_m1 = (instr >> 16) & 0x1f;
            let width = width_m1 + 1;
            let src = cpu.reg(rm);
            let shifted = src >> lsb;
            let res = if op1 >= 0x1e {
                // UBFX
                let mask = if width >= 32 {
                    u32::MAX
                } else {
                    (1u32 << width) - 1
                };
                shifted & mask
            } else {
                // SBFX
                let shift_l = 32u32.saturating_sub(width);
                (((shifted << shift_l) as i32) >> shift_l) as u32
            };
            cpu.set_reg(rd, res);
            return Ok(());
        }
        if (op1 == 0x1c || op1 == 0x1d) && (op2 & 3) == 0 {
            let msb = (instr >> 16) & 0x1f;
            if msb >= lsb {
                let width = msb - lsb + 1;
                let mask = if width >= 32 {
                    u32::MAX
                } else {
                    (1u32 << width) - 1
                };
                let src = if rm == 15 { 0 } else { cpu.reg(rm) }; // BFC when Rn(rm)=15
                let dst = cpu.reg(rd);
                let res = (dst & !(mask << lsb)) | ((src & mask) << lsb);
                cpu.set_reg(rd, res);
                return Ok(());
            }
        }
    }

    // Architecturally undefined space (0x07f0_00f0, e.g. Linux BUG() / UDF)
    if (instr & 0x0ff0_00f0) == 0x07f0_00f0 {
        cpu.take_exception(Exception::Undef);
        return Ok(());
    }

    Err(crate::unimplemented_trap!("ARM media {instr:#010x}"))
}

pub(crate) fn exec_coproc_or_svc(
    cpu: &mut Cpu,
    env: &mut impl Env,
    instr: u32,
) -> Result<(), Stop> {
    // SVC (SWI): bits[27:24] == 0b1111
    if (instr & 0x0f00_0000) == 0x0f00_0000 {
        cpu.take_exception(Exception::Svc);
        return Ok(());
    }

    let cp = (instr >> 8) & 0xf;
    if (cp == 10 || cp == 11) && cpu.cp15.is_v7() {
        return crate::vfp::exec(cpu, env, instr);
    }
    if cp == 14 && (instr & 0x0f00_0010) == 0x0e00_0010 && cpu.privileged() {
        let opc1 = ((instr >> 21) & 0x7) as u8;
        let is_read = (instr >> 20) & 1 != 0;
        let crn = ((instr >> 16) & 0xf) as u8;
        let rt = ((instr >> 12) & 0xf) as usize;
        let opc2 = ((instr >> 5) & 0x7) as u8;
        let crm = (instr & 0xf) as u8;
        // CP14 DBGDIDR (c0, 0, c0, 0): report Version=0 (no HW breakpoints) so Linux
        // hw_breakpoint_slots() disables cleanly without taking an Undef oops.
        if is_read && (crn, opc1, crm, opc2) == (0, 0, 0, 0) {
            if rt != 15 {
                cpu.set_reg(rt, 0);
            }
            return Ok(());
        }
    }
    if cp != 15 {
        // Non-CP15 coprocessors (e.g. VFP p10/p11) -> Undef exception (Linux probes/emulates cleanly).
        return Err(Stop::Undefined);
    }

    // MRRC / MCRR p15 (64-bit coprocessor transfer, ARMv7 Generic Timer):
    // bits[27:21] == 0b1100010 (0x0c40_0000 MCRR / 0x0c50_0000 MRRC)
    if (instr & 0x0fe0_0000) == 0x0c40_0000 && cpu.cp15.is_v7() {
        let is_read = (instr >> 20) & 1 != 0;
        let rt2 = ((instr >> 16) & 0xf) as usize;
        let rt = ((instr >> 12) & 0xf) as usize;
        let opc1 = ((instr >> 4) & 0xf) as u8;
        let crm = (instr & 0xf) as u8;
        // User-mode read of CNTVCT (opc1=1, crm=14) allowed when enabled; kernel always allowed.
        if !cpu.privileged() && !(is_read && crm == 14 && (opc1 == 0 || opc1 == 1)) {
            return Err(Stop::Undefined);
        }
        if is_read {
            let val = cpu.cp15.read64(env, opc1, crm);
            cpu.set_reg(rt, val as u32);
            cpu.set_reg(rt2, (val >> 32) as u32);
        } else {
            let val = (u64::from(cpu.reg(rt2)) << 32) | u64::from(cpu.reg(rt));
            cpu.cp15.write64(env, opc1, crm, val);
        }
        return Ok(());
    }

    // MRC / MCR p15: bits[27:24] == 0b1110 && bit4 == 1
    if (instr & 0x0f00_0010) == 0x0e00_0010 {
        let opc1 = ((instr >> 21) & 0x7) as u8;
        let is_read = (instr >> 20) & 1 != 0;
        let crn = ((instr >> 16) & 0xf) as u8;
        let rt = ((instr >> 12) & 0xf) as usize;
        let opc2 = ((instr >> 5) & 0x7) as u8;
        let crm = (instr & 0xf) as u8;

        // ARMv6K allows EL0/User access to TPIDRURW (c13,0,c0,2), TPIDRURO read (c13,0,c0,3),
        // and barrier ops DSB/DMB/ISB (c7,0,c10,4/5 and c7,0,c5,4).
        let user_allowed = matches!(
            (is_read, crn, opc1, crm, opc2),
            (_, 13, 0, 0, 2) | (true, 13, 0, 0, 3) | (false, 7, 0, 10, 4 | 5) | (false, 7, 0, 5, 4)
        );
        if !cpu.privileged() && !user_allowed {
            return Err(Stop::Undefined);
        }

        if is_read {
            let val = cpu.cp15.read(env, crn, opc1, crm, opc2);
            if rt == 15 {
                // MRC with Rt=PC sets CPSR N,Z,C,V from top 4 bits.
                let flags = val & (CPSR_N | CPSR_Z | CPSR_C | CPSR_V);
                cpu.cpsr = (cpu.cpsr & !(CPSR_N | CPSR_Z | CPSR_C | CPSR_V)) | flags;
            } else {
                cpu.set_reg(rt, val);
            }
        } else {
            let val = cpu.reg(rt);
            cpu.context_changed = true;
            match cpu.cp15.write(env, crn, opc1, crm, opc2, val) {
                Cp15Effect::None => {}
                Cp15Effect::FlushTlb => cpu.tlb.flush(),
                Cp15Effect::WaitForInterrupt => cpu.halted = true,
            }
        }
        return Ok(());
    }

    Err(crate::unimplemented_trap!("ARM cp15 {instr:#010x}").into())
}
