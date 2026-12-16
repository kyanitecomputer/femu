//! ARMv6 32-bit instruction decoder and executor.

use femu_bus::Width;

use crate::cp15::Cp15Effect;
use crate::cpu::{CPSR_C, CPSR_E, CPSR_MODE_MASK, CPSR_N, CPSR_Q, CPSR_V, CPSR_Z, Cpu, Exception};
use crate::{Env, Trap};

fn add_with_carry(a: u32, b: u32, carry_in: bool) -> (u32, bool, bool) {
    let c = u64::from(carry_in);
    let unsigned = u64::from(a) + u64::from(b) + c;
    let res = unsigned as u32;
    let carry = unsigned > 0xffff_ffff;
    let signed = (a as i32 as i64) + (b as i32 as i64) + (carry_in as i64);
    let overflow = signed != (res as i32 as i64);
    (res, carry, overflow)
}

fn shift_imm(val: u32, shift_type: u32, amount: u32, c_in: bool) -> (u32, bool) {
    match shift_type & 3 {
        // LSL
        0 => {
            if amount == 0 {
                (val, c_in)
            } else {
                (val << amount, (val >> (32 - amount)) & 1 != 0)
            }
        }
        // LSR
        1 => {
            if amount == 0 {
                (0, (val >> 31) != 0)
            } else {
                (val >> amount, (val >> (amount - 1)) & 1 != 0)
            }
        }
        // ASR
        2 => {
            if amount == 0 {
                let sign = (val >> 31) != 0;
                (if sign { u32::MAX } else { 0 }, sign)
            } else {
                (
                    ((val as i32) >> amount) as u32,
                    (val >> (amount - 1)) & 1 != 0,
                )
            }
        }
        // ROR / RRX
        3 => {
            if amount == 0 {
                // RRX
                ((u32::from(c_in) << 31) | (val >> 1), (val & 1) != 0)
            } else {
                (val.rotate_right(amount), (val >> (amount - 1)) & 1 != 0)
            }
        }
        _ => unreachable!(),
    }
}

fn shift_reg(val: u32, shift_type: u32, amount: u32, c_in: bool) -> (u32, bool) {
    let s = amount & 0xff;
    if s == 0 {
        return (val, c_in);
    }
    match shift_type & 3 {
        // LSL
        0 => {
            if s < 32 {
                (val << s, (val >> (32 - s)) & 1 != 0)
            } else if s == 32 {
                (0, (val & 1) != 0)
            } else {
                (0, false)
            }
        }
        // LSR
        1 => {
            if s < 32 {
                (val >> s, (val >> (s - 1)) & 1 != 0)
            } else if s == 32 {
                (0, (val >> 31) != 0)
            } else {
                (0, false)
            }
        }
        // ASR
        2 => {
            if s < 32 {
                (((val as i32) >> s) as u32, (val >> (s - 1)) & 1 != 0)
            } else {
                let sign = (val >> 31) != 0;
                (if sign { u32::MAX } else { 0 }, sign)
            }
        }
        // ROR
        3 => {
            let r = s & 31;
            if r == 0 {
                (val, (val >> 31) != 0)
            } else {
                (val.rotate_right(r), (val >> (r - 1)) & 1 != 0)
            }
        }
        _ => unreachable!(),
    }
}

pub fn exec(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Trap> {
    let cond = instr >> 28;
    if cond == 0xf {
        return exec_unconditional(cpu, env, instr);
    }
    if !cpu.cond_passed(cond) {
        return Ok(());
    }

    let op1 = (instr >> 25) & 0x7;
    match op1 {
        0 => exec_group0(cpu, env, instr),
        1 => exec_group1(cpu, instr),
        2 | 3 => {
            if op1 == 3 && (instr & (1 << 4)) != 0 {
                exec_media(cpu, instr)
            } else {
                exec_load_store(cpu, env, instr)
            }
        }
        4 => exec_ldm_stm(cpu, env, instr),
        5 => exec_branch(cpu, instr),
        6 | 7 => exec_coproc_or_svc(cpu, env, instr),
        _ => unreachable!(),
    }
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
    // PLD / PLI / DMB / DSB / ISB / CLREX
    if (instr & 0xfd70_f000) == 0xf550_f000 {
        // PLD (cache preload) -> NOP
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
    Err(Trap::Unimplemented(format!("ARM uncond {instr:#010x}")))
}

fn exec_group0(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Trap> {
    let bits74 = (instr >> 4) & 0xf;
    let bit4 = instr & (1 << 4) != 0;
    let bit7 = instr & (1 << 7) != 0;

    // Multiply / Sync / Extra load-store: bit7=1, bit4=1
    if bit4 && bit7 {
        if bits74 == 0x9 {
            return exec_mul_or_sync(cpu, env, instr);
        }
        return exec_extra_load_store(cpu, env, instr);
    }

    // Misc instructions: bits[24:23] == 2 && bit20 == 0
    if (instr & 0x0190_0000) == 0x0100_0000 {
        return exec_misc(cpu, instr);
    }

    // Data processing (register or register-shifted register)
    exec_data_proc(cpu, instr, false)
}

fn exec_group1(cpu: &mut Cpu, instr: u32) -> Result<(), Trap> {
    // Undefined / MSR immediate / hints: bits[24:23] == 2 && bit20 == 0
    if (instr & 0x0190_0000) == 0x0100_0000 {
        if (instr & 0x0fb0_0000) == 0x0320_0000 {
            // Hint instructions when mask == 0 (NOP, YIELD, WFE, WFI, SEV)
            let mask = (instr >> 16) & 0xf;
            let r = (instr >> 22) & 1;
            if r == 0 && mask == 0 {
                let hint = instr & 0xff;
                if hint == 3 {
                    // WFI
                    cpu.halted = true;
                }
                return Ok(());
            }
            // MSR immediate
            let imm8 = instr & 0xff;
            let rot = ((instr >> 8) & 0xf) * 2;
            let val = imm8.rotate_right(rot);
            write_psr(cpu, r != 0, mask, val);
            return Ok(());
        }
        // MOVW / MOVT (ARMv6T2, unlikely on ARM1176, undef)
        cpu.take_exception(Exception::Undef);
        return Ok(());
    }
    exec_data_proc(cpu, instr, true)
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
                Err(Trap::Unimplemented(format!("ARM misc op2=1 {instr:#010x}")))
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
                Err(Trap::Unimplemented(format!("ARM misc op2=3 {instr:#010x}")))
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
        7 => {
            // BKPT -> PrefetchAbort
            cpu.take_exception(Exception::PrefetchAbort);
            Ok(())
        }
        8 | 10 | 12 | 14 => {
            // Signed halfword multiply (SMLAxy, SMLAWy, SMULWy, SMLALxy, SMULxy)
            exec_signed_halfword_mul(cpu, instr)
        }
        _ => Err(Trap::Unimplemented(format!("ARM misc {instr:#010x}"))),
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

fn exec_data_proc(cpu: &mut Cpu, instr: u32, imm_form: bool) -> Result<(), Trap> {
    let opcode = (instr >> 21) & 0xf;
    let s = (instr >> 20) & 1 != 0;
    let rn_idx = ((instr >> 16) & 0xf) as usize;
    let rd_idx = ((instr >> 12) & 0xf) as usize;
    let c_in = (cpu.cpsr & CPSR_C) != 0;

    let (op2, shifter_c, reg_shift) = if imm_form {
        let imm8 = instr & 0xff;
        let rot = ((instr >> 8) & 0xf) * 2;
        if rot == 0 {
            (imm8, c_in, false)
        } else {
            let val = imm8.rotate_right(rot);
            (val, (val >> 31) != 0, false)
        }
    } else {
        let rm_idx = (instr & 0xf) as usize;
        let shift_type = (instr >> 5) & 3;
        if (instr & (1 << 4)) != 0 {
            let rs_idx = ((instr >> 8) & 0xf) as usize;
            let rm = if rm_idx == 15 {
                cpu.r[15].wrapping_add(12)
            } else {
                cpu.r[rm_idx]
            };
            let rs = cpu.reg(rs_idx);
            let (v, c) = shift_reg(rm, shift_type, rs, c_in);
            (v, c, true)
        } else {
            let rm = cpu.reg(rm_idx);
            let amount = (instr >> 7) & 0x1f;
            let (v, c) = shift_imm(rm, shift_type, amount, c_in);
            (v, c, false)
        }
    };

    let rn = if rn_idx == 15 && reg_shift {
        cpu.r[15].wrapping_add(12)
    } else {
        cpu.reg(rn_idx)
    };

    let (res, write_rd, arith) = match opcode {
        0x0 => (rn & op2, true, None), // AND
        0x1 => (rn ^ op2, true, None), // EOR
        0x2 => {
            let (r, c, v) = add_with_carry(rn, !op2, true);
            (r, true, Some((c, v)))
        } // SUB
        0x3 => {
            let (r, c, v) = add_with_carry(!rn, op2, true);
            (r, true, Some((c, v)))
        } // RSB
        0x4 => {
            let (r, c, v) = add_with_carry(rn, op2, false);
            (r, true, Some((c, v)))
        } // ADD
        0x5 => {
            let (r, c, v) = add_with_carry(rn, op2, c_in);
            (r, true, Some((c, v)))
        } // ADC
        0x6 => {
            let (r, c, v) = add_with_carry(rn, !op2, c_in);
            (r, true, Some((c, v)))
        } // SBC
        0x7 => {
            let (r, c, v) = add_with_carry(!rn, op2, c_in);
            (r, true, Some((c, v)))
        } // RSC
        0x8 => (rn & op2, false, None), // TST
        0x9 => (rn ^ op2, false, None), // TEQ
        0xa => {
            let (r, c, v) = add_with_carry(rn, !op2, true);
            (r, false, Some((c, v)))
        } // CMP
        0xb => {
            let (r, c, v) = add_with_carry(rn, op2, false);
            (r, false, Some((c, v)))
        } // CMN
        0xc => (rn | op2, true, None), // ORR
        0xd => (op2, true, None),      // MOV
        0xe => (rn & !op2, true, None), // BIC
        0xf => (!op2, true, None),     // MVN
        _ => unreachable!(),
    };

    if write_rd {
        if rd_idx == 15 && s {
            // Exception return: CPSR = SPSR, PC = res
            let spsr = cpu.spsr();
            cpu.write_cpsr(spsr);
            cpu.set_reg(15, res);
            return Ok(());
        }
        cpu.set_reg(rd_idx, res);
    }

    if s {
        match arith {
            Some((c, v)) => cpu.set_nzcv(res, c, v),
            None => cpu.set_nzc(res, shifter_c),
        }
    }
    Ok(())
}

fn exec_mul_or_sync(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Trap> {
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
                let old = match cpu.read_mem(env, addr, width, false) {
                    Ok(v) => v,
                    Err(f) => {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                };
                if let Err(f) = cpu.write_mem(env, addr, width, cpu.reg(rm), false) {
                    cpu.data_abort(f);
                    return Ok(());
                }
                cpu.set_reg(rd, old);
                Ok(())
            }
            // STREX
            0x18 => {
                if cpu.exclusive_monitor_ok(env, addr) {
                    if let Err(f) = cpu.write_mem(env, addr, Width::B4, cpu.reg(rm), false) {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREX
            0x19 => {
                match cpu.read_mem(env, addr, Width::B4, false) {
                    Ok(v) => {
                        cpu.exclusive_addr = Some(addr);
                        cpu.set_reg(rd, v);
                    }
                    Err(f) => cpu.data_abort(f),
                }
                Ok(())
            }
            // STREXD (ARMv6K)
            0x1a => {
                if cpu.exclusive_monitor_ok(env, addr) {
                    if let Err(f) = cpu.write_mem(env, addr, Width::B4, cpu.reg(rm), false) {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                    if let Err(f) =
                        cpu.write_mem(env, addr.wrapping_add(4), Width::B4, cpu.reg(rm + 1), false)
                    {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREXD (ARMv6K)
            0x1b => {
                let lo = match cpu.read_mem(env, addr, Width::B4, false) {
                    Ok(v) => v,
                    Err(f) => {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                };
                let hi = match cpu.read_mem(env, addr.wrapping_add(4), Width::B4, false) {
                    Ok(v) => v,
                    Err(f) => {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                };
                cpu.exclusive_addr = Some(addr);
                cpu.set_reg(rd, lo);
                cpu.set_reg(rd + 1, hi);
                Ok(())
            }
            // STREXB (ARMv6K)
            0x1c => {
                if cpu.exclusive_monitor_ok(env, addr) {
                    if let Err(f) = cpu.write_mem(env, addr, Width::B1, cpu.reg(rm) & 0xff, false) {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREXB (ARMv6K)
            0x1d => {
                match cpu.read_mem(env, addr, Width::B1, false) {
                    Ok(v) => {
                        cpu.exclusive_addr = Some(addr);
                        cpu.set_reg(rd, v & 0xff);
                    }
                    Err(f) => cpu.data_abort(f),
                }
                Ok(())
            }
            // STREXH (ARMv6K)
            0x1e => {
                if cpu.exclusive_monitor_ok(env, addr) {
                    if let Err(f) = cpu.write_mem(env, addr, Width::B2, cpu.reg(rm) & 0xffff, false)
                    {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                    cpu.exclusive_addr = None;
                    cpu.set_reg(rd, 0);
                } else {
                    cpu.set_reg(rd, 1);
                }
                Ok(())
            }
            // LDREXH (ARMv6K)
            0x1f => {
                match cpu.read_mem(env, addr, Width::B2, false) {
                    Ok(v) => {
                        cpu.exclusive_addr = Some(addr);
                        cpu.set_reg(rd, v & 0xffff);
                    }
                    Err(f) => cpu.data_abort(f),
                }
                Ok(())
            }
            _ => Err(Trap::Unimplemented(format!("ARM sync {instr:#010x}"))),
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
        2 => {
            // UMAAL (s == 0)
            let res = u64::from(cpu.reg(rm)) * u64::from(cpu.reg(rs))
                + u64::from(cpu.reg(rn))
                + u64::from(cpu.reg(rd));
            cpu.set_reg(rn, res as u32);
            cpu.set_reg(rd, (res >> 32) as u32);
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
        _ => return Err(Trap::Unimplemented(format!("ARM mul {instr:#010x}"))),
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

fn exec_extra_load_store(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Trap> {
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
            if let Err(f) = cpu.write_mem(env, addr, Width::B2, cpu.reg(rd_idx) & 0xffff, false) {
                cpu.data_abort(f);
                return Ok(());
            }
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
        }
        // LDRD
        (false, 2) => {
            let lo = match cpu.read_mem(env, addr, Width::B4, false) {
                Ok(v) => v,
                Err(f) => {
                    cpu.data_abort(f);
                    return Ok(());
                }
            };
            let hi = match cpu.read_mem(env, addr.wrapping_add(4), Width::B4, false) {
                Ok(v) => v,
                Err(f) => {
                    cpu.data_abort(f);
                    return Ok(());
                }
            };
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, lo);
            cpu.set_reg(rd_idx + 1, hi);
        }
        // STRD
        (false, 3) => {
            if let Err(f) = cpu.write_mem(env, addr, Width::B4, cpu.reg(rd_idx), false) {
                cpu.data_abort(f);
                return Ok(());
            }
            if let Err(f) = cpu.write_mem(
                env,
                addr.wrapping_add(4),
                Width::B4,
                cpu.reg(rd_idx + 1),
                false,
            ) {
                cpu.data_abort(f);
                return Ok(());
            }
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
        }
        // LDRH
        (true, 1) => {
            let val = match cpu.read_mem(env, addr, Width::B2, false) {
                Ok(v) => v & 0xffff,
                Err(f) => {
                    cpu.data_abort(f);
                    return Ok(());
                }
            };
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, val);
        }
        // LDRSB
        (true, 2) => {
            let val = match cpu.read_mem(env, addr, Width::B1, false) {
                Ok(v) => (v as i8) as i32 as u32,
                Err(f) => {
                    cpu.data_abort(f);
                    return Ok(());
                }
            };
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, val);
        }
        // LDRSH
        (true, 3) => {
            let val = match cpu.read_mem(env, addr, Width::B2, false) {
                Ok(v) => (v as i16) as i32 as u32,
                Err(f) => {
                    cpu.data_abort(f);
                    return Ok(());
                }
            };
            if writeback {
                cpu.set_reg(rn_idx, offset_addr);
            }
            cpu.set_reg(rd_idx, val);
        }
        _ => {
            return Err(Trap::Unimplemented(format!(
                "ARM extra ld/st {instr:#010x}"
            )));
        }
    }
    Ok(())
}

fn exec_load_store(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Trap> {
    let reg_offset = (instr >> 25) & 1 != 0;
    let p = (instr >> 24) & 1 != 0;
    let u = (instr >> 23) & 1 != 0;
    let b = (instr >> 22) & 1 != 0;
    let w = (instr >> 21) & 1 != 0;
    let l = (instr >> 20) & 1 != 0;
    let rn_idx = ((instr >> 16) & 0xf) as usize;
    let rd_idx = ((instr >> 12) & 0xf) as usize;

    let offset = if reg_offset {
        let rm = cpu.reg((instr & 0xf) as usize);
        let shift_type = (instr >> 5) & 3;
        let amount = (instr >> 7) & 0x1f;
        let c_in = (cpu.cpsr & CPSR_C) != 0;
        shift_imm(rm, shift_type, amount, c_in).0
    } else {
        instr & 0xfff
    };

    let base = cpu.reg(rn_idx);
    let offset_addr = if u {
        base.wrapping_add(offset)
    } else {
        base.wrapping_sub(offset)
    };
    let addr = if p { offset_addr } else { base };
    let force_user = !p && w;
    let writeback = !p || w;
    let width = if b { Width::B1 } else { Width::B4 };

    if l {
        let val = match cpu.read_mem(env, addr, width, force_user) {
            Ok(v) => v,
            Err(f) => {
                cpu.data_abort(f);
                return Ok(());
            }
        };
        if writeback {
            cpu.set_reg(rn_idx, offset_addr);
        }
        if rd_idx == 15 {
            cpu.branch_exchange(val);
        } else {
            cpu.set_reg(rd_idx, val);
        }
    } else {
        let val = if rd_idx == 15 {
            cpu.r[15].wrapping_add(12)
        } else {
            cpu.reg(rd_idx)
        };
        if let Err(f) = cpu.write_mem(env, addr, width, val, force_user) {
            cpu.data_abort(f);
            return Ok(());
        }
        if writeback {
            cpu.set_reg(rn_idx, offset_addr);
        }
    }
    Ok(())
}

fn exec_ldm_stm(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Trap> {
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
                match cpu.read_mem(env, addr, Width::B4, false) {
                    Ok(v) => *slot = v,
                    Err(f) => {
                        cpu.data_abort(f);
                        return Ok(());
                    }
                }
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
                if let Err(f) = cpu.write_mem(env, addr, Width::B4, val, false) {
                    cpu.data_abort(f);
                    return Ok(());
                }
                addr = addr.wrapping_add(4);
            }
        }
        if w {
            cpu.set_reg(rn_idx, final_base);
        }
    }
    Ok(())
}

fn exec_branch(cpu: &mut Cpu, instr: u32) -> Result<(), Trap> {
    let link = (instr >> 24) & 1 != 0;
    let imm24 = (((instr & 0x00ff_ffff) as i32) << 8) >> 6; // sign-extend * 4
    let target = cpu.reg(15).wrapping_add(imm24 as u32);
    if link {
        cpu.r[14] = cpu.r[15].wrapping_add(4);
    }
    cpu.set_reg(15, target);
    Ok(())
}

fn exec_media(cpu: &mut Cpu, instr: u32) -> Result<(), Trap> {
    let op1 = (instr >> 20) & 0x1f;
    let rn = ((instr >> 16) & 0xf) as usize;
    let rd = ((instr >> 12) & 0xf) as usize;
    let rot = ((instr >> 10) & 0x3) * 8;
    let op2 = (instr >> 5) & 0x7;
    let rm = (instr & 0xf) as usize;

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
                let lo = (rm_val as u16).swap_bytes();
                let hi = ((rm_val >> 16) as u16).swap_bytes();
                cpu.set_reg(rd, u32::from(lo) | (u32::from(hi) << 16));
                return Ok(());
            }
            // REVSH
            (0x0f, 5) => {
                let lo = (rm_val as u16).swap_bytes() as i16 as i32 as u32;
                cpu.set_reg(rd, lo);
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

    // SSAT / USAT (op1 in 0x0a..=0x0f with op2 bit 0 == 0)
    if ((op1 & 0x1c) == 0x0c || (op1 & 0x1e) == 0x0a || (op1 & 0x1e) == 0x0e)
        && (op2 & 1) == 0
        && (op1 & 0x1a) == 0x0a
    {
        let unsigned = (op1 & 4) != 0;
        let sat_imm = (instr >> 16) & 0x1f;
        let sh = (instr >> 6) & 1 != 0;
        let shift = (instr >> 7) & 0x1f;
        let raw = cpu.reg(rm) as i32;
        let val = if sh {
            if shift == 0 { raw >> 31 } else { raw >> shift }
        } else {
            raw.wrapping_shl(shift)
        };
        let res = if unsigned {
            let max = (1i64 << sat_imm) - 1;
            if i64::from(val) > max {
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
            if i64::from(val) > max {
                cpu.cpsr |= CPSR_Q;
                max as u32
            } else if i64::from(val) < min {
                cpu.cpsr |= CPSR_Q;
                min as u32
            } else {
                val as u32
            }
        };
        cpu.set_reg(rd, res);
        return Ok(());
    }

    // Architecturally undefined space (0x07f0_00f0, e.g. Linux BUG() / UDF)
    if (instr & 0x0ff0_00f0) == 0x07f0_00f0 {
        cpu.take_exception(Exception::Undef);
        return Ok(());
    }

    Err(Trap::Unimplemented(format!("ARM media {instr:#010x}")))
}

fn exec_coproc_or_svc(cpu: &mut Cpu, env: &mut impl Env, instr: u32) -> Result<(), Trap> {
    // SVC (SWI): bits[27:24] == 0b1111
    if (instr & 0x0f00_0000) == 0x0f00_0000 {
        cpu.take_exception(Exception::Svc);
        return Ok(());
    }

    let cp = (instr >> 8) & 0xf;
    if cp != 15 {
        // Non-CP15 coprocessors (e.g. VFP p10/p11) -> Undef exception (Linux probes/emulates cleanly).
        cpu.take_exception(Exception::Undef);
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
            cpu.take_exception(Exception::Undef);
            return Ok(());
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
            match cpu.cp15.write(env, crn, opc1, crm, opc2, val) {
                Cp15Effect::None => {}
                Cp15Effect::FlushTlb => cpu.tlb.flush(),
                Cp15Effect::WaitForInterrupt => cpu.halted = true,
            }
        }
        return Ok(());
    }

    Err(Trap::Unimplemented(format!("ARM cp15 {instr:#010x}")))
}
