//! ARM instructions with their operands worked out, and a cache of them.

use crate::arm;
use crate::cp15::ArmArch;

/// How to run a decoded instruction. The common ones have their operands in
/// [`Decoded`]; the others take them from the instruction word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Data processing, by its second operand.
    DataImm,
    DataReg,
    DataShift,
    DataShiftReg,
    /// Word and byte transfers, by their offset.
    LoadImm,
    LoadReg,
    StoreImm,
    StoreReg,
    Branch,
    BranchLink,
    /// The end of what may be a delay loop.
    Countdown,
    ExtraLoadStore,
    MulOrSync,
    Misc,
    MiscImm,
    Media,
    LdmStm,
    CoprocOrSvc,
    Unconditional,
    /// The processor does not have it.
    Undefined,
}

/// Data processing: the opcode in the low bits, and these.
pub(crate) const OPCODE: u8 = 0xf;
pub(crate) const SET_FLAGS: u8 = 1 << 4;
/// The immediate was rotated, so its top bit is the shifter's carry.
pub(crate) const ROTATED: u8 = 1 << 5;

/// Transfers.
pub(crate) const PRE_INDEX: u8 = 1 << 0;
pub(crate) const WRITE_BACK: u8 = 1 << 1;
pub(crate) const BYTE: u8 = 1 << 2;
pub(crate) const AS_USER: u8 = 1 << 3;
/// The offset register is subtracted.
pub(crate) const DOWN: u8 = 1 << 4;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Decoded {
    /// Bit `n` is set if the instruction runs when CPSR\[31:28\] is `n`.
    pub conditions: u16,
    pub op: Op,
    pub flags: u8,
    pub rd: u8,
    pub rn: u8,
    pub rm: u8,
    /// Shift type in the top bits, then the amount or its register.
    pub shift: u8,
    /// The immediate operand, or what to add to a base or to the PC.
    pub imm: u32,
}

/// The flags each condition holds for, as [`Decoded::conditions`].
pub(crate) const fn conditions(cond: u32) -> u16 {
    const N: u16 = 0xff00;
    const Z: u16 = 0xf0f0;
    const C: u16 = 0xcccc;
    const V: u16 = 0xaaaa;
    let holds = match cond >> 1 & 7 {
        0 => Z,
        1 => C,
        2 => N,
        3 => V,
        4 => C & !Z,
        5 => !(N ^ V),
        6 => !Z & !(N ^ V),
        _ => return u16::MAX,
    };
    if cond & 1 == 0 { holds } else { !holds }
}

/// Whether ARMv5TE has the instruction.
const fn is_armv5(instr: u32) -> bool {
    if instr >> 28 == 0xf {
        // BLX and PLD
        return instr & 0xfe00_0000 == 0xfa00_0000 || instr & 0xfd70_f000 == 0xf550_f000;
    }
    match instr >> 25 & 7 {
        // Multiplications without UMAAL and MLS, and of the synchronisation
        // primitives only the swaps
        0 if instr & 0xf0 == 0x90 => matches!(instr >> 20 & 0x1f, 0..=3 | 8..=0xf | 0x10 | 0x14),
        // SMC
        0 => instr & 0x0ff0_00f0 != 0x0160_0070,
        // MOVW and MOVT
        1 => instr & 0x0fb0_0000 != 0x0300_0000,
        // Media
        3 => instr & 1 << 4 == 0,
        _ => true,
    }
}

impl Decoded {
    /// Decodes for `arch`. What ARMv7-A added is checked when it runs.
    fn for_arch(instr: u32, arch: ArmArch) -> Self {
        let mut decoded = Self::new(instr);
        if arch == ArmArch::Armv5 && !is_armv5(instr) {
            decoded.op = Op::Undefined;
        }
        decoded
    }

    pub fn new(instr: u32) -> Self {
        let cond = instr >> 28;
        let bit = |n: u32| instr >> n & 1 != 0;
        let flag = |n: u32, flag: u8| if bit(n) { flag } else { 0 };
        let mut decoded = Self {
            conditions: conditions(cond),
            op: Op::Unconditional,
            flags: 0,
            rd: (instr >> 12 & 0xf) as u8,
            rn: (instr >> 16 & 0xf) as u8,
            rm: (instr & 0xf) as u8,
            shift: (instr >> 5 & 3) as u8 * 32 + (instr >> 7 & 0x1f) as u8,
            imm: 0,
        };
        if cond == 0xf {
            return decoded;
        }
        let data = (instr >> 21) as u8 & OPCODE | flag(20, SET_FLAGS);
        // The compare opcodes without S are other instructions.
        let compare_without_s = instr & 0x0190_0000 == 0x0100_0000;
        match instr >> 25 & 7 {
            0 if bit(4) && bit(7) => {
                decoded.op = match instr >> 4 & 0xf {
                    0x9 => Op::MulOrSync,
                    _ => Op::ExtraLoadStore,
                };
            }
            0 if compare_without_s => decoded.op = Op::Misc,
            0 => {
                decoded.flags = data;
                decoded.op = if bit(4) {
                    decoded.shift = (instr >> 5 & 3) as u8 * 32 + (instr >> 8 & 0xf) as u8;
                    Op::DataShiftReg
                } else if decoded.shift == 0 {
                    Op::DataReg
                } else {
                    Op::DataShift
                };
            }
            1 if compare_without_s => decoded.op = Op::MiscImm,
            1 => {
                let rotation = (instr >> 8 & 0xf) * 2;
                decoded.op = Op::DataImm;
                decoded.flags = data | if rotation != 0 { ROTATED } else { 0 };
                decoded.imm = (instr & 0xff).rotate_right(rotation);
            }
            3 if bit(4) => decoded.op = Op::Media,
            by_register @ (2 | 3) => {
                let post = !bit(24);
                decoded.flags = flag(24, PRE_INDEX)
                    | flag(22, BYTE)
                    | if post || bit(21) { WRITE_BACK } else { 0 }
                    | if post && bit(21) { AS_USER } else { 0 }
                    | if bit(23) { 0 } else { DOWN };
                let offset = instr & 0xfff;
                decoded.imm = if bit(23) {
                    offset
                } else {
                    offset.wrapping_neg()
                };
                decoded.op = match (by_register, bit(20)) {
                    (2, true) => Op::LoadImm,
                    (2, false) => Op::StoreImm,
                    (_, true) => Op::LoadReg,
                    (_, false) => Op::StoreReg,
                };
            }
            4 => decoded.op = Op::LdmStm,
            5 => {
                // From the instruction itself, not from the PC it reads.
                let offset = ((instr << 8) as i32 >> 6) as u32;
                decoded.imm = offset.wrapping_add(8);
                decoded.op = match instr {
                    arm::BHI_BACK_ONE | arm::BNE_BACK_ONE => Op::Countdown,
                    _ if bit(24) => Op::BranchLink,
                    _ => Op::Branch,
                };
            }
            _ => decoded.op = Op::CoprocOrSvc,
        }
        decoded
    }
}

#[cfg(not(kani))]
const LEN: usize = 8192;
#[cfg(kani)]
const LEN: usize = 1;

/// Decoded instructions by address. An entry holds for the instruction word
/// it came from, which is compared on every use, so it never goes stale. A
/// cache belongs to one processor, whose architecture does not change.
#[derive(Default)]
pub(crate) struct DecodeCache(Vec<(u32, Decoded)>);

impl DecodeCache {
    pub fn new() -> Self {
        Self(vec![(0, Decoded::new(0)); LEN])
    }

    #[inline]
    pub fn get(&mut self, pc: u32, instr: u32, arch: ArmArch) -> &Decoded {
        let entry = &mut self.0[(pc >> 2) as usize % LEN];
        if entry.0 != instr {
            *entry = (instr, Decoded::for_arch(instr, arch));
        }
        &entry.1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_instruction_is_decoded_again() {
        let mut cache = DecodeCache::new();
        assert_eq!(cache.get(0x100, 0xe3a0_0001, ArmArch::Armv6).imm, 1); // mov r0, #1
        assert_eq!(cache.get(0x100, 0xe3a0_0002, ArmArch::Armv6).imm, 2); // mov r0, #2
    }

    #[test]
    fn armv5_lacks_what_came_later() {
        let lacks = [
            0xe191_0f9f, // ldrex r0, [r1]
            0xe181_2f90, // strex r2, r0, [r1]
            0xe6bf_0f31, // rev r0, r1
            0xe6ef_0071, // uxtb r0, r1
            0xe30f_0fff, // movw r0, #0xffff
            0xe041_0392, // umaal r0, r1, r2, r3
            0xf10c_0080, // cpsid i
            0xf57f_f05f, // dmb sy
            0xf57f_f01f, // clrex
            0xe160_0070, // smc #0
        ];
        let has = [
            0xe101_0092, // swp r0, r2, [r1]
            0xe000_0291, // mul r0, r1, r2
            0xe081_0392, // umull r0, r1, r2, r3
            0xe16f_0f11, // clz r0, r1
            0xe12f_ff31, // blx r1
            0xfa00_0000, // blx label
            0xf5d1_f000, // pld [r1]
            0xe1c1_00d0, // ldrd r0, r1, [r1]
            0xe321_f0d3, // msr cpsr_c, #0xd3
            0xe100_0281, // smlabb r0, r1, r2, r0
            0xe791_0002, // ldr r0, [r1, r2]
            0xee07_0f90, // mcr p15, 0, r0, c7, c0, 4
            0xe120_0070, // bkpt #0
        ];
        let undefined = |instr, arch| Decoded::for_arch(instr, arch).op == Op::Undefined;
        for instr in lacks {
            assert!(undefined(instr, ArmArch::Armv5), "{instr:#010x}");
            assert!(!undefined(instr, ArmArch::Armv6), "{instr:#010x}");
        }
        for instr in has {
            assert!(!undefined(instr, ArmArch::Armv5), "{instr:#010x}");
        }
    }
}
