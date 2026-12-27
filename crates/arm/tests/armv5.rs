//! What sets the ARM926EJ-S (ARMv5TE) apart from the ARM1176JZF-S.

use femu_arm::cp15::{SCTLR_M, SCTLR_R, SCTLR_S, SCTLR_U, SCTLR_XP};
use femu_arm::cpu::{CPSR_A, CPSR_E};
use femu_arm::{Cpu, Env, Mode};
use femu_bus::Width;

struct Ram(Vec<u8>);

impl Ram {
    fn new(code: &[u32]) -> Self {
        let mut ram = Self(vec![0; 0x20000]);
        for (i, &instr) in code.iter().enumerate() {
            ram.write_phys(CODE + 4 * i as u32, Width::B4, instr);
        }
        ram
    }
}

impl Env for Ram {
    fn read_phys(&mut self, addr: u32, width: Width) -> u32 {
        let bytes = &self.0[addr as usize..][..width.bytes() as usize];
        bytes.iter().rev().fold(0, |v, &b| v << 8 | u32::from(b))
    }

    fn write_phys(&mut self, addr: u32, width: Width, value: u32) {
        let bytes = &value.to_le_bytes()[..width.bytes() as usize];
        self.0[addr as usize..][..width.bytes() as usize].copy_from_slice(bytes);
    }

    fn fetch_phys(&mut self, addr: u32, width: Width) -> Option<u32> {
        Some(self.read_phys(addr, width))
    }
}

const CODE: u32 = 0x8000;

fn run(cpu: &mut Cpu, code: &[u32]) {
    let mut ram = Ram::new(code);
    cpu.r[15] = CODE;
    for _ in code {
        cpu.step(&mut ram).unwrap();
    }
}

#[test]
fn an_armv6_instruction_is_undefined() {
    let mut cpu = Cpu::reset_arm926();
    cpu.r[1] = 0x100;
    run(&mut cpu, &[0xe191_0f9f]); // ldrex r0, [r1]
    assert_eq!(cpu.mode(), Mode::Undef);
    assert_eq!((cpu.r[14], cpu.r[15]), (CODE + 4, 4));

    // It is skipped like any other if its condition fails.
    let mut cpu = Cpu::reset_arm926();
    run(&mut cpu, &[0x0191_0f9f]); // ldrexeq r0, [r1]
    assert_eq!(cpu.mode(), Mode::Svc);
}

#[test]
fn an_armv6_thumb_instruction_is_undefined() {
    for instr in [0xba00, 0xb200, 0xb662] {
        let mut cpu = Cpu::reset_arm926();
        cpu.branch_exchange(CODE | 1);
        cpu.step(&mut Ram::new(&[instr])).unwrap(); // rev, sxth, cpsie i
        assert_eq!(cpu.mode(), Mode::Undef, "{instr:#06x}");
    }
}

#[test]
fn only_cp15_waits_for_an_interrupt() {
    let mut cpu = Cpu::reset_arm926();
    run(&mut cpu, &[0xe320_f003]); // wfi, a move of nothing to the CPSR here
    assert!(!cpu.halted);
    run(&mut cpu, &[0xee07_0f90]); // mcr p15, 0, r0, c7, c0, 4
    assert!(cpu.halted);
}

#[test]
fn the_status_register_has_no_armv6_bits() {
    let mut cpu = Cpu::reset_arm926();
    cpu.r[0] = 0xffff_ffd3;
    run(&mut cpu, &[0xe12f_f000]); // msr cpsr_fsxc, r0
    assert_eq!(cpu.cpsr, 0xf800_00d3);
    assert_eq!(cpu.cpsr & (CPSR_A | CPSR_E), 0);
}

#[test]
fn the_control_register_keeps_its_fixed_bits() {
    let mut cpu = Cpu::reset_arm926();
    cpu.r[0] = !SCTLR_M;
    run(&mut cpu, &[0xee01_0f10]); // mcr p15, 0, r0, c1, c0, 0
    assert_eq!(cpu.cp15.sctlr, 0x0005_f3fe);
    assert_eq!(cpu.cp15.sctlr & (SCTLR_U | SCTLR_XP), 0);
}

#[test]
fn the_system_and_rom_bits_open_pages_without_access() {
    // A section with AP 0, and a client of its domain.
    let read = |bits: u32, privileged: bool| {
        let mut ram = Ram::new(&[]);
        ram.write_phys(0x4000, Width::B4, 0x0000_0012);
        let mut cpu = Cpu::reset_arm926();
        cpu.cp15.ttbr0 = 0x4000;
        cpu.cp15.dacr = 1;
        cpu.cp15.sctlr |= SCTLR_M | bits;
        cpu.read_mem(&mut ram, 0x100, Width::B4, !privileged)
            .map_err(|fault| {
                cpu.data_abort(fault);
                cpu.cp15.dfsr
            })
    };
    assert_eq!(read(0, true), Err(0x0d));
    assert_eq!(read(SCTLR_S, true), Ok(0));
    assert_eq!(read(SCTLR_S, false), Err(0x0d));
    assert_eq!(read(SCTLR_R, false), Ok(0));
}

#[test]
fn a_failed_write_is_not_marked() {
    let mut ram = Ram::new(&[]);
    let mut cpu = Cpu::reset_arm926();
    cpu.cp15.ttbr0 = 0x4000;
    cpu.cp15.sctlr |= SCTLR_M;
    let fault = cpu.write_mem(&mut ram, 0x100, Width::B4, 1, false);
    cpu.data_abort(fault.unwrap_err());
    assert_eq!((cpu.cp15.dfsr, cpu.cp15.dfar), (0x05, 0x100));
    assert_eq!(cpu.cpsr & CPSR_A, 0);
}
