use std::fmt;

use femu_bus::Width;
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, NasmFormatter};

use crate::alu::{DF, IF};
use crate::isa::XsaveLayout;
use crate::{gpr, seg};

/// Everything outside the processor that an instruction can reach.
pub trait Env {
    fn mem_read(&mut self, addr: u64, width: Width) -> u64;

    fn mem_write(&mut self, addr: u64, width: Width, value: u64);

    /// Fills `buf` with code bytes. Override to skip per-byte dispatch.
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = self.mem_read(addr.wrapping_add(i as u64), Width::B1) as u8;
        }
    }

    fn io_read(&mut self, port: u16, width: Width) -> u64;

    fn io_write(&mut self, port: u16, width: Width, value: u64);

    /// EAX, EBX, ECX and EDX for a CPUID leaf.
    fn cpuid(&mut self, leaf: u32, subleaf: u32) -> [u32; 4];

    /// `None` makes the instruction raise a general protection fault.
    fn rdmsr(&mut self, index: u32) -> Option<u64>;

    /// `None` makes the instruction raise a general protection fault.
    fn wrmsr(&mut self, index: u32, value: u64) -> Option<()>;

    fn rdtsc(&mut self) -> u64;

    /// CR0 changed. The cache-disable bit matters to a machine that models
    /// what the cache holds.
    fn cr0_written(&mut self, _cr0: u64) {}

    /// INVD or WBINVD ran: the cache drops what it holds.
    fn cache_invalidated(&mut self) {}
}

/// A segment register with its hidden descriptor cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Segment {
    pub selector: u16,
    pub base: u64,
    /// Kept as loaded; accesses are not checked against it.
    pub limit: u32,
    /// The D/B bit: 32-bit default operand size for code, 32-bit stack
    /// pointer for a stack segment.
    pub big: bool,
    /// The L bit: 64-bit code segment in long mode.
    pub long: bool,
}

/// GDTR or IDTR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Table {
    pub base: u64,
    pub limit: u16,
}

/// An exception raised by the instruction being executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    DivideError,
    InvalidOpcode,
    InvalidTss(u16),
    NotPresent(u16),
    StackSegment(u16),
    GeneralProtection(u16),
    PageFault { addr: u64, error: u16 },
}

impl Fault {
    pub const fn vector(self) -> u8 {
        match self {
            Self::DivideError => 0,
            Self::InvalidOpcode => 6,
            Self::InvalidTss(_) => 10,
            Self::NotPresent(_) => 11,
            Self::StackSegment(_) => 12,
            Self::GeneralProtection(_) => 13,
            Self::PageFault { .. } => 14,
        }
    }

    pub const fn error_code(self) -> Option<u16> {
        match self {
            Self::DivideError | Self::InvalidOpcode => None,
            Self::InvalidTss(code)
            | Self::NotPresent(code)
            | Self::StackSegment(code)
            | Self::GeneralProtection(code)
            | Self::PageFault { error: code, .. } => Some(code),
        }
    }
}

/// Why an instruction did not complete. Register state is what it was before
/// the instruction started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trap {
    /// Hardware would now enter the handler; [`Cpu::deliver`] does that.
    Fault(Fault),
    /// The interpreter has no semantics for this instruction or feature.
    Unimplemented(String),
}

impl From<Fault> for Trap {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

pub(crate) type Exec<T = ()> = Result<T, Trap>;

pub(crate) fn unimplemented<T>(what: impl Into<String>) -> Exec<T> {
    Err(Trap::Unimplemented(what.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// One instruction ran, or one batch of a repeated string instruction.
    Retired,
    /// HLT. The processor stays halted until [`Cpu::interrupt`].
    Halted,
}

pub(crate) const CR0_PE: u64 = 1 << 0;
pub(crate) const CR0_WP: u64 = 1 << 16;
pub(crate) const CR0_PG: u64 = 1 << 31;
pub(crate) const CR4_PAE: u64 = 1 << 5;
pub(crate) const EFER_LME: u64 = 1 << 8;
pub(crate) const EFER_LMA: u64 = 1 << 10;
pub(crate) const IA32_SYSENTER_CS: u32 = 0x174;
pub(crate) const IA32_SYSENTER_ESP: u32 = 0x175;
pub(crate) const IA32_SYSENTER_EIP: u32 = 0x176;
pub(crate) const IA32_EFER: u32 = 0xc000_0080;
pub(crate) const IA32_STAR: u32 = 0xc000_0081;
pub(crate) const IA32_LSTAR: u32 = 0xc000_0082;
pub(crate) const IA32_CSTAR: u32 = 0xc000_0083;
pub(crate) const IA32_FMASK: u32 = 0xc000_0084;
pub(crate) const IA32_FS_BASE: u32 = 0xc000_0100;
pub(crate) const IA32_GS_BASE: u32 = 0xc000_0101;
pub(crate) const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;

/// Whose architecture the processor follows where Intel and AMD differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CpuVendor {
    #[default]
    Intel,
    Amd,
}

/// SMM state-save area layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmmFormat {
    #[default]
    Intel,
    Amd64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cpu {
    pub gpr: [u64; 16],
    pub ip: u64,
    pub flags: u32,
    pub seg: [Segment; 6],
    pub gdtr: Table,
    pub idtr: Table,
    pub ldtr: Segment,
    pub tr: Segment,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub fmask: u64,
    /// IA32_SYSENTER_CS, IA32_SYSENTER_ESP and IA32_SYSENTER_EIP.
    pub sysenter_cs: u64,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub kernel_gs_base: u64,
    pub dr: [u64; 8],
    /// The MMX registers. Early firmware keeps values in them while there is
    /// no memory to keep them in.
    pub mm: [u64; 8],
    /// The XMM registers, also used by pre-RAM firmware as a register stack.
    pub xmm: [u128; 16],
    /// Upper 128-bit halves of YMM0..YMM15 (bits 255:128) for AVX/AVX2.
    pub ymm_hi: [u128; 16],
    /// x87 FPU control and status words (for POST FPU detection) and SSE MXCSR.
    pub fpu_cw: u16,
    pub fpu_sw: u16,
    pub fpu_st: [u64; 8],
    pub mxcsr: u32,
    /// Extended Control Register 0 (XCR0, bit 0 = x87 always set).
    pub xcr0: u64,
    /// In system management mode, between an SMI and RSM.
    pub smm: bool,
    /// Where an SMI saves state and starts the handler. RESET sets it; INIT
    /// does not.
    pub smbase: u64,
    /// Layout of the SMM state-save area (Intel vs AMD64).
    pub smm_format: SmmFormat,
    /// Decides the instructions whose behavior differs between vendors.
    pub vendor: CpuVendor,
    /// The XSAVE state the processor supports; `None` without XSAVE.
    pub xsave: Option<XsaveLayout>,
    pub halted: bool,
    /// Set by an instruction that holds off interrupts until the next one has
    /// run (MOV SS, POP SS, STI).
    pub interrupt_shadow: bool,
    /// Pre-instruction state of the last retired I/O instruction, for the SMM
    /// I/O instruction restart save-state fields (`SMBASE + FF04h..FF10h`).
    pub(crate) last_io: Option<IoState>,
    /// Microarchitectural TLB caching translated 4 KiB pages until explicitly
    /// invalidated by CR0/CR3/CR4/EFER writes, INVLPG/INVPCID, or SMM entry/exit.
    pub(crate) tlb: Tlb,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TlbEntry {
    vpn: u64,
    pfn: u64,
    valid: bool,
    writable: bool,
    user: bool,
    dirty: bool,
}

const TLB_SIZE: usize = 16;

#[derive(Clone)]
pub(crate) struct Tlb([std::cell::Cell<TlbEntry>; TLB_SIZE]);

impl Default for Tlb {
    fn default() -> Self {
        Self(std::array::from_fn(|_| {
            std::cell::Cell::new(TlbEntry::default())
        }))
    }
}

impl std::fmt::Debug for Tlb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tlb(..)")
    }
}

/// Microarchitectural TLB contents are not part of architectural CPU equality.
impl PartialEq for Tlb {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Tlb {}

impl Tlb {
    fn lookup(&self, vpn: u64) -> Option<TlbEntry> {
        let entry = self.0[(vpn as usize) & (TLB_SIZE - 1)].get();
        (entry.valid && entry.vpn == vpn).then_some(entry)
    }

    fn insert(&self, vpn: u64, pfn: u64, writable: bool, user: bool, dirty: bool) {
        self.0[(vpn as usize) & (TLB_SIZE - 1)].set(TlbEntry {
            vpn,
            pfn: pfn & !0xfff,
            valid: true,
            writable,
            user,
            dirty,
        });
    }

    fn flush(&self) {
        for slot in &self.0 {
            slot.set(TlbEntry::default());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IoState {
    pub ip: u64,
    pub edi: u64,
    pub ecx: u64,
    pub esi: u64,
}

/// Direct-mapped decoded instruction cache. Verifies fetched bytes on every
/// hit so self-modifying code and relocated modules never execute stale decodes.
pub struct DecodeCache {
    entries: Vec<CacheEntry>,
}

#[derive(Clone, Copy, Default)]
struct CacheEntry {
    paddr: u64,
    ip: u64,
    bitness: u32,
    len: u8,
    bytes: [u8; 15],
    instr: Instruction,
}

impl DecodeCache {
    const MASK: usize = 4095;

    pub fn new() -> Self {
        Self {
            entries: vec![CacheEntry::default(); Self::MASK + 1],
        }
    }
}

impl Default for DecodeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Cpu {
    /// State after RESET#. `signature` is the family/model/stepping value the
    /// processor leaves in EDX.
    pub fn reset(signature: u32) -> Self {
        let real = Segment {
            limit: 0xffff,
            ..Segment::default()
        };
        let mut cpu = Self {
            gpr: [0; 16],
            ip: 0xfff0,
            flags: 2,
            seg: [real; 6],
            gdtr: Table {
                base: 0,
                limit: 0xffff,
            },
            idtr: Table {
                base: 0,
                limit: 0xffff,
            },
            ldtr: real,
            tr: real,
            cr0: 0x6000_0010,
            cr2: 0,
            cr3: 0,
            cr4: 0,
            cr8: 0,
            efer: 0,
            star: 0,
            lstar: 0,
            cstar: 0,
            fmask: 0,
            sysenter_cs: 0,
            sysenter_esp: 0,
            sysenter_eip: 0,
            kernel_gs_base: 0,
            dr: [0, 0, 0, 0, 0, 0, 0xffff_0ff0, 0x400],
            mm: [0; 8],
            xmm: [0; 16],
            ymm_hi: [0; 16],
            fpu_cw: 0x037f,
            fpu_sw: 0,
            fpu_st: [0; 8],
            mxcsr: 0x1f80,
            xcr0: 1,
            smm: false,
            smbase: 0x3_0000,
            smm_format: SmmFormat::Intel,
            vendor: CpuVendor::Intel,
            xsave: None,
            halted: false,
            interrupt_shadow: false,
            last_io: None,
            tlb: Tlb::default(),
        };
        cpu.gpr[gpr::DX] = u64::from(signature);
        cpu.seg[seg::CS] = Segment {
            selector: 0xf000,
            base: 0xffff_0000,
            ..real
        };
        cpu
    }

    pub fn paging(&self) -> bool {
        self.cr0 & CR0_PG != 0
    }

    pub fn protected(&self) -> bool {
        self.cr0 & CR0_PE != 0
    }

    /// True when IA-32e 64-bit mode is active (`EFER.LMA && CS.L`).
    pub fn long_mode(&self) -> bool {
        self.efer & EFER_LMA != 0 && self.seg[seg::CS].long
    }

    /// Default operand and address size of the running code, in bits.
    pub fn bitness(&self) -> u32 {
        if self.long_mode() {
            64
        } else if self.seg[seg::CS].big {
            32
        } else {
            16
        }
    }

    /// Linear address of the next instruction.
    pub fn pc(&self) -> u64 {
        self.linear(seg::CS, self.ip)
    }

    pub(crate) fn linear(&self, segment: usize, offset: u64) -> u64 {
        if self.long_mode() {
            match segment {
                seg::FS | seg::GS => self.seg[segment].base.wrapping_add(offset),
                _ => offset,
            }
        } else {
            self.seg[segment].base.wrapping_add(offset) & 0xffff_ffff
        }
    }

    /// Current privilege level (0 = kernel, 3 = user).
    pub fn cpl(&self) -> u8 {
        (self.seg[seg::CS].selector & 3) as u8
    }

    /// Translates a linear address to a physical address through 4-level
    /// IA-32e page tables when paging is enabled in long mode.
    pub(crate) fn translate(
        &self,
        env: &mut impl Env,
        vaddr: u64,
        write: bool,
        fetch: bool,
    ) -> Exec<u64> {
        self.translate_as(env, vaddr, write, fetch, self.cpl() == 3)
    }

    pub(crate) fn flush_tlb(&self) {
        self.tlb.flush();
    }

    pub(crate) fn translate_as(
        &self,
        env: &mut impl Env,
        vaddr: u64,
        write: bool,
        fetch: bool,
        user: bool,
    ) -> Exec<u64> {
        if self.cr0 & CR0_PG == 0 {
            return Ok(vaddr);
        }
        const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
        const PRESENT: u64 = 1 << 0;
        const WRITABLE: u64 = 1 << 1;
        const USER: u64 = 1 << 2;
        const ACCESSED: u64 = 1 << 5;
        const DIRTY: u64 = 1 << 6;
        const PAGE_SIZE: u64 = 1 << 7;
        const CR4_PAE: u64 = 1 << 5;

        let check_write = write && (user || self.cr0 & CR0_WP != 0);
        let vpn = vaddr >> 12;
        if let Some(entry) = self.tlb.lookup(vpn) {
            let ok_user = !user || entry.user;
            let ok_write = !check_write || entry.writable;
            let ok_dirty = !write || entry.dirty;
            if ok_user && ok_write && ok_dirty {
                return Ok(entry.pfn | (vaddr & 0xfff));
            }
        }
        let base_err = (u16::from(write) << 1) | (u16::from(user) << 2) | (u16::from(fetch) << 4);
        let pf = |present: bool| {
            Err(Fault::PageFault {
                addr: vaddr,
                error: u16::from(present) | base_err,
            }
            .into())
        };

        let check = |entry: u64| -> Exec<()> {
            if entry & PRESENT == 0 {
                return pf(false);
            }
            if (user && entry & USER == 0) || (check_write && entry & WRITABLE == 0) {
                return pf(true);
            }
            Ok(())
        };

        // 32-bit PAE paging (CR0.PG=1, CR4.PAE=1, EFER.LMA=0)
        if self.efer & EFER_LMA == 0 {
            if self.cr4 & CR4_PAE == 0 {
                return unimplemented("32-bit non-PAE paging");
            }
            let v32 = vaddr & 0xffff_ffff;
            let pdpt_addr = (self.cr3 & 0xffff_ffe0) + ((v32 >> 30) & 3) * 8;
            let pdpte = env.mem_read(pdpt_addr, Width::B8);
            if pdpte & PRESENT == 0 {
                pf(false)?;
            }
            let pd_addr = (pdpte & ADDR_MASK) + ((v32 >> 21) & 0x1ff) * 8;
            let pde = env.mem_read(pd_addr, Width::B8);
            check(pde)?;
            if pde & PAGE_SIZE != 0 {
                let bits = ACCESSED | if write { DIRTY } else { 0 };
                let pde_new = pde | bits;
                if pde_new != pde {
                    env.mem_write(pd_addr, Width::B8, pde_new);
                }
                let paddr = (pde & 0x000f_ffff_ffe0_0000) | (v32 & 0x1f_ffff);
                self.tlb.insert(
                    vpn,
                    paddr,
                    pde & WRITABLE != 0,
                    pde & USER != 0,
                    pde_new & DIRTY != 0,
                );
                return Ok(paddr);
            }
            if pde & ACCESSED == 0 {
                env.mem_write(pd_addr, Width::B8, pde | ACCESSED);
            }
            let pt_addr = (pde & ADDR_MASK) + ((v32 >> 12) & 0x1ff) * 8;
            let pte = env.mem_read(pt_addr, Width::B8);
            check(pte)?;
            let bits = ACCESSED | if write { DIRTY } else { 0 };
            let pte_new = pte | bits;
            if pte_new != pte {
                env.mem_write(pt_addr, Width::B8, pte_new);
            }
            let paddr = (pte & ADDR_MASK) | (v32 & 0xfff);
            self.tlb.insert(
                vpn,
                paddr,
                (pde & pte) & WRITABLE != 0,
                (pde & pte) & USER != 0,
                pte_new & DIRTY != 0,
            );
            return Ok(paddr);
        }

        let pml4_addr = (self.cr3 & ADDR_MASK) + ((vaddr >> 39) & 0x1ff) * 8;
        let pml4e = env.mem_read(pml4_addr, Width::B8);
        check(pml4e)?;
        if pml4e & ACCESSED == 0 {
            env.mem_write(pml4_addr, Width::B8, pml4e | ACCESSED);
        }

        let pdpt_addr = (pml4e & ADDR_MASK) + ((vaddr >> 30) & 0x1ff) * 8;
        let pdpte = env.mem_read(pdpt_addr, Width::B8);
        check(pdpte)?;
        if pdpte & PAGE_SIZE != 0 {
            let bits = ACCESSED | if write { DIRTY } else { 0 };
            let pdpte_new = pdpte | bits;
            if pdpte_new != pdpte {
                env.mem_write(pdpt_addr, Width::B8, pdpte_new);
            }
            let paddr = (pdpte & 0x000f_ffff_c000_0000) | (vaddr & 0x3fff_ffff);
            let eff = pml4e & pdpte;
            self.tlb.insert(
                vpn,
                paddr,
                eff & WRITABLE != 0,
                eff & USER != 0,
                pdpte_new & DIRTY != 0,
            );
            return Ok(paddr);
        }
        if pdpte & ACCESSED == 0 {
            env.mem_write(pdpt_addr, Width::B8, pdpte | ACCESSED);
        }

        let pd_addr = (pdpte & ADDR_MASK) + ((vaddr >> 21) & 0x1ff) * 8;
        let pde = env.mem_read(pd_addr, Width::B8);
        check(pde)?;
        if pde & PAGE_SIZE != 0 {
            let bits = ACCESSED | if write { DIRTY } else { 0 };
            let pde_new = pde | bits;
            if pde_new != pde {
                env.mem_write(pd_addr, Width::B8, pde_new);
            }
            let paddr = (pde & 0x000f_ffff_ffe0_0000) | (vaddr & 0x1f_ffff);
            let eff = pml4e & pdpte & pde;
            self.tlb.insert(
                vpn,
                paddr,
                eff & WRITABLE != 0,
                eff & USER != 0,
                pde_new & DIRTY != 0,
            );
            return Ok(paddr);
        }
        if pde & ACCESSED == 0 {
            env.mem_write(pd_addr, Width::B8, pde | ACCESSED);
        }

        let pt_addr = (pde & ADDR_MASK) + ((vaddr >> 12) & 0x1ff) * 8;
        let pte = env.mem_read(pt_addr, Width::B8);
        check(pte)?;
        let bits = ACCESSED | if write { DIRTY } else { 0 };
        let pte_new = pte | bits;
        if pte_new != pte {
            env.mem_write(pt_addr, Width::B8, pte_new);
        }
        let paddr = (pte & ADDR_MASK) | (vaddr & 0xfff);
        let eff = pml4e & pdpte & pde & pte;
        self.tlb.insert(
            vpn,
            paddr,
            eff & WRITABLE != 0,
            eff & USER != 0,
            pte_new & DIRTY != 0,
        );
        Ok(paddr)
    }

    /// Reads linear memory with supervisor privilege (for GDT/LDT/IDT/TSS).
    pub(crate) fn read_supervisor_linear(
        &self,
        env: &mut impl Env,
        vaddr: u64,
        width: Width,
    ) -> Exec<u64> {
        let len = width.bytes();
        if (vaddr & 0xfff) + len <= 0x1000 {
            let paddr = self.translate_as(env, vaddr, false, false, false)?;
            return Ok(env.mem_read(paddr, width));
        }
        let mut bytes = [0u8; 8];
        for (i, slot) in bytes[..len as usize].iter_mut().enumerate() {
            let paddr =
                self.translate_as(env, vaddr.wrapping_add(i as u64), false, false, false)?;
            *slot = env.mem_read(paddr, Width::B1) as u8;
        }
        Ok(u64::from_le_bytes(bytes))
    }

    pub(crate) fn read_linear(&self, env: &mut impl Env, vaddr: u64, width: Width) -> Exec<u64> {
        let len = width.bytes();
        if (vaddr & 0xfff) + len <= 0x1000 {
            let paddr = self.translate(env, vaddr, false, false)?;
            return Ok(env.mem_read(paddr, width));
        }
        let mut bytes = [0u8; 8];
        for (i, slot) in bytes[..len as usize].iter_mut().enumerate() {
            let paddr = self.translate(env, vaddr.wrapping_add(i as u64), false, false)?;
            *slot = env.mem_read(paddr, Width::B1) as u8;
        }
        Ok(u64::from_le_bytes(bytes))
    }

    pub(crate) fn write_linear(
        &self,
        env: &mut impl Env,
        vaddr: u64,
        width: Width,
        value: u64,
    ) -> Exec {
        let len = width.bytes();
        if (vaddr & 0xfff) + len <= 0x1000 {
            let paddr = self.translate(env, vaddr, true, false)?;
            env.mem_write(paddr, width, value);
            return Ok(());
        }
        let mut paddrs = [0u64; 8];
        for (i, slot) in paddrs[..len as usize].iter_mut().enumerate() {
            *slot = self.translate(env, vaddr.wrapping_add(i as u64), true, false)?;
        }
        let raw = value.to_le_bytes();
        for i in 0..len as usize {
            env.mem_write(paddrs[i], Width::B1, u64::from(raw[i]));
        }
        Ok(())
    }

    pub(crate) fn decode(&self, env: &mut impl Env) -> Exec<Instruction> {
        let pc = self.pc();
        let mut code = [0u8; 15];
        if self.cr0 & CR0_PG == 0 {
            env.fetch(pc, &mut code);
            return Ok(
                Decoder::with_ip(self.bitness(), &code, self.ip, DecoderOptions::NONE).decode(),
            );
        }
        let paddr0 = self.translate(env, pc, false, true)?;
        let first_len = (0x1000 - (pc & 0xfff)).min(15) as usize;
        env.fetch(paddr0, &mut code[..first_len]);
        if first_len == 15 {
            return Ok(
                Decoder::with_ip(self.bitness(), &code, self.ip, DecoderOptions::NONE).decode(),
            );
        }
        match self.translate(env, (pc & !0xfff).wrapping_add(0x1000), false, true) {
            Ok(paddr1) => {
                env.fetch(paddr1, &mut code[first_len..]);
                Ok(Decoder::with_ip(self.bitness(), &code, self.ip, DecoderOptions::NONE).decode())
            }
            Err(pf) => {
                let instr = Decoder::with_ip(
                    self.bitness(),
                    &code[..first_len],
                    self.ip,
                    DecoderOptions::NONE,
                )
                .decode();
                if instr.is_invalid() || instr.len() > first_len {
                    Err(pf)
                } else {
                    Ok(instr)
                }
            }
        }
    }

    fn decode_cached(
        &self,
        env: &mut impl Env,
        cache: &mut DecodeCache,
    ) -> Result<Instruction, Trap> {
        let pc = self.pc();
        if self.cr0 & CR0_PG != 0 && (pc & 0xfff) > (0x1000 - 15) {
            return self.decode(env);
        }
        let mut code = [0u8; 15];
        let paddr = self.translate(env, pc, false, true)?;
        let bitness = self.bitness();
        env.fetch(paddr, &mut code);
        let slot = &mut cache.entries[(paddr as usize) & DecodeCache::MASK];
        let len = usize::from(slot.len);
        if len != 0
            && slot.paddr == paddr
            && slot.ip == self.ip
            && slot.bitness == bitness
            && slot.bytes[..len] == code[..len]
        {
            return Ok(slot.instr);
        }
        let instr = Decoder::with_ip(bitness, &code, self.ip, DecoderOptions::NONE).decode();
        let new_len = instr.len().min(15);
        slot.paddr = paddr;
        slot.ip = self.ip;
        slot.bitness = bitness;
        slot.len = new_len as u8;
        slot.bytes[..new_len].copy_from_slice(&code[..new_len]);
        slot.instr = instr;
        Ok(instr)
    }

    /// The next instruction as text, for traces and diagnostics.
    pub fn disassemble(&self, env: &mut impl Env) -> String {
        let mut text = String::new();
        match self.decode(env) {
            Ok(instr) => NasmFormatter::new().format(&instr, &mut text),
            Err(_) => text.push_str("<unmapped>"),
        }
        text
    }

    /// Runs one instruction.
    pub fn step(&mut self, env: &mut impl Env) -> Result<Outcome, Trap> {
        if self.halted {
            return Ok(Outcome::Halted);
        }
        let instr = self.decode(env)?;
        self.step_instr(env, instr)
    }

    /// Runs one instruction using a caller-owned decode cache.
    pub fn step_cached(
        &mut self,
        env: &mut impl Env,
        cache: &mut DecodeCache,
    ) -> Result<Outcome, Trap> {
        if self.halted {
            return Ok(Outcome::Halted);
        }
        let instr = self.decode_cached(env, cache)?;
        self.step_instr(env, instr)
    }

    fn step_instr(&mut self, env: &mut impl Env, instr: Instruction) -> Result<Outcome, Trap> {
        let before = self.clone();
        self.interrupt_shadow = false;
        self.last_io = None;
        self.ip = if self.long_mode() {
            self.ip.wrapping_add(instr.len() as u64)
        } else {
            (self.ip + instr.len() as u64) & 0xffff_ffff
        };
        match self.execute(env, &instr) {
            Ok(()) if self.halted => Ok(Outcome::Halted),
            Ok(()) => {
                use iced_x86::Mnemonic;
                if matches!(
                    instr.mnemonic(),
                    Mnemonic::In
                        | Mnemonic::Out
                        | Mnemonic::Insb
                        | Mnemonic::Insw
                        | Mnemonic::Insd
                        | Mnemonic::Outsb
                        | Mnemonic::Outsw
                        | Mnemonic::Outsd
                ) {
                    self.last_io = Some(IoState {
                        ip: before.ip,
                        edi: before.gpr[gpr::DI],
                        ecx: before.gpr[gpr::CX],
                        esi: before.gpr[gpr::SI],
                    });
                }
                Ok(Outcome::Retired)
            }
            Err(trap) => {
                *self = before;
                Err(match trap {
                    Trap::Unimplemented(what) => {
                        let mut text = String::new();
                        NasmFormatter::new().format(&instr, &mut text);
                        Trap::Unimplemented(format!("{what}: {text}"))
                    }
                    fault => fault,
                })
            }
        }
    }

    /// Enters the handler for a fault that [`Cpu::step`] reported.
    pub fn deliver(&mut self, env: &mut impl Env, fault: Fault) -> Result<(), Trap> {
        let before = self.clone();
        if let Fault::PageFault { addr, .. } = fault {
            self.cr2 = addr;
        }
        self.enter_handler(env, fault.vector(), fault.error_code(), false)
            .inspect_err(|_| *self = before)
    }

    /// Whether [`Cpu::interrupt`] would be accepted now.
    pub fn interruptible(&self) -> bool {
        self.flags & IF != 0 && !self.interrupt_shadow
    }

    /// Takes a maskable external interrupt and leaves the halted state.
    pub fn interrupt(&mut self, env: &mut impl Env, vector: u8) -> Result<(), Trap> {
        let before = self.clone();
        self.halted = false;
        self.enter_handler(env, vector, None, false)
            .inspect_err(|_| *self = before)
    }

    pub(crate) fn stack_width(&self) -> Width {
        if self.long_mode() {
            Width::B8
        } else if self.seg[seg::SS].big {
            Width::B4
        } else {
            Width::B2
        }
    }

    pub(crate) fn reg(&self, index: usize, width: Width) -> u64 {
        self.gpr[index] & width.mask()
    }

    /// Writes the low `width` bits. As on hardware, a 32-bit write clears the
    /// rest of the register and narrower writes keep it.
    pub(crate) fn set_reg(&mut self, index: usize, width: Width, value: u64) {
        let keep = match width {
            Width::B1 | Width::B2 => !width.mask(),
            Width::B4 | Width::B8 => 0,
        };
        self.gpr[index] = self.gpr[index] & keep | value & width.mask();
    }

    pub(crate) fn push(&mut self, env: &mut impl Env, width: Width, value: u64) -> Exec {
        let sw = self.stack_width();
        let sp = self.reg(gpr::SP, sw).wrapping_sub(width.bytes()) & sw.mask();
        self.write_linear(env, self.linear(seg::SS, sp), width, value & width.mask())?;
        self.set_stack_pointer(sp);
        Ok(())
    }

    pub(crate) fn pop(&mut self, env: &mut impl Env, width: Width) -> Exec<u64> {
        let sw = self.stack_width();
        let sp = self.reg(gpr::SP, sw);
        let value = self.read_linear(env, self.linear(seg::SS, sp), width)?;
        self.set_stack_pointer(sp.wrapping_add(width.bytes()));
        Ok(value)
    }

    /// A 16-bit stack leaves the upper half of ESP alone.
    pub(crate) fn set_stack_pointer(&mut self, sp: u64) {
        let sw = self.stack_width();
        self.gpr[gpr::SP] = self.gpr[gpr::SP] & !sw.mask() | sp & sw.mask();
    }

    pub(crate) fn direction(&self, width: Width) -> u64 {
        if self.flags & DF != 0 {
            width.bytes().wrapping_neg()
        } else {
            width.bytes()
        }
    }
}

impl fmt::Display for Cpu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = |i: usize| self.gpr[i] as u32;
        writeln!(
            f,
            "eax={:08x} ebx={:08x} ecx={:08x} edx={:08x}",
            g(gpr::AX),
            g(gpr::BX),
            g(gpr::CX),
            g(gpr::DX)
        )?;
        writeln!(
            f,
            "esi={:08x} edi={:08x} ebp={:08x} esp={:08x}",
            g(gpr::SI),
            g(gpr::DI),
            g(gpr::BP),
            g(gpr::SP)
        )?;
        writeln!(
            f,
            "eip={:08x} eflags={:08x} cr0={:08x} cr4={:08x}",
            self.ip, self.flags, self.cr0, self.cr4
        )?;
        for (name, s) in ["es", "cs", "ss", "ds", "fs", "gs"].iter().zip(&self.seg) {
            writeln!(
                f,
                "{name}={:04x} base={:08x} limit={:08x} {}",
                s.selector,
                s.base,
                s.limit,
                if s.big { "32" } else { "16" }
            )?;
        }
        write!(
            f,
            "gdtr={:08x}+{:04x} idtr={:08x}+{:04x}",
            self.gdtr.base, self.gdtr.limit, self.idtr.base, self.idtr.limit
        )
    }
}
