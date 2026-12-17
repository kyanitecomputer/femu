//! Segmentation, far control transfers and interrupt entry.

use femu_bus::Width;

use crate::alu::{IF, TF, ZF};
use crate::cpu::{Cpu, Env, Exec, Fault, Segment, unimplemented};
use crate::seg;

const NT: u32 = 1 << 14;
pub(crate) const RF: u32 = 1 << 16;
pub(crate) const VM: u32 = 1 << 17;
/// Flags a ring 0 POPF or IRET may change: the status and control flags, IOPL,
/// NT, AC and ID.
const WRITABLE: u32 = 0x0024_7fd5;

/// A code or data descriptor read from the GDT or LDT.
struct Descriptor {
    lo: u32,
    hi: u32,
}

impl Descriptor {
    fn present(&self) -> bool {
        self.hi & 1 << 15 != 0
    }

    fn dpl(&self) -> u16 {
        ((self.hi >> 13) & 3) as u16
    }

    /// Code or data, as opposed to a gate or a system segment.
    fn is_memory(&self) -> bool {
        self.hi & 1 << 12 != 0
    }

    fn is_code(&self) -> bool {
        self.hi & 1 << 11 != 0
    }

    /// Bit 9: readable for code, writable for data.
    fn rw(&self) -> bool {
        self.hi & 1 << 9 != 0
    }

    /// Bit 10 of a code segment: conforming.
    fn conforming(&self) -> bool {
        self.is_code() && self.hi & 1 << 10 != 0
    }

    fn system_type(&self) -> u32 {
        self.hi >> 8 & 0xf
    }

    fn segment(&self, selector: u16) -> Segment {
        let raw = self.lo & 0xffff | self.hi & 0xf_0000;
        let granular = self.hi & 1 << 23 != 0;
        Segment {
            selector,
            base: u64::from(self.lo >> 16 | (self.hi & 0xff) << 16 | self.hi & 0xff00_0000),
            limit: if granular { raw << 12 | 0xfff } else { raw },
            big: self.hi & 1 << 22 != 0,
            long: self.hi & 1 << 21 != 0,
        }
    }
}

impl Cpu {
    fn descriptor(&self, env: &mut impl Env, selector: u16) -> Exec<Descriptor> {
        let (base, limit) = if selector & 4 != 0 {
            (self.ldtr.base, self.ldtr.limit)
        } else {
            (self.gdtr.base, u32::from(self.gdtr.limit))
        };
        let index = u32::from(selector & !7);
        if index + 7 > limit {
            return Err(Fault::GeneralProtection(selector & !3).into());
        }
        let at = if self.long_mode() {
            base.wrapping_add(u64::from(index))
        } else {
            base.wrapping_add(u64::from(index)) & 0xffff_ffff
        };
        Ok(Descriptor {
            lo: self.read_supervisor_linear(env, at, Width::B4)? as u32,
            hi: self.read_supervisor_linear(env, at + 4, Width::B4)? as u32,
        })
    }

    /// VERR and VERW: ZF says whether the segment `selector` names can be
    /// read (or written) from the current privilege level. A selector past
    /// the table's limit clears ZF rather than faulting.
    pub(crate) fn verify_segment(
        &mut self,
        env: &mut impl Env,
        selector: u16,
        write: bool,
    ) -> Exec {
        let accessible = if selector & !3 == 0 {
            false
        } else {
            match self.descriptor(env, selector) {
                Ok(d) => {
                    let privileged = d.dpl() >= u16::from(self.cpl()) && d.dpl() >= selector & 3;
                    let usable = match (write, d.is_code()) {
                        (true, true) => false,
                        (true, false) => d.rw(),
                        (false, true) => d.rw(),
                        (false, false) => true,
                    };
                    d.present()
                        && d.is_memory()
                        && usable
                        && (privileged || (!write && d.conforming()))
                }
                Err(crate::cpu::Trap::Fault(Fault::GeneralProtection(_))) => false,
                Err(other) => return Err(other),
            }
        };
        self.set_flag(ZF, accessible);
        Ok(())
    }

    /// Loads a data or stack segment register.
    pub(crate) fn load_segment(&mut self, env: &mut impl Env, index: usize, selector: u16) -> Exec {
        debug_assert_ne!(index, seg::CS);
        if !self.protected() {
            // Real mode replaces the base and keeps the cached limit and
            // attributes, which is what "unreal mode" relies on.
            self.seg[index].selector = selector;
            self.seg[index].base = u64::from(selector) << 4;
            return Ok(());
        }
        let code = selector & !3;
        if code == 0 {
            // 64-bit mode takes a null SS below CPL 3 (Linux's startup_64
            // clears it), everything else faults on one.
            if index == seg::SS && !(self.long_mode() && self.cpl() < 3) {
                return Err(Fault::GeneralProtection(0).into());
            }
            self.seg[index] = Segment {
                selector,
                ..Segment::default()
            };
            return Ok(());
        }
        let d = self.descriptor(env, selector)?;
        let usable = if index == seg::SS {
            d.is_memory() && !d.is_code() && d.rw()
        } else {
            d.is_memory() && (!d.is_code() || d.rw())
        };
        if !usable {
            return Err(Fault::GeneralProtection(code).into());
        }
        if !d.present() {
            return Err(if index == seg::SS {
                Fault::StackSegment(code)
            } else {
                Fault::NotPresent(code)
            }
            .into());
        }
        self.seg[index] = d.segment(selector);
        Ok(())
    }

    /// Resolves a far transfer target without committing to it, so the caller
    /// can still push a return address onto the old stack.
    fn code_segment(&self, env: &mut impl Env, selector: u16) -> Exec<Segment> {
        if !self.protected() {
            return Ok(Segment {
                selector,
                base: u64::from(selector) << 4,
                ..self.seg[seg::CS]
            });
        }
        Ok(self.code_descriptor(env, selector)?.segment(selector))
    }

    fn code_descriptor(&self, env: &mut impl Env, selector: u16) -> Exec<Descriptor> {
        let code = selector & !3;
        if code == 0 {
            return Err(Fault::GeneralProtection(0).into());
        }
        let d = self.descriptor(env, selector)?;
        if !d.is_memory() {
            return unimplemented(format!(
                "far transfer through system descriptor type {:#x}",
                d.system_type()
            ));
        }
        if !d.is_code() {
            return Err(Fault::GeneralProtection(code).into());
        }
        if !d.present() {
            return Err(Fault::NotPresent(code).into());
        }
        Ok(d)
    }

    fn enter(&mut self, cs: Segment, offset: u64, width: Width) {
        self.seg[seg::CS] = cs;
        self.ip = offset & width.mask();
    }

    pub(crate) fn far_jump(
        &mut self,
        env: &mut impl Env,
        selector: u16,
        offset: u64,
        width: Width,
    ) -> Exec {
        let cs = self.code_segment(env, selector)?;
        self.enter(cs, offset, width);
        Ok(())
    }

    pub(crate) fn far_call(
        &mut self,
        env: &mut impl Env,
        selector: u16,
        offset: u64,
        width: Width,
    ) -> Exec {
        if self.long_mode() && (selector & !3) != 0 {
            let d = self.descriptor(env, selector)?;
            if !d.is_memory() && d.system_type() == 0xc {
                // 64-bit Call Gate (16-byte GDT/LDT descriptor).
                let old_cpl = self.seg[seg::CS].selector & 3;
                let rpl = selector & 3;
                if old_cpl > d.dpl() || rpl > d.dpl() {
                    return Err(Fault::GeneralProtection(selector & !3).into());
                }
                if !d.present() {
                    return Err(Fault::NotPresent(selector & !3).into());
                }
                let table_base = if selector & 4 != 0 {
                    self.ldtr.base
                } else {
                    self.gdtr.base
                };
                let at = table_base.wrapping_add(u64::from(selector & !7));
                let hi64 = self.read_supervisor_linear(env, at + 8, Width::B4)?;
                let target_offset =
                    u64::from((d.lo & 0xffff) | (d.hi & 0xffff_0000)) | (hi64 << 32);
                let target_cs = (d.lo >> 16) as u16;
                let target_desc = self.descriptor(env, target_cs)?;
                let new_cpl = target_desc.dpl();
                if new_cpl > old_cpl {
                    return Err(Fault::GeneralProtection(target_cs & !3).into());
                }
                let mut cs = self.code_segment(env, target_cs)?;
                cs.selector = (target_cs & !3) | new_cpl;
                let old_cs = u64::from(self.seg[seg::CS].selector);
                let old_ip = self.ip;
                let old_ss = u64::from(self.seg[seg::SS].selector);
                let old_sp = self.gpr[crate::gpr::SP];
                if new_cpl < old_cpl {
                    let rsp_off = 4 + 8 * u64::from(new_cpl);
                    let new_sp = self.read_supervisor_linear(
                        env,
                        self.tr.base.wrapping_add(rsp_off),
                        Width::B8,
                    )?;
                    self.seg[seg::SS] = Segment {
                        selector: new_cpl,
                        base: 0,
                        limit: u32::MAX,
                        big: true,
                        long: false,
                    };
                    self.gpr[crate::gpr::SP] = new_sp;
                }
                // Switch to target CS (entering target CPL) before pushing onto the new stack.
                self.enter(cs, target_offset, Width::B8);
                if new_cpl < old_cpl {
                    self.push(env, Width::B8, old_ss)?;
                    self.push(env, Width::B8, old_sp)?;
                }
                self.push(env, Width::B8, old_cs)?;
                self.push(env, Width::B8, old_ip)?;
                return Ok(());
            }
        }
        let cs = self.code_segment(env, selector)?;
        self.push(env, width, u64::from(self.seg[seg::CS].selector))?;
        self.push(env, width, self.ip)?;
        self.enter(cs, offset, width);
        Ok(())
    }

    /// RETF, releasing `release` further bytes of arguments.
    pub(crate) fn far_return(&mut self, env: &mut impl Env, width: Width, release: u64) -> Exec {
        let old_cpl = self.seg[seg::CS].selector & 3;
        let offset = self.pop(env, width)?;
        let selector = self.pop(env, width)? as u16;
        let cs = self.code_segment(env, selector)?;
        let sw = self.stack_width();
        self.set_stack_pointer(self.reg(crate::gpr::SP, sw).wrapping_add(release));
        if self.protected() && (selector & 3) > old_cpl {
            let new_sp = self.pop(env, width)?;
            let new_ss = self.pop(env, width)? as u16;
            self.load_segment(env, seg::SS, new_ss)?;
            self.enter(cs, offset, width);
            let new_sw = self.stack_width();
            self.set_stack_pointer(new_sp.wrapping_add(release) & new_sw.mask());
            return Ok(());
        }
        self.enter(cs, offset, width);
        Ok(())
    }

    /// LLDT and LTR: loads a system segment register from the GDT.
    pub(crate) fn load_system_segment(
        &mut self,
        env: &mut impl Env,
        selector: u16,
        task: bool,
    ) -> Exec<Segment> {
        let code = selector & !3;
        if code == 0 && !task {
            return Ok(Segment::default());
        }
        if code == 0 || selector & 4 != 0 {
            return Err(Fault::GeneralProtection(code).into());
        }
        let d = self.descriptor(env, selector)?;
        // LDT is type 2; an available TSS is type 1 (16-bit) or 9 (32-bit).
        let expected: &[u32] = if task { &[1, 9] } else { &[2] };
        if d.is_memory() || !expected.contains(&d.system_type()) {
            return Err(Fault::GeneralProtection(code).into());
        }
        if !d.present() {
            return Err(Fault::NotPresent(code).into());
        }
        let mut seg = d.segment(selector);
        // In 64-bit mode, TSS/LDT descriptors are 16 bytes with base[63:32] at +8.
        if self.long_mode() {
            let index = u32::from(selector & !7);
            if index + 15 > u32::from(self.gdtr.limit) {
                return Err(Fault::GeneralProtection(code).into());
            }
            let at = self.gdtr.base.wrapping_add(u64::from(index));
            let base_hi = self.read_supervisor_linear(env, at + 8, Width::B4)?;
            seg.base |= base_hi << 32;
        }
        Ok(seg)
    }

    /// Pushes a return frame and jumps to the handler for `vector`.
    ///
    /// `software` is an INT n instruction, as opposed to a fault or an
    /// external interrupt; it changes the error code a bad IDT entry reports.
    pub(crate) fn enter_handler(
        &mut self,
        env: &mut impl Env,
        vector: u8,
        error_code: Option<u16>,
        software: bool,
    ) -> Exec {
        if !self.protected() {
            let entry = u64::from(vector) * 4;
            if entry + 3 > u64::from(self.idtr.limit) {
                return Err(Fault::GeneralProtection(0).into());
            }
            let at = self.idtr.base.wrapping_add(entry) & 0xffff_ffff;
            let offset = env.mem_read(at, Width::B2);
            let selector = env.mem_read(at + 2, Width::B2) as u16;
            let cs = self.code_segment(env, selector)?;
            self.push(env, Width::B2, u64::from(self.flags))?;
            self.push(env, Width::B2, u64::from(self.seg[seg::CS].selector))?;
            self.push(env, Width::B2, self.ip)?;
            self.flags &= !(IF | TF);
            self.enter(cs, offset, Width::B2);
            return Ok(());
        }

        // Bit 0 (EXT) marks an event the program did not ask for; bit 1 says
        // the selector index refers to the IDT.
        let bad_gate = u16::from(vector) << 3 | 2 | u16::from(!software);
        if self.long_mode() {
            let entry = u64::from(vector) * 16;
            if entry + 15 > u64::from(self.idtr.limit) {
                return Err(Fault::GeneralProtection(bad_gate).into());
            }
            let at = self.idtr.base.wrapping_add(entry);
            let lo = self.read_supervisor_linear(env, at, Width::B4)? as u32;
            let hi = self.read_supervisor_linear(env, at + 4, Width::B4)? as u32;
            let hi64 = self.read_supervisor_linear(env, at + 8, Width::B4)?;
            let gate_type = hi >> 8 & 0x1f;
            if gate_type != 14 && gate_type != 15 {
                return Err(Fault::GeneralProtection(bad_gate).into());
            }
            if hi & 1 << 15 == 0 {
                return Err(Fault::NotPresent(bad_gate).into());
            }
            let offset = u64::from(lo & 0xffff | hi & 0xffff_0000) | (hi64 << 32);
            let cs = self.code_segment(env, (lo >> 16) as u16)?;
            let old_sp = self.gpr[crate::gpr::SP];
            let old_ss = u64::from(self.seg[seg::SS].selector);
            let old_cs = u64::from(self.seg[seg::CS].selector);
            let old_ip = self.ip;
            let old_flags = u64::from(self.flags);
            let old_cpl = self.cpl();
            let new_cpl = (cs.selector & 3) as u8;
            let ist = (hi & 7) as u64;
            if ist != 0 {
                let ist_addr = self.tr.base.wrapping_add(0x24 + (ist - 1) * 8);
                self.gpr[crate::gpr::SP] = self.read_supervisor_linear(env, ist_addr, Width::B8)?;
                self.seg[seg::SS] = Segment::default();
            } else if new_cpl < old_cpl {
                let rsp_addr = self.tr.base.wrapping_add(4 + u64::from(new_cpl) * 8);
                self.gpr[crate::gpr::SP] = self.read_supervisor_linear(env, rsp_addr, Width::B8)?;
                self.seg[seg::SS] = Segment::default();
            }
            // Switch to target CS (entering CPL 0) before pushing the frame.
            self.enter(cs, offset, Width::B8);
            // Align RSP to 16 bytes before pushing the 64-bit interrupt frame.
            self.gpr[crate::gpr::SP] &= !0xf;
            self.push(env, Width::B8, old_ss)?;
            self.push(env, Width::B8, old_sp)?;
            self.push(env, Width::B8, old_flags)?;
            self.push(env, Width::B8, old_cs)?;
            self.push(env, Width::B8, old_ip)?;
            if let Some(code) = error_code {
                self.push(env, Width::B8, u64::from(code))?;
            }
            let trap_gate = gate_type & 1 != 0;
            self.flags &= !(TF | NT | RF | if trap_gate { 0 } else { IF });
            return Ok(());
        }
        let entry = u64::from(vector) * 8;
        if entry + 7 > u64::from(self.idtr.limit) {
            return Err(Fault::GeneralProtection(bad_gate).into());
        }
        let at = self.idtr.base.wrapping_add(entry) & 0xffff_ffff;
        let lo = self.read_supervisor_linear(env, at, Width::B4)? as u32;
        let hi = self.read_supervisor_linear(env, at + 4, Width::B4)? as u32;
        // 6 and 7 are the 16-bit interrupt and trap gates, 14 and 15 the
        // 32-bit ones. Bit 0 set means trap: interrupts stay enabled.
        let (width, offset) = match hi >> 8 & 0x1f {
            6 | 7 => (Width::B2, lo & 0xffff),
            14 | 15 => (Width::B4, lo & 0xffff | hi & 0xffff_0000),
            5 => return unimplemented("interrupt through a task gate"),
            _ => return Err(Fault::GeneralProtection(bad_gate).into()),
        };
        if hi & 1 << 15 == 0 {
            return Err(Fault::NotPresent(bad_gate).into());
        }
        let old_cpl = u16::from(self.cpl());
        if software && old_cpl > ((hi >> 13) & 3) as u16 {
            return Err(Fault::GeneralProtection(bad_gate).into());
        }
        let selector = (lo >> 16) as u16;
        let target = self.code_descriptor(env, selector)?;
        if target.dpl() > old_cpl {
            return Err(Fault::GeneralProtection(selector & !3).into());
        }
        let cpl = if target.conforming() {
            old_cpl
        } else {
            target.dpl()
        };
        let cs = target.segment((selector & !3) | cpl);
        let old_cs = self.seg[seg::CS].selector;
        if cpl < old_cpl {
            // Legacy gates use SS:ESP from the TSS, not the interrupted user
            // stack. The TSS format is independent of the gate operand size.
            let tss = self.descriptor(env, self.tr.selector)?;
            let (slot, word) = match tss.system_type() {
                1 | 3 => (2 + 4 * u64::from(cpl), Width::B2),
                9 | 11 => (4 + 8 * u64::from(cpl), Width::B4),
                _ => return Err(Fault::InvalidTss(self.tr.selector & !3).into()),
            };
            if slot + word.bytes() + 1 > u64::from(self.tr.limit) {
                return Err(Fault::InvalidTss(self.tr.selector & !3).into());
            }
            let at = self.tr.base.wrapping_add(slot);
            let sp = self.read_supervisor_linear(env, at, word)?;
            let ss = self.read_supervisor_linear(env, at + word.bytes(), Width::B2)? as u16;
            let stack = self.descriptor(env, ss).map_err(|trap| match trap {
                crate::Trap::Fault(Fault::GeneralProtection(code)) => {
                    crate::Trap::Fault(Fault::InvalidTss(code))
                }
                other => other,
            })?;
            if ss & !3 == 0
                || ss & 3 != cpl
                || stack.dpl() != cpl
                || !stack.is_memory()
                || stack.is_code()
                || !stack.rw()
            {
                return Err(Fault::InvalidTss(ss & !3).into());
            }
            if !stack.present() {
                return Err(Fault::StackSegment(ss & !3).into());
            }
            let old_ss = self.seg[seg::SS].selector;
            let old_sp = self.gpr[crate::gpr::SP];
            self.seg[seg::SS] = stack.segment(ss);
            self.seg[seg::CS] = cs;
            self.set_stack_pointer(sp);
            self.push(env, width, u64::from(old_ss))?;
            self.push(env, width, old_sp)?;
        }
        self.push(env, width, u64::from(self.flags))?;
        self.push(env, width, u64::from(old_cs))?;
        self.push(env, width, self.ip)?;
        if let Some(code) = error_code {
            self.push(env, width, u64::from(code))?;
        }
        let trap_gate = hi >> 8 & 1 != 0;
        self.flags &= !(TF | NT | RF | if trap_gate { 0 } else { IF });
        self.enter(cs, u64::from(offset), width);
        Ok(())
    }

    pub(crate) fn interrupt_return(&mut self, env: &mut impl Env, width: Width) -> Exec {
        if self.protected() && self.flags & NT != 0 {
            return unimplemented("IRET to a nested task");
        }
        let offset = self.pop(env, width)?;
        let selector = self.pop(env, width)? as u16;
        let flags = self.pop(env, width)? as u32;
        if self.protected() && flags & VM != 0 {
            return unimplemented("IRET to virtual-8086 mode");
        }
        if self.long_mode() {
            let new_sp = self.pop(env, width)?;
            let new_ss = self.pop(env, width)? as u16;
            let cs = self.code_segment(env, selector)?;
            self.enter(cs, offset, width);
            self.set_flags(flags, width, WRITABLE | RF);
            self.gpr[crate::gpr::SP] = new_sp;
            if new_ss & !3 != 0 {
                self.load_segment(env, seg::SS, new_ss)?;
            } else {
                self.seg[seg::SS] = Segment {
                    selector: new_ss,
                    ..Segment::default()
                };
            }
            return Ok(());
        }
        let cs = if self.protected() {
            let target = self.code_descriptor(env, selector)?;
            let level = selector & 3;
            if level < u16::from(self.cpl())
                || target.dpl() > level
                || (!target.conforming() && target.dpl() != level)
            {
                return Err(Fault::GeneralProtection(selector & !3).into());
            }
            target.segment(selector)
        } else {
            self.code_segment(env, selector)?
        };
        if self.protected() && selector & 3 > u16::from(self.cpl()) {
            let sp = self.pop(env, width)?;
            let ss = self.pop(env, width)? as u16;
            if ss & 3 != selector & 3 || self.descriptor(env, ss)?.dpl() != selector & 3 {
                return Err(Fault::GeneralProtection(ss & !3).into());
            }
            self.load_segment(env, seg::SS, ss)?;
            self.set_stack_pointer(sp);
        }
        self.enter(cs, offset, width);
        self.set_flags(flags, width, WRITABLE | RF);
        Ok(())
    }

    /// Replaces the low `width` bits of EFLAGS, limited to `writable`.
    pub(crate) fn set_flags(&mut self, value: u32, width: Width, writable: u32) {
        let mask = writable & width.mask() as u32;
        self.flags = self.flags & !mask | value & mask | 2;
    }

    pub(crate) fn pop_flags(&mut self, env: &mut impl Env, width: Width) -> Exec {
        let value = self.pop(env, width)? as u32;
        self.set_flags(value, width, WRITABLE);
        self.flags &= !RF;
        Ok(())
    }
}

/// Offsets in the state save area, which ends at SMBASE + FFFFh. The general
/// registers, segment selectors and control fields are where a 32-bit Intel
/// processor documents them. Descriptor caches, the table registers and CR4
/// sit in the area the documentation leaves reserved, in this model's own
/// layout: a handler has no business there.
mod save {
    pub const GPR64: u64 = 0xfd00;
    pub const RIP64: u64 = 0xfd80;
    pub const HIDDEN_SEGMENTS: u64 = 0xfe00;
    pub const GDTR: u64 = 0xfe48;
    pub const IDTR: u64 = 0xfe50;
    pub const CR4: u64 = 0xfe58;
    pub const EFER: u64 = 0xfe5c;
    pub const SMBASE: u64 = 0xfef8;
    pub const REVISION: u64 = 0xfefc;
    pub const IO_RESTART: u64 = 0xff00;
    pub const AUTO_HALT_RESTART: u64 = 0xff02;
    pub const IO_EDI: u64 = 0xff04;
    pub const IO_ECX: u64 = 0xff08;
    pub const IO_ESI: u64 = 0xff0c;
    pub const IO_EIP: u64 = 0xff10;
    pub const SELECTORS: u64 = 0xffa8;
    pub const DR7: u64 = 0xffc8;
    pub const DR6: u64 = 0xffcc;
    pub const GENERAL: u64 = 0xffd0;
    pub const EIP: u64 = 0xfff0;
    pub const EFLAGS: u64 = 0xfff4;
    pub const CR3: u64 = 0xfff8;
    pub const CR0: u64 = 0xfffc;
}

/// Revision 2 of the legacy 32-bit save map (P6 / Pentium M / Yonah), with
/// I/O restart (bit 16) and SMBASE relocation (bit 17).
const SMM_REVISION_LEGACY: u64 = 0x0003_0002;
/// Intel EM64T100 save map revision (Core 2 / Merom and newer 64-bit CPUs).
const SMM_REVISION_EM64T: u64 = 0x0003_0100;

impl Cpu {
    /// Takes a system management interrupt: saves the processor state below
    /// SMBASE + 10000h and starts the handler at SMBASE + 8000h in a flat
    /// 16-bit environment. A halted processor is woken for the duration.
    pub fn enter_smm(&mut self, env: &mut impl Env) {
        self.flush_tlb();
        let base = self.smbase;
        match self.smm_format {
            crate::SmmFormat::Amd64 => {
                // AMD64 APM Vol 2 Table 10-1 SMM State-Save Area (SMBASE + 0xfe00..0xffff).
                for (index, segment) in self.seg.iter().enumerate() {
                    let off = base + 0xfe00 + 16 * index as u64;
                    let base_type: u16 = if index == seg::CS { 0x009b } else { 0x0093 };
                    let attrib: u16 = base_type
                        | if segment.big { 1 << 14 } else { 0 }
                        | if segment.long { 1 << 13 } else { 0 };
                    env.mem_write(off, Width::B2, segment.selector.into());
                    env.mem_write(off + 2, Width::B2, attrib.into());
                    env.mem_write(off + 4, Width::B4, segment.limit.into());
                    env.mem_write(off + 8, Width::B8, segment.base);
                }
                // GDTR (+0xfe60), LDTR (+0xfe70), IDTR (+0xfe80), TR (+0xfe90).
                env.mem_write(base + 0xfe64, Width::B2, self.gdtr.limit.into());
                env.mem_write(base + 0xfe68, Width::B8, self.gdtr.base);
                env.mem_write(base + 0xfe70, Width::B2, self.ldtr.selector.into());
                env.mem_write(base + 0xfe72, Width::B2, 0x0082);
                env.mem_write(base + 0xfe74, Width::B4, self.ldtr.limit.into());
                env.mem_write(base + 0xfe78, Width::B8, self.ldtr.base);
                env.mem_write(base + 0xfe84, Width::B2, self.idtr.limit.into());
                env.mem_write(base + 0xfe88, Width::B8, self.idtr.base);
                env.mem_write(base + 0xfe90, Width::B2, self.tr.selector.into());
                env.mem_write(base + 0xfe92, Width::B2, 0x008b);
                env.mem_write(base + 0xfe94, Width::B4, self.tr.limit.into());
                env.mem_write(base + 0xfe98, Width::B8, self.tr.base);
                env.mem_write(base + 0xfec8, Width::B1, 0); // IO_RESTART
                env.mem_write(base + 0xfec9, Width::B1, self.halted.into()); // AUTO_HALT_RESTART
                env.mem_write(base + 0xfed0, Width::B8, self.efer);
                env.mem_write(base + 0xfefc, Width::B4, 0x0003_0064); // AMD64 SMM Revision ID
                env.mem_write(base + 0xff00, Width::B4, base);
                env.mem_write(base + 0xff48, Width::B8, self.cr4);
                env.mem_write(base + 0xff50, Width::B8, self.cr3);
                env.mem_write(base + 0xff58, Width::B8, self.cr0);
                env.mem_write(base + 0xff60, Width::B8, self.dr[7]);
                env.mem_write(base + 0xff68, Width::B8, self.dr[6]);
                env.mem_write(base + 0xff70, Width::B8, self.flags.into());
                env.mem_write(base + 0xff78, Width::B8, self.ip);
                for (index, value) in self.gpr.iter().enumerate() {
                    env.mem_write(base + 0xfff8 - 8 * index as u64, Width::B8, *value);
                }
            }
            crate::SmmFormat::Intel => {
                for (index, value) in self.gpr.iter().enumerate() {
                    env.mem_write(base + save::GPR64 + 8 * index as u64, Width::B8, *value);
                }
                env.mem_write(base + save::RIP64, Width::B8, self.ip);
                let mut put =
                    |offset: u64, value: u64| env.mem_write(base + offset, Width::B4, value);
                for (index, value) in self.gpr[..8].iter().enumerate() {
                    put(save::GENERAL + 4 * index as u64, *value);
                }
                for (index, segment) in self.seg.iter().enumerate() {
                    let hidden = save::HIDDEN_SEGMENTS + 12 * index as u64;
                    put(save::SELECTORS + 4 * index as u64, segment.selector.into());
                    put(hidden, segment.base);
                    put(hidden + 4, segment.limit.into());
                    put(
                        hidden + 8,
                        u64::from(segment.big) | (u64::from(segment.long) << 1),
                    );
                }
                put(save::GDTR, self.gdtr.base);
                put(save::GDTR + 4, self.gdtr.limit.into());
                put(save::IDTR, self.idtr.base);
                put(save::IDTR + 4, self.idtr.limit.into());
                put(save::CR4, self.cr4);
                put(save::EFER, self.efer);
                let revision = if self.efer & crate::cpu::EFER_LME != 0 {
                    SMM_REVISION_EM64T
                } else {
                    SMM_REVISION_LEGACY
                };
                put(save::SMBASE, base);
                put(save::REVISION, revision);
                put(save::DR7, self.dr[7]);
                put(save::DR6, self.dr[6]);
                put(save::EIP, self.ip);
                put(save::EFLAGS, self.flags.into());
                put(save::CR3, self.cr3);
                put(save::CR0, self.cr0);
                let (io_edi, io_ecx, io_esi, io_eip) = match self.last_io {
                    Some(io) => (io.edi, io.ecx, io.esi, io.ip),
                    None => (0, 0, 0, 0),
                };
                put(save::IO_EDI, io_edi);
                put(save::IO_ECX, io_ecx);
                put(save::IO_ESI, io_esi);
                put(save::IO_EIP, io_eip);
                env.mem_write(base + save::IO_RESTART, Width::B2, 0);
                env.mem_write(
                    base + save::AUTO_HALT_RESTART,
                    Width::B2,
                    self.halted.into(),
                );
            }
        }

        let flat = Segment {
            limit: 0xffff_ffff,
            ..Segment::default()
        };
        self.seg = [flat; 6];
        self.seg[seg::CS] = Segment {
            selector: (base >> 4) as u16,
            base,
            ..flat
        };
        self.ip = 0x8000;
        self.flags = 2;
        // Protection, emulation, task-switched and paging off.
        self.cr0 &= !0x8000_000d;
        self.cr4 = 0;
        self.efer &= !crate::cpu::EFER_LMA;
        self.dr[7] = 0x400;
        self.halted = false;
        self.interrupt_shadow = false;
        self.smm = true;
        env.cr0_written(self.cr0);
    }

    /// RSM: back to what the SMI interrupted, from the state save area as
    /// the handler left it. That includes a new SMBASE.
    pub(crate) fn resume_from_smm(&mut self, env: &mut impl Env) -> Exec {
        if !self.smm {
            return Err(Fault::InvalidOpcode.into());
        }
        let base = self.smbase;
        if self.smm_format == crate::SmmFormat::Amd64 {
            for (index, seg) in self.seg.iter_mut().enumerate() {
                let off = base + 0xfe00 + 16 * index as u64;
                let selector = env.mem_read(off, Width::B2) as u16;
                let attrib = env.mem_read(off + 2, Width::B2) as u16;
                let limit = env.mem_read(off + 4, Width::B4) as u32;
                let seg_base = env.mem_read(off + 8, Width::B8);
                *seg = Segment {
                    selector,
                    base: seg_base,
                    limit,
                    big: attrib & (1 << 14) != 0,
                    long: attrib & (1 << 13) != 0,
                };
            }
            self.gdtr = crate::Table {
                base: env.mem_read(base + 0xfe68, Width::B8),
                limit: env.mem_read(base + 0xfe64, Width::B2) as u16,
            };
            self.ldtr = Segment {
                selector: env.mem_read(base + 0xfe70, Width::B2) as u16,
                base: env.mem_read(base + 0xfe78, Width::B8),
                limit: env.mem_read(base + 0xfe74, Width::B4) as u32,
                big: false,
                long: false,
            };
            self.idtr = crate::Table {
                base: env.mem_read(base + 0xfe88, Width::B8),
                limit: env.mem_read(base + 0xfe84, Width::B2) as u16,
            };
            self.tr = Segment {
                selector: env.mem_read(base + 0xfe90, Width::B2) as u16,
                base: env.mem_read(base + 0xfe98, Width::B8),
                limit: env.mem_read(base + 0xfe94, Width::B4) as u32,
                big: false,
                long: false,
            };
            self.halted = env.mem_read(base + 0xfec9, Width::B1) & 1 != 0;
            self.efer = env.mem_read(base + 0xfed0, Width::B8);
            self.smbase = env.mem_read(base + 0xff00, Width::B4);
            self.cr4 = env.mem_read(base + 0xff48, Width::B8);
            self.cr3 = env.mem_read(base + 0xff50, Width::B8);
            self.cr0 = env.mem_read(base + 0xff58, Width::B8);
            self.dr[7] = env.mem_read(base + 0xff60, Width::B8);
            self.dr[6] = env.mem_read(base + 0xff68, Width::B8);
            self.flags = env.mem_read(base + 0xff70, Width::B8) as u32 | 2;
            self.ip = env.mem_read(base + 0xff78, Width::B8);
            for (index, reg) in self.gpr.iter_mut().enumerate() {
                *reg = env.mem_read(base + 0xfff8 - 8 * index as u64, Width::B8);
            }
            if self.cr0 & crate::cpu::CR0_PG != 0 && self.efer & crate::cpu::EFER_LME != 0 {
                self.efer |= crate::cpu::EFER_LMA;
            } else {
                self.efer &= !crate::cpu::EFER_LMA;
            }
            self.smm = false;
            self.flush_tlb();
            env.cr0_written(self.cr0);
            return Ok(());
        }
        let rip64 = env.mem_read(base + save::RIP64, Width::B8);
        for (index, reg) in self.gpr.iter_mut().enumerate() {
            *reg = env.mem_read(base + save::GPR64 + 8 * index as u64, Width::B8);
        }
        let mut get = |offset: u64| env.mem_read(base + offset, Width::B4);
        self.efer = get(save::EFER);
        if self.efer & crate::cpu::EFER_LME == 0 {
            for (index, reg) in self.gpr[..8].iter_mut().enumerate() {
                *reg = get(save::GENERAL + 4 * index as u64);
            }
        }
        for (index, seg) in self.seg.iter_mut().enumerate() {
            let hidden = save::HIDDEN_SEGMENTS + 12 * index as u64;
            let flags_bits = get(hidden + 8);
            *seg = Segment {
                selector: get(save::SELECTORS + 4 * index as u64) as u16,
                base: get(hidden),
                limit: get(hidden + 4) as u32,
                big: flags_bits & 1 != 0,
                long: flags_bits & 2 != 0,
            };
        }
        self.gdtr = crate::Table {
            base: get(save::GDTR),
            limit: get(save::GDTR + 4) as u16,
        };
        self.idtr = crate::Table {
            base: get(save::IDTR),
            limit: get(save::IDTR + 4) as u16,
        };
        self.cr4 = get(save::CR4);
        self.efer = get(save::EFER);
        self.smbase = get(save::SMBASE);
        self.dr[7] = get(save::DR7);
        self.dr[6] = get(save::DR6);
        let eip = if self.efer & crate::cpu::EFER_LME != 0 {
            rip64
        } else {
            get(save::EIP)
        };
        let io_eip = get(save::IO_EIP);
        self.flags = get(save::EFLAGS) as u32 | 2;
        self.cr3 = get(save::CR3);
        self.cr0 = get(save::CR0);
        if self.cr0 & crate::cpu::CR0_PG != 0 && self.efer & crate::cpu::EFER_LME != 0 {
            self.efer |= crate::cpu::EFER_LMA;
        } else {
            self.efer &= !crate::cpu::EFER_LMA;
        }
        self.ip = if env.mem_read(base + save::IO_RESTART, Width::B2) == 0xff {
            io_eip
        } else {
            eip
        };
        self.halted = env.mem_read(base + save::AUTO_HALT_RESTART, Width::B2) & 1 != 0;
        self.smm = false;
        self.flush_tlb();
        env.cr0_written(self.cr0);
        Ok(())
    }
}
