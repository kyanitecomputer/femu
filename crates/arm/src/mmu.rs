//! ARMv6 (VMSAv6) short-descriptor MMU translation and software TLB.

use femu_bus::Width;

use crate::Env;
use crate::cp15::{Cp15, SCTLR_R, SCTLR_S};
#[cfg(verus_only)]
use vstd::prelude::*;

/// Fault status codes (FS[3:0] in DFSR/IFSR).
const FAULT_TRANSLATION_SECTION: u32 = 0x5;
const FAULT_TRANSLATION_PAGE: u32 = 0x7;
const FAULT_DOMAIN_SECTION: u32 = 0x9;
const FAULT_DOMAIN_PAGE: u32 = 0xb;
const FAULT_PERMISSION_SECTION: u32 = 0xd;
const FAULT_PERMISSION_PAGE: u32 = 0xf;

/// Access type for MMU translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    Read,
    Write,
    Fetch,
}

/// Fault returned on an MMU translation or permission failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmuFault {
    pub fsr: u32,
    pub far: u32,
}

#[derive(Clone, Copy, Default)]
struct TlbEntry {
    /// Virtual 4 KiB page number (`va >> 12`), or `u32::MAX` if invalid.
    vpn: u32,
    /// Physical base (`pa & !0xfff`).
    pfn: u32,
    /// Page-table permissions (independent of DACR Manager override):
    /// bit 0 = priv R, bit 1 = priv W, bit 2 = user R, bit 3 = user W, bit 4 = XN.
    perms: u8,
    /// ARMv6 domain number (0..15), checked against live `CP15.DACR` on TLB hit.
    domain: u8,
}

#[cfg(not(kani))]
const TLB_SIZE: usize = 1024;
// Direct-mapped proof properties are independent of table size; 4 keeps CBMC fast.
#[cfg(kani)]
const TLB_SIZE: usize = 4;

pub struct Tlb {
    entries: [TlbEntry; TLB_SIZE],
}

#[cfg(verus_only)]
verus! {
    #[verifier::type_invariant]
    spec fn valid_tlb_domains(tlb: Tlb) -> bool {
        forall|i: int| 0 <= i < TLB_SIZE ==> (#[trigger] tlb.entries[i]).domain <= 15
    }
}

impl Default for Tlb {
    fn default() -> Self {
        Self {
            entries: [TlbEntry {
                vpn: u32::MAX,
                pfn: 0,
                perms: 0,
                domain: 0,
            }; TLB_SIZE],
        }
    }
}

impl Tlb {
    pub fn flush(&mut self) {
        #[cfg(verus_only)]
        proof! {
            use_type_invariant(&*self);
        }
        let mut i = 0;
        #[cfg_attr(verus_only, verus_spec(
            invariant
                i <= TLB_SIZE,
                forall|j: int| 0 <= j < TLB_SIZE ==> (#[trigger] self.entries[j]).domain <= 15,
            decreases TLB_SIZE - i,
        ))]
        while i < TLB_SIZE {
            self.entries[i].vpn = u32::MAX;
            i += 1;
        }
    }

    /// Translates `va` to a physical address, consulting the TLB first and walking
    /// ARMv6 page tables on miss.
    #[inline]
    pub fn translate(
        &mut self,
        cp15: &Cp15,
        env: &mut impl Env,
        va: u32,
        kind: AccessKind,
        privileged: bool,
    ) -> Result<u32, MmuFault> {
        if !cp15.mmu_enabled() {
            return Ok(va);
        }
        // FCSE translation for addresses < 32 MiB.
        let mva = if va < 0x0200_0000 {
            va | cp15.fcseidr
        } else {
            va
        };

        let vpn = mva >> 12;
        let mask = TLB_SIZE - 1;
        let idx = (vpn as usize) & mask;
        #[cfg(verus_only)]
        proof! {
            assert(idx <= mask) by (bit_vector)
                requires idx == (vpn as usize) & mask;
        }
        let entry = self.entries[idx];
        if entry.vpn == vpn {
            #[cfg(verus_only)]
            proof! {
                use_type_invariant(&*self);
                assert(entry.domain <= 15);
            }
            let dom_ctrl = (cp15.dacr >> (u32::from(entry.domain) * 2)) & 0x3;
            if dom_ctrl == 3 || (dom_ctrl == 1 && check_perms(entry.perms, kind, privileged)) {
                return Ok(entry.pfn | (mva & 0xfff));
            }
        }

        self.fill(cp15, env, mva, kind, privileged)
    }

    /// Walks the page tables for an address the TLB did not answer.
    #[cold]
    fn fill(
        &mut self,
        cp15: &Cp15,
        env: &mut impl Env,
        mva: u32,
        kind: AccessKind,
        privileged: bool,
    ) -> Result<u32, MmuFault> {
        let vpn = mva >> 12;
        let mask = TLB_SIZE - 1;
        let idx = (vpn as usize) & mask;
        #[cfg(verus_only)]
        proof! {
            assert(idx <= mask) by (bit_vector)
                requires idx == (vpn as usize) & mask;
        }
        let is_write = kind == AccessKind::Write;
        let (pfn, perms, domain, is_page, cacheable) = walk(cp15, env, mva, is_write)?;
        let dom_ctrl = (cp15.dacr >> (domain * 2)) & 0x3;
        if dom_ctrl != 3 && !check_perms(perms, kind, privileged) {
            let status = if is_page {
                FAULT_PERMISSION_PAGE
            } else {
                FAULT_PERMISSION_SECTION
            };
            return Err(MmuFault {
                fsr: make_fsr(status, domain, is_write),
                far: mva,
            });
        }
        if cacheable {
            #[cfg(verus_only)]
            proof! {
                use_type_invariant(&*self);
            }
            self.entries[idx] = TlbEntry {
                vpn,
                pfn,
                perms,
                domain: domain as u8,
            };
        }
        Ok(pfn | (mva & 0xfff))
    }
}

#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        r == (status | (domain << 4u32) | if write { 1u32 << 11u32 } else { 0u32 }),
))]
pub(crate) fn make_fsr(status: u32, domain: u32, write: bool) -> u32 {
    status | (domain << 4) | if write { 1 << 11 } else { 0 }
}

#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        match kind {
            AccessKind::Read => r == (if privileged { perms & 0x01u8 != 0 } else { perms & 0x04u8 != 0 }),
            AccessKind::Write => r == (if privileged { perms & 0x02u8 != 0 } else { perms & 0x08u8 != 0 }),
            AccessKind::Fetch => r == (perms & 0x10u8 == 0 && if privileged { perms & 0x01u8 != 0 } else { perms & 0x04u8 != 0 }),
        },
))]
pub(crate) fn check_perms(perms: u8, kind: AccessKind, privileged: bool) -> bool {
    match kind {
        AccessKind::Read => {
            if privileged {
                perms & 0x01 != 0
            } else {
                perms & 0x04 != 0
            }
        }
        AccessKind::Write => {
            if privileged {
                perms & 0x02 != 0
            } else {
                perms & 0x08 != 0
            }
        }
        AccessKind::Fetch => {
            if perms & 0x10 != 0 {
                return false;
            }
            if privileged {
                perms & 0x01 != 0
            } else {
                perms & 0x04 != 0
            }
        }
    }
}

#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        r == (match (apx & 1u32, ap & 3u32) {
            (0u32, 0u32) => 0x00u8,
            (0u32, 1u32) => 0x03u8,
            (0u32, 2u32) => 0x07u8,
            (0u32, 3u32) => 0x0fu8,
            (1u32, 1u32) => 0x01u8,
            (1u32, 2u32) | (1u32, 3u32) => 0x05u8,
            _ => 0x00u8,
        } | if xn { 0x10u8 } else { 0x00u8 }),
))]
pub(crate) fn ap_to_perms(ap: u32, apx: u32, xn: bool) -> u8 {
    let base = match (apx & 1, ap & 3) {
        (0, 0) => 0x00,          // No access
        (0, 1) => 0x03,          // Priv RW, User none
        (0, 2) => 0x07,          // Priv RW, User R
        (0, 3) => 0x0f,          // Priv RW, User RW
        (1, 1) => 0x01,          // Priv R, User none
        (1, 2) | (1, 3) => 0x05, // Priv R, User R
        _ => 0x00,
    };
    base | if xn { 0x10 } else { 0x00 }
}

/// Permissions of an entry without the bits ARMv6 added. On ARMv5, `SCTLR` S and
/// R turn "no access" into read-only.
#[cfg_attr(verus_only, verus_spec())]
fn legacy_perms(cp15: &Cp15, ap: u32) -> u8 {
    if cp15.is_v5() && ap == 0 {
        if cp15.sctlr & SCTLR_R != 0 {
            return 0x05; // Priv R, User R
        }
        if cp15.sctlr & SCTLR_S != 0 {
            return 0x01; // Priv R, User none
        }
    }
    ap_to_perms(ap, 0, false)
}

/// Walks the ARMv6 1st/2nd-level short-descriptor tables and returns
/// `(pfn, perms, domain, is_page, cacheable)`.
///
/// Small-page entries under `XP=0` with differing 1 KiB subpage AP fields
/// are marked uncacheable because the TLB stores one permission byte per
/// 4 KiB page. Large pages (16 KiB subpages) and uniform small pages are
/// always cached.
#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        r matches Ok((_, _, d, _, _)) ==> d <= 15,
))]
fn walk(
    cp15: &Cp15,
    env: &mut impl Env,
    mva: u32,
    write: bool,
) -> Result<(u32, u8, u32, bool, bool), MmuFault> {
    let ttbcr = cp15.ttbcr;
    let n = ttbcr & 0x7;
    #[cfg(verus_only)]
    proof! {
        assert(n <= 7) by (bit_vector)
            requires n == ttbcr & 0x7;
    }
    let use_ttbr0 = n == 0 || (mva >> (32 - n)) == 0;
    let l1_base = if use_ttbr0 {
        cp15.ttbr0 & (0xffff_ffffu32 << (14 - n))
    } else {
        cp15.ttbr1 & 0xffff_c000
    };
    let l1_index = (mva >> 20) & 0xfff;
    let l1_addr = l1_base | (l1_index << 2);
    let l1 = env.read_phys(l1_addr, Width::B4);
    let is_super = !cp15.is_v5() && (l1 & 0x3) == 0x2 && (l1 & (1 << 18)) != 0;
    // On ARMv6 supersections, bits [8:5] carry extended PA bits; domain is 0.
    let domain = if is_super { 0 } else { (l1 >> 5) & 0xf };
    #[cfg(verus_only)]
    proof! {
        let shifted = l1 >> 5;
        assert(domain <= 15) by (bit_vector)
            requires domain == 0u32 || domain == (shifted & 0xfu32);
    }
    let dom_ctrl = (cp15.dacr >> (domain * 2)) & 0x3;

    match l1 & 0x3 {
        // Section or Supersection
        0x2 => {
            if dom_ctrl == 0 || dom_ctrl == 2 {
                return Err(MmuFault {
                    fsr: make_fsr(FAULT_DOMAIN_SECTION, domain, write),
                    far: mva,
                });
            }
            let pa = if is_super {
                (l1 & 0xff00_0000) | (mva & 0x00ff_ffff)
            } else {
                (l1 & 0xfff0_0000) | (mva & 0x000f_ffff)
            };
            let ap = (l1 >> 10) & 0x3;
            let perms = if cp15.xp_enabled() {
                ap_to_perms(ap, (l1 >> 15) & 1, l1 & (1 << 4) != 0)
            } else {
                legacy_perms(cp15, ap)
            };
            Ok((pa & !0xfff, perms, domain, false, true))
        }
        // Coarse page table
        0x1 => {
            if dom_ctrl == 0 || dom_ctrl == 2 {
                return Err(MmuFault {
                    fsr: make_fsr(FAULT_DOMAIN_PAGE, domain, write),
                    far: mva,
                });
            }
            let l2_base = l1 & 0xffff_fc00;
            let l2_index = (mva >> 12) & 0xff;
            let l2_addr = l2_base | (l2_index << 2);
            let l2 = env.read_phys(l2_addr, Width::B4);
            let xp = cp15.xp_enabled();
            match l2 & 0x3 {
                // Fault
                0x0 => Err(MmuFault {
                    fsr: make_fsr(FAULT_TRANSLATION_PAGE, domain, write),
                    far: mva,
                }),
                // Large page (64 KiB)
                0x1 => {
                    let pa = (l2 & 0xffff_0000) | (mva & 0xffff);
                    let perms = if xp {
                        let ap = (l2 >> 4) & 0x3;
                        let apx = (l2 >> 9) & 1;
                        let xn = l2 & (1 << 15) != 0;
                        ap_to_perms(ap, apx, xn)
                    } else {
                        let sub = (mva >> 14) & 0x3;
                        #[cfg(verus_only)]
                        proof! {
                            let shifted = mva >> 14;
                            assert(sub <= 3) by (bit_vector)
                                requires sub == shifted & 0x3u32;
                        }
                        let ap = (l2 >> (4 + sub * 2)) & 0x3;
                        legacy_perms(cp15, ap)
                    };
                    Ok((pa & !0xfff, perms, domain, true, true))
                }
                // Small page (4 KiB): 0x2 or 0x3 (XN bit in bit 0 when XP=1)
                _ => {
                    let pa = (l2 & 0xffff_f000) | (mva & 0xfff);
                    let (perms, cacheable) = if xp {
                        let ap = (l2 >> 4) & 0x3;
                        let apx = (l2 >> 9) & 1;
                        let xn = l2 & 1 != 0;
                        (ap_to_perms(ap, apx, xn), true)
                    } else {
                        let aps = (l2 >> 4) & 0xff;
                        #[cfg(verus_only)]
                        proof! {
                            let low = aps & 3u32;
                            assert(low <= 3) by (bit_vector)
                                requires low == aps & 3u32;
                        }
                        let uniform = aps == (aps & 3) * 0x55;
                        let sub = (mva >> 10) & 0x3;
                        #[cfg(verus_only)]
                        proof! {
                            let shifted = mva >> 10;
                            assert(sub <= 3) by (bit_vector)
                                requires sub == shifted & 0x3u32;
                        }
                        let ap = (aps >> (sub * 2)) & 0x3;
                        (legacy_perms(cp15, ap), uniform)
                    };
                    Ok((pa & !0xfff, perms, domain, true, cacheable))
                }
            }
        }
        // Fault or Fine page table (unused on ARMv6 Linux)
        _ => Err(MmuFault {
            fsr: make_fsr(FAULT_TRANSLATION_SECTION, domain, write),
            far: mva,
        }),
    }
}
