//! AMD Phoenix (Ryzen 7040/8040, Family 19h Model 75h, Zen 4) processor and
//! SoC chipset model.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write;
use std::ops::Range;
use std::rc::Rc;

use femu_bus::{AddressMap, Clock, Device, Hit, Latch, Line, Ram, Width};
use femu_i2c::{DESIGNWARE_MMIO_LEN, DesignWareConfig, DesignWareI2c, I2cBus, I2cSpeed};
use femu_nvme::{self as nvme, Nvme};
use femu_pc::cmos::Cmos;
use femu_pc::hpet::Hpet;
use femu_pc::ioapic::IoApic;
use femu_pc::pic::Pic;
use femu_pc::pit::Pit;
use femu_pc::{Access, Chipset, CpuModel, CpuTopology, CpuVendor, MsrSpec};
use femu_pci::cxl::{CXL_CHBCR_LEN, CxlPort, CxlType3State};
use femu_pci::{
    Bdf, CMD_BUS_MASTER, CMD_INTX_DISABLE, CMD_MEM_ENABLE, ConfigAddress, Header, Identity,
    PcieFunction,
};
use femu_spi::{AmdSpi100Config, AmdSpi100Controller, NorFlash, NorFlashConfig};
use femu_usb::{XHCI_MMIO_LEN, XhciConfig, XhciController};

use crate::apob::{self, HoleType, MemoryHole};
use crate::fabric::{
    CoreCount, DfNode, EcamAddr, HostBridge as FabricHostBridge, IommuPci as FabricIommuPci,
    IommuSlot, PciSegBus, RootBridgeSlot, ServerFabric, SocketCount, SocketTopology, decode_ecam,
};
use crate::fch::{
    AcpiPmTimer, AmdSmbus, AmdTpm, ApmPort, Cf9Reset, EspiSlaveCfg, FchEspiMmio, FchPmioPort,
    FchSmiStatusMmio, FchUarts, PciIntr, PostPort, SerialIrq, SwSmiState,
};
use crate::gpio::{AMD_GPIO_MMIO_LEN, AmdGpio};
use crate::iommu::{AmdIommu, IommuTranslator};
use crate::psp_boot::PspBootImage;
use crate::smn::{
    AmdSoc, IOMMU_CAP_HEADER_DEFAULT, IOMMU_CAP_MISC_DEFAULT, IOMMU_CAP_SMN_BASE, MpioTransferAsk,
    PowerTable, Retrain, Smn, psp_cmd_name,
};

/// Default CXL Host Bridge Component Registers (CHBCR, 64 KiB) base on RB0.
pub const CXL_CHBCR_BASE: u64 = 0xfe60_0000;

/// AMD IOMMU MMIO window size (512 KiB, matching AMD PPR 55570 D00F2x044).
const IOMMU_MMIO_LEN: u64 = 0x8_0000;

/// AMD Ryzen 9 8945HS (Phoenix / Hawk Point, Family 19h Model 75h Stepping 2).
pub const SIGNATURE: u32 = 0x00a7_0f52;

const AMD_VENDOR: u16 = 0x1022;

/// Default low RAM size (2 GiB). Linux demand-pages the backing `Vec<u8>`.
pub const DEFAULT_TOM: u64 = 0x8000_0000;

/// Default ECAM (MMCONF) base programmed into `MSR_MMIO_CONF_BASE`.
pub const DEFAULT_MMCONF_BASE: u64 = 0xe000_0000;
const MMCONF_BUS_BITS: u64 = 8; // 256 buses (256 MiB)
const MMCONF_MSR_RESET: u64 = DEFAULT_MMCONF_BASE | (MMCONF_BUS_BITS << 2) | 1;

const MSR_MMIO_CONF_BASE: u32 = 0xc001_0058;

const CPUID: &[((u32, u32), [u32; 4])] = &[
    // Leaf 0: "AuthenticAMD", max basic leaf 0x10
    (
        (0x0, 0),
        [0x0000_0010, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    // Leaf 1: signature 00a70f52, SSE3..SSE4.2/AES/PCLMULQDQ/RDRAND/OSXSAVE,
    // FPU..SSE2/APIC/MTRR/PGE/PAE/MSR/TSC. FMA, AVX and F16C (ECX bits 12, 28,
    // 29) clear: the interpreter has no AVX. EBX[31:24] APIC ID and EBX[23:16]
    // logical processor count patched dynamically.
    ((0x1, 0), [SIGNATURE, 0x0010_0800, 0x4ed8_220b, 0x178b_fbff]),
    // Leaf 7.0: FSGSBASE, BMI1, SMEP, BMI2, RDSEED, ADX, SMAP, CLFLUSHOPT, SHA (AVX2 cleared)
    (
        (0x7, 0),
        [0x0000_0000, 0x219c_9189, 0x0040_0004, 0x0000_0000],
    ),
    // Leaf 5: MONITOR/MWAIT, 64-byte lines, one C0 and one C1 sub-state
    // (the 8945HS's values).
    (
        (0x5, 0),
        [0x0000_0040, 0x0000_0040, 0x0000_0003, 0x0000_0011],
    ),
    // Leaf 6: the APIC timer runs in every C-state (ARAT).
    (
        (0x6, 0),
        [0x0000_0004, 0x0000_0000, 0x0000_0000, 0x0000_0000],
    ),
    // Leaf 0xb: topology
    (
        (0xb, 0),
        [0x0000_0001, 0x0000_0002, 0x0000_0100, 0x0000_0000],
    ),
    (
        (0xb, 1),
        [0x0000_0004, 0x0000_0010, 0x0000_0201, 0x0000_0000],
    ),
    // Leaf 0xd.0..1: XSAVE of x87 and SSE state, 576 bytes. The interpreter has
    // no AVX, so there is no YMM component.
    (
        (0xd, 0),
        [0x0000_0003, 0x0000_0240, 0x0000_0240, 0x0000_0000],
    ),
    (
        (0xd, 1),
        [0x0000_0001, 0x0000_0240, 0x0000_0000, 0x0000_0000],
    ),
    // Extended leaf 0x8000_0000: "AuthenticAMD", max extended leaf 0x8000_0021
    (
        (0x8000_0000, 0),
        [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    // Leaf 0x8000_0001: signature + package nibble 5 in EBX, LM/NX/SYSCALL/RDTSCP/1GB pages in EDX.
    // SVM and SKINIT (ECX bits 2, 12) clear: no VMRUN or SKINIT.
    (
        (0x8000_0001, 0),
        [SIGNATURE, 0x5000_0000, 0x75c2_27fb, 0x2fd3_fbff],
    ),
    // Brand string: "AMD Ryzen 9 8945HS w/ Radeon 780M Graphics      "
    (
        (0x8000_0002, 0),
        [0x2044_4d41, 0x657a_7952, 0x2039_206e, 0x3534_3938],
    ),
    (
        (0x8000_0003, 0),
        [0x7720_5348, 0x6152_202f, 0x6e6f_6564, 0x3837_2020],
    ),
    (
        (0x8000_0004, 0),
        [0x4720_4d30, 0x6870_6172, 0x0073_6369, 0x0000_0000],
    ),
    // L1 cache
    (
        (0x8000_0005, 0),
        [0xff40_ff40, 0xff40_ff40, 0x2008_0140, 0x2008_0140],
    ),
    // L2 / L3 cache
    (
        (0x8000_0006, 0),
        [0x6000_6400, 0x6400_6400, 0x0400_6140, 0x0080_9140],
    ),
    // Advanced power management (invariant TSC)
    ((0x8000_0007, 0), [0, 0, 0, 0x0000_6599]),
    // Address sizes: 48-bit physical, 48-bit virtual (NC/ApicIdSize patched per core count)
    ((0x8000_0008, 0), [0x0000_3030, 0x3193_f257, 0x0000_4000, 0]),
    // SVM (0x8000_000a): revision 1, 32768 ASIDs, the 8945HS's features.
    // Unused while 0x8000_0001 ECX bit 2 is clear.
    (
        (0x8000_000a, 0),
        [0x0000_0001, 0x0000_8000, 0x0000_0000, 0x1ebf_9cff],
    ),
    // IBS (0x8000_001b): the 8945HS's features (PPR 57019 IbsIdEax, 0BFFh).
    ((0x8000_001b, 0), [0x0000_0bff, 0, 0, 0]),
    // Extended topology (0x8000_001e): ExtendedApicId/CoreId patched per core
    ((0x8000_001e, 0), [0, 0, 0, 0]),
    // SME/SEV (0x8000_001f): none active
    ((0x8000_001f, 0), [0, 0, 0, 0]),
];

fn cpuid(leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    let subleaf = match leaf {
        0x4 | 0x7 | 0xb | 0xd | 0x1f | 0x8000_001d | 0x8000_0026 => subleaf,
        _ => 0,
    };
    let entry = CPUID.iter().find(|(key, _)| *key == (leaf, subleaf));
    let mut regs = entry.map_or([0; 4], |(_, regs)| *regs);
    let per_socket = topology.cores_per_socket();
    let pkg_shift = topology.package_shift();
    let apic_id = topology.apic_id;
    let local_core = topology.local_apic_id() & 0xff;
    match leaf {
        0x1 => {
            regs[1] = (regs[1] & !0x00ff_0000) | ((per_socket & 0xff) << 16);
        }
        0xb => {
            match subleaf {
                // Subleaf 0 (SMT level): 1 logical processor per core (no SMT).
                0 => {
                    regs[0] = 0;
                    regs[1] = 1;
                    regs[3] = apic_id;
                }
                // Subleaf 1 (Core level): `per_socket` logical processors in package.
                1 => {
                    regs[0] = pkg_shift;
                    regs[1] = per_socket;
                    regs[3] = apic_id;
                }
                // Subleaves >= 2: level type 0, ECX[7:0] = subleaf, EDX = x2APIC ID.
                _ => {
                    regs = [0, 0, subleaf & 0xff, apic_id];
                }
            }
        }
        0x8000_0008 => {
            // ECX[7:0] = NC (logical cores per package - 1), ECX[15:12] = ApicIdSize.
            let nc = per_socket.saturating_sub(1) & 0xff;
            let apic_id_size = pkg_shift.min(0xf);
            regs[2] = (regs[2] & !0x0000_f0ff) | (apic_id_size << 12) | nc;
        }
        0x8000_001e => {
            // AMD Processor Topology Information:
            // EAX = ExtendedApicId, EBX[7:0] = CoreId, EBX[15:8] = ThreadsPerCore - 1 (0 = 1 thread).
            regs[0] = apic_id;
            regs[1] = local_core;
            let nodes_per_proc = u32::from(topology.dies_per_socket.saturating_sub(1)) & 0x7;
            regs[2] = (nodes_per_proc << 8) | u32::from(topology.node_id());
        }
        _ => {}
    }
    regs
}

fn msrs() -> Vec<MsrSpec> {
    let mut msrs = vec![
        MsrSpec::rw(0x1b, 0x0000_0000_fee0_0900), // IA32_APIC_BASE (BSP + EN)
        MsrSpec::ro(0xfe, 0x0000_0000_0000_0508), // IA32_MTRRCAP
        MsrSpec::rw(0x277, 0x0007_0406_0007_0406), // IA32_PAT
        MsrSpec::rw(0x2ff, 0x0000_0000_0000_0c06), // IA32_MTRR_DEF_TYPE (WB + FE + E)
        MsrSpec::rw(0xda0, 0),                    // IA32_XSS
        MsrSpec::rw(0xc000_0080, 0),              // IA32_EFER
        MsrSpec::rw(0xc000_0081, 0),              // STAR
        MsrSpec::rw(0xc000_0082, 0),              // LSTAR
        MsrSpec::rw(0xc000_0083, 0),              // CSTAR
        MsrSpec::rw(0xc000_0084, 0),              // SFMASK
        MsrSpec::rw(0xc000_0100, 0),              // FS_BASE
        MsrSpec::rw(0xc000_0101, 0),              // GS_BASE
        MsrSpec::rw(0xc000_0102, 0),              // KERNEL_GS_BASE
        MsrSpec::rw(0xc000_0103, 0),              // TSC_AUX
        // AMD Family 19h MSRs (PSP leaves DRAM + MTRRs + MMCONF initialized)
        MsrSpec::rw(0xc001_0010, 0x001c_0000), // SYS_CFG (MtrrFixDramEn|ModEn|VarDramEn)
        MsrSpec::rw(0xc001_0015, 0x0000_0000_0100_0000), // HWCR (TscFreqSel)
        MsrSpec::rw(0xc001_001a, DEFAULT_TOM), // TOP_MEM
        MsrSpec::rw(0xc001_001d, 0),           // TOP_MEM2
        MsrSpec::rw(0xc001_0020, 0),           // PATCH_LOADER
        MsrSpec::rw(MSR_MMIO_CONF_BASE, MMCONF_MSR_RESET), // MMIO_CONF_BASE
        MsrSpec::rw(0xc001_0061, 0x0000_0000_0000_0070), // PSTATE_CUR_LIM
        MsrSpec::rw(0xc001_0062, 0),           // PSTATE_CTL
        MsrSpec::ro(0xc001_0063, 0),           // PSTATE_STAT
        MsrSpec::rw(0xc001_0064, 0x8000_0138_0000_08a0), // PSTATE_0 (En=1, DfsId=8, Fid=0xa0 -> 4000 MHz)
        MsrSpec::rw(0xc001_0073, 0).with_mask(0xffff),   // CStateBaseAddr
        MsrSpec::rw(0xc001_0111, 0x0000_0000_0003_0000), // SMM_BASE
        MsrSpec::rw(0xc001_0112, 0),                     // SMM_TSEG_BASE
        MsrSpec::rw(0xc001_0113, 0),                     // SMM_TSEG_MASK
        MsrSpec::rw(0xc001_0114, 0),                     // VM_CR
        MsrSpec::rw(0xc001_0115, 0),                     // IGNNE
        MsrSpec::rw(0xc001_0116, 0),                     // SMM_CTL
        MsrSpec::rw(0xc001_0117, 0),                     // VM_HSAVE_PA
        MsrSpec::rw(0xc000_0104, 0x0000_0001_0000_0000), // TSC_RATIO (1.0)
        MsrSpec::rw(0xc001_0140, 0),                     // OS_VW_ID_LENGTH
        // IBS. The registers are there; femu takes no samples, so nothing
        // ever sets their valid bits. IBS_CTL is read-only with the IBS
        // interrupt on extended LVT 0 (APIC500, the PPR's convention):
        // firmware doesn't program it (openSIL Phoenix doesn't), and Linux
        // finds it valid on both the vendor firmware and coreboot.
        MsrSpec::rw(0xc001_1030, 0),     // IBS_FETCH_CTL
        MsrSpec::rw(0xc001_1031, 0),     // IBS_FETCH_LINADDR
        MsrSpec::rw(0xc001_1032, 0),     // IBS_FETCH_PHYSADDR
        MsrSpec::rw(0xc001_1033, 0),     // IBS_OP_CTL
        MsrSpec::rw(0xc001_1034, 0),     // IBS_OP_RIP
        MsrSpec::rw(0xc001_1035, 0),     // IBS_OP_DATA
        MsrSpec::rw(0xc001_1036, 0),     // IBS_OP_DATA2
        MsrSpec::rw(0xc001_1037, 0),     // IBS_OP_DATA3
        MsrSpec::rw(0xc001_1038, 0),     // IBS_DC_LINADDR
        MsrSpec::rw(0xc001_1039, 0),     // IBS_DC_PHYSADDR
        MsrSpec::ro(0xc001_103a, 0x100), // IBS_CTL: LvtOffsetVal, LvtOffset 0
        MsrSpec::rw(0xc001_103b, 0),     // BP_IBSTGT_RIP
        MsrSpec::rw(0xc001_103c, 0),     // IC_IBS_EXTD_CTL
    ];
    // Fixed-range MTRRs + 8 variable MTRR pairs.
    msrs.push(MsrSpec::rw(0x250, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.push(MsrSpec::rw(0x258, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.push(MsrSpec::rw(0x259, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.extend((0x268..=0x26f).map(|index| MsrSpec::rw(index, 0x1e1e_1e1e_1e1e_1e1e)));
    msrs.extend((0x200..0x210).map(|index| MsrSpec::rw(index, 0)));
    msrs
}

/// AMD Ryzen 9 8945HS CPU model (single-core default).
pub fn ryzen_8945hs() -> CpuModel {
    ryzen_8945hs_with_cores(CoreCount::ONE)
}

/// AMD Ryzen 9 8945HS CPU model with `cores` logical cores (`1..=8`).
pub fn ryzen_8945hs_with_cores(cores: CoreCount) -> CpuModel {
    CpuModel {
        vendor: CpuVendor::Amd,
        signature: SIGNATURE,
        cpuid,
        msrs: msrs(),
        cores: cores.get(),
        topology: Vec::new(),
        tsc_mhz: 4000,
        smm_format: femu_pc::SmmFormat::Amd64,
    }
}

/// AMD EPYC 8004 (Siena, SP6, Family 19h Model A0h) CPUID signature.
pub const SIENA_SIGNATURE: u32 = 0x00aa_0f02;
/// AMD EPYC 9004 (Genoa, SP5, Family 19h Model 11h) CPUID signature.
pub const GENOA_SIGNATURE: u32 = 0x00a1_0f11;
/// AMD EPYC 9005 (Turin, SP5, Family 1Ah Model 02h) CPUID signature.
pub const TURIN_SIGNATURE: u32 = 0x00b0_0f21;

/// x2APIC ID layout of the modeled SP5/SP6 parts: no SMT, every core in
/// one complex on CCD 0. The core field is at least four bits wide, four
/// bits of complex and CCD number sit above it, and the socket field
/// above those.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EpycApicLayout {
    ccx_shift: u32,
}

impl EpycApicLayout {
    const CCD_BITS: u32 = 4;

    fn new(per_socket: u32) -> Self {
        Self {
            ccx_shift: per_socket.next_power_of_two().trailing_zeros().max(4),
        }
    }

    /// Shift of the complex and of the CCD field (one complex per CCD).
    const fn ccx_shift(self) -> u32 {
        self.ccx_shift
    }

    /// Shift of the socket field, above the CCD field. Firmware that
    /// validates the layout rejects a socket field at the CCD's position.
    const fn socket_shift(self) -> u32 {
        self.ccx_shift + Self::CCD_BITS
    }
}

fn cpuid_epyc(
    leaf: u32,
    subleaf: u32,
    topology: CpuTopology,
    signature: u32,
    package_nibble: u32,
    brand: [[u32; 4]; 3],
    max_ext: u32,
) -> [u32; 4] {
    let mut regs = cpuid(leaf, subleaf, topology);
    let per_socket = topology.cores_per_socket();
    let apic_id = topology.apic_id;
    let local_core = topology.local_apic_id() & 0xff;
    match leaf {
        0x1 => {
            regs[0] = signature;
            if max_ext >= 0x8000_0026 {
                // Advertise x2APIC (ECX bit 21) on SP5/SP6 server CPUs.
                regs[2] |= 1 << 21;
            }
        }
        0x8000_0000 => {
            regs[0] = max_ext;
        }
        0x8000_0001 => {
            regs[0] = signature;
            regs[1] = (regs[1] & 0x0fff_ffff) | (package_nibble << 28);
        }
        0x8000_0002 => regs = brand[0],
        0x8000_0003 => regs = brand[1],
        0x8000_0004 => regs = brand[2],
        0x8000_001e => {
            let nodes_per_proc = u32::from(topology.dies_per_socket.saturating_sub(1)) & 0x7;
            regs = [
                apic_id,
                local_core,
                (nodes_per_proc << 8) | u32::from(topology.node_id()),
                0,
            ];
        }
        0x8000_0026 => {
            // Extended CPU Topology (Zen 5 / Turin):
            // subleaf 0: Core level, subleaf 1: Complex/CCX, subleaf 2: CCD, subleaf 3: Socket.
            let layout = EpycApicLayout::new(per_socket);
            let ccx_shift = layout.ccx_shift();
            let socket_shift = layout.socket_shift();
            match subleaf {
                0 => regs = [0, 1, 0x0100, apic_id],
                1 => regs = [ccx_shift, per_socket, 0x0201, apic_id],
                2 => regs = [ccx_shift, per_socket, 0x0302, apic_id],
                3 => regs = [socket_shift, per_socket, 0x0403, apic_id],
                _ => regs = [0, 0, subleaf & 0xff, apic_id],
            }
        }
        _ => {}
    }
    regs
}

pub(crate) fn epyc_brand(soc: AmdSoc) -> [[u32; 4]; 3] {
    let s = match soc {
        AmdSoc::Siena => "AMD EPYC 8324P 32-Core Processor",
        AmdSoc::Genoa => "AMD EPYC 9354 32-Core Processor",
        AmdSoc::Turin => "AMD EPYC 9355 32-Core Processor",
        AmdSoc::Phoenix => unreachable!("client CPU uses a different brand interface"),
    };
    let mut buf = [0u8; 48];
    let bytes = s.as_bytes();
    let n = bytes.len().min(48);
    buf[..n].copy_from_slice(&bytes[..n]);
    let mut out = [[0u32; 4]; 3];
    for (leaf, leaf_regs) in out.iter_mut().enumerate() {
        for (reg, slot) in leaf_regs.iter_mut().enumerate() {
            let off = leaf * 16 + reg * 4;
            *slot = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        }
    }
    out
}

fn cpuid_siena(leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    cpuid_epyc(
        leaf,
        subleaf,
        topology,
        SIENA_SIGNATURE,
        8, // SP6 package nibble
        epyc_brand(AmdSoc::Siena),
        0x8000_0026,
    )
}

fn cpuid_genoa(leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    cpuid_epyc(
        leaf,
        subleaf,
        topology,
        GENOA_SIGNATURE,
        4, // SP5 package nibble
        epyc_brand(AmdSoc::Genoa),
        0x8000_0026,
    )
}

fn cpuid_turin(leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    cpuid_epyc(
        leaf,
        subleaf,
        topology,
        TURIN_SIGNATURE,
        4, // SP5 package nibble
        epyc_brand(AmdSoc::Turin),
        0x8000_0026,
    )
}

/// Returns the [`CpuModel`] for an [`AmdSoc`] with `cores` logical cores (1P).
pub fn cpu_model_for(soc: AmdSoc, cores: CoreCount) -> CpuModel {
    cpu_model_for_sockets(soc, SocketCount::One, cores)
}

/// Returns the [`CpuModel`] for an [`AmdSoc`] with `sockets` (1P or 2P) and
/// `cores_per_socket` logical cores per socket.
pub fn cpu_model_for_sockets(
    soc: AmdSoc,
    sockets: SocketCount,
    cores_per_socket: CoreCount,
) -> CpuModel {
    let per_socket = cores_per_socket.get();
    let shift = EpycApicLayout::new(per_socket as u32).socket_shift() as u8;
    let rbs_per_die = match soc {
        AmdSoc::Turin => 8,
        AmdSoc::Genoa | AmdSoc::Siena => 4,
        AmdSoc::Phoenix => 1,
    };
    // One socket carries the same layout as two, so the package width in
    // leaves 0xB and 8000_0008h matches the socket level of 8000_0026h.
    let topology = SocketTopology {
        sockets,
        dies_per_socket: 1,
        rbs_per_die,
        buses_per_rb: 0x20,
        cores_per_die: per_socket,
        apic_socket_shift: shift,
        apic_die_shift: 0,
    }
    .cpu_topologies();
    let total_cores = topology.len();
    let mut cpu_msrs = msrs();
    if soc == AmdSoc::Turin {
        // Turin PSP/ABL initializes MMIO_CONF_BASE to 0x3ffb_0000_0000 with BusRange=9 (512 buses).
        if let Some(spec) = cpu_msrs.iter_mut().find(|m| m.index == MSR_MMIO_CONF_BASE) {
            *spec = MsrSpec::rw(MSR_MMIO_CONF_BASE, 0x0000_3ffb_0000_0025);
        }
    }
    if soc == AmdSoc::Turin || sockets == SocketCount::Two {
        // x2APIC MSRs (0x800..0x83f) used by Turin and 2P server MP/SMM bring-up.
        cpu_msrs.extend([
            MsrSpec::ro(0x802, 0),           // IA32_X2APIC_APICID (BSP = 0)
            MsrSpec::ro(0x803, 0x0005_0014), // IA32_X2APIC_VERSION
            MsrSpec::rw(0x808, 0),           // IA32_X2APIC_TPR
            MsrSpec::rw(0x80b, 0),           // IA32_X2APIC_EOI
            MsrSpec::rw(0x80f, 0x1ff),       // IA32_X2APIC_SIVR
            MsrSpec::rw(0x828, 0),           // IA32_X2APIC_ESR
            MsrSpec::rw(0x830, 0),           // IA32_X2APIC_ICR
            MsrSpec::rw(0x832, 0x1_0000),    // IA32_X2APIC_LVT_TIMER
            MsrSpec::rw(0x833, 0x1_0000),    // IA32_X2APIC_LVT_THERMAL
            MsrSpec::rw(0x834, 0x1_0000),    // IA32_X2APIC_LVT_PMI
            MsrSpec::rw(0x835, 0x1_0000),    // IA32_X2APIC_LVT_LINT0
            MsrSpec::rw(0x836, 0x1_0000),    // IA32_X2APIC_LVT_LINT1
            MsrSpec::rw(0x837, 0x1_0000),    // IA32_X2APIC_LVT_ERROR
            MsrSpec::rw(0x838, 0),           // IA32_X2APIC_INIT_COUNT
            MsrSpec::ro(0x839, 0),           // IA32_X2APIC_CUR_COUNT
            MsrSpec::rw(0x83e, 0),           // IA32_X2APIC_DIV_CONF
        ]);
    }
    match soc {
        AmdSoc::Phoenix => ryzen_8945hs_with_cores(cores_per_socket),
        AmdSoc::Siena => CpuModel {
            vendor: CpuVendor::Amd,
            signature: SIENA_SIGNATURE,
            cpuid: cpuid_siena,
            msrs: cpu_msrs,
            cores: total_cores,
            topology,
            tsc_mhz: 2650,
            smm_format: femu_pc::SmmFormat::Amd64,
        },
        AmdSoc::Genoa => CpuModel {
            vendor: CpuVendor::Amd,
            signature: GENOA_SIGNATURE,
            cpuid: cpuid_genoa,
            msrs: cpu_msrs,
            cores: total_cores,
            topology,
            tsc_mhz: 3250,
            smm_format: femu_pc::SmmFormat::Amd64,
        },
        AmdSoc::Turin => CpuModel {
            vendor: CpuVendor::Amd,
            signature: TURIN_SIGNATURE,
            cpuid: cpuid_turin,
            msrs: cpu_msrs,
            cores: total_cores,
            topology,
            tsc_mhz: 3550,
            smm_format: femu_pc::SmmFormat::Amd64,
        },
    }
}

/// Per-socket DF4 / DF4.5 PCI node (`00:18.0..7` Socket 0, `00:19.0..7` Socket 1)
/// with FICAA (`F4x80..90`) / FICAD (`F4xA0..C0`) synthesis for Genoa and Turin.
pub struct Df4Node {
    socket: u8,
    soc: AmdSoc,
    funcs: SharedDf,
}

impl Df4Node {
    pub fn new(soc: AmdSoc, socket: u8, sockets: SocketCount, cores: usize) -> Self {
        let mut funcs: [PcieFunction; 8] = std::array::from_fn(|f| {
            let mut func = PcieFunction::new(Identity::amd(
                0x14f0 + f as u16,
                0x00,
                0x06_00_00,
                if f == 0 { 0x80 } else { 0x00 },
            ));
            for i in 0..6 {
                func.header.set_unused_bar(i);
            }
            func
        });
        Self::populate(&mut funcs, soc, socket, sockets, cores);
        Self {
            socket,
            soc,
            funcs: Rc::new(RefCell::new(funcs)),
        }
    }

    pub fn from_shared(soc: AmdSoc, socket: u8, funcs: SharedDf) -> Self {
        Self { socket, soc, funcs }
    }

    pub fn populate(
        df_ref: &mut [PcieFunction; 8],
        soc: AmdSoc,
        socket: u8,
        sockets: SocketCount,
        cores: usize,
    ) {
        let primary_fabric_id: u64 = (u64::from(socket) << 8)
            | match soc {
                AmdSoc::Phoenix => 0x13,
                AmdSoc::Siena | AmdSoc::Genoa => 0x22,
                AmdSoc::Turin => 0x24,
            };
        let df0 = &mut df_ref[0];
        df0.write(0x40, Width::B4, 0x0400_0040);
        df0.write(0x44, Width::B4, 0x0000_0001);
        df0.write(0x50, Width::B4, primary_fabric_id << 8);
        match (soc, sockets) {
            (AmdSoc::Phoenix, _) => {
                df0.write(0xc80, Width::B4, 0x0000_0003);
                df0.write(0xc84, Width::B4, 0x00ff_0013);
            }
            (AmdSoc::Siena | AmdSoc::Genoa, SocketCount::One) => {
                let routes: [(u64, u64, u64); 4] = [
                    (0x00, 0x3f, 0x22),
                    (0x40, 0x7f, 0x20),
                    (0x80, 0xbf, 0x21),
                    (0xc0, 0xff, 0x23),
                ];
                for (i, (base, limit, fid)) in routes.into_iter().enumerate() {
                    let off = 0xc80 + (i as u64) * 8;
                    df0.write(off, Width::B4, (base << 16) | 0x3);
                    df0.write(off + 4, Width::B4, (limit << 16) | fid);
                }
            }
            (AmdSoc::Siena | AmdSoc::Genoa, SocketCount::Two) => {
                let order: [u64; 4] = [0x22, 0x20, 0x21, 0x23];
                let mut pair = 0u64;
                for s in 0..2u64 {
                    for &ios in &order {
                        let base = pair * 0x20;
                        let limit = base + 0x1f;
                        let fid = (s << 8) | ios;
                        let off = 0xc80 + pair * 8;
                        df0.write(off, Width::B4, (base << 16) | 0x3);
                        df0.write(off + 4, Width::B4, (limit << 16) | fid);
                        pair += 1;
                    }
                }
            }
            (AmdSoc::Turin, _) => {
                let fids: [u64; 8] = [0x24, 0x20, 0x21, 0x22, 0x23, 0x25, 0x26, 0x27];
                let mut pair = 0u64;
                for s in 0..u64::from(sockets.get()) {
                    for (i, &ios) in fids.iter().enumerate() {
                        let base = (i as u64) * 0x20;
                        let limit = base + 0x1f;
                        let fid = (s << 8) | ios;
                        let off = 0xc80 + pair * 8;
                        df0.write(off, Width::B4, (base << 16) | (s << 8) | 0x3);
                        df0.write(off + 4, Width::B4, (limit << 16) | fid);
                        pair += 1;
                    }
                }
            }
        }
        match soc {
            AmdSoc::Siena | AmdSoc::Genoa => {
                let io_rules: [(u64, u64, u64); 4] = [
                    (0x0, 0x7, 0x22),
                    (0x8, 0x9, 0x20),
                    (0xa, 0xb, 0x21),
                    (0xc, 0xf, 0x23),
                ];
                for (i, (base_4k, limit_4k, fid)) in io_rules.into_iter().enumerate() {
                    let off = 0xd00 + (i as u64) * 8;
                    let flags = if i == 0 { 0x23 } else { 0x03 };
                    df0.write(off, Width::B4, (base_4k << 16) | flags);
                    df0.write(off + 4, Width::B4, (limit_4k << 16) | fid);
                }
                let mmio_rules: [(u64, u64, u64); 4] = [
                    (0x0000_8000, 0x0000_afff, 0x22),
                    (0x0000_b000, 0x0000_bfff, 0x20),
                    (0x0000_c000, 0x0000_cfff, 0x21),
                    (0x0000_d000, 0x0000_dfff, 0x23),
                ];
                for (i, (base, limit, fid)) in mmio_rules.into_iter().enumerate() {
                    let off = 0xd80 + (i as u64) * 0x10;
                    df0.write(off, Width::B4, base);
                    df0.write(off + 4, Width::B4, limit);
                    df0.write(off + 8, Width::B4, (fid << 16) | 0x3);
                }
            }
            AmdSoc::Turin => {
                let fids: [u64; 8] = [0x24, 0x20, 0x21, 0x22, 0x23, 0x25, 0x26, 0x27];
                for (i, fid) in fids.into_iter().enumerate() {
                    let io_off = 0xd00 + (i as u64) * 8;
                    let base_4k = (i as u64) * 2;
                    let limit_4k = base_4k + 1;
                    let flags = if i == 0 { 0x23 } else { 0x03 };
                    df0.write(io_off, Width::B4, (base_4k << 16) | flags);
                    df0.write(io_off + 4, Width::B4, (limit_4k << 16) | fid);

                    let mmio_off = 0xd80 + (i as u64) * 0x10;
                    let m_base = 0x8000 + (i as u64) * 0x0c00;
                    let m_limit = m_base + 0x0bff;
                    df0.write(mmio_off, Width::B4, m_base);
                    df0.write(mmio_off + 4, Width::B4, m_limit);
                    df0.write(mmio_off + 8, Width::B4, (fid << 16) | 0x3);
                }
            }
            AmdSoc::Phoenix => {
                df0.write(0xd00, Width::B4, 0x0000_0023);
                df0.write(0xd04, Width::B4, 0x000f_0000 | primary_fabric_id);
                df0.write(0xd80, Width::B4, 0x0000_8000);
                df0.write(0xd84, Width::B4, 0x0000_dfff);
                df0.write(0xd88, Width::B4, (primary_fabric_id << 16) | 0x3);
            }
        }
        let core_mask = 1u64.wrapping_shl(cores.min(32) as u32).wrapping_sub(1) as u32;
        df_ref[1].write(0x104, Width::B4, 0x0000_0001);
        df_ref[1].write(0x140, Width::B4, u64::from(core_mask));
        df_ref[7].write(0x104, Width::B4, 0x8000_0001);
        df_ref[7].write(0xe00, Width::B4, 0x0000_0000);
        df_ref[7].write(0xe04, Width::B4, 0x0000_0007);
        df_ref[7].write(0xe08, Width::B4, 0x0000_0003);
        let ioms_count: u64 = match soc {
            AmdSoc::Phoenix => 1,
            AmdSoc::Siena | AmdSoc::Genoa => 4,
            AmdSoc::Turin => 8,
        };
        let other_socket = u64::from(sockets.get() - 1) << 8;
        df_ref[4].write(0x180, Width::B4, other_socket);
        df_ref[4].write(
            0x184,
            Width::B4,
            (ioms_count << 8) | u64::from(sockets.get()),
        );
        df_ref[4].write(0x1a8, Width::B4, u64::from(sockets.get() - 1) << 30);
    }
}

impl DfNode for Df4Node {
    fn read_func(&mut self, func: u8, offset: u64, width: Width) -> u64 {
        let mut funcs = self.funcs.borrow_mut();
        if func == 4 && (0xa0..0xc0).contains(&offset) && ((offset - 0xa0) & 4) == 0 {
            let pair = (offset - 0xa0) / 8;
            let ficaa = funcs[4].read(0x80 + pair * 4, Width::B4) as u32;
            let inst_en = (ficaa & 1) != 0;
            let inst_id = ((ficaa >> 16) & 0xff) as u8;
            let target_fn = ((ficaa >> 11) & 7) as usize;
            let reg = u64::from(((ficaa >> 1) & 0x3ff) << 2) + (offset & 3);
            if target_fn == 0 && inst_en && (reg == 0x44 || reg == 0x50) {
                match self.soc {
                    AmdSoc::Turin if (0x28u8..=0x2f).contains(&inst_id) => {
                        if reg == 0x44 {
                            return 1;
                        }
                        let fid =
                            (u64::from(self.socket) << 8) | u64::from(0x20 + (inst_id - 0x28));
                        return (fid << 8) | u64::from(inst_id);
                    }
                    AmdSoc::Siena | AmdSoc::Genoa if (0x24u8..=0x27).contains(&inst_id) => {
                        if reg == 0x44 {
                            return 1;
                        }
                        let fid =
                            (u64::from(self.socket) << 8) | u64::from(0x20 + (inst_id - 0x24));
                        return (fid << 8) | u64::from(inst_id);
                    }
                    _ => {}
                }
            }
            return funcs[target_fn].read(reg, width);
        }
        funcs[usize::from(func)].read(offset, width)
    }

    fn write_func(&mut self, func: u8, offset: u64, width: Width, value: u64) {
        let mut funcs = self.funcs.borrow_mut();
        if func == 4 && (0xa0..0xc0).contains(&offset) && ((offset - 0xa0) & 4) == 0 {
            let pair = (offset - 0xa0) / 8;
            let ficaa = funcs[4].read(0x80 + pair * 4, Width::B4) as u32;
            let target_fn = ((ficaa >> 11) & 7) as usize;
            let reg = u64::from(((ficaa >> 1) & 0x3ff) << 2) + (offset & 3);
            funcs[target_fn].write(reg, width, value);
            return;
        }
        funcs[usize::from(func)].write(offset, width, value);
    }

    fn func_name(&self, func: u8, offset: u64) -> Option<String> {
        self.funcs.borrow()[usize::from(func)].name(offset)
    }

    fn route_cfg(&mut self, seg: u16, bus: u8) -> Option<Option<(u16, u8)>> {
        let mut funcs = self.funcs.borrow_mut();
        let pairs: u64 = if self.soc == AmdSoc::Turin { 16 } else { 8 };
        for i in 0..pairs {
            let base_reg = funcs[0].read(0xc80 + i * 8, Width::B4) as u32;
            if (base_reg & 3) != 3 {
                continue;
            }
            let r_seg = ((base_reg >> 8) & 0x7f) as u16;
            let r_base = ((base_reg >> 16) & 0xff) as u8;
            let limit_reg = funcs[0].read(0xc84 + i * 8, Width::B4) as u32;
            let r_limit = ((limit_reg >> 16) & 0xff) as u8;
            if r_seg == seg && bus >= r_base && bus <= r_limit {
                let dst = (limit_reg & 0xfff) as u16;
                return Some(Some((dst, r_base)));
            }
        }
        Some(None)
    }

    fn route_mmio(&mut self, addr: u64) -> Option<Option<u16>> {
        let mut funcs = self.funcs.borrow_mut();
        let pairs: u64 = if self.soc == AmdSoc::Turin { 32 } else { 16 };
        for i in 0..pairs {
            let ctrl = funcs[0].read(0xd88 + i * 16, Width::B4) as u32;
            if (ctrl & 3) == 0 {
                continue;
            }
            let ext = funcs[0].read(0xd8c + i * 16, Width::B4) as u32;
            let base =
                (funcs[0].read(0xd80 + i * 16, Width::B4) << 16) | (u64::from(ext & 0xff) << 48);
            let limit = (funcs[0].read(0xd84 + i * 16, Width::B4) << 16)
                | 0xffff
                | (u64::from((ext >> 16) & 0xff) << 48);
            if addr >= base && addr <= limit {
                let dst = ((ctrl >> 16) & 0xfff) as u16;
                return Some(Some(dst));
            }
        }
        Some(None)
    }
}

/// Shared DF4 (`00:18.0..7`) PCI config space, aliased into SMN at `0x4900_0000..0x4900_7fff`.
type SharedDf = Rc<RefCell<[PcieFunction; 8]>>;

struct DfView(SharedDf, usize);

impl Device for DfView {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.0.borrow_mut()[self.1].read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.0.borrow_mut()[self.1].write(offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("df_f{}[{offset:#x}]", self.1))
    }
}

fn default_df_functions() -> SharedDf {
    let funcs = std::array::from_fn(|f| {
        let mut func = PcieFunction::new(Identity::amd(
            0x14f0 + f as u16,
            0x00,
            0x06_00_00,
            if f == 0 { 0x80 } else { 0x00 },
        ));
        for i in 0..6 {
            func.header.set_unused_bar(i);
        }
        func
    });
    Rc::new(RefCell::new(funcs))
}

/// AMD Phoenix Host Bridge (`00:00.0`, `1022:14e8`) with SMN index/data pairs
/// and DF4 SMN alias (`0x4900_0000..0x4900_7fff` -> `00:18.0..7`).
pub struct HostBridge {
    header: Header,
    extra: Latch<0xc0>,
    smn_idx_60: u32,
    smn_idx_b8: u32,
    smn_idx_c4: u32,
    rb_index: u8,
    pub smn: Rc<RefCell<Smn>>,
    df: SharedDf,
}

impl HostBridge {
    pub fn new(smn: Rc<RefCell<Smn>>) -> Self {
        Self::with_df(smn, default_df_functions())
    }

    fn with_df(smn: Rc<RefCell<Smn>>, df: SharedDf) -> Self {
        Self {
            header: Header::new(Identity {
                vendor: AMD_VENDOR,
                device: 0x14e8,
                revision: 0x00,
                class: 0x06_00_00,
                header_type: 0x80,
            }),
            extra: Latch::default(),
            smn_idx_60: 0,
            smn_idx_b8: 0,
            smn_idx_c4: 0,
            rb_index: 0,
            smn,
            df,
        }
    }

    pub fn set_rb_index(&mut self, rb: u8) {
        self.rb_index = rb;
    }

    fn smn_read(&self, addr: u32) -> u32 {
        if (0x4900_0000..0x4900_8000).contains(&addr) {
            let func = ((addr >> 12) & 7) as usize;
            let reg = u64::from(addr & 0xffc);
            return self.df.borrow_mut()[func].read(reg, Width::B4) as u32;
        }
        self.smn.borrow_mut().read(addr)
    }

    fn smn_write(&self, addr: u32, val: u32) {
        if (0x4900_0000..0x4900_8000).contains(&addr) {
            let func = ((addr >> 12) & 7) as usize;
            let reg = u64::from(addr & 0xffc);
            self.df.borrow_mut()[func].write(reg, Width::B4, u64::from(val));
            return;
        }
        self.smn.borrow_mut().write(addr, val);
    }
}

impl Device for HostBridge {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        if offset < 0x40 {
            return self.header.read(offset, width);
        }
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let val = match aligned {
            0x60 => self.smn_idx_60,
            0x64 => self.smn_read(self.smn_idx_60),
            0x70 => u32::from(self.rb_index),
            0xb8 => self.smn_idx_b8,
            0xbc => self.smn_read(self.smn_idx_b8),
            0xc4 => self.smn_idx_c4,
            0xc8 => self.smn_read(self.smn_idx_c4),
            _ => return self.extra.read(offset - 0x40, width),
        };
        (u64::from(val) >> shift) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if offset < 0x40 {
            self.header.write(offset, width, value);
            return;
        }
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let mask = (width.mask() as u32) << shift;
        let shifted = ((value as u32) << shift) & mask;
        match aligned {
            0x60 => self.smn_idx_60 = (self.smn_idx_60 & !mask) | shifted,
            0x64 => {
                let cur = if width == Width::B4 {
                    0
                } else {
                    self.smn_read(self.smn_idx_60)
                };
                self.smn_write(self.smn_idx_60, (cur & !mask) | shifted);
            }
            0xb8 => self.smn_idx_b8 = (self.smn_idx_b8 & !mask) | shifted,
            0xbc => {
                let cur = if width == Width::B4 {
                    0
                } else {
                    self.smn_read(self.smn_idx_b8)
                };
                self.smn_write(self.smn_idx_b8, (cur & !mask) | shifted);
            }
            0xc4 => self.smn_idx_c4 = (self.smn_idx_c4 & !mask) | shifted,
            0xc8 => {
                let cur = if width == Width::B4 {
                    0
                } else {
                    self.smn_read(self.smn_idx_c4)
                };
                self.smn_write(self.smn_idx_c4, (cur & !mask) | shifted);
            }
            _ => self.extra.write(offset - 0x40, width, value),
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match offset & !3 {
            0x60 => Some("smn_index_60".into()),
            0x64 => Some(format!("smn[{:#010x}]", self.smn_idx_60)),
            0xb8 => Some("smn_index".into()),
            0xbc => Some(format!("smn[{:#010x}]", self.smn_idx_b8)),
            0xc4 => Some("smn_index_c4".into()),
            0xc8 => Some(format!("smn[{:#010x}]", self.smn_idx_c4)),
            _ if offset < 0x40 => self.header.name(offset),
            _ => None,
        }
    }
}

/// Read-only MMIO view of the shared mutable SPI flash (for ROM2 `0xff00_0000..`).
struct SharedFlash(NorFlash);

impl SharedFlash {
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl Device for SharedFlash {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut buf = [0xffu8; 8];
        let n = width.bytes() as usize;
        self.0.read_raw(offset as u32, &mut buf[..n]);
        u64::from_le_bytes(buf)
    }

    fn write(&mut self, _offset: u64, _width: Width, _value: u64) {}

    fn name(&self, _offset: u64) -> Option<String> {
        Some("flash".into())
    }
}

/// FCH ACPI MMIO block at `0xfed8_0000` (8 KiB) with AOAC `DEVCTRL`/`DEVSTS` handshake.
#[derive(Default)]
struct FchAcpiMmio(Latch<0x2000>);

impl FchAcpiMmio {
    const AOAC_BASE: u64 = 0x1e40;
    const READY: u64 = 0x07;

    fn powered(&mut self, device: u64) -> bool {
        let status = self.read(Self::AOAC_BASE + 2 * device + 1, Width::B1);
        status & Self::READY == Self::READY
    }
}

impl Device for FchAcpiMmio {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.0.read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        // PMxC0 S5_RESET_STATUS is write-1-to-clear. A normal power-on leaves
        // no reason (Linux on the vendor firmware prints none).
        const S5_RESET_STATUS: std::ops::Range<u64> = 0x3c0..0x3c4;
        if S5_RESET_STATUS.contains(&offset) {
            let current = self.0.read(offset, width);
            self.0.write(offset, width, current & !value);
            return;
        }
        self.0.write(offset, width, value);
        // AOAC device control/status pairs live at 0x1e40..0x1e80:
        // even byte = DEVCTRL (bit 3 = PWR_ON_DEV), odd byte = DEVSTS (0x07 = powered on).
        let bytes = width.bytes();
        for i in 0..bytes {
            let off = offset + i;
            if (Self::AOAC_BASE..0x1e80).contains(&off) && (off & 1) == 0 {
                let ctrl = ((value >> (i * 8)) & 0xff) as u8;
                let sts = if ctrl & 0x08 != 0 { Self::READY } else { 0 };
                self.0.write(off + 1, Width::B1, sts);
            }
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        let name = match offset {
            0x200..0x300 => format!("fch_smi[{:#x}]", offset - 0x200),
            0x304..0x308 => "fch_pmio[acpi_mmio_en]".into(),
            0x360..0x362 => "fch_pmio[pm1_evt_blk]".into(),
            0x362..0x364 => "fch_pmio[pm1_cnt_blk]".into(),
            0x364..0x366 => "fch_pmio[pm_tmr_blk]".into(),
            0x36a..0x36c => "fch_pmio[smi_cmd]".into(),
            0x3c0..0x3c4 => "fch_pmio[s5_reset_status]".into(),
            0x300..0x400 => format!("fch_pmio[{:#x}]", offset - 0x300),
            0xd00..0xe00 => format!("fch_iomux[{}]", offset - 0xd00),
            0xe00..0xf00 => format!("fch_misc[{:#x}]", offset - 0xe00),
            0x1e40..0x1e80 if offset & 1 == 0 => {
                format!("fch_aoac[dev{}_ctrl]", (offset - 0x1e40) / 2)
            }
            0x1e40..0x1e80 => format!("fch_aoac[dev{}_sts]", (offset - 0x1e40) / 2),
            0x1e00..0x1f00 => format!("fch_aoac[{:#x}]", offset - 0x1e00),
            _ => format!("fch_mmio[{offset:#x}]"),
        };
        Some(name)
    }
}

#[test]
fn espi_open_drain_capability_survives_configuration_and_reset() {
    let mut espi = FchEspiMmio::default();
    let get = (8 << 16) | 9;
    let set = (8 << 16) | 8;
    espi.write(4, Width::B4, 1 << 19);
    espi.write(0, Width::B4, set);
    espi.write(0, Width::B4, get);
    assert_eq!(espi.read(4, Width::B4) & (1 << 19), 0);
    espi.slave_cfg.capabilities |= EspiSlaveCfg::OPEN_DRAIN_SUPPORTED;
    espi.write(4, Width::B4, 1 << 23);
    espi.write(0, Width::B4, set);
    espi.write(0, Width::B4, get);
    assert_eq!(espi.read(4, Width::B4) & 0x88_0000, 0x88_0000);
    espi.write(0, Width::B4, 0x0a);
    espi.write(0, Width::B4, get);
    assert_eq!(espi.read(4, Width::B4) & 0x88_0000, 0x08_0000);
}

/// AMD Zen SoC chipset (Phoenix / Siena / Genoa / Turin).
pub struct Phoenix {
    pub ram: Ram,
    flash: SharedFlash,
    pub boot: PspBootImage,
    pub host_bridge: HostBridge,
    df_views: [DfView; 8],
    /// Secondary socket fabric (Socket 1 DF4 node `00:19.x`, SMN, RBs, IOMMUs, NBIO IOAPICs, PSP BAR).
    pub peer_fabric: ServerFabric<Smn, Df4Node>,
    pub pci_functions: BTreeMap<Bdf, PcieFunction>,
    pci_address: ConfigAddress,
    /// Dynamic ECAM (MMCONF) base and size (from `MSR_MMIO_CONF_BASE`).
    mmconf_base: u64,
    mmconf_bus_bits: u8,
    mmconf_len: u64,
    mmconf_enabled: bool,
    pub pic: Pic,
    pub pit: Pit,
    pub cmos: Cmos,
    pub ioapic: IoApic,
    /// The NBIO IOAPIC, where IOHC's IOAPIC BAR puts it. Nothing interrupts
    /// through it yet (it serves PCIe INTx).
    pub nbio_ioapic: IoApic,
    nbio_ioapics_extra: [IoApic; 7],
    /// The PIC's inputs, for FCH interrupts routed to it.
    isa_irqs: [Line; 16],
    /// Serial IRQs that LPC or eSPI peripherals raise, such as a BMC's
    /// Super I/O UART. Each reaches the FCH IOAPIC pin and the PIC input
    /// of its number.
    serial_irqs: Vec<(SerialIrq, Line)>,
    pub uarts: FchUarts,
    /// FCH GPIO controller (`AMD0030`) at `0xfed8_1500..0xfed8_1900` (256 pins).
    pub gpio: AmdGpio,
    pci_intr: PciIntr,
    post: PostPort,
    pmio_port: FchPmioPort,
    pm1: Latch<8>,
    pm_tmr: AcpiPmTimer,
    hpet: Hpet,
    sw_smi: Rc<RefCell<SwSmiState>>,
    apm_port: ApmPort,
    fch_smi_sts: FchSmiStatusMmio,
    port61: Latch<1>,
    cf9: Cf9Reset,
    /// FCH ACPI MMIO block at `0xfed8_0000` (8 KiB).
    fch_mmio: FchAcpiMmio,
    /// Tacoma I2C0..3, gated by AOAC devices 5..8.
    i2c: Option<[(DesignWareI2c, Line); 4]>,
    /// SPI controller MMIO at `0xfec1_0000` (4 KiB).
    pub spi: AmdSpi100Controller,
    /// FCH eSPI/LPC MMIO at `0xfec2_0000` (4 KiB).
    espi_mmio: FchEspiMmio,
    /// FCH SMBus host controller (`0xfed8_0a00` / I/O `0x0b00`).
    pub smbus: AmdSmbus,
    /// Optional TPM 2.0 (CRB or TIS) at `0xfed4_0000`.
    pub tpm: Option<AmdTpm>,
    /// Extra MMIO devices.
    pub mmio: AddressMap,
    /// Extra I/O port devices (board-specific, e.g. ChromeOS EC on Framework 16).
    pub io: AddressMap,
    /// PCIe GPP Root Port BDF that hosts the NVMe SSD (`00:02.5` on K11, `00:02.4` on Framework 16).
    nvme_bridge: Bdf,
    /// Optional PCIe NVMe controller behind `nvme_bridge`.
    pub nvme: Option<Nvme>,
    /// PCIe GPP Root Port BDF that hosts an optional discrete PCIe NIC (`00:02.1`).
    nic_bridge: Bdf,
    /// Optional PCIe NIC endpoint behind `nic_bridge` (e.g. Intel I210 / 82574L).
    pub nic: Option<Box<dyn femu_pci::PciEndpoint>>,
    /// PCIe GPP Root Port BDF that hosts an optional CXL Type-3 expander (`00:02.2`).
    cxl_bridge: Bdf,
    /// Optional paired CXL Host Bridge (CHBCR) and Type-3 Memory Expander behind `cxl_bridge`.
    cxl: Option<CxlPort>,
    /// DMA bus used by PCIe endpoints (e.g. NIC).
    dma_bus: femu_bus::DmaBus,
    /// Internal Phoenix Display Controller (`1002:15bf`) behind `00:08.1` (Internal Bus A).
    igpu: PcieFunction,
    /// Board-attached PCIe endpoints (each behind a root port and optional intermediate bridge).
    pcie_slots: Vec<PcieSlot>,
    /// Internal Phoenix USB 3.x xHCI0 controller (`1022:15b9`) at `bus_a:00.3`.
    pub xhci: XhciController,
    /// Per-root-bridge AMD IOMMU MMIO controllers (keyed by RB bus, e.g. `00:00.2`, `20:00.2`).
    iommus: BTreeMap<u8, AmdIommu>,
    /// Primary IOMMU PCI function (`00:00.2`) aliasing capability offsets `0x40..0x54` to SMN.
    iommu0_pci: IommuPci,
    psp_mmio_proxy: SmnWindow,
    hfp_spi: SmnWindow,
    /// Firmware defects seen at handoff, before the OS can change the registers.
    handoff_gaps: std::collections::BTreeSet<String>,
    /// Shared event queue for board-attached devices (BMC KCS, PXE wire, etc.).
    pub extra_events: Rc<RefCell<Vec<String>>>,
}

/// A generic board-attached PCIe endpoint behind a root port (and optional intermediate bridge).
struct PcieSlot {
    root_port: Bdf,
    upstream_bridge: Option<PcieFunction>,
    endpoint: Box<dyn femu_pci::PciEndpoint>,
}

/// Primary IOMMU PCI function (`00:00.2`, `1022:14e9`) aliasing its capability
/// block (`0x40..0x54`) directly to SMN (`0x13f0_0040..0x13f0_0054`).
struct IommuPci {
    func: PcieFunction,
    smn: Rc<RefCell<Smn>>,
}

impl IommuPci {
    fn new(smn: Rc<RefCell<Smn>>) -> Self {
        let mut func = PcieFunction::new(Identity::amd(0x14e9, 0x00, 0x08_06_00, 0x00));
        for i in 0..6 {
            func.header.set_unused_bar(i);
        }
        func.header.status.set(0x0010); // Capabilities List
        func.header.capabilities_ptr.set(0x40);
        Self { func, smn }
    }
}

impl Device for IommuPci {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        if (0x40..0x54).contains(&offset) {
            let aligned = (offset as u32) & !3;
            let shift = (offset & 3) * 8;
            let val = self.smn.borrow_mut().read(IOMMU_CAP_SMN_BASE + aligned);
            return (u64::from(val) >> shift) & width.mask();
        }
        self.func.read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if (0x40..0x54).contains(&offset) {
            let aligned = (offset as u32) & !3;
            let shift = (offset & 3) * 8;
            let mask = (width.mask() as u32).wrapping_shl(shift as u32);
            let shifted = (value as u32).wrapping_shl(shift as u32) & mask;
            let mut smn = self.smn.borrow_mut();
            let cur = if width == Width::B4 {
                0
            } else {
                smn.read(IOMMU_CAP_SMN_BASE + aligned)
            };
            smn.write(IOMMU_CAP_SMN_BASE + aligned, (cur & !mask) | shifted);
            return;
        }
        self.func.write(offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("iommu_pci[{offset:#x}]"))
    }
}

/// MMIO aliases of the host bridge's SMN registers.
struct SmnWindow {
    smn: Rc<RefCell<Smn>>,
    base: u32,
}

impl Device for SmnWindow {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut smn = self.smn.borrow_mut();
        let aligned = (offset as u32) & !3;
        let shift = (offset & 3) * 8;
        let val = smn.read(self.base + aligned);
        (u64::from(val) >> shift) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let mut smn = self.smn.borrow_mut();
        let aligned = (offset as u32) & !3;
        let shift = (offset & 3) * 8;
        let mask = (width.mask() as u32) << shift;
        let shifted = ((value as u32) << shift) & mask;
        let cur = if width == Width::B4 {
            0
        } else {
            smn.read(self.base + aligned)
        };
        smn.write(self.base + aligned, (cur & !mask) | shifted);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!(
            "smn[{:#010x}]",
            u64::from(self.base) + (offset & !3)
        ))
    }
}

const DEFAULT_FUNCTIONS: &[(Bdf, Identity)] = &[
    // PCIe Dummy Host Bridges & Root Ports (matching real K11 lspci topology)
    (
        Bdf::new(0, 0x01, 0),
        Identity::amd(0x14ea, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x02, 0),
        Identity::amd(0x14ea, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x02, 5),
        Identity::amd(0x14ed, 0x00, 0x06_04_00, 0x01),
    ), // M.2 NVMe GPP bridge
    (
        Bdf::new(0, 0x04, 0),
        Identity::amd(0x14ea, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x08, 0),
        Identity::amd(0x14ea, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x08, 1),
        Identity::amd(0x14eb, 0x00, 0x06_04_00, 0x01),
    ),
    // FCH SMBus & LPC Bridge
    (
        Bdf::new(0, 0x14, 0),
        Identity::amd(0x790b, 0x71, 0x0c_05_00, 0x80),
    ),
    (
        Bdf::new(0, 0x14, 3),
        Identity::amd(0x790e, 0x51, 0x06_01_00, 0x80),
    ),
    // Data Fabric Functions 0..7
    (
        Bdf::new(0, 0x18, 0),
        Identity::amd(0x14f0, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x18, 1),
        Identity::amd(0x14f1, 0x00, 0x06_00_00, 0x00),
    ),
    (
        Bdf::new(0, 0x18, 2),
        Identity::amd(0x14f2, 0x00, 0x06_00_00, 0x00),
    ),
    (
        Bdf::new(0, 0x18, 3),
        Identity::amd(0x14f3, 0x00, 0x06_00_00, 0x00),
    ),
    (
        Bdf::new(0, 0x18, 4),
        Identity::amd(0x14f4, 0x00, 0x06_00_00, 0x00),
    ),
    (
        Bdf::new(0, 0x18, 5),
        Identity::amd(0x14f5, 0x00, 0x06_00_00, 0x00),
    ),
    (
        Bdf::new(0, 0x18, 6),
        Identity::amd(0x14f6, 0x00, 0x06_00_00, 0x00),
    ),
    (
        Bdf::new(0, 0x18, 7),
        Identity::amd(0x14f7, 0x00, 0x06_00_00, 0x00),
    ),
];

const DEFAULT_NVME_BRIDGE: Bdf = Bdf::new(0, 0x02, 5);

/// Board-level configuration for [`Phoenix`].
#[derive(Debug, Clone)]
pub struct PhoenixConfig {
    /// PCIe GPP Root Port BDF hosting the NVMe SSD (`00:02.5` on K11, `00:02.4` on Framework 16).
    pub nvme_bridge: Bdf,
    /// Number of logical CPU cores per socket (`1..=8`).
    pub cores: CoreCount,
    /// Number of sockets (1P or 2P, supported on Genoa and Turin).
    pub sockets: SocketCount,
    /// Target AMD Zen SoC generation (Phoenix, Siena, Genoa, or Turin).
    pub soc: AmdSoc,
    /// Start with SPI ROM Armor write lockdown active.
    pub spi_lock: bool,
    /// Additional write-protected SPI flash byte ranges (e.g. active A/B slot).
    pub spi_protected_ranges: Vec<(String, Range<u32>)>,
    /// Optional override for initial ECAM (MMCONF) base address.
    pub mmconf_base: Option<u64>,
}

impl Default for PhoenixConfig {
    fn default() -> Self {
        Self {
            nvme_bridge: DEFAULT_NVME_BRIDGE,
            cores: CoreCount::ONE,
            sockets: SocketCount::One,
            soc: AmdSoc::Phoenix,
            spi_lock: false,
            spi_protected_ranges: Vec::new(),
            mmconf_base: None,
        }
    }
}

impl Phoenix {
    pub fn new(
        flash_bytes: Vec<u8>,
        boot: PspBootImage,
        clock: Clock,
        console: Box<dyn Write>,
    ) -> Self {
        Self::with_config(flash_bytes, boot, clock, console, PhoenixConfig::default())
    }

    pub fn with_config(
        flash_bytes: Vec<u8>,
        boot: PspBootImage,
        clock: Clock,
        console: Box<dyn Write>,
        config: PhoenixConfig,
    ) -> Self {
        let cores = config.cores.get();
        let nvme_bridge = config.nvme_bridge;
        let mut ram = Ram::new(DEFAULT_TOM as usize);

        // 1. Copy decompressed BIOS entry 0x62 into RAM at reset_dst.
        write_ram(&mut ram, boot.reset_dst, &boot.reset_image);
        // 2. Copy $BL2 directory table immediately after the reset image.
        write_ram(&mut ram, boot.bl2_ram_addr, &boot.bl2_bytes);
        // 3. Populate synthetic APOB at entry 0x61 destination.
        //    Only the TOM..4G MMIO window is an APOB memory hole (reset_dst and
        //    apob_dst live in normal DRAM; reporting them as APOB ReservedBios
        //    holes causes MemDetect's [1M..TOM-TSEG) SystemMemory HOB to overlap
        //    and get dropped by DxeCore GCD init).
        if let Some(apob_dst) = boot.apob_dst {
            let mut holes = vec![MemoryHole {
                base: DEFAULT_TOM,
                size: 0x1_0000_0000 - DEFAULT_TOM,
                kind: HoleType::Mmio,
            }];
            if config.soc == AmdSoc::Turin {
                const EINJ_BUF_BASE: u64 = 0x76ff_0000;
                holes.push(MemoryHole {
                    base: EINJ_BUF_BASE,
                    size: 0x1_0000,
                    kind: HoleType::ReservedRasEinj,
                });
                // Supported error types (Memory Correctable) at Buffer+0x00.
                write_ram(&mut ram, EINJ_BUF_BASE, &0x0000_0008u32.to_le_bytes());
            }
            let apob_bytes = apob::build_apob_for_soc_with_sockets(
                config.soc,
                DEFAULT_TOM,
                &holes,
                cores,
                config.sockets.get(),
            );
            write_ram(&mut ram, apob_dst, &apob_bytes);
        }

        let irq_lines: [Line; 16] = std::array::from_fn(|_| Line::new());
        let pit = Pit::new(clock.clone(), irq_lines[0].clone());
        let isa_irqs = irq_lines.clone();
        let pic = Pic::new(irq_lines);
        let ioapic = IoApic::with_8bit_id();
        let cmos = Cmos::default();
        let mut console = Some(console);
        let uarts = FchUarts::new_with(|n| match n {
            0 => console.take().expect("one console"),
            1 => Box::new(std::io::stderr()),
            _ => Box::new(std::io::sink()),
        });
        let sw_smi = Rc::new(RefCell::new(SwSmiState::default()));

        let mut pci_functions = BTreeMap::new();
        for &(bdf, id) in DEFAULT_FUNCTIONS {
            let mut func = PcieFunction::new(id);
            if id.header_type & 0x7f == 1 {
                func.header.configure_type1_bridge();
            } else {
                for i in 0..6 {
                    func.header.set_unused_bar(i);
                }
            }
            pci_functions.insert(bdf, func);
        }
        // FCH LPC Bridge (00:14.3): SPI100 fixed MMIO base (0xa0) & ROM3 64-bit base (0xa8/0xac).
        if let Some(lpc) = pci_functions.get_mut(&Bdf::new(0, 0x14, 3)) {
            lpc.write(0xa0, Width::B4, 0xfec1_0002);
            lpc.write(0xa8, Width::B4, 0x0000_0000);
            lpc.write(0xac, Width::B4, 0x0000_00fd);
        }
        // Data Fabric (00:18.0..7), shared with HostBridge SMN 0x4900_0000..0x4900_7fff.
        let df = default_df_functions();
        for f in 0..8u8 {
            pci_functions.remove(&Bdf::new(0, 0x18, f));
        }
        {
            let mut df_ref = df.borrow_mut();
            Df4Node::populate(&mut df_ref, config.soc, 0, config.sockets, cores);
        }
        // IOMMU (00:00.2 via `iommu0_pci`, and <rb_bus>:00.2 on SP5/SP6): expose the IOMMU
        // (secure device) capability at 0x40 that firmware walks to for the IOMMU BAR (+0x04/+0x08).
        let iommu_buses: &[u8] = match config.soc {
            AmdSoc::Phoenix => &[0x00],
            AmdSoc::Genoa if config.sockets == SocketCount::Two => &[0x00, 0x20, 0x40, 0x60],
            AmdSoc::Siena | AmdSoc::Genoa => &[0x00, 0x40, 0x80, 0xc0],
            AmdSoc::Turin => &[0x00, 0x20, 0x40, 0x60, 0x80, 0xa0, 0xc0, 0xe0],
        };
        let mut iommus = BTreeMap::new();
        for (idx, &bus) in iommu_buses.iter().enumerate() {
            iommus.insert(bus, AmdIommu::default());
            if bus == 0 {
                continue;
            }
            let iommu = pci_functions
                .entry(Bdf::new(bus, 0x00, 2))
                .or_insert_with(|| {
                    let mut func = PcieFunction::new(Identity::amd(0x14e9, 0x00, 0x08_06_00, 0x00));
                    for i in 0..6 {
                        func.header.set_unused_bar(i);
                    }
                    func
                });
            iommu.header.status.set(0x0010); // Capabilities List
            iommu.header.capabilities_ptr.set(0x40);
            iommu.write(0x40, Width::B4, u64::from(IOMMU_CAP_HEADER_DEFAULT));
            iommu.write(0x50, Width::B4, u64::from(IOMMU_CAP_MISC_DEFAULT));
            // Default non-overlapping 512 KiB IOMMU MMIO base (overwritten by firmware that
            // explicitly assigns IOMMU BARs; prevents IVRS from seeing a zero BAR on
            // secondary Turin IOHCs).
            if config.soc == AmdSoc::Turin {
                let default_bar = 0xfe80_0001u64 + (idx as u64) * IOMMU_MMIO_LEN;
                iommu.write(0x44, Width::B4, default_bar);
            }
        }
        // M.2 NVMe GPP Bridge: expose PCIe capability at 0x58 with Link Active (Gen4 x4).
        if nvme_bridge != DEFAULT_NVME_BRIDGE {
            pci_functions.remove(&DEFAULT_NVME_BRIDGE);
        }
        let rp = pci_functions.entry(nvme_bridge).or_insert_with(|| {
            let mut func = PcieFunction::new(Identity::amd(0x14ed, 0x00, 0x06_04_00, 0x01));
            func.header.configure_type1_bridge();
            func
        });
        // PCIe Cap at 0x58: Gen4 x4, DLLLA=1 (0x2044), Slot Presence Detect=1 (0x0040).
        // Link Status (0x6a..0x6b) stays read-only across 32-bit writes to Link Control (0x68).
        rp.configure_pcie_root_port(0x58, 0x0010_0044, 0x2044, 0x0040);

        // Internal PCIe GPP Bridge 0 to Bus A (00:08.1): PCIe capability + Link Active.
        if let Some(bus_a_br) = pci_functions.get_mut(&Bdf::new(0, 0x08, 1)) {
            bus_a_br.configure_pcie_root_port(0x58, 0x0010_0104, 0x2104, 0x0000);
        }
        // Minimal Display Controller on Internal Bus A (bus_a:00.0):
        // BAR0 = 16 MiB 64-bit prefetchable, BAR2 = 2 MiB 64-bit prefetchable,
        // BAR5 = 512 KiB 32-bit MMIO. Exposes TypePMem64 BARs (as the Phoenix iGPU
        // does on real hardware) required by AMD/Insyde PciHostBridgeDxe AllocateResources,
        // using an unassigned device ID that matches neither AmdGopDxe nor Linux bochs-drm.
        let igpu = if config.soc == AmdSoc::Phoenix {
            let mut f = PcieFunction::new(Identity {
                vendor: AMD_VENDOR,
                device: 0x0000,
                revision: 0x00,
                class: 0x03_80_00,
                header_type: 0x80,
            });
            f.header.set_mmio64_bar(0, 0x0100_0000, true);
            f.header.set_mmio64_bar(2, 0x0020_0000, true);
            f.header.set_unused_bar(4);
            f.header.set_mmio_bar(5, 0x0008_0000);
            f
        } else {
            // SP5/SP6 server EPYC has no iGPU on Internal Bus A; keep a multifunction
            // NBIF stub at bus_a:00.0 (zero BARs) so bus_a:00.3 (xHCI) is still enumerated.
            PcieFunction::new(Identity {
                vendor: AMD_VENDOR,
                device: 0x14da,
                revision: 0x00,
                class: 0x06_00_00,
                header_type: 0x80,
            })
        };

        // Internal Phoenix USB 3.x xHCI0 controller (1022:15b9) on Internal Bus A (bus_a:00.3).
        // Hardware config byte 0x3d reads 4 (INTD#).
        let mut xhci = XhciController::new(XhciConfig::amd_fch(4, 2), clock.clone());
        xhci.pci.header.interrupt_pin.set(4); // INTD#

        // Pre-initialize FCH MMIO ACPI timer/power/SMBus defaults.
        let mut fch_mmio = FchAcpiMmio::default();
        // PMIO +0x300 (Smbus0En): bit 4 = enable, bits 15:8 = I/O base (0x0b00)
        fch_mmio.write(0x300, Width::B2, 0x0b10);
        // PMIO +0x304 (AcpiMmioEn) = 1
        fch_mmio.write(0x304, Width::B4, 1);
        // PMIO +0x360..0x36b: PM1Evt=0x800, PM1Cnt=0x804, PmTmr=0x808, SmiCmd=0xb2
        fch_mmio.write(0x360, Width::B2, 0x0800);
        fch_mmio.write(0x362, Width::B2, 0x0804);
        fch_mmio.write(0x364, Width::B2, 0x0808);
        fch_mmio.write(0x36a, Width::B2, 0x00b2);
        // FCH::CMOSRAM (0xfed8_0700..0x7ff): valid BCD RTC date/time (2026-08-01 12:00:00)
        // and status A/B/D (VRT=1), matching Cmos::default().
        fch_mmio.write(0x704, Width::B1, 0x12);
        fch_mmio.write(0x706, Width::B1, 0x07);
        fch_mmio.write(0x707, Width::B1, 0x01);
        fch_mmio.write(0x708, Width::B1, 0x08);
        fch_mmio.write(0x709, Width::B1, 0x26);
        fch_mmio.write(0x70a, Width::B1, 0x26);
        fch_mmio.write(0x70b, Width::B1, 0x02);
        fch_mmio.write(0x70d, Width::B1, 0x80);
        fch_mmio.write(0x732, Width::B1, 0x20);
        fch_mmio.write(0x748, Width::B1, 0x20);

        let flash_len = flash_bytes.len();
        let flash_cfg = if flash_len > 16 * 1024 * 1024 {
            NorFlashConfig::w25q256jv()
        } else {
            NorFlashConfig::w25q128jv()
        };
        let nor_flash = NorFlash::from_bytes(flash_bytes, flash_cfg);
        let ext_addr =
            if config.soc != AmdSoc::Phoenix && flash_len >= 2 * crate::psp_boot::ROM_HALF_SIZE {
                (boot.flash_window_base >> 24) as u8
            } else {
                (flash_len >> 24).saturating_sub(1) as u8
            };
        nor_flash.set_ext_addr(ext_addr);
        if flash_len > 16 * 1024 * 1024 {
            nor_flash.set_four_byte_mode(true);
        }
        let smn = Rc::new(RefCell::new(Smn::with_soc(
            nor_flash.clone(),
            cores,
            config.soc,
        )));
        let mut protected = config.spi_protected_ranges;
        if config.spi_lock
            && let Some(range) = boot.active_slot_range.clone()
        {
            let label = format!("active_slot_{:?}", boot.boot_slot);
            protected.push((label, range));
        }
        let max_bank = (flash_len >> 24).saturating_sub(1) as u8;
        let mut spi_cfg = AmdSpi100Config::phoenix();
        spi_cfg.cycle_delay_ns = 0;
        spi_cfg.write_protected = config.spi_lock;
        spi_cfg.protected_ranges = protected;
        spi_cfg.initial_rom_page = (3 ^ ext_addr) & max_bank;
        let spi = AmdSpi100Controller::new(spi_cfg, nor_flash.clone(), clock.clone());
        let shared_flash = nor_flash;

        let (mmconf_base, mmconf_bus_bits, mmconf_len) = if config.soc == AmdSoc::Turin {
            (
                config.mmconf_base.unwrap_or(0x0000_3ffb_0000_0000u64),
                9u8,
                1u64 << (20 + 9),
            )
        } else {
            (
                config.mmconf_base.unwrap_or(DEFAULT_MMCONF_BASE),
                MMCONF_BUS_BITS as u8,
                1u64 << (20 + MMCONF_BUS_BITS),
            )
        };

        let mut peer_fabric = ServerFabric::new();
        peer_fabric.set_routing_df(Rc::new(RefCell::new(Df4Node::from_shared(
            config.soc,
            0,
            Rc::clone(&df),
        ))));
        if config.sockets == SocketCount::Two && matches!(config.soc, AmdSoc::Genoa | AmdSoc::Turin)
        {
            let mut s1_smn_inner = Smn::with_soc(shared_flash.clone(), cores, config.soc);
            s1_smn_inner.set_peer_socket();
            let s1_smn = Rc::new(RefCell::new(s1_smn_inner));
            let s1_df = Df4Node::new(config.soc, 1, config.sockets, cores);
            let node_idx = peer_fabric.add_node(1, 0, cores, Rc::clone(&s1_smn), s1_df);
            match config.soc {
                AmdSoc::Genoa => {
                    const GENOA_IOS_ORDER: [u8; 4] = [0x22, 0x20, 0x21, 0x23];
                    for (rb_idx, &ios) in GENOA_IOS_ORDER.iter().enumerate() {
                        let rb = rb_idx as u8;
                        let bus = 0x80 + rb * 0x20;
                        let smn_base = IOMMU_CAP_SMN_BASE + u32::from(rb) * 0x10_0000;
                        let fabric_id = (1u16 << 8) | u16::from(ios);
                        peer_fabric.add_root_bridge_routed(
                            PciSegBus::new(0, bus),
                            fabric_id,
                            RootBridgeSlot {
                                node: node_idx,
                                rb_on_node: rb,
                                host_bridge: FabricHostBridge::new(0x14e8, Rc::clone(&s1_smn), rb),
                                iommu: Some(IommuSlot {
                                    pci: FabricIommuPci::new(
                                        0x14e9,
                                        Rc::clone(&s1_smn),
                                        smn_base,
                                        IOMMU_MMIO_LEN,
                                    ),
                                    iommu: AmdIommu::default(),
                                }),
                                ioapic: IoApic::with_8bit_id(),
                                ioapic_dev_id: (u16::from(bus) << 8) | 0x0001,
                            },
                        );
                    }
                }
                AmdSoc::Turin => {
                    const TURIN_IOS_ORDER: [u8; 8] =
                        [0x24, 0x20, 0x21, 0x22, 0x23, 0x25, 0x26, 0x27];
                    for (rb_idx, &ios) in TURIN_IOS_ORDER.iter().enumerate() {
                        let rb = rb_idx as u8;
                        let bus = rb * 0x20;
                        let smn_base = (if rb < 4 {
                            IOMMU_CAP_SMN_BASE
                        } else {
                            0x1d30_0000
                        }) + u32::from(rb & 3) * 0x10_0000;
                        let fabric_id = (1u16 << 8) | u16::from(ios);
                        peer_fabric.add_root_bridge_routed(
                            PciSegBus::new(1, bus),
                            fabric_id,
                            RootBridgeSlot {
                                node: node_idx,
                                rb_on_node: rb,
                                host_bridge: FabricHostBridge::new(0x14e8, Rc::clone(&s1_smn), rb),
                                iommu: Some(IommuSlot {
                                    pci: FabricIommuPci::new(
                                        0x14e9,
                                        Rc::clone(&s1_smn),
                                        smn_base,
                                        IOMMU_MMIO_LEN,
                                    ),
                                    iommu: AmdIommu::default(),
                                }),
                                ioapic: IoApic::with_8bit_id_and_pins(32),
                                ioapic_dev_id: (u16::from(bus) << 8) | 0x0001,
                            },
                        );
                    }
                }
                _ => {}
            }
        }

        let nic_bridge = if config.soc == AmdSoc::Siena {
            Bdf::new(0x40, 0x05, 1)
        } else {
            Bdf::new(0, 0x02, 1)
        };

        let df_views = std::array::from_fn(|f| DfView(Rc::clone(&df), f));
        let mut iommu0_pci = IommuPci::new(Rc::clone(&smn));
        if config.soc == AmdSoc::Turin {
            iommu0_pci.write(0x44, Width::B4, 0xfe80_0001);
        }

        Self {
            ram,
            flash: SharedFlash(shared_flash),
            boot,
            host_bridge: HostBridge::with_df(Rc::clone(&smn), df),
            df_views,
            peer_fabric,
            pci_functions,
            pci_address: ConfigAddress::default(),
            mmconf_base,
            mmconf_bus_bits,
            mmconf_len,
            mmconf_enabled: true,
            pic,
            pit,
            cmos,
            ioapic,
            nbio_ioapic: if config.soc == AmdSoc::Turin {
                IoApic::with_8bit_id_and_pins(32)
            } else {
                IoApic::with_8bit_id()
            },
            nbio_ioapics_extra: std::array::from_fn(|_| {
                if config.soc == AmdSoc::Turin {
                    IoApic::with_8bit_id_and_pins(32)
                } else {
                    IoApic::with_8bit_id()
                }
            }),
            isa_irqs,
            serial_irqs: Vec::new(),
            uarts,
            gpio: AmdGpio::new(256),
            pci_intr: PciIntr::default(),
            post: PostPort::default(),
            pmio_port: FchPmioPort::default(),
            pm1: Latch::default(),
            pm_tmr: AcpiPmTimer::new(clock.clone()),
            i2c: (config.soc == AmdSoc::Phoenix).then(|| {
                std::array::from_fn(|_| {
                    let config = DesignWareConfig {
                        preconfigured: false,
                        ..DesignWareConfig::amd_fch(I2cSpeed::Fast400k)
                    };
                    (
                        DesignWareI2c::new(config, clock.clone(), I2cBus::new_shared()),
                        Line::new(),
                    )
                })
            }),
            hpet: Hpet::new(clock),
            apm_port: ApmPort(Rc::clone(&sw_smi)),
            fch_smi_sts: FchSmiStatusMmio(Rc::clone(&sw_smi)),
            sw_smi,
            port61: Latch::default(),
            cf9: Cf9Reset::default(),
            fch_mmio,
            spi,
            espi_mmio: FchEspiMmio::default(),
            smbus: AmdSmbus::default(),
            tpm: None,
            mmio: AddressMap::default(),
            io: AddressMap::default(),
            nvme_bridge,
            nvme: None,
            nic_bridge,
            nic: None,
            cxl_bridge: Bdf::new(0, 0x02, 2),
            cxl: None,
            dma_bus: femu_bus::DmaBus::default(),
            igpu,
            pcie_slots: Vec::new(),
            xhci,
            iommus,
            iommu0_pci,
            psp_mmio_proxy: SmnWindow {
                smn: Rc::clone(&smn),
                base: 0x0380_0000,
            },
            hfp_spi: SmnWindow {
                smn,
                base: crate::smn::HFP_SPI,
            },
            handoff_gaps: Default::default(),
            extra_events: Rc::new(RefCell::new(Vec::new())),
        }
    }

    /// Attaches a PCIe NVMe SSD controller behind `nvme_bridge`, backed by `disk`.
    pub fn attach_nvme(&mut self, disk: Vec<u8>) {
        self.nvme = Some(Nvme::new(disk));
    }

    /// Attaches a TPM 2.0 interface (CRB or TIS) at `0xFED4_0000`.
    pub fn attach_tpm(&mut self, tpm: AmdTpm) {
        self.tpm = Some(tpm);
    }

    /// Attaches a board-specific PCIe endpoint behind `root_port` (creating the
    /// dummy host bridge at `root_port.bus:root_port.device.0` and the GPP Root
    /// Port at `root_port` if not already present), optionally behind an
    /// intermediate PCI-to-PCI bridge such as an AST1150.
    pub fn attach_pcie_endpoint(
        &mut self,
        root_port: Bdf,
        upstream_bridge: Option<PcieFunction>,
        endpoint: Box<dyn femu_pci::PciEndpoint>,
    ) {
        self.pci_functions
            .entry(Bdf::new(root_port.bus, root_port.device, 0))
            .or_insert_with(|| PcieFunction::new(Identity::amd(0x14ea, 0x00, 0x06_00_00, 0x80)));
        self.pci_functions.entry(root_port).or_insert_with(|| {
            let mut rp = PcieFunction::new(Identity::amd(0x14ed, 0x00, 0x06_04_00, 0x01));
            rp.header.configure_type1_bridge();
            rp.configure_pcie_root_port(0x58, 0x0010_0012, 0x2012, 0x0040);
            rp
        });
        self.pcie_slots.push(PcieSlot {
            root_port,
            upstream_bridge,
            endpoint,
        });
    }

    /// The line an LPC or eSPI peripheral raises serial IRQ `irq` on.
    pub fn serial_irq_line(&mut self, irq: SerialIrq) -> Line {
        let line = Line::new();
        self.serial_irqs.push((irq, line.clone()));
        line
    }

    /// Attaches a PCIe NIC endpoint behind `nic_bridge` (`00:02.1`), ensuring the
    /// GPP Root Port exposes a live Gen2 x1 PCIe link.
    pub fn attach_nic(&mut self, nic: Box<dyn femu_pci::PciEndpoint>) {
        let rp = self
            .pci_functions
            .entry(self.nic_bridge)
            .or_insert_with(|| {
                let mut func = PcieFunction::new(Identity::amd(0x14ed, 0x00, 0x06_04_00, 0x01));
                func.header.configure_type1_bridge();
                func
            });
        rp.configure_pcie_root_port(0x58, 0x0010_0012, 0x2012, 0x0040);
        self.nic = Some(nic);
    }

    /// Attaches a CXL 2.0/3.0 Type-3 Memory Expander behind `cxl_bridge` (`00:02.2`),
    /// exposing PCIe DVSEC, Component/HDM BAR0, Device/Mailbox BAR2, and sparse
    /// page-backed CXL.mem storage for committed HDM decoders.
    pub fn attach_cxl(&mut self, capacity: u64) {
        let rp = self
            .pci_functions
            .entry(self.cxl_bridge)
            .or_insert_with(|| {
                let mut func = PcieFunction::new(Identity::amd(0x14ed, 0x00, 0x06_04_00, 0x01));
                func.header.configure_type1_bridge();
                func
            });
        // Gen5 x16 active link + slot presence detect.
        rp.configure_pcie_root_port(0x58, 0x0010_0105, 0x2105, 0x0040);
        self.cxl = Some(CxlPort::new(capacity));
    }

    /// Returns the attached CXL Type-3 expander state, if present.
    pub fn cxl_state(&self) -> Option<&Rc<RefCell<CxlType3State>>> {
        self.cxl.as_ref().map(|port| &port.endpoint.state)
    }

    /// Number of blocked/illegal SPI write or erase attempts.
    pub fn spi_illegal_accesses(&self) -> u64 {
        self.spi.stats().illegal_accesses
    }

    /// Whether SPI ROM Armor write protection is currently active.
    pub fn spi_write_protected(&self) -> bool {
        self.spi.is_write_protected()
    }

    /// BDF of the root port hosting the optional attached NIC.
    pub fn nic_bridge(&self) -> Bdf {
        self.nic_bridge
    }

    fn bridge_sec_bus(&mut self, bridge: Bdf) -> Option<u8> {
        let rp = self.pci_functions.get_mut(&bridge)?;
        let sec = rp.read(0x19, Width::B1) as u8;
        (sec != 0).then_some(sec)
    }

    fn nic_bus(&mut self) -> Option<u8> {
        self.bridge_sec_bus(self.nic_bridge)
    }

    fn cxl_bus(&mut self) -> Option<u8> {
        self.bridge_sec_bus(self.cxl_bridge)
    }

    /// The board's eSPI slave supports open-drain ALERT# signaling.
    pub fn enable_espi_open_drain_support(&mut self) {
        self.espi_mmio.slave_cfg.capabilities |= EspiSlaveCfg::OPEN_DRAIN_SUPPORTED;
    }

    /// Sets the default FCH ACPI PM1/PM_TMR I/O base (`PMIO +0x360/+0x362/+0x364`).
    pub fn set_acpi_pm_base(&mut self, pm1_base: u16) {
        self.fch_mmio.write(0x360, Width::B2, u64::from(pm1_base));
        self.fch_mmio
            .write(0x362, Width::B2, u64::from(pm1_base.wrapping_add(4)));
        self.fch_mmio
            .write(0x364, Width::B2, u64::from(pm1_base.wrapping_add(8)));
    }

    pub fn nvme_disk_bytes(&self) -> Option<Vec<u8>> {
        self.nvme.as_ref().map(Nvme::disk_bytes)
    }

    pub fn reset_pending(&self) -> bool {
        self.cf9.triggered
    }

    pub fn take_reset(&mut self) -> bool {
        std::mem::take(&mut self.cf9.triggered)
    }

    pub fn flash_bytes(&self) -> Vec<u8> {
        self.flash.0.snapshot(0, self.flash.0.len())
    }

    fn nvme_bus(&mut self) -> Option<u8> {
        let rp = self.pci_functions.get_mut(&self.nvme_bridge)?;
        let sec = rp.read(0x19, Width::B1) as u8;
        (sec != 0).then_some(sec)
    }

    fn internal_bus_a(&mut self) -> Option<u8> {
        let br = self.pci_functions.get_mut(&Bdf::new(0, 0x08, 1))?;
        let sec = br.read(0x19, Width::B1) as u8;
        (sec != 0).then_some(sec)
    }

    fn iommu_mmio_base_for(&mut self, addr: u64) -> Option<(u8, u64)> {
        if let Some(base) = self.host_bridge.smn.borrow().iommu_bar_base()
            && (base..base + IOMMU_MMIO_LEN).contains(&addr)
        {
            return Some((0, base));
        }
        for (bdf, func) in &mut self.pci_functions {
            if bdf.device != 0 || bdf.function != 2 {
                continue;
            }
            let lo = func.read(0x44, Width::B4) as u32;
            if lo & 1 == 0 {
                continue;
            }
            let hi = func.read(0x48, Width::B4) as u32;
            let base = (u64::from(hi) << 32) | u64::from(lo & !0x7_ffff);
            if base != 0 && (base..base + IOMMU_MMIO_LEN).contains(&addr) {
                return Some((bdf.bus, base));
            }
        }
        None
    }

    fn xhci_bar0(&self) -> Option<u64> {
        if self.xhci.pci.header.command.get() & CMD_MEM_ENABLE == 0 {
            return None;
        }
        let lo = u64::from(self.xhci.pci.header.bar[0].get() & !0xf);
        let hi = u64::from(self.xhci.pci.header.bar[1].get());
        let base = lo | (hi << 32);
        (base != 0).then_some(base)
    }

    /// PMFW copies the table on transfer. The BIOS can reuse this buffer
    /// immediately afterwards, including for the unrelated GPIO table.
    fn transfer_power_table(&mut self, address: u64) {
        let mut smn = self.host_bridge.smn.borrow_mut();
        let ram = self.ram.as_mut_slice();
        let table = usize::try_from(address)
            .ok()
            .and_then(|start| ram.get(start..))
            .and_then(|bytes| bytes.get(..0x208));
        let Some(table) = table.filter(|_| address != 0) else {
            smn.smu_resp = 0xff;
            smn.push_trace(format!("SMU PPTable invalid DRAM address {address:#x}"));
            self.handoff_gaps.insert("SMU PPTable outside DRAM".into());
            return;
        };
        let version = u32::from_le_bytes(table[..4].try_into().unwrap());
        smn.smu_resp = 1;
        if !matches!(version, 15 | 18) {
            smn.push_trace(format!("SMU PPTable v{version} unmodelled"));
            smn.power.table = PowerTable::Unmodelled;
            smn.unmodelled_table("SMU.PPTable.layout");
            return;
        }
        // SMU_PP_TABLE v15/v18: FCH_IOMUX_19 and FCH_IOMUX_20, one byte each.
        let mux = [table[0x46], table[0x47]];
        smn.power.table = PowerTable::Loaded { resume_mux: mux };
        // Two measured DF policies. D18F5x300 is also visible at SMN
        // 49005300, through the DF alias, not the SMN scratch registers.
        let df = &table[0xdc..=0xe2];
        match df {
            [1, 1, 0, 0, 1, 1, 1] => self.host_bridge.smn_write(0x4900_5300, 0x3500),
            [0, 0, 0, 0, 0, 0, 0] => self.host_bridge.smn_write(0x4900_5300, 0x3d00),
            _ => smn.unmodelled_table("SMU.PPTable.DF_CSTATE"),
        }
        smn.push_trace(format!(
            "SMU PPTable v{version} IOMUX[19:20]={mux:?} DF_CSTATE={df:?}"
        ));
    }

    /// Check what PMFW would consume on the first S0i3 cycle. Do not
    /// actually suspend a booting system.
    fn check_resume(&mut self) {
        let mut smn = self.host_bridge.smn.borrow_mut();
        if !smn.power.s0i3_enabled() {
            return;
        }
        let mut findings = Vec::new();
        // amd_pmc log data lives inside the four-page tools allocation.
        // STB spill-to-DRAM is optional and has a separate length in arg2.
        for (name, buffer) in [
            ("tools", smn.power.tools_dram.map(|addr| (addr, 0x4000))),
            ("STB", smn.power.trace_dram),
        ] {
            if let Some((addr, size)) = buffer {
                if addr == 0
                    || size == 0
                    || addr.saturating_add(u64::from(size)) > self.ram.len() as u64
                {
                    findings.push(format!(
                        "SMU {name} buffer {addr:#x}+{size:#x} outside DRAM"
                    ));
                } else {
                    smn.push_trace(format!("SMU {name} buffer {addr:#x}+{size:#x}"));
                }
            }
        }
        if smn.read(0x0141_0040) & 1 != 0 {
            findings.push("S0i3 entry blocked: SMN 0x01410040[0] set".into());
        }
        if !smn.power.mmhub_save {
            findings.push("S0i3 MMHUB restore missing: SMU 0x4e not sent (POST eef5000a)".into());
        }
        let active = [0xd13, 0xd14].map(|off| self.fch_mmio.read(off, Width::B1) as u8);
        match smn.power.table {
            PowerTable::Missing => findings.push("S0i3 missing SMU power table".into()),
            PowerTable::Loaded { resume_mux } if active != resume_mux => findings.push(format!(
                "S0i3 IOMUX[19:20] {active:?} would become {resume_mux:?} from PPTable +0x46"
            )),
            PowerTable::Loaded { .. } | PowerTable::Unmodelled => {}
        }
        // What gets repurposed or powered off during sleep is board policy.
        // Expose the live routes, rather than assuming every board is Lotus.
        for port in [0x62, 0x66] {
            if self.io.lookup(port.into()).is_some() {
                let windows = self.espi_mmio.io_windows(port, Width::B1);
                smn.push_trace(format!("S0i3 EC port={port:#x} eSPI windows={windows:#x}"));
            }
        }
        if let Some((&lane, &(_, policy))) = smn
            .mpio_links
            .iter()
            .find(|(_, (port, _))| *port == self.nvme_bridge)
        {
            let retrain = policy == Retrain::Firmware;
            smn.push_trace(format!(
                "S0i3 NVMe {} lane={lane} retrain={retrain}",
                self.nvme_bridge
            ));
        }
        for finding in findings {
            smn.push_trace(format!("FirmwareGap {finding}"));
            self.handoff_gaps.insert(finding);
        }
    }

    fn process_psp_cmd(&mut self) {
        const MBOX_PSP_INVALID_PARAMETER: u32 = 1;
        let pending = self.host_bridge.smn.borrow().pending_psp_cmd;
        let Some((cmd, buf)) = pending else {
            return;
        };
        let ram_len = self.ram.len() as u64;
        let valid_buf = buf != 0 && buf.saturating_add(8) <= ram_len;
        let total_size = if valid_buf {
            self.ram.read(buf, Width::B4) as u32
        } else {
            0
        };
        let mut status = if buf != 0 && !valid_buf {
            MBOX_PSP_INVALID_PARAMETER
        } else {
            0
        };
        // Some firmware stopped at SMM_LOCK to avoid a failing BootDone.
        // Its timer route still has to work when Linux takes control.
        let client = self.host_bridge.smn.borrow().soc() == AmdSoc::Phoenix;
        if client && matches!(cmd, 0x06 | 0x6c) && !self.pci_intr.legacy_timer_routed() {
            self.handoff_gaps
                .insert("IRQ0: PciIntr Misc0 not set for IOAPIC pin 2".into());
        }
        let detail = if status != 0 {
            "bad_buf".into()
        } else {
            match cmd {
                // MBOX_BIOS_CMD_SMM_INFO: log SMM/PSP region configuration from DRAM buffer.
                0x02 => {
                    if valid_buf && buf + 0x20 <= ram_len {
                        let smm_base = self.ram.read(buf + 8, Width::B8);
                        let smm_mask = self.ram.read(buf + 16, Width::B8);
                        let psp_smm_data = self.ram.read(buf + 24, Width::B8);
                        format!(
                            "smm_base={smm_base:#x} smm_mask={smm_mask:#x} psp_smm_data={psp_smm_data:#x}"
                        )
                    } else {
                        String::new()
                    }
                }
                0x06 if client => {
                    self.check_resume();
                    if self.host_bridge.smn.borrow().hfp_reaches_rom() {
                        // Real PSP reports 8072 and halts. Fail the command
                        // rather than fabricating a successful handoff.
                        status = MBOX_PSP_INVALID_PARAMETER;
                        let reason = "PSP 8072: HFP SPI still has BIOS ROM access";
                        self.handoff_gaps.insert(reason.into());
                        reason.into()
                    } else {
                        String::new()
                    }
                }
                0x05 | 0x06 | 0x1b | 0x6c => String::new(),
                // MBOX_BIOS_CMD_HSTI_QUERY
                0x14 => {
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, 0);
                    }
                    "hsti=0".into()
                }
                // MBOX_BIOS_CMD_PSP_CAPS_QUERY: K11 donor AmdPspFtpmPei checks bit 0
                // of buf+8 (NVRAM healthy) before scheduling AmiPspNvramDxe clear + reset.
                0x27 => {
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, 1);
                    }
                    "caps=0x1".into()
                }
                // MBOX_BIOS_CMD_GET_BOOTPARTITION
                0x36 => {
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, 0);
                    }
                    "partition=0".into()
                }
                // MBOX_BIOS_CMD_ROM_ARMOR1_ENFORCE / ARMOR_ENFORCE_LOCK
                0x33 | 0x53 => {
                    self.spi.enable_rom_armor(psp_cmd_name(cmd));
                    "rom_armor=enforced".into()
                }
                // MBOX_BIOS_CMD_PSB_DISABLE (S8040/S4056: magic 0x50534244 at buf+0x0c)
                0x4a => {
                    if valid_buf && buf + 16 <= ram_len {
                        let magic = self.ram.read(buf + 12, Width::B4) as u32;
                        self.ram.write(buf + 8, Width::B4, 0);
                        format!("magic={magic:#010x}")
                    } else {
                        String::new()
                    }
                }
                // MBOX_BIOS_CMD_ARMOR_ENTER_SMM_MODE: report SPI flash size at buf+0x08
                // and engage SPI MMIO write lockdown.
                0x50 => {
                    let flash_size = self.flash.len() as u32;
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, u64::from(flash_size));
                    }
                    self.spi.enable_rom_armor("PSP 0x50 ARMOR_ENTER_SMM_MODE");
                    format!("flash_size={flash_size:#x}")
                }
                // MBOX_BIOS_CMD_ARMOR_SPI_TRANSACTION: execute READ(1)/WRITE(2)/ERASE(3) against flash.
                0x51 => {
                    if !valid_buf || buf.saturating_add(28) > ram_len {
                        status = MBOX_PSP_INVALID_PARAMETER;
                        "bad_armor_buf".into()
                    } else {
                        let tx = self.ram.read(buf + 8, Width::B4) as u32;
                        let ptr = self.ram.read(buf + 12, Width::B8);
                        let off = self.ram.read(buf + 20, Width::B4) as usize;
                        let len = self.ram.read(buf + 24, Width::B4) as usize;
                        let protected_hit = if matches!(tx, 2 | 3) {
                            self.spi.check_protected_range(off, len)
                        } else {
                            None
                        };
                        if let Some(region) = protected_hit {
                            status = MBOX_PSP_INVALID_PARAMETER;
                            format!("BLOCKED tx={tx} off={off:#x} len={len:#x} protected={region}")
                        } else {
                            let flash_len = self.flash.len();
                            let op = match tx {
                                1 => {
                                    let mut tmp = vec![0xffu8; len];
                                    if off < flash_len {
                                        let avail = (flash_len - off).min(len);
                                        self.flash.0.read_raw(off as u32, &mut tmp[..avail]);
                                    }
                                    for (i, &b) in tmp.iter().enumerate() {
                                        self.ram.write(ptr + i as u64, Width::B1, u64::from(b));
                                    }
                                    "READ"
                                }
                                2 => {
                                    if off < flash_len {
                                        let avail = (flash_len - off).min(len);
                                        let mut tmp = vec![0u8; avail];
                                        for (i, slot) in tmp.iter_mut().enumerate() {
                                            *slot = self.ram.read(ptr + i as u64, Width::B1) as u8;
                                        }
                                        self.flash.0.program_raw(off as u32, &tmp);
                                    }
                                    "WRITE"
                                }
                                3 => {
                                    let end = (off + len).min(flash_len);
                                    if off < end {
                                        self.flash.0.erase_raw(off as u32, end - off);
                                    }
                                    "ERASE"
                                }
                                _ => {
                                    status = MBOX_PSP_INVALID_PARAMETER;
                                    "INVALID"
                                }
                            };
                            format!("op={op} off={off:#x} len={len:#x} ptr={ptr:#x}")
                        }
                    }
                }
                _ => {
                    if valid_buf && total_size >= 12 {
                        let words = ((total_size.saturating_sub(8) / 4).min(4)) as u64;
                        let mut preview = Vec::with_capacity(words as usize);
                        for i in 0..words {
                            if buf + 8 + i * 4 + 4 <= ram_len {
                                preview.push(format!(
                                    "{:#x}",
                                    self.ram.read(buf + 8 + i * 4, Width::B4) as u32
                                ));
                            }
                        }
                        if preview.is_empty() {
                            String::new()
                        } else {
                            format!("data=[{}]", preview.join(", "))
                        }
                    } else {
                        String::new()
                    }
                }
            }
        };
        if valid_buf {
            self.ram.write(buf + 4, Width::B4, u64::from(status));
        }
        let name = psp_cmd_name(cmd);
        let sep = if detail.is_empty() { "" } else { " " };
        let event = format!(
            "PSP cmd={cmd:#04x}({name}) buf={buf:#x} size={total_size:#x} => status={status:#x}{sep}{detail}"
        );
        let mut smn = self.host_bridge.smn.borrow_mut();
        smn.push_trace(event);
        smn.complete_psp_cmd(status as u16);
    }

    fn pci_device(&mut self, bdf: Bdf, offset: u64) -> Option<Hit<'_>> {
        self.pci_device_inner(bdf, offset)
    }

    fn pci_device_inner(&mut self, bdf: Bdf, offset: u64) -> Option<Hit<'_>> {
        let soc = self.host_bridge.smn.borrow().soc();
        let is_root_host_bridge = bdf == Bdf::new(0, 0, 0)
            || (soc != AmdSoc::Phoenix
                && bdf.device == 0
                && bdf.function == 0
                && (bdf.bus & 0x1f) == 0
                && self.nvme_bus() != Some(bdf.bus)
                && self.nic_bus() != Some(bdf.bus)
                && self.cxl_bus() != Some(bdf.bus)
                && self.internal_bus_a() != Some(bdf.bus));
        if is_root_host_bridge {
            let rb = match soc {
                AmdSoc::Turin => bdf.bus >> 5,
                AmdSoc::Siena | AmdSoc::Genoa => {
                    if self.peer_fabric.nodes.is_empty() {
                        bdf.bus >> 6
                    } else {
                        bdf.bus >> 5
                    }
                }
                AmdSoc::Phoenix => 0,
            };
            self.host_bridge.set_rb_index(rb);
            self.host_bridge
                .smn
                .borrow_mut()
                .sync_nbio_ioapic_id(self.nbio_ioapic.id());
            return Some(Hit::new(&mut self.host_bridge, offset, "pci 00:00.0"));
        }
        if bdf == Bdf::new(0, 0, 2) {
            return Some(Hit::new(&mut self.iommu0_pci, offset, "iommu_pci"));
        }
        // AMD DF4 Fabric Indirect Config Access Data (FICAD0..3 at 00:18.4 0xa0..0xc0),
        // addressed by FICAA0..3 at 00:18.4 0x80..0x90 (bits 23:16 = instance,
        // bits 13:11 = func, bits 10:1 = dword reg, bit 0 = instance-targeted).
        if bdf == Bdf::new(0, 0x18, 4)
            && (0xa0..0xc0).contains(&offset)
            && ((offset - 0xa0) & 4) == 0
        {
            let pair = (offset - 0xa0) / 8;
            let ficaa = self.df_views[4].read(0x80 + pair * 4, Width::B4) as u32;
            let inst_en = (ficaa & 1) != 0;
            let inst_id = ((ficaa >> 16) & 0xff) as u8;
            let func = ((ficaa >> 11) & 7) as usize;
            let reg = u64::from(((ficaa >> 1) & 0x3ff) << 2) + (offset & 3);
            let soc = self.host_bridge.smn.borrow().soc();
            let target = &mut self.df_views[func];
            if func == 0 && inst_en && (reg == 0x44 || reg == 0x50) {
                match soc {
                    AmdSoc::Turin if (0x28u8..=0x2f).contains(&inst_id) => {
                        if reg == 0x44 {
                            target.write(0x44, Width::B4, 1);
                        } else {
                            let fid = u64::from(0x20 + (inst_id - 0x28));
                            target.write(0x50, Width::B4, (fid << 8) | u64::from(inst_id));
                        }
                    }
                    AmdSoc::Siena | AmdSoc::Genoa if (0x24u8..=0x27).contains(&inst_id) => {
                        if reg == 0x44 {
                            target.write(0x44, Width::B4, 1);
                        } else {
                            let fid = u64::from(0x20 + (inst_id - 0x24));
                            target.write(0x50, Width::B4, (fid << 8) | u64::from(inst_id));
                        }
                    }
                    _ => {}
                }
            }
            return Some(Hit::new(target, reg, "df_ficad"));
        }
        if bdf.bus == 0 && bdf.device == 0x18 && (bdf.function as usize) < 8 {
            return Some(Hit::new(
                &mut self.df_views[bdf.function as usize],
                offset,
                "pci df",
            ));
        }
        if bdf.bus != 0 && bdf.device == 0 {
            if bdf.function == 0 && self.nvme_bus() == Some(bdf.bus) {
                let nvme = self.nvme.as_mut()?;
                return Some(Hit::new(&mut nvme.pci, offset, "nvme_pci"));
            }
            if bdf.function == 0 && self.nic_bus() == Some(bdf.bus) && self.nic.is_some() {
                return self
                    .nic
                    .as_mut()
                    .map(|nic| Hit::new(nic.config_mut(), offset, "nic_pci"));
            }
            if bdf.function == 0 && self.cxl_bus() == Some(bdf.bus) && self.cxl.is_some() {
                return self
                    .cxl
                    .as_mut()
                    .map(|cxl| Hit::new(&mut cxl.endpoint.pci, offset, "cxl_pci"));
            }
            if bdf.function == 0 {
                // Check generic board-attached PCIe slots (optional intermediate bridge + endpoint).
                let mut found: Option<(usize, bool)> = None;
                for (idx, slot) in self.pcie_slots.iter_mut().enumerate() {
                    let Some(rp) = self.pci_functions.get_mut(&slot.root_port) else {
                        continue;
                    };
                    let sec = rp.read(0x19, Width::B1) as u8;
                    if sec == 0 {
                        continue;
                    }
                    if let Some(br) = slot.upstream_bridge.as_mut() {
                        if sec == bdf.bus {
                            found = Some((idx, true));
                            break;
                        }
                        let br_sec = br.read(0x19, Width::B1) as u8;
                        if br_sec != 0 && br_sec == bdf.bus {
                            found = Some((idx, false));
                            break;
                        }
                    } else if sec == bdf.bus {
                        found = Some((idx, false));
                        break;
                    }
                }
                if let Some((idx, is_bridge)) = found {
                    let slot = &mut self.pcie_slots[idx];
                    if is_bridge {
                        return slot
                            .upstream_bridge
                            .as_mut()
                            .map(|br| Hit::new(br, offset, "pcie_bridge"));
                    }
                    let label = slot.endpoint.label();
                    return Some(Hit::new(slot.endpoint.config_mut(), offset, label));
                }
            }
            if self.internal_bus_a() == Some(bdf.bus) {
                match bdf.function {
                    0 => return Some(Hit::new(&mut self.igpu, offset, "igpu_pci")),
                    3 => return Some(Hit::new(&mut self.xhci.pci, offset, "xhci_pci")),
                    _ => {}
                }
            }
        }
        let func = self.pci_functions.get_mut(&bdf)?;
        Some(Hit::new(func, offset, "pci"))
    }

    /// Active 16 MiB of flash decoded at `0xff00_0000..0x1_0000_0000` (AMD ROM2 window),
    /// and full 64 MiB linear flash decoded at `0x0000_00fd_0000_0000..0x0000_00fd_0400_0000` (AMD ROM3 window).
    fn flash_offset(&self, addr: u64) -> Option<u64> {
        let len = self.flash.len() as u64;
        if len == 0 {
            return None;
        }
        if (0xff00_0000..0x1_0000_0000).contains(&addr) {
            let from_top = 0x1_0000_0000 - addr;
            let soc = self.host_bridge.smn.borrow().soc();
            if soc != AmdSoc::Phoenix && len >= 2 * crate::psp_boot::ROM_HALF_SIZE as u64 {
                let max_bank = (len >> 24).saturating_sub(1);
                let bank = ((3 ^ u64::from(self.spi.rom_page())) & max_bank) << 24;
                let half_off = bank + (addr - 0xff00_0000);
                if half_off < len {
                    return Some(half_off);
                }
            }
            if from_top <= len {
                return Some(len - from_top);
            }
        }
        if (0x0000_00fd_0000_0000..0x0000_00fd_0400_0000).contains(&addr) {
            return Some((addr - 0x0000_00fd_0000_0000) % len);
        }
        None
    }
}

/// Decodes and formats the ASK descriptors (`0x34` bytes each) submitted via
/// MPIO `TRANSFER_ASK` (`0x07`) for trace logging.
fn mpio_trace_transfer_ask(ram: &mut Ram, xfer: MpioTransferAsk) -> Vec<String> {
    const ASK: u64 = 0x34;
    let ram_len = ram.len() as u64;
    let count = xfer.count.min(32);
    let mut lines = Vec::new();
    for i in 0..u64::from(count) {
        let ask = xfer.buffer.saturating_add(i * ASK);
        if ask.saturating_add(ASK) > ram_len {
            lines.push(format!("MPIO ASK[{i}] out-of-range addr={ask:#x}"));
            break;
        }
        let dw0 = ram.read(ask, Width::B4) as u32;
        let dw2 = ram.read(ask + 8, Width::B4) as u32;
        let dw3 = ram.read(ask + 12, Width::B4) as u32;
        // openSIL FW3_LINK_STRUCT: the high half contains a width,
        // reversal, status and controller type, not an end lane.
        let start_lane = dw0 & 0xffff;
        let width = (dw0 >> 16) & 0x3f;
        let reversed = dw0 & (1 << 22) != 0;
        let engine_type = dw0 >> 28;
        let dev = (dw2 >> 3) & 0x1f;
        let fun = dw2 & 0x07;
        lines.push(format!(
            "MPIO ASK[{i}] start={start_lane} width={width} reversed={reversed} type={engine_type:#x} requested={dev:02x}.{fun} attr={dw3:#x}"
        ));
    }
    lines
}

/// The MPIO firmware's GET_ASK: every ASK (13 dwords) gets its state for
/// the SETUP_LINK phase (map 1, configure 2, PERST 4, train 6 if the port
/// trained, 8 if its slot is empty) and its wrapper-local port ID at +0x20.
///
/// On Phoenix, wrapper 0 is PHY lanes 0-19 and wrapper 1 is 20+.
/// On SP5/SP6 (Siena/Genoa/Turin), each 16-lane window in `0..128` is its own
/// `(ios, wrapper)` pair, and `128..132` / `132..136` are wrapper 2 on even IOSes.
fn mpio_get_ask(
    ram: &mut Ram,
    get_ask: crate::smn::MpioGetAsk,
    smn: &mut Smn,
    nvme: Option<Bdf>,
    nic: Option<Bdf>,
) {
    const ASK: u64 = 0x34;
    let soc = smn.soc();
    if get_ask.phase == 0x30 {
        smn.mpio_links.clear();
    }
    let mut local = [0u32; 16];
    let available = (ram.len() as u64).saturating_sub(get_ask.buffer) / ASK;
    for i in 0..u64::from(get_ask.count).min(available) {
        let ask = get_ask.buffer + i * ASK;
        let lane = ram.read(ask, Width::B4) as u32;
        let start_lane = lane & 0xffff;
        let device = ram.read(ask + 8, Width::B4) as u32;
        let wrapper = match soc {
            AmdSoc::Phoenix => usize::from(start_lane >= 20),
            AmdSoc::Siena | AmdSoc::Genoa | AmdSoc::Turin => {
                if start_lane < 128 {
                    (start_lane / 16) as usize
                } else if start_lane < 132 {
                    8
                } else if start_lane < 136 {
                    9
                } else {
                    10 + (((start_lane - 136) / 16) as usize).min(5)
                }
            }
        };
        let port = Bdf::new(0, ((device >> 3) & 31) as u8, (device & 7) as u8);
        let trained = if soc == AmdSoc::Phoenix {
            // MPIO policy addresses the physical start lane, not the PCI
            // function. Lotus wires the SSD to 02.4, the K11 to 02.5.
            let present = Some(port) == nvme || Some(port) == nic;
            if present && get_ask.phase == 0x30 {
                smn.mpio_links
                    .insert(start_lane as u16, (port, Retrain::Firmware));
            }
            present
        } else {
            device == (2 << 3 | 5)
                || (nic.is_some() && device == (2 << 3 | 1))
                || (soc == AmdSoc::Siena && start_lane >= 128)
        };
        let state = match get_ask.phase {
            1 => 1,
            6 => 2,
            8 => 4,
            0x30 if trained => 6,
            0x30 => 8,
            _ => 0,
        };
        ram.write(
            ask + 0x20,
            Width::B4,
            u64::from(state | local[wrapper] << 16),
        );
        local[wrapper] += 1;
    }
}

fn write_ram(ram: &mut Ram, addr: u64, bytes: &[u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        ram.write(addr + i as u64, Width::B1, u64::from(b));
    }
}

impl Chipset for Phoenix {
    fn memory(&mut self, addr: u64, _access: Access) -> Option<Hit<'_>> {
        // Low DRAM (0 .. TOM)
        if addr < self.ram.len() as u64 {
            return Some(Hit::new(&mut self.ram, addr, "ram").quiet());
        }
        // ECAM / MMCONF (segment-aware)
        if self.mmconf_enabled
            && let Some(ecam) = decode_ecam(addr, self.mmconf_base, self.mmconf_bus_bits)
        {
            // Socket 1 DF4 node at 00:19.0..7 maps to peer_fabric node 0 (dev 0x18).
            // Never forward Socket 0's own 00:18.x DF node to peer_fabric.
            if !(ecam.segment == 0 && ecam.bus == 0 && ecam.dev == 0x18) {
                let peer_ecam = if ecam.segment == 0 && ecam.bus == 0 && ecam.dev == 0x19 {
                    EcamAddr { dev: 0x18, ..ecam }
                } else {
                    ecam
                };
                if self.peer_fabric.has_pci(peer_ecam) {
                    return self.peer_fabric.pci_hit(peer_ecam);
                }
            }
            if ecam.segment != 0 {
                // 1P Turin Segment 1 (RBs 4..7): expose root host bridges at <rb_bus>:00.0
                // and their IOMMUs at <rb_bus>:00.2 (backed by the 0x20/0x60/0xa0/0xe0 slots).
                if ecam.dev == 0 && ecam.func == 0 && (ecam.bus & 0x3f) == 0 {
                    self.host_bridge.set_rb_index(4 + (ecam.bus >> 6));
                    return Some(Hit::new(
                        &mut self.host_bridge,
                        u64::from(ecam.reg),
                        "pci seg1 00:00.0",
                    ));
                }
                if ecam.segment == 1 && ecam.dev == 0 && ecam.func == 2 && (ecam.bus & 0x3f) == 0 {
                    return self.pci_device(Bdf::new(ecam.bus | 0x20, 0, 2), u64::from(ecam.reg));
                }
                return None;
            }
            return self.pci_device(Bdf::new(ecam.bus, ecam.dev, ecam.func), u64::from(ecam.reg));
        }
        // Peer socket (Socket 1) MMIO: PSP BAR, IOMMUs, NBIO IOAPICs, secondary FCH.
        if self.peer_fabric.has_mmio(addr) {
            return self.peer_fabric.mmio_hit(addr);
        }
        // IOAPIC
        if (0xfec0_0000..0xfec0_1000).contains(&addr) {
            return Some(Hit::new(&mut self.ioapic, addr - 0xfec0_0000, "ioapic"));
        }
        // NBIO IOAPIC (RB 0 + extra RBs 1..7 on SP5/SP6)
        let nbio_base = self.host_bridge.smn.borrow().ioapic_bar_base();
        if let Some(base) = nbio_base
            && (base..base + 0x100).contains(&addr)
        {
            if let Some(id) = self.host_bridge.smn.borrow_mut().take_nbio_ioapic_id() {
                self.nbio_ioapic.set_id(id);
            }
            return Some(Hit::new(&mut self.nbio_ioapic, addr - base, "nbio_ioapic"));
        }
        if self.host_bridge.smn.borrow().soc() != AmdSoc::Phoenix {
            for rb in 1..8u8 {
                let hit = self.host_bridge.smn.borrow().nbio_ioapic_for_rb(rb);
                if let Some((base, id)) = hit
                    && (base..base + 0x100).contains(&addr)
                {
                    let apic = &mut self.nbio_ioapics_extra[usize::from(rb - 1)];
                    if id != 0 {
                        apic.set_id(id);
                    }
                    return Some(Hit::new(apic, addr - base, "nbio_ioapic"));
                }
            }
        }
        // FCH SPI MMIO
        if (0xfec1_0000..0xfec1_1000).contains(&addr) {
            return Some(Hit::new(&mut self.spi, addr - 0xfec1_0000, "fch_spi"));
        }
        if (0xfec1_1000..0xfec1_2000).contains(&addr)
            && self.host_bridge.smn.borrow().soc() == AmdSoc::Phoenix
        {
            return Some(Hit::new(&mut self.hfp_spi, addr - 0xfec1_1000, "hfp_spi"));
        }
        // FCH eSPI MMIO
        if (0xfec2_0000..0xfec2_1000).contains(&addr) {
            return Some(Hit::new(
                &mut self.espi_mmio,
                addr - 0xfec2_0000,
                "fch_espi",
            ));
        }
        // HPET
        if (0xfed0_0000..0xfed0_0400).contains(&addr) {
            return Some(Hit::new(&mut self.hpet, addr - 0xfed0_0000, "hpet"));
        }
        // Optional TPM 2.0 (CRB or TIS at 0xfed4_0000)
        if self
            .tpm
            .as_ref()
            .is_some_and(|tpm| (AmdTpm::BASE..AmdTpm::BASE + tpm.mmio_len()).contains(&addr))
        {
            return self
                .tpm
                .as_mut()
                .map(|tpm| Hit::new(tpm, addr - AmdTpm::BASE, "tpm2"));
        }
        // FCH SMI EventStatus (0x200) and SmiSciStatus (0x210): W1C, always 0.
        if (0xfed8_0200..0xfed8_0204).contains(&addr) || (0xfed8_0210..0xfed8_0214).contains(&addr)
        {
            return Some(Hit::new(&mut self.fch_smi_sts, 0x20, "fch_smi_sci_sts"));
        }
        // FCH SMI status/pointer (W1C) at 0xfed8_0280..0xfed8_0298
        if (0xfed8_0280..0xfed8_0298).contains(&addr) {
            return Some(Hit::new(
                &mut self.fch_smi_sts,
                addr - 0xfed8_0280,
                "fch_smi",
            ));
        }
        // FCH ACPI MMIO PM Timer at 0xfed8_0808
        if (0xfed8_0808..0xfed8_080c).contains(&addr) {
            return Some(Hit::new(&mut self.pm_tmr, addr - 0xfed8_0808, "fch_pm_tmr"));
        }
        // FCH SMBus host controller at 0xfed8_0a00..0xfed8_0a20
        if (AmdSmbus::MMIO_BASE..AmdSmbus::MMIO_BASE + AmdSmbus::LEN).contains(&addr) {
            return Some(Hit::new(
                &mut self.smbus,
                addr - AmdSmbus::MMIO_BASE,
                "fch_smbus",
            ));
        }
        // FCH GPIO (AMD0030) at 0xfed8_1500..0xfed8_1900 (256 pins)
        if (0xfed8_1500..0xfed8_1500 + AMD_GPIO_MMIO_LEN).contains(&addr) {
            return Some(Hit::new(&mut self.gpio, addr - 0xfed8_1500, "fch_gpio"));
        }
        // FCH ACPI MMIO
        if (0xfed8_0000..0xfed8_2000).contains(&addr) {
            return Some(Hit::new(&mut self.fch_mmio, addr - 0xfed8_0000, "fch_mmio"));
        }
        if (0xfedc_2000..0xfedc_6000).contains(&addr) && self.i2c.is_some() {
            let offset = addr - 0xfedc_2000;
            let bus = offset / DESIGNWARE_MMIO_LEN;
            if self.fch_mmio.powered(17) && self.fch_mmio.powered(5 + bus) {
                return Some(Hit::new(
                    &mut self.i2c.as_mut()?.get_mut(bus as usize)?.0,
                    offset % DESIGNWARE_MMIO_LEN,
                    "fch_i2c",
                ));
            }
        }
        // FCH UARTs and their legacy decode
        if FchUarts::decodes(addr) {
            let (uart, offset) = self.uarts.memory(addr)?;
            return Some(Hit::new(uart, offset, "fch_uart"));
        }
        // PSP BAR MMIO (1 MiB window configured via SMN 0x13b1_02e0)
        if let Some(psp_base) = self.host_bridge.smn.borrow().psp_bar_base()
            && addr >= psp_base
            && addr < psp_base + 0x10_0000
        {
            return Some(Hit::new(
                &mut self.psp_mmio_proxy,
                addr - psp_base,
                "psp_bar",
            ));
        }
        // AMD IOMMU MMIO (512 KiB window configured via each RB's `bus:00.2` 0x44/0x48)
        if let Some((bus, iommu_base)) = self.iommu_mmio_base_for(addr) {
            return self
                .iommus
                .get_mut(&bus)
                .map(|iommu| Hit::new(iommu, addr - iommu_base, "iommu"));
        }
        // PCIe NVMe controller BAR0 MMIO
        if let Some(bar0) = self.nvme.as_ref().and_then(Nvme::bar0)
            && addr >= bar0
            && addr < bar0 + u64::from(nvme::BAR0_SIZE)
        {
            return self
                .nvme
                .as_mut()
                .map(|nvme| Hit::new(nvme, addr - bar0, "nvme"));
        }
        // Generic board-attached PCIe endpoint BAR MMIO windows
        let slot_hit = self.pcie_slots.iter().enumerate().find_map(|(idx, slot)| {
            slot.endpoint
                .mmio_windows()
                .into_iter()
                .find(|&(_, base, len)| addr >= base && addr < base + len)
                .map(|(bar, base, _)| (idx, bar, addr - base, slot.endpoint.label()))
        });
        if let Some((idx, bar, off, label)) = slot_hit {
            return self.pcie_slots[idx]
                .endpoint
                .bar_device_for(bar)
                .map(|dev| Hit::new(dev, off, label));
        }
        // PCIe NIC endpoint BAR0 MMIO
        if let Some((base, len)) = self.nic.as_ref().and_then(|n| n.mmio_window())
            && addr >= base
            && addr < base + len
        {
            return self
                .nic
                .as_mut()
                .and_then(|n| n.bar_device())
                .map(|dev| Hit::new(dev, addr - base, "nic"));
        }
        // CXL Host Bridge Component Registers (CHBCR, 64 KiB at CXL_CHBCR_BASE)
        if self.cxl.is_some() && (CXL_CHBCR_BASE..CXL_CHBCR_BASE + CXL_CHBCR_LEN).contains(&addr) {
            return self
                .cxl
                .as_mut()
                .map(|port| Hit::new(&mut port.host_bridge, addr - CXL_CHBCR_BASE, "cxl_chbcr"));
        }
        // CXL Type-3 BAR0/BAR2 MMIO and CHBCR-gated CXL.mem HPA memory
        if self
            .cxl
            .as_ref()
            .is_some_and(|port| port.decodes_bars(addr))
        {
            return self.cxl.as_mut().and_then(|port| port.bar_memory(addr));
        }
        if self.cxl.as_ref().is_some_and(|port| port.decodes_mem(addr)) {
            return self.cxl.as_mut().and_then(|port| port.cxl_memory(addr));
        }
        // Internal Phoenix xHCI0 controller BAR0 MMIO (64 KiB)
        if let Some(bar0) = self.xhci_bar0()
            && addr >= bar0
            && addr < bar0 + XHCI_MMIO_LEN
        {
            return Some(Hit::new(&mut self.xhci, addr - bar0, "xhci"));
        }
        // Top-16 MiB SPI ROM2 window
        if let Some(off) = self.flash_offset(addr) {
            return Some(Hit::new(&mut self.flash, off, "flash").rom());
        }
        // Extra MMIO devices
        if let Some((dev, off, name)) = self.mmio.lookup(addr) {
            return Some(Hit::new(dev, off, name.to_owned()));
        }
        None
    }

    fn port(&mut self, port: u16, width: Width) -> Option<Hit<'_>> {
        match port {
            0x20..=0x21 => Some(Hit::new(
                &mut self.pic.master,
                u64::from(port - 0x20),
                "pic",
            )),
            0xa0..=0xa1 => Some(Hit::new(&mut self.pic.slave, u64::from(port - 0xa0), "pic")),
            0x40..=0x43 => Some(Hit::new(&mut self.pit, u64::from(port - 0x40), "pit")),
            0x61 => Some(Hit::new(&mut self.port61, 0, "port61")),
            0x70..=0x73 => Some(Hit::new(&mut self.cmos, u64::from(port - 0x70), "cmos")),
            0x80..=0x83 => Some(Hit::new(&mut self.post, u64::from(port - 0x80), "post")),
            _ if self.uarts.decodes_port(port) => {
                let (uart, offset) = self.uarts.port(port)?;
                Some(Hit::new(uart, offset, "fch_uart"))
            }
            0xc00..=0xc01 => Some(Hit::new(
                &mut self.pci_intr,
                u64::from(port - 0xc00),
                "pci_intr",
            )),
            0xcd6..=0xcd7 => Some(Hit::new(
                &mut self.pmio_port,
                u64::from(port - 0xcd6),
                "fch_pmio",
            )),
            0xcf9 if width == Width::B1 => Some(Hit::new(&mut self.cf9, 0, "cf9_reset")),
            0xcf8..=0xcfb => Some(Hit::new(
                &mut self.pci_address,
                u64::from(port - 0xcf8),
                "pci_addr",
            )),
            0xcfc..=0xcff => {
                let (bdf, reg) = self.pci_address.target(port)?;
                self.pci_device(bdf, reg)
            }
            _ => {
                let pm00 = self.fch_mmio.read(0x300, Width::B2) as u16;
                if (pm00 & 0x0010) != 0 {
                    let smbus_base = pm00 & 0xff00;
                    if smbus_base != 0
                        && (smbus_base..smbus_base.saturating_add(AmdSmbus::LEN as u16))
                            .contains(&port)
                    {
                        return Some(Hit::new(
                            &mut self.smbus,
                            u64::from(port - smbus_base),
                            "fch_smbus",
                        ));
                    }
                }
                let smi_cmd = self.fch_mmio.read(0x36a, Width::B2) as u16;
                if smi_cmd != 0 && (smi_cmd..smi_cmd.saturating_add(2)).contains(&port) {
                    return Some(Hit::new(
                        &mut self.apm_port,
                        u64::from(port - smi_cmd),
                        "apm_smi",
                    ));
                }
                let pm_tmr_base = self.fch_mmio.read(0x364, Width::B2) as u16;
                if pm_tmr_base != 0 && (pm_tmr_base..pm_tmr_base.saturating_add(4)).contains(&port)
                {
                    return Some(Hit::new(
                        &mut self.pm_tmr,
                        u64::from(port - pm_tmr_base),
                        "pm_tmr",
                    ));
                }
                let pm1_base = self.fch_mmio.read(0x360, Width::B2) as u16;
                if pm1_base != 0 && (pm1_base..pm1_base.saturating_add(8)).contains(&port) {
                    return Some(Hit::new(&mut self.pm1, u64::from(port - pm1_base), "pm1"));
                }
                if let Some((dev, off, name)) = self.io.lookup(u64::from(port)) {
                    // Client board peripherals are downstream of eSPI. A
                    // missing decode must look like an undriven bus.
                    if self.host_bridge.smn.borrow().soc() == AmdSoc::Phoenix
                        && !self.espi_mmio.decodes_port(port, width)
                    {
                        return None;
                    }
                    return Some(Hit::new(dev, off, name.to_owned()));
                }
                None
            }
        }
    }

    fn peek(&mut self, addr: u64, _access: Access, buf: &mut [u8]) -> usize {
        if let Some(bytes) = self.ram.bytes()
            && (addr as usize) < bytes.len()
        {
            let slice = &bytes[addr as usize..];
            let len = slice.len().min(buf.len());
            buf[..len].copy_from_slice(&slice[..len]);
            return len;
        }
        if let Some(off) = self.flash_offset(addr) {
            return self
                .flash
                .0
                .peek_range(off as usize, self.flash.0.len(), buf);
        }
        if let Some(ref cxl) = self.cxl {
            let n = cxl.peek(addr, buf);
            if n > 0 {
                return n;
            }
        }
        0
    }

    fn tick(&mut self) {
        self.pit.tick();
        self.hpet.tick(&mut self.ioapic);
        self.pci_intr
            .deliver_uarts(&self.uarts, &mut self.ioapic, &self.isa_irqs);
        for (irq, line) in &self.serial_irqs {
            irq.deliver(line, &mut self.ioapic, &self.isa_irqs);
        }
        if let Some(buses) = &mut self.i2c {
            let amba = self.fch_mmio.powered(17);
            for (bus, (controller, line)) in buses.iter_mut().enumerate() {
                let powered = amba && self.fch_mmio.powered(5 + bus as u64);
                controller.process();
                line.set(powered && controller.interrupt_pending());
                self.pci_intr.deliver_edge(
                    0x70 + bus as u8,
                    line,
                    &mut self.ioapic,
                    &self.isa_irqs,
                );
            }
        }
        let transfer_ask = self.host_bridge.smn.borrow_mut().take_mpio_transfer_ask();
        if let Some(xfer) = transfer_ask {
            let lines = mpio_trace_transfer_ask(&mut self.ram, xfer);
            let mut smn = self.host_bridge.smn.borrow_mut();
            for line in lines {
                smn.push_trace(line);
            }
        }
        let get_ask = self.host_bridge.smn.borrow_mut().take_mpio_get_ask();
        if let Some(get_ask) = get_ask {
            let mut smn = self.host_bridge.smn.borrow_mut();
            mpio_get_ask(
                &mut self.ram,
                get_ask,
                &mut smn,
                self.nvme.as_ref().map(|_| self.nvme_bridge),
                self.nic.as_ref().map(|_| self.nic_bridge),
            );
            smn.mpio_done();
        }
        for node in &self.peer_fabric.nodes {
            let transfer_ask = node.smn.borrow_mut().take_mpio_transfer_ask();
            if let Some(xfer) = transfer_ask {
                let lines = mpio_trace_transfer_ask(&mut self.ram, xfer);
                let mut smn = node.smn.borrow_mut();
                for line in lines {
                    smn.push_trace(line);
                }
            }
            let get_ask = node.smn.borrow_mut().take_mpio_get_ask();
            if let Some(get_ask) = get_ask {
                let mut smn = node.smn.borrow_mut();
                mpio_get_ask(&mut self.ram, get_ask, &mut smn, None, None);
                smn.mpio_done();
            }
        }
        let table = self.host_bridge.smn.borrow_mut().power.pending_table.take();
        if let Some(address) = table {
            self.transfer_power_table(address);
        }
        self.process_psp_cmd();
        for node in &self.peer_fabric.nodes {
            if let Some((cmd, _buf)) = node.smn.borrow().pending_psp_cmd {
                // Only Socket 0 master PSP owns SPI/ROM-Armor; peer PSP rejects SPI writes.
                let status: u16 = if matches!(cmd, 0x16 | 0x50..=0x53) {
                    1
                } else {
                    0
                };
                node.smn.borrow_mut().complete_psp_cmd(status);
            }
        }
        for iommu in self.iommus.values_mut() {
            iommu.process_commands(&mut self.ram);
        }
        self.peer_fabric.tick_iommus(&mut self.ram);
        if let Some(nvme_bus) = self.nvme_bus()
            && let Some(nvme) = &mut self.nvme
            && nvme.has_pending()
            && let Some(iommu) = self.iommus.get(&0)
        {
            let xlat = IommuTranslator {
                iommu,
                dev_id: u16::from(nvme_bus) << 8,
            };
            nvme.process_dma(&mut self.ram, &xlat);
        }
        if self.nic_bus().is_some()
            && let Some(nic) = &mut self.nic
        {
            let bme = nic.config().command.get() & CMD_BUS_MASTER != 0;
            let mut dma = femu_pci::PciDma::new(&mut self.ram, &mut self.dma_bus, bme);
            nic.tick(&mut dma);
        }
        let xhci_cmd = self.xhci.pci.header.command.get();
        if self.xhci_bar0().is_some() {
            self.xhci
                .set_dma_bme_enabled(xhci_cmd & CMD_BUS_MASTER != 0);
            self.xhci.process(&mut self.ram);
        }
        let xhci_int_pending = self.xhci.interrupt_pending();
        // Mirror controller interrupt status into PCI Status.IS (bit 3).
        let status = self.xhci.pci.header.status.get();
        self.xhci.pci.header.status.set(if xhci_int_pending {
            status | (1 << 3)
        } else {
            status & !(1 << 3)
        });
        let irq_active = xhci_int_pending && (xhci_cmd & CMD_INTX_DISABLE) == 0;
        let intx_pin = self.xhci.pci.header.interrupt_pin.get().saturating_sub(1);
        if let Some(nbio_pin) = self
            .host_bridge
            .smn
            .borrow()
            .nbio_bridge_irq_pin((8 << 3) | 1, intx_pin)
        {
            self.nbio_ioapic.set_level(nbio_pin, irq_active);
        }
        if let Some(tpm) = &mut self.tpm {
            tpm.tick(&mut self.ram);
        }
    }

    fn next_event_ns(&self) -> Option<u64> {
        [
            self.hpet.next_event_ns(),
            self.xhci.next_event_ns(),
            self.tpm.as_ref().and_then(AmdTpm::next_event_ns),
        ]
        .into_iter()
        .flatten()
        .chain(
            self.i2c
                .iter()
                .flatten()
                .filter_map(|(controller, _)| controller.next_event_ns()),
        )
        .min()
    }

    fn report_gaps(&self, audit: &mut femu_pc::Audit) {
        self.host_bridge.smn.borrow().report_gaps(audit);
        for gap in &self.handoff_gaps {
            *audit.gaps.entry(format!("FirmwareGap {gap}")).or_default() += 1;
        }
    }

    fn take_trace_events(&mut self) -> Vec<String> {
        let mut events = self.host_bridge.smn.borrow_mut().take_trace_events();
        for node in &self.peer_fabric.nodes {
            events.extend(node.smn.borrow_mut().take_trace_events());
        }
        events.extend(self.espi_mmio.take_trace_events());
        events.extend(self.spi.take_trace_events());
        events.extend(self.post.take_trace_events());
        events.extend(self.extra_events.borrow_mut().drain(..));
        events
    }

    fn drain_released_cores(&mut self, out: &mut Vec<usize>) {
        let mask = self.host_bridge.smn.borrow_mut().take_released_cores();
        for bit in 0..64 {
            if (mask & (1u64 << bit)) != 0 {
                out.push(bit);
            }
        }
        self.peer_fabric.drain_released_cores(out);
    }

    fn interrupt_pending(&mut self) -> bool {
        let iommu = self.iommus.get(&0);
        let ram = &mut self.ram;
        let fch = self
            .ioapic
            .highest_pending_vector_with(|rte| {
                iommu.map_or_else(
                    || Some((rte & 0xff) as u8),
                    |i| i.resolve_ioapic_vector(ram, 0x00a0, rte),
                )
            })
            .is_some();
        let nbio = self
            .nbio_ioapic
            .highest_pending_vector_with(|rte| {
                iommu.map_or_else(
                    || Some((rte & 0xff) as u8),
                    |i| i.resolve_ioapic_vector(ram, 0x0001, rte),
                )
            })
            .is_some();
        fch || nbio || self.peer_fabric.interrupt_pending(&mut self.ram) || self.pic.pending()
    }

    fn take_smi(&mut self) -> bool {
        let mut st = self.sw_smi.borrow_mut();
        std::mem::take(&mut st.pending)
    }

    fn acknowledge_interrupt(&mut self) -> u8 {
        let iommu = self.iommus.get(&0);
        let ram = &mut self.ram;
        let resolve = |dev_id: u16, rte: u64, ram: &mut Ram| {
            iommu.map_or_else(
                || Some((rte & 0xff) as u8),
                |i| i.resolve_ioapic_vector(ram, dev_id, rte),
            )
        };
        let fch_vec = self
            .ioapic
            .highest_pending_vector_with(|rte| resolve(0x00a0, rte, ram));
        let nbio_vec = self
            .nbio_ioapic
            .highest_pending_vector_with(|rte| resolve(0x0001, rte, ram));
        match (fch_vec, nbio_vec) {
            (Some(fch), Some(nbio)) if nbio > fch => self
                .nbio_ioapic
                .acknowledge_with(|rte| resolve(0x0001, rte, ram))
                .unwrap(),
            (Some(_), _) => self
                .ioapic
                .acknowledge_with(|rte| resolve(0x00a0, rte, ram))
                .unwrap(),
            (None, Some(_)) => self
                .nbio_ioapic
                .acknowledge_with(|rte| resolve(0x0001, rte, ram))
                .unwrap(),
            (None, None) => self
                .peer_fabric
                .acknowledge_interrupt(&mut self.ram)
                .unwrap_or_else(|| self.pic.acknowledge()),
        }
    }

    fn eoi(&mut self, vector: u8) {
        let iommu = self.iommus.get(&0);
        let ram = &mut self.ram;
        self.ioapic.eoi_with(vector, |rte| {
            iommu.map_or_else(
                || Some((rte & 0xff) as u8),
                |i| i.resolve_ioapic_vector(ram, 0x00a0, rte),
            )
        });
        self.nbio_ioapic.eoi_with(vector, |rte| {
            iommu.map_or_else(
                || Some((rte & 0xff) as u8),
                |i| i.resolve_ioapic_vector(ram, 0x0001, rte),
            )
        });
        self.peer_fabric.eoi(vector, &mut self.ram);
    }

    fn msr_written(&mut self, index: u32, value: u64) {
        if index == MSR_MMIO_CONF_BASE {
            self.mmconf_enabled = value & 1 != 0;
            let raw_bits = ((value >> 2) & 0xf).min(12) as u8;
            self.mmconf_bus_bits = if raw_bits == 0 { 8 } else { raw_bits };
            self.mmconf_len = 1u64 << (20 + u32::from(self.mmconf_bus_bits));
            self.mmconf_base = value & 0x000f_ffff_fff0_0000;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fch_spi_jedec_program_and_erase_share_flash_backing() {
        let backing = NorFlash::new_erased(32 * 1024 * 1024, NorFlashConfig::w25q256jv());
        backing.set_ext_addr(1);
        backing.set_four_byte_mode(true);
        let mut cfg = AmdSpi100Config::phoenix();
        cfg.cycle_delay_ns = 0;
        let mut spi = AmdSpi100Controller::new(cfg, backing.clone(), Clock::new());
        let read_byte = |off: u32| {
            let mut b = [0u8; 1];
            backing.read_raw(off, &mut b);
            b[0]
        };

        // RDID (0x9f): Winbond W25Q256JV => ef 40 19.
        spi.write(0x45, Width::B1, 0x9f);
        spi.write(0x48, Width::B1, 0); // tx_cnt = 0
        spi.write(0x4b, Width::B1, 3); // rx_cnt = 3
        spi.write(0x47, Width::B1, 1 << 7); // execute
        assert_eq!(spi.read(0x80, Width::B1), 0xef);
        assert_eq!(spi.read(0x81, Width::B1), 0x40);
        assert_eq!(spi.read(0x82, Width::B1), 0x19);

        // 32 MiB flash starts in 4-byte address mode (SPI_ROM_ADDR32_CTRL0 bit 0 = 1)
        // with SPIx5C=0 (top 16 MiB) and ROM3 base at 0xfd_0000_0000.
        assert_eq!(spi.read(0x50, Width::B1) & 1, 1);
        assert_eq!(spi.read(0x5c, Width::B1), 0);
        assert_eq!(spi.read(0x64, Width::B4), 0xfd);

        // EX4B (0xe9) switches to 3-byte addressing; WREN (0x06) sets WEL in RDSR (0x05).
        spi.write(0x45, Width::B1, 0xe9);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x4b, Width::B1, 0);
        spi.write(0x47, Width::B1, 1 << 7);

        spi.write(0x45, Width::B1, 0x06);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x4b, Width::B1, 0);
        spi.write(0x47, Width::B1, 1 << 7);

        // RDSR (0x05) with tx=1, rx=2 places RX bytes at FIFO[tx..tx+rx] = 0x81..0x82.
        spi.write(0x80, Width::B1, 0x00);
        spi.write(0x81, Width::B1, 0xff);
        spi.write(0x45, Width::B1, 0x05);
        spi.write(0x48, Width::B1, 1);
        spi.write(0x4b, Width::B1, 2);
        spi.write(0x47, Width::B1, 1 << 7);
        assert_eq!(spi.read(0x81, Width::B1), 0x02);
        assert_eq!(spi.read(0x82, Width::B1), 0x02);

        // 3-byte Page Program (0x02) at 0x002000 with default ext_addr=1 => 0x0100_2000.
        spi.write(0x45, Width::B1, 0x02);
        spi.write(0x80, Width::B1, 0x00);
        spi.write(0x81, Width::B1, 0x20);
        spi.write(0x82, Width::B1, 0x00);
        spi.write(0x83, Width::B1, 0x5a);
        spi.write(0x84, Width::B1, 0xa5);
        spi.write(0x48, Width::B1, 5);
        spi.write(0x4b, Width::B1, 0);
        spi.write(0x47, Width::B1, 1 << 7);
        assert_eq!(read_byte(0x0100_2000), 0x5a);
        assert_eq!(read_byte(0x0100_2001), 0xa5);

        // WREN + 4K Sector Erase (0x20) restores 0xff.
        spi.write(0x45, Width::B1, 0x06);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x47, Width::B1, 1 << 7);

        spi.write(0x45, Width::B1, 0x20);
        spi.write(0x80, Width::B1, 0x00);
        spi.write(0x81, Width::B1, 0x20);
        spi.write(0x82, Width::B1, 0x00);
        spi.write(0x48, Width::B1, 3);
        spi.write(0x47, Width::B1, 1 << 7);
        assert_eq!(read_byte(0x0100_2000), 0xff);

        // 32 MiB flash advertises SPI_ROM_ADDR32_CTRL0 (0x50 bit 0).
        assert_eq!(spi.read(0x50, Width::B1) & 1, 1);

        // EN4B (0xb7) + 4-byte Page Program (0x02) in lower half + 4-byte READ (0x03)
        // returns RX bytes at FIFO offset 0x80 + tx.
        spi.write(0x45, Width::B1, 0xb7);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x4b, Width::B1, 0);
        spi.write(0x47, Width::B1, 1 << 7);

        spi.write(0x45, Width::B1, 0x06);
        spi.write(0x47, Width::B1, 1 << 7);

        spi.write(0x45, Width::B1, 0x02);
        spi.write(0x80, Width::B1, 0x00);
        spi.write(0x81, Width::B1, 0x48);
        spi.write(0x82, Width::B1, 0x50);
        spi.write(0x83, Width::B1, 0x00);
        spi.write(0x84, Width::B1, 0x41);
        spi.write(0x85, Width::B1, 0x50);
        spi.write(0x48, Width::B1, 6);
        spi.write(0x4b, Width::B1, 0);
        spi.write(0x47, Width::B1, 1 << 7);
        assert_eq!(
            [read_byte(0x0048_5000), read_byte(0x0048_5001)],
            [0x41, 0x50]
        );

        spi.write(0x45, Width::B1, 0x03);
        spi.write(0x80, Width::B1, 0x00);
        spi.write(0x81, Width::B1, 0x48);
        spi.write(0x82, Width::B1, 0x50);
        spi.write(0x83, Width::B1, 0x00);
        spi.write(0x48, Width::B1, 4);
        spi.write(0x4b, Width::B1, 2);
        spi.write(0x47, Width::B1, 1 << 7);
        assert_eq!(spi.read(0x84, Width::B1), 0x41);
        assert_eq!(spi.read(0x85, Width::B1), 0x50);
    }

    #[test]
    fn hpet_periodic_timer_delivers_ioapic_interrupt() {
        let clock = Clock::new();
        let mut hpet = Hpet::new(clock.clone());
        let mut ioapic = IoApic::default();

        // Unmask IOAPIC pin 22 with vector 0x50.
        ioapic.write(0x00, Width::B1, 0x10 + 22 * 2);
        ioapic.write(0x10, Width::B4, 0x50);

        // Configure Timer 0: IRQ 22, periodic (bit 3), VAL_SET_CNF (bit 6), INT_ENB (bit 2).
        let cfg = (22u64 << 9) | (1 << 6) | (1 << 3) | (1 << 2);
        hpet.write(0x100, Width::B8, cfg);
        hpet.write(0x108, Width::B8, 100); // comparator
        hpet.write(0x108, Width::B8, 100); // period
        hpet.write(0x10, Width::B8, 1); // ENABLE_CNF

        hpet.tick(&mut ioapic);
        assert!(!ioapic.pending());

        // Advance clock by 10 us (~143 ticks > 100).
        clock.advance(10_000);
        hpet.tick(&mut ioapic);
        assert_eq!(ioapic.acknowledge(), Some(0x50));
        assert!(!ioapic.pending());

        // Next period fires after another 10 us.
        clock.advance(10_000);
        hpet.tick(&mut ioapic);
        assert_eq!(ioapic.acknowledge(), Some(0x50));
    }

    #[test]
    fn hpet_level_periodic_timer_deasserts_on_sts_clear() {
        let clock = Clock::new();
        let mut hpet = Hpet::new(clock.clone());
        let mut ioapic = IoApic::default();

        // Unmask IOAPIC pin 22 as level-triggered (bit 15) with vector 0x51.
        ioapic.write(0x00, Width::B1, 0x10 + 22 * 2);
        ioapic.write(0x10, Width::B4, 0x0000_8051);

        // Configure Timer 0: IRQ 22, level-triggered (bit 1), periodic (bit 3),
        // VAL_SET_CNF (bit 6), INT_ENB (bit 2).
        let cfg = (22u64 << 9) | (1 << 6) | (1 << 3) | (1 << 2) | (1 << 1);
        hpet.write(0x100, Width::B8, cfg);
        hpet.write(0x108, Width::B8, 100);
        hpet.write(0x108, Width::B8, 100);
        hpet.write(0x10, Width::B8, 1);

        clock.advance(10_000);
        hpet.tick(&mut ioapic);
        assert_eq!(ioapic.acknowledge(), Some(0x51));

        // Clear HPET_STS bit 0 (W1C) before EOI: line must deassert (no storm).
        hpet.write(0x20, Width::B8, 1);
        hpet.tick(&mut ioapic);
        ioapic.eoi(0x51);
        assert!(!ioapic.pending());

        // Next period fires cleanly.
        clock.advance(10_000);
        hpet.tick(&mut ioapic);
        assert_eq!(ioapic.acknowledge(), Some(0x51));
    }

    #[test]
    fn fch_aoac_espi_and_cf9_behave_like_hardware() {
        let mut aoac = FchAcpiMmio::default();
        aoac.write(0x1e40, Width::B1, 0x08); // PWR_ON_DEV=1
        assert_eq!(aoac.read(0x1e41, Width::B1), 0x07);
        aoac.write(0x1e40, Width::B1, 0x00);
        assert_eq!(aoac.read(0x1e41, Width::B1), 0x00);

        let mut espi = FchEspiMmio::default();
        // GET_CONFIGURATION (cmd=1) for General Capabilities (0x0008):
        espi.write(0x00, Width::B4, (0x08 << 16) | 0x08 | 0x01);
        assert_eq!(espi.read(0x00, Width::B4) & 0x08, 0);
        assert_eq!(espi.read(0x04, Width::B4), 0x0304_000f);
        assert_ne!(espi.read(0x70, Width::B4) & (1 << 28), 0);

        // Out of reset: Peripheral (0x0010) is enabled+ready + 256B max payload RO cap (0x33),
        // VW (0x0020) is disabled with max VW count RO cap (0x3f00).
        espi.write(0x00, Width::B4, (0x10 << 16) | 0x08 | 0x01);
        assert_eq!(espi.read(0x04, Width::B4), 0x0000_0033);
        espi.write(0x00, Width::B4, (0x20 << 16) | 0x08 | 0x01);
        assert_eq!(espi.read(0x04, Width::B4) & 0x3, 0);

        // SET_CONFIGURATION (cmd=0) enables VW (0x0020) -> ready bit (bit 1) asserts.
        espi.write(0x04, Width::B4, 0x0000_3f01);
        espi.write(0x00, Width::B4, (0x20 << 16) | 0x08);
        espi.write(0x00, Width::B4, (0x20 << 16) | 0x08 | 0x01);
        assert_eq!(espi.read(0x04, Width::B4), 0x0000_3f03);

        // IN_BAND_RESET (cmd=2) disables VW again while keeping Peripheral enabled.
        espi.write(0x00, Width::B4, 0x08 | 0x02);
        espi.write(0x00, Width::B4, (0x20 << 16) | 0x08 | 0x01);
        assert_eq!(espi.read(0x04, Width::B4) & 0x3, 0);

        let mut cf9 = Cf9Reset::default();
        cf9.write(0, Width::B4, 0x06); // dword write must not trigger reset
        assert!(!cf9.triggered);
        cf9.write(0, Width::B1, 0x06); // byte write with SYS_RST|RST_CPU triggers reset
        assert!(cf9.triggered);
    }

    #[test]
    fn apob_encodes_configured_core_count() {
        let bytes = apob::build_apob_with_cores(DEFAULT_TOM, &[], 4);
        // Header (0x10) + Group 9 Type 9 (0x40 with 0 holes) + Group 3 Type 3 header (0x30).
        let ccx = &bytes[0x10 + 0x40..];
        let size = u32::from_le_bytes(ccx[12..16].try_into().unwrap()) as usize;
        let ccx_data = &ccx[0x30..size];
        assert_eq!(ccx_data.len(), 26, "Phoenix APOB 3/3 has one CCD");
        assert_eq!(ccx_data[0], 0); // CCD 0
        assert_eq!(ccx_data[1], 0); // Complex 0
        for core in 0..4 {
            assert_eq!(
                &ccx_data[2 + core * 3..2 + (core + 1) * 3],
                &[core as u8, 1, 0]
            );
        }
        assert_eq!(ccx_data[2 + 4 * 3], 0xff); // Core 4 absent
    }

    fn test_phoenix() -> Phoenix {
        let boot = PspBootImage {
            reset_image: Vec::new(),
            reset_dst: 0x0100_0000,
            reset_cs_base: 0x0100_0000,
            bl2_ram_addr: 0x0100_1000,
            bl2_bytes: Vec::new(),
            apob_dst: None,
            boot_slot: crate::psp_boot::PspBootSlot::Single,
            bios_dir_off: 0,
            rom_page: 0,
            efs_off: 0,
            flash_window_base: 0,
            efs_gen_word: 0,
            active_slot_range: None,
        };
        Phoenix::new(
            vec![0xff; 0x1000],
            boot,
            Clock::new(),
            Box::new(std::io::sink()),
        )
    }

    #[test]
    fn i2c_component_identity_follows_each_aoac_power_switch() {
        let mut phx = test_phoenix();
        phx.fch_mmio.write(0x1e4a, Width::B1, 8);
        assert!(phx.memory(0xfedc_20fc, Access::default()).is_none());
        phx.fch_mmio.write(0x1e62, Width::B1, 8); // AMBA
        for bus in 0..4 {
            let ctrl = 0xfed8_1e4a + 2 * bus;
            let id = 0xfedc_20fc + 0x1000 * bus;
            for on in [true, false] {
                let power = phx.memory(ctrl, Access::default()).unwrap();
                power
                    .device
                    .write(power.offset, Width::B1, if on { 8 } else { 0 });
                let value = phx
                    .memory(id, Access::default())
                    .map(|hit| hit.device.read(hit.offset, Width::B4));
                assert_eq!(value, on.then_some(0x4457_0140));
            }
        }
    }

    #[test]
    fn i2c_tx_empty_reaches_the_programmed_apic_input_once() {
        let mut phx = test_phoenix();
        phx.fch_mmio.write(0x1e62, Width::B1, 8);
        phx.fch_mmio.write(0x1e4a, Width::B1, 8);
        phx.pci_intr.write(0, Width::B1, 0xf0);
        phx.pci_intr.write(1, Width::B1, 10);
        phx.ioapic.write(0, Width::B1, 0x10 + 2 * 10);
        phx.ioapic.write(0x10, Width::B4, 0x51);
        for (addr, value) in [(0xfedc_2030, 1 << 4), (0xfedc_206c, 1)] {
            let hit = phx.memory(addr, Access::default()).unwrap();
            hit.device.write(hit.offset, Width::B4, value);
        }
        phx.tick();
        assert_eq!(phx.ioapic.highest_pending_vector(), Some(0x51));
        phx.ioapic.acknowledge();
        phx.tick();
        assert!(!phx.ioapic.pending());
    }

    #[test]
    fn boot_done_checks_both_hfp_rom_paths_via_the_smn_alias() {
        let mut phx = test_phoenix();
        let boot_done = |phx: &mut Phoenix| {
            phx.host_bridge.smn_write(0x0381_0570, 0x06 << 16);
            phx.tick();
            phx.host_bridge.smn_read(0x0381_0570) & 0xffff
        };
        let write = |phx: &mut Phoenix, addr, width, value| {
            let hit = phx.memory(addr, Access::default()).unwrap();
            hit.device.write(hit.offset, width, value);
        };
        write(&mut phx, 0xfec1_101d, Width::B1, 2);
        assert_ne!(boot_done(&mut phx), 0, "ROM enables still set");
        write(&mut phx, 0xfec1_101d, Width::B1, 0);
        write(&mut phx, 0xfec1_1000, Width::B4, 0);
        assert_ne!(boot_done(&mut phx), 0, "CS0 still selected");
        write(&mut phx, 0xfec1_101d, Width::B1, 2);
        phx.host_bridge.smn_write(crate::smn::HFP_SPI, 0x00c0_0000);
        assert_eq!(boot_done(&mut phx), 0, "ROM enables are clear-only");
    }

    #[test]
    fn psp_rejects_bad_buffer_and_nbio_ioapic_id_syncs_both_ways() {
        let mut phx = test_phoenix();

        // PSP ARMOR_SPI_TRANSACTION (0x51) with buf=0 must return status=1 (invalid parameter).
        phx.host_bridge.smn.borrow_mut().write(0x0381_0574, 0);
        phx.host_bridge.smn.borrow_mut().write(0x0381_0578, 0);
        phx.host_bridge
            .smn
            .borrow_mut()
            .write(0x0381_0570, 0x0051_0000);
        phx.tick();
        assert_eq!(
            phx.host_bridge.smn.borrow_mut().read(0x0381_0570) & 0xffff,
            1
        );

        // Enable NBIO IOAPIC BAR at 0xfec0_1000 and verify SMN <-> MMIO ID sync.
        phx.host_bridge
            .smn
            .borrow_mut()
            .write(0x13b1_02f0, 0xfec0_1001);
        phx.host_bridge
            .smn
            .borrow_mut()
            .write(0x0280_1000, 0x2200_0000);
        {
            let hit = phx.memory(0xfec0_1000, Access::default()).unwrap();
            hit.device.write(hit.offset, Width::B4, 0); // index 0 = IOAPIC_ID
        }
        let mmio_id = {
            let hit = phx.memory(0xfec0_1010, Access::default()).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(mmio_id, 0x2200_0000);

        // Writing a new ID via MMIO is reflected when read back through SMN 0x0280_1000.
        {
            let hit = phx.memory(0xfec0_1010, Access::default()).unwrap();
            hit.device.write(hit.offset, Width::B4, 0x2300_0000);
        }
        {
            let hit = phx.pci_device(Bdf::new(0, 0, 0), 0xb8).unwrap();
            hit.device.write(hit.offset, Width::B4, 0x0280_1000);
        }
        let smn_id = {
            let hit = phx.pci_device(Bdf::new(0, 0, 0), 0xbc).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(smn_id, 0x2300_0000);
    }

    #[test]
    fn xsave_cpuid_subleaves_match_advertised_xcr0_size() {
        let model = ryzen_8945hs();
        let topo = CpuTopology::flat(0, model.cores);
        let [xcr0_lo, cur_size, max_size, _] = (model.cpuid)(0xd, 0, topo);
        assert_eq!(xcr0_lo, 0x3); // x87 + SSE
        assert_eq!(cur_size, 576);
        assert_eq!(cur_size, max_size);
    }

    #[test]
    fn phoenix_cpuid_reports_per_core_topology() {
        let model = ryzen_8945hs_with_cores(CoreCount::new(4).unwrap());
        for core in 0..model.cores {
            let topo = CpuTopology::flat(core as u32, model.cores);
            let [_, ebx1, _, _] = (model.cpuid)(0x1, 0, topo);
            assert_eq!((ebx1 >> 16) & 0xff, model.cores as u32);

            let [eax_b1, ebx_b1, _, edx_b1] = (model.cpuid)(0xb, 1, topo);
            assert_eq!(eax_b1, 2); // log2(4)
            assert_eq!(ebx_b1, model.cores as u32);
            assert_eq!(edx_b1, core as u32);

            let [eax_b2, ebx_b2, ecx_b2, edx_b2] = (model.cpuid)(0xb, 2, topo);
            assert_eq!([eax_b2, ebx_b2, ecx_b2, edx_b2], [0, 0, 2, core as u32]);

            let [_, _, ecx_8, _] = (model.cpuid)(0x8000_0008, 0, topo);
            assert_eq!(ecx_8 & 0xff, (model.cores - 1) as u32);
            assert_eq!((ecx_8 >> 12) & 0xf, 2); // ApicIdSize

            let [eax_1e, ebx_1e, ecx_1e, _] = (model.cpuid)(0x8000_001e, 0, topo);
            assert_eq!(eax_1e, core as u32);
            assert_eq!(ebx_1e, core as u32);
            assert_eq!(ecx_1e, 0);
        }
    }

    /// Firmware reads CPUID 8000_0026h and halts unless the socket field
    /// sits above the CCD field and every x2APIC ID carries its socket
    /// there. Leaves 0xB and 8000_0008h must give the same package width.
    #[test]
    fn epyc_cpuid_topology_places_socket_above_ccd() {
        for soc in [AmdSoc::Siena, AmdSoc::Genoa, AmdSoc::Turin] {
            for sockets in [SocketCount::One, SocketCount::Two] {
                let model = cpu_model_for_sockets(soc, sockets, CoreCount::new(2).unwrap());
                assert_eq!(model.topology.len(), model.cores);
                for &topo in &model.topology {
                    let mut shifts = [0; 5];
                    for subleaf in 0..4 {
                        let [eax, _, ecx, _] = (model.cpuid)(0x8000_0026, subleaf, topo);
                        shifts[(ecx >> 8 & 0xff) as usize] = eax & 31;
                    }
                    let [_, core, complex, ccd, socket] = shifts;
                    let at = format!("{soc:?} {sockets:?}");
                    assert!(core <= complex && complex <= ccd && ccd < socket, "{at}");
                    assert_eq!(topo.apic_id >> socket, u32::from(topo.socket), "{at}");
                    let [package_shift, ..] = (model.cpuid)(0xb, 1, topo);
                    assert_eq!(package_shift & 31, socket, "{at}");
                    let [_, _, sizes, _] = (model.cpuid)(0x8000_0008, 0, topo);
                    assert_eq!(sizes >> 12 & 0xf, socket, "{at}");
                }
            }
        }
    }

    #[test]
    fn fch_spi_enforces_wren_restricted_cmd_rom_armor_and_ab_slot_bounds() {
        let backing = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
        let mut cfg = AmdSpi100Config::phoenix();
        cfg.cycle_delay_ns = 0;
        cfg.protected_ranges = vec![("active_slot_A".into(), 0x10_0000..0x20_0000)];
        let mut spi = AmdSpi100Controller::new(cfg, backing.clone(), Clock::new());
        let read_byte = |off: u32| {
            let mut b = [0u8; 1];
            backing.read_raw(off, &mut b);
            b[0]
        };

        // 1. Page Program without WREN must be rejected and set ILLEGAL_ACCESS (bit 21).
        spi.write(0x45, Width::B1, 0x02);
        spi.write(0x80, Width::B1, 0x00);
        spi.write(0x81, Width::B1, 0x10);
        spi.write(0x82, Width::B1, 0x00);
        spi.write(0x83, Width::B1, 0x42);
        spi.write(0x48, Width::B1, 4);
        spi.write(0x47, Width::B1, 0x80);
        assert_eq!(read_byte(0x1000), 0xff);
        assert_ne!(spi.read(0x02, Width::B1) & (1 << 5), 0);
        // W1C clears ILLEGAL_ACCESS.
        spi.write(0x02, Width::B1, 1 << 5);
        assert_eq!(spi.read(0x02, Width::B1) & (1 << 5), 0);

        // 2. Writing inside protected active_slot_A fails even with WREN.
        spi.write(0x45, Width::B1, 0x06);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x47, Width::B1, 0x80);
        spi.write(0x45, Width::B1, 0x02);
        spi.write(0x80, Width::B1, 0x10);
        spi.write(0x81, Width::B1, 0x00);
        spi.write(0x82, Width::B1, 0x00);
        spi.write(0x83, Width::B1, 0xaa);
        spi.write(0x48, Width::B1, 4);
        spi.write(0x47, Width::B1, 0x80);
        assert_eq!(read_byte(0x10_0000), 0xff);
        assert_ne!(spi.read(0x02, Width::B1) & (1 << 5), 0);
        spi.write(0x02, Width::B1, 1 << 5);

        // 3. Writing to inactive slot B (0x30_0000) succeeds with WREN.
        spi.write(0x45, Width::B1, 0x06);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x47, Width::B1, 0x80);
        spi.write(0x45, Width::B1, 0x02);
        spi.write(0x80, Width::B1, 0x30);
        spi.write(0x81, Width::B1, 0x00);
        spi.write(0x82, Width::B1, 0x00);
        spi.write(0x83, Width::B1, 0x55);
        spi.write(0x48, Width::B1, 4);
        spi.write(0x47, Width::B1, 0x80);
        assert_eq!(read_byte(0x30_0000), 0x55);

        // 4. SPI_RestrictedCmd (0x04) blocks matching opcode (0x20 = 4K erase).
        spi.write(0x04, Width::B1, 0x20);
        spi.write(0x45, Width::B1, 0x06);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x47, Width::B1, 0x80);
        spi.write(0x45, Width::B1, 0x20);
        spi.write(0x80, Width::B1, 0x30);
        spi.write(0x81, Width::B1, 0x00);
        spi.write(0x82, Width::B1, 0x00);
        spi.write(0x48, Width::B1, 3);
        spi.write(0x47, Width::B1, 0x80);
        assert_eq!(read_byte(0x30_0000), 0x55);
        assert_ne!(spi.read(0x02, Width::B1) & (1 << 5), 0);
        spi.write(0x02, Width::B1, 1 << 5);

        // 5. ROM Armor lockdown blocks all direct MMIO writes even outside protected ranges.
        spi.enable_rom_armor("test");
        spi.write(0x45, Width::B1, 0x06);
        spi.write(0x48, Width::B1, 0);
        spi.write(0x47, Width::B1, 0x80);
        spi.write(0x45, Width::B1, 0x02);
        spi.write(0x80, Width::B1, 0x30);
        spi.write(0x81, Width::B1, 0x00);
        spi.write(0x82, Width::B1, 0x01);
        spi.write(0x83, Width::B1, 0x77);
        spi.write(0x48, Width::B1, 4);
        spi.write(0x47, Width::B1, 0x80);
        assert_eq!(read_byte(0x30_0001), 0xff);
        assert_ne!(spi.read(0x02, Width::B1) & (1 << 5), 0);
    }

    #[test]
    fn iommu_capability_aliases_smn_and_decodes_512k_mmio() {
        let boot = PspBootImage {
            reset_image: Vec::new(),
            reset_dst: 0x0100_0000,
            reset_cs_base: 0x0100_0000,
            bl2_ram_addr: 0x0100_1000,
            bl2_bytes: Vec::new(),
            apob_dst: None,
            boot_slot: crate::psp_boot::PspBootSlot::Single,
            bios_dir_off: 0,
            rom_page: 0,
            efs_off: 0,
            flash_window_base: 0,
            efs_gen_word: 0,
            active_slot_range: None,
        };
        let mut phx = Phoenix::new(
            vec![0xff; 0x1000],
            boot,
            Clock::new(),
            Box::new(std::io::sink()),
        );
        let d0f2 = Bdf::new(0, 0, 2);

        // Capability header, range, and misc defaults match PPR 55570 via both PCI and SMN.
        let read_pci = |phx: &mut Phoenix, off: u64| {
            let hit = phx.pci_device(d0f2, off).unwrap();
            hit.device.read(hit.offset, Width::B4) as u32
        };
        assert_eq!(read_pci(&mut phx, 0x40), IOMMU_CAP_HEADER_DEFAULT);
        assert_eq!(read_pci(&mut phx, 0x4c), 0);
        assert_eq!(read_pci(&mut phx, 0x50), IOMMU_CAP_MISC_DEFAULT);
        assert_eq!(
            phx.host_bridge.smn.borrow_mut().read(0x13f0_0040),
            IOMMU_CAP_HEADER_DEFAULT
        );
        assert_eq!(
            phx.host_bridge.smn.borrow_mut().read(0x13f0_0050),
            IOMMU_CAP_MISC_DEFAULT
        );

        // Writing D0F2 0x44/0x48 updates SMN 0x13f0_0044/0x13f0_0048 and enables 512 KiB MMIO.
        {
            let hit = phx.pci_device(d0f2, 0x48).unwrap();
            hit.device.write(hit.offset, Width::B4, 0);
        }
        {
            let hit = phx.pci_device(d0f2, 0x44).unwrap();
            hit.device.write(hit.offset, Width::B4, 0xfd30_0001);
        }
        assert_eq!(
            phx.host_bridge.smn.borrow_mut().read(0x13f0_0044),
            0xfd30_0001
        );
        let efr = {
            let hit = phx.memory(0xfd30_0030, Access::default()).unwrap();
            hit.device.read(hit.offset, Width::B8)
        };
        assert_ne!(efr, u64::MAX);
        assert_ne!(efr, 0);
        // Counter configuration register at +0x4000 (past 16 KiB) decodes as 0, not unmapped 0xff.
        let counter_cfg = {
            let hit = phx.memory(0xfd30_4000, Access::default()).unwrap();
            hit.device.read(hit.offset, Width::B8)
        };
        assert_eq!(counter_cfg, 0);
        assert!(phx.memory(0xfd37_fff8, Access::default()).is_some());
        assert!(phx.memory(0xfd38_0000, Access::default()).is_none());

        // Writing via SMN 0x13f0_0044 is reflected through PCI D0F2 0x44 (and disables MMIO).
        phx.host_bridge
            .smn
            .borrow_mut()
            .write(0x13f0_0044, 0xfd30_0000);
        assert_eq!(read_pci(&mut phx, 0x44), 0xfd30_0000);
        assert!(phx.memory(0xfd30_0030, Access::default()).is_none());
    }

    #[test]
    fn genoa_and_turin_2p_expose_peer_df4_rbs_segments_and_aps() {
        let dummy_boot = || PspBootImage {
            efs_off: 0,
            efs_gen_word: 0,
            flash_window_base: 0,
            boot_slot: crate::psp_boot::PspBootSlot::Single,
            active_slot_range: None,
            bios_dir_off: 0,
            bl2_ram_addr: 0x10_0000,
            bl2_bytes: vec![0; 0x100],
            reset_dst: 0x7000_0000,
            reset_image: vec![0x90; 0x1000],
            reset_cs_base: 0x7000_0000,
            apob_dst: Some(0x0020_0000),
            rom_page: 0,
        };
        // 2P Genoa: 2 DF4 nodes (00:18.x, 00:19.x), OtherSocketPresent=1, 4 Socket-1 RBs (0x80..0xe0).
        let mut genoa = Phoenix::with_config(
            vec![0xffu8; 16 * 1024 * 1024],
            dummy_boot(),
            Clock::new(),
            Box::new(std::io::sink()),
            PhoenixConfig {
                soc: AmdSoc::Genoa,
                sockets: SocketCount::Two,
                cores: CoreCount::new(4).unwrap(),
                ..PhoenixConfig::default()
            },
        );
        let ecam = DEFAULT_MMCONF_BASE;
        let s0_f4_180 = {
            let hit = genoa
                .memory(ecam + (0x18 << 15) + (4 << 12) + 0x180, Access::default())
                .unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!((s0_f4_180 >> 8) & 1, 1);
        let s1_df0 = {
            let hit = genoa
                .memory(ecam + (0x19 << 15), Access::default())
                .unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(s1_df0, 0x14f0_1022);
        for bus in [0x80u64, 0xa0, 0xc0, 0xe0] {
            let hb = {
                let hit = genoa.memory(ecam + (bus << 20), Access::default()).unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(hb, 0x14e8_1022);
            let iommu = {
                let hit = genoa
                    .memory(ecam + (bus << 20) + (2 << 12), Access::default())
                    .unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(iommu, 0x14e9_1022);
            // Verify Genoa S1 D0F0x70 RB index matches bus order (0..4, not scrambled by fabric ID).
            let d0f0x70 = {
                let hit = genoa
                    .memory(ecam + (bus << 20) + 0x70, Access::default())
                    .unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(d0f0x70, (bus - 0x80) / 0x20);
        }
        // Verify ECAM 00:18.0 F0x50 reaches Socket 0's DF (0x2200), not Socket 1's (0x12200).
        let g_s0_f50 = {
            let hit = genoa
                .memory(ecam + (0x18 << 15) + 0x50, Access::default())
                .unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        let g_s1_f50 = {
            let hit = genoa
                .memory(ecam + (0x19 << 15) + 0x50, Access::default())
                .unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(g_s0_f50, 0x0000_2200);
        assert_eq!(g_s1_f50, 0x0001_2200);

        // 2P Turin: 16 RBs across Segment 0 (Socket 0) and Segment 1 (Socket 1).
        let mut turin = Phoenix::with_config(
            vec![0xffu8; 16 * 1024 * 1024],
            dummy_boot(),
            Clock::new(),
            Box::new(std::io::sink()),
            PhoenixConfig {
                soc: AmdSoc::Turin,
                sockets: SocketCount::Two,
                cores: CoreCount::new(4).unwrap(),
                ..PhoenixConfig::default()
            },
        );
        let t_ecam = 0x0000_3ffb_0000_0000u64;
        let t_s0_f50 = {
            let hit = turin
                .memory(t_ecam + (0x18 << 15) + 0x50, Access::default())
                .unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        let t_s1_f50 = {
            let hit = turin
                .memory(t_ecam + (0x19 << 15) + 0x50, Access::default())
                .unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(t_s0_f50, 0x0000_2400);
        assert_eq!(t_s1_f50, 0x0001_2400);
        let t_s1_df = {
            let hit = turin
                .memory(t_ecam + (0x19 << 15), Access::default())
                .unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(t_s1_df, 0x14f0_1022);
        for rb in 0..8u64 {
            let linear_bus = 0x100 + rb * 0x20;
            let hb = {
                let hit = turin
                    .memory(t_ecam + (linear_bus << 20), Access::default())
                    .unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(hb, 0x14e8_1022);
            let d0f0x70 = {
                let hit = turin
                    .memory(t_ecam + (linear_bus << 20) + 0x70, Access::default())
                    .unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(d0f0x70, rb);
            let iommu = {
                let hit = turin
                    .memory(t_ecam + (linear_bus << 20) + (2 << 12), Access::default())
                    .unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(iommu, 0x14e9_1022);
        }
    }
}
