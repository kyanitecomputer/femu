//! AMD Zeppelin (EPYC Embedded 3000, Family 17h Model 01h Stepping 2, SP4r2)
//! processor and SoC chipset model with SMU V9, DXIO RPC, PSP V2, Data Fabric,
//! Taishan FCH, strict SPI100, DesignWare I2C, AST2500 BMC/VGA, and Intel GbE NICs.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write;
use std::rc::Rc;

use femu_aspeed::host::{IpmiKcs, KcsUnknownPolicy};
use femu_bus::{AddressMap, Clock, Device, DmaBus, Hit, Latch, Line, Ram, Width};
use femu_core::KcsHostSide;
use femu_i2c::{DESIGNWARE_MMIO_LEN, DesignWareConfig, DesignWareI2c, I2cBus, I2cSpeed};
use femu_net::IntelGbE;
use femu_nvme::{self as nvme, Nvme};
use femu_pc::cmos::Cmos;
use femu_pc::hpet::Hpet;
use femu_pc::ioapic::IoApic;
use femu_pc::pic::Pic;
use femu_pc::pit::Pit;
use femu_pc::uart::Uart;
use femu_pc::{Access, Chipset, CpuModel, CpuTopology, CpuVendor, MsrSpec};
use femu_pci::{
    Bdf, CMD_BUS_MASTER, CMD_MEM_ENABLE, ConfigAddress, Header, Identity, PciDma, PciEndpoint,
    PcieFunction,
};
use femu_spi::amd::{AmdSpi100Config, AmdSpi100Controller};
use femu_spi::flash::{NorFlash, NorFlashConfig};

use crate::apob::{self, HoleType, MemoryHole};
use crate::fabric::{
    CoreCount, DfNode, EcamAddr, HostBridge as FabricHostBridge, IommuPci as FabricIommuPci,
    IommuSlot, PciSegBus, RootBridgeSlot, ServerFabric, SmnNode, SocketCount, SocketTopology,
};
use crate::fch::{
    AcpiPmTimer, ApmPort, Cf9Reset, FchSmiStatusMmio, FlashMmapView, PciIntr, PostPort, SerialIrq,
    SharedFchMmio, SharedFchMmioView, SharedPmioPort, SwSmiState,
};
use crate::gpio::{AMD_GPIO_MMIO_LEN, AmdGpio};
use crate::iommu::{AmdIommu, IommuTranslator};
use crate::psp_boot::PspBootImage;

/// AMD EPYC Embedded 3151 (Zeppelin ZP-B2, Family 17h Model 01h Stepping 2).
pub const SIGNATURE: u32 = 0x0080_0f12;

/// Shared 48-byte CPUID / SMU `GetNameString` processor brand string.
const BRAND_STRING: &[u8; 48] = b"AMD EPYC 3151 4-Core Processor                  ";

const fn brand_word(word_idx: usize) -> u32 {
    let base = word_idx * 4;
    if base + 3 < BRAND_STRING.len() {
        u32::from_le_bytes([
            BRAND_STRING[base],
            BRAND_STRING[base + 1],
            BRAND_STRING[base + 2],
            BRAND_STRING[base + 3],
        ])
    } else {
        0
    }
}

const AMD_VENDOR: u16 = 0x1022;

/// Default low RAM size (2 GiB). Linux demand-pages the backing `Vec<u8>`.
pub const DEFAULT_TOM: u64 = 0x8000_0000;

/// Default ECAM (MMCONF) base on Zeppelin (128 buses at `0xf000_0000`).
pub const DEFAULT_MMCONF_BASE: u64 = 0xf000_0000;
const MMCONF_BUS_BITS: u64 = 7; // 128 buses (128 MiB)
const MMCONF_MSR_RESET: u64 = DEFAULT_MMCONF_BASE | (MMCONF_BUS_BITS << 2) | 1;

const MSR_MMIO_CONF_BASE: u32 = 0xc001_0058;

/// PSP / MP0 C2P mailbox registers (SMN `0x0381_0570..78`, PSP BAR `+0x10570..78`).
const MP0_C2P_CMD: u32 = 0x0381_0570;
const MP0_C2P_BUF_LO: u32 = 0x0381_0574;
const MP0_C2P_BUF_HI: u32 = 0x0381_0578;
const MP0_C2P_READY: u32 = 1 << 31;

/// Zeppelin SMU V9 BIOS mailbox registers (`NBIO_PCIE_SMU_ZP.md` §1).
const SMU_V9_MSG: u32 = 0x03b1_0528;
const SMU_V9_RESP: u32 = 0x03b1_0564;
const SMU_V9_ARG_BASE: u32 = 0x03b1_0598; // 6 args: 0x03b1_0598..0x03b1_05ac

const SMU_RESP_OK: u32 = 1;

/// SMU thread enable / topology configuration registers.
const SMU_THREAD_ENABLE: u32 = 0x0005_a818;
const SMU_THREAD_CONFIG: u32 = 0x0005_a81c;

/// NBIO PSP BAR and IOAPIC BAR SMN addresses.
const NBIO_PSP_BAR_LO: u32 = 0x13b1_02e0;
const NBIO_PSP_BAR_HI: u32 = 0x13b1_02e4;
const NBIO_IOAPIC_BAR_LO: u32 = 0x13b1_02f0;
const NBIO_IOAPIC_ID_REG: u32 = 0x0280_1000;

/// FCH Taishan I2C controller MMIO bases (I2C0..I2C5).
const I2C_BASES: [u64; 6] = [
    0xfedc_2000,
    0xfedc_3000,
    0xfedc_4000,
    0xfedc_5000,
    0xfedc_6000,
    0xfedc_b000,
];

const CPUID: &[((u32, u32), [u32; 4])] = &[
    // Leaf 0: "AuthenticAMD", max basic leaf 0x0d
    (
        (0x0, 0),
        [0x0000_000d, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    // Leaf 1: signature 00800f12 (ZP-B2). FMA, AVX and F16C (ECX bits 12, 28,
    // 29) clear: the interpreter has no AVX.
    ((0x1, 0), [SIGNATURE, 0x0004_0800, 0x4ed8_220b, 0x178b_fbff]),
    // Leaf 5: MONITOR/MWAIT
    (
        (0x5, 0),
        [0x0000_0040, 0x0000_0040, 0x0000_0003, 0x0000_0011],
    ),
    // Leaf 6: ARAT
    ((0x6, 0), [0x0000_0004, 0, 0, 0]),
    // Leaf 7.0: Zen1 features, AVX2 (EBX bit 5) clear
    (
        (0x7, 0),
        [0x0000_0000, 0x209c_0189, 0x0000_0000, 0x0000_0000],
    ),
    // Leaf 0xd.0..1: XSAVE of x87 and SSE state, 576 bytes. The interpreter has
    // no AVX, so there is no YMM component.
    (
        (0xd, 0),
        [0x0000_0003, 0x0000_0240, 0x0000_0240, 0x0000_0000],
    ),
    (
        (0xd, 1),
        [0x0000_0003, 0x0000_0240, 0x0000_0000, 0x0000_0000],
    ),
    // Extended leaf 0x8000_0000: "AuthenticAMD", max extended leaf 0x8000_001f
    (
        (0x8000_0000, 0),
        [0x8000_001f, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    // Leaf 0x8000_0001: ZP-B2 signature + PkgType=3 (SP4r2) in EBX[31:28]!
    // SVM and SKINIT (ECX bits 2, 12) clear: no VMRUN or SKINIT.
    (
        (0x8000_0001, 0),
        [SIGNATURE, 0x3000_0000, 0x35c2_23fb, 0x2fd3_fbff],
    ),
    // Brand string generated from BRAND_STRING so CPUID and SMU GetNameString match.
    (
        (0x8000_0002, 0),
        [brand_word(0), brand_word(1), brand_word(2), brand_word(3)],
    ),
    (
        (0x8000_0003, 0),
        [brand_word(4), brand_word(5), brand_word(6), brand_word(7)],
    ),
    (
        (0x8000_0004, 0),
        [brand_word(8), brand_word(9), brand_word(10), brand_word(11)],
    ),
    // L1 cache
    (
        (0x8000_0005, 0),
        [0xff40_ff40, 0xff40_ff40, 0x2008_0140, 0x4004_0140],
    ),
    // L2 / L3 cache
    (
        (0x8000_0006, 0),
        [0x6000_6400, 0x6400_6400, 0x0200_6140, 0x0080_9140],
    ),
    // APM (invariant TSC)
    ((0x8000_0007, 0), [0, 0, 0, 0x0000_6599]),
    // Address sizes: 48-bit physical, 48-bit virtual
    ((0x8000_0008, 0), [0x0000_3030, 0x0000_1007, 0x0000_2003, 0]),
    // SVM
    ((0x8000_000a, 0), [0x0000_0001, 0x0000_8000, 0, 0x0001_bcff]),
    // Extended topology
    ((0x8000_001e, 0), [0, 0, 0, 0]),
    // SME/SEV
    ((0x8000_001f, 0), [0, 0, 0, 0]),
];

fn cpuid(leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    let subleaf = match leaf {
        0x4 | 0x7 | 0xb | 0xd | 0x8000_001d => subleaf,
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
            if topology.sockets > 1 || topology.dies_per_socket > 1 {
                // Advertise x2APIC (ECX bit 21) on SP3 Naples.
                regs[2] |= 1 << 21;
            }
        }
        0xb => match subleaf {
            0 => {
                regs = [0, 1, 0x100, apic_id];
            }
            1 => {
                regs = [pkg_shift, per_socket, 0x201, apic_id];
            }
            _ => {
                regs = [0, 0, subleaf & 0xff, apic_id];
            }
        },
        0x8000_0001 => {
            if topology.sockets > 1 || topology.dies_per_socket > 1 {
                // PkgType 4 = SP3 (multi-die / 2P Naples).
                regs[1] = (regs[1] & 0x0fff_ffff) | (4 << 28);
            }
        }
        0x8000_0008 => {
            let nc = per_socket.saturating_sub(1) & 0xff;
            let apic_id_size = if per_socket <= 1 && topology.sockets <= 1 {
                0
            } else {
                pkg_shift.min(0xf)
            };
            regs[2] = (regs[2] & !0x0000_f0ff) | (apic_id_size << 12) | nc;
        }
        0x8000_001e => {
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
        MsrSpec::rw(0x8b, 0x0000_0000_0800_1250), // IA32_BIOS_SIGN_ID (ZP-B2 ucode)
        MsrSpec::ro(0xfe, 0x0000_0000_0000_0508), // IA32_MTRRCAP
        MsrSpec::rw(0x179, 0x0000_0000_0000_0117), // MCG_CAP (23 banks)
        MsrSpec::rw(0x17a, 0),                    // MCG_STATUS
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
        MsrSpec::rw(0xc000_0104, 0x0000_0001_0000_0000), // TSC_RATIO (1.0)
        // AMD Family 17h (Zeppelin) MSRs
        MsrSpec::rw(0xc001_0010, 0x001c_0000), // SYS_CFG (MtrrFixDramEn|ModEn|VarDramEn)
        MsrSpec::rw(0xc001_0015, 0x0000_0000_0100_0000), // HWCR (TscFreqSel)
        MsrSpec::rw(0xc001_001a, DEFAULT_TOM), // TOP_MEM
        MsrSpec::rw(0xc001_001d, 0),           // TOP_MEM2
        MsrSpec::rw(0xc001_0020, 0),           // PATCH_LOADER
        MsrSpec::rw(0xc001_0030, 0),           // PROG_NAME_0
        MsrSpec::rw(0xc001_0031, 0),
        MsrSpec::rw(0xc001_0032, 0),
        MsrSpec::rw(0xc001_0033, 0),
        MsrSpec::rw(0xc001_0034, 0),
        MsrSpec::rw(0xc001_0035, 0),
        MsrSpec::rw(MSR_MMIO_CONF_BASE, MMCONF_MSR_RESET), // MMIO_CONF_BASE
        MsrSpec::rw(0xc001_0061, 0x0000_0000_0000_0020),   // PSTATE_CUR_LIM
        MsrSpec::rw(0xc001_0062, 0),                       // PSTATE_CTL
        MsrSpec::ro(0xc001_0063, 0),                       // PSTATE_STAT
        MsrSpec::rw(0xc001_0064, 0x8000_0138_0000_0874),   // PSTATE_0 (2900 MHz)
        MsrSpec::rw(0xc001_0065, 0x8000_0138_0000_0860),   // PSTATE_1
        MsrSpec::rw(0xc001_0066, 0x8000_0138_0000_0848),   // PSTATE_2
        MsrSpec::rw(0xc001_0067, 0),
        MsrSpec::rw(0xc001_0068, 0),
        MsrSpec::rw(0xc001_0069, 0),
        MsrSpec::rw(0xc001_006a, 0),
        MsrSpec::rw(0xc001_006b, 0),
        MsrSpec::rw(0xc001_0073, 0), // CSTATE_BASE_ADDR
        MsrSpec::rw(0xc001_0074, 0), // CPU_WDT_CFG
        MsrSpec::rw(0xc001_0111, 0x0000_0000_0003_0000), // SMM_BASE
        MsrSpec::rw(0xc001_0112, 0), // SMM_TSEG_BASE
        MsrSpec::rw(0xc001_0113, 0), // SMM_TSEG_MASK
        MsrSpec::rw(0xc001_0114, 0), // VM_CR
        MsrSpec::rw(0xc001_0115, 0), // IGNNE
        MsrSpec::rw(0xc001_0116, 0), // SMM_CTL
        MsrSpec::rw(0xc001_0117, 0), // VM_HSAVE_PA
        MsrSpec::rw(0xc001_0140, 0), // OS_VW_ID_LENGTH
        MsrSpec::rw(0xc001_0290, 0), // PSTATE_DEF / CCX
        MsrSpec::rw(0xc001_0292, 0), // PWR_MGMT_MISC
        MsrSpec::rw(0xc001_0293, 0), // HW_PSTATE_STATUS
        MsrSpec::rw(0xc001_0294, 0), // CSTATE_POLICY
        MsrSpec::rw(0xc001_0296, 0), // CSTATE_CFG
        MsrSpec::rw(0xc001_0299, 0), // RAPL_PWR_UNIT
        MsrSpec::rw(0xc001_029a, 0), // CORE_ENERGY_STAT
        MsrSpec::rw(0xc001_029b, 0), // PKG_ENERGY_STAT
        MsrSpec::rw(0xc001_1002, 0), // CPUI_EXT_FEAT
        MsrSpec::rw(0xc001_1004, 0), // CPUID_FEAT
        MsrSpec::rw(0xc001_1005, 0), // CPUID_EXT_FEAT
        MsrSpec::rw(0xc001_1020, 0), // LS_CFG
        MsrSpec::rw(0xc001_1021, 0), // IC_CFG
        MsrSpec::rw(0xc001_1022, 0), // DC_CFG
        MsrSpec::rw(0xc001_1023, 0), // TW_CFG
        MsrSpec::rw(0xc001_1028, 0), // FP_CFG
        MsrSpec::rw(0xc001_1029, 0), // DE_CFG
        MsrSpec::rw(0xc001_102a, 0), // L2_CFG
        MsrSpec::rw(0xc001_102b, 0), // L2_PREFETCH
        MsrSpec::rw(0xc001_102d, 0), // LS_CFG2
        MsrSpec::rw(0xc001_10a2, 0), // PSP_ADDR (RdRand BAR)
    ];
    // Fixed-range MTRRs + 8 variable MTRR pairs.
    msrs.push(MsrSpec::rw(0x250, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.push(MsrSpec::rw(0x258, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.push(MsrSpec::rw(0x259, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.extend((0x268..=0x26f).map(|index| MsrSpec::rw(index, 0x1e1e_1e1e_1e1e_1e1e)));
    msrs.extend((0x200..0x210).map(|index| MsrSpec::rw(index, 0)));
    // MCA banks 0..23 (legacy 0x400..0x45c and SMCA 0xc000_2000..0xc000_2170).
    msrs.extend((0x400..0x45c).map(|index| MsrSpec::rw(index, 0)));
    for bank in 0..23u32 {
        let base = 0xc000_2000 + bank * 0x10;
        for reg in 0..8u32 {
            msrs.push(MsrSpec::rw(base + reg, 0));
        }
    }
    // CCX DPM WAC / CAC weights (0xc001_1070..0xc001_108f)
    msrs.extend((0xc001_1070..=0xc001_108f).map(|index| MsrSpec::rw(index, 0)));
    msrs
}

/// AMD EPYC Embedded 3151 (Zeppelin SP4r2, single-core default).
pub fn epyc_3151() -> CpuModel {
    epyc_3151_with_cores(CoreCount::ONE)
}

/// AMD EPYC Embedded 3151 (Zeppelin SP4r2) with `cores` logical cores (`1..=8`).
pub fn epyc_3151_with_cores(cores: CoreCount) -> CpuModel {
    CpuModel {
        vendor: CpuVendor::Amd,
        signature: SIGNATURE,
        cpuid,
        msrs: msrs(),
        cores: cores.get(),
        topology: Vec::new(),
        tsc_mhz: 2900,
        smm_format: femu_pc::SmmFormat::Amd64,
    }
}

/// AMD EPYC 7001 (Naples, SP3) multi-socket CPU model (`sockets` × 4 dies).
pub fn naples_with_sockets(sockets: SocketCount, cores_per_die: CoreCount) -> CpuModel {
    let per_die = cores_per_die.get();
    // Naples SP3 places die in bits [5:4] and socket in bit 6 (matches fstart ccx::topology).
    let die_shift = (per_die.next_power_of_two().trailing_zeros() as u8).max(4);
    let topo = SocketTopology {
        sockets,
        dies_per_socket: 4,
        rbs_per_die: 1,
        buses_per_rb: if sockets == SocketCount::Two {
            0x20
        } else {
            0x40
        },
        cores_per_die: per_die,
        apic_socket_shift: die_shift + 2,
        apic_die_shift: die_shift,
    };
    let topology = topo.cpu_topologies();
    let cores = topology.len();
    CpuModel {
        vendor: CpuVendor::Amd,
        signature: SIGNATURE,
        cpuid,
        msrs: msrs(),
        cores,
        topology,
        tsc_mhz: 2900,
        smm_format: femu_pc::SmmFormat::Amd64,
    }
}

/// Human-readable name for a Zeppelin SMU V9 BIOS mailbox message ID.
pub fn smu_v9_msg_name(msg: u32) -> &'static str {
    known_message(msg).unwrap_or("Unknown")
}

fn known_message(msg: u32) -> Option<&'static str> {
    Some(match msg {
        0x01 => "TestMessage",
        0x03 => "GetSmuVersion",
        0x09 => "EnableSmuFeatures",
        0x0d => "SetDramBufferAddrHi",
        0x0e => "SetDramBufferAddrLo",
        0x0f => "DxioService",
        0x10 => "GetCacWeights",
        0x13 => "SleepEntry",
        0x14 => "HotplugEnable",
        0x17 => "HotplugI2cSwitchBase",
        0x1d => "SetPolicyAddrHi",
        0x1e => "SetPolicyAddrLo",
        0x1f => "SetAgmLogAddrHi",
        0x20 => "SetAgmLogAddrLo",
        0x22 => "TransferPolicyTable",
        0x23 => "AcBtc",
        0x24 => "AcBtcStep",
        0x25 => "AcBtcEnd",
        0x26 => "DcBtc",
        0x28 => "GetNameString",
        0x29 => "CheckTdcCompatibility",
        0x2a => "CheckEdcCompatibility",
        0x2b => "CommitDramBuffer",
        0x2d => "SetPerfmonAddrHi",
        0x2e => "SetPerfmonAddrLo",
        0x33 => "Msg33",
        0x35 => "Msg35",
        0x38 => "PostCcx38",
        0x39 => "PostCcx39",
        0x3b => "DieBus3B",
        0x3d => "DieBus3D",
        0x3e => "HotplugPollInterval",
        0x41 => "CcxDone",
        0x45 => "Hotplug45",
        0x49 => "EnableITemp",
        _ => return None,
    })
}

/// Human-readable name for a Zeppelin DXIO RPC opcode (`SMU 0x0f`, `arg0`).
pub fn dxio_op_name(op: u32) -> &'static str {
    match op {
        0x00 => "INIT",
        0x09 => "GET_SM_STATE",
        0x10 => "SET_LINK_SPEED",
        0x13 => "GET_VERSION",
        0x14 => "GET_ENGINE_CFG",
        0x22 => "SET_VARIABLE",
        0x23 => "LOAD_DATA",
        0x24 => "LOAD_CAPS",
        0x2d => "RELOAD_SM",
        0x34 => "POST_TRAINING",
        0x3a => "SET_RUNTIME_PROP",
        0x40 => "XGMI_BER_ADAPT",
        0x53 => "INIT_ESM",
        0x307 => "SM_START",
        0x308 => "SM_RESUME",
        0x810 => "SET_LINK_SPEED_SINGLE",
        _ => "UNKNOWN",
    }
}

/// Human-readable name for a Zeppelin PSP V2 C2P mailbox command.
pub fn psp_v2_cmd_name(cmd: u8) -> &'static str {
    match cmd {
        0x02 => "SMM_INFO",
        0x03 => "SX_INFO",
        0x05 => "QUERY_CAPS",
        0x06 => "BOOT_DONE",
        0x14 => "QUERY_HSTI_STATE",
        0x1b => "LOCK_DF_REG",
        0x1c => "CLEAR_SMM_LOCK",
        0x1f => "LOCK_SPI",
        0x27 => "PSP_CAPS_QUERY",
        0x36 => "GET_BOOTPARTITION",
        0x50 => "ARMOR_ENTER_SMM_MODE",
        0x51 => "ARMOR_SPI_TRANSACTION",
        _ => "UNKNOWN",
    }
}

/// Pending DXIO DMA work that requires access to guest RAM in `Zeppelin::tick`.
#[derive(Debug, Clone, Copy)]
enum PendingDxioDma {
    /// `LOAD_DATA (0x23)` uploaded a heap at `addr` (size `dwords * 4` bytes, `heap_type`).
    LoadData {
        addr: u64,
        dwords: u32,
        heap_type: u32,
    },
    /// `GET_ENGINE_CFG (0x14)` requests the trained engine config written to `addr`.
    GetEngineCfg { addr: u64, dwords: u32 },
}

/// DXIO state machine progression for Zeppelin SMU `0x0f`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DxioState {
    Idle,
    /// Waiting for firmware to poll `GET_SM_STATE` and receive `0x0f` (ports mapped).
    Mapped,
    /// Firmware received `0x0f`, called `GET_ENGINE_CFG` + `SM_RESUME`; next poll returns `0x0d` (done).
    Done,
}

/// Zeppelin SMN register fabric with SMU V9, DXIO RPC, and PSP V2 mailboxes.
pub struct ZpSmn {
    regs: BTreeMap<u32, u32>,
    flash: NorFlash,
    clock: Clock,
    pub psp_cmd: u32,
    pub psp_buf_lo: u32,
    pub psp_buf_hi: u32,
    pub pending_psp_cmd: Option<(u8, u64)>,
    pub smu_resp: u32,
    assumptions: crate::Assumptions,
    dxio_state: DxioState,
    dxio_engine_heap: Vec<u8>,
    pending_dxio: Option<PendingDxioDma>,
    pending_nbio_ioapic_id: Option<u32>,
    cores: usize,
    thread_enable: u32,
    pending_released_cores: u32,
    usb_warm_poll: u32,
    trace_events: Vec<String>,
}

impl ZpSmn {
    pub fn new(flash: NorFlash, clock: Clock, cores: usize) -> Self {
        let mut regs = BTreeMap::new();
        // MP0_C2PMSG_37: normal boot (not recovery).
        regs.insert(0x0381_0594, 0);
        // SMU::FUSED_CPUID (0x0005_a86c): ZP-B2 fused CPUID signature.
        regs.insert(0x0005_a86c, SIGNATURE);
        // NBIO IOMMU capability header (D0F2x40 SMN alias): ID=0x0f, CapType=3, CapRev=1, EFRSup.
        regs.insert(0x13f0_0040, 0x080b_000f);
        // SMU::THREAD_CONFIG (0x0005_a81c): cores - 1, NOT_SMT = 1.
        let core_count = (cores.clamp(1, 8) - 1) as u32;
        regs.insert(SMU_THREAD_CONFIG, core_count | (1 << 8));
        Self {
            regs,
            flash,
            clock,
            psp_cmd: MP0_C2P_READY,
            psp_buf_lo: 0,
            psp_buf_hi: 0,
            pending_psp_cmd: None,
            smu_resp: SMU_RESP_OK,
            assumptions: Default::default(),
            dxio_state: DxioState::Idle,
            dxio_engine_heap: Vec::new(),
            pending_dxio: None,
            pending_nbio_ioapic_id: None,
            cores,
            thread_enable: 1,
            pending_released_cores: 0,
            usb_warm_poll: 0,
            trace_events: Vec::new(),
        }
    }

    /// Marks this SMN instance as a peer die/socket (no BSP running yet).
    pub fn set_peer_die(&mut self) {
        self.thread_enable = 0;
    }

    pub fn push_trace(&mut self, event: String) {
        self.trace_events.push(event);
    }

    pub fn take_trace_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.trace_events)
    }

    fn smu_args(&self) -> [u32; 6] {
        std::array::from_fn(|i| {
            self.regs
                .get(&(SMU_V9_ARG_BASE + (i as u32) * 4))
                .copied()
                .unwrap_or(0)
        })
    }

    fn set_smu_arg(&mut self, index: u32, value: u32) {
        self.regs.insert(SMU_V9_ARG_BASE + index * 4, value);
    }

    fn handle_dxio_rpc(&mut self, args: [u32; 6]) {
        const DXIO_RESULT_OK: u32 = 3;
        let op = args[0];
        let op_name = dxio_op_name(op);
        match op {
            0x00 => {
                // INIT
                self.dxio_state = DxioState::Idle;
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.trace_events
                    .push(format!("DXIO op={op:#x}({op_name}) => ok"));
            }
            0x13 => {
                // GET_VERSION: arg0=OK(3), arg2=major, arg3=minor
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.set_smu_arg(2, 1);
                self.set_smu_arg(3, 0);
                self.trace_events
                    .push(format!("DXIO op={op:#x}({op_name}) => v1.0"));
            }
            0x23 => {
                // LOAD_DATA: arg1=addr_hi, arg2=addr_lo, arg3=dwords, arg4=flags(1=empty), arg5=heap_type
                let addr = (u64::from(args[1]) << 32) | u64::from(args[2]);
                let dwords = args[3];
                let flags = args[4];
                let heap_type = args[5];
                if (flags & 1) == 0 && dwords > 0 {
                    self.pending_dxio = Some(PendingDxioDma::LoadData {
                        addr,
                        dwords,
                        heap_type,
                    });
                }
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.trace_events.push(format!(
                    "DXIO op={op:#x}({op_name}) heap={heap_type} addr={addr:#x} dwords={dwords} flags={flags:#x}"
                ));
            }
            0x307 => {
                // SM_START -> transition to Mapped (0x0f) so firmware reads engine cfg & maps ports.
                self.dxio_state = DxioState::Mapped;
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.trace_events
                    .push(format!("DXIO op={op:#x}({op_name}) => state=Mapped(0xf)"));
            }
            0x09 => {
                // GET_SM_STATE:
                //   arg0 = OK (3), arg1 = reply type (2 = SM state), arg2 = state (0x0f = mapped, 0x0d = done)
                let state_code = match self.dxio_state {
                    DxioState::Mapped => 0x0f,
                    DxioState::Done | DxioState::Idle => 0x0d,
                };
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.set_smu_arg(1, 2);
                self.set_smu_arg(2, state_code);
                self.set_smu_arg(3, 0);
                self.trace_events.push(format!(
                    "DXIO op={op:#x}({op_name}) => reply=SM(2) state={state_code:#x}"
                ));
            }
            0x14 => {
                // GET_ENGINE_CFG: arg1=addr_hi, arg2=addr_lo, arg3=dwords
                let addr = (u64::from(args[1]) << 32) | u64::from(args[2]);
                let dwords = args[3];
                self.pending_dxio = Some(PendingDxioDma::GetEngineCfg { addr, dwords });
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.trace_events.push(format!(
                    "DXIO op={op:#x}({op_name}) addr={addr:#x} dwords={dwords}"
                ));
            }
            0x308 => {
                // SM_RESUME -> transition to Done (0x0d).
                self.dxio_state = DxioState::Done;
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.trace_events
                    .push(format!("DXIO op={op:#x}({op_name}) => state=Done(0xd)"));
            }
            _ => {
                self.set_smu_arg(0, DXIO_RESULT_OK);
                self.trace_events.push(format!(
                    "DXIO op={op:#x}({op_name}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}] => ok",
                    args[1], args[2], args[3], args[4], args[5]
                ));
            }
        }
    }

    fn handle_smu_v9_msg(&mut self, msg: u32) {
        let prev_resp = self.smu_resp;
        let args = self.smu_args();
        let name = smu_v9_msg_name(msg);
        let out0 = match msg {
            0x01 => {
                // TestMessage: increment arg0 by 1 (real SMU V9 behavior).
                let next = args[0].wrapping_add(1);
                self.set_smu_arg(0, next);
                next
            }
            0x03 => {
                // GetSmuVersion: ZP expects arg0 (7) echoed back.
                let ver = if args[0] != 0 { args[0] } else { 7 };
                self.set_smu_arg(0, ver);
                ver
            }
            0x0f => {
                self.handle_dxio_rpc(args);
                self.smu_args()[0]
            }
            0x28 => {
                // GetNameString: 4 bytes of BRAND_STRING per index.
                let word = brand_word(args[0] as usize);
                self.set_smu_arg(0, word);
                word
            }
            0x10 => {
                // GetCacWeights: return synthetic non-zero weight in arg0.
                let w = 0x0000_0001;
                self.set_smu_arg(0, w);
                w
            }
            _ if known_message(msg).is_none() => {
                self.smu_resp = 0xfe; // UnknownCmd
                self.trace_events
                    .push(format!("SMU_V9 msg={msg:#04x} unknown => resp=0xfe"));
                return;
            }
            _ => {
                self.assumptions.record("SMU_V9", msg);
                args[0]
            }
        };
        // Hold smu_resp=0 while an async DXIO DMA transfer is pending so firmware
        // waits for RAM to be read/written before proceeding (completed in tick()).
        if self.pending_dxio.is_some() {
            self.smu_resp = 0;
        } else {
            self.smu_resp = SMU_RESP_OK;
        }
        if msg != 0x0f {
            let warn = if prev_resp != 0 {
                " [warn: resp not cleared]"
            } else {
                ""
            };
            self.trace_events.push(format!(
                "SMU_V9 msg={msg:#04x}({name}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}] => resp={SMU_RESP_OK:#x} arg0={out0:#x}{warn}",
                args[0], args[1], args[2], args[3], args[4], args[5]
            ));
        }
    }

    pub fn read(&mut self, addr: u32) -> u32 {
        let aligned = addr & !3;
        // 64 MiB SMN SPI ROM window (0x4400_0000..0x4800_0000).
        if (0x4400_0000..0x4800_0000).contains(&aligned) {
            let mut bytes = [0xffu8; 4];
            self.flash.read_raw(aligned - 0x4400_0000, &mut bytes);
            return u32::from_le_bytes(bytes);
        }
        // FCH SATA PxSSTS (0x0310_1128 + n*0x80): mirror DET=4 if PxSCTL low nibble=4.
        if (0x0310_1128..0x0310_1528).contains(&aligned) && ((aligned - 0x0310_1128) & 0x7f) == 0 {
            let sctl = self.regs.get(&(aligned + 4)).copied().unwrap_or(0);
            if sctl & 0xf == 4 {
                return 4;
            }
        }
        // PCIe core free-running microsecond timer (`PCIE_CORE0/1 + 0x488`),
        // polled by AmdNbioSmuV9Dxe for link-active delays.
        if aligned == 0x1118_0488 || aligned == 0x1128_0488 {
            return (self.clock.now() / 1000) as u32;
        }
        // FCH xHCI warm-path status poll (0x0004_d528): alternates 2 / 0 after write.
        if aligned == 0x0004_d528 {
            return self.usb_warm_poll;
        }
        match aligned {
            MP0_C2P_CMD => self.psp_cmd,
            MP0_C2P_BUF_LO => self.psp_buf_lo,
            MP0_C2P_BUF_HI => self.psp_buf_hi,
            SMU_V9_RESP => self.smu_resp,
            SMU_THREAD_ENABLE => self.thread_enable,
            _ => self.regs.get(&aligned).copied().unwrap_or(0),
        }
    }

    pub fn write(&mut self, addr: u32, value: u32) {
        let aligned = addr & !3;
        match aligned {
            MP0_C2P_CMD => {
                let cmd = ((value >> 16) & 0xff) as u8;
                let buf = u64::from(self.psp_buf_lo) | (u64::from(self.psp_buf_hi) << 32);
                if cmd != 0 {
                    self.pending_psp_cmd = Some((cmd, buf));
                    self.psp_cmd = value & !MP0_C2P_READY;
                } else {
                    self.psp_cmd = MP0_C2P_READY;
                }
            }
            MP0_C2P_BUF_LO => self.psp_buf_lo = value,
            MP0_C2P_BUF_HI => self.psp_buf_hi = value,
            SMU_V9_MSG => {
                self.regs.insert(aligned, value);
                self.handle_smu_v9_msg(value);
            }
            SMU_V9_RESP => self.smu_resp = value,
            SMU_THREAD_ENABLE => {
                let present_mask =
                    1u64.wrapping_shl(self.cores.min(16) as u32).wrapping_sub(1) as u32;
                let low16 = value & 0xffff & present_mask;
                let newly_enabled = low16 & !(self.thread_enable & 0xffff);
                self.thread_enable =
                    (self.thread_enable & !0xffff) | (self.thread_enable & 0xffff) | low16;
                if newly_enabled != 0 {
                    self.pending_released_cores |= newly_enabled;
                    self.trace_events.push(format!(
                        "SMN THREAD_ENABLE <= {low16:#x} (released={newly_enabled:#x})"
                    ));
                }
            }
            NBIO_IOAPIC_ID_REG => {
                self.pending_nbio_ioapic_id = Some(value);
                self.regs.insert(aligned, value);
            }
            0x0004_d520 => {
                self.usb_warm_poll = if value == 0x101 { 2 } else { 0 };
                self.regs.insert(aligned, value);
            }
            _ => {
                self.regs.insert(aligned, value);
            }
        }
    }

    pub fn complete_psp_cmd(&mut self, status: u16) {
        self.pending_psp_cmd = None;
        self.psp_cmd = MP0_C2P_READY | u32::from(status);
    }

    pub fn take_nbio_ioapic_id(&mut self) -> Option<u32> {
        self.pending_nbio_ioapic_id.take()
    }

    pub fn take_released_cores(&mut self) -> u64 {
        u64::from(std::mem::take(&mut self.pending_released_cores))
    }

    pub fn ioapic_bar_base(&self) -> Option<u64> {
        let lo = self.regs.get(&NBIO_IOAPIC_BAR_LO).copied().unwrap_or(0);
        let hi = self
            .regs
            .get(&(NBIO_IOAPIC_BAR_LO + 4))
            .copied()
            .unwrap_or(0);
        (lo & 1 != 0).then(|| (u64::from(hi) << 32) | u64::from(lo & 0xffff_ff00))
    }

    pub fn psp_bar_base(&self) -> Option<u64> {
        let lo = self.regs.get(&NBIO_PSP_BAR_LO).copied().unwrap_or(0);
        let hi = self.regs.get(&NBIO_PSP_BAR_HI).copied().unwrap_or(0);
        (lo & 1 != 0).then(|| (u64::from(hi) << 32) | u64::from(lo & 0xfff0_0000))
    }

    pub fn iommu_bar_base(&self) -> Option<u64> {
        let lo = self.regs.get(&0x13f0_0044).copied().unwrap_or(0);
        if lo & 1 == 0 {
            return None;
        }
        let hi = self.regs.get(&0x13f0_0048).copied().unwrap_or(0);
        let base = (u64::from(hi) << 32) | u64::from(lo & !0x3fff);
        (base != 0).then_some(base)
    }
}

impl SmnNode for ZpSmn {
    fn read(&mut self, addr: u32) -> u32 {
        ZpSmn::read(self, addr)
    }

    fn write(&mut self, addr: u32, value: u32) {
        ZpSmn::write(self, addr, value);
    }

    fn psp_bar(&self) -> Option<(u64, u64)> {
        self.psp_bar_base().map(|base| (base, 0x10_0000))
    }

    fn nbio_ioapic_bar(&self, _rb: u8) -> Option<u64> {
        self.ioapic_bar_base()
    }

    fn nbio_ioapic_id(&self, _rb: u8) -> Option<u32> {
        self.regs
            .get(&NBIO_IOAPIC_ID_REG)
            .copied()
            .filter(|&v| v != 0)
    }

    fn drain_released_cores(&mut self, base_cpu: usize, out: &mut Vec<usize>) {
        let mask = self.take_released_cores();
        for bit in 0..64 {
            if (mask & (1u64 << bit)) != 0 {
                out.push(base_cpu + bit);
            }
        }
    }
}

/// Zeppelin Host Bridge (`00:00.0`, `1022:1450`) with SMN index/data pairs.
pub struct ZpHostBridge {
    header: Header,
    extra: Latch<0xc0>,
    smn_idx_60: u32,
    smn_idx_b8: u32,
    smn_idx_c4: u32,
    pub smn: Rc<RefCell<ZpSmn>>,
}

impl ZpHostBridge {
    pub fn new(smn: Rc<RefCell<ZpSmn>>) -> Self {
        Self {
            header: Header::new(Identity {
                vendor: AMD_VENDOR,
                device: 0x1450,
                revision: 0x00,
                class: 0x06_00_00,
                header_type: 0x80,
            }),
            extra: Latch::default(),
            smn_idx_60: 0,
            smn_idx_b8: 0,
            smn_idx_c4: 0,
            smn,
        }
    }
}

impl Device for ZpHostBridge {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        if offset < 0x40 {
            return self.header.read(offset, width);
        }
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let val = match aligned {
            0x60 => self.smn_idx_60,
            0x64 => self.smn.borrow_mut().read(self.smn_idx_60),
            0xb8 => self.smn_idx_b8,
            0xbc => self.smn.borrow_mut().read(self.smn_idx_b8),
            0xc4 => self.smn_idx_c4,
            0xc8 => self.smn.borrow_mut().read(self.smn_idx_c4),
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
                let mut smn = self.smn.borrow_mut();
                let cur = if width == Width::B4 {
                    0
                } else {
                    smn.read(self.smn_idx_60)
                };
                smn.write(self.smn_idx_60, (cur & !mask) | shifted);
            }
            0xb8 => self.smn_idx_b8 = (self.smn_idx_b8 & !mask) | shifted,
            0xbc => {
                let mut smn = self.smn.borrow_mut();
                let cur = if width == Width::B4 {
                    0
                } else {
                    smn.read(self.smn_idx_b8)
                };
                smn.write(self.smn_idx_b8, (cur & !mask) | shifted);
            }
            0xc4 => self.smn_idx_c4 = (self.smn_idx_c4 & !mask) | shifted,
            0xc8 => {
                let mut smn = self.smn.borrow_mut();
                let cur = if width == Width::B4 {
                    0
                } else {
                    smn.read(self.smn_idx_c4)
                };
                smn.write(self.smn_idx_c4, (cur & !mask) | shifted);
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

/// Thin wrapper forwarding PSP BAR MMIO (`+0..+0x10_0000`) to `ZpSmn` (`0x0380_0000 + off`).
struct ZpPspBarProxy {
    smn: Rc<RefCell<ZpSmn>>,
}

impl Device for ZpPspBarProxy {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut smn = self.smn.borrow_mut();
        let aligned = (offset as u32) & !3;
        let shift = (offset & 3) * 8;
        let val = smn.read(0x0380_0000 + aligned);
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
            smn.read(0x0380_0000 + aligned)
        };
        smn.write(0x0380_0000 + aligned, (cur & !mask) | shifted);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("mp0[{:#010x}]", 0x0380_0000 + (offset & !3)))
    }
}

/// AST2500 PCIe VGA controller (`1a03:2000`) behind `00:01.1`.
///
/// Supports `0x80` SSID unlock (`0xaa1a_03aa`), 16 MiB framebuffer BAR0, and
/// 128 KiB MMIO BAR1 with VGA CRTC/Sequencer/RAMDAC registers so `fstart`'s
/// native ASPEED display driver (`gfx::initialize`) and vendor VGA init work.
pub struct Ast2500Vga {
    pub pci: PcieFunction,
    ssid_unlocked: bool,
    mmio: Latch<0x2_0000>,
    crtc_idx: u8,
    crtc: [u8; 256],
    seq_idx: u8,
    seq: [u8; 256],
    fb: Vec<u8>,
}

impl Ast2500Vga {
    pub fn new() -> Self {
        let mut pci = PcieFunction::new(Identity {
            vendor: 0x1a03,
            device: 0x2000,
            revision: 0x41, // AST2500 A1
            class: 0x03_00_00,
            header_type: 0x00,
        });
        pci.header.set_mmio_bar(0, 16 * 1024 * 1024); // 16 MiB framebuffer
        pci.header.set_mmio_bar(1, 128 * 1024); // 128 KiB MMIO
        pci.header.interrupt_pin.set(1);

        let mut crtc = [0u8; 256];
        // Scratchpad registers indicating BMC initialized DRAM (16 MiB VGA window).
        crtc[0x80] = 0xa8; // unlocked
        crtc[0xaa] = 0x01; // VRAM size = 8 MiB << 1 = 16 MiB
        crtc[0xab] = 0x00;
        crtc[0xd0] = 0xc0; // BMC (bit 7) + READY (bit 6)
        crtc[0xd1] = 0x01; // DRAM init done

        Self {
            pci,
            ssid_unlocked: false,
            mmio: Latch::default(),
            crtc_idx: 0,
            crtc,
            seq_idx: 0,
            seq: [0; 256],
            fb: vec![0; 4 * 1024 * 1024], // 4 MiB backing for 1024x768x4 (3 MiB)
        }
    }

    pub fn bar0(&self) -> Option<u64> {
        if self.pci.header.command.get() & CMD_MEM_ENABLE == 0 {
            return None;
        }
        let base = u64::from(self.pci.header.bar[0].get() & !0xf);
        (base != 0).then_some(base)
    }

    pub fn bar1(&self) -> Option<u64> {
        if self.pci.header.command.get() & CMD_MEM_ENABLE == 0 {
            return None;
        }
        let base = u64::from(self.pci.header.bar[1].get() & !0xf);
        (base != 0).then_some(base)
    }
}

impl Default for Ast2500Vga {
    fn default() -> Self {
        Self::new()
    }
}

struct Ast2500PciView(Rc<RefCell<Ast2500Vga>>);

impl Device for Ast2500PciView {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.0.borrow_mut().pci.read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let mut vga = self.0.borrow_mut();
        if offset == 0x80 {
            vga.ssid_unlocked = value as u32 == 0xaa1a_03aa;
        }
        if offset == 0x2c && vga.ssid_unlocked {
            vga.pci.header.subsystem.set(value as u32);
            return;
        }
        vga.pci.write(offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("ast2500_vga_cfg[{offset:#x}]"))
    }
}

struct Ast2500MmioView(Rc<RefCell<Ast2500Vga>>);

impl Device for Ast2500MmioView {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut vga = self.0.borrow_mut();
        match offset {
            0x44 | 0x3c4 => u64::from(vga.seq_idx),
            0x45 | 0x3c5 => u64::from(vga.seq[vga.seq_idx as usize]),
            0x54 | 0x3d4 => u64::from(vga.crtc_idx),
            0x55 | 0x3d5 => u64::from(vga.crtc[vga.crtc_idx as usize]),
            0x5a | 0x3da => 0x08,
            0xf004 => 0x0401_0303,
            _ => vga.mmio.read(offset, width),
        }
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let mut vga = self.0.borrow_mut();
        match offset {
            0x44 | 0x3c4 => vga.seq_idx = value as u8,
            0x45 | 0x3c5 => {
                let idx = vga.seq_idx as usize;
                vga.seq[idx] = value as u8;
            }
            0x54 | 0x3d4 => vga.crtc_idx = value as u8,
            0x55 | 0x3d5 => {
                let idx = vga.crtc_idx as usize;
                vga.crtc[idx] = value as u8;
            }
            _ => vga.mmio.write(offset, width, value),
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("ast2500_mmio[{offset:#x}]"))
    }
}

struct Ast2500FbView(Rc<RefCell<Ast2500Vga>>);

impl Device for Ast2500FbView {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let vga = self.0.borrow();
        let mut out = 0u64;
        for i in 0..width.bytes() {
            let b = vga.fb.get((offset + i) as usize).copied().unwrap_or(0);
            out |= u64::from(b) << (8 * i);
        }
        out
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let mut vga = self.0.borrow_mut();
        for i in 0..width.bytes() {
            if let Some(slot) = vga.fb.get_mut((offset + i) as usize) {
                *slot = (value >> (8 * i)) as u8;
            }
        }
    }

    fn name(&self, _offset: u64) -> Option<String> {
        Some("ast2500_fb".into())
    }
}

/// Zeppelin / Naples Data Fabric (`00:18..1F.0..7`) with FICAA (`F4x5C`) / FICAD (`F4x98`).
pub struct DataFabric {
    funcs: [PcieFunction; 8],
    /// Indirect instance register storage keyed by `(inst, fn, reg)`.
    indirect: BTreeMap<(u8, u8, u16), u32>,
    ficaa: u32,
}

impl DataFabric {
    fn new_for(socket: u8, die: u8, sockets: SocketCount, dies_per_socket: u8) -> Self {
        let mut funcs = std::array::from_fn(|f| {
            PcieFunction::new(Identity {
                vendor: AMD_VENDOR,
                device: 0x1460 + f as u16,
                revision: 0x00,
                class: 0x06_00_00,
                header_type: if f == 0 { 0x80 } else { 0x00 },
            })
        });
        let total_sockets = sockets.get();
        let dps = dies_per_socket.max(1);
        let total_dies = total_sockets * dps;
        let node = socket * dps + die;
        let per_die: u32 = if total_dies == 1 {
            0x80
        } else {
            256 / u32::from(total_dies)
        };
        // F0x40 = 19 instances per die
        funcs[0].write(0x40, Width::B4, 19);
        // F0x84 = this die's bus base
        funcs[0].write(0x84, Width::B4, u64::from(u32::from(node) * per_die));
        // F0xA0..BC = bus maps for all dies: RE=1, WE=1, DstFabricID=(s<<7)|(d<<5)|4
        for s in 0..total_sockets {
            for d in 0..dps {
                let k = u32::from(s * dps + d);
                let base = k * per_die;
                let limit = base + per_die - 1;
                let fid = (u32::from(s) << 7) | (u32::from(d) << 5) | 4;
                let val = (limit << 24) | (base << 16) | (fid << 4) | 3;
                funcs[0].write(0xa0 + u64::from(k) * 4, Width::B4, u64::from(val));
            }
        }
        // F1x200: bits [3:0] = die present mask per socket, bit 5 = OtherSocketPresent
        let die_mask = (1u32 << dps) - 1;
        let other = u32::from(total_sockets > 1) << 5;
        funcs[1].write(0x200, Width::B4, u64::from(die_mask | other));
        // F1x204 = total dies in system
        funcs[1].write(0x204, Width::B4, u64::from(total_dies));
        Self {
            funcs,
            indirect: BTreeMap::new(),
            ficaa: 0,
        }
    }

    fn read_fn(&mut self, func: usize, offset: u64, width: Width) -> u64 {
        if func == 4 && (offset & !3) == 0x5c {
            let shift = (offset & 3) * 8;
            return (u64::from(self.ficaa) >> shift) & width.mask();
        }
        if func == 4 && (offset & !3) == 0x98 {
            let inst = ((self.ficaa >> 16) & 0xff) as u8;
            let target_fn = ((self.ficaa >> 11) & 0x7) as u8;
            let target_reg = (self.ficaa & 0x7fc) as u16;
            let val = self
                .indirect
                .get(&(inst, target_fn, target_reg))
                .copied()
                .unwrap_or_else(|| {
                    self.funcs[target_fn as usize].read(u64::from(target_reg), Width::B4) as u32
                });
            let shift = (offset & 3) * 8;
            return (u64::from(val) >> shift) & width.mask();
        }
        self.funcs[func].read(offset, width)
    }

    fn write_fn(&mut self, func: usize, offset: u64, width: Width, value: u64) {
        if func == 4 && (offset & !3) == 0x5c {
            let shift = (offset & 3) * 8;
            let mask = (width.mask() as u32) << shift;
            self.ficaa = (self.ficaa & !mask) | (((value as u32) << shift) & mask);
            return;
        }
        if func == 4 && (offset & !3) == 0x98 {
            let inst = ((self.ficaa >> 16) & 0xff) as u8;
            let target_fn = ((self.ficaa >> 11) & 0x7) as u8;
            let target_reg = (self.ficaa & 0x7fc) as u16;
            let shift = (offset & 3) * 8;
            let mask = (width.mask() as u32) << shift;
            let cur = self
                .indirect
                .get(&(inst, target_fn, target_reg))
                .copied()
                .unwrap_or(0);
            let next = (cur & !mask) | (((value as u32) << shift) & mask);
            self.indirect.insert((inst, target_fn, target_reg), next);
            return;
        }
        self.funcs[func].write(offset, width, value);
    }
}

impl DfNode for DataFabric {
    fn read_func(&mut self, func: u8, offset: u64, width: Width) -> u64 {
        self.read_fn(usize::from(func), offset, width)
    }

    fn write_func(&mut self, func: u8, offset: u64, width: Width, value: u64) {
        self.write_fn(usize::from(func), offset, width, value);
    }

    fn func_name(&self, func: u8, offset: u64) -> Option<String> {
        Some(format!("df_f{func}[{offset:#x}]"))
    }

    fn route_cfg(&mut self, seg: u16, bus: u8) -> Option<Option<(u16, u8)>> {
        if seg != 0 {
            return Some(None);
        }
        for i in 0..8u64 {
            let val = self.read_fn(0, 0x0a0 + i * 4, Width::B4) as u32;
            if (val & 3) != 3 {
                continue;
            }
            let base = ((val >> 16) & 0xff) as u8;
            let limit = ((val >> 24) & 0xff) as u8;
            if bus >= base && bus <= limit {
                let dst = ((val >> 4) & 0xff) as u16;
                return Some(Some((dst, base)));
            }
        }
        Some(None)
    }

    fn route_mmio(&mut self, addr: u64) -> Option<Option<u16>> {
        for i in 0..16u64 {
            let ctrl = self.read_fn(0, 0x208 + i * 16, Width::B4) as u32;
            if (ctrl & 3) == 0 {
                continue;
            }
            let base = self.read_fn(0, 0x200 + i * 16, Width::B4) << 16;
            let limit = (self.read_fn(0, 0x204 + i * 16, Width::B4) << 16) | 0xffff;
            if addr >= base && addr <= limit {
                let dst = ((ctrl >> 4) & 0xff) as u16;
                return Some(Some(dst));
            }
        }
        Some(None)
    }
}

struct DataFabricView(Rc<RefCell<DataFabric>>, usize);

impl Device for DataFabricView {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.0.borrow_mut().read_fn(self.1, offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.0.borrow_mut().write_fn(self.1, offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("df_f{}[{offset:#x}]", self.1))
    }
}

/// Board-level configuration for [`Zeppelin`].
#[derive(Debug, Clone)]
pub struct ZeppelinConfig {
    pub cores: CoreCount,
    /// Socket count (`One` for SP4r2/1P, `Two` for 2P Naples SP3).
    pub sockets: SocketCount,
    /// Dies per socket (`1` for SP4r2, `4` for Naples SP3).
    pub dies_per_socket: u8,
    pub spi: AmdSpi100Config,
    /// PCIe GPP Root Port BDF hosting the AST2500 VGA (`00:01.1` on MJ11).
    pub vga_bridge: Bdf,
    /// PCIe GPP Root Port BDF hosting the M.2 NVMe SSD (`00:01.3` on MJ11).
    pub nvme_bridge: Bdf,
    /// PCIe GPP Root Port BDF hosting LAN1 NIC (`00:01.4` on MJ11).
    pub nic1_bridge: Bdf,
    /// PCIe GPP Root Port BDF hosting LAN2 NIC (`00:01.5` on MJ11).
    pub nic2_bridge: Bdf,
}

impl Default for ZeppelinConfig {
    fn default() -> Self {
        Self {
            cores: CoreCount::ONE,
            sockets: SocketCount::One,
            dies_per_socket: 1,
            spi: AmdSpi100Config::zeppelin(),
            vga_bridge: Bdf::new(0, 0x01, 1),
            nvme_bridge: Bdf::new(0, 0x01, 3),
            nic1_bridge: Bdf::new(0, 0x01, 4),
            nic2_bridge: Bdf::new(0, 0x01, 5),
        }
    }
}

/// Zeppelin IOMMU PCI function (`00:00.2`, `1022:1451`) sharing its capability
/// BAR (`0x44`/`0x48`) directly with SMN (`0x13f0_0044`/`0x13f0_0048`).
struct ZpIommuPci {
    func: PcieFunction,
    smn: Rc<RefCell<ZpSmn>>,
}

impl ZpIommuPci {
    const SMN_IOMMU_BASE: u32 = 0x13f0_0000;

    fn new(smn: Rc<RefCell<ZpSmn>>) -> Self {
        let mut func = PcieFunction::new(Identity::amd(0x1451, 0x00, 0x08_06_00, 0x00));
        for i in 0..6 {
            func.header.set_unused_bar(i);
        }
        // AMD IOMMU PCI Capability (ID=0x0f, CapType=3, CapRev=1, EFRSup at offset 0x40).
        func.header.status.set(1 << 4); // CAP_LIST
        func.header.capabilities_ptr.set(0x40);
        func.write(0x40, Width::B4, 0x080b_000f);
        Self { func, smn }
    }
}

impl Device for ZpIommuPci {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        if (0x44..0x4c).contains(&offset) {
            let aligned = (offset & !3) as u32;
            let shift = (offset & 3) * 8;
            let val = self
                .smn
                .borrow()
                .regs
                .get(&(Self::SMN_IOMMU_BASE + aligned))
                .copied()
                .unwrap_or(0);
            return (u64::from(val) >> shift) & width.mask();
        }
        self.func.read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if (0x44..0x4c).contains(&offset) {
            let aligned = (offset & !3) as u32;
            let shift = (offset & 3) * 8;
            let mask = (width.mask() as u32).wrapping_shl(shift as u32);
            let shifted = (value as u32).wrapping_shl(shift as u32) & mask;
            let mut smn = self.smn.borrow_mut();
            let entry = smn.regs.entry(Self::SMN_IOMMU_BASE + aligned).or_insert(0);
            *entry = (*entry & !mask) | shifted;
            return;
        }
        self.func.write(offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("zp_iommu_pci[{offset:#x}]"))
    }
}

/// Standard Zeppelin PCI functions on bus 0 (matching MJ11 `BOARD_MJ11.md` §3.2).
const DEFAULT_FUNCTIONS: &[(Bdf, Identity)] = &[
    // PCIe Core 0 Dummy Host Bridge + GPP Root Ports 1.1..1.5
    (
        Bdf::new(0, 0x01, 0),
        Identity::amd(0x1452, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x01, 1),
        Identity::amd(0x1453, 0x00, 0x06_04_00, 0x01),
    ), // AST2500 VGA
    (
        Bdf::new(0, 0x01, 2),
        Identity::amd(0x1453, 0x00, 0x06_04_00, 0x01),
    ), // SlimSAS
    (
        Bdf::new(0, 0x01, 3),
        Identity::amd(0x1453, 0x00, 0x06_04_00, 0x01),
    ), // M.2 NVMe
    (
        Bdf::new(0, 0x01, 4),
        Identity::amd(0x1453, 0x00, 0x06_04_00, 0x01),
    ), // LAN1 (I210)
    (
        Bdf::new(0, 0x01, 5),
        Identity::amd(0x1453, 0x00, 0x06_04_00, 0x01),
    ), // LAN2 (I210)
    // PCIe Core 1 Dummy Host Bridge + x16 slot root port
    (
        Bdf::new(0, 0x03, 0),
        Identity::amd(0x1452, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x03, 1),
        Identity::amd(0x1453, 0x00, 0x06_04_00, 0x01),
    ), // x16 slot
    // Internal PCIe GPP Bridges (Bus A & Bus B)
    (
        Bdf::new(0, 0x07, 0),
        Identity::amd(0x1452, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x07, 1),
        Identity::amd(0x1454, 0x00, 0x06_04_00, 0x01),
    ),
    (
        Bdf::new(0, 0x08, 0),
        Identity::amd(0x1452, 0x00, 0x06_00_00, 0x80),
    ),
    (
        Bdf::new(0, 0x08, 1),
        Identity::amd(0x1454, 0x00, 0x06_04_00, 0x01),
    ),
    // FCH Taishan SMBus (`00:14.0`, rev 0x59) & LPC (`00:14.3`, rev 0x51)
    (
        Bdf::new(0, 0x14, 0),
        Identity::amd(0x790b, 0x59, 0x0c_05_00, 0x80),
    ),
    (
        Bdf::new(0, 0x14, 3),
        Identity::amd(0x790e, 0x51, 0x06_01_00, 0x80),
    ),
];

/// AMD Zeppelin (Family 17h SP4r2) SoC chipset.
/// IPMI KCS port backend: either the built-in stub or a live link to an emulated BMC.
enum KcsPort {
    Stub(IpmiKcs),
    Live(KcsHostSide),
}

impl KcsPort {
    fn take_trace_events(&mut self) -> Vec<String> {
        match self {
            Self::Stub(s) => s.take_trace_events(),
            Self::Live(l) => l.take_trace_events(),
        }
    }
}

impl Device for KcsPort {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        match self {
            Self::Stub(s) => s.read(offset, width),
            Self::Live(l) => l.read(offset, width),
        }
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        match self {
            Self::Stub(s) => s.write(offset, width, value),
            Self::Live(l) => l.write(offset, width, value),
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match self {
            Self::Stub(s) => s.name(offset),
            Self::Live(l) => l.name(offset),
        }
    }

    fn reset(&mut self) {
        match self {
            Self::Stub(s) => s.reset(),
            Self::Live(l) => l.reset(),
        }
    }
}

pub struct Zeppelin {
    pub ram: Ram,
    pub flash: NorFlash,
    flash_mmap: FlashMmapView,
    pub spi: AmdSpi100Controller,
    pub boot: PspBootImage,
    pub host_bridge: ZpHostBridge,
    iommu_pci: ZpIommuPci,
    df_views: [DataFabricView; 8],
    /// Secondary dies (`1..total_dies`) for multi-die / 2P Naples (DF `00:19..1F.x`, SMN, RBs, IOMMUs, IOAPICs).
    pub peer_fabric: ServerFabric<ZpSmn, DataFabric>,
    pub pci_functions: BTreeMap<Bdf, PcieFunction>,
    pci_address: ConfigAddress,
    mmconf_base: u64,
    mmconf_len: u64,
    mmconf_enabled: bool,
    pub pic: Pic,
    pub pit: Pit,
    pub cmos: Cmos,
    pub ioapic: IoApic,
    pub nbio_ioapic: IoApic,
    pub com1: Uart,
    /// COM1's interrupt. [`Chipset::tick`] carries it to ISA IRQ 4.
    com1_irq: Line,
    /// The PIC's inputs.
    isa_irqs: [Line; 16],
    pub gpio: AmdGpio,
    pci_intr: PciIntr,
    post: PostPort,
    pmio_port: SharedPmioPort,
    pm1: Latch<8>,
    pm_tmr: AcpiPmTimer,
    hpet: Hpet,
    iommu: AmdIommu,
    sw_smi: Rc<RefCell<SwSmiState>>,
    apm_port: ApmPort,
    fch_smi_sts: FchSmiStatusMmio,
    port61: Latch<1>,
    cf9: Cf9Reset,
    fch_mmio: Rc<RefCell<SharedFchMmio>>,
    fch_mmio_view: SharedFchMmioView,
    i2c: [DesignWareI2c; 6],
    ipmi_kcs: KcsPort,
    ast2500_vga: Rc<RefCell<Ast2500Vga>>,
    ast2500_pci_view: Ast2500PciView,
    ast2500_mmio_view: Ast2500MmioView,
    ast2500_fb_view: Ast2500FbView,
    vga_bridge: Bdf,
    nvme_bridge: Bdf,
    nic1_bridge: Bdf,
    nic2_bridge: Bdf,
    pub nvme: Option<Nvme>,
    pub nic1: Option<IntelGbE>,
    pub nic2: Option<IntelGbE>,
    psp_mmio_proxy: ZpPspBarProxy,
    pub mmio: AddressMap,
    pub io: AddressMap,
}

impl Zeppelin {
    pub fn with_config(
        flash_bytes: Vec<u8>,
        boot: PspBootImage,
        clock: Clock,
        console: Box<dyn Write>,
        config: ZeppelinConfig,
    ) -> Self {
        let cores = config.cores.get();
        let mut ram = Ram::new(DEFAULT_TOM as usize);

        // 1. Copy BIOS reset image (entry 0x62) into DRAM at reset_dst.
        write_ram(&mut ram, boot.reset_dst, &boot.reset_image);
        // 2. Copy $BL2 directory table right after reset image.
        write_ram(&mut ram, boot.bl2_ram_addr, &boot.bl2_bytes);
        // 3. Populate synthetic Zeppelin APOB at entry 0x61 destination.
        if let Some(apob_dst) = boot.apob_dst {
            let holes = [MemoryHole {
                base: DEFAULT_TOM,
                size: 0x1_0000_0000 - DEFAULT_TOM,
                kind: HoleType::Mmio,
            }];
            let apob_bytes = apob::build_zeppelin_apob(DEFAULT_TOM, &holes);
            write_ram(&mut ram, apob_dst, &apob_bytes);
        }

        let flash_cfg = if flash_bytes.len() > 16 * 1024 * 1024 {
            NorFlashConfig::w25q256jv()
        } else {
            NorFlashConfig::w25q128jv()
        };
        let flash = NorFlash::from_bytes(flash_bytes, flash_cfg);
        let flash_mmap = FlashMmapView(flash.clone());
        let spi = AmdSpi100Controller::new(config.spi.clone(), flash.clone(), clock.clone());

        let smn = Rc::new(RefCell::new(ZpSmn::new(
            flash.clone(),
            clock.clone(),
            cores,
        )));
        let host_bridge = ZpHostBridge::new(Rc::clone(&smn));
        let iommu_pci = ZpIommuPci::new(Rc::clone(&smn));
        let psp_mmio_proxy = ZpPspBarProxy { smn };

        let mut pci_functions = BTreeMap::new();
        for &(bdf, id) in DEFAULT_FUNCTIONS {
            let mut func = PcieFunction::new(id);
            if id.header_type & 0x7f == 1 {
                func.header.configure_type1_bridge();
                let slot_sts = if id.device == 0x1453 { 0x0040 } else { 0x0000 };
                // PCIe Cap at 0x58: Gen3 x4, DLLLA=1 (0x2043), Slot Presence Detect for external GPP.
                func.configure_pcie_root_port(0x58, 0x0010_0043, 0x2043, slot_sts);
            } else {
                for i in 0..6 {
                    func.header.set_unused_bar(i);
                }
            }
            if bdf == Bdf::new(0, 0x14, 3) {
                // FCH LPC: SPI BAR at 0xa0 = 0xfec1_0002 (SpiRomEnable = 1), ROM Range 2 at 0x6c
                func.write(
                    0xa0,
                    Width::B4,
                    u64::from((config.spi.spibar_addr & !0xff) | 2),
                );
                func.write(0x6c, Width::B4, 0xffff_ff00);
            }
            pci_functions.insert(bdf, func);
        }

        let isa_irqs: [Line; 16] = std::array::from_fn(|_| Line::new());
        let pit = Pit::new(clock.clone(), isa_irqs[0].clone());
        let com1_irq = Line::new();
        let pic = Pic::new(isa_irqs.clone());
        let cmos = Cmos::default();
        let ioapic = IoApic::with_8bit_id();
        let nbio_ioapic = IoApic::with_8bit_id();
        let com1 = Uart::new(console).with_interrupt(com1_irq.clone());
        let gpio = AmdGpio::new(256);
        let sw_smi = Rc::new(RefCell::new(SwSmiState::default()));
        let i2c = std::array::from_fn(|_| {
            DesignWareI2c::new(
                DesignWareConfig::amd_fch(I2cSpeed::Standard100k),
                clock.clone(),
                I2cBus::new_shared(),
            )
        });

        let sockets = config.sockets;
        let dies_per_socket = config.dies_per_socket.max(1);
        let total_dies = sockets.get() * dies_per_socket;
        let per_die_bus: u8 = if total_dies == 1 {
            0x80
        } else {
            (256u16 / u16::from(total_dies)) as u8
        };
        let df = Rc::new(RefCell::new(DataFabric::new_for(
            0,
            0,
            sockets,
            dies_per_socket,
        )));
        let df_views = std::array::from_fn(|f| DataFabricView(Rc::clone(&df), f));

        let mut peer_fabric = ServerFabric::new();
        peer_fabric.set_routing_df(Rc::clone(&df));
        for s in 0..sockets.get() {
            for d in 0..dies_per_socket {
                if s == 0 && d == 0 {
                    continue;
                }
                let die_global = s * dies_per_socket + d;
                let bus = die_global.wrapping_mul(per_die_bus);
                let mut peer_smn_inner = ZpSmn::new(flash.clone(), clock.clone(), cores);
                peer_smn_inner.set_peer_die();
                let peer_smn = Rc::new(RefCell::new(peer_smn_inner));
                let peer_df = DataFabric::new_for(s, d, sockets, dies_per_socket);
                let node_idx = peer_fabric.add_node(
                    s,
                    d,
                    usize::from(die_global) * cores,
                    Rc::clone(&peer_smn),
                    peer_df,
                );
                let fabric_id = (u16::from(s) << 7) | (u16::from(d) << 5) | 0x04;
                peer_fabric.add_root_bridge_routed(
                    PciSegBus::new(0, bus),
                    fabric_id,
                    RootBridgeSlot {
                        node: node_idx,
                        rb_on_node: 0,
                        host_bridge: FabricHostBridge::new(0x1450, Rc::clone(&peer_smn), 0),
                        iommu: Some(IommuSlot {
                            pci: FabricIommuPci::new(
                                0x1451,
                                Rc::clone(&peer_smn),
                                0x13f0_0000,
                                0x8_0000,
                            ),
                            iommu: AmdIommu::default(),
                        }),
                        ioapic: IoApic::with_8bit_id(),
                        ioapic_dev_id: (u16::from(bus) << 8) | 0x0001,
                    },
                );
            }
        }
        let ast2500_vga = Rc::new(RefCell::new(Ast2500Vga::new()));
        let ast2500_pci_view = Ast2500PciView(Rc::clone(&ast2500_vga));
        let ast2500_mmio_view = Ast2500MmioView(Rc::clone(&ast2500_vga));
        let ast2500_fb_view = Ast2500FbView(Rc::clone(&ast2500_vga));

        let fch_mmio = Rc::new(RefCell::new(SharedFchMmio::new()));
        let fch_mmio_view = SharedFchMmioView(Rc::clone(&fch_mmio));
        let pmio_port = SharedPmioPort::new(Rc::clone(&fch_mmio));

        Self {
            ram,
            flash,
            flash_mmap,
            spi,
            boot,
            host_bridge,
            iommu_pci,
            df_views,
            peer_fabric,
            pci_functions,
            pci_address: ConfigAddress::default(),
            mmconf_base: DEFAULT_MMCONF_BASE,
            mmconf_len: 1u64 << (20 + MMCONF_BUS_BITS),
            mmconf_enabled: true,
            pic,
            pit,
            cmos,
            ioapic,
            nbio_ioapic,
            com1,
            com1_irq,
            isa_irqs,
            gpio,
            pci_intr: PciIntr::default(),
            post: PostPort::default(),
            pmio_port,
            pm1: Latch::default(),
            pm_tmr: AcpiPmTimer::new(clock.clone()),
            hpet: Hpet::new(clock),
            iommu: AmdIommu::default(),
            sw_smi: Rc::clone(&sw_smi),
            apm_port: ApmPort(Rc::clone(&sw_smi)),
            fch_smi_sts: FchSmiStatusMmio(sw_smi),
            port61: Latch::default(),
            cf9: Cf9Reset::default(),
            fch_mmio,
            fch_mmio_view,
            i2c,
            ipmi_kcs: KcsPort::Stub(IpmiKcs::with_product_id(
                0x0001,
                KcsUnknownPolicy::RejectInvalid,
            )),
            ast2500_vga,
            ast2500_pci_view,
            ast2500_mmio_view,
            ast2500_fb_view,
            vga_bridge: config.vga_bridge,
            nvme_bridge: config.nvme_bridge,
            nic1_bridge: config.nic1_bridge,
            nic2_bridge: config.nic2_bridge,
            nvme: None,
            nic1: None,
            nic2: None,
            psp_mmio_proxy,
            mmio: AddressMap::new(),
            io: AddressMap::new(),
        }
    }

    pub fn attach_nvme(&mut self, data: Vec<u8>) {
        self.nvme = Some(Nvme::new(data));
    }

    pub fn attach_nic1(&mut self, nic: IntelGbE) {
        self.nic1 = Some(nic);
    }

    pub fn attach_nic2(&mut self, nic: IntelGbE) {
        self.nic2 = Some(nic);
    }

    pub fn reset_pending(&self) -> bool {
        self.cf9.triggered
    }

    pub fn take_reset(&mut self) -> bool {
        std::mem::take(&mut self.cf9.triggered)
    }

    /// Replaces the stub IPMI KCS port with a live hardware link to an emulated BMC.
    pub fn attach_live_kcs(&mut self, kcs: KcsHostSide) {
        self.ipmi_kcs = KcsPort::Live(kcs);
    }

    pub fn flash_bytes(&self) -> Vec<u8> {
        self.flash.snapshot(0, self.flash.len())
    }

    pub fn nvme_disk_bytes(&self) -> Option<Vec<u8>> {
        self.nvme.as_ref().map(|n| n.disk_bytes().to_vec())
    }

    fn bridge_secondary_bus(&mut self, bridge: Bdf) -> Option<u8> {
        let f = self.pci_functions.get_mut(&bridge)?;
        let sec = f.read(0x19, Width::B1) as u8;
        (sec != 0).then_some(sec)
    }

    fn iommu_mmio_base(&self) -> Option<u64> {
        self.host_bridge.smn.borrow().iommu_bar_base()
    }

    fn flash_offset(&self, addr: u64) -> Option<u64> {
        let window = (self.flash.len() as u64).min(16 * 1024 * 1024);
        let base = 0x1_0000_0000u64 - window;
        if addr >= base && addr < 0x1_0000_0000 {
            let bank_base = (self.flash.len() as u64).saturating_sub(window);
            Some(bank_base + (addr - base))
        } else {
            None
        }
    }

    fn pci_device(&mut self, bdf: Bdf, reg: u64) -> Option<Hit<'_>> {
        // Peer dies (00:19..1F.0..7 -> peer_fabric nodes 0..7; <die_bus>:00.0/.2 -> peer RBs).
        // Never forward Die 0's own 00:18.x DF node to peer_fabric.
        if !(bdf.bus == 0 && bdf.device == 0x18) {
            let peer_ecam = if bdf.bus == 0 && bdf.device >= 0x19 && bdf.device <= 0x1f {
                EcamAddr {
                    segment: 0,
                    bus: 0,
                    dev: bdf.device - 1,
                    func: bdf.function,
                    reg: reg as u16,
                }
            } else {
                EcamAddr {
                    segment: 0,
                    bus: bdf.bus,
                    dev: bdf.device,
                    func: bdf.function,
                    reg: reg as u16,
                }
            };
            if self.peer_fabric.has_pci(peer_ecam) {
                return self.peer_fabric.pci_hit(peer_ecam);
            }
        }
        if bdf == Bdf::new(0, 0, 0) {
            return Some(Hit::new(&mut self.host_bridge, reg, "zp_host_bridge"));
        }
        if bdf == Bdf::new(0, 0, 2) {
            return Some(Hit::new(&mut self.iommu_pci, reg, "zp_iommu_pci"));
        }
        if bdf.bus == 0 && bdf.device == 0x18 && bdf.function < 8 {
            return Some(Hit::new(
                &mut self.df_views[bdf.function as usize],
                reg,
                "df",
            ));
        }
        // Check downstream devices behind GPP root ports.
        if bdf.device == 0 && bdf.function == 0 {
            let vga_bus = self.bridge_secondary_bus(self.vga_bridge);
            let nvme_bus = self.bridge_secondary_bus(self.nvme_bridge);
            let nic1_bus = self.bridge_secondary_bus(self.nic1_bridge);
            let nic2_bus = self.bridge_secondary_bus(self.nic2_bridge);
            if vga_bus == Some(bdf.bus) {
                return Some(Hit::new(&mut self.ast2500_pci_view, reg, "ast2500_vga"));
            }
            if nvme_bus == Some(bdf.bus) {
                return self
                    .nvme
                    .as_mut()
                    .map(|nvme| Hit::new(&mut nvme.pci, reg, "nvme_pci"));
            }
            if nic1_bus == Some(bdf.bus) {
                return self
                    .nic1
                    .as_mut()
                    .map(|nic| Hit::new(nic.config_mut(), reg, "nic1_pci"));
            }
            if nic2_bus == Some(bdf.bus) {
                return self
                    .nic2
                    .as_mut()
                    .map(|nic| Hit::new(nic.config_mut(), reg, "nic2_pci"));
            }
        }
        self.pci_functions
            .get_mut(&bdf)
            .map(|func| Hit::new(func, reg, "pci"))
    }

    fn process_dxio_dma(&mut self) {
        let pending = self.host_bridge.smn.borrow_mut().pending_dxio.take();
        let Some(job) = pending else { return };
        match job {
            PendingDxioDma::LoadData {
                addr,
                dwords,
                heap_type,
            } => {
                let byte_len = (dwords as usize).saturating_mul(4).min(64 * 1024);
                let mut buf = vec![0u8; byte_len];
                read_ram(&mut self.ram, addr, &mut buf);
                if heap_type == 3 {
                    // Engine config heap: 16-byte header + 0x28-byte FwEngine records.
                    let mut smn = self.host_bridge.smn.borrow_mut();
                    smn.dxio_engine_heap = buf.clone();
                    let count = if buf.len() >= 16 {
                        u16::from_le_bytes([buf[12], buf[13]]) as usize
                    } else {
                        0
                    };
                    let max_count = buf.len().saturating_sub(16) / 0x28;
                    for i in 0..count.min(max_count) {
                        let off = 16 + i * 0x28;
                        let eng_type = buf[off];
                        let start_lane = buf[off + 2];
                        let end_lane = buf[off + 3];
                        let bdf_num =
                            u32::from_le_bytes(buf[off + 0x0c..off + 0x10].try_into().unwrap());
                        let dev = (bdf_num >> 3) & 0x1f;
                        let fun = bdf_num & 0x7;
                        let caps =
                            u32::from_le_bytes(buf[off + 0x10..off + 0x14].try_into().unwrap());
                        smn.push_trace(format!(
                            "  DXIO engine[{i}]: kind={eng_type:#x} wire_lanes={start_lane}..={end_lane} dev={dev}.{fun} caps={caps:#x}"
                        ));
                    }
                }
            }
            PendingDxioDma::GetEngineCfg { addr, dwords } => {
                let smn = self.host_bridge.smn.borrow();
                let mut out = smn.dxio_engine_heap.clone();
                let target_len = (dwords as usize).saturating_mul(4).min(64 * 1024);
                if out.len() < target_len {
                    out.resize(target_len, 0);
                }
                // Assign mac_id (+0x18), mac_port_id (+0x19), and train_state (+0x24 = 0x10 L0)
                // for each PCIe engine in the heap so firmware maps the root ports cleanly.
                let count = if out.len() >= 16 {
                    u16::from_le_bytes([out[12], out[13]]) as usize
                } else {
                    0
                };
                let max_count = out.len().saturating_sub(16) / 0x28;
                let mut next_port = [0u8; 2];
                for i in 0..count.min(max_count) {
                    let off = 16 + i * 0x28;
                    if out[off] == 1 {
                        let start_lane = out[off + 2];
                        let core = usize::from(start_lane >= 16);
                        let port = next_port[core];
                        next_port[core] = next_port[core].saturating_add(1);
                        out[off + 0x18] = core as u8;
                        out[off + 0x19] = port;
                        out[off + 0x24] = 0x10; // L0 trained
                    }
                }
                drop(smn);
                write_ram(&mut self.ram, addr, &out[..target_len.min(out.len())]);
            }
        }
        // Complete the deferred SMU_V9 DXIO RPC now that RAM has been read/written.
        self.host_bridge.smn.borrow_mut().smu_resp = SMU_RESP_OK;
    }

    fn process_psp_cmd(&mut self) {
        let pending = self.host_bridge.smn.borrow().pending_psp_cmd;
        let Some((cmd, buf_addr)) = pending else {
            return;
        };
        let ram_len = self.ram.len() as u64;
        let buf_has = |bytes: u64| {
            buf_addr != 0
                && buf_addr
                    .checked_add(bytes)
                    .is_some_and(|end| end <= ram_len)
        };
        let name = psp_v2_cmd_name(cmd);
        let mut status: u16 = 0;
        let detail = if buf_has(8) {
            let size = self.ram.read(buf_addr, Width::B4) as u32;
            match cmd {
                0x02 if buf_has(0x20) => {
                    let smm_base = self.ram.read(buf_addr + 0x08, Width::B8);
                    let smm_mask = self.ram.read(buf_addr + 0x10, Width::B8);
                    let p2c_buf = self.ram.read(buf_addr + 0x18, Width::B8);
                    format!(
                        "size={size:#x} smm_base={smm_base:#x} smm_mask={smm_mask:#x} p2c_buf={p2c_buf:#x}"
                    )
                }
                0x05 => {
                    // QueryCaps: return standard ZP caps
                    if buf_has(12) {
                        self.ram.write(buf_addr + 8, Width::B4, 0x0000_0001);
                    }
                    format!("size={size:#x} => caps=0x1")
                }
                0x14 => {
                    // QueryHSTIState
                    if buf_has(12) {
                        self.ram.write(buf_addr + 8, Width::B4, 0x0000_0000);
                    }
                    format!("size={size:#x} => hsti=0x0")
                }
                0x1f => {
                    // LockSpi: approximate Zen1 LockSpi (which locks SPI100 control/restricted
                    // registers on real silicon) with blanket SPI100 write-protection.
                    self.spi.set_write_protected(true);
                    format!("size={size:#x} => SPI100 LOCKED (approx)")
                }
                _ => {
                    self.host_bridge
                        .smn
                        .borrow_mut()
                        .assumptions
                        .record("PSP_V2", cmd.into());
                    format!("size={size:#x} (assumed success)")
                }
            }
        } else {
            status = 1;
            "invalid_buf".into()
        };
        // Write header.status = status at buf + 4
        if status == 0 && buf_has(8) {
            self.ram.write(buf_addr + 4, Width::B4, u64::from(status));
        }
        let mut smn = self.host_bridge.smn.borrow_mut();
        smn.push_trace(format!(
            "PSP_V2 cmd={cmd:#04x}({name}) buf={buf_addr:#x} {detail} => status={status:#x}"
        ));
        smn.complete_psp_cmd(status);
    }

    fn process_nic(nic: &mut IntelGbE, ram: &mut Ram) {
        let cmd = nic.config().command.get();
        let bme = cmd & CMD_BUS_MASTER != 0;
        let mut dma_bus = DmaBus::default();
        let mut dma = PciDma::new(ram, &mut dma_bus, bme);
        PciEndpoint::tick(nic, &mut dma);
    }
}

fn write_ram(ram: &mut Ram, base: u64, data: &[u8]) {
    let ram_len = ram.len() as u64;
    for (i, &b) in data.iter().enumerate() {
        let Some(addr) = base.checked_add(i as u64) else {
            break;
        };
        if addr >= ram_len {
            break;
        }
        ram.write(addr, Width::B1, u64::from(b));
    }
}

fn read_ram(ram: &mut Ram, base: u64, out: &mut [u8]) {
    let ram_len = ram.len() as u64;
    for (i, slot) in out.iter_mut().enumerate() {
        let Some(addr) = base.checked_add(i as u64) else {
            break;
        };
        if addr >= ram_len {
            break;
        }
        *slot = ram.read(addr, Width::B1) as u8;
    }
}

impl Chipset for Zeppelin {
    fn memory(&mut self, addr: u64, _access: Access) -> Option<Hit<'_>> {
        // Low DRAM (0 .. TOM)
        if addr < self.ram.len() as u64 {
            return Some(Hit::new(&mut self.ram, addr, "ram").quiet());
        }
        // ECAM / MMCONF
        if self.mmconf_enabled
            && addr >= self.mmconf_base
            && addr < self.mmconf_base + self.mmconf_len
        {
            let rel = addr - self.mmconf_base;
            let bus = ((rel >> 20) & 0xff) as u8;
            let dev = ((rel >> 15) & 0x1f) as u8;
            let fun = ((rel >> 12) & 0x07) as u8;
            let reg = rel & 0xfff;
            return self.pci_device(Bdf::new(bus, dev, fun), reg);
        }
        // Peer dies MMIO (PSP BARs, IOMMUs, NBIO IOAPICs, secondary FCHs)
        if self.peer_fabric.has_mmio(addr) {
            return self.peer_fabric.mmio_hit(addr);
        }
        // IOAPIC
        if (0xfec0_0000..0xfec0_1000).contains(&addr) {
            return Some(Hit::new(&mut self.ioapic, addr - 0xfec0_0000, "ioapic"));
        }
        // NBIO IOAPIC
        let nbio_base = self.host_bridge.smn.borrow().ioapic_bar_base();
        if let Some(base) = nbio_base
            && (base..base + 0x100).contains(&addr)
        {
            if let Some(id) = self.host_bridge.smn.borrow_mut().take_nbio_ioapic_id() {
                self.nbio_ioapic.set_id(id);
            }
            return Some(Hit::new(&mut self.nbio_ioapic, addr - base, "nbio_ioapic"));
        }
        // FCH SPI100 MMIO (`0xfec1_0000..0xfec1_1000`)
        let (spi_base, spi_len) = self.spi.mmio_window();
        if (spi_base..spi_base + spi_len).contains(&addr) {
            return Some(Hit::new(&mut self.spi, addr - spi_base, "amd_spi100"));
        }
        // HPET
        if (0xfed0_0000..0xfed0_0400).contains(&addr) {
            return Some(Hit::new(&mut self.hpet, addr - 0xfed0_0000, "hpet"));
        }
        // FCH SMI status/pointer (W1C) at 0xfed8_0280..0xfed8_0298
        if (0xfed8_0280..0xfed8_0298).contains(&addr) {
            return Some(Hit::new(
                &mut self.fch_smi_sts,
                addr - 0xfed8_0280,
                "fch_smi",
            ));
        }
        // FCH ACPI MMIO PM Timer
        if (0xfed8_0808..0xfed8_080c).contains(&addr) {
            return Some(Hit::new(&mut self.pm_tmr, addr - 0xfed8_0808, "fch_pm_tmr"));
        }
        // FCH GPIO (AMD0030) at 0xfed8_1500..0xfed8_1900
        if (0xfed8_1500..0xfed8_1500 + AMD_GPIO_MMIO_LEN).contains(&addr) {
            return Some(Hit::new(&mut self.gpio, addr - 0xfed8_1500, "fch_gpio"));
        }
        // FCH ACPI MMIO
        if (0xfed8_0000..0xfed8_2000).contains(&addr) {
            return Some(Hit::new(
                &mut self.fch_mmio_view,
                addr - 0xfed8_0000,
                "fch_mmio",
            ));
        }
        // AMD IOMMU MMIO (512 KiB window configured via D0F2x44/48 or SMN 0x13f0_0044/48)
        if let Some(iommu_base) = self.iommu_mmio_base()
            && (iommu_base..iommu_base + 0x8_0000).contains(&addr)
        {
            return Some(Hit::new(&mut self.iommu, addr - iommu_base, "iommu"));
        }
        // FCH DesignWare I2C0..I2C5
        for (idx, &base) in I2C_BASES.iter().enumerate() {
            if (base..base + DESIGNWARE_MMIO_LEN).contains(&addr) {
                return Some(Hit::new(&mut self.i2c[idx], addr - base, "fch_i2c"));
            }
        }
        // PSP BAR MMIO (1 MiB window configured via SMN 0x13b1_02e0)
        if let Some(psp_base) = self.host_bridge.smn.borrow().psp_bar_base()
            && (psp_base..psp_base + 0x10_0000).contains(&addr)
        {
            return Some(Hit::new(
                &mut self.psp_mmio_proxy,
                addr - psp_base,
                "psp_bar",
            ));
        }
        // AST2500 VGA BAR0 (framebuffer) & BAR1 (MMIO)
        let vga_bar0 = self.ast2500_vga.borrow().bar0();
        if let Some(bar0) = vga_bar0
            && (bar0..bar0 + 16 * 1024 * 1024).contains(&addr)
        {
            return Some(Hit::new(
                &mut self.ast2500_fb_view,
                addr - bar0,
                "ast2500_fb",
            ));
        }
        let vga_bar1 = self.ast2500_vga.borrow().bar1();
        if let Some(bar1) = vga_bar1
            && (bar1..bar1 + 0x2_0000).contains(&addr)
        {
            return Some(Hit::new(
                &mut self.ast2500_mmio_view,
                addr - bar1,
                "ast2500_mmio",
            ));
        }
        // PCIe NVMe BAR0 MMIO
        if let Some(bar0) = self.nvme.as_ref().and_then(Nvme::bar0)
            && (bar0..bar0 + u64::from(nvme::BAR0_SIZE)).contains(&addr)
        {
            return self
                .nvme
                .as_mut()
                .map(|nvme| Hit::new(nvme, addr - bar0, "nvme"));
        }
        // Intel GbE NIC1 BAR0 MMIO
        if let Some((bar0, len)) = self.nic1.as_ref().and_then(PciEndpoint::mmio_window)
            && (bar0..bar0 + len).contains(&addr)
        {
            return self
                .nic1
                .as_mut()
                .map(|nic| Hit::new(nic, addr - bar0, "nic1_mmio"));
        }
        // Intel GbE NIC2 BAR0 MMIO
        if let Some((bar0, len)) = self.nic2.as_ref().and_then(PciEndpoint::mmio_window)
            && (bar0..bar0 + len).contains(&addr)
        {
            return self
                .nic2
                .as_mut()
                .map(|nic| Hit::new(nic, addr - bar0, "nic2_mmio"));
        }
        // Top-16 MiB SPI ROM2 window
        if let Some(off) = self.flash_offset(addr) {
            return Some(Hit::new(&mut self.flash_mmap, off, "flash").rom());
        }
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
            0x3f8..=0x3ff => Some(Hit::new(&mut self.com1, u64::from(port - 0x3f8), "com1")),
            0xc00..=0xc01 => Some(Hit::new(
                &mut self.pci_intr,
                u64::from(port - 0xc00),
                "pci_intr",
            )),
            0xca2..=0xca3 => Some(Hit::new(
                &mut self.ipmi_kcs,
                u64::from(port - 0xca2),
                "ipmi_kcs",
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
                let (smi_cmd, pm_tmr_base, pm1_base) = {
                    let mut mmio = self.fch_mmio.borrow_mut();
                    (
                        mmio.read(0x36a, Width::B2) as u16,
                        mmio.read(0x364, Width::B2) as u16,
                        mmio.read(0x360, Width::B2) as u16,
                    )
                };
                if smi_cmd != 0 && (smi_cmd..smi_cmd.saturating_add(2)).contains(&port) {
                    return Some(Hit::new(
                        &mut self.apm_port,
                        u64::from(port - smi_cmd),
                        "apm_smi",
                    ));
                }
                if pm_tmr_base != 0 && (pm_tmr_base..pm_tmr_base.saturating_add(4)).contains(&port)
                {
                    return Some(Hit::new(
                        &mut self.pm_tmr,
                        u64::from(port - pm_tmr_base),
                        "pm_tmr",
                    ));
                }
                if pm1_base != 0 && (pm1_base..pm1_base.saturating_add(8)).contains(&port) {
                    return Some(Hit::new(&mut self.pm1, u64::from(port - pm1_base), "pm1"));
                }
                if let Some((dev, off, name)) = self.io.lookup(u64::from(port)) {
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
            return self.flash.peek_range(off as usize, self.flash.len(), buf);
        }
        0
    }

    fn tick(&mut self) {
        self.pit.tick();
        self.hpet.tick(&mut self.ioapic);
        SerialIrq::Irq4.deliver(&self.com1_irq, &mut self.ioapic, &self.isa_irqs);
        self.spi.tick();
        for ctrl in &mut self.i2c {
            ctrl.process();
        }
        self.process_dxio_dma();
        self.process_psp_cmd();
        self.iommu.process_commands(&mut self.ram);
        self.peer_fabric.tick_iommus(&mut self.ram);
        let nvme_bus = self.bridge_secondary_bus(self.nvme_bridge);
        if let Some(nvme) = &mut self.nvme
            && nvme.has_pending()
        {
            let xlat = IommuTranslator {
                iommu: &self.iommu,
                dev_id: u16::from(nvme_bus.unwrap_or(0)) << 8,
            };
            nvme.process_dma(&mut self.ram, &xlat);
        }
        if let Some(nic) = &mut self.nic1 {
            Self::process_nic(nic, &mut self.ram);
        }
        if let Some(nic) = &mut self.nic2 {
            Self::process_nic(nic, &mut self.ram);
        }
    }

    fn next_event_ns(&self) -> Option<u64> {
        [self.hpet.next_event_ns(), self.spi.next_event_ns()]
            .into_iter()
            .flatten()
            .min()
    }

    fn report_gaps(&self, audit: &mut femu_pc::Audit) {
        self.host_bridge.smn.borrow().assumptions.report(audit);
        for node in &self.peer_fabric.nodes {
            node.smn.borrow().assumptions.report(audit);
        }
    }

    fn take_trace_events(&mut self) -> Vec<String> {
        let mut events = self.host_bridge.smn.borrow_mut().take_trace_events();
        for node in &self.peer_fabric.nodes {
            events.extend(node.smn.borrow_mut().take_trace_events());
        }
        events.extend(self.spi.take_trace_events());
        events.extend(self.ipmi_kcs.take_trace_events());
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
        let iommu = &self.iommu;
        let ram = &mut self.ram;
        let fch = self
            .ioapic
            .highest_pending_vector_with(|rte| iommu.resolve_ioapic_vector(ram, 0x00a0, rte))
            .is_some();
        let nbio = self
            .nbio_ioapic
            .highest_pending_vector_with(|rte| iommu.resolve_ioapic_vector(ram, 0x0001, rte))
            .is_some();
        fch || nbio || self.peer_fabric.interrupt_pending(&mut self.ram) || self.pic.pending()
    }

    fn take_smi(&mut self) -> bool {
        let mut st = self.sw_smi.borrow_mut();
        std::mem::take(&mut st.pending)
    }

    fn acknowledge_interrupt(&mut self) -> u8 {
        let iommu = &self.iommu;
        let ram = &mut self.ram;
        let fch_vec = self
            .ioapic
            .highest_pending_vector_with(|rte| iommu.resolve_ioapic_vector(ram, 0x00a0, rte));
        let nbio_vec = self
            .nbio_ioapic
            .highest_pending_vector_with(|rte| iommu.resolve_ioapic_vector(ram, 0x0001, rte));
        match (fch_vec, nbio_vec) {
            (Some(fch), Some(nbio)) if nbio > fch => self
                .nbio_ioapic
                .acknowledge_with(|rte| iommu.resolve_ioapic_vector(ram, 0x0001, rte))
                .unwrap(),
            (Some(_), _) => self
                .ioapic
                .acknowledge_with(|rte| iommu.resolve_ioapic_vector(ram, 0x00a0, rte))
                .unwrap(),
            (None, Some(_)) => self
                .nbio_ioapic
                .acknowledge_with(|rte| iommu.resolve_ioapic_vector(ram, 0x0001, rte))
                .unwrap(),
            (None, None) => self
                .peer_fabric
                .acknowledge_interrupt(&mut self.ram)
                .unwrap_or_else(|| self.pic.acknowledge()),
        }
    }

    fn eoi(&mut self, vector: u8) {
        let iommu = &self.iommu;
        let ram = &mut self.ram;
        self.ioapic
            .eoi_with(vector, |rte| iommu.resolve_ioapic_vector(ram, 0x00a0, rte));
        self.nbio_ioapic
            .eoi_with(vector, |rte| iommu.resolve_ioapic_vector(ram, 0x0001, rte));
        self.peer_fabric.eoi(vector, &mut self.ram);
    }

    fn msr_written(&mut self, index: u32, value: u64) {
        if index == MSR_MMIO_CONF_BASE {
            self.mmconf_enabled = value & 1 != 0;
            let bus_bits = ((value >> 2) & 0xf).min(8);
            self.mmconf_len = 1u64 << (20 + bus_bits);
            self.mmconf_base = value & 0x0000_ffff_fff0_0000;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeppelin_cpuid_passes_sp4r2_soc_gate() {
        let model = epyc_3151_with_cores(CoreCount::new(4).unwrap());
        let topo = CpuTopology::flat(0, 4);
        let ext1 = (model.cpuid)(0x8000_0001, 0, topo);
        assert_eq!(
            ext1[0] & 0x0fff_0f00,
            0x0080_0f00,
            "Family 17h model 0x-0Fh"
        );
        assert_eq!((ext1[1] >> 28) & 0xf, 3, "PkgType 3 = SP4r2");

        let mut brand = Vec::new();
        for leaf in 0x8000_0002..=0x8000_0004 {
            for word in (model.cpuid)(leaf, 0, topo) {
                brand.extend_from_slice(&word.to_le_bytes());
            }
        }
        assert_eq!(brand.as_slice(), BRAND_STRING);
    }

    #[test]
    fn smu_v9_and_dxio_rpc_complete_and_trace() {
        let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
        let mut smn = ZpSmn::new(flash, Clock::new(), 4);

        smn.write(SMU_V9_MSG, 0xff);
        assert_eq!(smn.read(SMU_V9_RESP), 0xfe);
        // TestMessage (0x01)
        smn.write(SMU_V9_RESP, 0);
        smn.write(SMU_V9_ARG_BASE, 0xaa55_aa55);
        smn.write(SMU_V9_MSG, 0x01);
        assert_eq!(smn.read(SMU_V9_RESP), SMU_RESP_OK);
        assert_eq!(smn.read(SMU_V9_ARG_BASE), 0xaa55_aa56);

        // GetSmuVersion (0x03): 7 in -> 7 back
        smn.write(SMU_V9_RESP, 0);
        smn.write(SMU_V9_ARG_BASE, 7);
        smn.write(SMU_V9_MSG, 0x03);
        assert_eq!(smn.read(SMU_V9_RESP), SMU_RESP_OK);
        assert_eq!(smn.read(SMU_V9_ARG_BASE), 7);

        // DXIO SM_START -> GET_SM_STATE(0xf) -> SM_RESUME -> GET_SM_STATE(0xd)
        smn.write(SMU_V9_RESP, 0);
        smn.write(SMU_V9_ARG_BASE, 0x307);
        smn.write(SMU_V9_MSG, 0x0f);
        smn.write(SMU_V9_RESP, 0);
        smn.write(SMU_V9_ARG_BASE, 0x09);
        smn.write(SMU_V9_MSG, 0x0f);
        assert_eq!(smn.read(SMU_V9_ARG_BASE), 3);
        assert_eq!(smn.read(SMU_V9_ARG_BASE + 4), 2);
        assert_eq!(smn.read(SMU_V9_ARG_BASE + 8), 0x0f);

        smn.write(SMU_V9_RESP, 0);
        smn.write(SMU_V9_ARG_BASE, 0x308);
        smn.write(SMU_V9_MSG, 0x0f);
        smn.write(SMU_V9_RESP, 0);
        smn.write(SMU_V9_ARG_BASE, 0x09);
        smn.write(SMU_V9_MSG, 0x0f);
        assert_eq!(smn.read(SMU_V9_ARG_BASE + 8), 0x0d);

        let events = smn.take_trace_events();
        assert!(events.iter().any(|e| e.contains("TestMessage")));
        assert!(events.iter().any(|e| e.contains("GetSmuVersion")));
        assert!(events.iter().any(|e| e.contains("SM_START")));
    }

    #[test]
    fn psp_lock_spi_enforces_spi100_write_protection() {
        let boot = PspBootImage {
            reset_image: vec![0x90; 0x1_0000],
            reset_dst: 0x76ff_0000,
            reset_cs_base: 0x76ff_0000,
            bl2_ram_addr: 0x7700_0000,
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
        let mut zp = Zeppelin::with_config(
            vec![0xff; 0x10_0000],
            boot,
            Clock::new(),
            Box::new(std::io::sink()),
            ZeppelinConfig::default(),
        );
        assert!(!zp.spi.is_write_protected());

        // Write a valid 8-byte PSP command buffer at 0x1000 and issue LOCK_SPI (0x1f).
        zp.ram.write(0x1000, Width::B4, 8);
        zp.host_bridge
            .smn
            .borrow_mut()
            .write(MP0_C2P_BUF_LO, 0x1000);
        zp.host_bridge.smn.borrow_mut().write(MP0_C2P_BUF_HI, 0);
        zp.host_bridge
            .smn
            .borrow_mut()
            .write(MP0_C2P_CMD, 0x1f << 16);
        zp.tick();
        assert!(zp.spi.is_write_protected());

        // Attempting a WREN + 4K erase over SPI100 must now fail with ILLEGAL_ACCESS.
        zp.spi.write(0x45, Width::B1, 0x06); // WREN
        zp.spi.write(0x48, Width::B1, 0);
        zp.spi.write(0x4b, Width::B1, 0);
        zp.spi.write(0x47, Width::B1, 0x80);
        zp.spi.write(0x45, Width::B1, 0x20); // SE4K
        zp.spi.write(0x80, Width::B1, 0x00);
        zp.spi.write(0x81, Width::B1, 0x10);
        zp.spi.write(0x82, Width::B1, 0x00);
        zp.spi.write(0x48, Width::B1, 3);
        zp.spi.write(0x4b, Width::B1, 0);
        zp.spi.write(0x47, Width::B1, 0x80);
        assert_eq!(zp.spi.stats().illegal_accesses, 1);
        assert_eq!(zp.spi.stats().erases_4k, 0);
        assert_ne!(zp.spi.read(0x02, Width::B1) & (1 << 5), 0);
    }

    #[test]
    fn ipmi_kcs_get_device_id_and_abort_states() {
        let mut kcs = IpmiKcs::default();
        // WRITE_START -> WRITE_STATE (2 << 6 = 0x80)
        kcs.write(1, Width::B1, 0x61);
        assert_eq!(kcs.read(1, Width::B1) >> 6, 2);
        // NetFn 0x06 (App), LUN 0 -> 0x18
        kcs.write(0, Width::B1, 0x18);
        assert_eq!(kcs.read(1, Width::B1) >> 6, 2);
        // WRITE_END must keep WRITE_STATE (2), NOT ERROR_STATE (3)!
        kcs.write(1, Width::B1, 0x62);
        assert_eq!(kcs.read(1, Width::B1) >> 6, 2);
        // Last byte: Cmd 0x01 (Get Device ID) -> READ_STATE (1) with OBF=1
        kcs.write(0, Width::B1, 0x01);
        assert_eq!(kcs.read(1, Width::B1), (1 << 6) | 1);
        let mut resp = Vec::new();
        while (kcs.read(1, Width::B1) >> 6) == 1 {
            assert_eq!(kcs.read(1, Width::B1) & 1, 1, "OBF set before data read");
            resp.push(kcs.read(0, Width::B1) as u8);
            // Reading data clears OBF while staying in READ_STATE until READ_BYTE (0x68).
            assert_eq!(kcs.read(1, Width::B1), 1 << 6);
            kcs.write(0, Width::B1, 0x68);
        }
        assert_eq!(kcs.read(1, Width::B1), 0x01); // IDLE with trailing dummy OBF=1
        assert_eq!(kcs.read(0, Width::B1), 0x00); // consume dummy byte
        assert_eq!(kcs.read(1, Width::B1), 0x00); // IDLE, OBF=0
        assert_eq!(resp[0], 0x1c); // App response NetFn 0x07 << 2
        assert_eq!(resp[1], 0x01); // Cmd
        assert_eq!(resp[2], 0x00); // Completion code OK

        // GET_STATUS / ABORT -> host writes 0x00 -> READ_STATE returning status 0x00
        kcs.write(1, Width::B1, 0x60);
        kcs.write(0, Width::B1, 0x00);
        assert_eq!(kcs.read(1, Width::B1), (1 << 6) | 1);
        assert_eq!(kcs.read(0, Width::B1), 0x00);
        assert_eq!(kcs.read(1, Width::B1), 1 << 6);
        kcs.write(0, Width::B1, 0x68);
        assert_eq!(kcs.read(1, Width::B1), 0x01); // IDLE dummy byte
        assert_eq!(kcs.read(0, Width::B1), 0x00);
        assert_eq!(kcs.read(1, Width::B1), 0x00);
    }

    #[test]
    fn dxio_get_engine_cfg_holds_smu_resp_until_dma_completes() {
        let boot = PspBootImage {
            reset_image: vec![0x90; 0x1_0000],
            reset_dst: 0x76ff_0000,
            reset_cs_base: 0x76ff_0000,
            bl2_ram_addr: 0x7700_0000,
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
        let mut zp = Zeppelin::with_config(
            vec![0xff; 0x10_0000],
            boot,
            Clock::new(),
            Box::new(std::io::sink()),
            ZeppelinConfig::default(),
        );
        // Build a 1-engine DXIO heap at RAM 0x2000 (16-byte header + 0x28-byte engine).
        let mut heap = vec![0u8; 16 + 0x28];
        heap[12] = 1; // count = 1
        heap[16] = 1; // eng_type = PCIe
        heap[18] = 4; // start_lane = 4 (core 0)
        write_ram(&mut zp.ram, 0x2000, &heap);

        // Issue DXIO LOAD_DATA (op=0x23, heap_type=3)
        {
            let mut smn = zp.host_bridge.smn.borrow_mut();
            smn.write(SMU_V9_RESP, 0);
            smn.write(SMU_V9_ARG_BASE, 0x23);
            smn.write(SMU_V9_ARG_BASE + 4, 0);
            smn.write(SMU_V9_ARG_BASE + 8, 0x2000);
            smn.write(SMU_V9_ARG_BASE + 12, (heap.len() / 4) as u32);
            smn.write(SMU_V9_ARG_BASE + 16, 0);
            smn.write(SMU_V9_ARG_BASE + 20, 3);
            smn.write(SMU_V9_MSG, 0x0f);
            assert_eq!(smn.read(SMU_V9_RESP), 0, "resp held 0 until DMA runs");
        }
        zp.tick();
        assert_eq!(
            zp.host_bridge.smn.borrow_mut().read(SMU_V9_RESP),
            SMU_RESP_OK
        );

        // Issue DXIO GET_ENGINE_CFG (op=0x14) into 0x3000
        {
            let mut smn = zp.host_bridge.smn.borrow_mut();
            smn.write(SMU_V9_RESP, 0);
            smn.write(SMU_V9_ARG_BASE, 0x14);
            smn.write(SMU_V9_ARG_BASE + 4, 0);
            smn.write(SMU_V9_ARG_BASE + 8, 0x3000);
            smn.write(SMU_V9_ARG_BASE + 12, (heap.len() / 4) as u32);
            smn.write(SMU_V9_MSG, 0x0f);
            assert_eq!(smn.read(SMU_V9_RESP), 0, "resp held 0 until DMA writes RAM");
        }
        zp.tick();
        assert_eq!(
            zp.host_bridge.smn.borrow_mut().read(SMU_V9_RESP),
            SMU_RESP_OK
        );
        assert_eq!(zp.ram.read(0x3000 + 16 + 0x24, Width::B1), 0x10);
    }

    #[test]
    fn psp_c2p_overflowing_buf_addr_fails_cleanly() {
        let boot = PspBootImage {
            reset_image: vec![0x90; 0x1_0000],
            reset_dst: 0x76ff_0000,
            reset_cs_base: 0x76ff_0000,
            bl2_ram_addr: 0x7700_0000,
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
        let mut zp = Zeppelin::with_config(
            vec![0xff; 0x10_0000],
            boot,
            Clock::new(),
            Box::new(std::io::sink()),
            ZeppelinConfig::default(),
        );
        {
            let mut smn = zp.host_bridge.smn.borrow_mut();
            smn.write(MP0_C2P_BUF_LO, 0xffff_fffe);
            smn.write(MP0_C2P_BUF_HI, 0xffff_ffff);
            smn.write(MP0_C2P_CMD, 0x05 << 16);
        }
        zp.tick();
        let cmd_reg = zp.host_bridge.smn.borrow_mut().read(MP0_C2P_CMD);
        assert_ne!(cmd_reg & MP0_C2P_READY, 0);
        assert_eq!(cmd_reg & 0xffff, 1);
    }

    #[test]
    fn naples_2p_exposes_eight_dies_df2_nodes_and_peer_rbs() {
        let boot = PspBootImage {
            efs_off: 0,
            efs_gen_word: 0,
            flash_window_base: 0,
            bios_dir_off: 0,
            bl2_ram_addr: 0x10_0000,
            bl2_bytes: vec![0; 0x100],
            reset_dst: 0x7000_0000,
            reset_image: vec![0x90; 0x1000],
            reset_cs_base: 0x7000_0000,
            apob_dst: Some(0x0020_0000),
            rom_page: 0,
            boot_slot: crate::psp_boot::PspBootSlot::Single,
            active_slot_range: None,
        };
        let mut zp = Zeppelin::with_config(
            vec![0xff; 0x10_0000],
            boot,
            Clock::new(),
            Box::new(std::io::sink()),
            ZeppelinConfig {
                cores: CoreCount::new(2).unwrap(),
                sockets: SocketCount::Two,
                dies_per_socket: 4,
                ..ZeppelinConfig::default()
            },
        );
        // All 8 DF2 nodes (00:18..1F.0) respond with Zeppelin DF F0 ID (1022:1460).
        for dev in 0x18u8..=0x1fu8 {
            let id = {
                let hit = zp.pci_device(Bdf::new(0, dev, 0), 0x00).unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(id, 0x1460_1022, "DF node dev {dev:#x}");
        }
        // F1x200 = 0x0F | (1<<5) (4 dies/socket + OtherSocketPresent), F1x204 = 8 total dies.
        let f1_200 = {
            let hit = zp.pci_device(Bdf::new(0, 0x18, 1), 0x200).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(f1_200, 0x2f);
        let f1_204 = {
            let hit = zp.pci_device(Bdf::new(0, 0x18, 1), 0x204).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(f1_204, 8);
        // Verify 00:18.0 F0x84 reaches Die 0 (bus base 0), while 00:19.0 reaches Die 1 (bus base 0x20).
        let d0_bus = {
            let hit = zp.pci_device(Bdf::new(0, 0x18, 0), 0x84).unwrap();
            hit.device.read(hit.offset, Width::B4) & 0xff
        };
        let d1_bus = {
            let hit = zp.pci_device(Bdf::new(0, 0x19, 0), 0x84).unwrap();
            hit.device.read(hit.offset, Width::B4) & 0xff
        };
        assert_eq!(d0_bus, 0x00);
        assert_eq!(d1_bus, 0x20);
        // Die 6 (Socket 1, Die 2) on bus 0xC0 exposes Host Bridge (1022:1450) + IOMMU (1022:1451).
        let hb = {
            let hit = zp.pci_device(Bdf::new(0xc0, 0, 0), 0x00).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(hb, 0x1450_1022);
        let iommu = {
            let hit = zp.pci_device(Bdf::new(0xc0, 0, 2), 0x00).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(iommu, 0x1451_1022);
    }
}
