//! AMD SP3 (EPYC 7002 Rome / Family 17h Model 31h, EPYC 7003 Milan / Family 19h Model 01h)
//! processor, Data Fabric (DF3), SMN/SMU v11/DXIO/PSP mailboxes, SPI100 flash,
//! AST2500 BMC (Super I/O + IPMI KCS), and SoC chipset model.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write;
use std::rc::Rc;

use femu_bus::{AddressMap, Clock, Device, DmaBus, DmaContext, Hit, Latch, Line, Ram, Width};
use femu_net::IntelGbE;
use femu_nvme::Nvme;
use femu_pc::cmos::Cmos;
use femu_pc::hpet::Hpet;
use femu_pc::ioapic::IoApic;
use femu_pc::pic::Pic;
use femu_pc::pit::Pit;
use femu_pc::uart::Uart;
use femu_pc::{Access, Chipset, CpuModel, CpuTopology, CpuVendor, MsrSpec};
use femu_pci::{Bdf, ConfigAddress, Identity, PciEndpoint, PcieFunction};
use femu_spi::{AmdSpi100Config, AmdSpi100Controller, NorFlash, NorFlashConfig};

use crate::apob::{self, HoleType, MemoryHole};
use crate::fabric::{
    CoreCount, DfNode, EcamAddr, HostBridge, IommuPci, IommuSlot, PciSegBus, RootBridgeSlot,
    ServerFabric, SmnNode, SocketCount, SocketTopology, decode_ecam,
};
use crate::fch::{AcpiPmTimer, Cf9Reset, FchPmioPort, FchUarts, PciIntr};
use crate::gpio::{AMD_GPIO_MMIO_LEN, AmdGpio};
use crate::iommu::AmdIommu;
use crate::phoenix::{DEFAULT_MMCONF_BASE, DEFAULT_TOM};
use crate::psp_boot::{PspBootImage, Sp3Gen};

/// EPYC 7502P (Rome / SSP, Family 17h Model 31h Stepping 0).
pub const ROME_SIGNATURE: u32 = 0x0083_0f10;
/// EPYC 7543P (Milan / GN, Family 19h Model 01h Stepping 1).
pub const MILAN_SIGNATURE: u32 = 0x00a0_0f11;

const MMCONF_BUS_BITS: u64 = 8; // 256 buses (256 MiB at 0xe000_0000)
const MMCONF_MSR_RESET: u64 = DEFAULT_MMCONF_BASE | (MMCONF_BUS_BITS << 2) | 1;
const MSR_MMIO_CONF_BASE: u32 = 0xc001_0058;

/// PSP / MP0 C2P mailbox SMN addresses (same offset under PSP BAR + 0x10570).
const MP0_FTPM_CMD: u32 = 0x0381_051c;
const MP0_C2P_CMD: u32 = 0x0381_0570;
const MP0_C2P_BUF_LO: u32 = 0x0381_0574;
const MP0_C2P_BUF_HI: u32 = 0x0381_0578;
const C2P_READY: u32 = 1 << 31;

/// SP3 SMU v11 BIOS mailbox SMN addresses (Rome & Milan, NBIO_SMU_SP3 §3.8).
const SMU_V11_MSG: u32 = 0x03b1_0530;
const SMU_V11_RESP: u32 = 0x03b1_057c;
const SMU_V11_ARG_BASE: u32 = 0x03b1_09c4;

/// SMU v11 response codes.
const SMU_RESP_OK: u32 = 1;
const SMU_RESP_UNKNOWN_CMD: u32 = 0xfe;

/// Synthetic SMU firmware versions (matching 8030V404.ROM donor headers).
const SMU_ROME_VERSION: u32 = 0x0024_4d00; // 0.36.77.0 (0.24.77.0)
const SMU_MILAN_VERSION: u32 = 0x002d_4400; // 0.45.68.0 (0.2D.68.0)

/// NBIO PSP BAR / IOAPIC SMN addresses (quadrant 0).
const NBIO_PSP_BAR_LO: u32 = 0x13b1_02e0;
const NBIO_PSP_BAR_HI: u32 = 0x13b1_02e4;
const NBIO_IOAPIC_BAR_LO: u32 = 0x13b1_02f0;
const NBIO_IOAPIC_ID_REG: u32 = 0x0280_1000;

/// Human-readable name for an SP3 SMU v11 BIOS mailbox message ID.
pub fn smu_v11_msg_name(msg: u32, generation: Sp3Gen) -> &'static str {
    known_message(msg, generation).unwrap_or("Unknown")
}

fn known_message(msg: u32, generation: Sp3Gen) -> Option<&'static str> {
    Some(match msg {
        0x01 => "TestMessage",
        0x02 => "GetSmuVersion",
        0x03 => "EnableSmuFeatures",
        0x04 => "DisableSmuFeatures",
        0x05 => "SetBiosDramAddr",
        0x06 => "SetToolsDramAddr",
        0x07 => "SetDebugDramAddr",
        0x08 => "DxioServiceRequest",
        0x09 => "ReadDpmWeight",
        0x0a => "UsbInit",
        0x0c => "DcBtc",
        0x0d => "GetBrandString",
        0x0f => "ReadBistInfo",
        0x10 => "TransferTableDram2Smu",
        0x11 if generation == Sp3Gen::Rome => "TransferLaneMap",
        0x12 => "TransferHotplugTable",
        0x13 => "UsbConfigUpdate",
        0x16 => "SetCppcTable",
        0x17 => "GetCppcInfo",
        0x18 => "EnableHotplug",
        0x1a => "SetI2cSwitchBase",
        0x1d => "SetHotplugDebugFlags",
        0x2b => "SetMaxAllCoresFreq",
        0x34 => "SetLclkDpm",
        0x37 if generation == Sp3Gen::Rome => "SetResetCpuOnSyncFlood",
        0x3c if generation == Sp3Gen::Rome => "SetHotplugTableAddr",
        0x37 if generation == Sp3Gen::Milan => "FllBtc",
        0x38 if generation == Sp3Gen::Milan => "SocDcBtc",
        0x3b if generation == Sp3Gen::Milan => "SetResetCpuOnSyncFlood",
        0x41 if generation == Sp3Gen::Milan => "EnableHsmpInterrupts",
        0x42 if generation == Sp3Gen::Milan => "SetSyncFloodToApml",
        0x43 if generation == Sp3Gen::Milan => "FddBtc",
        0x46 if generation == Sp3Gen::Milan => "SetDfIrritator",
        0x47 if generation == Sp3Gen::Milan => "SetHotplugTableAddr",
        _ => return None,
    })
}

/// Human-readable name for an SP3 DXIO service request (`SMU msg 0x08`, `arg0`).
pub fn dxio_req_name(req: u32) -> &'static str {
    match req {
        0x00 => "INIT",
        0x09 => "GET_SM_STATE",
        0x10 => "SET_LINK_SPEED",
        0x13 => "GET_VERSION",
        0x14 => "GET_ENGINE_CFG",
        0x22 => "SET_VARIABLE",
        0x23 => "LOAD_DATA",
        0x24 => "LOAD_CAPS",
        0x2b => "GET_DELI_INFO",
        0x2d => "RELOAD_SM",
        0x34 => "POST_TRAINING",
        0x3a => "SET_RUNTIME_PROP",
        0x40 => "XGMI_BER_ADAPT",
        0x53 => "INIT_ESM",
        0x307 => "SM_START",
        0x308 => "SM_RESUME",
        _ => "DXIO_REQ",
    }
}

/// Human-readable name for an SP3 PSP C2P BIOS mailbox command ID.
pub fn psp_cmd_name(cmd: u8) -> &'static str {
    match cmd {
        0x01 => "DramInfo",
        0x02 => "SmmInfo",
        0x03 => "SxInfo",
        0x04 => "RsmInfo",
        0x05 => "FtpmQuery",
        0x06 => "BootDone",
        0x08 => "ClearS3Sts",
        0x09 => "S3DataInfo",
        0x0a => "Nop",
        0x14 => "HstiQuery",
        0x1b => "LockDfReg",
        0x27 => "PspCapsQuery",
        0x36 => "GetBootPartition",
        0x50 => "ArmorEnterSmmMode",
        0x51 => "ArmorSpiTransaction",
        0x52 => "ArmorEnforceWhitelist",
        0x61 => "DisableDrtm",
        0x62 => "DrtmInfo",
        0x67 => "SendIvrsAcpiTable",
        0x6c => "SmmLock",
        _ => "Unknown",
    }
}

fn cpuid_sp3(generation: Sp3Gen, leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    let sig = match generation {
        Sp3Gen::Rome => ROME_SIGNATURE,
        Sp3Gen::Milan => MILAN_SIGNATURE,
    };
    let per_socket = topology.cores_per_socket();
    let pkg_shift = topology.package_shift();
    let apic_id = topology.apic_id;
    let local_core = topology.local_apic_id() & 0xff;
    match leaf {
        0x0 => [0x0000_0010, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
        0x1 => [
            sig,
            (apic_id << 24) | ((per_socket & 0xff) << 16) | 0x0000_0800,
            // Advertise x2APIC (bit 21) and AES-NI. AVX is hidden, and with it
            // FMA and F16C, which need the YMM state.
            0x46d8_220b | (1 << 21),
            0x178b_fbff,
        ],
        0x5 => [0x0000_0040, 0x0000_0040, 0x0000_0003, 0x0000_0011],
        0x6 => [0x0000_0004, 0, 0, 0],
        // ADX (bit 19) clear; AVX2 (bit 5) clear because AVX is hidden.
        0x7 if subleaf == 0 => [0, 0x2194_9189, 0x0040_0004, 0],
        0xb => match subleaf {
            0 => [0, 1, 0x0100, apic_id],
            1 => [pkg_shift, per_socket, 0x0201, apic_id],
            _ => [0, 0, subleaf & 0xff, apic_id],
        },
        // XSAVE components x87 and SSE only: leaf 1 hides AVX, so there is no
        // YMM component and the area ends at 0x240 (legacy + header).
        0xd => match subleaf {
            0 => [0x0000_0003, 0x0000_0240, 0x0000_0240, 0],
            1 => [0x0000_0001, 0x0000_0240, 0, 0],
            _ => [0; 4],
        },
        0x8000_0000 => [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
        // EBX[31:28] = 4 (Socket SP3)! SVM and SKINIT (ECX bits 2, 12) clear.
        0x8000_0001 => [sig, 0x4000_0000, 0x75c2_27fb, 0x2fd3_fbff],
        // Brand string
        0x8000_0002 => match generation {
            Sp3Gen::Rome => [0x2044_4d41, 0x4359_5045, 0x3537_2020, 0x2050_3230],
            Sp3Gen::Milan => [0x2044_4d41, 0x4359_5045, 0x3537_2020, 0x2050_3334],
        },
        0x8000_0003 => [0x432d_3233, 0x2065_726f, 0x636f_7250, 0x6f73_7365],
        0x8000_0004 => [0x2020_2072, 0x2020_2020, 0x2020_2020, 0x0020_2020],
        0x8000_0005 => [0xff40_ff40, 0xff40_ff40, 0x2008_0140, 0x2008_0140],
        0x8000_0006 => [0x6000_6400, 0x6400_6400, 0x0200_6140, 0x0100_9140],
        0x8000_0007 => [0, 0, 0, 0x0000_6599],
        0x8000_0008 => {
            let nc = per_socket.saturating_sub(1) & 0xff;
            let apic_id_size = if per_socket <= 1 && topology.sockets <= 1 {
                0
            } else {
                pkg_shift.min(0xf)
            };
            [
                0x0000_3030,
                0x1193_f257,
                0x0000_4000 | (apic_id_size << 12) | nc,
                0,
            ]
        }
        0x8000_000a => [0x0000_0001, 0x0000_8000, 0, 0x1ebf_9cff],
        0x8000_001b => [0x0000_0bff, 0, 0, 0],
        0x8000_001e => {
            let nodes_per_proc = u32::from(topology.dies_per_socket.saturating_sub(1)) & 0x7;
            [
                apic_id,
                local_core,
                (nodes_per_proc << 8) | u32::from(topology.node_id()),
                0,
            ]
        }
        0x8000_001f => [0, 0, 0, 0],
        _ => [0; 4],
    }
}

fn cpuid_rome(leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    cpuid_sp3(Sp3Gen::Rome, leaf, subleaf, topology)
}

fn cpuid_milan(leaf: u32, subleaf: u32, topology: CpuTopology) -> [u32; 4] {
    cpuid_sp3(Sp3Gen::Milan, leaf, subleaf, topology)
}

fn sp3_msrs() -> Vec<MsrSpec> {
    let mut msrs = vec![
        MsrSpec::rw(0x1b, 0x0000_0000_fee0_0900), // IA32_APIC_BASE (BSP + EN)
        MsrSpec::ro(0xfe, 0x0000_0000_0000_0508), // IA32_MTRRCAP
        MsrSpec::ro(0x179, 0x0000_0000_0000_0117), // MCG_CAP (23 banks, MCG_CTL_P)
        MsrSpec::rw(0x17a, 0),                    // MCG_STATUS
        MsrSpec::rw(0x17b, 0),                    // MCG_CTL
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
        // AMD Family 17h/19h MSRs (PSP/ABL leaves DRAM + MTRRs + MMCONF initialized)
        MsrSpec::rw(0xc001_0010, 0x001c_0000), // SYS_CFG
        MsrSpec::rw(0xc001_0015, 0x0000_0000_0100_0000), // HWCR (TscFreqSel)
        MsrSpec::rw(0xc001_001a, DEFAULT_TOM), // TOP_MEM
        MsrSpec::rw(0xc001_001d, 0),           // TOP_MEM2
        MsrSpec::rw(0xc001_0020, 0),           // PATCH_LOADER
        MsrSpec::rw(MSR_MMIO_CONF_BASE, MMCONF_MSR_RESET), // MMIO_CONF_BASE
        MsrSpec::rw(0xc001_0061, 0x0000_0000_0000_0070), // PSTATE_CUR_LIM
        MsrSpec::rw(0xc001_0062, 0),           // PSTATE_CTL
        MsrSpec::ro(0xc001_0063, 0),           // PSTATE_STAT
        MsrSpec::rw(0xc001_0064, 0x8000_0138_0000_087d), // PSTATE_0 (2500 MHz)
        MsrSpec::rw(0xc001_0073, 0),           // CSTATE_BASE_ADDR
        MsrSpec::rw(0xc001_0111, 0x0000_0000_0003_0000), // SMM_BASE
        MsrSpec::rw(0xc001_0112, 0),           // SMM_TSEG_BASE
        MsrSpec::rw(0xc001_0113, 0),           // SMM_TSEG_MASK
        MsrSpec::rw(0xc001_0114, 0),           // VM_CR
        MsrSpec::rw(0xc001_0115, 0),           // IGNNE
        MsrSpec::rw(0xc001_0116, 0),           // SMM_CTL
        MsrSpec::rw(0xc001_0117, 0),           // VM_HSAVE_PA
        MsrSpec::rw(0xc001_0140, 0),           // OS_VW_ID_LENGTH
        MsrSpec::rw(0xc001_1020, 0),           // LS_CFG
        MsrSpec::rw(0xc001_1021, 0),           // IC_CFG
        MsrSpec::rw(0xc001_1022, 0),           // DC_CFG
        MsrSpec::rw(0xc001_1023, 0),           // TW_CFG
        MsrSpec::rw(0xc001_1029, 0),           // DE_CFG
        MsrSpec::rw(0xc001_102a, 0),           // BU_CFG2
        MsrSpec::rw(0xc001_102b, 0),           // L2_CFG
        MsrSpec::rw(0xc001_102c, 0),           // EX_CFG
        MsrSpec::rw(0xc001_102d, 0),           // LS_CFG2
        MsrSpec::rw(0xc001_10a2, 0),           // PSP_ADDR
        // IBS
        MsrSpec::rw(0xc001_1030, 0),
        MsrSpec::rw(0xc001_1031, 0),
        MsrSpec::rw(0xc001_1032, 0),
        MsrSpec::rw(0xc001_1033, 0),
        MsrSpec::rw(0xc001_1034, 0),
        MsrSpec::rw(0xc001_1035, 0),
        MsrSpec::rw(0xc001_1036, 0),
        MsrSpec::rw(0xc001_1037, 0),
        MsrSpec::rw(0xc001_1038, 0),
        MsrSpec::rw(0xc001_1039, 0),
        MsrSpec::ro(0xc001_103a, 0x100),
        MsrSpec::rw(0xc001_103b, 0),
        MsrSpec::rw(0xc001_103c, 0),
        // Microcode patch level
        MsrSpec::ro(0x8b, 0x0830_107d),
    ];
    // Fixed-range MTRRs + 8 variable MTRR pairs.
    msrs.push(MsrSpec::rw(0x250, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.push(MsrSpec::rw(0x258, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.push(MsrSpec::rw(0x259, 0x1e1e_1e1e_1e1e_1e1e));
    msrs.extend((0x268..=0x26f).map(|index| MsrSpec::rw(index, 0x1e1e_1e1e_1e1e_1e1e)));
    msrs.extend((0x200..0x210).map(|index| MsrSpec::rw(index, 0)));
    msrs
}

fn sp3_cpu_topology(sockets: SocketCount, cores_per_socket: CoreCount) -> Vec<CpuTopology> {
    let per_socket = cores_per_socket.get();
    // Rome/Milan SP3 hardware places the socket bit at bit 6 (non-SMT, 64 cores/socket).
    let shift = (per_socket.next_power_of_two().trailing_zeros() as u8).max(6);
    SocketTopology {
        sockets,
        dies_per_socket: 1,
        rbs_per_die: 4,
        buses_per_rb: if sockets == SocketCount::Two {
            0x20
        } else {
            0x40
        },
        cores_per_die: per_socket,
        apic_socket_shift: shift,
        apic_die_shift: 0,
    }
    .cpu_topologies()
}

/// AMD EPYC 7502P (Rome / SSP) CPU model (1P).
pub fn epyc_7502p(cores: CoreCount) -> CpuModel {
    epyc_7502p_with_sockets(SocketCount::One, cores)
}

/// AMD EPYC 7502 (Rome / SSP) CPU model with `sockets` (1P or 2P).
pub fn epyc_7502p_with_sockets(sockets: SocketCount, cores_per_socket: CoreCount) -> CpuModel {
    let topology = sp3_cpu_topology(sockets, cores_per_socket);
    let cores = topology.len();
    CpuModel {
        vendor: CpuVendor::Amd,
        signature: ROME_SIGNATURE,
        cpuid: cpuid_rome,
        msrs: sp3_msrs(),
        cores,
        topology,
        tsc_mhz: 2500,
        smm_format: femu_pc::SmmFormat::Amd64,
    }
}

/// AMD EPYC 7543P (Milan / GN) CPU model (1P).
pub fn epyc_7543p(cores: CoreCount) -> CpuModel {
    epyc_7543p_with_sockets(SocketCount::One, cores)
}

/// AMD EPYC 7543 (Milan / GN) CPU model with `sockets` (1P or 2P).
pub fn epyc_7543p_with_sockets(sockets: SocketCount, cores_per_socket: CoreCount) -> CpuModel {
    let topology = sp3_cpu_topology(sockets, cores_per_socket);
    let cores = topology.len();
    CpuModel {
        vendor: CpuVendor::Amd,
        signature: MILAN_SIGNATURE,
        cpuid: cpuid_milan,
        msrs: sp3_msrs(),
        cores,
        topology,
        tsc_mhz: 2800,
        smm_format: femu_pc::SmmFormat::Amd64,
    }
}

/// SP3 SMN register fabric with SMU v11, DXIO, and PSP C2P mailbox models + structured logging.
pub struct Sp3Smn {
    generation: Sp3Gen,
    regs: BTreeMap<u32, u32>,
    flash: NorFlash,
    pub psp_cmd: u32,
    pub psp_buf_lo: u32,
    pub psp_buf_hi: u32,
    pub pending_psp_cmd: Option<(u8, u64)>,
    pub smu_resp: u32,
    assumptions: crate::Assumptions,
    /// DXIO state machine tracking (`SET_VARIABLE` flags & current SM state).
    dxio_ret_after_map: bool,
    dxio_ret_after_conf: bool,
    dxio_sm_state: u32,
    pending_nbio_ioapic_id: Option<u32>,
    cores: usize,
    thread_enable: u32,
    pending_released_cores: u32,
    trace_events: Vec<String>,
}

impl Sp3Smn {
    pub fn new(generation: Sp3Gen, flash: NorFlash, cores: usize) -> Self {
        let mut regs = BTreeMap::new();
        // MP0_C2PMSG_37 / PSP feature flags: normal boot (not recovery).
        regs.insert(0x0381_0594, 0);
        // Milan fuse words (0 = all IOMS / NBIO units present, nothing harvested).
        regs.insert(0x0005_d148, 0);
        regs.insert(0x0005_d14c, 0);
        // Rome/Milan CCD present fuse (0x5d228[29:22] = CCD0 present) & CCD down (0x5d22c = 0).
        regs.insert(0x0005_d228, 1 << 22);
        regs.insert(0x0005_d22c, 0);
        // Per-CCD core-disable fuse (Rome 0x3008_1a38, Milan 0x3008_1d98): bit i = 1 means core i disabled.
        let core_en_mask = (1u32 << cores.clamp(1, 8)) - 1;
        regs.insert(0x3008_1a38, (!core_en_mask) & 0xff);
        regs.insert(0x3008_1d98, (!core_en_mask) & 0xff);
        // Default NBIO bridge interrupt routing.
        regs.insert(0x13b1_00b8 + 16 * 4, (8 << 3) | 1);
        regs.insert(0x1430_0040 + 16 * 4, 0x0000_0023);
        // DF0 CfgAddressMap[0..3] SMN alias (0x0001_c0a0..0x0001_c0ac), read via D0F0xC4/C8.
        regs.insert(0x0001_c0a0, 0x3f00_01b3); // bus 0x00..0x3f -> IOMS 0x1b
        regs.insert(0x0001_c0a4, 0x7f40_0183); // bus 0x40..0x7f -> IOMS 0x18
        regs.insert(0x0001_c0a8, 0xbf80_0193); // bus 0x80..0xbf -> IOMS 0x19
        regs.insert(0x0001_c0ac, 0xffc0_01a3); // bus 0xc0..0xff -> IOMS 0x1a
        Self {
            generation,
            regs,
            flash,
            psp_cmd: C2P_READY,
            psp_buf_lo: 0,
            psp_buf_hi: 0,
            pending_psp_cmd: None,
            smu_resp: SMU_RESP_OK,
            assumptions: Default::default(),
            dxio_ret_after_map: false,
            dxio_ret_after_conf: false,
            dxio_sm_state: 0x0d, // DONE
            pending_nbio_ioapic_id: None,
            cores,
            thread_enable: 1,
            pending_released_cores: 0,
            trace_events: Vec::new(),
        }
    }

    pub fn set_peer_socket(&mut self) {
        self.thread_enable = 0;
    }

    pub fn take_released_cores(&mut self) -> u64 {
        u64::from(std::mem::take(&mut self.pending_released_cores))
    }

    pub fn push_trace(&mut self, event: String) {
        self.trace_events.push(event);
    }

    pub fn take_trace_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.trace_events)
    }

    pub fn psp_bar(&self) -> Option<u64> {
        let lo = self.regs.get(&NBIO_PSP_BAR_LO).copied().unwrap_or(0);
        if lo & 1 == 0 {
            return None;
        }
        let hi = self.regs.get(&NBIO_PSP_BAR_HI).copied().unwrap_or(0);
        let base = (u64::from(hi) << 32) | u64::from(lo & !0x000f_ffff);
        (base != 0).then_some(base)
    }

    pub fn ioapic_bar(&self) -> Option<u64> {
        self.ioapic_bar_for_rb(0)
    }

    pub fn ioapic_bar_for_rb(&self, rb: u8) -> Option<u64> {
        let reg = NBIO_IOAPIC_BAR_LO + u32::from(rb) * 0x10_0000;
        let lo = self.regs.get(&reg).copied().unwrap_or(0);
        if lo & 1 == 0 {
            return None;
        }
        let base = u64::from(lo & !0xff);
        (base != 0).then_some(base)
    }

    pub fn take_pending_nbio_ioapic_id(&mut self) -> Option<u32> {
        self.pending_nbio_ioapic_id.take()
    }

    pub fn complete_psp_cmd(&mut self, status: u16) {
        self.pending_psp_cmd = None;
        self.psp_cmd = C2P_READY | u32::from(status);
    }

    fn smu_args(&self) -> [u32; 6] {
        std::array::from_fn(|i| {
            self.regs
                .get(&(SMU_V11_ARG_BASE + (i as u32) * 4))
                .copied()
                .unwrap_or(0)
        })
    }

    fn set_smu_arg(&mut self, index: u32, value: u32) {
        self.regs.insert(SMU_V11_ARG_BASE + index * 4, value);
    }

    fn handle_smu_v11(&mut self, msg: u32) {
        let prev_resp = self.smu_resp;
        let args = self.smu_args();
        let max_id = match self.generation {
            Sp3Gen::Rome => 0x3e,
            Sp3Gen::Milan => 0x4a,
        };
        let (resp, out0, extra) = if msg >= max_id {
            (SMU_RESP_UNKNOWN_CMD, args[0], String::new())
        } else {
            match msg {
                0x01 => {
                    let next = args[0].wrapping_add(1);
                    self.set_smu_arg(0, next);
                    (SMU_RESP_OK, next, String::new())
                }
                0x02 => {
                    let ver = match self.generation {
                        Sp3Gen::Rome => SMU_ROME_VERSION,
                        Sp3Gen::Milan => SMU_MILAN_VERSION,
                    };
                    self.set_smu_arg(0, ver);
                    (SMU_RESP_OK, ver, String::new())
                }
                0x08 => {
                    // DXIO Service Request (SP3 Rome/Milan):
                    //   arg0 = DXIO opcode; return arg0 = 3 (DXIO result::OK).
                    const DXIO_OK: u32 = 3;
                    let req = args[0];
                    let rname = dxio_req_name(req);
                    let mut detail = format!(" dxio={req:#04x}({rname})");
                    match req {
                        0x13 => {
                            // GET_VERSION: arg2 = major, arg3 = minor
                            self.set_smu_arg(0, DXIO_OK);
                            self.set_smu_arg(1, 0);
                            self.set_smu_arg(2, 0x001e);
                            self.set_smu_arg(3, 0x0413);
                        }
                        0x22 => {
                            // SET_VARIABLE: arg1 = var, arg2 = value
                            match args[1] {
                                0x0e => self.dxio_ret_after_map = args[2] != 0,
                                0x0f => self.dxio_ret_after_conf = args[2] != 0,
                                _ => {}
                            }
                            self.set_smu_arg(0, DXIO_OK);
                        }
                        0x2b => {
                            // Rome and Milan request a per-descriptor DELI dump.
                            // We acknowledge it but do not populate the DMA buffer.
                            detail.push_str(&format!(
                                " descriptor={} dwords={} (assumed success)",
                                args[4], args[3]
                            ));
                            self.set_smu_arg(0, DXIO_OK);
                        }
                        0x307 => {
                            // SM_START
                            self.dxio_sm_state = if self.dxio_ret_after_map {
                                0x0f // MAPPED
                            } else if self.dxio_ret_after_conf {
                                0x05 // CONFIGURED
                            } else {
                                0x0d // DONE
                            };
                            self.set_smu_arg(0, DXIO_OK);
                        }
                        0x308 => {
                            // SM_RESUME
                            self.dxio_sm_state = match self.dxio_sm_state {
                                0x0f if self.dxio_ret_after_conf => 0x05, // CONFIGURED
                                _ => 0x0d,                                // DONE
                            };
                            self.set_smu_arg(0, DXIO_OK);
                        }
                        0x09 => {
                            // GET_SM_STATE: arg0=OK(3), arg1=reply::SM(2), arg2=state
                            let st = self.dxio_sm_state;
                            self.set_smu_arg(0, DXIO_OK);
                            self.set_smu_arg(1, 2);
                            self.set_smu_arg(2, st);
                            detail.push_str(&format!(" state={st:#04x}"));
                        }
                        _ => {
                            self.set_smu_arg(0, DXIO_OK);
                        }
                    }
                    (SMU_RESP_OK, DXIO_OK, detail)
                }
                0x0d => {
                    // GetBrandString: arg0 = dword index 0..11 of the 48-byte brand string.
                    let brand: &[u8; 48] = match self.generation {
                        Sp3Gen::Rome => b"AMD EPYC 7502P 32-Core Processor                ",
                        Sp3Gen::Milan => b"AMD EPYC 7543P 32-Core Processor                ",
                    };
                    let idx = (args[0] as usize).min(11);
                    let word = u32::from_le_bytes(brand[idx * 4..idx * 4 + 4].try_into().unwrap());
                    self.set_smu_arg(0, word);
                    (SMU_RESP_OK, word, String::new())
                }
                0x0f => {
                    // ReadBistInfo: 0 = BIST passed.
                    self.set_smu_arg(0, 0);
                    (SMU_RESP_OK, 0, String::new())
                }
                _ if known_message(msg, self.generation).is_none() => {
                    (SMU_RESP_UNKNOWN_CMD, args[0], String::new())
                }
                _ => {
                    self.assumptions.record("SMU_V11", msg);
                    (SMU_RESP_OK, args[0], " (assumed success)".into())
                }
            }
        };
        self.smu_resp = resp;
        let warn = if prev_resp != 0 {
            " [warn: resp not cleared]"
        } else {
            ""
        };
        let name = smu_v11_msg_name(msg, self.generation);
        self.trace_events.push(format!(
            "SMU(v11) msg={msg:#04x}({name}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}] => resp={resp:#x} arg0={out0:#x}{extra}{warn}",
            args[0], args[1], args[2], args[3], args[4], args[5]
        ));
    }

    pub fn read(&mut self, addr: u32) -> u32 {
        let aligned = addr & !3;
        // 64 MiB SMN SPI ROM window (0x4400_0000..0x4800_0000) backed by shared NorFlash.
        if (0x4400_0000..0x4800_0000).contains(&aligned) {
            let len = self.flash.len();
            if len > 0 {
                let off = ((aligned - 0x4400_0000) as usize) % len;
                let mut buf = [0xffu8; 4];
                self.flash.read_raw(off as u32, &mut buf);
                return u32::from_le_bytes(buf);
            }
            return 0xffff_ffff;
        }
        match aligned {
            MP0_C2P_CMD => self.psp_cmd,
            MP0_C2P_BUF_LO => self.psp_buf_lo,
            MP0_C2P_BUF_HI => self.psp_buf_hi,
            SMU_V11_RESP => self.smu_resp,
            0x3008_1018 => self.thread_enable,
            _ => self.regs.get(&aligned).copied().unwrap_or(0),
        }
    }

    pub fn write(&mut self, addr: u32, value: u32) {
        let aligned = addr & !3;
        match aligned {
            MP0_FTPM_CMD => {
                if value != 0 {
                    self.trace_events
                        .push(format!("PSP fTPM/TEE cmd={value:#x}"));
                }
                self.regs.insert(aligned, 0);
            }
            MP0_C2P_CMD => {
                let cmd = ((value >> 16) & 0xff) as u8;
                let buf = u64::from(self.psp_buf_lo) | (u64::from(self.psp_buf_hi) << 32);
                if cmd != 0 {
                    self.pending_psp_cmd = Some((cmd, buf));
                    self.psp_cmd = value & !C2P_READY;
                } else {
                    self.psp_cmd = C2P_READY;
                }
            }
            MP0_C2P_BUF_LO => self.psp_buf_lo = value,
            MP0_C2P_BUF_HI => self.psp_buf_hi = value,
            SMU_V11_MSG => {
                self.regs.insert(aligned, value);
                self.handle_smu_v11(value);
            }
            SMU_V11_RESP => self.smu_resp = value,
            0x3008_1018 => {
                let present_mask =
                    1u64.wrapping_shl(self.cores.min(32) as u32).wrapping_sub(1) as u32;
                let enabled = value & present_mask;
                let newly_enabled = enabled & !self.thread_enable;
                self.thread_enable |= enabled;
                if newly_enabled != 0 {
                    self.pending_released_cores |= newly_enabled;
                    self.trace_events.push(format!(
                        "SMN THREAD_ENABLE <= {enabled:#x} (released={newly_enabled:#x})"
                    ));
                }
            }
            NBIO_IOAPIC_ID_REG => {
                self.pending_nbio_ioapic_id = Some(value);
                self.regs.insert(aligned, value);
            }
            // FCH SATA AHCI EM_CTL (0x0310_1020 + c*0x10_0000): bit 8 (CTL_TM) self-clears
            // once the SGPIO message is transmitted.
            0x0310_1020 | 0x0320_1020 | 0x0330_1020 | 0x0340_1020 => {
                self.regs.insert(aligned, value & !(1 << 8));
            }
            // IOHC SMI status registers across the 4 NBIO quadrants (W1C).
            0x13b1_0120 | 0x13c1_0120 | 0x13d1_0120 | 0x13e1_0120 | 0x13b2_0020 | 0x13c2_0020
            | 0x13d2_0020 | 0x13e2_0020 => {
                let cur = self.regs.get(&aligned).copied().unwrap_or(0);
                self.regs.insert(aligned, cur & !value);
            }
            // IOHC NBIO command/status handshake (0x13{b,c,d,e}2_0004):
            // AmdNbioPcieSspDxe writes command/0 and polls bit 31 (ready/done).
            0x13b2_0004 | 0x13c2_0004 | 0x13d2_0004 | 0x13e2_0004 => {
                self.regs.insert(aligned, (value & !(1 << 30)) | (1 << 31));
            }
            _ => {
                self.regs.insert(aligned, value);
            }
        }
    }
}

impl SmnNode for Sp3Smn {
    fn read(&mut self, addr: u32) -> u32 {
        Sp3Smn::read(self, addr)
    }

    fn write(&mut self, addr: u32, value: u32) {
        Sp3Smn::write(self, addr, value);
    }

    fn psp_bar(&self) -> Option<(u64, u64)> {
        Sp3Smn::psp_bar(self).map(|base| (base, 0x10_0000))
    }

    fn nbio_ioapic_bar(&self, rb: u8) -> Option<u64> {
        self.ioapic_bar_for_rb(rb)
    }

    fn nbio_ioapic_id(&self, rb: u8) -> Option<u32> {
        let id_reg = 0x0280_1000u32 + u32::from(rb) * 0x10_0000;
        self.regs.get(&id_reg).copied().filter(|&v| v != 0)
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

/// Per-socket DF3 PCI node (`00:18.0..7` for Socket 0, `00:19.0..7` for Socket 1)
/// with broadcast F0..F7 config space and F4 FICAA (`0x5c`) / FICAD (`0x98`).
pub struct Df3Node {
    funcs: [PcieFunction; 8],
    indirect: Df3Indirect,
}

impl Df3Node {
    pub fn new(generation: Sp3Gen, socket: u8, sockets: SocketCount) -> Self {
        let df_base_id: u16 = match generation {
            Sp3Gen::Rome => 0x1490,
            Sp3Gen::Milan => 0x1650,
        };
        let mut funcs: [PcieFunction; 8] = std::array::from_fn(|f| {
            let hdr = if f == 0 { 0x80 } else { 0x00 };
            let mut func =
                PcieFunction::new(Identity::amd(df_base_id + f as u16, 0x00, 0x06_00_00, hdr));
            for i in 0..6 {
                func.header.set_unused_bar(i);
            }
            func
        });

        let total_sockets = sockets.get();
        let total_rbs = 4 * total_sockets;
        let per_rb: u32 = 256 / u32::from(total_rbs);
        let cfg_map = |dst: u32, base: u32, limit: u32| {
            3 | ((dst & 0x3ff) << 4) | ((base & 0xff) << 16) | ((limit & 0xff) << 24)
        };
        // IOMS order matches 1P/2P SP3: primary FCH is IOMS 3 (0x1B) on bus 0x00.
        let ioms_order: [u8; 4] = [0x1b, 0x18, 0x19, 0x1a];

        funcs[0].write(0x040, Width::B4, 0x0000_0025); // FabricBlockInstanceCount
        let mut k = 0u32;
        for s in 0..total_sockets {
            for &inst in &ioms_order {
                let base = k * per_rb;
                let limit = base + per_rb - 1;
                let fid = (u32::from(s) << 5) | u32::from(inst);
                funcs[0].write(
                    0x0a0 + u64::from(k) * 4,
                    Width::B4,
                    u64::from(cfg_map(fid, base, limit)),
                );
                k += 1;
            }
        }
        funcs[0].write(0x104, Width::B4, 0x8000_0001); // DRAM hole at 2 GiB
        funcs[0].write(0x110, Width::B4, 0x0000_0003); // DRAM base 0
        funcs[0].write(0x114, Width::B4, 0x0007_f000); // DRAM limit 2 GiB
        funcs[0].write(0x200, Width::B4, 0x0000_8000); // MMIO base 0x8000_0000
        funcs[0].write(0x204, Width::B4, 0x0000_dfff); // MMIO limit 0xdfff_ffff
        funcs[0].write(0x208, Width::B4, (0x1b << 4) | 0x3); // -> IOMS 0x1b

        // DF3 F1: F1x200[27]=OtherSocketPresent, F1x200[11:8]=NodeId, F1x200[7:0]=DiePresent bitmask;
        // F1x204[23:16]=total root bridges, F1x204[7:0]=total dies.
        let die_present_mask = (1u32 << total_sockets) - 1;
        let f1_200 =
            (u32::from(total_sockets > 1) << 27) | (u32::from(socket) << 8) | die_present_mask;
        let f1_204 = (u32::from(total_rbs) << 16) | u32::from(total_sockets);
        funcs[1].write(0x200, Width::B4, u64::from(f1_200));
        funcs[1].write(0x204, Width::B4, u64::from(f1_204));

        Self {
            funcs,
            indirect: Df3Indirect::new(socket, sockets),
        }
    }
}

impl DfNode for Df3Node {
    fn read_func(&mut self, func: u8, offset: u64, width: Width) -> u64 {
        if func == 4 && ((0x5c..0x60).contains(&offset) || (0x98..0x9c).contains(&offset)) {
            return match offset & !3 {
                0x5c => (u64::from(self.indirect.ficaa) >> ((offset & 3) * 8)) & width.mask(),
                0x98 => self.indirect.read_ficad(offset, width),
                _ => 0,
            };
        }
        self.funcs[usize::from(func)].read(offset, width)
    }

    fn write_func(&mut self, func: u8, offset: u64, width: Width, value: u64) {
        if func == 4 && ((0x5c..0x60).contains(&offset) || (0x98..0x9c).contains(&offset)) {
            match offset & !3 {
                0x5c => {
                    let shift = (offset & 3) * 8;
                    let mask = (width.mask() as u32) << shift;
                    self.indirect.ficaa =
                        (self.indirect.ficaa & !mask) | (((value as u32) << shift) & mask);
                }
                0x98 => self.indirect.write_ficad(offset, width, value),
                _ => {}
            }
            return;
        }
        self.funcs[usize::from(func)].write(offset, width, value);
    }

    fn func_name(&self, func: u8, offset: u64) -> Option<String> {
        if func == 4 {
            match offset & !3 {
                0x5c => return Some("df3_ficaa".into()),
                0x98 => {
                    let (inst, f, reg) = self.indirect.target();
                    return Some(format!("df3_ficad[inst={inst:#x},f{f},r={reg:#x}]"));
                }
                _ => {}
            }
        }
        self.funcs[usize::from(func)].name(offset)
    }

    fn route_cfg(&mut self, seg: u16, bus: u8) -> Option<Option<(u16, u8)>> {
        if seg != 0 {
            return Some(None);
        }
        for i in 0..8u64 {
            let val = self.funcs[0].read(0x0a0 + i * 4, Width::B4) as u32;
            if (val & 3) != 3 {
                continue;
            }
            let base = ((val >> 16) & 0xff) as u8;
            let limit = ((val >> 24) & 0xff) as u8;
            if bus >= base && bus <= limit {
                let dst = ((val >> 4) & 0x3ff) as u16;
                return Some(Some((dst, base)));
            }
        }
        Some(None)
    }

    fn route_mmio(&mut self, addr: u64) -> Option<Option<u16>> {
        for i in 0..16u64 {
            let ctrl = self.funcs[0].read(0x208 + i * 16, Width::B4) as u32;
            if (ctrl & 3) == 0 {
                continue;
            }
            let ext = self.funcs[0].read(0x20c + i * 16, Width::B4) as u32;
            let base = (self.funcs[0].read(0x200 + i * 16, Width::B4) << 16)
                | (u64::from(ext & 0xff) << 48);
            let limit = (self.funcs[0].read(0x204 + i * 16, Width::B4) << 16)
                | 0xffff
                | (u64::from((ext >> 16) & 0xff) << 48);
            if addr >= base && addr <= limit {
                let dst = ((ctrl >> 4) & 0x3ff) as u16;
                return Some(Some(dst));
            }
        }
        Some(None)
    }
}

/// Per-instance DF3 indirect register store (`00:18/19.4` FICAA `0x5c` / FICAD `0x98`).
struct Df3Indirect {
    /// `(instance_id, func, aligned_reg) -> value`
    regs: BTreeMap<(u8, u8, u16), u32>,
    /// Current FICAA register value.
    ficaa: u32,
}

impl Df3Indirect {
    fn new(socket: u8, sockets: SocketCount) -> Self {
        let mut regs = BTreeMap::new();
        let total_sockets = sockets.get();
        let total_rbs = 4 * total_sockets;
        let per_rb: u32 = 256 / u32::from(total_rbs);
        let ioms_order: [u8; 4] = [0x1b, 0x18, 0x19, 0x1a];

        // This socket's 4 IOMS bus bases at F0x84[7:0]:
        for (rb_idx, &inst) in ioms_order.iter().enumerate() {
            let global_rb = u32::from(socket) * 4 + rb_idx as u32;
            regs.insert((inst, 0, 0x084), global_rb * per_rb);
        }
        // CCM0 (inst 0x10) F0xA0..BC CfgAddressMap[0..total_rbs]:
        let cfg_map = |dst: u32, base: u32, limit: u32| {
            3 | ((dst & 0x3ff) << 4) | ((base & 0xff) << 16) | ((limit & 0xff) << 24)
        };
        let mut k = 0u32;
        for s in 0..total_sockets {
            for &inst in &ioms_order {
                let base = k * per_rb;
                let limit = base + per_rb - 1;
                let fid = (u32::from(s) << 5) | u32::from(inst);
                regs.insert((0x10, 0, 0x0a0 + (k as u16) * 4), cfg_map(fid, base, limit));
                k += 1;
            }
        }
        // DRAM hole control (inst 0x1e, F0x104): DramHoleValid=1, DramHoleBase=0x80 (2 GiB)
        regs.insert((0x1e, 0, 0x104), 0x8000_0001);
        // DRAM base/limit 0 (inst 0x1e, F0x110/0x114): 0..2 GiB
        regs.insert((0x1e, 0, 0x110), 0x0000_0003);
        regs.insert((0x1e, 0, 0x114), 0x0007_f000);
        Self { regs, ficaa: 0 }
    }

    fn target(&self) -> (u8, u8, u16) {
        let inst = ((self.ficaa >> 16) & 0xff) as u8;
        let func = ((self.ficaa >> 11) & 0x7) as u8;
        let reg = (self.ficaa & 0x7fc) as u16;
        (inst, func, reg)
    }

    fn read_ficad(&self, offset: u64, width: Width) -> u64 {
        let key = self.target();
        let val = self.regs.get(&key).copied().unwrap_or(0);
        let shift = (offset & 3) * 8;
        (u64::from(val) >> shift) & width.mask()
    }

    fn write_ficad(&mut self, offset: u64, width: Width, value: u64) {
        let key = self.target();
        let shift = (offset & 3) * 8;
        let mask = (width.mask() as u32) << shift;
        let shifted = ((value as u32) << shift) & mask;
        let cur = if width == Width::B4 {
            0
        } else {
            self.regs.get(&key).copied().unwrap_or(0)
        };
        self.regs.insert(key, (cur & !mask) | shifted);
    }
}

/// FCH ACPI MMIO (`0xfed8_0000`, 8 KiB) with SMI status/control and PM registers.
struct FchAcpiMmio {
    bytes: [u8; 0x2000],
    clock: Clock,
}

impl FchAcpiMmio {
    fn new(clock: Clock) -> Self {
        let mut bytes = [0u8; 0x2000];
        // PMx04 = 0x02 (ACPI MMIO enabled)
        bytes[0x304] = 0x02;
        // CMOS/RTC MMIO alias (0xfed8_070d = RTC Reg D): VRT = 1 (battery valid)
        bytes[0x70d] = 0x80;
        Self { bytes, clock }
    }

    /// Sets `SmiStatus2` (`0xfed8_0288`) bit 11 (`CmdPort`) when port `0xb2` is written.
    fn set_sw_smi_status(&mut self) {
        self.bytes[0x289] |= 1 << 3; // bit 11 of 32-bit word at 0x288
    }
}

impl Device for FchAcpiMmio {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        // ACPI PM timer at 0xfed8_0808 (3.579545 MHz)
        if offset == 0x808 {
            let ticks = (self.clock.now().saturating_mul(3_579_545)) / 1_000_000_000;
            return (ticks & 0x00ff_ffff) & width.mask();
        }
        // SMIx94 SmiPointer: bit 0 = SCI, bits 1..=5 = SmiStatus0..4 non-zero.
        if offset == 0x294 {
            let mut ptr = 0u16;
            for k in 0..5usize {
                let base = 0x280 + k * 4;
                if self.bytes[base..base + 4].iter().any(|&b| b != 0) {
                    ptr |= 1 << (1 + k);
                }
            }
            return u64::from(ptr) & width.mask();
        }
        let mut val = 0u64;
        for i in 0..width.bytes() as usize {
            let idx = offset as usize + i;
            if idx < self.bytes.len() {
                val |= u64::from(self.bytes[idx]) << (i * 8);
            }
        }
        val
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        for i in 0..width.bytes() as usize {
            let idx = offset as usize + i;
            if idx < self.bytes.len() {
                let b = ((value >> (i * 8)) & 0xff) as u8;
                // FCH SMI EventStatus (SMIx00), SmiSciStatus (SMIx10), and SmiStatus0..4 (0x280..0x294) are W1C.
                // EventEnable (SMIx04), SciTrig (SMIx08), SciLevel (SMIx0C), and SmiSciEn (SMIx14) are R/W.
                if (0x200..0x204).contains(&idx)
                    || (0x210..0x214).contains(&idx)
                    || (0x280..0x294).contains(&idx)
                {
                    self.bytes[idx] &= !b;
                } else {
                    self.bytes[idx] = b;
                }
            }
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("fch_mmio[{offset:#06x}]"))
    }
}

/// APM SW SMI port (`0xb2` cmd, `0xb3` data).
#[derive(Default)]
struct ApmPort {
    cmd: u8,
    data: u8,
    smi_pending: bool,
}

impl Device for ApmPort {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        match offset {
            0 => u64::from(self.cmd),
            _ => u64::from(self.data),
        }
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        match offset {
            0 => {
                self.cmd = value as u8;
                if width == Width::B2 {
                    self.data = (value >> 8) as u8;
                }
                self.smi_pending = true;
            }
            _ => self.data = value as u8,
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        if offset == 0 {
            Some("apm_cnt".into())
        } else {
            Some("apm_sts".into())
        }
    }
}

/// POST code port (`0x80`) that logs 4-byte or 1-byte POST codes.
#[derive(Default)]
struct PostPort {
    last: u32,
    trace_events: Vec<String>,
}

impl Device for PostPort {
    fn read(&mut self, _offset: u64, width: Width) -> u64 {
        u64::from(self.last) & width.mask()
    }

    fn write(&mut self, _offset: u64, _width: Width, value: u64) {
        let v = value as u32;
        if v != self.last {
            self.last = v;
            self.trace_events.push(format!("POST {v:#010x}"));
        }
    }

    fn name(&self, _offset: u64) -> Option<String> {
        Some("post_80".into())
    }
}

/// Banked ROM2 / Linear ROM3 read-only MMIO window backed by [`NorFlash`].
struct FlashWindow {
    flash: NorFlash,
}

impl Device for FlashWindow {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut buf = [0xffu8; 8];
        let n = width.bytes() as usize;
        self.flash.read_raw(offset as u32, &mut buf[..n]);
        u64::from_le_bytes(buf) & width.mask()
    }

    fn write(&mut self, _offset: u64, _width: Width, _value: u64) {}

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("flash[{offset:#010x}]"))
    }
}

/// Configuration for [`Sp3`].
#[derive(Debug, Clone)]
pub struct Sp3Config {
    pub generation: Sp3Gen,
    pub sockets: SocketCount,
    pub cores: CoreCount,
    pub nvme_bridge: Bdf,
    pub nic_bridge: Bdf,
    pub spi_write_protected: bool,
    pub spi_protected_ranges: Vec<(String, std::ops::Range<u32>)>,
}

impl Sp3Config {
    pub fn s8030(generation: Sp3Gen, cores: CoreCount) -> Self {
        Self {
            generation,
            sockets: SocketCount::One,
            cores,
            nvme_bridge: Bdf::new(0, 0x03, 2),
            nic_bridge: Bdf::new(0, 0x03, 5), // S8030 LAN1 (Intel i210)
            spi_write_protected: false,
            spi_protected_ranges: Vec::new(),
        }
    }
}

/// AMD SP3 (Rome / Milan) SoC + Tyan S8030 chipset.
pub struct Sp3 {
    pub generation: Sp3Gen,
    pub ram: Ram,
    dma_bus: DmaBus,
    pub spi: AmdSpi100Controller,
    flash_win: FlashWindow,
    pub boot: PspBootImage,
    pub fabric: ServerFabric<Sp3Smn, Df3Node>,
    pub pci_functions: BTreeMap<Bdf, PcieFunction>,
    pci_address: ConfigAddress,
    mmconf_base: u64,
    mmconf_bus_bits: u8,
    mmconf_len: u64,
    mmconf_enabled: bool,
    pub pic: Pic,
    pub pit: Pit,
    pub cmos: Cmos,
    pub ioapic: IoApic,
    isa_irqs: [Line; 16],
    pub com1: Uart,
    pub uarts: FchUarts,
    pub gpio: AmdGpio,
    pci_intr: PciIntr,
    post: PostPort,
    pmio: FchPmioPort,
    abcfg: Latch<8>,
    pm1: Latch<8>,
    pm_tmr: AcpiPmTimer,
    hpet: Hpet,
    apm_port: ApmPort,
    port61: Latch<1>,
    cf9: Cf9Reset,
    fch_mmio: FchAcpiMmio,
    pub mmio: AddressMap,
    pub io: AddressMap,
    pub extra_events: Rc<RefCell<Vec<String>>>,
    nvme_bridge: Bdf,
    pub nvme: Option<Nvme>,
    nic_bridge: Bdf,
    pub nic: Option<IntelGbE>,
    nic_irq: Line,
    boot_partition: u8,
    rom_armor_active: bool,
    extra_trace: Vec<String>,
}

impl Sp3 {
    pub fn new(
        flash_bytes: Vec<u8>,
        boot: PspBootImage,
        clock: Clock,
        console: Box<dyn Write>,
        config: Sp3Config,
    ) -> Self {
        let cores = config.cores.get();
        let mut ram = Ram::new(DEFAULT_TOM as usize);

        // 1. Copy reset image (0x62) into DRAM at reset_dst.
        write_ram(&mut ram, boot.reset_dst, &boot.reset_image);
        // 2. Copy $BL2 directory table immediately after the reset image.
        write_ram(&mut ram, boot.bl2_ram_addr, &boot.bl2_bytes);
        // 3. Populate synthetic APOB at entry 0x61 destination.
        if let Some(apob_dst) = boot.apob_dst {
            let holes = [MemoryHole {
                base: DEFAULT_TOM,
                size: 0x1_0000_0000 - DEFAULT_TOM,
                kind: HoleType::Mmio,
            }];
            let apob_bytes = apob::build_sp3_apob_with_sockets(
                config.generation,
                DEFAULT_TOM,
                &holes,
                cores,
                config.sockets.get(),
            );
            write_ram(&mut ram, apob_dst, &apob_bytes);
        }

        // Shared SPI NOR flash chip (W25Q256JV for 32 MiB, W25Q128JV for 16 MiB).
        let flash_cfg = if flash_bytes.len() > 16 * 1024 * 1024 {
            NorFlashConfig::w25q256jv()
        } else {
            NorFlashConfig::w25q128jv()
        };
        let flash = NorFlash::from_bytes(flash_bytes, flash_cfg);
        if flash.len() > 16 * 1024 * 1024 {
            // On SP3 with 32 MiB flash, PSP enables 4-byte addressing before x86 reset.
            flash.set_four_byte_mode(true);
        }
        let boot_partition = boot.rom_page;
        let mut spi_cfg = AmdSpi100Config::sp3(boot_partition);
        spi_cfg.initial_rom_page = boot.rom_page;
        spi_cfg.write_protected = config.spi_write_protected;
        spi_cfg.protected_ranges = config.spi_protected_ranges;
        let spi = AmdSpi100Controller::new(spi_cfg, flash.clone(), clock.clone());
        let flash_win = FlashWindow {
            flash: flash.clone(),
        };

        let sockets = config.sockets;
        let total_rbs = 4 * sockets.get();
        let per_rb: u8 = (256u16 / u16::from(total_rbs)) as u8;
        let mut fabric = ServerFabric::new();
        for s in 0..sockets.get() {
            let mut smn_inner = Sp3Smn::new(config.generation, flash.clone(), cores);
            if s > 0 {
                smn_inner.set_peer_socket();
            }
            let smn = Rc::new(RefCell::new(smn_inner));
            let df = Df3Node::new(config.generation, s, sockets);
            let node_idx = fabric.add_node(s, 0, usize::from(s) * cores, Rc::clone(&smn), df);
            const IOMS_ORDER: [u16; 4] = [0x1b, 0x18, 0x19, 0x1a];
            for rb in 0..4u8 {
                let bus = (s * 4 + rb).wrapping_mul(per_rb);
                let ioms = IOMS_ORDER[usize::from(rb)];
                // NBIO/IOHC SMN bank ordinal is `ioms - 0x18` (IOMS 0x1B -> bank 3, 0x18 -> 0, ...).
                let bank = (ioms - 0x18) as u8;
                let smn_base = 0x13f0_0000 + u32::from(bank) * 0x10_0000;
                let fabric_id = (u16::from(s) << 5) | ioms;
                fabric.add_root_bridge_routed(
                    PciSegBus::new(0, bus),
                    fabric_id,
                    RootBridgeSlot {
                        node: node_idx,
                        rb_on_node: bank,
                        host_bridge: HostBridge::new(0x1480, Rc::clone(&smn), bank),
                        iommu: Some(IommuSlot {
                            pci: IommuPci::new(0x1481, Rc::clone(&smn), smn_base, 0x8_0000),
                            iommu: AmdIommu::default(),
                        }),
                        ioapic: IoApic::with_8bit_id(),
                        ioapic_dev_id: (u16::from(bus) << 8) | 0x0001,
                    },
                );
            }
        }

        let irq_lines: [Line; 16] = std::array::from_fn(|_| Line::new());
        let pit = Pit::new(clock.clone(), irq_lines[0].clone());
        let isa_irqs = irq_lines.clone();
        let pic = Pic::new(irq_lines);
        let ioapic = IoApic::with_8bit_id();
        let cmos = Cmos::default();
        // AST2500 SUART1 (COM1 at 0x3f8) is the primary S8030 serial console!
        let com1 = Uart::new(console).with_interrupt(isa_irqs[4].clone());
        let uarts = FchUarts::new_with(|n| {
            if n <= 1 {
                Box::new(std::io::stderr())
            } else {
                Box::new(std::io::sink())
            }
        });

        let mut pci_functions = BTreeMap::new();
        let mut add_fn = |bdf: Bdf, id: Identity| {
            let mut func = PcieFunction::new(id);
            if id.header_type & 0x7f == 1 {
                func.header.configure_type1_bridge();
                func.configure_pcie_root_port(0x58, 0x0010_0044, 0x2044, 0x0040);
            } else {
                for i in 0..6 {
                    func.header.set_unused_bar(i);
                }
            }
            pci_functions.insert(bdf, func);
        };

        // Dummy host bridges and internal GPP bridges on each NBIO quadrant across all sockets.
        for global_rb in 0..total_rbs {
            let bus = global_rb.wrapping_mul(per_rb);
            add_fn(
                Bdf::new(bus, 0x01, 0),
                Identity::amd(0x1482, 0x00, 0x06_00_00, 0x80),
            );
            add_fn(
                Bdf::new(bus, 0x03, 0),
                Identity::amd(0x1482, 0x00, 0x06_00_00, 0x80),
            );
            add_fn(
                Bdf::new(bus, 0x08, 0),
                Identity::amd(0x1482, 0x00, 0x06_00_00, 0x80),
            );
            add_fn(
                Bdf::new(bus, 0x08, 1),
                Identity::amd(0x1484, 0x00, 0x06_04_00, 0x01),
            );
        }
        // S8030 PCIe GPP Root Ports on bus 0 (NVMe, AST2500 VGA, i210 LAN1/LAN2).
        add_fn(
            config.nvme_bridge,
            Identity::amd(0x1483, 0x00, 0x06_04_00, 0x01),
        );
        add_fn(
            config.nic_bridge,
            Identity::amd(0x1483, 0x00, 0x06_04_00, 0x01),
        );
        add_fn(
            Bdf::new(0, 0x03, 1),
            Identity::amd(0x1483, 0x00, 0x06_04_00, 0x01),
        );
        add_fn(
            Bdf::new(0, 0x03, 6),
            Identity::amd(0x1483, 0x00, 0x06_04_00, 0x01),
        );

        // FCH Huashan SMBus (00:14.0) & LPC Bridge (00:14.3).
        add_fn(
            Bdf::new(0, 0x14, 0),
            Identity::amd(0x790b, 0x51, 0x0c_05_00, 0x80),
        );
        add_fn(
            Bdf::new(0, 0x14, 3),
            Identity::amd(0x790e, 0x51, 0x06_01_00, 0x80),
        );
        drop(add_fn);

        if let Some(lpc) = pci_functions.get_mut(&Bdf::new(0, 0x14, 3)) {
            // LPC SPI BAR at 0xa0 = 0xfec1_0002 (SpiRomEnable)
            lpc.write(0xa0, Width::B4, 0xfec1_0002);
            // ROM3 64-bit base at 0xa8/0xac = 0x0000_00fd_0000_0000
            lpc.write(0xa8, Width::B4, 0x0000_0000);
            lpc.write(0xac, Width::B4, 0x0000_00fd);
            // ROM Range 2 at 0x6c = 0xffff_ff00 (0xff00_0000..0xffff_ffff)
            lpc.write(0x6c, Width::B4, 0xffff_ff00);
        }

        Self {
            generation: config.generation,
            ram,
            dma_bus: DmaBus::default(),
            spi,
            flash_win,
            boot,
            fabric,
            pci_functions,
            pci_address: ConfigAddress::default(),
            mmconf_base: DEFAULT_MMCONF_BASE,
            mmconf_bus_bits: MMCONF_BUS_BITS as u8,
            mmconf_len: 1 << (MMCONF_BUS_BITS + 20),
            mmconf_enabled: true,
            pic,
            pit,
            cmos,
            ioapic,
            isa_irqs,
            com1,
            uarts,
            gpio: AmdGpio::new(256),
            pci_intr: PciIntr::default(),
            post: PostPort::default(),
            pmio: FchPmioPort::with_sp3_defaults(),
            abcfg: Latch::default(),
            pm1: Latch::default(),
            pm_tmr: AcpiPmTimer::legacy(clock.clone()),
            hpet: Hpet::new(clock.clone()),
            apm_port: ApmPort::default(),
            port61: Latch::default(),
            cf9: Cf9Reset::default(),
            fch_mmio: FchAcpiMmio::new(clock),
            mmio: AddressMap::new(),
            io: AddressMap::new(),
            extra_events: Rc::new(RefCell::new(Vec::new())),
            nvme_bridge: config.nvme_bridge,
            nvme: None,
            nic_bridge: config.nic_bridge,
            nic: None,
            nic_irq: Line::new(),
            boot_partition,
            rom_armor_active: false,
            extra_trace: Vec::new(),
        }
    }

    pub fn attach_nvme(&mut self, disk: Vec<u8>) {
        self.nvme = Some(Nvme::new(disk));
    }

    pub fn attach_nic(&mut self, nic: IntelGbE) {
        self.nic = Some(nic.with_irq_line(self.nic_irq.clone()));
    }

    pub fn nvme_disk_bytes(&self) -> Option<Vec<u8>> {
        self.nvme.as_ref().map(|n| n.disk_bytes())
    }

    pub fn reset_pending(&self) -> bool {
        self.cf9.triggered
    }

    pub fn take_reset(&mut self) -> bool {
        std::mem::take(&mut self.cf9.triggered)
    }

    pub fn flash_bytes(&self) -> Vec<u8> {
        let flash = self.spi.flash();
        let mut out = vec![0xffu8; flash.len()];
        flash.read_raw(0, &mut out);
        out
    }

    fn nvme_bus(&mut self) -> Option<u8> {
        let rp = self.pci_functions.get_mut(&self.nvme_bridge)?;
        let sec = rp.read(0x19, Width::B1) as u8;
        (sec != 0).then_some(sec)
    }

    fn nic_bus(&mut self) -> Option<u8> {
        let rp = self.pci_functions.get_mut(&self.nic_bridge)?;
        let sec = rp.read(0x19, Width::B1) as u8;
        (sec != 0).then_some(sec)
    }

    /// Computes the linear flash offset for ROM2 (`0xff00_0000..4G`, banked via `SPIx5C`)
    /// or ROM3 (`0x0000_00fd_0000_0000..`, linear 64 MiB).
    fn flash_offset(&self, addr: u64) -> Option<u64> {
        let len = self.spi.flash().len() as u64;
        if len == 0 {
            return None;
        }
        if (0xff00_0000..0x1_0000_0000).contains(&addr) {
            let offset_in_16m = addr - 0xff00_0000;
            if len <= 16 * 1024 * 1024 {
                let from_top = 0x1_0000_0000 - addr;
                return (from_top <= len).then_some(len - from_top);
            }
            let bank = u64::from(self.spi.rom_page()) * (16 * 1024 * 1024);
            let abs = bank + offset_in_16m;
            if abs < len {
                return Some(abs);
            }
            return Some(offset_in_16m % len);
        }
        if (0x0000_00fd_0000_0000..0x0000_00fd_0400_0000).contains(&addr) {
            return Some((addr - 0x0000_00fd_0000_0000) % len);
        }
        None
    }

    fn pci_device(&mut self, bdf: Bdf, offset: u64) -> Option<Hit<'_>> {
        self.pci_device_seg(0, bdf, offset)
    }

    fn pci_device_seg(&mut self, seg: u16, bdf: Bdf, offset: u64) -> Option<Hit<'_>> {
        let ecam = EcamAddr {
            segment: seg,
            bus: bdf.bus,
            dev: bdf.device,
            func: bdf.function,
            reg: offset as u16,
        };
        if self.fabric.has_pci(ecam) {
            return self.fabric.pci_hit(ecam);
        }
        if seg != 0 {
            return None;
        }
        if bdf.bus != 0 && bdf.device == 0 && bdf.function == 0 {
            if self.nvme_bus() == Some(bdf.bus) {
                let nvme = self.nvme.as_mut()?;
                return Some(Hit::new(&mut nvme.pci, offset, "nvme_pci"));
            }
            if self.nic_bus() == Some(bdf.bus) {
                let nic = self.nic.as_mut()?;
                return Some(Hit::new(nic.config_mut(), offset, "nic_pci"));
            }
        }
        let func = self.pci_functions.get_mut(&bdf)?;
        Some(Hit::new(func, offset, "pci"))
    }

    fn process_psp_cmd(&mut self) {
        for idx in 0..self.fabric.nodes.len() {
            self.process_psp_cmd_for_node(idx);
        }
    }

    fn process_psp_cmd_for_node(&mut self, node_idx: usize) {
        const MBOX_PSP_INVALID_PARAMETER: u32 = 1;
        let pending = self.fabric.nodes[node_idx].smn.borrow().pending_psp_cmd;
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
        } else if node_idx != 0 && (0x50..=0x58).contains(&cmd) {
            // Only the master socket's PSP owns SPI flash / ROM Armor.
            MBOX_PSP_INVALID_PARAMETER
        } else {
            0
        };
        let detail = if status != 0 {
            "bad_buf".into()
        } else {
            match cmd {
                0x02 => {
                    // MBOX_BIOS_CMD_SMM_INFO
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

                0x14 => {
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, 0);
                    }
                    "hsti=0".into()
                }
                0x27 => {
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, 1);
                    }
                    "caps=0x1".into()
                }
                0x36 => {
                    let part = u32::from(self.boot_partition);
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, u64::from(part));
                    }
                    format!("partition={part}")
                }
                0x50 => {
                    // MBOX_BIOS_CMD_ARMOR_ENTER_SMM_MODE: lock direct host SPI100 writes!
                    self.rom_armor_active = true;
                    self.spi.set_write_protected(true);
                    let flash_size = self.spi.flash().len() as u32;
                    if valid_buf && buf + 12 <= ram_len {
                        self.ram.write(buf + 8, Width::B4, u64::from(flash_size));
                    }
                    format!("flash_size={flash_size:#x} spi_locked=true")
                }
                0x51 => {
                    // MBOX_BIOS_CMD_ARMOR_SPI_TRANSACTION: requires prior 0x50 enable
                    // and validated command/RAM/flash bounds.
                    if !self.rom_armor_active
                        || !valid_buf
                        || total_size < 28
                        || buf.checked_add(28).is_none_or(|e| e > ram_len)
                    {
                        status = MBOX_PSP_INVALID_PARAMETER;
                        "bad_armor_buf".into()
                    } else {
                        let tx = self.ram.read(buf + 8, Width::B4) as u32;
                        let ptr = self.ram.read(buf + 12, Width::B8);
                        let off = self.ram.read(buf + 20, Width::B4) as u32;
                        let len = self.ram.read(buf + 24, Width::B4) as usize;
                        let flash = self.spi.flash();
                        let flash_len = flash.len();
                        let flash_ok = (off as usize)
                            .checked_add(len)
                            .is_some_and(|e| e <= flash_len);
                        let ram_ok = ptr.checked_add(len as u64).is_some_and(|e| e <= ram_len);
                        let op = match tx {
                            1 if flash_ok && ram_ok => {
                                let mut tmp = vec![0xffu8; len];
                                flash.read_raw(off, &mut tmp);
                                for (i, &b) in tmp.iter().enumerate() {
                                    self.ram.write(ptr + i as u64, Width::B1, u64::from(b));
                                }
                                "READ"
                            }
                            2 if flash_ok && ram_ok => {
                                let mut tmp = vec![0u8; len];
                                for (i, slot) in tmp.iter_mut().enumerate() {
                                    *slot = self.ram.read(ptr + i as u64, Width::B1) as u8;
                                }
                                flash.program_raw(off, &tmp);
                                "WRITE"
                            }
                            3 if flash_ok && matches!(len, 4096 | 65536) => {
                                flash.erase_raw(off, len);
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
                _ => {
                    self.fabric.nodes[node_idx]
                        .smn
                        .borrow_mut()
                        .assumptions
                        .record("SP3_PSP", cmd.into());
                    "(assumed success)".into()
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
        let mut smn = self.fabric.nodes[node_idx].smn.borrow_mut();
        smn.push_trace(event);
        smn.complete_psp_cmd(status as u16);
    }
}

impl Chipset for Sp3 {
    fn memory(&mut self, address: u64, _access: Access) -> Option<Hit<'_>> {
        // Low DRAM (0..DEFAULT_TOM)
        if address < DEFAULT_TOM {
            return Some(Hit::new(&mut self.ram, address, "ram").quiet());
        }
        // ECAM / MMCONF (segment-aware)
        if self.mmconf_enabled
            && let Some(ecam) = decode_ecam(address, self.mmconf_base, self.mmconf_bus_bits)
        {
            return self.pci_device_seg(
                ecam.segment,
                Bdf::new(ecam.bus, ecam.dev, ecam.func),
                u64::from(ecam.reg),
            );
        }
        // ROM2 (banked via SPIx5C) / ROM3 (linear 64 MiB)
        if let Some(off) = self.flash_offset(address) {
            return Some(Hit::new(&mut self.flash_win, off, "flash").quiet());
        }
        // SPI100 MMIO (0xfec1_0000..0xfec1_1000)
        if (0xfec1_0000..0xfec1_1000).contains(&address) {
            return Some(Hit::new(&mut self.spi, address - 0xfec1_0000, "amd_spi100"));
        }
        // FCH IOAPIC (0xfec0_0000)
        if (0xfec0_0000..0xfec0_1000).contains(&address) {
            return Some(Hit::new(&mut self.ioapic, address - 0xfec0_0000, "ioapic"));
        }
        // Fabric MMIO across all sockets (PSP BARs, IOMMUs, NBIO IOAPICs, secondary FCHs)
        if self.fabric.has_mmio(address) {
            return self.fabric.mmio_hit(address);
        }
        // HPET (0xfed0_0000)
        if (0xfed0_0000..0xfed0_0400).contains(&address) {
            return Some(Hit::new(&mut self.hpet, address - 0xfed0_0000, "hpet").quiet());
        }
        // FCH GPIO (0xfed8_1500..0xfed8_1900)
        if (0xfed8_1500..0xfed8_1500 + AMD_GPIO_MMIO_LEN).contains(&address) {
            return Some(Hit::new(&mut self.gpio, address - 0xfed8_1500, "amd_gpio"));
        }
        // FCH ACPI PM Timer MMIO alias (0xfed8_0808): quiet so delay loops don't bloat traces.
        if (0xfed8_0808..0xfed8_080c).contains(&address) {
            return Some(Hit::new(&mut self.fch_mmio, address - 0xfed8_0000, "fch_pm_tmr").quiet());
        }
        // FCH ACPI MMIO (0xfed8_0000..0xfed8_2000)
        if (0xfed8_0000..0xfed8_2000).contains(&address) {
            return Some(Hit::new(
                &mut self.fch_mmio,
                address - 0xfed8_0000,
                "fch_mmio",
            ));
        }
        // FCH UARTs (0xfedc_0020 / 0xfedc_9000..0xfedc_f000)
        if FchUarts::decodes(address)
            && let Some((dev, off)) = self.uarts.memory(address)
        {
            return Some(Hit::new(dev, off, "fch_uart"));
        }
        // NVMe BAR0
        if let Some(nvme) = self.nvme.as_mut()
            && let Some(base) = nvme.bar0()
            && (base..base + 0x4000).contains(&address)
        {
            return Some(Hit::new(nvme, address - base, "nvme_mmio"));
        }
        // Intel GbE NIC MMIO BAR0/BAR1
        if let Some(nic) = self.nic.as_mut() {
            let hit = nic
                .mmio_windows()
                .into_iter()
                .find(|&(_, base, len)| address >= base && address < base.saturating_add(len));
            if let Some((bar, base, _)) = hit
                && let Some(dev) = nic.bar_device_for(bar)
            {
                return Some(Hit::new(dev, address - base, "nic_mmio"));
            }
        }
        let (dev, off, name) = self.mmio.lookup(address)?;
        Some(Hit::new(dev, off, name.to_owned()))
    }

    fn port(&mut self, port: u16, _width: Width) -> Option<Hit<'_>> {
        match port {
            0x20..=0x21 => Some(Hit::new(
                &mut self.pic.master,
                u64::from(port - 0x20),
                "pic0",
            )),
            0xa0..=0xa1 => Some(Hit::new(
                &mut self.pic.slave,
                u64::from(port - 0xa0),
                "pic1",
            )),
            0x40..=0x43 => Some(Hit::new(&mut self.pit, u64::from(port - 0x40), "pit")),
            0x61 => Some(Hit::new(&mut self.port61, 0, "port61")),
            0x70..=0x73 => Some(Hit::new(&mut self.cmos, u64::from(port - 0x70), "cmos")),
            0x80..=0x83 => Some(Hit::new(&mut self.post, u64::from(port - 0x80), "post")),
            0xb2..=0xb3 => Some(Hit::new(&mut self.apm_port, u64::from(port - 0xb2), "apm")),
            0x3f8..=0x3ff => Some(Hit::new(&mut self.com1, u64::from(port - 0x3f8), "com1")),
            0x800..=0x807 => Some(Hit::new(&mut self.pm1, u64::from(port - 0x800), "pm1")),
            0x808..=0x80b => {
                Some(Hit::new(&mut self.pm_tmr, u64::from(port - 0x808), "pm_tmr").quiet())
            }
            0xc00..=0xc01 => Some(Hit::new(
                &mut self.pci_intr,
                u64::from(port - 0xc00),
                "pci_intr",
            )),
            0xcd6..=0xcd7 => Some(Hit::new(
                &mut self.pmio,
                u64::from(port - 0xcd6),
                "fch_pmio",
            )),
            0xcd8..=0xcdf => Some(Hit::new(
                &mut self.abcfg,
                u64::from(port - 0xcd8),
                "fch_abcfg",
            )),
            0xcf8 => Some(Hit::new(&mut self.pci_address, 0, "pci_addr")),
            0xcf9 => Some(Hit::new(&mut self.cf9, 0, "cf9")),
            0xcfc..=0xcff => {
                let (bdf, reg) = self.pci_address.target(port)?;
                self.pci_device(bdf, reg)
            }
            _ => {
                if self.uarts.decodes_port(port)
                    && let Some((dev, off)) = self.uarts.port(port)
                {
                    return Some(Hit::new(dev, off, "fch_uart"));
                }
                let (dev, off, name) = self.io.lookup(u64::from(port))?;
                Some(Hit::new(dev, off, name.to_owned()))
            }
        }
    }

    fn peek(&mut self, address: u64, access: Access, out: &mut [u8]) -> usize {
        if address < DEFAULT_TOM {
            let start = address as usize;
            let avail = self.ram.len().saturating_sub(start);
            let n = out.len().min(avail);
            for (i, slot) in out[..n].iter_mut().enumerate() {
                *slot = self.ram.read(address + i as u64, Width::B1) as u8;
            }
            return n;
        }
        if let Some(off) = self.flash_offset(address) {
            let flash = self.spi.flash();
            let avail = flash.len().saturating_sub(off as usize);
            let n = out.len().min(avail);
            flash.read_raw(off as u32, &mut out[..n]);
            return n;
        }
        let _ = access;
        0
    }

    fn msr_written(&mut self, msr: u32, value: u64) {
        if msr == MSR_MMIO_CONF_BASE {
            self.mmconf_enabled = (value & 1) != 0;
            let bits = ((value >> 2) & 0xf).min(12) as u8;
            self.mmconf_bus_bits = if bits == 0 { 8 } else { bits };
            self.mmconf_len = 1u64 << (u32::from(self.mmconf_bus_bits) + 20);
            self.mmconf_base = value & 0x0000_ffff_fff0_0000;
            self.extra_trace.push(format!(
                "MSR MMIO_CONF_BASE <= {value:#x} (en={} base={:#x} len={:#x})",
                self.mmconf_enabled, self.mmconf_base, self.mmconf_len
            ));
        }
    }

    fn next_event_ns(&self) -> Option<u64> {
        self.hpet.next_event_ns()
    }

    fn tick(&mut self) {
        self.pit.tick();
        self.hpet.tick(&mut self.ioapic);
        self.spi.tick();
        self.process_psp_cmd();
        self.fabric.tick_iommus(&mut self.ram);

        for node_idx in 0..self.fabric.nodes.len() {
            if let Some(id) = self.fabric.nodes[node_idx]
                .smn
                .borrow_mut()
                .take_pending_nbio_ioapic_id()
            {
                for slot in self.fabric.rbs.values_mut() {
                    if slot.node == node_idx && slot.rb_on_node == 0 {
                        slot.ioapic.set_id(id);
                    }
                }
            }
        }

        // Tick NVMe and NIC with DMA access to RAM.
        if let Some(nvme) = self.nvme.as_mut() {
            let mut ctx = DmaContext::new(&mut self.ram, &mut self.dma_bus, true);
            PciEndpoint::tick(nvme, &mut ctx);
        }
        if let Some(nic) = self.nic.as_mut() {
            let mut ctx = DmaContext::new(&mut self.ram, &mut self.dma_bus, true);
            PciEndpoint::tick(nic, &mut ctx);
        }

        self.pci_intr
            .deliver_uarts(&self.uarts, &mut self.ioapic, &self.isa_irqs);
        // Legacy COM1 IRQ4 -> FCH IOAPIC pin 4 (non-destructive level check so PIC still sees ISA lines).
        self.ioapic.set_level(4, self.isa_irqs[4].level());
        // NIC INTx (programmed on line 11) -> FCH IOAPIC pin 11 and PIC IRQ11.
        let nic_level = self.nic_irq.level();
        self.isa_irqs[11].set(nic_level);
        self.ioapic.set_level(11, nic_level);
    }

    fn report_gaps(&self, audit: &mut femu_pc::Audit) {
        for node in &self.fabric.nodes {
            node.smn.borrow().assumptions.report(audit);
        }
    }

    fn drain_released_cores(&mut self, out: &mut Vec<usize>) {
        self.fabric.drain_released_cores(out);
    }

    fn take_trace_events(&mut self) -> Vec<String> {
        let mut events = std::mem::take(&mut self.extra_trace);
        for node in &self.fabric.nodes {
            events.extend(node.smn.borrow_mut().take_trace_events());
        }
        events.extend(self.spi.take_trace_events());
        events.append(&mut self.post.trace_events);
        events.extend(self.extra_events.borrow_mut().drain(..));
        events
    }

    fn interrupt_pending(&mut self) -> bool {
        let (fabric, ram) = (&self.fabric, &mut self.ram);
        let fch = self
            .ioapic
            .highest_pending_vector_with(|rte| fabric.resolve_fch_ioapic_vector(ram, rte))
            .is_some();
        self.pic.pending() || fch || self.fabric.interrupt_pending(&mut self.ram)
    }

    fn acknowledge_interrupt(&mut self) -> u8 {
        let (fabric, ram) = (&self.fabric, &mut self.ram);
        self.ioapic
            .acknowledge_with(|rte| fabric.resolve_fch_ioapic_vector(ram, rte))
            .or_else(|| self.fabric.acknowledge_interrupt(&mut self.ram))
            .unwrap_or_else(|| self.pic.acknowledge())
    }

    fn eoi(&mut self, vector: u8) {
        let (fabric, ram) = (&self.fabric, &mut self.ram);
        self.ioapic
            .eoi_with(vector, |rte| fabric.resolve_fch_ioapic_vector(ram, rte));
        self.fabric.eoi(vector, &mut self.ram);
    }

    fn take_smi(&mut self) -> bool {
        if std::mem::take(&mut self.apm_port.smi_pending) {
            self.fch_mmio.set_sw_smi_status();
            true
        } else {
            false
        }
    }
}

fn write_ram(ram: &mut Ram, addr: u64, bytes: &[u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        ram.write(addr + i as u64, Width::B1, u64::from(b));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use femu_net::{IntelGbEConfig, LinkMode, MacFamily, PxeConfig, PxeWire};
    use femu_pci::CMD_MEM_ENABLE;

    fn dummy_boot(rom_page: u8) -> PspBootImage {
        PspBootImage {
            reset_image: vec![0x90; 0x1_0000],
            reset_dst: 0x75ff_0000,
            reset_cs_base: 0x75ff_0000,
            bl2_ram_addr: 0x7600_0000,
            bl2_bytes: vec![0; 0x100],
            apob_dst: Some(0x3000_0000),
            boot_slot: crate::psp_boot::PspBootSlot::Single,
            bios_dir_off: 0,
            rom_page,
            efs_off: 0x2_0000,
            flash_window_base: 0,
            efs_gen_word: 0,
            active_slot_range: None,
        }
    }

    fn mem_read(sp3: &mut Sp3, addr: u64, width: Width) -> u64 {
        let hit = sp3.memory(addr, Access::default()).unwrap();
        let off = hit.offset;
        hit.device.read(off, width)
    }

    fn mem_write(sp3: &mut Sp3, addr: u64, width: Width, val: u64) {
        let hit = sp3.memory(addr, Access::default()).unwrap();
        let off = hit.offset;
        hit.device.write(off, width, val);
    }

    #[test]
    fn spi100_ab_bank_switching_slot_bounds_and_lockdown() {
        let mut flash = vec![0xffu8; 32 * 1024 * 1024];
        // Tag lower 16 MiB bank (slot A) and upper 16 MiB bank (slot B).
        flash[0x0000_0000..0x0000_0004].copy_from_slice(&0xaaaa_1111u32.to_le_bytes());
        flash[0x0100_0000..0x0100_0004].copy_from_slice(&0xbbbb_2222u32.to_le_bytes());

        let mut cfg = Sp3Config::s8030(Sp3Gen::Rome, CoreCount::ONE);
        cfg.spi_protected_ranges
            .push(("slot-A".into(), 0x0000_0000..0x0100_0000));
        let mut sp3 = Sp3::new(
            flash,
            dummy_boot(0),
            Clock::new(),
            Box::new(std::io::sink()),
            cfg,
        );

        // ROM2 (0xff00_0000) reads bank 0 when SPIx5C = 0, bank 1 when SPIx5C = 1.
        assert_eq!(mem_read(&mut sp3, 0xff00_0000, Width::B4), 0xaaaa_1111);

        mem_write(&mut sp3, 0xfec1_005c, Width::B1, 1);
        assert_eq!(mem_read(&mut sp3, 0xff00_0000, Width::B4), 0xbbbb_2222);

        // ROM3 (0xfd_0000_0000) linearly reads both banks regardless of SPIx5C.
        assert_eq!(
            mem_read(&mut sp3, 0x0000_00fd_0000_0000, Width::B4),
            0xaaaa_1111
        );
        assert_eq!(
            mem_read(&mut sp3, 0x0000_00fd_0100_0000, Width::B4),
            0xbbbb_2222
        );

        // Helper to issue an SPI100 command via MMIO 0xfec1_0000.
        let spi_cmd = |sp3: &mut Sp3, op: u8, tx: &[u8], rx_len: u8| {
            for (i, &b) in tx.iter().enumerate() {
                mem_write(sp3, 0xfec1_0080 + i as u64, Width::B1, u64::from(b));
            }
            mem_write(sp3, 0xfec1_0045, Width::B1, u64::from(op));
            mem_write(sp3, 0xfec1_0048, Width::B1, tx.len() as u64);
            mem_write(sp3, 0xfec1_004b, Width::B1, u64::from(rx_len));
            mem_write(sp3, 0xfec1_0047, Width::B1, 0x80);
            sp3.tick();
        };

        // 1. Attempt 4B erase of protected Slot A (0x0000_1000) -> blocked + violation!
        spi_cmd(&mut sp3, 0x06, &[], 0); // WREN
        spi_cmd(&mut sp3, 0x21, &[0x00, 0x00, 0x10, 0x00], 0); // SE_4K_4B
        assert_eq!(sp3.spi.stats().illegal_accesses, 1);
        assert_eq!(sp3.spi.stats().erases_4k, 0);
        assert!(!sp3.spi.take_violations().is_empty());

        // 2. Program into unprotected Slot B (0x0100_1000) -> succeeds!
        spi_cmd(&mut sp3, 0x06, &[], 0); // WREN
        spi_cmd(
            &mut sp3,
            0x12,
            &[0x01, 0x00, 0x10, 0x00, 0xde, 0xad, 0xbe, 0xef],
            0,
        );
        assert_eq!(sp3.spi.stats().programs, 1);
        assert_eq!(
            mem_read(&mut sp3, 0x0000_00fd_0100_1000, Width::B4),
            0xefbe_adde
        );

        // 3. Restrict opcode 0x21 via SPI_RESTRICTED_CMD0 (0xfec1_0004) -> blocked!
        mem_write(&mut sp3, 0xfec1_0004, Width::B1, 0x21);
        spi_cmd(&mut sp3, 0x06, &[], 0);
        spi_cmd(&mut sp3, 0x21, &[0x01, 0x00, 0x10, 0x00], 0);
        assert_eq!(sp3.spi.stats().illegal_accesses, 2);
        assert_eq!(sp3.spi.stats().erases_4k, 0);

        // 4. PSP ArmorEnterSmmMode (0x50) locks SPI100 for direct host writes.
        sp3.ram.write(0x1000, Width::B4, 16);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_BUF_LO, 0x1000);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_BUF_HI, 0);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_CMD, 0x50 << 16);
        sp3.tick();
        assert!(sp3.spi.is_write_protected());
        let events = sp3.take_trace_events();
        assert!(events.iter().any(|e| e.contains("ArmorEnterSmmMode")));
        assert!(events.iter().any(|e| e.contains("BLOCKED (restricted)")));
    }

    #[test]
    fn sp3_smu_dxio_psp_mailboxes_and_nic_enumeration() {
        let flash = vec![0xffu8; 16 * 1024 * 1024];
        let mut sp3 = Sp3::new(
            flash,
            dummy_boot(0),
            Clock::new(),
            Box::new(std::io::sink()),
            Sp3Config::s8030(Sp3Gen::Milan, CoreCount::ONE),
        );
        let pxe = PxeWire::new(PxeConfig::new("bootx64.efi", vec![0x55; 64]));
        let gbe_cfg = IntelGbEConfig::new(MacFamily::Discrete82574L)
            .with_link(LinkMode::Speed1000Full)
            .with_bar0_base(0xc000_0000);
        sp3.attach_nic(IntelGbE::new(gbe_cfg, Box::new(pxe)));

        // Configure secondary bus 1 on NIC root port 00:03.5 and verify 82574L enumerates at 01:00.0.
        sp3.pci_functions
            .get_mut(&Bdf::new(0, 0x03, 5))
            .unwrap()
            .write(0x19, Width::B1, 1);
        let vid_did = mem_read(&mut sp3, DEFAULT_MMCONF_BASE + (1 << 20), Width::B4);
        assert_eq!(vid_did & 0xffff, 0x8086);
        // Enable MEM on NIC and read STATUS register at BAR0 + 0x08.
        mem_write(
            &mut sp3,
            DEFAULT_MMCONF_BASE + (1 << 20) + 0x04,
            Width::B2,
            u64::from(CMD_MEM_ENABLE),
        );
        let status = mem_read(&mut sp3, 0xc000_0008, Width::B4);
        assert_ne!(status, 0xffff_ffff);

        // Exercise SMU v11 GetSmuVersion + DXIO SM_START -> MAPPED -> DONE.
        {
            let mut smn = sp3.fabric.nodes[0].smn.borrow_mut();
            smn.write(SMU_V11_RESP, 0);
            smn.write(SMU_V11_MSG, 0x00);
            assert_eq!(smn.read(SMU_V11_RESP), SMU_RESP_UNKNOWN_CMD);
            smn.write(SMU_V11_RESP, 0);
            smn.write(SMU_V11_MSG, 0x02);
            assert_eq!(smn.read(SMU_V11_ARG_BASE), SMU_MILAN_VERSION);

            smn.write(SMU_V11_RESP, 0);
            smn.write(SMU_V11_ARG_BASE, 0x22); // SET_VARIABLE
            smn.write(SMU_V11_ARG_BASE + 4, 0x0e); // RET_AFTER_MAP
            smn.write(SMU_V11_ARG_BASE + 8, 1);
            smn.write(SMU_V11_MSG, 0x08);

            smn.write(SMU_V11_RESP, 0);
            smn.write(SMU_V11_ARG_BASE, 0x307); // SM_START
            smn.write(SMU_V11_MSG, 0x08);

            smn.write(SMU_V11_RESP, 0);
            smn.write(SMU_V11_ARG_BASE, 0x09); // GET_SM_STATE
            smn.write(SMU_V11_MSG, 0x08);
            assert_eq!(smn.read(SMU_V11_ARG_BASE + 8), 0x0f); // MAPPED

            smn.write(SMU_V11_RESP, 0);
            smn.write(SMU_V11_ARG_BASE, 0x2b);
            smn.write(SMU_V11_ARG_BASE + 12, 0x1b);
            smn.write(SMU_V11_ARG_BASE + 16, 0x10);
            smn.write(SMU_V11_MSG, 0x08);
        }
        let events = sp3.take_trace_events();
        assert!(events.iter().any(|e| {
            e.contains("dxio=0x2b(GET_DELI_INFO) descriptor=16 dwords=27 (assumed success)")
        }));
        assert!(events.iter().any(|e| e.contains("GetSmuVersion")));
        assert!(
            events
                .iter()
                .any(|e| e.contains("dxio=0x09(GET_SM_STATE) state=0x0f"))
        );
    }

    #[test]
    fn sp3_smi_w1c_pointer_nic_irq_and_armor_bounds() {
        let flash = vec![0xffu8; 16 * 1024 * 1024];
        let mut sp3 = Sp3::new(
            flash,
            dummy_boot(1),
            Clock::new(),
            Box::new(std::io::sink()),
            Sp3Config::s8030(Sp3Gen::Rome, CoreCount::ONE),
        );

        // 1. FCH SMI EventEnable (0x204) is R/W, while SmiStatus0..4 (0x280..0x294) are W1C
        //    and summarized by SmiPointer (0x294).
        mem_write(&mut sp3, 0xfed8_0204, Width::B4, 0x1234_5678);
        assert_eq!(mem_read(&mut sp3, 0xfed8_0204, Width::B4), 0x1234_5678);
        sp3.fch_mmio.set_sw_smi_status();
        assert_ne!(mem_read(&mut sp3, 0xfed8_0294, Width::B2) & (1 << 3), 0);
        mem_write(&mut sp3, 0xfed8_0288, Width::B4, 1 << 11);
        assert_eq!(mem_read(&mut sp3, 0xfed8_0294, Width::B2) & (1 << 3), 0);

        // 2. NIC IRQ line routes through tick() to IOAPIC pin 11.
        //    Unmask IOAPIC pin 11 with level-triggered vector 0x4b.
        mem_write(&mut sp3, 0xfec0_0000, Width::B4, 0x10 + 11 * 2);
        mem_write(&mut sp3, 0xfec0_0010, Width::B4, 0x0000_804b);
        sp3.nic_irq.set(true);
        sp3.tick();
        assert!(sp3.interrupt_pending());
        assert_eq!(sp3.acknowledge_interrupt(), 0x4b);
        sp3.nic_irq.set(false);
        sp3.tick();
        sp3.eoi(0x4b);

        // 3. PSP Armor 0x51 rejects calls before 0x50, and rejects bad erase sizes after 0x50.
        sp3.ram.write(0x2000, Width::B4, 28); // total_size
        sp3.ram.write(0x2008, Width::B4, 3); // ERASE
        sp3.ram.write(0x200c, Width::B8, 0x3000); // ptr
        sp3.ram.write(0x2014, Width::B4, 0); // off
        sp3.ram.write(0x2018, Width::B4, 4096); // len
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_BUF_LO, 0x2000);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_BUF_HI, 0);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_CMD, 0x51 << 16);
        sp3.tick();
        assert_eq!(sp3.ram.read(0x2004, Width::B4) as u32, 1);

        // Enable ROM Armor (0x50), then send an invalid erase size (123 bytes).
        sp3.ram.write(0x1000, Width::B4, 16);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_BUF_LO, 0x1000);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_CMD, 0x50 << 16);
        sp3.tick();
        assert_eq!(sp3.ram.read(0x1004, Width::B4) as u32, 0);

        sp3.ram.write(0x2018, Width::B4, 123); // non-4K/64K erase len
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_BUF_LO, 0x2000);
        sp3.fabric.nodes[0]
            .smn
            .borrow_mut()
            .write(MP0_C2P_CMD, 0x51 << 16);
        sp3.tick();
        assert_eq!(sp3.ram.read(0x2004, Width::B4) as u32, 1);
    }

    #[test]
    fn sp3_2p_exposes_two_df3_nodes_eight_rbs_and_per_socket_smn() {
        let mut cfg = Sp3Config::s8030(Sp3Gen::Milan, CoreCount::new(4).unwrap());
        cfg.sockets = SocketCount::Two;
        let mut sp3 = Sp3::new(
            vec![0xffu8; 16 * 1024 * 1024],
            dummy_boot(0),
            Clock::new(),
            Box::new(std::io::sink()),
            cfg,
        );
        // Both DF3 nodes (00:18.x and 00:19.x) respond with Milan DF IDs (1022:1650).
        for dev in [0x18u8, 0x19] {
            let id = {
                let hit = sp3.pci_device(Bdf::new(0, dev, 0), 0x00).unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(id, 0x1650_1022);
        }
        // F1x200 bit 27 (OtherSocketPresent) is set, F1x204[23:16] = 8 root bridges.
        let f1_200 = {
            let hit = sp3.pci_device(Bdf::new(0, 0x18, 1), 0x200).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_ne!(f1_200 & (1 << 27), 0);
        let f1_204 = {
            let hit = sp3.pci_device(Bdf::new(0, 0x18, 1), 0x204).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!((f1_204 >> 16) & 0xff, 8);

        // All 8 root bridges (stride 0x20) expose Host Bridge (1022:1480) + IOMMU (1022:1481).
        for rb in 0..8u8 {
            let bus = rb * 0x20;
            let hb_id = {
                let hit = sp3.pci_device(Bdf::new(bus, 0, 0), 0x00).unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(hb_id, 0x1480_1022);
            let iommu_id = {
                let hit = sp3.pci_device(Bdf::new(bus, 0, 2), 0x00).unwrap();
                hit.device.read(hit.offset, Width::B4)
            };
            assert_eq!(iommu_id, 0x1481_1022);
        }

        // Socket 0 (bus 0x00) and Socket 1 (bus 0x80) have independent SMN fabrics.
        {
            let hit = sp3.pci_device(Bdf::new(0x00, 0, 0), 0x60).unwrap();
            hit.device.write(hit.offset, Width::B4, 0x13b1_02f0);
        }
        {
            let hit = sp3.pci_device(Bdf::new(0x00, 0, 0), 0x64).unwrap();
            hit.device.write(hit.offset, Width::B4, 0xfec2_0001);
        }
        {
            let hit = sp3.pci_device(Bdf::new(0x80, 0, 0), 0x60).unwrap();
            hit.device.write(hit.offset, Width::B4, 0x13b1_02f0);
        }
        let s1_ioapic = {
            let hit = sp3.pci_device(Bdf::new(0x80, 0, 0), 0x64).unwrap();
            hit.device.read(hit.offset, Width::B4)
        };
        assert_eq!(s1_ioapic, 0, "Socket 1 SMN must be isolated from Socket 0");
    }
}
